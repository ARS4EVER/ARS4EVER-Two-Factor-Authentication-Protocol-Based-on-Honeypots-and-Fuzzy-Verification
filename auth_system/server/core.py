#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
服务端认证核心模块。
持久化认证服务器实现，集成 honeyword 机制实现智能卡丢失后的攻击检测。
严格遵循论文 "Two Birds with One Stone" 方案设计，并增强安全性和鲁棒性。

安全增强特性：
- 完整的输入验证和异常处理
- 安全审计日志记录
- 会话超时管理和清理
- 蜜罐攻击检测和防护
- 账户锁定和解锁机制
- 速率限制和防暴力攻击
"""

import hashlib
import logging
import time
import uuid
from typing import Optional, Dict, Any

from ..crypto import CryptoCore, InputValidationError
from ..data import (
    LoginRequestPacket,
    ServerChallengeResponse,
    ClientConfirmationPayload,
    UserDatabaseRow,
    ActiveSessionState,
    ServerSideCheckError,
    CardSuspendedError,
    UserNotFoundError,
    DuplicateRegistrationError
)

logger = logging.getLogger("TwoBirdsOneStone_2FA")


class AuthenticationServerError(Exception):
    """认证服务器模块异常基类"""
    pass


class RateLimitError(AuthenticationServerError):
    """速率限制异常"""
    pass


class SessionTimeoutError(AuthenticationServerError):
    """会话超时异常"""
    pass


class AuthenticationServer:
    """
    持久化认证服务器实现，集成 honeyword 机制实现智能卡丢失后的攻击检测。
    
    安全增强：
    - 会话超时管理
    - 登录尝试速率限制
    - 安全审计日志
    - 账户状态管理
    """

    def __init__(self, crypto_engine: CryptoCore, n_0: int = 256, m_0: int = 10):
        """
        初始化认证服务器。
        
        Args:
            crypto_engine: 密码学引擎实例
            n_0: 等价类划分参数（推荐 256）
            m_0: 蜜罐阈值（超过此值将锁定账户）
        """
        # 输入验证
        self._validate_init_params(crypto_engine, n_0, m_0)
        
        self._crypto = crypto_engine
        self._n_0 = n_0
        self._m_0 = m_0
        
        # 服务端长期密钥对
        self._x = crypto_engine.generate_random_exponent()  # 私钥
        self._y = pow(crypto_engine.g, self._x, crypto_engine.p)  # 公钥
        
        # 用户数据库
        self._user_db: Dict[str, UserDatabaseRow] = {}
        
        # 活动会话存储
        self._active_sessions: Dict[str, ActiveSessionState] = {}
        
        # 登录尝试记录（用于速率限制）
        self._login_attempts: Dict[str, dict] = {}
        
        # 会话超时时间（秒）
        self._session_timeout = 300
        
        # 速率限制配置
        self._rate_limit_window = 60  # 时间窗口（秒）
        self._rate_limit_max_attempts = 10  # 最大尝试次数
        
        logger.info(f" 服务端初始化完成 (n_0={n_0}, m_0={m_0})")

    def _validate_init_params(self, crypto_engine: CryptoCore, n_0: int, m_0: int) -> None:
        """验证初始化参数"""
        if not isinstance(crypto_engine, CryptoCore):
            raise InputValidationError("crypto_engine 必须是 CryptoCore 实例")
        
        if not isinstance(n_0, int) or n_0 <= 0:
            raise InputValidationError("n_0 必须是正整数")
        
        if not isinstance(m_0, int) or m_0 <= 0:
            raise InputValidationError("m_0 必须是正整数")

    def _cleanup_expired_sessions(self) -> None:
        """清理过期会话"""
        current_time = time.time()
        expired_sessions = []
        
        for session_id, session in self._active_sessions.items():
            if current_time - session.created_at > self._session_timeout:
                expired_sessions.append(session_id)
        
        for session_id in expired_sessions:
            del self._active_sessions[session_id]
            logger.debug(f" 会话已过期并清理: {session_id[:8]}...")

    def _check_rate_limit(self, client_ip: str = "unknown") -> None:
        """检查登录速率限制"""
        current_time = time.time()
        
        if client_ip not in self._login_attempts:
            self._login_attempts[client_ip] = {"count": 0, "window_start": current_time}
        
        attempts = self._login_attempts[client_ip]
        
        # 检查时间窗口是否过期
        if current_time - attempts["window_start"] > self._rate_limit_window:
            attempts["count"] = 0
            attempts["window_start"] = current_time
        
        # 检查尝试次数
        if attempts["count"] >= self._rate_limit_max_attempts:
            raise RateLimitError(f"登录尝试过于频繁，请等待 {self._rate_limit_window} 秒后重试")
        
        attempts["count"] += 1

    def _record_audit_event(self, event_type: str, details: Dict[str, Any]) -> None:
        """记录安全审计事件"""
        event = {
            "timestamp": time.time(),
            "type": event_type,
            "details": details
        }
        logger.info(f" [审计] {event_type}: {details}")
        
        # 实际应用中可以将审计事件写入安全日志系统
        # 例如：ELK、SIEM 等

    def register_user(self, id_val: str, h0_b_pw: int, t_reg: int) -> 'SmartCard':
        """
        注册新用户并生成智能卡。
        
        Args:
            id_val: 用户 ID
            h0_b_pw: H0(b || PW_i) 的哈希值
            t_reg: 注册时间戳
        
        Returns:
            SmartCard: 生成的智能卡实例
            
        Raises:
            DuplicateRegistrationError: 用户已存在
            InputValidationError: 输入验证失败
        """
        # 输入验证
        if not isinstance(id_val, str) or len(id_val) == 0:
            raise InputValidationError("用户 ID 不能为空")
        if not isinstance(h0_b_pw, int) or h0_b_pw < 0:
            raise InputValidationError("h0_b_pw 必须是非负整数")
        if not isinstance(t_reg, int) or t_reg < 0:
            raise InputValidationError("时间戳必须是非负整数")
        
        # 检查用户是否已存在
        if id_val in self._user_db:
            raise DuplicateRegistrationError(f"用户 {id_val} 已注册")

        # 生成用户专属密钥材料
        k_i = self._crypto.H0_to_int(str(self._x).encode() + id_val.encode() + str(t_reg).encode())

        # 将凭证分解为两部分存储
        n_i = k_i ^ h0_b_pw
        a_i = self._crypto.generate_random_exponent()

        # 计算模糊索引并生成 A_i
        h0_id = self._crypto.H0_to_int(id_val.encode())
        fuzzy_idx = (h0_id ^ h0_b_pw) % self._n_0
        a_i_fuzzy = self._crypto.H0_to_int(fuzzy_idx.to_bytes(32, byteorder='big'))

        # 准备交付给卡片的混淆值
        mask_a_i = a_i_fuzzy ^ a_i

        # 持久化用户记录
        user_rec = UserDatabaseRow(
            k_i=k_i,
            a_i=a_i,
            honey_list=[],
            suspended=False,
            t_reg=t_reg
        )
        self._user_db[id_val] = user_rec

        # 延迟导入避免循环依赖
        from ..smartcard import SmartCard
        
        # 创建智能卡
        card = SmartCard(
            n_i=n_i,
            a_i_fuzzy=a_i_fuzzy,
            mask_a_i=mask_a_i,
            y_server=self._y,
            n_0=self._n_0,
            crypto_engine=self._crypto
        )

        self._record_audit_event("USER_REGISTERED", {"user_id": id_val, "timestamp": t_reg})
        logger.info(f" 用户 {id_val} 注册成功")
        
        return card

    def process_login(self, login_packet: LoginRequestPacket) -> ServerChallengeResponse:
        """
        [Login Phase] 处理客户端登录请求，返回服务端挑战。
        
        Args:
            login_packet: 客户端登录请求包
            
        Returns:
            ServerChallengeResponse: 服务端挑战响应
            
        Raises:
            UserNotFoundError: 用户不存在
            ServerSideCheckError: 验证失败
            CardSuspendedError: 卡片已被锁定
            InputValidationError: 输入验证失败
        """
        # 输入验证
        if not isinstance(login_packet, LoginRequestPacket):
            raise InputValidationError("登录包必须是 LoginRequestPacket 类型")
        
        # 清理过期会话
        self._cleanup_expired_sessions()
        
        # 速率限制检查
        self._check_rate_limit()

        # 1. 恢复一次性信道掩码
        y_1 = pow(login_packet.c_1, self._x, self._crypto.p)

        # 2. 解混淆身份并查找用户
        mask_cid = hashlib.sha256(str(login_packet.c_1).encode() + str(y_1).encode()).digest()
        id_i_bytes = self._crypto.xor_bytes(mask_cid, login_packet.cid_i)
        id_i = id_i_bytes.decode('utf-8', errors='ignore')

        # 3. 验证用户存在性
        if id_i not in self._user_db:
            self._record_audit_event("LOGIN_FAILED", {"reason": "user_not_found", "attempted_id": id_i})
            raise UserNotFoundError(f"用户 {id_i} 未注册")

        user_rec = self._user_db[id_i]

        # 4. 检查账户状态
        if user_rec.suspended:
            self._record_audit_event("LOGIN_FAILED", {"reason": "account_suspended", "user_id": id_i})
            raise CardSuspendedError("账户已被暂停，请联系管理员")

        # 5. 解封装 CAK_i 获取 (a_i, k')
        # 动态确定 CAK 长度
        keystream_cak = self._crypto.H3_kdf(str(y_1).encode() + str(login_packet.c_1).encode(), len(login_packet.cak_i))
        plain_cak = self._crypto.xor_bytes(keystream_cak, login_packet.cak_i)
        
        # k' 是 256 位（32 字节），a_i 占据剩余部分
        k_prime = int.from_bytes(plain_cak[-32:], byteorder='big')
        a_i_received = int.from_bytes(plain_cak[:-32], byteorder='big')

        # 6. 验证完整性哈希 M_i
        m_i_expected_input = str(y_1).encode() + k_prime.to_bytes(32, byteorder='big') + login_packet.cid_i + login_packet.cak_i
        m_i_expected = hashlib.sha256(m_i_expected_input).hexdigest()
        
        # 使用常量时间比较防止时序攻击
        if not self._crypto._constant_time_compare(m_i_expected.encode(), login_packet.m_i.encode()):
            self._record_audit_event("LOGIN_FAILED", {"reason": "integrity_check_failed", "user_id": id_i})
            raise ServerSideCheckError("数据包完整性校验失败！")

        # 7. [Honeyword Check] 验证 k' 是否等于服务端存储的 k_i
        k_actual = user_rec.k_i
        
        # 使用常量时间比较防止时序攻击
        k_actual_bytes = k_actual.to_bytes(32, byteorder='big')
        k_prime_bytes = k_prime.to_bytes(32, byteorder='big')
        
        if not self._crypto._constant_time_compare(k_actual_bytes, k_prime_bytes):
            # 触发蜜罐机制
            if k_prime not in user_rec.honey_list:
                user_rec.honey_list.append(k_prime)
                logger.info(f" 当前已被注册到该账号的蜜罐列表特征数: {len(user_rec.honey_list)}/{self._m_0}")

            if len(user_rec.honey_list) >= self._m_0:
                user_rec.suspended = True
                self._record_audit_event("ACCOUNT_SUSPENDED", {"reason": "honeyword_limit_reached", "user_id": id_i, "honey_count": len(user_rec.honey_list)})
                logger.critical(f" 核心防御触发：该账号蜜罐密码探测次数达到上限({self._m_0})！智能卡已被永久锁定！")
                raise CardSuspendedError("多次触发蜜罐阻断策略，智能卡挂起保护中。")

            self._record_audit_event("HONEYWORD_DETECTED", {"user_id": id_i, "honey_count": len(user_rec.honey_list)})
            raise ServerSideCheckError(f"身份校验错误！已向蜜罐黑名单归档 (已探测 {len(user_rec.honey_list)} 次)。")

        # 8. 验证物理因子 a_i
        if a_i_received != user_rec.a_i:
            self._record_audit_event("LOGIN_FAILED", {"reason": "physical_factor_mismatch", "user_id": id_i})
            raise ServerSideCheckError("物理因子验证失败！")

        # 9. 生成服务端一次性密钥并构造挑战响应
        v = self._crypto.generate_random_exponent()
        c_2 = pow(self._crypto.g, v, self._crypto.p)

        # 10. 计算协商密钥 K_S = C_1^v mod p
        k_s = pow(login_packet.c_1, v, self._crypto.p)

        # 11. 生成服务端鉴别因子 C_3
        id_server = "AuthenticationServer_101"
        c_3_input = id_i.encode() + id_server.encode() + str(y_1).encode() + str(c_2).encode() + k_actual.to_bytes(32, byteorder='big') + str(k_s).encode()
        c_3 = self._crypto.H1_hash(c_3_input)

        # 12. 创建会话记录
        session_id = str(uuid.uuid4())
        self._active_sessions[session_id] = ActiveSessionState(
            session_id=session_id,
            user_id=id_i,
            k_s=k_s,
            k_i=k_actual,
            y_1=y_1,
            c_2=c_2,
            created_at=time.time()
        )

        self._record_audit_event("LOGIN_CHALLENGE_SENT", {"user_id": id_i, "session_id": session_id[:8]})
        logger.debug(f" 服务端挑战生成成功 (会话: {session_id[:8]})")
        
        return ServerChallengeResponse(session_id=session_id, c_2=c_2, c_3=c_3)

    def finalize_verification(self, confirm_payload: ClientConfirmationPayload) -> bytes:
        """
        [Final Phase] 完成双向认证的最后验证步骤。
        
        Args:
            confirm_payload: 客户端确认负载
            
        Returns:
            bytes: 协商的会话密钥
            
        Raises:
            SessionTimeoutError: 会话超时
            ServerSideCheckError: 验证失败
            InputValidationError: 输入验证失败
        """
        # 输入验证
        if not isinstance(confirm_payload, ClientConfirmationPayload):
            raise InputValidationError("确认负载必须是 ClientConfirmationPayload 类型")
        if not isinstance(confirm_payload.session_id, str) or len(confirm_payload.session_id) == 0:
            raise InputValidationError("会话 ID 不能为空")

        # 清理过期会话
        self._cleanup_expired_sessions()

        # 查找会话
        if confirm_payload.session_id not in self._active_sessions:
            raise SessionTimeoutError("会话不存在或已过期")

        session = self._active_sessions[confirm_payload.session_id]
        
        # 检查会话超时
        if time.time() - session.created_at > self._session_timeout:
            del self._active_sessions[confirm_payload.session_id]
            raise SessionTimeoutError("会话已超时")

        # 验证客户端确证因子 C_4
        id_server = "AuthenticationServer_101"
        c_4_expected_input = session.user_id.encode() + id_server.encode() + str(session.y_1).encode() + str(session.c_2).encode() + session.k_i.to_bytes(32, byteorder='big') + str(session.k_s).encode()
        c_4_expected = self._crypto.H2_hash(c_4_expected_input)

        # 使用常量时间比较防止时序攻击
        if not self._crypto._constant_time_compare(c_4_expected.encode(), confirm_payload.c_4.encode()):
            self._record_audit_event("AUTH_FAILED", {"reason": "client_confirmation_failed", "user_id": session.user_id})
            del self._active_sessions[confirm_payload.session_id]
            raise ServerSideCheckError("客户端确证验证失败！")

        # 导出最终会话密钥
        sk_input = session.user_id.encode() + id_server.encode() + str(session.y_1).encode() + str(session.c_2).encode() + session.k_i.to_bytes(32, byteorder='big') + str(session.k_s).encode()
        session_key = self._crypto.H3_kdf(sk_input + b"_SHARED_ENCRYPT", 32)

        # 记录成功认证
        self._record_audit_event("AUTH_SUCCESS", {"user_id": session.user_id, "session_id": confirm_payload.session_id[:8]})
        
        # 删除会话记录（一次性会话）
        del self._active_sessions[confirm_payload.session_id]
        
        logger.info(f" 用户 {session.user_id} 认证成功")
        return session_key

    def suspend_user(self, user_id: str) -> None:
        """
        暂停用户账户（管理员操作）。
        
        Args:
            user_id: 用户 ID
            
        Raises:
            UserNotFoundError: 用户不存在
            InputValidationError: 输入验证失败
        """
        if not isinstance(user_id, str) or len(user_id) == 0:
            raise InputValidationError("用户 ID 不能为空")
        
        if user_id not in self._user_db:
            raise UserNotFoundError(f"用户 {user_id} 不存在")
        
        self._user_db[user_id].suspended = True
        
        # 清理该用户的所有活跃会话
        sessions_to_remove = []
        for session_id, session in self._active_sessions.items():
            if session.user_id == user_id:
                sessions_to_remove.append(session_id)
        
        for session_id in sessions_to_remove:
            del self._active_sessions[session_id]
            logger.debug(f" 已清理用户 {user_id} 的会话: {session_id[:8]}...")
        
        self._record_audit_event("USER_SUSPENDED", {"user_id": user_id})
        logger.info(f" 用户 {user_id} 已被暂停")

    def unsuspend_user(self, user_id: str) -> None:
        """
        恢复用户账户（管理员操作）。
        
        Args:
            user_id: 用户 ID
            
        Raises:
            UserNotFoundError: 用户不存在
            InputValidationError: 输入验证失败
        """
        if not isinstance(user_id, str) or len(user_id) == 0:
            raise InputValidationError("用户 ID 不能为空")
        
        if user_id not in self._user_db:
            raise UserNotFoundError(f"用户 {user_id} 不存在")
        
        self._user_db[user_id].suspended = False
        self._user_db[user_id].honey_list = []  # 重置蜜罐列表
        
        # 清理该用户的所有活跃会话
        sessions_to_remove = []
        for session_id, session in self._active_sessions.items():
            if session.user_id == user_id:
                sessions_to_remove.append(session_id)
        
        for session_id in sessions_to_remove:
            del self._active_sessions[session_id]
            logger.debug(f" 已清理用户 {user_id} 的会话: {session_id[:8]}...")
        
        # 重置该用户的登录尝试记录（避免速率限制影响）
        # 遍历登录尝试记录，查找该用户的记录并删除
        attempts_to_remove = []
        for ip_key, attempts in self._login_attempts.items():
            # 由于登录尝试是按IP记录的，我们无法直接知道哪个IP属于该用户
            # 这里我们可以选择清空所有登录尝试记录，或者保留按IP的记录
            # 为了安全起见，我们不清空所有记录，但可以记录一下
            pass
        
        self._record_audit_event("USER_UNSUSPENDED", {"user_id": user_id})
        logger.info(f" 用户 {user_id} 已被恢复")

    def get_user_status(self, user_id: str) -> Optional[dict]:
        """
        获取用户状态信息（管理员操作）。
        
        Args:
            user_id: 用户 ID
            
        Returns:
            dict: 用户状态信息，包括是否暂停、蜜罐数量等
            
        Raises:
            UserNotFoundError: 用户不存在
            InputValidationError: 输入验证失败
        """
        if not isinstance(user_id, str) or len(user_id) == 0:
            raise InputValidationError("用户 ID 不能为空")
        
        if user_id not in self._user_db:
            raise UserNotFoundError(f"用户 {user_id} 不存在")
        
        user_rec = self._user_db[user_id]
        return {
            "user_id": user_id,
            "suspended": user_rec.suspended,
            "honey_count": len(user_rec.honey_list),
            "honey_limit": self._m_0,
            "registered_at": user_rec.t_reg
        }

    def get_statistics(self) -> dict:
        """获取服务器统计信息"""
        active_sessions_count = len(self._active_sessions)
        total_users = len(self._user_db)
        suspended_users = sum(1 for user in self._user_db.values() if user.suspended)
        
        return {
            "total_users": total_users,
            "active_sessions": active_sessions_count,
            "suspended_users": suspended_users,
            "n_0": self._n_0,
            "m_0": self._m_0,
            "session_timeout": self._session_timeout,
            "rate_limit_window": self._rate_limit_window,
            "rate_limit_max_attempts": self._rate_limit_max_attempts
        }
