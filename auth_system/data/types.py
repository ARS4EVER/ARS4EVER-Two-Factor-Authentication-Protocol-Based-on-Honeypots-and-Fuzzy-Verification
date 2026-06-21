#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
传输载荷契约强类型定义模块。
严格遵循论文 "Two Birds with One Stone" 方案设计，并增强安全性和鲁棒性。
"""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass(frozen=True)
class RegistrationPayload:
    """注册期发送至服务器的静态因子"""
    id_val: str
    h0_b_pw: int


@dataclass(frozen=True)
class LoginRequestPacket:
    """登录期向服务器提交的 2FA 网络鉴别包"""
    c_1: int        # 客户端临时 DH 公钥: g^u mod p
    cid_i: bytes    # 经过会话掩码混淆的伪身份 ID
    cak_i: bytes    # 双层保护包: (a_i || k') ^ H0(Y_1 || C_1)
    m_i: str        # 整体请求结构的完整性哈希校验值


@dataclass(frozen=True)
class ServerChallengeResponse:
    """服务端签发的挑战因子 packet"""
    session_id: str
    c_2: int        # 服务端临时 DH 公钥: g^v mod p
    c_3: str        # 服务端对密钥和客户端公钥的双向认证哈希


@dataclass(frozen=True)
class ClientConfirmationPayload:
    """客户端回发的最终状态确认 token"""
    session_id: str
    c_4: str        # 客户端对服务端双向认证的完成哈希


@dataclass
class UserDatabaseRow:
    """服务端静态非保密账户记录表元素"""
    k_i: int                          # 用户专属密钥材料
    a_i: int                          # 账户绑定的 32-bit 物理卡审计盐
    honey_list: List[int] = field(default_factory=list)  # 已捕获并存储的等价类破解痕迹 (蜜罐字典表)
    suspended: bool = False            # 是否因为攻击触发阈值而被锁定挂起
    t_reg: Optional[int] = None        # 注册时间戳


@dataclass
class ActiveSessionState:
    """服务端瞬时握手状态暂存"""
    session_id: str
    user_id: str                      # 用户 ID
    k_s: int                          # 服务端计算的协商密钥
    k_i: int                          # 用户密钥
    y_1: int                          # 信道秘密
    c_2: int                          # 服务端临时公钥
    created_at: float = 0.0           # 创建时间戳（用于超时检测）


class AuthenticationError(Exception):
    """身份鉴别体系的基础异常"""
    pass


class TypoValidationError(AuthenticationError):
    """本地 typo 校验失败（防止坏读卡器或键盘输入排版失效）"""
    pass


class CardSuspendedError(AuthenticationError):
    """账号与智能卡发生泄漏与在线蜜罐碰撞，已被永久挂起"""
    pass


class ServerSideCheckError(AuthenticationError):
    """服务端静态因子或完整性匹配不满足引发的阻断"""
    pass


class UserNotFoundError(AuthenticationError):
    """用户不存在"""
    pass


class DuplicateRegistrationError(AuthenticationError):
    """用户已注册"""
    pass
