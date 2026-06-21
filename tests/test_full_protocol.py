#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
完整双因子认证协议测试。
严格遵循论文 "Two Birds with One Stone" 方案设计。
"""

import time
import hashlib
import unittest

from auth_system.crypto import CryptoCore
from auth_system.server import AuthenticationServer
from auth_system.smartcard import SmartCard
from auth_system.data import (
    LoginRequestPacket,
    TypoValidationError,
    ServerSideCheckError
)


class TestFullProtocol(unittest.TestCase):
    """测试完整的双因子认证协议流程"""

    def setUp(self):
        """测试前设置"""
        self.crypto = CryptoCore()
        self.server = AuthenticationServer(self.crypto, n_0=256, m_0=10)
        
        # 用户注册
        self.username = "alice"
        self.password = "secure_password_123"
        self.entropy_b = "high_entropy_secret_string_for_card"
        
        h0_b_pw = self.crypto.H0_to_int(self.entropy_b.encode() + self.password.encode())
        t_reg = int(time.time())
        
        self.card = self.server.register_user(self.username, h0_b_pw, t_reg)
        self.card.activate_card(self.entropy_b)

    def test_full_authentication_flow(self):
        """测试完整的认证流程"""
        # Phase 1: 客户端生成登录请求
        login_packet, u_client = self.card.generate_login_request(self.username, self.password)
        
        # Phase 2: 服务端处理登录请求
        challenge = self.server.process_login(login_packet)
        
        # Phase 3: 客户端处理挑战
        confirm_payload, client_session_key = self.card.process_challenge(
            challenge, u_client, self.username, self.password
        )
        
        # Phase 4: 服务端完成验证
        server_session_key = self.server.finalize_verification(confirm_payload)
        
        # 验证双方会话密钥一致
        self.assertEqual(client_session_key, server_session_key)
        
    def test_wrong_password(self):
        """测试错误密码认证失败"""
        wrong_password = "wrong_password"
        
        # 本地验证应该失败
        result = self.card.verify_local_typos(self.username, wrong_password)
        self.assertFalse(result)
        
        # 尝试生成登录请求应该失败
        with self.assertRaises(TypoValidationError):
            self.card.generate_login_request(self.username, wrong_password)

    def test_honeyword_detection(self):
        """测试蜜罐密码检测机制"""
        # 模拟攻击者窃取卡片后提取参数（侧信道攻击）
        extracted_params = self.card.read_public_parameters()
        
        # 获取服务端存储的用户记录
        user_rec = self.server._user_db[self.username]
        
        # 攻击者构造恶意登录请求
        # 攻击者知道：N_i, A_i, mask_a_i, y_server, n_0, b
        # 攻击者不知道：正确密码，服务端私钥 x
        
        # 攻击者随机选择一个密码
        attacker_password = "attacker_wrong_password"
        
        # 攻击者计算：
        u_attacker = self.crypto.generate_random_exponent()
        c_1 = pow(self.crypto.g, u_attacker, self.crypto.p)
        y_1 = pow(extracted_params["y"], u_attacker, self.crypto.p)
        
        # 攻击者计算错误的 k'（基于错误密码）
        h0_b_pw_attacker = self.crypto.H0_to_int(extracted_params["b"].encode() + attacker_password.encode())
        k_wrong = extracted_params["N_i"] ^ h0_b_pw_attacker
        
        # 攻击者可以从 mask_a_i ^ A_i 恢复 a_i
        a_i = extracted_params["mask_a_i"] ^ extracted_params["A_i"]
        
        # 构造混淆身份
        mask_cid = hashlib.sha256(str(c_1).encode() + str(y_1).encode()).digest()
        cid_i = self.crypto.xor_bytes(self.username.encode(), mask_cid)
        
        # 构造 CAK_i（使用错误的 k_wrong）
        a_i_bytes = a_i.to_bytes((a_i.bit_length() + 7) // 8 or 1, byteorder='big')
        k_wrong_bytes = k_wrong.to_bytes(32, byteorder='big')
        plain_cak = a_i_bytes + k_wrong_bytes
        keystream_cak = self.crypto.H3_kdf(str(y_1).encode() + str(c_1).encode(), len(plain_cak))
        cak_i = self.crypto.xor_bytes(plain_cak, keystream_cak)
        
        # 计算完整性哈希
        m_i_input = str(y_1).encode() + k_wrong.to_bytes(32, byteorder='big') + cid_i + cak_i
        m_i = hashlib.sha256(m_i_input).hexdigest()
        
        # 构造恶意登录请求
        malicious_packet = LoginRequestPacket(
            c_1=c_1,
            cid_i=cid_i,
            cak_i=cak_i,
            m_i=m_i
        )
        
        # 服务端应该检测到密钥不匹配并触发蜜罐机制
        try:
            self.server.process_login(malicious_packet)
            self.fail("应该触发 ServerSideCheckError")
        except ServerSideCheckError as e:
            # 预期的行为：蜜罐检测到攻击
            self.assertIn("蜜罐", str(e))
            
        # 验证蜜罐列表已更新
        self.assertIn(k_wrong, user_rec.honey_list)


if __name__ == '__main__':
    unittest.main()
