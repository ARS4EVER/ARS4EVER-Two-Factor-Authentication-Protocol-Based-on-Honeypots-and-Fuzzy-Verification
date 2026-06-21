#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
服务端认证模块测试
测试增强后的安全特性：速率限制、会话管理、安全审计等
"""

import time
import unittest

from auth_system.crypto import CryptoCore
from auth_system.server import AuthenticationServer, RateLimitError, SessionTimeoutError
from auth_system.data import UserNotFoundError, DuplicateRegistrationError


class TestAuthenticationServer(unittest.TestCase):
    """测试认证服务器模块"""

    def setUp(self):
        self.crypto = CryptoCore()
        self.server = AuthenticationServer(self.crypto, n_0=256, m_0=10)

    def test_server_initialization(self):
        """测试服务器初始化"""
        stats = self.server.get_statistics()
        self.assertEqual(stats["total_users"], 0)
        self.assertEqual(stats["active_sessions"], 0)
        self.assertEqual(stats["n_0"], 256)
        self.assertEqual(stats["m_0"], 10)

    def test_user_registration(self):
        """测试用户注册"""
        username = "test_user"
        password = "test_password"
        entropy_b = "high_entropy_secret_string_for_test"
        
        h0_b_pw = self.crypto.H0_to_int(entropy_b.encode() + password.encode())
        t_reg = int(time.time())
        
        card = self.server.register_user(username, h0_b_pw, t_reg)
        self.assertIsNotNone(card)
        
        # 验证用户已注册
        stats = self.server.get_statistics()
        self.assertEqual(stats["total_users"], 1)

    def test_duplicate_registration(self):
        """测试重复注册"""
        username = "duplicate_user"
        password = "test_password"
        entropy_b = "high_entropy_secret_string"
        
        h0_b_pw = self.crypto.H0_to_int(entropy_b.encode() + password.encode())
        t_reg = int(time.time())
        
        # 第一次注册
        self.server.register_user(username, h0_b_pw, t_reg)
        
        # 第二次注册应该失败
        with self.assertRaises(DuplicateRegistrationError):
            self.server.register_user(username, h0_b_pw, t_reg)

    def test_user_not_found(self):
        """测试用户不存在"""
        # 获取不存在用户的状态应该失败
        with self.assertRaises(UserNotFoundError):
            self.server.get_user_status("non_existent_user")

    def test_suspend_unsuspend_user(self):
        """测试暂停和恢复用户"""
        username = "suspend_test_user"
        password = "test_password"
        entropy_b = "high_entropy_secret_string_for_test"
        
        h0_b_pw = self.crypto.H0_to_int(entropy_b.encode() + password.encode())
        t_reg = int(time.time())
        
        self.server.register_user(username, h0_b_pw, t_reg)
        
        # 暂停用户
        self.server.suspend_user(username)
        status = self.server.get_user_status(username)
        self.assertTrue(status["suspended"])
        
        # 恢复用户
        self.server.unsuspend_user(username)
        status = self.server.get_user_status(username)
        self.assertFalse(status["suspended"])
        self.assertEqual(status["honey_count"], 0)  # 蜜罐列表应该被清空

    def test_get_user_status(self):
        """测试获取用户状态"""
        username = "status_test_user"
        password = "test_password"
        entropy_b = "high_entropy_secret_string_for_test"
        
        h0_b_pw = self.crypto.H0_to_int(entropy_b.encode() + password.encode())
        t_reg = int(time.time())
        
        self.server.register_user(username, h0_b_pw, t_reg)
        
        status = self.server.get_user_status(username)
        self.assertEqual(status["user_id"], username)
        self.assertFalse(status["suspended"])
        self.assertEqual(status["honey_count"], 0)
        self.assertEqual(status["honey_limit"], 10)

    def test_get_statistics(self):
        """测试获取服务器统计信息"""
        stats = self.server.get_statistics()
        
        self.assertIn("total_users", stats)
        self.assertIn("active_sessions", stats)
        self.assertIn("suspended_users", stats)
        self.assertIn("n_0", stats)
        self.assertIn("m_0", stats)
        self.assertIn("session_timeout", stats)
        self.assertIn("rate_limit_window", stats)
        self.assertIn("rate_limit_max_attempts", stats)


if __name__ == '__main__':
    unittest.main()
