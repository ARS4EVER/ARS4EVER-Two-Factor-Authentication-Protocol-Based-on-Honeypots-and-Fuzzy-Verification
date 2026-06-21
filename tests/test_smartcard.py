#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
智能卡模块测试
测试增强后的安全特性：状态管理、防篡改检测、输入验证等
"""

import unittest

from auth_system.crypto import CryptoCore, InputValidationError, SecurityLimitError
from auth_system.smartcard import SmartCard, CardNotActivatedError, CardLockedError, CardTamperedError


class TestSmartCard(unittest.TestCase):
    """测试智能卡模块"""

    def setUp(self):
        self.crypto = CryptoCore()
        self.n_i = 123456
        self.a_i_fuzzy = 789012
        self.mask_a_i = 345678
        self.y_server = 987654
        self.n_0 = 256
        
        self.card = SmartCard(
            n_i=self.n_i,
            a_i_fuzzy=self.a_i_fuzzy,
            mask_a_i=self.mask_a_i,
            y_server=self.y_server,
            n_0=self.n_0,
            crypto_engine=self.crypto
        )

    def test_card_initial_state(self):
        """测试卡片初始状态"""
        self.assertEqual(self.card.get_state(), SmartCard.UNINITIALIZED)
        self.assertFalse(self.card.is_activated())

    def test_activate_card(self):
        """测试激活卡片"""
        entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security"
        self.card.activate_card(entropy_b)
        self.assertEqual(self.card.get_state(), SmartCard.ACTIVATED)
        self.assertTrue(self.card.is_activated())

    def test_activate_card_short_entropy(self):
        """测试使用短熵值激活卡片"""
        short_entropy = "short"  # 小于 32 字符
        with self.assertRaises(SecurityLimitError):
            self.card.activate_card(short_entropy)

    def test_verify_local_typos_before_activation(self):
        """测试激活前验证本地 typo"""
        with self.assertRaises(CardNotActivatedError):
            self.card.verify_local_typos("test", "password")

    def test_deactivate_card(self):
        """测试停用卡片"""
        entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security"
        self.card.activate_card(entropy_b)
        self.card.deactivate_card()
        self.assertEqual(self.card.get_state(), SmartCard.DEACTIVATED)

    def test_lock_unlock_card(self):
        """测试锁定和解锁卡片"""
        entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security"
        self.card.activate_card(entropy_b)
        
        # 手动锁定
        self.card.lock_card()
        self.assertEqual(self.card.get_state(), SmartCard.LOCKED)
        
        # 解锁
        self.card.unlock_card()
        self.assertEqual(self.card.get_state(), SmartCard.ACTIVATED)

    def test_failed_attempts_lock_card(self):
        """测试多次失败尝试锁定卡片"""
        entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security"
        self.card.activate_card(entropy_b)
        
        # 故意输入错误密码多次
        for _ in range(5):
            try:
                self.card.verify_local_typos("test", "wrong_password")
            except CardLockedError:
                pass
        
        # 卡片应该被锁定
        self.assertEqual(self.card.get_state(), SmartCard.LOCKED)

    def test_local_password_change_security(self):
        """测试本地密码修改的安全特性"""
        entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security"
        
        # 创建一个新的卡片用于测试密码修改，避免防篡改检测
        # 首先计算初始密码对应的参数
        initial_password = "initial_password"
        h0_b_pw_initial = self.crypto.H0_to_int(entropy_b.encode() + initial_password.encode())
        n_i_initial = self.n_i ^ h0_b_pw_initial
        
        # 计算模糊索引
        h0_id = self.crypto.H0_to_int("test".encode())
        fuzzy_idx = (h0_id ^ h0_b_pw_initial) % self.n_0
        a_i_fuzzy = self.crypto.H0_to_int(fuzzy_idx.to_bytes(32, byteorder='big'))
        mask_a_i = a_i_fuzzy ^ self.mask_a_i  # 使用 mask_a_i 作为 a_i
        
        # 创建测试卡片
        test_card = SmartCard(
            n_i=n_i_initial,
            a_i_fuzzy=a_i_fuzzy,
            mask_a_i=mask_a_i,
            y_server=self.y_server,
            n_0=self.n_0,
            crypto_engine=self.crypto
        )
        
        test_card.activate_card(entropy_b)
        
        # 测试密码强度验证（短密码）
        with self.assertRaises(SecurityLimitError):
            test_card.change_password_locally("test", initial_password, "short")  # 太短
        
        # 测试新旧密码相同
        with self.assertRaises(SecurityLimitError):
            test_card.change_password_locally("test", initial_password, initial_password)

    def test_read_public_parameters(self):
        """测试读取公开参数"""
        entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security"
        self.card.activate_card(entropy_b)
        
        params = self.card.read_public_parameters()
        self.assertIn("N_i", params)
        self.assertIn("A_i", params)
        self.assertIn("mask_a_i", params)
        self.assertIn("y", params)
        self.assertIn("n_0", params)
        self.assertIn("b", params)


if __name__ == '__main__':
    unittest.main()
