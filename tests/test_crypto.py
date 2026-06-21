#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
密码学核心模块测试
测试增强后的安全特性
"""

import unittest

from auth_system.crypto import CryptoCore, InputValidationError, SecurityLimitError


class TestCryptoCore(unittest.TestCase):
    """测试密码学核心模块"""

    def setUp(self):
        self.crypto = CryptoCore()

    def test_h0_hash(self):
        """测试 H0 哈希函数"""
        result = self.crypto.H0_to_int(b"test")
        self.assertIsInstance(result, int)
        self.assertGreater(result, 0)

    def test_h1_hash(self):
        """测试 H1 哈希函数"""
        result = self.crypto.H1_hash(b"test")
        self.assertIsInstance(result, str)
        self.assertEqual(len(result), 64)  # SHA256 hex digest

    def test_h2_hash(self):
        """测试 H2 哈希函数"""
        result = self.crypto.H2_hash(b"test")
        self.assertIsInstance(result, str)
        self.assertEqual(len(result), 64)

    def test_h3_kdf(self):
        """测试 H3 KDF 函数"""
        result = self.crypto.H3_kdf(b"test_key_material", 32)
        self.assertIsInstance(result, bytes)
        self.assertEqual(len(result), 32)

    def test_h3_kdf_security_limit(self):
        """测试 H3 KDF 安全限制"""
        with self.assertRaises(SecurityLimitError):
            self.crypto.H3_kdf(b"test", 9000)  # 超过 8KB 限制

    def test_xor_bytes(self):
        """测试 XOR 字节操作"""
        a = b"hello"
        b = b"world"
        result = self.crypto.xor_bytes(a, b)
        self.assertIsInstance(result, bytes)
        self.assertEqual(len(result), 5)

    def test_generate_random_exponent(self):
        """测试随机指数生成"""
        result = self.crypto.generate_random_exponent()
        self.assertIsInstance(result, int)
        self.assertGreaterEqual(result, 2)
        self.assertLess(result, self.crypto.q)

    def test_mod_pow(self):
        """测试模幂运算"""
        result = self.crypto.mod_pow(2, 10)
        self.assertIsInstance(result, int)
        self.assertGreater(result, 0)

    def test_mod_pow_validation(self):
        """测试模幂运算输入验证"""
        with self.assertRaises(InputValidationError):
            self.crypto.mod_pow(-1, 10)
        with self.assertRaises(InputValidationError):
            self.crypto.mod_pow(self.crypto.p, 10)  # 超出范围

    def test_constant_time_compare(self):
        """测试常量时间比较"""
        a = b"hello"
        b = b"hello"
        c = b"world"
        
        self.assertTrue(self.crypto._constant_time_compare(a, b))
        self.assertFalse(self.crypto._constant_time_compare(a, c))
        self.assertFalse(self.crypto._constant_time_compare(a, b"short"))  # 长度不同

    def test_verify_hash(self):
        """测试哈希验证"""
        data = b"test_data"
        # 使用正确长度的无效哈希（64字符）
        expected_hash = "912ec803b2ce49e4a541068d495ab57051234567890abcdef1234567890abcde"
        result = self.crypto.verify_hash(data, expected_hash)
        self.assertFalse(result)
        
    def test_verify_hash_correct(self):
        """测试哈希验证（正确的哈希）"""
        data = b"test_data"
        import hashlib
        correct_hash = hashlib.sha256(data).hexdigest()
        result = self.crypto.verify_hash(data, correct_hash)
        self.assertTrue(result)


if __name__ == '__main__':
    unittest.main()
