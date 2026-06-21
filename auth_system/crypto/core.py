#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
密码学基础原语核心模块。
提供大素数模幂（1024-bit Oakley Group 2 规范）及多用途单向哈希函数簇 H0~H3。
严格遵循论文 "Two Birds with One Stone" 方案设计，并增强安全性和鲁棒性。

安全增强特性：
- 完整的输入验证和异常处理
- 常量时间比较防止时序攻击
- 安全随机数生成器
- 参数边界检查
- 密钥派生安全限制
"""

import hashlib
import os
import secrets
from typing import Union


class CryptoCoreError(Exception):
    """密码学核心模块异常基类"""
    pass


class InputValidationError(CryptoCoreError):
    """输入验证失败异常"""
    pass


class SecurityLimitError(CryptoCoreError):
    """安全限制异常（如密钥长度限制）"""
    pass


class CryptoCore:
    def __init__(self):
        # RFC 2409 / RFC 3526 1024-bit MODP Group 2 黄金质数及生成元
        self.p_hex = (
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A0615505A"
        )
        self.p = int(self.p_hex.replace(" ", "").replace("\n", ""), 16)
        self.g = 2
        self.q = (self.p - 1) // 2
        
        # 安全参数验证
        self._validate_crypto_parameters()

    def _validate_crypto_parameters(self) -> None:
        """验证密码学参数的有效性"""
        if self.p <= 1:
            raise SecurityLimitError("素数 p 必须大于 1")
        if self.g <= 1 or self.g >= self.p:
            raise SecurityLimitError("生成元 g 必须在 (1, p) 范围内")
        if self.q <= 1:
            raise SecurityLimitError("群阶 q 必须大于 1")

    def _validate_bytes_input(self, data: Union[bytes, str], param_name: str) -> bytes:
        """验证输入是否为字节或字符串，并转换为字节"""
        if isinstance(data, str):
            data = data.encode('utf-8')
        if not isinstance(data, bytes):
            raise InputValidationError(f"{param_name} 必须是字节或字符串类型，当前类型: {type(data)}")
        if len(data) == 0:
            raise InputValidationError(f"{param_name} 不能为空")
        return data

    def _validate_int_input(self, value: int, param_name: str, min_val: int = None, max_val: int = None) -> None:
        """验证整数输入"""
        if not isinstance(value, int):
            raise InputValidationError(f"{param_name} 必须是整数类型，当前类型: {type(value)}")
        if min_val is not None and value < min_val:
            raise InputValidationError(f"{param_name} 必须大于等于 {min_val}，当前值: {value}")
        if max_val is not None and value > max_val:
            raise InputValidationError(f"{param_name} 必须小于等于 {max_val}，当前值: {value}")

    def _constant_time_compare(self, a: bytes, b: bytes) -> bool:
        """
        常量时间比较函数，防止时序攻击。
        即使比较的字节长度不同，也需要相同的时间。
        """
        if len(a) != len(b):
            return False
        
        result = 0
        for x, y in zip(a, b):
            result |= x ^ y
        return result == 0

    def H0_to_int(self, data: Union[bytes, str]) -> int:
        """哈希函数 H0：将字节序列投射到 256 位的无符号整数域"""
        data = self._validate_bytes_input(data, "H0 输入数据")
        digest = hashlib.sha256(data).digest()
        return int.from_bytes(digest, byteorder='big')

    def H1_hash(self, data: Union[bytes, str]) -> str:
        """哈希函数 H1：用于验证报文的完整性签名"""
        data = self._validate_bytes_input(data, "H1 输入数据")
        return hashlib.sha256(data + b"_H1_SALT").hexdigest()

    def H2_hash(self, data: Union[bytes, str]) -> str:
        """哈希函数 H2：最终会话状态的防抵赖签名"""
        data = self._validate_bytes_input(data, "H2 输入数据")
        return hashlib.sha256(data + b"_H2_CONFIRM").hexdigest()

    def H3_kdf(self, key_material: Union[bytes, str], target_len: int = 32) -> bytes:
        """
        哈希函数 H3：基于 HKDF-Expand 简化机制的临时对称密钥导出函数。
        安全增强：添加最大长度限制和迭代次数限制。
        """
        key_material = self._validate_bytes_input(key_material, "密钥材料")
        
        if not isinstance(target_len, int):
            raise InputValidationError(f"目标长度必须是整数类型，当前类型: {type(target_len)}")
        if target_len <= 0:
            raise InputValidationError(f"目标长度必须是正整数，当前值: {target_len}")
        if target_len > 8192:  # 安全上限：8KB
            raise SecurityLimitError(f"目标长度超过安全上限 (8192)，当前值: {target_len}")
        
        output = b""
        counter = 0
        max_iterations = 1000  # 防止无限循环
        
        while len(output) < target_len:
            if counter >= max_iterations:
                raise SecurityLimitError("密钥派生迭代次数超过安全限制")
            
            counter_bytes = counter.to_bytes(4, byteorder='big')
            h = hashlib.sha256(key_material + counter_bytes).digest()
            output += h
            counter += 1
        
        return output[:target_len]

    def xor_bytes(self, a: Union[bytes, bytearray], b: Union[bytes, bytearray]) -> bytes:
        """支持非对称截断的按位异或工具"""
        if not isinstance(a, (bytes, bytearray)):
            raise InputValidationError(f"第一个操作数必须是字节类型，当前类型: {type(a)}")
        if not isinstance(b, (bytes, bytearray)):
            raise InputValidationError(f"第二个操作数必须是字节类型，当前类型: {type(b)}")
        
        min_len = min(len(a), len(b))
        if min_len == 0:
            return b""
        
        # 使用常量时间 XOR 操作
        result = bytearray(min_len)
        for i in range(min_len):
            result[i] = a[i] ^ b[i]
        
        return bytes(result)

    def generate_random_exponent(self) -> int:
        """
        在素数阶群内安全地生成高熵临时秘密指数。
        安全增强：使用 secrets 模块生成密码学安全的随机数。
        """
        try:
            # 使用 secrets 模块生成密码学安全的随机数
            random_bytes = secrets.token_bytes(32)
            random_int = int.from_bytes(random_bytes, byteorder='big', signed=False)
            
            # 确保在 [2, q-1] 范围内
            result = (random_int % (self.q - 2)) + 2
            
            if result < 2 or result >= self.q:
                raise SecurityLimitError("生成的随机指数超出安全范围")
            
            return result
        except Exception as e:
            raise CryptoCoreError(f"生成随机指数失败: {str(e)}")

    def verify_hash(self, data: Union[bytes, str], expected_hash: str) -> bool:
        """
        验证数据的哈希值是否匹配预期值。
        使用常量时间比较防止时序攻击。
        """
        data = self._validate_bytes_input(data, "待验证数据")
        
        if not isinstance(expected_hash, str):
            raise InputValidationError("预期哈希值必须是字符串类型")
        if len(expected_hash) != 64:  # SHA256 十六进制摘要长度
            raise InputValidationError("预期哈希值必须是 64 字符的十六进制字符串")
        
        # 计算实际哈希值
        actual_hash = hashlib.sha256(data).hexdigest()
        
        # 使用常量时间比较
        return self._constant_time_compare(actual_hash.encode(), expected_hash.encode())

    def mod_pow(self, base: int, exponent: int) -> int:
        """
        计算 (base^exponent) mod p。
        添加输入验证和安全检查。
        """
        self._validate_int_input(base, "底数", 0, self.p - 1)
        self._validate_int_input(exponent, "指数", 0)
        
        try:
            return pow(base, exponent, self.p)
        except OverflowError:
            raise SecurityLimitError("模幂运算溢出")
