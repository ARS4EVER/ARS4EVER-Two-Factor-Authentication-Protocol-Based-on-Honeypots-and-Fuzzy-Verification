#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
双因子认证系统主模块
基于论文 "Two Birds with One Stone" 方案设计
结合模糊验证器和蜜罐密码机制实现安全身份认证

安全特性：
- 模糊验证器：本地 typo 容错检测
- 蜜罐密码：智能卡丢失后的攻击检测
- 双向认证：客户端与服务端相互认证
- 前向保密：会话密钥独立于长期密钥
- 状态管理：卡片激活、锁定、停用
- 防篡改检测：保护智能卡参数完整性
- 速率限制：防止暴力攻击
- 会话管理：超时清理和防重放
"""

from .crypto import CryptoCore
from .smartcard import SmartCard
from .server import AuthenticationServer
from .database import DatabaseManager, db_manager
from .communication import (
    IChannel,
    InMemoryChannel,
    TCPSocketChannel,
    AuthenticationProtocol,
    ChannelFactory,
    NetworkMessage,
    MessageType,
)
from .data import (
    RegistrationPayload,
    LoginRequestPacket,
    ServerChallengeResponse,
    ClientConfirmationPayload,
    UserDatabaseRow,
    ActiveSessionState,
    AuthenticationError,
    TypoValidationError,
    CardSuspendedError,
    ServerSideCheckError,
    UserNotFoundError,
    DuplicateRegistrationError,
    RateLimitError,
    InputValidationError,
    SecurityLimitError
)

__all__ = [
    # 核心组件
    'CryptoCore',
    'SmartCard',
    'AuthenticationServer',
    # 数据库模块
    'DatabaseManager',
    'db_manager',
    # 通信模块
    'IChannel',
    'InMemoryChannel',
    'TCPSocketChannel',
    'AuthenticationProtocol',
    'ChannelFactory',
    'NetworkMessage',
    'MessageType',
    # 数据类型
    'RegistrationPayload',
    'LoginRequestPacket',
    'ServerChallengeResponse',
    'ClientConfirmationPayload',
    'UserDatabaseRow',
    'ActiveSessionState',
    # 异常类型
    'AuthenticationError',
    'TypoValidationError',
    'CardSuspendedError',
    'ServerSideCheckError',
    'UserNotFoundError',
    'DuplicateRegistrationError',
    'RateLimitError',
    'InputValidationError',
    'SecurityLimitError'
]
