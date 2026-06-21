#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据类型模块
定义传输载荷契约和异常类型
严格遵循论文 "Two Birds with One Stone" 方案设计，并增强安全性。
"""

from .types import (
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
    DuplicateRegistrationError
)

# 从其他模块重新导出异常类以便统一访问
from ..crypto import InputValidationError, SecurityLimitError
from ..server import RateLimitError
