
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
配置管理模块
提供环境变量、配置文件和默认配置支持
"""

import os
import json
import logging
from typing import Dict, Any, Optional
from dataclasses import dataclass, field, asdict

logger = logging.getLogger("TwoBirdsOneStone_2FA.config")


class ConfigError(Exception):
    """配置异常基类"""
    pass


@dataclass
class DatabaseConfig:
    """数据库配置"""
    path: str = "auth_system.db"
    backup_dir: str = "backups"
    auto_backup_enabled: bool = True


@dataclass
class SecurityConfig:
    """安全配置"""
    n0: int = 256  # 模糊验证器等价类数量
    m0: int = 10  # 蜜罐阈值
    session_timeout: int = 300  # 会话超时（秒）
    max_sessions: int = 100  # 最大并发会话数
    rate_limit_enabled: bool = True
    max_login_attempts_per_minute: int = 10


@dataclass
class APIConfig:
    """API 配置"""
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False
    cors_enabled: bool = True
    cors_origins: list = field(default_factory=lambda: ["*"])


@dataclass
class LoggingConfig:
    """日志配置"""
    level: str = "INFO"
    file_path: Optional[str] = None
    max_file_size: int = 10 * 1024 * 1024  # 10MB
    backup_count: int = 5


@dataclass
class AppConfig:
    """应用主配置"""
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    api: APIConfig = field(default_factory=APIConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)


class ConfigManager:
    """
    配置管理器
    支持从环境变量、JSON配置文件加载配置
    """
    
    def __init__(self, config_file: Optional[str] = None):
        self.config = AppConfig()
        self.config_file = config_file or os.environ.get("AUTH_CONFIG_FILE")
        
        # 加载配置
        if self.config_file and os.path.exists(self.config_file):
            self._load_from_file(self.config_file)
        self._load_from_env()
        logger.info("配置管理器初始化完成")
    
    def _load_from_file(self, file_path: str):
        """从 JSON 文件加载配置"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            if 'database' in data:
                db_config = data['database']
                for key, value in db_config.items():
                    if hasattr(self.config.database, key):
                        setattr(self.config.database, key, value)
            
            if 'security' in data:
                sec_config = data['security']
                for key, value in sec_config.items():
                    if hasattr(self.config.security, key):
                        setattr(self.config.security, key, value)
            
            if 'api' in data:
                api_config = data['api']
                for key, value in api_config.items():
                    if hasattr(self.config.api, key):
                        setattr(self.config.api, key, value)
            
            if 'logging' in data:
                log_config = data['logging']
                for key, value in log_config.items():
                    if hasattr(self.config.logging, key):
                        setattr(self.config.logging, key, value)
            
            logger.info(f"配置已从文件加载: {file_path}")
        except Exception as e:
            logger.error(f"加载配置文件失败: {e}")
            raise ConfigError(f"无法加载配置文件 {file_path}: {e}")
    
    def _load_from_env(self):
        """从环境变量加载配置"""
        # 数据库配置
        if os.environ.get("AUTH_DB_PATH"):
            self.config.database.path = os.environ["AUTH_DB_PATH"]
        if os.environ.get("AUTH_DB_BACKUP_DIR"):
            self.config.database.backup_dir = os.environ["AUTH_DB_BACKUP_DIR"]
        if os.environ.get("AUTH_AUTO_BACKUP"):
            self.config.database.auto_backup_enabled = os.environ["AUTH_AUTO_BACKUP"].lower() in ("true", "1", "yes")
        
        # 安全配置
        if os.environ.get("AUTH_N0"):
            self.config.security.n0 = int(os.environ["AUTH_N0"])
        if os.environ.get("AUTH_M0"):
            self.config.security.m0 = int(os.environ["AUTH_M0"])
        if os.environ.get("AUTH_SESSION_TIMEOUT"):
            self.config.security.session_timeout = int(os.environ["AUTH_SESSION_TIMEOUT"])
        if os.environ.get("AUTH_MAX_SESSIONS"):
            self.config.security.max_sessions = int(os.environ["AUTH_MAX_SESSIONS"])
        
        # API 配置
        if os.environ.get("AUTH_API_HOST"):
            self.config.api.host = os.environ["AUTH_API_HOST"]
        if os.environ.get("AUTH_API_PORT"):
            self.config.api.port = int(os.environ["AUTH_API_PORT"])
        if os.environ.get("AUTH_DEBUG"):
            self.config.api.debug = os.environ["AUTH_DEBUG"].lower() in ("true", "1", "yes")
        
        # 日志配置
        if os.environ.get("AUTH_LOG_LEVEL"):
            self.config.logging.level = os.environ["AUTH_LOG_LEVEL"]
        if os.environ.get("AUTH_LOG_FILE"):
            self.config.logging.file_path = os.environ["AUTH_LOG_FILE"]
    
    def get_config(self) -> AppConfig:
        """获取配置对象"""
        return self.config
    
    def save_config(self, file_path: Optional[str] = None):
        """保存配置到文件"""
        save_path = file_path or self.config_file
        if not save_path:
            raise ConfigError("未指定配置文件路径")
        
        config_dict = {
            'database': asdict(self.config.database),
            'security': asdict(self.config.security),
            'api': asdict(self.config.api),
            'logging': asdict(self.config.logging)
        }
        
        try:
            with open(save_path, 'w', encoding='utf-8') as f:
                json.dump(config_dict, f, ensure_ascii=False, indent=2)
            logger.info(f"配置已保存到: {save_path}")
        except Exception as e:
            logger.error(f"保存配置失败: {e}")
            raise ConfigError(f"无法保存配置到 {save_path}: {e}")
    
    def validate_config(self) -> bool:
        """验证配置有效性"""
        errors = []
        
        if self.config.security.n0 < 16:
            errors.append("n0 (等价类数量) 至少应为 16")
        if self.config.security.m0 < 3:
            errors.append("m0 (蜜罐阈值) 至少应为 3")
        if self.config.security.session_timeout < 60:
            errors.append("session_timeout 至少应为 60 秒")
        if self.config.security.max_sessions < 1:
            errors.append("max_sessions 至少应为 1")
        if self.config.api.port < 1 or self.config.api.port > 65535:
            errors.append("API 端口必须在 1-65535 范围内")
        
        if errors:
            for error in errors:
                logger.error(f"配置验证失败: {error}")
            return False
        
        logger.debug("配置验证通过")
        return True

