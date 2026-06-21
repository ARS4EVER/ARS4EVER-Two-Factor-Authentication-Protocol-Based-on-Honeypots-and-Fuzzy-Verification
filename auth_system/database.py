#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据库模块 - 提供持久化存储支持
使用 SQLite 作为后端存储
"""

import sqlite3
import os
import time
import logging
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)


class DatabaseManager:
    """数据库管理器"""
    
    def __init__(self, db_path: str = "auth_system.db"):
        self.db_path = db_path
        self._ensure_db_directory()
        self._init_database()
    
    def _ensure_db_directory(self):
        """确保数据库目录存在"""
        dir_path = os.path.dirname(self.db_path)
        if dir_path and not os.path.exists(dir_path):
            os.makedirs(dir_path)
    
    def _init_database(self):
        """初始化数据库表"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # 用户表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                h0_b_pw TEXT NOT NULL,
                n_i TEXT NOT NULL,
                a_i_fuzzy TEXT NOT NULL,
                mask_a_i TEXT NOT NULL,
                y_server TEXT NOT NULL,
                n_0 INTEGER NOT NULL,
                registered_at INTEGER NOT NULL,
                suspended INTEGER DEFAULT 0,
                failed_attempts INTEGER DEFAULT 0,
                honeyword_count INTEGER DEFAULT 0,
                failed_attempt_limit INTEGER DEFAULT 5,
                honeyword_limit INTEGER DEFAULT 3
            )
        ''')
        
        # 会话表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL,
                session_key TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                remote_ip TEXT,
                user_agent TEXT
            )
        ''')
        
        # 审计日志表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                ip_address TEXT,
                details TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
        logger.info(f"数据库初始化完成: {self.db_path}")
    
    def add_user(self, username: str, h0_b_pw: str, n_i: str, a_i_fuzzy: str, 
                 mask_a_i: str, y_server: str, n_0: int) -> bool:
        """添加新用户"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO users (username, h0_b_pw, n_i, a_i_fuzzy, mask_a_i, 
                                  y_server, n_0, registered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (username, h0_b_pw, n_i, a_i_fuzzy, mask_a_i, y_server, n_0, int(time.time())))
            conn.commit()
            conn.close()
            
            self._log_event("USER_REGISTERED", username, details={"username": username})
            logger.info(f"用户 {username} 已添加到数据库")
            return True
        except sqlite3.IntegrityError:
            logger.error(f"用户 {username} 已存在")
            return False
        except Exception as e:
            logger.error(f"添加用户失败: {str(e)}")
            return False
    
    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        """获取用户信息"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM users WHERE username = ?
            ''', (username,))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                columns = ['id', 'username', 'h0_b_pw', 'n_i', 'a_i_fuzzy', 
                           'mask_a_i', 'y_server', 'n_0', 'registered_at', 
                           'suspended', 'failed_attempts', 'honeyword_count',
                           'failed_attempt_limit', 'honeyword_limit']
                return dict(zip(columns, row))
            return None
        except Exception as e:
            logger.error(f"获取用户失败: {str(e)}")
            return None
    
    def update_user(self, username: str, **kwargs) -> bool:
        """更新用户信息"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            set_clause = ", ".join([f"{k} = ?" for k in kwargs.keys()])
            values = list(kwargs.values()) + [username]
            
            cursor.execute(f'UPDATE users SET {set_clause} WHERE username = ?', values)
            conn.commit()
            conn.close()
            
            logger.info(f"用户 {username} 信息已更新")
            return True
        except Exception as e:
            logger.error(f"更新用户失败: {str(e)}")
            return False
    
    def delete_user(self, username: str) -> bool:
        """删除用户"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('DELETE FROM users WHERE username = ?', (username,))
            conn.commit()
            conn.close()
            
            self._log_event("USER_DELETED", username, details={"username": username})
            logger.info(f"用户 {username} 已删除")
            return True
        except Exception as e:
            logger.error(f"删除用户失败: {str(e)}")
            return False
    
    def add_session(self, session_id: str, username: str, session_key: str, 
                    expires_at: int, remote_ip: str = None, user_agent: str = None) -> bool:
        """添加会话"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO sessions (session_id, username, session_key, 
                                     created_at, expires_at, remote_ip, user_agent)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (session_id, username, session_key, int(time.time()), expires_at, remote_ip, user_agent))
            conn.commit()
            conn.close()
            
            self._log_event("SESSION_CREATED", username, remote_ip, 
                          details={"session_id": session_id[:16]})
            logger.info(f"会话 {session_id[:16]} 已创建")
            return True
        except Exception as e:
            logger.error(f"添加会话失败: {str(e)}")
            return False
    
    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话信息"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM sessions WHERE session_id = ? AND expires_at > ?
            ''', (session_id, int(time.time())))
            row = cursor.fetchone()
            conn.close()
            
            if row:
                columns = ['id', 'session_id', 'username', 'session_key', 
                           'created_at', 'expires_at', 'remote_ip', 'user_agent']
                return dict(zip(columns, row))
            return None
        except Exception as e:
            logger.error(f"获取会话失败: {str(e)}")
            return None
    
    def remove_session(self, session_id: str) -> bool:
        """删除会话"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('DELETE FROM sessions WHERE session_id = ?', (session_id,))
            conn.commit()
            conn.close()
            logger.info(f"会话 {session_id[:16]} 已删除")
            return True
        except Exception as e:
            logger.error(f"删除会话失败: {str(e)}")
            return False
    
    def cleanup_expired_sessions(self) -> int:
        """清理过期会话"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('DELETE FROM sessions WHERE expires_at <= ?', (int(time.time()),))
            count = cursor.rowcount
            conn.commit()
            conn.close()
            
            if count > 0:
                logger.info(f"清理了 {count} 个过期会话")
            return count
        except Exception as e:
            logger.error(f"清理过期会话失败: {str(e)}")
            return 0
    
    def _log_event(self, event_type: str, username: str = None, ip_address: str = None, details: dict = None):
        """记录审计日志"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO audit_logs (timestamp, event_type, username, ip_address, details)
                VALUES (?, ?, ?, ?, ?)
            ''', (int(time.time()), event_type, username, ip_address, str(details) if details else None))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"记录审计日志失败: {str(e)}")
    
    def get_recent_logs(self, limit: int = 100) -> list:
        """获取最近的审计日志"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?
            ''', (limit,))
            rows = cursor.fetchall()
            conn.close()
            
            columns = ['id', 'timestamp', 'event_type', 'username', 'ip_address', 'details']
            return [dict(zip(columns, row)) for row in rows]
        except Exception as e:
            logger.error(f"获取审计日志失败: {str(e)}")
            return []
    
    def get_user_count(self) -> int:
        """获取用户数量"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM users')
            result = cursor.fetchone()
            conn.close()
            return result[0] if result else 0
        except Exception as e:
            logger.error(f"获取用户数量失败: {str(e)}")
            return 0
    
    def get_suspended_users(self) -> list:
        """获取已暂停的用户列表"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('SELECT username FROM users WHERE suspended = 1')
            rows = cursor.fetchall()
            conn.close()
            return [row[0] for row in rows]
        except Exception as e:
            logger.error(f"获取暂停用户列表失败: {str(e)}")
            return []


# 创建全局数据库实例
db_manager = DatabaseManager()
