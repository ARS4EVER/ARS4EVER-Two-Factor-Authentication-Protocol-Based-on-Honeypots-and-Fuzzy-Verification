
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
智能卡工具模块
提供智能卡的序列化、导出、导入和本地存储功能
"""

import json
import logging
import os
import pickle
from typing import Dict, Optional, Any
from dataclasses import dataclass, asdict
from datetime import datetime

from .card import SmartCard
from ..crypto import CryptoCore

logger = logging.getLogger("TwoBirdsOneStone_2FA.card_utils")


class SmartCardStorageError(Exception):
    """智能卡存储异常基类"""
    pass


@dataclass
class ExportedSmartCard:
    """
    可导出的智能卡数据结构（不含私有密钥）
    包含所有必要信息，可以安全传输和存储
    """
    n_i: int
    a_i_fuzzy: int
    mask_a_i: int
    y_server: int
    n_0: int
    created_at: str
    card_version: str = "1.0"
    
    @classmethod
    def from_card(cls, card: SmartCard) -> 'ExportedSmartCard':
        """从智能卡实例创建导出对象"""
        return cls(
            n_i=card._n_i,
            a_i_fuzzy=card._a_i_fuzzy,
            mask_a_i=card._mask_a_i,
            y_server=card._y_server,
            n_0=card._n_0,
            created_at=datetime.now().isoformat()
        )
    
    def to_dict(self) -> Dict:
        """转换为字典"""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'ExportedSmartCard':
        """从字典创建"""
        return cls(**data)


class SmartCardStorage:
    """
    智能卡本地存储管理器
    用于在文件系统中安全存储和加载智能卡
    """
    
    def __init__(self, storage_dir: str = "smartcards"):
        self.storage_dir = storage_dir
        self._ensure_storage_dir()
    
    def _ensure_storage_dir(self):
        """确保存储目录存在"""
        if not os.path.exists(self.storage_dir):
            os.makedirs(self.storage_dir)
            logger.info(f"创建智能卡存储目录: {self.storage_dir}")
    
    def _get_card_path(self, card_id: str) -> str:
        """获取智能卡文件路径"""
        safe_id = "".join(c if c.isalnum() else "_" for c in card_id)
        return os.path.join(self.storage_dir, f"{safe_id}.dat")
    
    def save_card(self, card: SmartCard, card_id: str, b_secret: str) -> str:
        """
        保存智能卡到文件
        
        Args:
            card: 智能卡实例
            card_id: 智能卡标识符
            b_secret: 高熵密钥 b（用于激活）
            
        Returns:
            保存的文件路径
        """
        try:
            exported = ExportedSmartCard.from_card(card)
            save_data = {
                "exported": exported.to_dict(),
                "b_secret": b_secret,
                "saved_at": datetime.now().isoformat()
            }
            
            card_path = self._get_card_path(card_id)
            
            # 使用简单序列化（生产环境应考虑加密存储）
            with open(card_path, 'wb') as f:
                pickle.dump(save_data, f)
            
            logger.info(f"智能卡已保存: {card_path}")
            return card_path
        except Exception as e:
            logger.error(f"保存智能卡失败: {str(e)}")
            raise SmartCardStorageError(f"无法保存智能卡: {str(e)}")
    
    def load_card(self, card_id: str, crypto_core: CryptoCore) -> tuple[SmartCard, str]:
        """
        从文件加载智能卡
        
        Args:
            card_id: 智能卡标识符
            crypto_core: 密码学核心
            
        Returns:
            (智能卡实例, 高熵密钥 b)
        """
        try:
            card_path = self._get_card_path(card_id)
            if not os.path.exists(card_path):
                raise SmartCardStorageError(f"智能卡不存在: {card_id}")
            
            with open(card_path, 'rb') as f:
                save_data = pickle.load(f)
            
            exported = ExportedSmartCard.from_dict(save_data["exported"])
            b_secret = save_data["b_secret"]
            
            # 重建智能卡
            card = SmartCard(
                n_i=exported.n_i,
                a_i_fuzzy=exported.a_i_fuzzy,
                mask_a_i=exported.mask_a_i,
                y_server=exported.y_server,
                n_0=exported.n_0,
                crypto_engine=crypto_core
            )
            card.activate_card(b_secret)
            
            logger.info(f"智能卡已加载: {card_id}")
            return card, b_secret
        except Exception as e:
            logger.error(f"加载智能卡失败: {str(e)}")
            raise SmartCardStorageError(f"无法加载智能卡: {str(e)}")
    
    def export_card_to_json(self, card: SmartCard, b_secret: str) -> str:
        """导出智能卡为 JSON 字符串"""
        exported = ExportedSmartCard.from_card(card)
        export_data = {
            "exported": exported.to_dict(),
            "b_secret": b_secret
        }
        return json.dumps(export_data, ensure_ascii=False, indent=2)
    
    def import_card_from_json(self, json_data: str, crypto_core: CryptoCore) -> tuple[SmartCard, str]:
        """从 JSON 字符串导入智能卡"""
        data = json.loads(json_data)
        exported = ExportedSmartCard.from_dict(data["exported"])
        b_secret = data["b_secret"]
        
        card = SmartCard(
            n_i=exported.n_i,
            a_i_fuzzy=exported.a_i_fuzzy,
            mask_a_i=exported.mask_a_i,
            y_server=exported.y_server,
            n_0=exported.n_0,
            crypto_engine=crypto_core
        )
        card.activate_card(b_secret)
        return card, b_secret
    
    def list_cards(self) -> list[str]:
        """列出所有存储的智能卡"""
        cards = []
        if os.path.exists(self.storage_dir):
            for filename in os.listdir(self.storage_dir):
                if filename.endswith(".dat"):
                    cards.append(filename[:-4])
        return cards
    
    def delete_card(self, card_id: str) -> bool:
        """删除智能卡"""
        card_path = self._get_card_path(card_id)
        if os.path.exists(card_path):
            os.remove(card_path)
            logger.info(f"智能卡已删除: {card_id}")
            return True
        return False


class ClientHelper:
    """
    客户端辅助工具类
    简化客户端登录流程
    """
    
    def __init__(self, crypto_core: CryptoCore, card_storage: SmartCardStorage):
        self.crypto = crypto_core
        self.card_storage = card_storage
    
    def login(
        self,
        card_id: str,
        user_id: str,
        password: str,
        channel
    ) -> Optional[bytes]:
        """
        完整的登录流程
        
        Args:
            card_id: 智能卡标识符
            user_id: 用户 ID
            password: 用户密码
            channel: 网络通道
            
        Returns:
            会话密钥，如果登录失败则返回 None
        """
        try:
            # 1. 加载智能卡
            card, _ = self.card_storage.load_card(card_id, self.crypto)
            
            # 2. 本地检查密码
            if not card.verify_local_typos(user_id, password):
                logger.warning(f"本地密码校验失败: {user_id}")
                return None
            
            # 3. 生成登录请求
            login_packet, u_client = card.generate_login_request(user_id, password)
            channel.transmit_login_request(login_packet)
            
            # 4. 获取服务器挑战
            challenge_res = channel._server.process_login(login_packet)
            channel.transmit_challenge(challenge_res)
            
            # 5. 处理挑战并确认
            confirm_packet, session_key = card.process_challenge(
                challenge_res, u_client, user_id, password
            )
            
            # 6. 最终验证
            final_key = channel._server.finalize_verification(confirm_packet)
            
            if session_key == final_key:
                logger.info(f"登录成功: {user_id}")
                return session_key
            else:
                logger.error("会话密钥不匹配")
                return None
                
        except Exception as e:
            logger.error(f"登录过程出错: {str(e)}")
            return None

