#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
认证客户端程序 - 使用 TCP Socket 进行网络通信
严格遵循论文 "Two Birds with One Stone" 方案设计

功能:
- 连接认证服务器
- 用户注册（创建智能卡）
- 用户登录（4阶段认证协议）

用法:
    python client_main.py [host] [port]
    
默认: localhost:8888
"""

import sys
import time
import logging
from typing import Optional

from auth_system import (
    CryptoCore,
    SmartCard,
    ChannelFactory,
    AuthenticationProtocol,
    AuthenticationError,
)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)


class AuthClient:
    """认证客户端类"""
    
    def __init__(self, host: str = "localhost", port: int = 8888):
        self.host = host
        self.port = port
        self.crypto = CryptoCore()
        self.channel = None
        self.protocol: Optional[AuthenticationProtocol] = None
        self.current_card: Optional[SmartCard] = None
        self.current_username: Optional[str] = None
        self.session_key: Optional[bytes] = None
        self._connected = False
    
    def connect(self) -> bool:
        """连接到服务器"""
        logger.info("="*60)
        logger.info("  一石二鸟身份认证客户端")
        logger.info("="*60)
        
        try:
            self.channel = ChannelFactory.create_tcp_client_channel(self.host, self.port)
            if not self.channel.is_connected():
                logger.error("连接服务器失败")
                return False
            
            self.protocol = AuthenticationProtocol(self.channel, self.crypto)
            self._connected = True
            logger.info(f"已成功连接到服务器 {self.host}:{self.port}")
            return True
        except Exception as e:
            logger.error(f"连接失败: {str(e)}")
            return False
    
    def register(self, username: str, password: str, entropy: str) -> Optional[SmartCard]:
        """注册新用户"""
        if not self._connected:
            logger.error("请先连接服务器")
            return None
        
        try:
            logger.info(f"开始注册用户: {username}")
            
            # 计算 h0(b || pw)
            h0_b_pw = self.crypto.H0_to_int(entropy.encode() + password.encode())
            
            # 生成注册请求
            registration_packet = self.protocol.create_registration_request(
                username, h0_b_pw, int(time.time())
            )
            
            # 发送注册请求
            self.protocol.send_registration_request(registration_packet)
            
            # 等待服务器响应
            response = self.protocol.receive_registration_response()
            if not response:
                logger.error("注册失败：未收到服务器响应")
                return None
            
            # 创建智能卡
            card = SmartCard(
                cid_i=username,
                n_i=response['n_i'],
                a_i_fuzzy=response['a_i_fuzzy'],
                mask_a_i=response['mask_a_i'],
                y_server=response['y_server'],
                n_0=response['n_0'],
                m_0=response['m_0']
            )
            
            # 激活智能卡
            card.activate_card(entropy)
            
            self.current_card = card
            self.current_username = username
            
            logger.info(f"用户 {username} 注册成功，智能卡已激活")
            return card
            
        except Exception as e:
            logger.error(f"注册失败: {str(e)}")
            return None
    
    def login(self, username: str, password: str) -> Optional[bytes]:
        """执行登录认证"""
        if not self._connected:
            logger.error("请先连接服务器")
            return None
        
        if not self.current_card:
            logger.error("请先注册用户或导入智能卡")
            return None
        
        try:
            logger.info(f"用户 {username} 开始登录...")
            
            # ===== Phase 1: 发送登录请求 =====
            login_packet, u_client = self.current_card.generate_login_request(username, password)
            logger.info("[Phase 1] 发送登录请求")
            self.protocol.send_login_request(login_packet)
            
            # ===== Phase 2: 接收服务器挑战 =====
            logger.info("[Phase 2] 等待服务器挑战...")
            challenge = self.protocol.receive_challenge()
            if not challenge:
                logger.error("接收挑战超时")
                return None
            
            logger.info("[Phase 2] 收到服务器挑战")
            
            # ===== Phase 3: 发送确认 =====
            confirmation, client_session_key = self.current_card.process_challenge(
                challenge, u_client, username, password
            )
            logger.info("[Phase 3] 发送客户端确认")
            self.protocol.send_confirmation(confirmation)
            
            # ===== Phase 4: 接收验证结果 =====
            logger.info("[Phase 4] 等待验证结果...")
            result = self.protocol.receive_verification_result()
            if not result:
                logger.error("接收验证结果超时")
                return None
            
            if not result['success']:
                logger.error(f"认证失败: {result.get('message', '未知错误')}")
                return None
            
            server_session_key_hex = result['session_key']
            server_session_key = bytes.fromhex(server_session_key_hex)
            
            # 验证会话密钥一致性
            key_match = client_session_key == server_session_key
            
            self.session_key = client_session_key
            
            logger.info(f"登录成功！会话密钥一致: {key_match}")
            logger.info(f"会话密钥: {server_session_key.hex()[:16]}...")
            
            return client_session_key
            
        except AuthenticationError as e:
            logger.error(f"认证失败: {str(e)}")
            return None
        except Exception as e:
            logger.error(f"登录失败: {str(e)}")
            return None
    
    def disconnect(self):
        """断开连接"""
        if self.channel:
            self.channel.close()
            self._connected = False
            logger.info("已断开与服务器的连接")
    
    def is_connected(self) -> bool:
        """检查连接状态"""
        return self._connected


def main():
    """主函数"""
    host = "localhost"
    port = 8888
    
    if len(sys.argv) > 1:
        host = sys.argv[1]
    if len(sys.argv) > 2:
        try:
            port = int(sys.argv[2])
        except ValueError:
            print(f"无效的端口号: {sys.argv[2]}")
            print("用法: python client_main.py [host] [port]")
            sys.exit(1)
    
    client = AuthClient(host, port)
    
    # 连接服务器
    if not client.connect():
        sys.exit(1)
    
    try:
        # 显示菜单
        while True:
            print("\n" + "="*50)
            print("          身份认证客户端")
            print("="*50)
            print("1. 用户注册")
            print("2. 用户登录")
            print("3. 退出")
            print("="*50)
            
            choice = input("请选择操作 (1-3): ")
            
            if choice == "1":
                username = input("请输入用户名: ").strip()
                password = input("请输入密码: ")
                password_confirm = input("请确认密码: ")
                
                if password != password_confirm:
                    print("错误: 两次输入的密码不一致")
                    continue
                
                entropy = input("请输入高熵熵值(至少32字符): ")
                if len(entropy) < 32:
                    print("错误: 熵值长度至少32字符")
                    continue
                
                card = client.register(username, password, entropy)
                if card:
                    print(f"注册成功！智能卡已创建")
                
            elif choice == "2":
                if not client.current_card:
                    print("请先注册用户")
                    continue
                
                username = input("请输入用户名: ").strip()
                password = input("请输入密码: ")
                
                session_key = client.login(username, password)
                if session_key:
                    print(f"登录成功！会话密钥: {session_key.hex()[:32]}...")
                
            elif choice == "3":
                print("退出客户端...")
                break
                
            else:
                print("无效选项，请重新选择")
                
    except KeyboardInterrupt:
        print("\n用户中断")
    finally:
        client.disconnect()


if __name__ == '__main__':
    main()
