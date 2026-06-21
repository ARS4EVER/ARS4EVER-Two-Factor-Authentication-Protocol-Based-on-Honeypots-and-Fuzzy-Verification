#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
认证服务器端程序 - 使用 TCP Socket 进行网络通信
严格遵循论文 "Two Birds with One Stone" 方案设计

功能:
- 监听客户端连接
- 处理用户注册
- 处理认证请求（4阶段协议）

用法:
    python server_main.py [port]
    
默认端口: 8888
"""

import sys
import time
import logging
import signal
from typing import Optional

from auth_system import (
    CryptoCore,
    AuthenticationServer,
    ChannelFactory,
    AuthenticationProtocol,
    ServerSideCheckError,
    CardSuspendedError,
    RateLimitError,
)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)


class AuthServer:
    """认证服务器类"""
    
    def __init__(self, port: int = 8888):
        self.port = port
        self.crypto = CryptoCore()
        self.server = AuthenticationServer(self.crypto, n_0=256, m_0=10)
        self.tcp_channel = None
        self.running = False
        
        # 注册信号处理器
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        """处理终止信号"""
        logger.info("收到终止信号，正在关闭服务器...")
        self.stop()
        sys.exit(0)
    
    def start(self):
        """启动服务器"""
        logger.info("="*60)
        logger.info("  一石二鸟身份认证服务器")
        logger.info("  基于 TCP Socket 网络通信")
        logger.info("="*60)
        
        # 创建 TCP 服务器通道
        self.tcp_channel = ChannelFactory.create_tcp_server_channel("0.0.0.0", self.port)
        if not self.tcp_channel._socket:
            logger.error("服务器启动失败：无法绑定端口")
            return False
        
        self.running = True
        logger.info(f"服务器正在监听端口 {self.port} ...")
        logger.info("等待客户端连接...")
        
        while self.running:
            try:
                # 接受客户端连接
                client_channel = self.tcp_channel.accept()
                if client_channel:
                    # 在新线程中处理客户端
                    import threading
                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_channel,),
                        daemon=True
                    )
                    thread.start()
                    
            except Exception as e:
                if self.running:
                    logger.error(f"接受连接时出错: {str(e)}")
        
        return True
    
    def _handle_client(self, client_channel):
        """处理客户端连接"""
        client_addr = client_channel.name
        logger.info(f"[{client_addr}] 新客户端连接")
        
        try:
            # 创建服务器端协议实例
            protocol = AuthenticationProtocol(client_channel, self.crypto)
            
            while client_channel.is_connected():
                # ===== Phase 1: 接收登录请求 =====
                logger.info(f"[{client_addr}] 等待登录请求...")
                result = protocol.server_receive_login_request()
                if not result:
                    logger.warning(f"[{client_addr}] 接收登录请求超时或失败")
                    break
                
                login_packet, session_id = result
                logger.info(f"[{client_addr}] 收到登录请求 - 用户: {login_packet.cid_i}")
                
                # 服务器处理登录
                try:
                    challenge = self.server.process_login(login_packet)
                except CardSuspendedError as e:
                    logger.warning(f"[{client_addr}] 账户已暂停 - {str(e)}")
                    protocol.send_error("账户已暂停")
                    break
                except RateLimitError as e:
                    logger.warning(f"[{client_addr}] 登录受限 - {str(e)}")
                    protocol.send_error("登录尝试过于频繁")
                    break
                except ServerSideCheckError as e:
                    logger.warning(f"[{client_addr}] 服务端验证失败 - {str(e)}")
                    protocol.send_error(str(e))
                    break
                
                # ===== Phase 2: 发送挑战 =====
                protocol.server_send_challenge(challenge)
                logger.info(f"[{client_addr}] 服务端挑战已发送")
                
                # ===== Phase 3: 接收确认 =====
                logger.info(f"[{client_addr}] 等待客户端确认...")
                confirmation = protocol.server_receive_confirmation()
                if not confirmation:
                    logger.warning(f"[{client_addr}] 接收确认超时或失败")
                    break
                
                logger.info(f"[{client_addr}] 收到客户端确认")
                
                # ===== Phase 4: 最终验证 =====
                session_key = self.server.finalize_verification(confirmation)
                
                # 发送验证结果
                protocol.server_send_verification_result(True, session_key)
                
                logger.info(f"[{client_addr}] 认证成功！会话密钥: {session_key.hex()[:16]}...")
                logger.info(f"[{client_addr}] 客户端断开连接")
                break
                
        except Exception as e:
            logger.error(f"[{client_addr}] 处理客户端时出错: {str(e)}")
        finally:
            client_channel.close()
            logger.info(f"[{client_addr}] 连接已关闭")
    
    def stop(self):
        """停止服务器"""
        self.running = False
        if self.tcp_channel:
            self.tcp_channel.close()
        logger.info("服务器已停止")


def main():
    """主函数"""
    port = 8888
    if len(sys.argv) > 1:
        try:
            port = int(sys.argv[1])
        except ValueError:
            print(f"无效的端口号: {sys.argv[1]}")
            print("用法: python server_main.py [port]")
            sys.exit(1)
    
    server = AuthServer(port)
    server.start()


if __name__ == '__main__':
    main()
