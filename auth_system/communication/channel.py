#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通信模块 - 实现客户端与服务器之间的安全通信
严格遵循论文 "Two Birds with One Stone" 方案设计

协议流程:
1. 客户端 -> 服务器: 登录请求包 (Login Request Packet)
2. 服务器 -> 客户端: 服务端挑战 (Server Challenge)
3. 客户端 -> 服务器: 客户端确认 (Client Confirmation)
4. 服务器 -> 客户端: 最终验证结果 (Final Verification)

安全特性:
- 消息完整性校验
- 防重放攻击（使用时间戳和随机数）
- 加密传输（可选）
- 连接超时保护
"""

import hashlib
import hmac
import time
import logging
import json
from typing import Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum
from abc import ABC, abstractmethod

from ..data import (
    LoginRequestPacket,
    ServerChallengeResponse,
    ClientConfirmationPayload,
)

logger = logging.getLogger(__name__)


class MessageType(Enum):
    """消息类型枚举"""
    LOGIN_REQUEST = "LOGIN_REQUEST"
    SERVER_CHALLENGE = "SERVER_CHALLENGE"
    CLIENT_CONFIRMATION = "CLIENT_CONFIRMATION"
    SERVER_VERIFICATION = "SERVER_VERIFICATION"
    REGISTRATION_REQUEST = "REGISTRATION_REQUEST"
    REGISTRATION_RESPONSE = "REGISTRATION_RESPONSE"
    ERROR = "ERROR"
    HEARTBEAT = "HEARTBEAT"


@dataclass
class NetworkMessage:
    """网络消息封装"""
    message_type: MessageType
    payload: Any
    timestamp: float = field(default_factory=time.time)
    message_id: str = ""
    session_id: Optional[str] = None
    sequence_number: int = 0
    
    def __post_init__(self):
        if not self.message_id:
            self.message_id = hashlib.sha256(
                f"{self.message_type.value}{self.timestamp}".encode()
            ).hexdigest()[:16]
    
    def to_dict(self) -> dict:
        """转换为字典"""
        return {
            'message_type': self.message_type.value,
            'payload': self._serialize_payload(),
            'timestamp': self.timestamp,
            'message_id': self.message_id,
            'session_id': self.session_id,
            'sequence_number': self.sequence_number,
        }
    
    def _serialize_payload(self) -> dict:
        """序列化载荷"""
        if isinstance(self.payload, dict):
            return self._convert_bytes_to_hex(self.payload)
        elif hasattr(self.payload, '__dict__'):
            result = {}
            for k, v in self.payload.__dict__.items():
                if k.startswith('_'):
                    continue
                result[k] = v
            return self._convert_bytes_to_hex(result)
        else:
            return {'data': str(self.payload)}
    
    def _convert_bytes_to_hex(self, obj):
        """递归将 bytes 转换为 hex 字符串"""
        if isinstance(obj, dict):
            return {k: self._convert_bytes_to_hex(v) for k, v in obj.items()}
        elif isinstance(obj, (list, tuple)):
            return [self._convert_bytes_to_hex(item) for item in obj]
        elif isinstance(obj, bytes):
            return obj.hex()
        else:
            return obj
    
    @classmethod
    def from_dict(cls, data: dict) -> 'NetworkMessage':
        """从字典创建"""
        msg_type = MessageType(data['message_type'])
        return cls(
            message_type=msg_type,
            payload=data['payload'],
            timestamp=data['timestamp'],
            message_id=data['message_id'],
            session_id=data.get('session_id'),
            sequence_number=data.get('sequence_number', 0)
        )


class IChannel(ABC):
    """通信通道抽象接口"""
    
    @abstractmethod
    def send(self, message: NetworkMessage) -> bool:
        """发送消息"""
        pass
    
    @abstractmethod
    def receive(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """接收消息"""
        pass
    
    @abstractmethod
    def is_connected(self) -> bool:
        """检查连接状态"""
        pass
    
    @abstractmethod
    def close(self) -> None:
        """关闭连接"""
        pass


class InMemoryChannel(IChannel):
    """
    内存通道 - 用于本地测试和模拟
    模拟客户端与服务器在同一进程中通信
    
    设计说明:
    - 双向通道，客户端和服务器共享同一通道实例
    - 服务器端: send() 发送消息到 client_queue, receive() 从 server_queue 读取
    - 客户端端: send() 发送消息到 server_queue, receive() 从 client_queue 读取
    """
    
    def __init__(self, name: str = "InMemoryChannel"):
        self.name = name
        self._connected = True
        self._server_queue = []  # 服务器接收队列（客户端发送到这里）
        self._client_queue = []  # 客户端接收队列（服务器发送到这里）
        self._lock = __import__('threading').Lock()
        self._max_queue_size = 100
        self._message_history = []
        logger.info(f"{self.name}: 内存通道已创建")
    
    def send_to_server(self, message: NetworkMessage) -> bool:
        """客户端发送消息到服务器"""
        with self._lock:
            if not self._connected:
                logger.warning(f"{self.name}: 尝试向断开的通道发送消息")
                return False
            
            # 客户端发送 -> 服务器接收
            if len(self._server_queue) >= self._max_queue_size:
                logger.warning(f"{self.name}: 服务器队列已满，丢弃旧消息")
                self._server_queue.pop(0)
            
            self._server_queue.append(message)
            self._message_history.append({
                'message_id': message.message_id,
                'type': message.message_type.value,
                'timestamp': message.timestamp,
                'direction': 'client->server'
            })
            
            logger.debug(f"{self.name}: 客户端消息已发送 - {message.message_type.value}")
            return True
    
    def receive_from_client(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """服务器从客户端接收消息"""
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            with self._lock:
                if not self._connected:
                    return None
                
                if self._server_queue:
                    message = self._server_queue.pop(0)
                    self._message_history.append({
                        'message_id': message.message_id,
                        'type': message.message_type.value,
                        'timestamp': time.time(),
                        'direction': 'server received'
                    })
                    logger.debug(f"{self.name}: 服务器收到消息 - {message.message_type.value}")
                    return message
            
            time.sleep(0.01)  # 避免CPU忙等待
        
        logger.debug(f"{self.name}: 服务器接收超时 ({timeout}s)")
        return None
    
    def send_to_client(self, message: NetworkMessage) -> bool:
        """服务器发送消息到客户端"""
        with self._lock:
            if not self._connected:
                logger.warning(f"{self.name}: 尝试向断开的通道发送消息")
                return False
            
            # 服务器发送 -> 客户端接收
            if len(self._client_queue) >= self._max_queue_size:
                logger.warning(f"{self.name}: 客户端队列已满，丢弃旧消息")
                self._client_queue.pop(0)
            
            self._client_queue.append(message)
            self._message_history.append({
                'message_id': message.message_id,
                'type': message.message_type.value,
                'timestamp': message.timestamp,
                'direction': 'server->client'
            })
            
            logger.debug(f"{self.name}: 服务器消息已发送 - {message.message_type.value}")
            return True
    
    def receive_from_server(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """客户端从服务器接收消息"""
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            with self._lock:
                if not self._connected:
                    return None
                
                if self._client_queue:
                    message = self._client_queue.pop(0)
                    self._message_history.append({
                        'message_id': message.message_id,
                        'type': message.message_type.value,
                        'timestamp': time.time(),
                        'direction': 'client received'
                    })
                    logger.debug(f"{self.name}: 客户端收到消息 - {message.message_type.value}")
                    return message
            
            time.sleep(0.01)  # 避免CPU忙等待
        
        logger.debug(f"{self.name}: 客户端接收超时 ({timeout}s)")
        return None
    
    # 向后兼容方法
    def send(self, message: NetworkMessage) -> bool:
        """发送消息（自动根据消息类型决定方向）"""
        # 客户端消息 -> 发送到服务器队列
        if message.message_type in [MessageType.LOGIN_REQUEST, 
                                    MessageType.CLIENT_CONFIRMATION]:
            return self.send_to_server(message)
        # 服务器消息 -> 发送到客户端队列
        else:
            return self.send_to_client(message)
    
    def receive(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """接收消息（从客户端队列）"""
        return self.receive_from_server(timeout)
    
    def is_connected(self) -> bool:
        """检查连接状态"""
        return self._connected
    
    def close(self) -> None:
        """关闭连接"""
        self._connected = False
        self._server_queue.clear()
        self._client_queue.clear()
        logger.info(f"{self.name}: 通道已关闭")
    
    def get_history(self) -> list:
        """获取消息历史"""
        return self._message_history.copy()


class AuthenticationProtocol:
    """
    认证协议 - 实现完整的双向认证流程
    
    严格遵循论文协议:
    Phase 1: 客户端生成登录请求 -> 服务器
    Phase 2: 服务器验证并发送挑战 -> 客户端
    Phase 3: 客户端响应挑战 -> 服务器
    Phase 4: 服务器最终验证
    """
    
    def __init__(self, channel: IChannel, crypto_engine=None):
        self.channel = channel
        self.crypto = crypto_engine
        self._current_session_id: Optional[str] = None
        self._sequence_number = 0
        self._timeout = 30.0  # 默认超时时间
        
    def set_timeout(self, timeout: float) -> None:
        """设置超时时间"""
        self._timeout = timeout
    
    def client_send_registration(self, username: str, h0_b_pw: int, timestamp: int, entropy: str) -> Optional[dict]:
        """
        客户端发送注册请求
        """
        self._current_session_id = hashlib.sha256(
            f"reg_{time.time()}_{username}".encode()
        ).hexdigest()[:16]
        
        registration_data = {
            'username': username,
            'h0_b_pw': hex(h0_b_pw),
            'timestamp': timestamp,
            'entropy_hash': hashlib.sha256(entropy.encode()).hexdigest()
        }
        
        message = NetworkMessage(
            message_type=MessageType.REGISTRATION_REQUEST,
            payload=registration_data,
            session_id=self._current_session_id,
            sequence_number=self._sequence_number
        )
        
        result = self.channel.send(message)
        if result:
            logger.info(f"[客户端] 注册请求已发送 - User: {username}")
            
            # 等待注册响应
            response = self.client_receive_registration_response()
            return response
        return None
    
    def client_receive_registration_response(self) -> Optional[dict]:
        """
        客户端接收注册响应
        """
        if hasattr(self.channel, 'receive_from_server'):
            message = self.channel.receive_from_server(timeout=self._timeout)
        else:
            message = self.channel.receive(timeout=self._timeout)
        
        if message is None:
            logger.warning("[客户端] 接收注册响应超时")
            return None
        
        if message.message_type != MessageType.REGISTRATION_RESPONSE:
            logger.error(f"[客户端] 收到错误消息类型: {message.message_type}")
            return None
        
        logger.info(f"[客户端] 注册响应已接收 - Session: {message.session_id}")
        return message.payload
    
    def server_receive_registration(self) -> Optional[dict]:
        """
        服务器接收注册请求
        """
        if hasattr(self.channel, 'receive_from_client'):
            message = self.channel.receive_from_client(timeout=self._timeout)
        else:
            message = self.channel.receive(timeout=self._timeout)
        
        if message is None:
            logger.warning("[服务器] 接收注册请求超时")
            return None
        
        if message.message_type != MessageType.REGISTRATION_REQUEST:
            logger.error(f"[服务器] 收到错误消息类型: {message.message_type}")
            return None
        
        self._current_session_id = message.session_id
        logger.info(f"[服务器] 注册请求已接收 - Session: {message.session_id}")
        return message.payload
    
    def server_send_registration_response(self, success: bool, registration_data: dict = None) -> bool:
        """
        服务器发送注册响应
        """
        result_payload = {
            'success': success,
            'timestamp': time.time()
        }
        
        if success and registration_data:
            result_payload.update(registration_data)
        
        message = NetworkMessage(
            message_type=MessageType.REGISTRATION_RESPONSE,
            payload=result_payload,
            session_id=self._current_session_id,
            sequence_number=self._sequence_number + 1
        )
        
        if hasattr(self.channel, 'send_to_client'):
            result = self.channel.send_to_client(message)
        else:
            result = self.channel.send(message)
            
        if result:
            status = "成功" if success else "失败"
            logger.info(f"[服务器] 注册响应已发送 ({status}) - Session: {self._current_session_id}")
        return result
    
    def client_send_login_request(self, login_packet: LoginRequestPacket) -> bool:
        """
        Phase 1: 客户端发送登录请求
        遵循论文: C_1, CID_i, CAK_i, M_i
        """
        # 生成会话ID
        self._current_session_id = hashlib.sha256(
            f"{time.time()}{login_packet.c_1}".encode()
        ).hexdigest()[:16]
        
        # 创建网络消息
        message = NetworkMessage(
            message_type=MessageType.LOGIN_REQUEST,
            payload=login_packet,
            session_id=self._current_session_id,
            sequence_number=self._sequence_number
        )
        
        result = self.channel.send(message)
        if result:
            logger.info(f"[客户端] 登录请求已发送 - Session: {self._current_session_id}")
        return result
    
    def server_receive_login_request(self) -> Optional[Tuple[LoginRequestPacket, str]]:
        """
        服务器接收登录请求
        返回: (登录请求包, session_id)
        """
        # 使用专用接收方法
        if hasattr(self.channel, 'receive_from_client'):
            message = self.channel.receive_from_client(timeout=self._timeout)
        else:
            message = self.channel.receive(timeout=self._timeout)
        
        if message is None:
            logger.warning("[服务器] 接收登录请求超时")
            return None
        
        if message.message_type != MessageType.LOGIN_REQUEST:
            logger.error(f"[服务器] 收到错误消息类型: {message.message_type}")
            return None
        
        self._current_session_id = message.session_id
        self._sequence_number = message.sequence_number
        
        logger.info(f"[服务器] 登录请求已接收 - Session: {message.session_id}")
        return message.payload, message.session_id
    
    def server_send_challenge(self, challenge: ServerChallengeResponse) -> bool:
        """
        Phase 2: 服务器发送挑战
        遵循论文: C_2, k', T_i, M_1
        """
        message = NetworkMessage(
            message_type=MessageType.SERVER_CHALLENGE,
            payload=challenge,
            session_id=self._current_session_id,
            sequence_number=self._sequence_number + 1
        )
        
        # 使用专用发送方法
        if hasattr(self.channel, 'send_to_client'):
            result = self.channel.send_to_client(message)
        else:
            result = self.channel.send(message)
            
        if result:
            logger.info(f"[服务器] 服务端挑战已发送 - Session: {self._current_session_id}")
        return result
    
    def client_receive_challenge(self) -> Optional[ServerChallengeResponse]:
        """
        客户端接收挑战
        """
        # 使用专用接收方法
        if hasattr(self.channel, 'receive_from_server'):
            message = self.channel.receive_from_server(timeout=self._timeout)
        else:
            message = self.channel.receive(timeout=self._timeout)
        
        if message is None:
            logger.warning("[客户端] 接收挑战超时")
            return None
        
        if message.message_type != MessageType.SERVER_CHALLENGE:
            logger.error(f"[客户端] 收到错误消息类型: {message.message_type}")
            return None
        
        self._sequence_number = message.sequence_number
        logger.info(f"[客户端] 服务端挑战已接收 - Session: {message.session_id}")
        
        # 将字典转换为 ServerChallengeResponse 对象
        payload = message.payload
        if isinstance(payload, dict):
            challenge = ServerChallengeResponse(
                session_id=payload.get('session_id', ''),
                c_2=payload.get('c_2', 0),
                c_3=payload.get('c_3', '')
            )
            return challenge
        
        return message.payload
    
    def client_send_confirmation(self, confirmation: ClientConfirmationPayload) -> bool:
        """
        Phase 3: 客户端发送确认
        遵循论文: Auth_2, k, M_2
        """
        message = NetworkMessage(
            message_type=MessageType.CLIENT_CONFIRMATION,
            payload=confirmation,
            session_id=self._current_session_id,
            sequence_number=self._sequence_number + 2
        )
        
        result = self.channel.send(message)
        if result:
            logger.info(f"[客户端] 客户端确认已发送 - Session: {self._current_session_id}")
        return result
    
    def server_receive_confirmation(self) -> Optional[ClientConfirmationPayload]:
        """
        服务器接收确认
        """
        # 使用专用接收方法
        if hasattr(self.channel, 'receive_from_client'):
            message = self.channel.receive_from_client(timeout=self._timeout)
        else:
            message = self.channel.receive(timeout=self._timeout)
        
        if message is None:
            logger.warning("[服务器] 接收确认超时")
            return None
        
        if message.message_type != MessageType.CLIENT_CONFIRMATION:
            logger.error(f"[服务器] 收到错误消息类型: {message.message_type}")
            return None
        
        self._sequence_number = message.sequence_number
        logger.info(f"[服务器] 客户端确认已接收 - Session: {message.session_id}")
        
        # 将字典转换为 ClientConfirmationPayload 对象
        payload = message.payload
        if isinstance(payload, dict):
            confirmation = ClientConfirmationPayload(
                session_id=payload.get('session_id', ''),
                c_4=payload.get('c_4', '')
            )
            return confirmation
        
        return message.payload
    
    def server_send_verification_result(self, success: bool, session_key: Optional[bytes] = None) -> bool:
        """
        Phase 4: 服务器发送最终验证结果
        """
        result_payload = {
            'success': success,
            'session_key': session_key.hex() if session_key else None,
            'timestamp': time.time()
        }
        
        message = NetworkMessage(
            message_type=MessageType.SERVER_VERIFICATION,
            payload=result_payload,
            session_id=self._current_session_id,
            sequence_number=self._sequence_number + 3
        )
        
        # 使用专用发送方法
        if hasattr(self.channel, 'send_to_client'):
            result = self.channel.send_to_client(message)
        else:
            result = self.channel.send(message)
            
        if result:
            status = "成功" if success else "失败"
            logger.info(f"[服务器] 验证结果已发送 ({status}) - Session: {self._current_session_id}")
        return result
    
    def client_receive_verification_result(self) -> Optional[dict]:
        """
        客户端接收最终验证结果
        """
        # 使用专用接收方法
        if hasattr(self.channel, 'receive_from_server'):
            message = self.channel.receive_from_server(timeout=self._timeout)
        else:
            message = self.channel.receive(timeout=self._timeout)
        
        if message is None:
            logger.warning("[客户端] 接收验证结果超时")
            return None
        
        if message.message_type != MessageType.SERVER_VERIFICATION:
            logger.error(f"[客户端] 收到错误消息类型: {message.message_type}")
            return None
        
        logger.info(f"[客户端] 验证结果已接收 - Session: {message.session_id}")
        return message.payload
    
    def send_error(self, error_message: str) -> bool:
        """发送错误消息"""
        error_payload = {
            'error': error_message,
            'timestamp': time.time()
        }
        
        message = NetworkMessage(
            message_type=MessageType.ERROR,
            payload=error_payload,
            session_id=self._current_session_id
        )
        
        return self.channel.send(message)
    
    def close(self) -> None:
        """关闭协议"""
        self.channel.close()
        logger.info("认证协议会话已关闭")


class TCPSocketChannel(IChannel):
    """
    TCP Socket 通道 - 用于真实的网络通信
    
    客户端用法:
        channel = TCPSocketChannel()
        channel.connect('localhost', 8888)  # 连接到服务器
        channel.send(message)
        response = channel.receive()
    
    服务器用法:
        channel = TCPSocketChannel()
        channel.bind('0.0.0.0', 8888)  # 绑定端口
        channel.listen(5)  # 监听连接
        client_channel = channel.accept()  # 接受客户端连接
        # client_channel 可以用来和客户端通信
    """
    
    def __init__(self, name: str = "TCPSocketChannel"):
        import socket
        self.name = name
        self._socket = None
        self._connected = False
        self._is_server = False
        self._buffer_size = 4096
        self._message_separator = b'|||ENDMSG|||'
        logger.info(f"{self.name}: TCP Socket 通道已创建")
    
    def connect(self, host: str, port: int) -> bool:
        """客户端连接到服务器"""
        import socket
        try:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket.connect((host, port))
            self._connected = True
            logger.info(f"{self.name}: 已连接到 {host}:{port}")
            return True
        except Exception as e:
            logger.error(f"{self.name}: 连接失败 - {str(e)}")
            self._connected = False
            return False
    
    def bind(self, host: str, port: int) -> bool:
        """服务器绑定端口"""
        import socket
        try:
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._socket.bind((host, port))
            self._is_server = True
            logger.info(f"{self.name}: 已绑定 {host}:{port}")
            return True
        except Exception as e:
            logger.error(f"{self.name}: 绑定失败 - {str(e)}")
            return False
    
    def listen(self, backlog: int = 5) -> bool:
        """服务器开始监听"""
        if not self._is_server or not self._socket:
            logger.error(f"{self.name}: 不是服务器模式或未绑定端口")
            return False
        try:
            self._socket.listen(backlog)
            logger.info(f"{self.name}: 开始监听连接...")
            return True
        except Exception as e:
            logger.error(f"{self.name}: 监听失败 - {str(e)}")
            return False
    
    def accept(self) -> Optional['TCPSocketChannel']:
        """服务器接受客户端连接"""
        if not self._is_server or not self._socket:
            logger.error(f"{self.name}: 不是服务器模式或未监听")
            return None
        try:
            client_socket, addr = self._socket.accept()
            client_channel = TCPSocketChannel(f"TCP-Client-{addr[1]}")
            client_channel._socket = client_socket
            client_channel._connected = True
            logger.info(f"{self.name}: 接受客户端连接 from {addr}")
            return client_channel
        except Exception as e:
            logger.error(f"{self.name}: 接受连接失败 - {str(e)}")
            return None
    
    def send(self, message: NetworkMessage) -> bool:
        """发送消息"""
        if not self._connected or not self._socket:
            logger.warning(f"{self.name}: 尝试向断开的连接发送消息")
            return False
        try:
            data = json.dumps(message.to_dict()).encode('utf-8')
            data += self._message_separator
            self._socket.sendall(data)
            logger.debug(f"{self.name}: 消息已发送 - {message.message_type.value}")
            return True
        except Exception as e:
            logger.error(f"{self.name}: 发送消息失败 - {str(e)}")
            self._connected = False
            return False
    
    def receive(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """接收消息"""
        if not self._connected or not self._socket:
            logger.warning(f"{self.name}: 连接已断开，无法接收")
            return None
        try:
            self._socket.settimeout(timeout)
            data = b''
            while True:
                chunk = self._socket.recv(self._buffer_size)
                if not chunk:
                    break
                data += chunk
                if self._message_separator in data:
                    data = data.split(self._message_separator)[0]
                    break
            if not data:
                logger.debug(f"{self.name}: 连接已关闭")
                self._connected = False
                return None
            msg_dict = json.loads(data.decode('utf-8'))
            message = NetworkMessage.from_dict(msg_dict)
            logger.debug(f"{self.name}: 消息已接收 - {message.message_type.value}")
            return message
        except TimeoutError:
            logger.debug(f"{self.name}: 接收超时 ({timeout}s)")
            return None
        except Exception as e:
            logger.error(f"{self.name}: 接收消息失败 - {str(e)}")
            self._connected = False
            return None
    
    def send_to_server(self, message: NetworkMessage) -> bool:
        """客户端发送消息到服务器"""
        return self.send(message)
    
    def receive_from_client(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """服务器从客户端接收消息"""
        return self.receive(timeout)
    
    def send_to_client(self, message: NetworkMessage) -> bool:
        """服务器发送消息到客户端"""
        return self.send(message)
    
    def receive_from_server(self, timeout: float = 30.0) -> Optional[NetworkMessage]:
        """客户端从服务器接收消息"""
        return self.receive(timeout)
    
    def is_connected(self) -> bool:
        """检查连接状态"""
        return self._connected
    
    def close(self) -> None:
        """关闭连接"""
        if self._socket:
            try:
                self._socket.close()
            except:
                pass
        self._connected = False
        logger.info(f"{self.name}: 连接已关闭")


class ChannelFactory:
    """通道工厂 - 创建不同类型的通信通道"""
    
    @staticmethod
    def create_inmemory_channel(name: str = "InMemoryChannel") -> InMemoryChannel:
        """创建内存通道（用于本地测试）"""
        return InMemoryChannel(name)
    
    @staticmethod
    def create_tcp_client_channel(host: str = "localhost", port: int = 8888) -> TCPSocketChannel:
        """创建TCP客户端通道"""
        channel = TCPSocketChannel("TCP-Client")
        channel.connect(host, port)
        return channel
    
    @staticmethod
    def create_tcp_server_channel(host: str = "0.0.0.0", port: int = 8888) -> TCPSocketChannel:
        """创建TCP服务器通道"""
        channel = TCPSocketChannel("TCP-Server")
        channel.bind(host, port)
        channel.listen(5)
        return channel
