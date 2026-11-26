"""
Proxy Protocol v2 实现模块

实现 HAProxy Proxy Protocol v2 协议，用于在TLS Wrapper服务器向后端
（Minecraft服务器或Velocity/BungeeCord）传递真实客户端IP地址。

协议规范参考: https://www.haproxy.org/download/2.8/doc/proxy-protocol.txt

数据格式:
  - 签名: \r\n\r\n\x00\r\n\r\n (12字节)
  - 版本/命令: 1字节 (高4位=版本, 低4位=命令)
  - 地址族/协议: 1字节 (高4位=协议, 低4位=地址族)
  - 地址和端口: 可变长度
  - 数据块: 可变长度

本模块仅实现服务器→后端方向 (PROXY命令)。
"""

import struct
import socket
from typing import Tuple, Optional
from enum import IntEnum

from .utils import get_logger, ProxyProtocolError

logger = get_logger(__name__)

# Proxy Protocol v2 签名 (12字节)
PP2_SIGNATURE = b'\r\n\r\n\x00\r\n\r\n'


class PP2Version(IntEnum):
    """Proxy Protocol 版本"""
    V1 = 0x1
    V2 = 0x2


class PP2Command(IntEnum):
    """Proxy Protocol 命令"""
    LOCAL = 0x0   # 本地连接（代理和后端在同一机器）
    PROXY = 0x1   # 代理连接（传递真实客户端地址）


class PP2Family(IntEnum):
    """地址族"""
    UNSPEC = 0x0  # 未指定
    TCP4 = 0x1    # IPv4 + TCP
    TCP6 = 0x2    # IPv6 + TCP
    UNIX = 0x3    # Unix域套接字


class ProxyProtocolHeader:
    """
    Proxy Protocol v2 头部
    
    用于编码和解码Proxy Protocol v2头部数据。
    """
    
    def __init__(self, version: PP2Version = PP2Version.V2, 
                 command: PP2Command = PP2Command.PROXY,
                 family: PP2Family = PP2Family.TCP4,
                 src_addr: str = "0.0.0.0",
                 src_port: int = 0,
                 dst_addr: str = "0.0.0.0",
                 dst_port: int = 0):
        """
        初始化Proxy Protocol头部
        
        Args:
            version: 协议版本
            command: 命令类型
            family: 地址族
            src_addr: 源地址（客户端IP）
            src_port: 源端口（客户端端口）
            dst_addr: 目标地址（代理监听地址）
            dst_port: 目标端口（代理监听端口）
        """
        self.version = version
        self.command = command
        self.family = family
        self.src_addr = src_addr
        self.src_port = src_port
        self.dst_addr = dst_addr
        self.dst_port = dst_port
    
    @classmethod
    def from_socket(cls, client_sock: socket.socket, 
                    proxy_sock: socket.socket) -> 'ProxyProtocolHeader':
        """
        从套接字对创建Proxy Protocol头部
        
        Args:
            client_sock: 客户端套接字
            proxy_sock: 代理服务器套接字
            
        Returns:
            ProxyProtocolHeader: 构建的头部对象
        """
        # 获取客户端地址信息
        try:
            src_addr, src_port = client_sock.getpeername()
        except OSError:
            src_addr, src_port = "0.0.0.0", 0
            logger.warning("无法获取客户端地址，使用默认值")
        
        # 获取代理服务器地址信息
        try:
            dst_addr, dst_port = proxy_sock.getsockname()
        except OSError:
            dst_addr, dst_port = "0.0.0.0", 0
            logger.warning("无法获取代理地址，使用默认值")
        
        # 确定地址族
        if ":" in src_addr:
            family = PP2Family.TCP6
        else:
            family = PP2Family.TCP4
        
        return cls(
            version=PP2Version.V2,
            command=PP2Command.PROXY,
            family=family,
            src_addr=src_addr,
            src_port=src_port,
            dst_addr=dst_addr,
            dst_port=dst_port,
        )
    
    def encode(self) -> bytes:
        """
        编码Proxy Protocol头部为字节数据
        
        Returns:
            bytes: 编码后的头部字节数据
        """
        # 构建版本和命令字节
        version_cmd = (self.version << 4) | self.command
        
        # 根据地址族构建地址数据
        if self.family == PP2Family.TCP4:
            # IPv4: 4字节源地址 + 4字节目标地址 + 2字节源端口 + 2字节目标端口 = 12字节
            try:
                src_ip = socket.inet_aton(self.src_addr)
                dst_ip = socket.inet_aton(self.dst_addr)
            except socket.error as e:
                raise ProxyProtocolError(f"无效的IPv4地址: {e}")
            
            addr_data = src_ip + dst_ip
            
        elif self.family == PP2Family.TCP6:
            # IPv6: 16字节源地址 + 16字节目标地址 + 2字节源端口 + 2字节目标端口 = 36字节
            try:
                src_ip = socket.inet_pton(socket.AF_INET6, self.src_addr)
                dst_ip = socket.inet_pton(socket.AF_INET6, self.dst_addr)
            except socket.error as e:
                raise ProxyProtocolError(f"无效的IPv6地址: {e}")
            
            addr_data = src_ip + dst_ip
            
        elif self.family == PP2Family.UNIX:
            # Unix域套接字: 108字节源路径 + 108字节目标路径 = 216字节
            # 简化处理，使用空路径
            src_path = b'\x00' * 108
            dst_path = b'\x00' * 108
            addr_data = src_path + dst_path
        else:
            # UNSPEC: 无地址数据
            addr_data = b''
        
        # 端口数据 (大端序)
        port_data = struct.pack('!HH', self.src_port, self.dst_port)
        
        # 组合完整头部
        header = PP2_SIGNATURE  # 12字节签名
        header += struct.pack('!BB', version_cmd, self.family)  # 2字节版本/命令/地址族
        header += addr_data  # 地址数据
        header += port_data  # 端口数据
        
        return header
    
    def encode_with_tlv(self, tlv_data: bytes = b'') -> bytes:
        """
        编码带有TLV扩展数据的Proxy Protocol头部
        
        Args:
            tlv_data: TLV (Type-Length-Value) 扩展数据
            
        Returns:
            bytes: 编码后的头部字节数据
        """
        header = self.encode()
        
        if tlv_data:
            # PP2_TYPE_ALPN = 0x01
            # TLV格式: 1字节类型 + 2字节长度 + N字节值
            tlv_header = struct.pack('!BH', 0x01, len(tlv_data))
            header += tlv_header + tlv_data
        
        return header
    
    @classmethod
    def decode(cls, data: bytes) -> 'ProxyProtocolHeader':
        """
        解码Proxy Protocol v2头部
        
        Args:
            data: 原始字节数据
            
        Returns:
            ProxyProtocolHeader: 解码后的头部对象
            
        Raises:
            ProxyProtocolError: 数据格式错误时抛出
        """
        # 最小长度检查: 12(签名) + 1(版本/命令) + 1(地址族) = 14字节
        if len(data) < 14:
            raise ProxyProtocolError(f"数据太短: {len(data)} 字节，最少需要14字节")
        
        # 验证签名
        signature = data[:12]
        if signature != PP2_SIGNATURE:
            raise ProxyProtocolError("无效的Proxy Protocol签名")
        
        # 解析版本和命令
        version_cmd = data[12]
        version = PP2Version((version_cmd >> 4) & 0x0F)
        command = PP2Command(version_cmd & 0x0F)
        
        if version != PP2Version.V2:
            raise ProxyProtocolError(f"不支持的版本: {version}")
        
        # 解析地址族
        family = PP2Family(data[13])
        
        # 解析地址和端口
        offset = 14
        
        if family == PP2Family.TCP4:
            # IPv4: 4 + 4 + 2 + 2 = 12字节
            if len(data) < offset + 12:
                raise ProxyProtocolError("IPv4数据不完整")
            
            src_addr = socket.inet_ntoa(data[offset:offset+4])
            dst_addr = socket.inet_ntoa(data[offset+4:offset+8])
            src_port, dst_port = struct.unpack('!HH', data[offset+8:offset+12])
            offset += 12
            
        elif family == PP2Family.TCP6:
            # IPv6: 16 + 16 + 2 + 2 = 36字节
            if len(data) < offset + 36:
                raise ProxyProtocolError("IPv6数据不完整")
            
            src_addr = socket.inet_ntop(socket.AF_INET6, data[offset:offset+16])
            dst_addr = socket.inet_ntop(socket.AF_INET6, data[offset+16:offset+32])
            src_port, dst_port = struct.unpack('!HH', data[offset+32:offset+36])
            offset += 36
            
        elif family == PP2Family.UNIX:
            # Unix域套接字: 108 + 108 + 2 + 2 = 220字节
            if len(data) < offset + 220:
                raise ProxyProtocolError("Unix域套接字数据不完整")
            
            src_addr = "unix"
            dst_addr = "unix"
            src_port, dst_port = struct.unpack('!HH', data[offset+216:offset+220])
            offset += 220
        else:
            # UNSPEC 或未知
            src_addr = "0.0.0.0"
            dst_addr = "0.0.0.0"
            src_port = 0
            dst_port = 0
        
        return cls(
            version=version,
            command=command,
            family=family,
            src_addr=src_addr,
            src_port=src_port,
            dst_addr=dst_addr,
            dst_port=dst_port,
        )
    
    def __str__(self) -> str:
        """格式化输出"""
        return (f"PPv{self.version} {self.command.name} "
                f"{self.src_addr}:{self.src_port} -> "
                f"{self.dst_addr}:{self.dst_port} ({self.family.name})")


def send_proxy_protocol(sock: socket.socket, 
                        client_addr: Tuple[str, int],
                        proxy_addr: Tuple[str, int]) -> None:
    """
    发送Proxy Protocol v2头部到后端服务器
    
    Args:
        sock: 连接到后端服务器的套接字
        client_addr: 客户端地址 (host, port)
        proxy_addr: 代理服务器地址 (host, port)
    """
    logger.debug(f"发送Proxy Protocol v2头部: {client_addr[0]}:{client_addr[1]}")
    
    # 确定地址族
    if ":" in client_addr[0]:
        family = PP2Family.TCP6
    else:
        family = PP2Family.TCP4
    
    # 构建头部
    header = ProxyProtocolHeader(
        version=PP2Version.V2,
        command=PP2Command.PROXY,
        family=family,
        src_addr=client_addr[0],
        src_port=client_addr[1],
        dst_addr=proxy_addr[0],
        dst_port=proxy_addr[1],
    )
    
    # 编码并发送
    data = header.encode()
    sock.sendall(data)
    
    logger.info(f"已发送Proxy Protocol v2头部: {header}")


def recv_proxy_protocol(sock: socket.socket, 
                        buffer_size: int = 108 + 108 + 16) -> ProxyProtocolHeader:
    """
    接收并解析Proxy Protocol v2头部
    
    Args:
        sock: 套接字对象
        buffer_size: 接收缓冲区大小
        
    Returns:
        ProxyProtocolHeader: 解析后的头部对象
    """
    logger.debug("等待接收Proxy Protocol v2头部")
    
    # 先接收签名和基本信息 (14字节)
    initial_data = _recv_exact(sock, 14)
    if initial_data is None:
        raise ProxyProtocolError("无法接收Proxy Protocol头部")
    
    # 验证签名
    if initial_data[:12] != PP2_SIGNATURE:
        raise ProxyProtocolError("无效的Proxy Protocol签名")
    
    # 获取地址族，确定需要接收的剩余数据量
    family = PP2Family(initial_data[13])
    
    if family == PP2Family.TCP4:
        remaining = 12   # 4+4+2+2
    elif family == PP2Family.TCP6:
        remaining = 36   # 16+16+2+2
    elif family == PP2Family.UNIX:
        remaining = 220  # 108+108+2+2
    else:
        remaining = 0
    
    # 接收剩余数据
    if remaining > 0:
        remaining_data = _recv_exact(sock, remaining)
        if remaining_data is None:
            raise ProxyProtocolError("无法接收完整的Proxy Protocol头部")
        full_data = initial_data + remaining_data
    else:
        full_data = initial_data
    
    # 解析头部
    header = ProxyProtocolHeader.decode(full_data)
    
    logger.info(f"已接收Proxy Protocol v2头部: {header}")
    
    return header


def _recv_exact(sock: socket.socket, num_bytes: int) -> Optional[bytes]:
    """
    精确接收指定字节数的数据
    
    Args:
        sock: 套接字对象
        num_bytes: 需要接收的字节数
        
    Returns:
        bytes: 接收到的数据，失败返回None
    """
    data = b''
    remaining = num_bytes
    
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
            if not chunk:
                logger.error("连接已关闭，无法接收完整数据")
                return None
            data += chunk
            remaining -= len(chunk)
        except socket.error as e:
            logger.error(f"接收数据时发生错误: {e}")
            return None
    
    return data