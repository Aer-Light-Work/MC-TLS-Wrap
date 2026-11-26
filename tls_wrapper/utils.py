"""
工具函数模块

提供日志辅助、地址处理、错误处理等通用工具函数。
"""

import logging
import socket
import sys
from typing import Tuple, Optional


def get_logger(name: str) -> logging.Logger:
    """
    获取指定名称的日志器
    
    Args:
        name: 日志器名称，通常使用模块名
        
    Returns:
        logging.Logger: 配置好的日志器实例
    """
    return logging.getLogger(name)


def _detect_address_family(host: str) -> socket.AddressFamily:
    """
    根据地址字符串自动检测地址族（IPv4/IPv6）
    
    Args:
        host: 主机地址字符串
        
    Returns:
        socket.AddressFamily: AF_INET 或 AF_INET6
    """
    if ":" in host:
        return socket.AF_INET6
    return socket.AF_INET


def create_socket(host: str, port: int, server: bool = False, 
                  reuse_addr: bool = True, 
                  dualstack: bool = True) -> socket.socket:
    """
    创建并配置TCP套接字，自动支持IPv4/IPv6
    
    Args:
        host: 绑定地址（支持IPv4和IPv6）
        port: 绑定端口
        server: 是否为服务器模式（设置SO_REUSEADDR）
        reuse_addr: 是否设置SO_REUSEADDR选项
        dualstack: IPv6服务器是否同时接受IPv4连接（仅服务器模式有效）
        
    Returns:
        socket.socket: 配置好的套接字对象
    """
    logger = get_logger(__name__)
    
    # 自动检测地址族
    family = _detect_address_family(host)
    
    # 创建TCP套接字
    sock = socket.socket(family, socket.SOCK_STREAM)
    
    # 设置SO_REUSEADDR选项，避免"Address already in use"错误
    if reuse_addr:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    # IPv6双栈模式：允许IPv6 socket同时接受IPv4连接
    if server and family == socket.AF_INET6 and dualstack:
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except (AttributeError, OSError):
            # 某些系统不支持此选项，降级为仅IPv6
            logger.debug("系统不支持IPv6双栈模式，将仅监听IPv6")
    
    # 设置TCP_NODELAY选项，禁用Nagle算法，减少延迟
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    
    if server:
        # 服务器模式：绑定地址并开始监听
        try:
            sock.bind((host, port))
            sock.listen(128)  # 最大 backlog 128
            family_name = "IPv6" if family == socket.AF_INET6 else "IPv4"
            logger.info(f"服务器已绑定到 {format_address(host, port)} ({family_name})")
        except OSError as e:
            logger.error(f"绑定地址失败 {format_address(host, port)}: {e}")
            raise
    else:
        # 客户端模式：连接到远程服务器
        try:
            sock.connect((host, port))
            family_name = "IPv6" if family == socket.AF_INET6 else "IPv4"
            logger.info(f"已连接到 {format_address(host, port)} ({family_name})")
        except OSError as e:
            logger.error(f"连接失败 {format_address(host, port)}: {e}")
            raise
    
    return sock


def create_outgoing_socket(host: str, port: int, timeout: float = 10.0) -> socket.socket:
    """
    创建用于向外连接的TCP套接字（用于连接后端服务器）
    自动检测目标地址的IPv4/IPv6。

    Args:
        host: 目标地址
        port: 目标端口
        timeout: 连接（含 DNS 解析后建立 TCP）超时秒数；连接成功后恢复阻塞模式

    Returns:
        socket.socket: 已连接的套接字对象（阻塞模式）

    Raises:
        OSError / socket.timeout: 连接失败或超时（超时时套接字已关闭，不泄漏）
    """
    logger = get_logger(__name__)
    family = _detect_address_family(host)

    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.settimeout(None)  # 恢复阻塞，供中继 recv/sendall 使用
    except OSError:
        sock.close()
        raise

    return sock


def get_peer_address(sock: socket.socket) -> Tuple[str, int]:
    """
    获取套接字对端的地址和端口
    
    Args:
        sock: 套接字对象
        
    Returns:
        Tuple[str, int]: (主机地址, 端口号) 元组
    """
    try:
        addr = sock.getpeername()
        return addr[0], addr[1]
    except OSError:
        return "unknown", 0


def get_local_address(sock: socket.socket) -> Tuple[str, int]:
    """
    获取套接字本地的地址和端口
    
    Args:
        sock: 套接字对象
        
    Returns:
        Tuple[str, int]: (主机地址, 端口号) 元组
    """
    try:
        addr = sock.getsockname()
        return addr[0], addr[1]
    except OSError:
        return "unknown", 0


def format_address(host: str, port: int) -> str:
    """
    格式化地址为字符串
    
    Args:
        host: 主机地址
        port: 端口号
        
    Returns:
        str: 格式化的地址字符串 host:port
    """
    # IPv6地址需要用方括号括起来
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def signal_handler(signum, frame) -> None:
    """
    信号处理器，用于优雅关闭
    
    Args:
        signum: 信号编号
        frame: 当前栈帧
    """
    logger = get_logger(__name__)
    logger.info(f"收到信号 {signum}，准备退出...")
    sys.exit(0)


class ConnectionError(Exception):
    """连接相关错误"""
    pass


class TLSConfigurationError(Exception):
    """TLS配置错误"""
    pass


class ProxyProtocolError(Exception):
    """Proxy Protocol相关错误"""
    pass