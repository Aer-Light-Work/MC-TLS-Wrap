"""
配置管理模块

负责命令行参数解析、配置文件加载和默认值管理。
支持客户端和服务器两种运行模式。
"""

import argparse
import logging
import os
from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class TLSConfig:
    """TLS相关配置"""
    cert_file: Optional[str] = None  # TLS证书文件路径
    key_file: Optional[str] = None   # TLS私钥文件路径
    ca_file: Optional[str] = None    # CA证书文件路径（用于客户端验证服务器）
    client_cert_file: Optional[str] = None  # 客户端证书文件路径（用于mTLS）
    client_key_file: Optional[str] = None   # 客户端私钥文件路径（用于mTLS）
    mutual_tls: bool = False         # 是否启用双向TLS验证（服务器端）
    client_ca_file: Optional[str] = None    # 客户端CA文件（服务器端验证客户端证书）
    ignore_server_cert_check: bool = False   # 是否跳过服务器证书验证（客户端）
    min_version: str = "TLSv1.3"     # 最低TLS版本
    identity_map_file: Optional[str] = None  # 证书身份映射JSON文件路径
    identity_store: Optional[object] = None  # 运行时加载的IdentityStore实例（非序列化）
    allow_anonymous_ping: bool = True        # 是否允许无证书客户端Ping服务器列表


@dataclass
class ProxyConfig:
    """代理服务器配置"""
    listen_host: str = "0.0.0.0"     # 监听地址
    listen_port: int = 25565         # 监听端口
    target_host: str = "127.0.0.1"   # 目标服务器地址
    target_port: int = 25565         # 目标服务器端口
    proxy_protocol: bool = False     # 是否启用Proxy Protocol v2
    buffer_size: int = 8192          # 数据缓冲区大小
    server_name: str = "Minecraft Server"  # 服务器名称（踢出/状态消息中显示）


@dataclass
class LogConfig:
    """日志配置"""
    level: str = "INFO"              # 日志级别
    file: Optional[str] = None       # 日志文件路径（None则仅控制台）
    format: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    date_format: str = "%Y-%m-%d %H:%M:%S"


@dataclass
class AppConfig:
    """应用总配置"""
    tls: TLSConfig = field(default_factory=TLSConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    log: LogConfig = field(default_factory=LogConfig)
    mode: str = "server"             # 运行模式: client 或 server


def setup_logging(config: LogConfig) -> None:
    """
    根据配置设置日志系统
    
    Args:
        config: 日志配置对象
    """
    handlers: List[logging.Handler] = []
    
    # 控制台处理器
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter(
        fmt=config.format,
        datefmt=config.date_format
    ))
    handlers.append(console_handler)
    
    # 文件处理器（如果配置了日志文件）
    if config.file:
        # 确保日志目录存在
        log_dir = os.path.dirname(config.file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        
        file_handler = logging.FileHandler(
            config.file,
            encoding='utf-8'
        )
        file_handler.setFormatter(logging.Formatter(
            fmt=config.format,
            datefmt=config.date_format
        ))
        handlers.append(file_handler)
    
    # 配置根日志器
    logging.basicConfig(
        level=getattr(logging, config.level.upper(), logging.INFO),
        handlers=handlers
    )


def parse_client_args(args: Optional[List[str]] = None) -> AppConfig:
    """
    解析客户端命令行参数
    
    Args:
        args: 命令行参数列表，None则使用sys.argv
        
    Returns:
        AppConfig: 应用配置对象
    """
    parser = argparse.ArgumentParser(
        prog="tls-wrapper-client",
        description="Minecraft TLS Wrapper - 客户端模式"
    )
    
    parser.add_argument(
        "-s", "--server",
        required=True,
        help="远程TLS Wrapper服务器地址 (host:port)"
    )
    
    parser.add_argument(
        "-l", "--listen",
        default="127.0.0.1:25565",
        help="本地监听地址 (默认: 127.0.0.1:25565)"
    )
    
    parser.add_argument(
        "--ca-cert",
        help="CA证书文件路径（用于验证服务器证书）"
    )
    
    parser.add_argument(
        "--ignore-server-cert-check",
        action="store_true",
        default=False,
        help="跳过服务器证书验证（不安全，仅用于本地测试）"
    )
    
    parser.add_argument(
        "--client-cert",
        help="客户端证书文件路径（用于mTLS双向验证）"
    )
    
    parser.add_argument(
        "--client-key",
        help="客户端私钥文件路径（用于mTLS双向验证）"
    )
    
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="日志级别 (默认: INFO)"
    )
    
    parser.add_argument(
        "--log-file",
        help="日志输出文件路径（不指定则仅输出到控制台）"
    )
    
    parsed = parser.parse_args(args)
    
    # 解析服务器地址
    server_host, server_port = _parse_address(parsed.server)
    listen_host, listen_port = _parse_address(parsed.listen)
    
    config = AppConfig(mode="client")
    config.proxy.listen_host = listen_host
    config.proxy.listen_port = listen_port
    config.proxy.target_host = server_host
    config.proxy.target_port = server_port
    config.tls.ca_file = parsed.ca_cert
    config.tls.ignore_server_cert_check = parsed.ignore_server_cert_check
    config.tls.client_cert_file = parsed.client_cert
    config.tls.client_key_file = parsed.client_key
    config.log.level = parsed.log_level
    config.log.file = parsed.log_file
    
    return config


def parse_server_args(args: Optional[List[str]] = None) -> AppConfig:
    """
    解析服务器命令行参数
    
    Args:
        args: 命令行参数列表，None则使用sys.argv
        
    Returns:
        AppConfig: 应用配置对象
    """
    parser = argparse.ArgumentParser(
        prog="tls-wrapper-server",
        description="Minecraft TLS Wrapper - 服务器模式"
    )
    
    parser.add_argument(
        "-l", "--listen",
        default="0.0.0.0:25565",
        help="监听地址 (默认: 0.0.0.0:25565)"
    )
    
    parser.add_argument(
        "-t", "--target",
        default="127.0.0.1:25565",
        help="目标Minecraft服务器地址 (默认: 127.0.0.1:25565)"
    )
    
    parser.add_argument(
        "--cert",
        required=True,
        help="TLS证书文件路径"
    )
    
    parser.add_argument(
        "--key",
        required=True,
        help="TLS私钥文件路径"
    )
    
    parser.add_argument(
        "--proxy-protocol",
        action="store_true",
        default=False,
        help="启用Proxy Protocol v2（向后端传递真实客户端IP）"
    )
    
    parser.add_argument(
        "--mutual-tls",
        action="store_true",
        default=False,
        help="启用双向TLS验证（mTLS），要求客户端提供有效证书"
    )
    
    parser.add_argument(
        "--client-ca",
        help="客户端CA证书文件路径（用于mTLS验证客户端证书，不指定则使用系统CA）"
    )
    
    parser.add_argument(
        "--buffer-size",
        type=int,
        default=8192,
        help="数据缓冲区大小（字节，默认: 8192）"
    )
    
    parser.add_argument(
        "--server-name",
        default="Minecraft Server",
        help="服务器名称（踢出/状态消息中显示，默认: Minecraft Server）"
    )
    
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="日志级别 (默认: INFO)"
    )
    
    parser.add_argument(
        "--no-anonymous-ping",
        action="store_true",
        default=False,
        help="禁止无证书客户端查询服务器列表（Ping），默认允许"
    )
    
    parser.add_argument(
        "--identity-map",
        help="证书身份映射JSON文件路径（用于mTLS证书与Minecraft用户的绑定验证）"
    )
    
    parser.add_argument(
        "--log-file",
        help="日志输出文件路径（不指定则仅输出到控制台）"
    )
    
    parsed = parser.parse_args(args)
    
    # 解析地址
    listen_host, listen_port = _parse_address(parsed.listen)
    target_host, target_port = _parse_address(parsed.target)
    
    config = AppConfig(mode="server")
    config.proxy.listen_host = listen_host
    config.proxy.listen_port = listen_port
    config.proxy.target_host = target_host
    config.proxy.target_port = target_port
    config.proxy.proxy_protocol = parsed.proxy_protocol
    config.proxy.buffer_size = parsed.buffer_size
    config.proxy.server_name = parsed.server_name
    config.tls.cert_file = parsed.cert
    config.tls.key_file = parsed.key
    config.tls.mutual_tls = parsed.mutual_tls
    config.tls.client_ca_file = parsed.client_ca
    config.tls.identity_map_file = parsed.identity_map
    config.tls.allow_anonymous_ping = not parsed.no_anonymous_ping
    config.log.level = parsed.log_level
    config.log.file = parsed.log_file
    
    return config


def _parse_address(address: str) -> tuple:
    """
    解析 host:port 格式的地址
    
    支持 IPv4、IPv6 和主机名：
      - IPv4: 192.168.1.1:25565
      - IPv6: [::1]:25565 或 [2001:db8::1]:25565
      - 主机名: example.com:25565 或 localhost:25565
      - 纯地址（使用默认端口）: 127.0.0.1 或 ::1
    
    Args:
        address: 地址字符串
        
    Returns:
        tuple: (host, port) 元组
    """
    # IPv6 方括号格式: [::1]:port 或 [2001:db8::1]:port
    if address.startswith("["):
        bracket_end = address.index("]")
        host = address[1:bracket_end]
        rest = address[bracket_end + 1:]
        if rest.startswith(":"):
            try:
                return host, int(rest[1:])
            except ValueError:
                raise ValueError(f"无效的端口号: {rest[1:]}")
        else:
            return host, 25565
    
    # 判断是否包含冒号
    if ":" in address:
        # 多个冒号 = 裸 IPv6 地址（无方括号，无端口）
        # 例如 ::1, 2001:db8::1, fe80::1
        if address.count(":") > 1:
            return address, 25565
        
        # 单个冒号 = host:port（IPv4 或主机名 + 端口）
        parts = address.rsplit(":", 1)
        try:
            return parts[0], int(parts[1])
        except ValueError:
            raise ValueError(f"无效的端口号: {parts[1]}")
    else:
        # 纯 IPv4 地址或主机名，无端口
        return address, 25565
