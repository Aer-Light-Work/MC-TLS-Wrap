"""
QUIC上下文管理模块

负责创建和配置QUIC协议的上下文，包括TLS证书加载、
协议参数配置和0-RTT支持。
"""

import os
import ssl
from dataclasses import dataclass
from typing import Optional

from tls_wrapper.utils import get_logger

logger = get_logger(__name__)


@dataclass
class QuicConfig:
    """QUIC协议配置"""
    # 证书
    cert_file: Optional[str] = None       # 服务器证书路径
    key_file: Optional[str] = None        # 服务器私钥路径
    ca_file: Optional[str] = None         # CA证书路径（验证对端）

    # 地址
    listen_host: str = "0.0.0.0"
    listen_port: int = 4433               # QUIC默认端口
    target_host: str = "127.0.0.1"
    target_port: int = 25565              # 转发到的MC服务器端口

    # QUIC参数
    max_data: int = 1_048_576             # 最大数据量
    max_stream_data: int = 131_072        # 单流最大数据量
    max_streams: int = 100                # 最大并发流数
    idle_timeout: int = 600               # 空闲超时（秒）
    zero_rtt: bool = False                # 是否启用0-RTT

    # 缓冲区
    buffer_size: int = 8192

    # Proxy Protocol
    proxy_protocol: bool = False          # 是否启用Proxy Protocol v2

    # 客户端mTLS
    client_cert_file: Optional[str] = None
    client_key_file: Optional[str] = None

    # 客户端跳过验证
    ignore_cert_check: bool = False


def create_quic_ssl_context_server(
    cert_file: str,
    key_file: str,
    ca_file: Optional[str] = None,
) -> ssl.SSLContext:
    """
    创建QUIC服务器端SSL上下文

    QUIC要求TLS 1.3，SSL上下文用于QUIC的TLS握手。
    注意：QUIC的TLS握手由aioquic库处理，但证书通过SSL上下文传递。

    Args:
        cert_file: 服务器证书路径
        key_file: 服务器私钥路径
        ca_file: CA证书路径（用于验证客户端证书）

    Returns:
        ssl.SSLContext: 配置好的SSL上下文
    """
    logger.info("创建QUIC服务器端SSL上下文")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    # 加载证书链
    ctx.load_cert_chain(cert_file, key_file)

    # 客户端证书验证
    if ca_file:
        ctx.load_verify_locations(ca_file)
        ctx.verify_mode = ssl.CERT_OPTIONAL
        logger.info("已启用客户端证书验证（可选）")
    else:
        ctx.verify_mode = ssl.CERT_NONE

    logger.info("QUIC服务器端SSL上下文创建成功")
    return ctx


def create_quic_ssl_context_client(
    ca_file: Optional[str] = None,
    verify: bool = True,
    client_cert_file: Optional[str] = None,
    client_key_file: Optional[str] = None,
) -> ssl.SSLContext:
    """
    创建QUIC客户端SSL上下文

    Args:
        ca_file: CA证书路径（验证服务器）
        verify: 是否验证服务器证书
        client_cert_file: 客户端证书路径（mTLS）
        client_key_file: 客户端私钥路径（mTLS）

    Returns:
        ssl.SSLContext: 配置好的SSL上下文
    """
    logger.info("创建QUIC客户端SSL上下文")

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    if verify:
        if ca_file:
            ctx.load_verify_locations(ca_file)
            logger.info("已加载CA证书进行服务器验证")
        else:
            ctx.load_default_certs()
            logger.info("使用系统默认CA证书验证服务器")
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        logger.warning("跳过服务器证书验证（不安全，仅用于测试）")

    # mTLS客户端证书
    if client_cert_file:
        keyfile = client_key_file or None
        ctx.load_cert_chain(client_cert_file, keyfile)
        logger.info(f"已加载客户端证书: {client_cert_file}")

    logger.info("QUIC客户端SSL上下文创建成功")
    return ctx


def get_alpn_protocol() -> str:
    """
    返回QUIC协商使用的ALPN协议标识

    对于Minecraft使用自定义ALPN标识，以便区分普通HTTPS流量

    Returns:
        str: ALPN协议标识
    """
    return "minecraft-quic"