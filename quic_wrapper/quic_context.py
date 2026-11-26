"""
QUIC 上下文管理模块

集中定义 QUIC 配置数据类，并提供针对 aioquic 1.x 的 QuicConfiguration
构造器（server / client）。aioquic 的 TLS 由 QuicConfiguration 承载，
不再使用标准库 ssl.SSLContext。
"""

import ssl
from dataclasses import dataclass
from typing import Optional

from aioquic.quic.configuration import QuicConfiguration

from tls_wrapper.utils import get_logger

logger = get_logger(__name__)


@dataclass
class QuicConfig:
    """QUIC 隧道配置（单条 listen→target）"""

    # 证书
    cert_file: Optional[str] = None       # 服务器证书路径
    key_file: Optional[str] = None        # 服务器私钥路径
    ca_file: Optional[str] = None         # CA 证书路径（验证对端）

    # 地址
    listen_host: str = "0.0.0.0"
    listen_port: int = 4433               # QUIC 默认 UDP 端口
    target_host: str = "127.0.0.1"
    target_port: int = 25565              # 转发到的 MC 服务器端口（server）/ 远程 QUIC（client）

    # QUIC 参数（均为 aioquic 1.x QuicConfiguration 有效字段）
    max_data: int = 1_048_576             # 连接级流控上限
    max_stream_data: int = 131_072        # 单流流控上限
    idle_timeout: float = 600.0           # 空闲超时（秒）

    # 中继缓冲区
    buffer_size: int = 65536

    # Proxy Protocol v2
    proxy_protocol: bool = False

    # mTLS：客户端出示证书；服务器端用 ca_file 验证客户端
    client_cert_file: Optional[str] = None
    client_key_file: Optional[str] = None

    # 客户端跳过服务器证书校验（不安全）
    ignore_cert_check: bool = False


def get_alpn_protocol() -> str:
    """返回 QUIC 协商使用的自定义 ALPN 标识（区分普通 HTTPS 流量）。"""
    return "minecraft-quic"


def build_server_configuration(cfg: QuicConfig) -> QuicConfiguration:
    """
    构造 aioquic 服务器端 QuicConfiguration。

    要求 cert_file/key_file 存在；若配置了 ca_file 则加载用于验证客户端证书（mTLS）。
    """
    if not cfg.cert_file or not cfg.key_file:
        raise ValueError("QUIC 服务器需要 cert_file 与 key_file")

    quic_config = QuicConfiguration(
        is_client=False,
        alpn_protocols=[get_alpn_protocol()],
        max_data=cfg.max_data,
        max_stream_data=cfg.max_stream_data,
        idle_timeout=cfg.idle_timeout,
    )
    quic_config.load_cert_chain(cfg.cert_file, cfg.key_file)

    if cfg.ca_file:
        # 服务器侧验证客户端证书（mTLS）
        quic_config.load_verify_locations(cafile=cfg.ca_file)

    return quic_config


def build_client_configuration(cfg: QuicConfig) -> QuicConfiguration:
    """
    构造 aioquic 客户端 QuicConfiguration。

    server_name 用于 SNI 与证书主机名校验（默认取 target_host）。
    ignore_cert_check=True 时跳过服务器证书校验；否则用 ca_file（或系统 CA）验证。
    """
    quic_config = QuicConfiguration(
        is_client=True,
        alpn_protocols=[get_alpn_protocol()],
        max_data=cfg.max_data,
        max_stream_data=cfg.max_stream_data,
        idle_timeout=cfg.idle_timeout,
        server_name=cfg.target_host,
    )

    if cfg.ignore_cert_check:
        quic_config.verify_mode = ssl.CERT_NONE
        logger.warning("跳过服务器证书验证（不安全，仅用于测试）")
    elif cfg.ca_file:
        quic_config.load_verify_locations(cafile=cfg.ca_file)

    # 客户端 mTLS：出示客户端证书
    if cfg.client_cert_file and cfg.client_key_file:
        quic_config.load_cert_chain(cfg.client_cert_file, cfg.client_key_file)

    return quic_config
