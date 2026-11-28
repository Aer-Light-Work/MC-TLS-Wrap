"""
配置管理模块

负责命令行参数解析、TOML 配置文件加载和默认值管理。
支持客户端和服务器两种运行模式，以及 frp 风格的多隧道配置。

Python 3.11+：使用内置 tomllib 解析配置文件，无第三方依赖。
"""

import argparse
import logging
import os
import tomllib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from .identity_store import IdentityStore

# [defaults]/[[tunnel]] 中被视为隧道级字段的键（其余键归入全局/日志）
# 每种模式允许的隧道键，用于校验未知键并给出含隧道名的错误。
_SERVER_TUNNEL_KEYS = {
    "name", "listen", "target", "cert", "key", "mutual_tls", "client_ca",
    "allow_anonymous_ping", "identity_map", "server_name", "proxy_protocol",
    "buffer_size", "connect_timeout", "https_status_page",
}
_CLIENT_TUNNEL_KEYS = {
    "name", "listen", "target", "ca_cert", "client_cert", "client_key",
    "sni", "ignore_server_cert_check", "buffer_size", "connect_timeout",
}


@dataclass
class TunnelSpec:
    """单条隧道的完整配置（server 与 client 字段合并，按模式取用）"""

    name: str = "default"
    listen_host: str = "0.0.0.0"
    listen_port: int = 25565
    target_host: str = "127.0.0.1"
    target_port: int = 25565

    # --- server 侧 TLS ---
    cert_file: Optional[str] = None
    key_file: Optional[str] = None
    mutual_tls: bool = False
    client_ca_file: Optional[str] = None
    allow_anonymous_ping: bool = True
    identity_map_file: Optional[str] = None
    identity_store: Optional["IdentityStore"] = None  # 运行时加载的 IdentityStore 实例（非序列化）
    https_status_page: bool = False  # 浏览器经 ALPN 访问时返回 HTTPS 提示页（默认关闭）

    # --- client 侧 TLS ---
    ca_file: Optional[str] = None
    client_cert_file: Optional[str] = None
    client_key_file: Optional[str] = None
    ignore_server_cert_check: bool = False
    sni: Optional[str] = None

    # --- 隧道行为（两侧共用） ---
    proxy_protocol: bool = False
    buffer_size: int = 65536            # 统一 64KB，避免碎片化 TLS 记录
    connect_timeout: float = 10.0       # 后端 TCP 连接超时（秒）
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
    tunnels: List[TunnelSpec] = field(default_factory=list)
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


# ---------------------------------------------------------------------------
# 配置文件加载（TOML / 内置 tomllib）
# ---------------------------------------------------------------------------

def _load_identity_store(path: str, tunnel_name: str) -> "IdentityStore":
    """延迟导入并加载某条隧道的 IdentityStore（避免与 identity_store 的循环导入）。"""
    from tls_wrapper.identity_store import IdentityStore
    try:
        store = IdentityStore(path)
        store.load()
    except Exception as exc:  # noqa: BLE001 - 补充隧道名便于定位
        raise ValueError(f"隧道 '{tunnel_name}' 身份映射加载失败 ({path}): {exc}") from exc
    return store


def _tunnel_from_dict(raw: Dict[str, Any], defaults: Dict[str, Any], mode: str,
                      index: int) -> TunnelSpec:
    """
    从单个 [[tunnel]] 表构造 TunnelSpec。

    优先级：隧道键 > [defaults] 键 > 内置默认。
    校验：未知键、listen/target 必填、server 必填 cert/key。
    """
    allowed = _SERVER_TUNNEL_KEYS if mode == "server" else _CLIENT_TUNNEL_KEYS
    name = raw.get("name", f"tunnel-{index}")

    unknown = set(raw.keys()) - allowed
    if unknown:
        raise ValueError(
            f"隧道 '{name}' 包含未知配置键: {sorted(unknown)}（{mode} 模式允许: {sorted(allowed)}）"
        )

    def pick(key: str, default: Any) -> Any:
        if key in raw:
            return raw[key]
        if key in defaults:
            return defaults[key]
        return default

    # listen/target 必填（frp 风格：每条隧道显式声明本地/远端）
    if "listen" not in raw:
        raise ValueError(f"隧道 '{name}' 缺少必需的 'listen' 字段")
    if "target" not in raw:
        raise ValueError(f"隧道 '{name}' 缺少必需的 'target' 字段")
    listen_host, listen_port = _parse_address(str(raw["listen"]))
    target_host, target_port = _parse_address(str(raw["target"]))

    tunnel = TunnelSpec(
        name=str(name),
        listen_host=listen_host,
        listen_port=listen_port,
        target_host=target_host,
        target_port=target_port,
        proxy_protocol=bool(pick("proxy_protocol", False)),
        buffer_size=int(pick("buffer_size", 65536)),
        connect_timeout=float(pick("connect_timeout", 10.0)),
    )

    if mode == "server":
        tunnel.cert_file = pick("cert", None)
        tunnel.key_file = pick("key", None)
        if not tunnel.cert_file or not tunnel.key_file:
            raise ValueError(f"隧道 '{name}' 在 server 模式下必须提供 'cert' 与 'key'")
        tunnel.mutual_tls = bool(pick("mutual_tls", False))
        tunnel.client_ca_file = pick("client_ca", None)
        tunnel.allow_anonymous_ping = bool(pick("allow_anonymous_ping", True))
        tunnel.identity_map_file = pick("identity_map", None)
        tunnel.server_name = str(pick("server_name", "Minecraft Server"))
        tunnel.https_status_page = bool(pick("https_status_page", False))
        if tunnel.identity_map_file:
            tunnel.identity_store = _load_identity_store(tunnel.identity_map_file, name)
    else:  # client
        tunnel.ca_file = pick("ca_cert", None)
        tunnel.client_cert_file = pick("client_cert", None)
        tunnel.client_key_file = pick("client_key", None)
        tunnel.ignore_server_cert_check = bool(pick("ignore_server_cert_check", False))
        tunnel.sni = pick("sni", None)
        if not tunnel.ca_file and not tunnel.ignore_server_cert_check:
            raise ValueError(
                f"隧道 '{name}' client 模式需 'ca_cert'，或设 'ignore_server_cert_check = true'"
            )

    return tunnel


def load_config_file(path: str, mode: str) -> AppConfig:
    """
    加载 TOML 配置文件并构造 AppConfig（含 N 条隧道）。

    Args:
        path: 配置文件路径
        mode: "server" 或 "client"

    Returns:
        AppConfig: tunnels 填充完毕
    """
    if mode not in ("server", "client"):
        raise ValueError(f"内部错误：未知模式 {mode}")

    with open(path, "rb") as fh:
        data = tomllib.load(fh)

    log_raw = data.get("log", {})
    known_log = {"level", "file", "format", "date_format"}
    bad_log = set(log_raw.keys()) - known_log
    if bad_log:
        raise ValueError(f"[log] 段包含未知配置键: {sorted(bad_log)}")
    log = LogConfig(
        level=str(log_raw.get("level", "INFO")),
        file=log_raw.get("file"),
        format=str(log_raw.get("format", LogConfig.format)),
        date_format=str(log_raw.get("date_format", LogConfig.date_format)),
    )

    defaults = data.get("defaults", {})
    # [defaults] 只允许隧道级键
    allowed_defaults = _SERVER_TUNNEL_KEYS if mode == "server" else _CLIENT_TUNNEL_KEYS
    # 排除 name/listen/target：这些不应出现在 defaults（每条隧道必须显式）
    forbidden_in_defaults = {"name", "listen", "target"}
    bad_defaults = set(defaults.keys()) & forbidden_in_defaults
    if bad_defaults:
        raise ValueError(f"[defaults] 不允许包含 {sorted(bad_defaults)}")
    unknown_defaults = set(defaults.keys()) - allowed_defaults
    if unknown_defaults:
        raise ValueError(f"[defaults] 包含未知配置键: {sorted(unknown_defaults)}")

    raw_tunnels = data.get("tunnel", [])
    if not isinstance(raw_tunnels, list) or not raw_tunnels:
        raise ValueError("配置文件必须至少包含一条 [[tunnel]]")

    tunnels: List[TunnelSpec] = []
    seen_listeners = set()
    for i, raw in enumerate(raw_tunnels, start=1):
        t = _tunnel_from_dict(raw, defaults, mode, i)
        key = (t.listen_host, t.listen_port)
        if key in seen_listeners:
            raise ValueError(f"隧道 '{t.name}' 的 listen 地址重复: {t.listen_host}:{t.listen_port}")
        seen_listeners.add(key)
        tunnels.append(t)

    return AppConfig(tunnels=tunnels, log=log, mode=mode)


# ---------------------------------------------------------------------------
# 命令行解析
# ---------------------------------------------------------------------------

def parse_client_args(args: Optional[List[str]] = None) -> AppConfig:
    """解析客户端命令行参数（支持 --config 多隧道，或合成单隧道）。"""
    parser = argparse.ArgumentParser(
        prog="mc-tls-wrap-client",
        description="Minecraft MC-TLS-Wrap - 客户端模式"
    )

    parser.add_argument(
        "--config",
        help="TOML 配置文件路径（多隧道模式；提供时忽略下列连接参数）"
    )
    parser.add_argument("-s", "--server", help="远程MC-TLS-Wrap服务器地址 (host:port)")
    parser.add_argument("-l", "--listen", default="127.0.0.1:25565",
                        help="本地监听地址 (默认: 127.0.0.1:25565)")
    parser.add_argument("--ca-cert", help="CA证书文件路径（用于验证服务器证书）")
    parser.add_argument("--ignore-server-cert-check", action="store_true", default=False,
                        help="跳过服务器证书验证（不安全，仅用于本地测试）")
    parser.add_argument("--client-cert", help="客户端证书文件路径（用于mTLS双向验证）")
    parser.add_argument("--client-key", help="客户端私钥文件路径（用于mTLS双向验证）")
    parser.add_argument("--buffer-size", type=int, default=65536,
                        help="数据缓冲区大小（字节，默认: 65536）")
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        default="INFO", help="日志级别 (默认: INFO)")
    parser.add_argument("--log-file", help="日志输出文件路径（不指定则仅输出到控制台）")

    parsed = parser.parse_args(args)

    if parsed.config:
        config = load_config_file(parsed.config, "client")
        if parsed.log_level != "INFO":
            config.log.level = parsed.log_level
        if parsed.log_file:
            config.log.file = parsed.log_file
        return config

    if not parsed.server:
        parser.error("未提供 --config 时必须指定 -s/--server")

    server_host, server_port = _parse_address(parsed.server)
    listen_host, listen_port = _parse_address(parsed.listen)

    tunnel = TunnelSpec(
        name="cli",
        listen_host=listen_host, listen_port=listen_port,
        target_host=server_host, target_port=server_port,
        ca_file=parsed.ca_cert,
        client_cert_file=parsed.client_cert,
        client_key_file=parsed.client_key,
        ignore_server_cert_check=parsed.ignore_server_cert_check,
        buffer_size=parsed.buffer_size,
    )
    log = LogConfig(level=parsed.log_level, file=parsed.log_file)
    return AppConfig(tunnels=[tunnel], log=log, mode="client")


def parse_server_args(args: Optional[List[str]] = None) -> AppConfig:
    """解析服务器命令行参数（支持 --config 多隧道，或合成单隧道）。"""
    parser = argparse.ArgumentParser(
        prog="mc-tls-wrap-server",
        description="Minecraft MC-TLS-Wrap - 服务器模式"
    )

    parser.add_argument(
        "--config",
        help="TOML 配置文件路径（多隧道模式；提供时忽略下列连接参数）"
    )
    parser.add_argument("-l", "--listen", default="0.0.0.0:25565",
                        help="监听地址 (默认: 0.0.0.0:25565)")
    parser.add_argument("-t", "--target", default="127.0.0.1:25565",
                        help="目标Minecraft服务器地址 (默认: 127.0.0.1:25565)")
    parser.add_argument("--cert", help="TLS证书文件路径")
    parser.add_argument("--key", help="TLS私钥文件路径")
    parser.add_argument("--proxy-protocol", action="store_true", default=False,
                        help="启用Proxy Protocol v2（向后端传递真实客户端IP）")
    parser.add_argument("--mutual-tls", action="store_true", default=False,
                        help="启用双向TLS验证（mTLS），要求客户端提供有效证书")
    parser.add_argument("--client-ca",
                        help="客户端CA证书文件路径（用于mTLS验证客户端证书，不指定则使用系统CA）")
    parser.add_argument("--buffer-size", type=int, default=65536,
                        help="数据缓冲区大小（字节，默认: 65536）")
    parser.add_argument("--server-name", default="Minecraft Server",
                        help="服务器名称（踢出/状态消息中显示，默认: Minecraft Server）")
    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                        default="INFO", help="日志级别 (默认: INFO)")
    parser.add_argument("--no-anonymous-ping", action="store_true", default=False,
                        help="禁止无证书客户端查询服务器列表（Ping），默认允许")
    parser.add_argument("--identity-map",
                        help="证书身份映射JSON文件路径（用于mTLS证书与Minecraft用户的绑定验证）")
    parser.add_argument("--https-status-page", action="store_true", default=False,
                        help="启用HTTPS状态提示页：浏览器(ALPN=http/1.1)访问该端口时返回提示页（默认关闭）")
    parser.add_argument("--log-file", help="日志输出文件路径（不指定则仅输出到控制台）")

    parsed = parser.parse_args(args)

    if parsed.config:
        config = load_config_file(parsed.config, "server")
        if parsed.log_level != "INFO":
            config.log.level = parsed.log_level
        if parsed.log_file:
            config.log.file = parsed.log_file
        return config

    if not parsed.cert or not parsed.key:
        parser.error("未提供 --config 时必须指定 --cert 与 --key")

    listen_host, listen_port = _parse_address(parsed.listen)
    target_host, target_port = _parse_address(parsed.target)

    tunnel = TunnelSpec(
        name="cli",
        listen_host=listen_host, listen_port=listen_port,
        target_host=target_host, target_port=target_port,
        cert_file=parsed.cert, key_file=parsed.key,
        mutual_tls=parsed.mutual_tls,
        client_ca_file=parsed.client_ca,
        allow_anonymous_ping=not parsed.no_anonymous_ping,
        identity_map_file=parsed.identity_map,
        proxy_protocol=parsed.proxy_protocol,
        buffer_size=parsed.buffer_size,
        server_name=parsed.server_name,
        https_status_page=parsed.https_status_page,
    )
    if parsed.identity_map:
        tunnel.identity_store = _load_identity_store(parsed.identity_map, "cli")

    log = LogConfig(level=parsed.log_level, file=parsed.log_file)
    return AppConfig(tunnels=[tunnel], log=log, mode="server")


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
