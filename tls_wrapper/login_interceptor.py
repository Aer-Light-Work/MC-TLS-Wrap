"""
登录拦截器模块 (Login Interceptor)

在 TLS Wrapper 服务器端拦截 Minecraft 登录流程，验证客户端证书
与声明的用户名/UUID 是否匹配 identity_map 中的身份绑定。

工作流程:
  TLS 握手完成
    │
    ├─ [1] 提取对端证书 SHA-256 指纹
    │
    ├─ [2] 从 TLS 套接字读取第一个 MC 数据包 (Handshake)
    │      └─ 如果 next_state == LOGIN → 继续
    │         └─ 如果 next_state == STATUS → 直接放行
    │
    ├─ [3] 读取第二个 MC 数据包 (Login Start)
    │      └─ 提取 username
    │
    └─ [4] 查询 IdentityStore 验证
           ├─ 通过 → 将缓冲数据写入后端 TCP 连接，启动透明转发
           └─ 失败 → 发送 Login Disconnect → 关闭连接
"""

import socket
import ssl
from typing import Optional, Tuple

from .auth import (
    OfflineResolver,
    UUIDResolver,
    build_kick_message_json,
    get_peer_cert_fingerprint,
    verify_username,
    verify_uuid,
)
from .identity_store import IdentityStore
from .minecraft_protocol import (
    LOGIN_DISCONNECT_PACKET_ID,
    parse_handshake,
    parse_login_start,
    read_packet,
    send_packet,
    write_string,
)
from .utils import get_logger

logger = get_logger(__name__)


class LoginInterceptorResult:
    """
    登录拦截结果。

    Attributes:
        allowed: 是否允许登录。
        kick_message_json: 如果不允许，踢出消息的 JSON 字符串。
        username: 声称的用户名。
        fingerprint: 证书指纹。
        identity_verified: 是否执行了身份验证（False 表示 STATUS Ping 连接，跳过验证）。
    """

    def __init__(
        self,
        allowed: bool,
        username: str = "",
        fingerprint: str = "",
        kick_message_json: str = "",
        identity_verified: bool = False,
    ):
        self.allowed = allowed
        self.username = username
        self.fingerprint = fingerprint
        self.kick_message_json = kick_message_json
        self.identity_verified = identity_verified

    def __repr__(self) -> str:
        status = "✅ 允许" if self.allowed else "❌ 拒绝"
        return f"LoginInterceptorResult({status}, user={self.username!r})"


def intercept_login(
    tls_sock: ssl.SSLSocket,
    identity_store: IdentityStore,
    uuid_resolver: Optional[UUIDResolver] = None,
) -> Tuple[Optional[LoginInterceptorResult], Optional[bytes], Optional[bytes]]:
    """
    执行完整的登录拦截流程。

    从 TLS 套接字读取 Handshake + Login Start 包，验证身份。
    无论验证通过还是失败，都返回缓冲的数据包字节，
    以便调用者可以转发给后端（通过时）或忽略（失败时已发送踢出）。

    Args:
        tls_sock: 已完成 TLS 握手的 TLS 套接字。
        identity_store: 已加载的身份映射存储。
        uuid_resolver: UUID 解析器。如果为 None 且 auth_mode 为 "uuid"，则使用 OfflineResolver。

    Returns:
        Tuple[Optional[LoginInterceptorResult], Optional[bytes], Optional[bytes]]:
            (结果, 握手包体字节, Login Start 包体字节)
            在身份验证失败时，结果会包含踢出消息。
            如果连接在读取包之前就关闭了，所有值可能为 None。
    """
    try:
        # [1] 提取证书指纹
        fingerprint = get_peer_cert_fingerprint(tls_sock)
        if not fingerprint:
            logger.warning("无法提取对端证书指纹，拒绝连接")
            kick_json = build_kick_message_json(
                "§c身份验证失败\n\n§e无法获取您的客户端证书。\n"
                "§e请确您持了有效的 TLS 客户端证书。"
            )
            return (
                LoginInterceptorResult(allowed=False, kick_message_json=kick_json),
                None,
                None,
            )

        # [2] 读取 Handshake 包
        handshake_data = read_packet(tls_sock)
        handshake = parse_handshake(handshake_data)

        if handshake is None:
            logger.warning(f"指纹 {fingerprint[:16]}...: 无法解析握手包")
            # 发送通用踢出
            kick_json = build_kick_message_json(
                "§c连接错误\n\n§e无法解析您的握手数据。"
            )
            return (
                LoginInterceptorResult(
                    allowed=False,
                    fingerprint=fingerprint,
                    kick_message_json=kick_json,
                ),
                handshake_data,
                None,
            )

        logger.info(
            f"指纹 {fingerprint[:16]}...: "
            f"握手 (协议={handshake.protocol_version}, "
            f"地址={handshake.server_address}:{handshake.server_port}, "
            f"状态={'Ping' if handshake.is_status() else 'Login'})"
        )

        # 如果是 Status Ping，直接放行（不做身份验证）
        if handshake.is_status():
            logger.debug(f"指纹 {fingerprint[:16]}...: 状态查询，跳过身份验证")
            return (
                LoginInterceptorResult(
                    allowed=True, fingerprint=fingerprint, username="",
                    identity_verified=False,
                ),
                handshake_data,
                None,
            )

        # [3] 读取 Login Start 包
        login_start_data = read_packet(tls_sock)
        login_start = parse_login_start(login_start_data)

        if login_start is None:
            logger.warning(f"指纹 {fingerprint[:16]}...: 无法解析 Login Start 包")
            kick_json = build_kick_message_json(
                "§c连接错误\n\n§e无法解析登录数据。"
            )
            return (
                LoginInterceptorResult(
                    allowed=False,
                    fingerprint=fingerprint,
                    kick_message_json=kick_json,
                ),
                handshake_data,
                login_start_data,
            )

        username = login_start.username
        logger.info(
            f"指纹 {fingerprint[:16]}...: "
            f"Login Start 用户名: {username}"
        )

        # [4] 查询 IdentityStore 验证
        entry = identity_store.get(fingerprint)

        if entry is None:
            # 证书未在 identity_map 中注册
            logger.warning(
                f"指纹 {fingerprint[:16]}...: "
                f"未在身份映射中找到此证书，拒绝用户 {username}"
            )
            kick_json = build_kick_message_json(
                "§c身份验证失败\n\n"
                f"§7此客户端证书 (指纹: §f{fingerprint[:20]}...§7)\n"
                f"§7未被授权连接此服务器。\n\n"
                f"§e请联系管理员将此证书添加到身份映射中。"
            )
            return (
                LoginInterceptorResult(
                    allowed=False,
                    fingerprint=fingerprint,
                    username=username,
                    kick_message_json=kick_json,
                ),
                handshake_data,
                login_start_data,
            )

        # 进行身份验证
        if identity_store.auth_mode == "username":
            allowed, reason = verify_username(
                username, entry.allowed_users, entry.owner, identity_store.auth_mode
            )
        else:
            # UUID 模式
            resolver = uuid_resolver or OfflineResolver()
            try:
                claimed_uuid = resolver.resolve(username)
                if claimed_uuid is None:
                    raise ValueError("UUID 解析返回空结果")
            except Exception as e:
                logger.error(f"UUID 解析失败: {e}")
                kick_json = build_kick_message_json(
                    "§c身份验证失败\n\n§eUUID 解析时发生错误。"
                )
                return (
                    LoginInterceptorResult(
                        allowed=False,
                        fingerprint=fingerprint,
                        username=username,
                        kick_message_json=kick_json,
                    ),
                    handshake_data,
                    login_start_data,
                )

            allowed, reason = verify_uuid(
                username,
                claimed_uuid,
                entry.allowed_uuids,
                entry.owner,
                identity_store.auth_mode,
            )

        if allowed:
            logger.info(
                f"指纹 {fingerprint[:16]}...: "
                f"✅ 身份验证通过 (用户={username}, 持有人={entry.owner})"
            )
            return (
                LoginInterceptorResult(
                    allowed=True,
                    fingerprint=fingerprint,
                    username=username,
                    identity_verified=True,
                ),
                handshake_data,
                login_start_data,
            )
        else:
            # 验证失败，发送 Login Disconnect
            kick_json = build_kick_message_json(reason)
            logger.warning(
                f"指纹 {fingerprint[:16]}...: "
                f"❌ 身份验证失败 (用户={username}, 持有人={entry.owner})"
            )
            return (
                LoginInterceptorResult(
                    allowed=False,
                    fingerprint=fingerprint,
                    username=username,
                    kick_message_json=kick_json,
                    identity_verified=True,
                ),
                handshake_data,
                login_start_data,
            )

    except (ConnectionError, OSError, ValueError) as e:
        logger.debug(f"登录拦截过程中连接断开: {e}")
        return None, None, None


def write_login_disconnect(tls_sock: socket.socket, kick_json: str) -> None:
    """
    向 TLS 套接字发送 Login Disconnect 包。

    Args:
        tls_sock: TLS 套接字。
        kick_json: Minecraft 聊天组件 JSON 字符串。
    """
    try:
        send_packet(tls_sock, LOGIN_DISCONNECT_PACKET_ID, write_string(kick_json))
        logger.info("已发送 Login Disconnect (身份验证失败)")
    except OSError as e:
        logger.debug(f"发送 Login Disconnect 失败: {e}")
