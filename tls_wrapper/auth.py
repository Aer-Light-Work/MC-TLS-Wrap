"""
认证与身份模块 (Certificate-Bound Identity)

提供证书指纹提取、UUID 解析策略、Login Start 验证等核心身份认证功能。

体系结构:
  UUIDResolver (抽象基类)          ← 策略接口，可扩展
    ├── OfflineResolver             ← 第一阶段: 离线 UUID v3 计算
    └── MojangResolver (未来)       ← 第二阶段: Mojang API 正版 UUID 查询

  get_peer_cert_fingerprint()      ← 从 SSL 套接字提取对端证书 SHA-256 指纹
  verify_login_identity()          ← 主验证函数: 用户名/UUID vs 身份映射
"""

import hashlib
import uuid
import ssl
from abc import ABC, abstractmethod
from typing import Optional

from .utils import get_logger

logger = get_logger(__name__)


# ============================================
# UUID 解析策略接口
# ============================================

class UUIDResolver(ABC):
    """UUID 解析策略的抽象基类"""

    @abstractmethod
    def resolve(self, username: str) -> Optional[uuid.UUID]:
        """
        根据用户名解析 UUID。

        Args:
            username: Minecraft 用户名。

        Returns:
            Optional[uuid.UUID]: 解析出的 UUID，失败时返回 None。
        """
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        """返回此解析器的名称，用于日志和显示。"""
        ...


class OfflineResolver(UUIDResolver):
    """
    Minecraft 离线模式 UUID 解析器。

    计算方式: UUID = MD5("OfflinePlayer:<username>")
    与 Java 版 UUID.nameUUIDFromBytes("OfflinePlayer:<username>".getBytes("UTF-8")) 一致。
    """

    @property
    def name(self) -> str:
        return "offline"

    def resolve(self, username: str) -> uuid.UUID:
        """
        计算离线模式 UUID。

        Args:
            username: Minecraft 用户名。

        Returns:
            uuid.UUID: 离线模式 UUID v3。
        """
        digest = hashlib.md5(f"OfflinePlayer:{username}".encode("utf-8")).digest()
        digest_ba = bytearray(digest)
        # 设置 UUID version=3 (由 MD5 派生的基于名称的 UUID)
        digest_ba[6] = (digest_ba[6] & 0x0f) | 0x30
        # 设置 UUID variant (RFC 4122)
        digest_ba[8] = (digest_ba[8] & 0x3f) | 0x80
        return uuid.UUID(bytes=bytes(digest_ba))


# ============================================
# 证书指纹提取
# ============================================

def get_peer_cert_fingerprint(ssl_sock: ssl.SSLSocket) -> Optional[str]:
    """
    从 SSL 套接字提取对端证书的 SHA-256 指纹。

    返回格式: "sha256_" + 64 位小写十六进制字符串。
    例如: "sha256_a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890"

    Args:
        ssl_sock: 已完成握手的 SSL 套接字。

    Returns:
        Optional[str]: 格式化的指纹字符串，无法获取时返回 None。
    """
    try:
        cert_bin = ssl_sock.getpeercert(binary_form=True)
        if not cert_bin:
            logger.warning("无法获取对端证书: getpeercert() 返回空")
            return None
        digest = hashlib.sha256(cert_bin).hexdigest()
        return f"sha256_{digest}"
    except (ssl.SSLError, ValueError, OSError) as e:
        logger.warning(f"提取对端证书指纹失败: {e}")
        return None


# ============================================
# 登录身份验证
# ============================================

def verify_username(
    claimed_username: str,
    allowed_users: list[str],
    owner: str,
    auth_mode: str,
) -> tuple[bool, str]:
    """
    验证声称的用户名是否在允许列表中。

    Args:
        claimed_username: 客户端声明的 Minecraft 用户名。
        allowed_users: 此证书允许的用户名列表。
        owner: 证书持有人名称。
        auth_mode: 认证模式 ("username" 或 "uuid")。

    Returns:
        tuple[bool, str]: (是否通过, 踢出理由/空字符串)
    """
    if claimed_username in allowed_users:
        return True, ""

    reason = (
        f"§c身份验证失败\n\n"
        f"§7证书持有人: §f{owner}\n"
        f"§7声称的用户名: §f{claimed_username}\n"
        f"§7允许的用户: §f{', '.join(allowed_users) if allowed_users else '(无)'}\n\n"
        f"§e此证书未授权使用用户名 '{claimed_username}'。\n"
        f"§e请使用正确的账号登录，或联系管理员更新身份映射。"
    )
    return False, reason


def verify_uuid(
    claimed_username: str,
    claimed_uuid: uuid.UUID,
    allowed_uuids: list[str],
    owner: str,
    auth_mode: str,
) -> tuple[bool, str]:
    """
    验证声称的 UUID 是否在允许列表中。

    Args:
        claimed_username: 客户端声明的 Minecraft 用户名。
        claimed_uuid: 根据用户名解析出的 UUID。
        allowed_uuids: 此证书允许的 UUID 列表（字符串格式）。
        owner: 证书持有人名称。
        auth_mode: 认证模式 ("username" 或 "uuid")。

    Returns:
        tuple[bool, str]: (是否通过, 踢出理由/空字符串)
    """
    claimed_uuid_str = str(claimed_uuid)

    if claimed_uuid_str in allowed_uuids:
        return True, ""

    reason = (
        f"§c身份验证失败\n\n"
        f"§7证书持有人: §f{owner}\n"
        f"§7声称的用户名: §f{claimed_username}\n"
        f"§7计算出的 UUID: §f{claimed_uuid_str}\n"
        f"§7允许的 UUID: §f{', '.join(allowed_uuids) if allowed_uuids else '(无)'}\n\n"
        f"§e此证书未授权使用用户名 '{claimed_username}'。\n"
        f"§e请使用正确的账号登录，或联系管理员更新身份映射。"
    )
    return False, reason


def build_kick_message_json(
    reason: str,
) -> str:
    """
    将纯文本踢出理由封装为 Minecraft 聊天组件 JSON。

    Args:
        reason: 纯文本踢出消息（含 § 颜色代码）。

    Returns:
        str: Minecraft 聊天组件 JSON 字符串。
    """
    import json
    return json.dumps({"text": reason}, ensure_ascii=False)
