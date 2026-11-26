"""
身份映射存储模块 (Identity Store)

管理 identity_map.json 文件的加载、查询、增删改操作。
支持数据校验和类型检查。

identity_map.json 格式:
{
  "version": 1,
  "auth_mode": "username",          // "username" | "uuid"
  "identities": {
    "sha256_<64位十六进制指纹>": {
      "owner": "持有人名称",
      "allowed_users": ["username1", "username2"],
      "allowed_uuids": ["uuid1", "uuid2"],
      "role": "角色(可选)",
      "comment": "备注(可选)"
    }
  }
}
"""

import json
import os
import copy
from typing import Optional

from .utils import get_logger

logger = get_logger(__name__)

# 支持的认证模式
VALID_AUTH_MODES = ("username", "uuid")
# 支持的顶层 key 字段（非 identity 条目）
# version=1 的兼容性标记，目前仅支持 1
SUPPORTED_VERSION = 1


class IdentityEntry:
    """
    单个身份条目。

    Attributes:
        fingerprint: 证书 SHA-256 指纹 (含 "sha256_" 前缀)。
        owner: 证书持有人名称（用于显示）。
        allowed_users: 允许的用户名列表。
        allowed_uuids: 允许的 UUID 列表（字符串格式）。
        role: 角色标签（可选）。
        comment: 备注信息（可选）。
    """

    def __init__(
        self,
        fingerprint: str,
        owner: str = "",
        allowed_users: Optional[list[str]] = None,
        allowed_uuids: Optional[list[str]] = None,
        role: str = "",
        comment: str = "",
    ):
        self.fingerprint = fingerprint
        self.owner = owner
        self.allowed_users = allowed_users or []
        self.allowed_uuids = allowed_uuids or []
        self.role = role
        self.comment = comment

    def to_dict(self) -> dict:
        """序列化为字典（用于 JSON 输出）。"""
        d: dict = {
            "owner": self.owner,
            "allowed_users": self.allowed_users,
            "allowed_uuids": self.allowed_uuids,
        }
        if self.role:
            d["role"] = self.role
        if self.comment:
            d["comment"] = self.comment
        return d

    @classmethod
    def from_dict(cls, fingerprint: str, data: dict) -> "IdentityEntry":
        """
        从字典创建身份条目。

        Args:
            fingerprint: 证书指纹。
            data: 字典数据。

        Returns:
            IdentityEntry: 创建的身份条目。
        """
        return cls(
            fingerprint=fingerprint,
            owner=data.get("owner", ""),
            allowed_users=data.get("allowed_users", []),
            allowed_uuids=data.get("allowed_uuids", []),
            role=data.get("role", ""),
            comment=data.get("comment", ""),
        )

    def __repr__(self) -> str:
        return (
            f"IdentityEntry(fingerprint={self.fingerprint[:16]}..., "
            f"owner={self.owner!r}, "
            f"users={len(self.allowed_users)}, "
            f"uuids={len(self.allowed_uuids)})"
        )


class IdentityStore:
    """
    身份映射存储。

    管理 identity_map.json 文件的加载、查询和修改。

    Attributes:
        file_path: JSON 文件路径。
        auth_mode: 认证模式 ("username" 或 "uuid")。
        _entries: 证书指纹 → IdentityEntry 的映射。
        _dirty: 是否需要写回文件。
    """

    def __init__(self, file_path: str):
        self.file_path = file_path
        self.auth_mode: str = "username"
        self._entries: dict[str, IdentityEntry] = {}
        self._dirty: bool = False

    # ── 加载/持久化 ──────────────────────────────────────────

    def load(self) -> None:
        """
        从文件加载身份映射。

        如果文件不存在，创建默认的空映射文件。
        """
        if not os.path.exists(self.file_path):
            logger.info(f"身份映射文件不存在，将创建默认文件: {self.file_path}")
            self._write_default()
            return

        try:
            with open(self.file_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.error(f"读取身份映射文件失败: {e}")
            raise ValueError(f"无法解析身份映射文件 {self.file_path}: {e}")

        self._validate_top_level(raw)

        self.auth_mode = raw.get("auth_mode", "username")
        identities_raw = raw.get("identities", {})

        self._entries = {}
        for fingerprint, entry_data in identities_raw.items():
            if not isinstance(entry_data, dict):
                logger.warning(f"跳过无效的身份条目: {fingerprint}")
                continue
            try:
                self._entries[fingerprint] = IdentityEntry.from_dict(
                    fingerprint, entry_data
                )
            except Exception as e:
                logger.warning(f"解析身份条目 {fingerprint[:16]}... 失败: {e}")

        logger.info(
            f"已加载身份映射: {len(self._entries)} 个条目, "
            f"认证模式: {self.auth_mode}"
        )

    def save(self) -> None:
        """将当前状态写回文件。"""
        data = self._build_dict()
        try:
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            self._dirty = False
            logger.info(f"身份映射已保存: {self.file_path}")
        except OSError as e:
            logger.error(f"保存身份映射文件失败: {e}")
            raise

    def _write_default(self) -> None:
        """写入默认的空身份映射文件。"""
        data = self._build_dict()
        try:
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            logger.info(f"已创建默认身份映射文件: {self.file_path}")
        except OSError as e:
            logger.error(f"创建默认身份映射文件失败: {e}")
            raise

    def _build_dict(self) -> dict:
        """构建完整的字典用于序列化。"""
        identities = {
            fp: entry.to_dict()
            for fp, entry in sorted(self._entries.items())
        }
        return {
            "version": SUPPORTED_VERSION,
            "auth_mode": self.auth_mode,
            "identities": identities,
        }

    @staticmethod
    def _validate_top_level(raw: dict) -> None:
        """验证顶层数据结构。"""
        if not isinstance(raw, dict):
            raise ValueError("身份映射文件顶层必须是一个 JSON 对象")

        version = raw.get("version", 1)
        if version != SUPPORTED_VERSION:
            logger.warning(
                f"不支持的身份映射版本 {version}，"
                f"当前支持版本 {SUPPORTED_VERSION}"
            )

        auth_mode = raw.get("auth_mode", "username")
        if auth_mode not in VALID_AUTH_MODES:
            raise ValueError(
                f"无效的认证模式 '{auth_mode}'，"
                f"支持的值为 {VALID_AUTH_MODES}"
            )

    # ── 查询 ────────────────────────────────────────────────

    def get(self, fingerprint: str) -> Optional[IdentityEntry]:
        """
        根据证书指纹查询身份条目。

        Args:
            fingerprint: 证书指纹（含 "sha256_" 前缀）。

        Returns:
            Optional[IdentityEntry]: 找到的条目，或 None。
        """
        return self._entries.get(fingerprint)

    def has(self, fingerprint: str) -> bool:
        """检查指纹是否存在。"""
        return fingerprint in self._entries

    def list_all(self) -> dict[str, IdentityEntry]:
        """返回所有条目的浅拷贝字典。"""
        return dict(self._entries)

    @property
    def count(self) -> int:
        """条目数量。"""
        return len(self._entries)

    # ── 修改 ────────────────────────────────────────────────

    def add_or_update(self, entry: IdentityEntry) -> None:
        """
        添加或更新身份条目。

        Args:
            entry: 身份条目。
        """
        self._entries[entry.fingerprint] = entry
        self._dirty = True
        logger.info(
            f"身份条目已{'更新' if entry.fingerprint in self._entries else '添加'}: "
            f"{entry}"
        )

    def remove(self, fingerprint: str) -> bool:
        """
        删除身份条目。

        Args:
            fingerprint: 证书指纹。

        Returns:
            bool: 是否成功删除。
        """
        if fingerprint in self._entries:
            del self._entries[fingerprint]
            self._dirty = True
            logger.info(f"已删除身份条目: {fingerprint[:16]}...")
            return True
        logger.warning(f"未找到要删除的身份条目: {fingerprint[:16]}...")
        return False

    def set_auth_mode(self, mode: str) -> None:
        """
        设置认证模式。

        Args:
            mode: "username" 或 "uuid"。
        """
        if mode not in VALID_AUTH_MODES:
            raise ValueError(f"无效的认证模式 '{mode}'")
        self.auth_mode = mode
        self._dirty = True

    # ── 校验 ────────────────────────────────────────────────

    def validate_entry(self, entry: IdentityEntry) -> list[str]:
        """
        校验身份条目的合法性。

        Args:
            entry: 要校验的身份条目。

        Returns:
            list[str]: 错误消息列表，空列表表示合法。
        """
        errors: list[str] = []

        if not entry.fingerprint.startswith("sha256_"):
            errors.append(f"指纹必须以 'sha256_' 开头")

        if not entry.owner:
            errors.append("持有人名称不能为空")

        if not entry.allowed_users and not entry.allowed_uuids:
            errors.append("至少需要指定 allowed_users 或 allowed_uuids 之一")

        return errors
