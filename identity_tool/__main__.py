"""
身份映射管理工具 - 命令行接口

子命令:
  show    显示证书指纹
  add     添加/更新身份绑定
  remove  删除身份绑定
  list    列出所有身份绑定
"""

import argparse
import hashlib
import os
import sys

# 将项目根目录加入 sys.path，以便导入 tls_wrapper 模块
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tls_wrapper.identity_store import IdentityEntry, IdentityStore
from tls_wrapper.utils import get_logger

logger = get_logger("identity_tool")


# ============================================
# 证书指纹提取
# ============================================

def extract_fingerprint(cert_path: str) -> str:
    """
    从 PEM 证书文件中提取 SHA-256 指纹。

    Args:
        cert_path: 证书文件路径。

    Returns:
        str: 格式化的指纹字符串 (sha256_<hex>)。

    Raises:
        FileNotFoundError: 文件不存在。
        ValueError: 无法解析证书。
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    with open(cert_path, "rb") as f:
        cert_data = f.read()

    try:
        cert = x509.load_pem_x509_certificate(cert_data)
    except Exception:
        try:
            cert = x509.load_der_x509_certificate(cert_data)
        except Exception as e:
            raise ValueError(f"无法解析证书文件: {e}")

    # 使用 public_bytes(Encoding.DER) 替代 tobytes()，兼容新版 cryptography
    cert_bin = cert.public_bytes(serialization.Encoding.DER)
    digest = hashlib.sha256(cert_bin).hexdigest()
    return f"sha256_{digest}"


# ============================================
# 子命令: show
# ============================================

def cmd_show(args: argparse.Namespace) -> None:
    """显示证书指纹"""
    try:
        fingerprint = extract_fingerprint(args.cert)
        print(f"证书: {args.cert}")
        print(f"SHA-256 指纹: {fingerprint}")
    except (FileNotFoundError, ValueError) as e:
        print(f"错误: {e}", file=sys.stderr)
        sys.exit(1)


# ============================================
# 子命令: add
# ============================================

def cmd_add(args: argparse.Namespace) -> None:
    """添加/更新身份绑定"""
    # 确定 Map 文件路径
    map_path = args.map or "identity_map.json"

    # 加载或创建 IdentityStore
    store = IdentityStore(map_path)
    if os.path.exists(map_path):
        store.load()

    # 获取指纹
    if args.cert:
        try:
            fingerprint = extract_fingerprint(args.cert)
        except (FileNotFoundError, ValueError) as e:
            print(f"错误: 无法从证书提取指纹: {e}", file=sys.stderr)
            sys.exit(1)
    elif args.fingerprint:
        fingerprint = args.fingerprint
    else:
        print("错误: 必须指定 --cert 或 --fingerprint", file=sys.stderr)
        sys.exit(1)

    # 校验指纹格式
    if not fingerprint.startswith("sha256_"):
        print("错误: 指纹必须以 'sha256_' 开头", file=sys.stderr)
        sys.exit(1)

    # 构建身份条目
    entry = IdentityEntry(
        fingerprint=fingerprint,
        owner=args.owner or args.user or "",
        allowed_users=args.user or [],
        allowed_uuids=args.uuid or [],
        role=args.role or "",
        comment=args.comment or "",
    )

    # 校验
    errors = store.validate_entry(entry)
    if errors:
        for err in errors:
            print(f"错误: {err}", file=sys.stderr)
        sys.exit(1)

    # 添加/更新
    store.add_or_update(entry)
    store.save()

    print(f"✅ 身份绑定已{'更新' if store.has(fingerprint) else '添加'}")
    print(f"  指纹: {fingerprint}")
    print(f"  持有人: {entry.owner}")
    if entry.allowed_users:
        print(f"  允许的用户: {', '.join(entry.allowed_users)}")
    if entry.allowed_uuids:
        print(f"  允许的 UUID: {', '.join(entry.allowed_uuids)}")


# ============================================
# 子命令: remove
# ============================================

def cmd_remove(args: argparse.Namespace) -> None:
    """删除身份绑定"""
    map_path = args.map or "identity_map.json"
    fingerprint = args.fingerprint

    if not os.path.exists(map_path):
        print(f"错误: 身份映射文件不存在: {map_path}", file=sys.stderr)
        sys.exit(1)

    store = IdentityStore(map_path)
    store.load()

    if store.remove(fingerprint):
        store.save()
        print(f"✅ 已删除身份绑定: {fingerprint[:20]}...")
    else:
        print(f"❌ 未找到身份绑定: {fingerprint[:20]}...", file=sys.stderr)
        sys.exit(1)


# ============================================
# 子命令: list
# ============================================

def cmd_list(args: argparse.Namespace) -> None:
    """列出所有身份绑定"""
    map_path = args.map or "identity_map.json"

    if not os.path.exists(map_path):
        print(f"身份映射文件不存在: {map_path}")
        return

    store = IdentityStore(map_path)
    store.load()

    print(f"身份映射文件: {map_path}")
    print(f"认证模式: {store.auth_mode}")
    print(f"条目数: {store.count}")
    print()

    if store.count == 0:
        print("(空)")
        return

    for i, (fp, entry) in enumerate(store.list_all().items(), 1):
        print(f"{i}. 指纹: {fp}")
        print(f"   持有人: {entry.owner}")
        if entry.allowed_users:
            print(f"   允许的用户: {', '.join(entry.allowed_users)}")
        if entry.allowed_uuids:
            print(f"   允许的 UUID: {', '.join(entry.allowed_uuids)}")
        if entry.role:
            print(f"   角色: {entry.role}")
        if entry.comment:
            print(f"   备注: {entry.comment}")
        print()


# ============================================
# 主入口
# ============================================

def main() -> None:
    """CLI 主入口"""
    parser = argparse.ArgumentParser(
        prog="identity-tool",
        description="MC-TLS-Wrap 身份映射管理工具",
    )
    parser.add_argument(
        "--map",
        default=None,
        help="身份映射 JSON 文件路径 (默认: ./identity_map.json)",
    )

    subparsers = parser.add_subparsers(dest="command", help="子命令")

    # show 子命令
    show_parser = subparsers.add_parser("show", help="显示证书的 SHA-256 指纹")
    show_parser.add_argument("--cert", required=True, help="证书文件路径")
    show_parser.set_defaults(func=cmd_show)

    # add 子命令
    add_parser = subparsers.add_parser("add", help="添加/更新身份绑定")
    add_parser.add_argument(
        "--cert", default=None,
        help="客户端证书文件路径 (与 --fingerprint 二选一)",
    )
    add_parser.add_argument(
        "--fingerprint", default=None,
        help="证书 SHA-256 指纹 (与 --cert 二选一)",
    )
    add_parser.add_argument("--user", action="append", default=[], help="允许的用户名 (可多次指定)")
    add_parser.add_argument("--uuid", action="append", default=[], help="允许的 UUID (可多次指定)")
    add_parser.add_argument("--owner", default=None, help="证书持有人名称")
    add_parser.add_argument("--role", default=None, help="角色标签 (可选)")
    add_parser.add_argument("--comment", default=None, help="备注信息 (可选)")
    add_parser.set_defaults(func=cmd_add)

    # remove 子命令
    remove_parser = subparsers.add_parser("remove", help="删除身份绑定")
    remove_parser.add_argument("--fingerprint", required=True, help="证书 SHA-256 指纹")
    remove_parser.set_defaults(func=cmd_remove)

    # list 子命令
    list_parser = subparsers.add_parser("list", help="列出所有身份绑定")
    list_parser.set_defaults(func=cmd_list)

    # 解析参数
    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(1)

    # 执行子命令
    args.func(args)


if __name__ == "__main__":
    main()
