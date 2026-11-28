"""
证书生成工具

提供交互式和命令行证书生成功能：
- 支持 RSA 和 Ed25519 密钥类型
- 支持创建 CA 根证书
- 支持在 CA 下签发下级（服务器/客户端）证书
- 支持自定义 SAN/DNS 扩展
- 默认添加 localhost 和 127.0.0.1 到 SAN 中
"""

import argparse
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Optional, Tuple, Union

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    # ec/utils 在下方字符串类型别名中被引用，静态检查视为未用；此处仅探测可用性
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, utils  # noqa: F401
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


# ============================================
# 类型别名
# ============================================

PrivateKeyType = Union[
    'rsa.RSAPrivateKey',
    'ed25519.Ed25519PrivateKey',
]


@dataclass
class CertificateConfig:
    """证书配置"""
    # 主题信息
    common_name: str = "localhost"           # 通用名称 (CN)
    organization: str = "MC-TLS-Wrap"           # 组织 (O)
    organization_unit: str = "Development"   # 组织单位 (OU)
    country: str = "CN"                      # 国家 (C)
    state: str = ""                          # 省/州 (ST)
    locality: str = ""                       # 城市 (L)
    email: str = ""                          # 邮箱

    # SAN (Subject Alternative Name)
    san_dns: List[str] = field(default_factory=lambda: ["localhost"])
    san_ip: List[str] = field(default_factory=lambda: ["127.0.0.1"])

    # 证书参数
    valid_days: int = 365 * 2                # 有效期（天），默认2年
    key_type: str = "rsa"                    # 密钥类型: rsa 或 ed25519
    key_size: int = 2048                     # RSA密钥大小（Ed25519 忽略此项）

    # CA 相关
    is_ca: bool = False                      # 是否是 CA 证书

    # 输出路径
    output_dir: str = "./certs"
    cert_filename: str = "server.crt"
    key_filename: str = "server.key"


@dataclass
class CAConfig:
    """CA 证书配置（用于签发下级证书）"""
    ca_cert_path: str = ""                   # CA 证书文件路径
    ca_key_path: str = ""                    # CA 私钥文件路径


# ============================================
# 密钥生成
# ============================================

def generate_private_key(config: CertificateConfig) -> PrivateKeyType:
    """
    根据配置生成私钥

    Args:
        config: 证书配置对象

    Returns:
        私钥对象（RSA 或 Ed25519）
    """
    if not CRYPTO_AVAILABLE:
        raise ImportError("需要安装cryptography库: pip install cryptography")

    if config.key_type == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    else:
        # 默认 RSA
        return rsa.generate_private_key(
            public_exponent=65537,
            key_size=config.key_size,
        )


def load_private_key(key_path: str) -> PrivateKeyType:
    """
    从文件加载私钥

    Args:
        key_path: 私钥文件路径

    Returns:
        私钥对象
    """
    if not CRYPTO_AVAILABLE:
        raise ImportError("需要安装cryptography库: pip install cryptography")

    with open(key_path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_certificate(cert_path: str) -> x509.Certificate:
    """
    从文件加载证书

    Args:
        cert_path: 证书文件路径

    Returns:
        证书对象
    """
    if not CRYPTO_AVAILABLE:
        raise ImportError("需要安装cryptography库: pip install cryptography")

    with open(cert_path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


# ============================================
# 证书生成
# ============================================

def _get_signature_hash(private_key: PrivateKeyType):
    """
    根据私钥类型选择合适的签名哈希算法。
    Ed25519 不需要外部哈希（内部处理），返回 None。

    Args:
        private_key: 私钥对象

    Returns:
        哈希算法对象或 None
    """
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return None  # Ed25519 自带哈希
    return hashes.SHA256()


def _sign_certificate(cert_builder, private_key: PrivateKeyType) -> x509.Certificate:
    """
    用私钥签名证书构建器

    Args:
        cert_builder: CertificateBuilder 对象
        private_key: 签名用的私钥

    Returns:
        签名后的证书对象
    """
    sig_hash = _get_signature_hash(private_key)
    if sig_hash is None:
        # Ed25519: 不传 algorithm 参数
        return cert_builder.sign(private_key=private_key, algorithm=None)
    else:
        return cert_builder.sign(private_key=private_key, algorithm=sig_hash)


def generate_ca_certificate(config: CertificateConfig) -> Tuple[x509.Certificate, PrivateKeyType]:
    """
    生成 CA 根证书（自签名）

    CA 证书拥有 key_cert_sign 和 crl_sign 权限，
    BasicConstraints 设置 ca=True。

    Args:
        config: 证书配置

    Returns:
        (certificate, private_key) 元组
    """
    if not CRYPTO_AVAILABLE:
        raise ImportError("需要安装cryptography库: pip install cryptography")

    private_key = generate_private_key(config)
    subject = _build_subject_name(config)
    now = datetime.utcnow()

    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)           # CA 自签名：issuer == subject
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=config.valid_days))
    )

    # Basic Constraints: CA:TRUE
    cert_builder = cert_builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=0),
        critical=True
    )

    # Key Usage: 证书签名 + CRL 签名
    cert_builder = cert_builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=False,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True
    )

    # Subject Key Identifier
    cert_builder = cert_builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
        critical=False
    )

    # Authority Key Identifier（自签名：指向自身）
    cert_builder = cert_builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()),
        critical=False
    )

    certificate = _sign_certificate(cert_builder, private_key)
    return certificate, private_key


def generate_certificate(
    config: CertificateConfig,
    ca_cert: Optional[x509.Certificate] = None,
    ca_key: Optional[PrivateKeyType] = None,
) -> Tuple[x509.Certificate, PrivateKeyType]:
    """
    生成 TLS 证书（服务器/客户端）

    如果提供了 ca_cert 和 ca_key，则由 CA 签发（下级证书）。
    否则为自签名证书。

    Args:
        config: 证书配置
        ca_cert: CA 证书（可选，提供则由 CA 签发）
        ca_key:  CA 私钥（可选）

    Returns:
        (certificate, private_key) 元组
    """
    if not CRYPTO_AVAILABLE:
        raise ImportError("需要安装cryptography库: pip install cryptography")

    private_key = generate_private_key(config)
    subject = _build_subject_name(config)
    now = datetime.utcnow()

    # 签发者：如果有 CA 则使用 CA，否则自签名
    if ca_cert is not None:
        issuer = ca_cert.subject
        signing_key = ca_key
    else:
        issuer = subject
        signing_key = private_key

    cert_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=config.valid_days))
    )

    # SAN 扩展
    san_list = _build_san_extensions(config)
    if san_list:
        cert_builder = cert_builder.add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False
        )

    # Basic Constraints: CA:FALSE
    cert_builder = cert_builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True
    )

    # Key Usage
    cert_builder = cert_builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True
    )

    # Extended Key Usage: TLS 服务器 + 客户端认证
    cert_builder = cert_builder.add_extension(
        x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH,
            ExtendedKeyUsageOID.CLIENT_AUTH,
        ]),
        critical=False
    )

    # Subject Key Identifier
    cert_builder = cert_builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
        critical=False
    )

    # Authority Key Identifier
    if ca_cert is not None:
        cert_builder = cert_builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False
        )
    else:
        cert_builder = cert_builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()),
            critical=False
        )

    certificate = _sign_certificate(cert_builder, signing_key)
    return certificate, private_key


# ============================================
# 辅助函数
# ============================================

def _build_subject_name(config: CertificateConfig) -> x509.Name:
    """构建证书主题名称"""
    name_attributes = [
        x509.NameAttribute(NameOID.COMMON_NAME, config.common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, config.organization),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, config.organization_unit),
        x509.NameAttribute(NameOID.COUNTRY_NAME, config.country),
    ]

    if config.state:
        name_attributes.append(
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, config.state)
        )
    if config.locality:
        name_attributes.append(
            x509.NameAttribute(NameOID.LOCALITY_NAME, config.locality)
        )
    if config.email:
        name_attributes.append(
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, config.email)
        )

    return x509.Name(name_attributes)


def _build_san_extensions(config: CertificateConfig) -> list:
    """构建 SAN 扩展列表"""
    san_list = []

    for dns_name in config.san_dns:
        san_list.append(x509.DNSName(dns_name))

    from ipaddress import ip_address
    for ip_addr in config.san_ip:
        try:
            addr = ip_address(ip_addr)
            san_list.append(x509.IPAddress(addr))
        except ValueError:
            san_list.append(x509.DNSName(ip_addr))

    return san_list


def save_certificate(
    certificate: x509.Certificate,
    private_key: PrivateKeyType,
    output_dir: str,
    cert_filename: str = "server.crt",
    key_filename: str = "server.key",
) -> Tuple[str, str]:
    """
    保存证书和私钥到文件

    Returns:
        (cert_path, key_path) 文件路径
    """
    if not CRYPTO_AVAILABLE:
        raise ImportError("需要安装cryptography库: pip install cryptography")

    os.makedirs(output_dir, exist_ok=True)

    cert_path = os.path.join(output_dir, cert_filename)
    key_path = os.path.join(output_dir, key_filename)

    # 保存证书（PEM）
    with open(cert_path, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))

    # 保存私钥（PEM，无加密）
    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # 设置私钥文件权限（仅 Unix 系统）
    if os.name != 'nt':
        os.chmod(key_path, 0o600)

    return cert_path, key_path


# ============================================
# 交互式模式
# ============================================

def interactive_generate() -> Tuple[CertificateConfig, Optional[CAConfig]]:
    """
    交互式证书配置

    Returns:
        (CertificateConfig, CAConfig | None) 元组
    """
    print("=" * 60)
    print("TLS 证书生成工具 - 交互式配置")
    print("=" * 60)
    print()

    config = CertificateConfig()

    # 模式选择
    print("--- 模式选择 ---")
    print("  1. 创建 CA 根证书")
    print("  2. 创建自签名服务器/客户端证书")
    print("  3. 由已有 CA 签发下级证书")
    mode = input("请选择 [2]: ").strip() or "2"

    is_ca = False
    ca_config = None

    if mode == "1":
        is_ca = True
    elif mode == "3":
        ca_config = CAConfig()
        ca_config.ca_cert_path = input("CA 证书文件路径: ").strip()
        ca_config.ca_key_path = input("CA 私钥文件路径: ").strip()

    print()

    # 密钥类型
    print("--- 密钥类型 ---")
    print("  1. RSA (默认，兼容性最好)")
    print("  2. Ed25519 (更快，更安全，推荐)")
    key_choice = input("请选择 [1]: ").strip() or "1"
    config.key_type = "ed25519" if key_choice == "2" else "rsa"

    if config.key_type == "rsa":
        key_size_input = input(f"RSA 密钥大小（位）[{config.key_size}]: ").strip()
        if key_size_input:
            try:
                config.key_size = int(key_size_input)
            except ValueError:
                print("无效的数字，使用默认值")
    else:
        print("  Ed25519 密钥长度固定为 256 位，无需指定")

    print()

    # 主题信息
    print("--- 主题信息 ---")
    config.common_name = input(
        f"通用名称 (CN) [{config.common_name}]: "
    ).strip() or config.common_name
    config.organization = input(
        f"组织 (O) [{config.organization}]: "
    ).strip() or config.organization
    config.organization_unit = input(
        f"组织单位 (OU) [{config.organization_unit}]: "
    ).strip() or config.organization_unit
    config.country = input(f"国家代码 (C) [{config.country}]: ").strip() or config.country
    config.state = input("省/州 (ST) [可选]: ").strip() or config.state
    config.locality = input("城市 (L) [可选]: ").strip() or config.locality
    config.email = input("邮箱 [可选]: ").strip() or config.email

    print()

    # SAN 配置（非 CA 证书）
    if not is_ca:
        print("--- SAN (Subject Alternative Name) 配置 ---")
        print("注意: localhost 和 127.0.0.1 已默认添加")

        dns_input = input(f"额外的 DNS 名称 (逗号分隔) [{', '.join(config.san_dns)}]: ").strip()
        if dns_input:
            additional_dns = [d.strip() for d in dns_input.split(",") if d.strip()]
            config.san_dns.extend(additional_dns)

        ip_input = input(f"额外的 IP 地址 (逗号分隔) [{', '.join(config.san_ip)}]: ").strip()
        if ip_input:
            additional_ip = [i.strip() for i in ip_input.split(",") if i.strip()]
            config.san_ip.extend(additional_ip)

        print()

    # 有效期
    print("--- 证书参数 ---")
    default_days = 365 * 10 if is_ca else 365 * 2
    config.valid_days = default_days
    valid_days_input = input(f"有效期（天）[{config.valid_days}]: ").strip()
    if valid_days_input:
        try:
            config.valid_days = int(valid_days_input)
        except ValueError:
            print("无效的数字，使用默认值")

    config.is_ca = is_ca

    print()

    # 输出配置
    print("--- 输出配置 ---")
    config.output_dir = input(f"输出目录 [{config.output_dir}]: ").strip() or config.output_dir

    if is_ca:
        config.cert_filename = "ca.crt"
        config.key_filename = "ca.key"
    config.cert_filename = input(
        f"证书文件名 [{config.cert_filename}]: "
    ).strip() or config.cert_filename
    config.key_filename = input(
        f"私钥文件名 [{config.key_filename}]: "
    ).strip() or config.key_filename

    return config, ca_config


def print_config_summary(config: CertificateConfig, ca_config: Optional[CAConfig] = None) -> None:
    """打印配置摘要"""
    print()
    print("=" * 60)
    if config.is_ca:
        print("CA 根证书配置摘要")
    else:
        print("证书配置摘要")
    print("=" * 60)
    print(f"密钥类型: {config.key_type.upper()}" +
          (f" ({config.key_size} 位)" if config.key_type == "rsa" else ""))
    print(f"通用名称 (CN): {config.common_name}")
    print(f"组织 (O): {config.organization}")
    print(f"组织单位 (OU): {config.organization_unit}")
    print(f"国家代码 (C): {config.country}")
    if config.state:
        print(f"省/州 (ST): {config.state}")
    if config.locality:
        print(f"城市 (L): {config.locality}")
    print()
    print(f"有效期: {config.valid_days} 天")
    print(f"CA 证书: {'是' if config.is_ca else '否'}")

    if not config.is_ca:
        print()
        print("SAN 条目:")
        for dns in config.san_dns:
            print(f"  - DNS: {dns}")
        for ip in config.san_ip:
            print(f"  - IP: {ip}")

    if ca_config:
        print()
        print(f"签名 CA 证书: {ca_config.ca_cert_path}")
        print(f"签名 CA 私钥: {ca_config.ca_key_path}")

    print()
    print(f"输出目录: {config.output_dir}")
    print(f"证书文件: {config.cert_filename}")
    print(f"私钥文件: {config.key_filename}")
    print("=" * 60)


# ============================================
# CLI 参数解析
# ============================================

def parse_args() -> argparse.Namespace:
    """解析命令行参数"""
    parser = argparse.ArgumentParser(
        prog="cert-tool",
        description="TLS 证书生成工具（支持 RSA/Ed25519、CA 签发）"
    )

    # 模式
    parser.add_argument(
        "--create-ca",
        action="store_true",
        default=False,
        help="创建 CA 根证书"
    )
    parser.add_argument(
        "--ca-cert",
        help="CA 证书文件路径（用于签发下级证书）"
    )
    parser.add_argument(
        "--ca-key",
        help="CA 私钥文件路径（用于签发下级证书）"
    )

    # 密钥类型
    parser.add_argument(
        "--key-type",
        choices=["rsa", "ed25519"],
        default="rsa",
        help="密钥类型 (默认: rsa)"
    )
    parser.add_argument(
        "-k", "--key-size",
        type=int,
        choices=[1024, 2048, 4096],
        default=2048,
        help="RSA 密钥大小（位，默认: 2048，Ed25519 忽略）"
    )

    # 主题信息
    parser.add_argument("--cn", "--common-name", default="localhost", help="通用名称")
    parser.add_argument("--org", "--organization", default="MC-TLS-Wrap", help="组织名称")
    parser.add_argument("--ou", "--organizational-unit", default="Development", help="组织单位")
    parser.add_argument("-c", "--country", default="CN", help="国家代码")

    # SAN
    parser.add_argument("--dns", nargs="*", help="SAN DNS 名称列表")
    parser.add_argument("--ip", nargs="*", help="SAN IP 地址列表")

    # 证书参数
    parser.add_argument("-d", "--days", type=int, default=None, help="有效期（天）")

    # 输出
    parser.add_argument("-o", "--output", default="./certs", help="输出目录")
    parser.add_argument("--cert-name", default=None, help="证书文件名")
    parser.add_argument("--key-name", default=None, help="私钥文件名")

    # 交互式
    parser.add_argument(
        "-i", "--interactive",
        action="store_true",
        help="使用交互式模式"
    )

    return parser.parse_args()


# ============================================
# 主函数
# ============================================

def main() -> None:
    """主函数"""
    args = parse_args()

    if args.interactive:
        config, ca_config = interactive_generate()
    else:
        # 从 CLI 参数构建配置
        is_ca = args.create_ca
        ca_config = None

        if args.ca_cert and args.ca_key:
            ca_config = CAConfig(
                ca_cert_path=args.ca_cert,
                ca_key_path=args.ca_key,
            )

        # 默认值
        default_days = 365 * 10 if is_ca else 365 * 2
        default_cert_name = "ca.crt" if is_ca else "server.crt"
        default_key_name = "ca.key" if is_ca else "server.key"

        # CA 证书不需要 SAN
        san_dns = ["localhost"] + (args.dns or []) if not is_ca else []
        san_ip = ["127.0.0.1"] + (args.ip or []) if not is_ca else []

        config = CertificateConfig(
            common_name=args.cn,
            organization=args.org,
            organization_unit=args.ou,
            country=args.country,
            san_dns=san_dns,
            san_ip=san_ip,
            valid_days=args.days or default_days,
            key_type=args.key_type,
            key_size=args.key_size,
            is_ca=is_ca,
            output_dir=args.output,
            cert_filename=args.cert_name or default_cert_name,
            key_filename=args.key_name or default_key_name,
        )

    # 打印配置摘要
    print_config_summary(config, ca_config)

    # 确认生成
    confirm = input("\n确认生成证书? (y/N): ").strip().lower()
    if confirm != 'y':
        print("已取消")
        return

    print("\n正在生成证书...")

    try:
        if config.is_ca:
            # 生成 CA 根证书
            certificate, private_key = generate_ca_certificate(config)
            print("  -> CA 根证书已生成")
        elif ca_config:
            # 加载 CA 并签发下级证书
            print(f"  -> 加载 CA 证书: {ca_config.ca_cert_path}")
            ca_cert = load_certificate(ca_config.ca_cert_path)
            ca_key = load_private_key(ca_config.ca_key_path)
            print("  -> 由 CA 签发下级证书...")
            certificate, private_key = generate_certificate(config, ca_cert, ca_key)
        else:
            # 自签名证书
            certificate, private_key = generate_certificate(config)

        # 保存文件
        cert_path, key_path = save_certificate(
            certificate, private_key,
            config.output_dir,
            config.cert_filename,
            config.key_filename
        )

        print()
        print("=" * 60)
        print("证书生成成功！")
        print("=" * 60)
        print(f"证书文件: {cert_path}")
        print(f"私钥文件: {key_path}")
        print(f"密钥类型: {config.key_type.upper()}")
        if config.is_ca:
            print()
            print("使用此 CA 签发下级证书:")
            print("  python -m cert_tool \\")
            print(f"    --ca-cert {cert_path} \\")
            print(f"    --ca-key {key_path} \\")
            print("    --cn my.server.com \\")
            print("    --dns my.server.com \\")
            print("    -o ./certs")
        else:
            print()
            print("使用示例:")
            print("  python main_server.py \\")
            print(f"    --cert {cert_path} \\")
            print(f"    --key {key_path}")
        print("=" * 60)

    except Exception as e:
        print(f"\n证书生成失败: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
