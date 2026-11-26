"""
证书生成工具模块

提供自签名TLS证书生成功能，支持自定义SAN和DNS扩展。
"""

from .generate import CertificateConfig, generate_certificate

__all__ = ["generate_certificate", "CertificateConfig"]
