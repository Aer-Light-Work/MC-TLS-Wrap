"""
TLS处理模块

负责创建SSL上下文、加载证书和密钥、包装套接字等TLS相关操作。
使用Python自带的ssl模块，配置TLS 1.3协议。
"""

import socket
import ssl
from typing import Optional

from .utils import TLSConfigurationError, get_logger

logger = get_logger(__name__)


def create_ssl_context_server(certfile: str, keyfile: str,
                              cafile: Optional[str] = None,
                              mutual_tls: bool = False,
                              client_ca_file: Optional[str] = None,
                              allow_anonymous_ping: bool = True,
                              enable_https_page: bool = False) -> ssl.SSLContext:
    """
    创建服务器端SSL上下文

    Args:
        certfile: 服务器证书文件路径
        keyfile: 服务器私钥文件路径
        cafile: CA证书文件路径（用于验证客户端证书，可选）
        mutual_tls: 是否启用双向TLS验证（mTLS）
        client_ca_file: 客户端CA证书文件路径（用于验证客户端证书）。
                        如果为None但mutual_tls=True，则使用cafile。
                        如果cafile也为None，则使用系统CA。
        allow_anonymous_ping: 是否允许无证书客户端进行服务器列表查询（Ping）。
                               默认 True；关闭后 TLS 层即强制要求客户端证书。
        enable_https_page: 是否启用 HTTPS 状态提示页。开启后通过 ALPN 区分
                           浏览器（协商 http/1.1 → 返回提示页）与 MC-TLS-Wrap
                           客户端（无 ALPN → 正常 Minecraft 代理流程）。

    Returns:
        ssl.SSLContext: 配置好的SSL上下文对象
    """
    logger.info("创建服务器端SSL上下文")

    try:
        # 创建SSL上下文，使用TLS 1.3协议
        # purpose=ssl.Purpose.CLIENT_AUTH 用于服务器端
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

        # 配置TLS版本：仅允许TLS 1.3
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3

        # 加载服务器证书和私钥
        context.load_cert_chain(certfile, keyfile)

        # 配置客户端证书验证
        if mutual_tls:
            # 双向TLS：请求客户端证书
            # 确定用于验证客户端证书的CA文件
            effective_ca = client_ca_file or cafile
            if effective_ca:
                context.load_verify_locations(effective_ca)
                logger.info(f"已加载客户端CA证书: {effective_ca}")
            else:
                context.load_default_certs()
                logger.info("使用系统默认CA证书验证客户端证书")

            if allow_anonymous_ping:
                # CERT_REQUIRED → 强制要求客户端提供有效证书
                # CERT_OPTIONAL → 允许没有证书的连接通过 TLS 层，
                #                 在应用层（Login Interceptor）决定放行还是踢出
                context.verify_mode = ssl.CERT_OPTIONAL
                logger.info("服务器SSL上下文已启用双向TLS验证（mTLS，可选客户端证书）")
            else:
                context.verify_mode = ssl.CERT_REQUIRED
                logger.info("服务器SSL上下文已启用双向TLS验证（mTLS，强制客户端证书）")
        elif cafile:
            # 提供了CA文件但未启用mTLS：可选验证客户端证书
            context.load_verify_locations(cafile)
            context.verify_mode = ssl.CERT_OPTIONAL  # 可选验证客户端证书
            logger.info("服务器SSL上下文已启用客户端证书验证（可选）")
        else:
            # 未提供CA文件：不验证客户端证书
            context.verify_mode = ssl.CERT_NONE  # 不验证客户端证书
            logger.info("服务器SSL上下文未启用客户端证书验证")

        if enable_https_page:
            # 仅广告 http/1.1：浏览器据此协商后返回静态提示页；
            # MC-TLS-Wrap 客户端不发送 ALPN，握手照常通过且 selected_alpn_protocol() 为 None。
            context.set_alpn_protocols(["http/1.1"])
            if mutual_tls and not allow_anonymous_ping:
                # 强制客户端证书会挡住无证书的浏览器；降级为 OPTIONAL，
                # Minecraft 登录仍由 Login Interceptor 严格把关
                context.verify_mode = ssl.CERT_OPTIONAL
                logger.info("HTTPS提示页已启用：mTLS 降级为可选证书（浏览器无证书也可访问提示页）")
            logger.info("HTTPS状态提示页已启用（浏览器经 ALPN=http/1.1 返回提示页）")

        logger.info("服务器SSL上下文创建成功")
        return context

    except Exception as e:
        logger.error(f"创建服务器SSL上下文失败: {e}")
        raise TLSConfigurationError(f"无法创建服务器SSL上下文: {e}")


def create_ssl_context_client(cafile: Optional[str] = None,
                              verify: bool = True,
                              client_certfile: Optional[str] = None,
                              client_keyfile: Optional[str] = None) -> ssl.SSLContext:
    """
    创建客户端SSL上下文

    Args:
        cafile: CA证书文件路径（用于验证服务器证书）
        verify: 是否验证服务器证书（默认为True）
        client_certfile: 客户端证书文件路径（用于mTLS双向验证，可选）
        client_keyfile: 客户端私钥文件路径（用于mTLS双向验证，可选）

    Returns:
        ssl.SSLContext: 配置好的SSL上下文对象
    """
    logger.info("创建客户端SSL上下文")

    try:
        # 创建SSL上下文，使用TLS 1.3协议
        # purpose=ssl.Purpose.SERVER_AUTH 用于客户端
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

        # 配置TLS版本：仅允许TLS 1.3
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3

        # 根据配置设置证书验证
        if verify:
            if cafile:
                context.load_verify_locations(cafile)
                logger.info("客户端SSL上下文已加载CA证书进行服务器验证")
            else:
                # 使用系统默认CA证书
                context.load_default_certs()
                logger.info("客户端SSL上下文使用系统默认CA证书进行服务器验证")

            context.check_hostname = True  # 验证主机名
            context.verify_mode = ssl.CERT_REQUIRED  # 要求验证服务器证书
        else:
            # 不验证服务器证书（仅用于测试，生产环境不推荐）
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            logger.warning("客户端SSL上下文未启用服务器证书验证（不安全，仅用于测试）")

        # 加载客户端证书和私钥（用于mTLS）
        if client_certfile and client_keyfile:
            context.load_cert_chain(certfile=client_certfile, keyfile=client_keyfile)
            logger.info(f"客户端SSL上下文已加载客户端证书: {client_certfile}")
        elif client_certfile:
            context.load_cert_chain(certfile=client_certfile)
            logger.info(f"客户端SSL上下文已加载客户端证书（无密码私钥）: {client_certfile}")

        logger.info("客户端SSL上下文创建成功")
        return context

    except Exception as e:
        logger.error(f"创建客户端SSL上下文失败: {e}")
        raise TLSConfigurationError(f"无法创建客户端SSL上下文: {e}")


def wrap_socket_server(sock: socket.socket, ssl_context: ssl.SSLContext) -> ssl.SSLSocket:
    """
    将服务器端套接字包装为SSL套接字

    Args:
        sock: 原始TCP套接字
        ssl_context: SSL上下文

    Returns:
        ssl.SSLSocket: 包装后的SSL套接字
    """
    logger.debug("开始TLS服务器端握手")

    try:
        # 包装套接字
        ssl_sock = ssl_context.wrap_socket(sock, server_side=True)

        # 获取协商的协议版本和密码套件
        protocol_version = ssl_sock.version()
        cipher_info = ssl_sock.cipher()

        logger.info(f"TLS服务器端握手成功 - 协议: {protocol_version}, "
                   f"密码套件: {cipher_info[0] if cipher_info else 'unknown'}")

        return ssl_sock

    except ssl.SSLError as e:
        logger.error(f"TLS服务器端握手失败: {e}")
        raise
    except Exception as e:
        logger.error(f"包装服务器套接字时发生错误: {e}")
        raise


def wrap_socket_client(sock: socket.socket, ssl_context: ssl.SSLContext,
                      server_hostname: Optional[str] = None) -> ssl.SSLSocket:
    """
    将客户端套接字包装为SSL套接字

    Args:
        sock: 原始TCP套接字
        ssl_context: SSL上下文
        server_hostname: 服务器主机名（用于SNI，可选）

    Returns:
        ssl.SSLSocket: 包装后的SSL套接字
    """
    logger.debug("开始TLS客户端握手")

    try:
        # 包装套接字
        ssl_sock = ssl_context.wrap_socket(sock, server_side=False,
                                          server_hostname=server_hostname)

        # 获取协商的协议版本和密码套件
        protocol_version = ssl_sock.version()
        cipher_info = ssl_sock.cipher()

        logger.info(f"TLS客户端握手成功 - 协议: {protocol_version}, "
                   f"密码套件: {cipher_info[0] if cipher_info else 'unknown'}")

        return ssl_sock

    except ssl.SSLError as e:
        logger.error(f"TLS客户端握手失败: {e}")
        raise
    except Exception as e:
        logger.error(f"包装客户端套接字时发生错误: {e}")
        raise


def get_tls_info(ssl_sock: ssl.SSLSocket) -> dict:
    """
    获取SSL套接字的TLS信息

    Args:
        ssl_sock: SSL套接字对象

    Returns:
        dict: 包含TLS信息的字典
    """
    try:
        info = {
            "protocol_version": ssl_sock.version(),
            "cipher": ssl_sock.cipher(),
            "shared_ciphers": ssl_sock.shared_ciphers(),
            "compression": ssl_sock.compression(),
            "alpn_protocol": ssl_sock.selected_alpn_protocol(),
            "npn_protocol": ssl_sock.selected_npn_protocol(),
            "peer_certificate": ssl_sock.getpeercert(),
        }
        return info
    except Exception as e:
        logger.error(f"获取TLS信息时发生错误: {e}")
        return {}
