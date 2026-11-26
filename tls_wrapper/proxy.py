"""
核心代理逻辑模块

实现TLS Wrapper的代理服务器核心功能，包括:
- 客户端模式: 本地监听明文TCP，通过TLS连接到远程TLS Wrapper服务器
- 服务器模式: 监听TLS连接，解密后转发到本地Minecraft服务器
"""

import socket
import select
import threading
from typing import Optional, Tuple

from .config import AppConfig
from .tls import (
    create_ssl_context_server,
    create_ssl_context_client,
    wrap_socket_server,
    wrap_socket_client,
)
from .minecraft_protocol import (
    read_packet,
    send_kick,
    send_packet,
    handle_status_ping,
    parse_handshake,
    parse_login_start,
    peek_handshake,
    NEXT_STATE_STATUS,
    NEXT_STATE_LOGIN,
    LOGIN_DISCONNECT_PACKET_ID,
    write_string,
    write_varint,
)
from .proxy_protocol import send_proxy_protocol
from .auth import (
    get_peer_cert_fingerprint,
    verify_username,
    verify_uuid,
    build_kick_message_json,
    OfflineResolver,
)
from .identity_store import IdentityStore
from .utils import (
    get_logger,
    create_socket,
    create_outgoing_socket,
    get_peer_address,
    get_local_address,
    format_address,
)

logger = get_logger(__name__)


# ============================================
# 连接计数器（用于日志和统计）
# ============================================

class ShutdownEvent:
    """全局关闭信号，用于优雅退出"""

    def __init__(self) -> None:
        self._event = threading.Event()

    def set(self) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float = None) -> None:
        self._event.wait(timeout=timeout)


class ConnectionCounter:
    """线程安全的连接计数器"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._count = 0

    def increment(self) -> int:
        with self._lock:
            self._count += 1
            return self._count

    def decrement(self) -> int:
        with self._lock:
            self._count -= 1
            return self._count

    @property
    def value(self) -> int:
        with self._lock:
            return self._count


# 全局关闭信号
_shutdown = ShutdownEvent()


# ============================================
# 数据转发
# ============================================

def _tune_socket_buffer(sock: socket.socket) -> None:
    """优化套接字缓冲区大小，提高吞吐"""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 262144)
    except OSError:
        pass  # 某些系统可能不支持


def _forward_data(src: socket.socket, dst: socket.socket, 
                  tag: str, buffer_size: int = 65536) -> None:
    """
    在两个套接字之间双向转发数据
    
    使用 select() 实现非阻塞的双向转发。
    更大的缓冲区减少系统调用次数，显著提高转发性能。
    
    注意: SSLSocket 有自己的内部缓冲区，可能 select() 无法感知。
    因此使用带超时的 select() 并定期检查 ssl.pending() 来处理
    SSL 层已经解密但 select() 看不到的缓冲数据。
    
    Args:
        src: 源套接字
        dst: 目标套接字
        tag: 日志标签（用于区分连接）
        buffer_size: 缓冲区大小（默认 64KB）
    """
    logger.debug(f"[{tag}] 开始数据转发")

    def _get_ssl_pending(socks):
        """检测 SSL 套接字内部缓冲数据，返回有数据的套接字列表"""
        pending_socks = []
        for s in socks:
            try:
                if hasattr(s, 'pending') and s.pending() > 0:
                    pending_socks.append(s)
            except Exception:
                pass
        return pending_socks
    
    try:
        while not _shutdown.is_set():
            # 先检查 SSL 内部已解密但 select() 无法感知的缓冲数据。
            # 这是关键优化：intercept_login() 可能已经触发 SSL 层接收并解密
            # 了后续数据包，此时 select() 监视底层 fd 看不到这些数据。
            # 优先处理 SSL 缓冲区，避免 select() 等待超时造成的延迟。
            buffered = _get_ssl_pending([src, dst])
            if buffered:
                readable = buffered
                exceptional = []
            else:
                readable, _, exceptional = select.select(
                    [src, dst], [], [src, dst], 0.05
                )
            
            if _shutdown.is_set():
                break
            
            if exceptional:
                logger.debug(f"[{tag}] 套接字异常，关闭连接")
                break

            if not readable:
                continue  # 超时无数据，继续循环
            
            for sock in readable:
                try:
                    data = sock.recv(buffer_size)
                    if not data:
                        logger.debug(f"[{tag}] 收到空数据，连接关闭")
                        return
                    
                    if sock is src:
                        peer = dst
                        direction = "→"
                    else:
                        peer = src
                        direction = "←"
                    
                    peer.sendall(data)
                    
                except (ConnectionError, OSError) as e:
                    logger.debug(f"[{tag}] 数据转发错误: {e}")
                    return
                    
    except Exception as e:
        logger.error(f"[{tag}] 数据转发异常: {e}")
    finally:
        logger.debug(f"[{tag}] 数据转发结束")


# ============================================
# 客户端模式
# ============================================

def run_client(config: AppConfig) -> None:
    """
    运行TLS Wrapper客户端
    
    本地监听明文TCP连接，通过TLS加密转发到远程TLS Wrapper服务器。
    
    数据流:
    MC客户端 → [本地明文TCP] → TLS客户端 → [TLS隧道] → TLS服务器(MC服务器)
    
    Args:
        config: 应用配置
    """
    counter = ConnectionCounter()
    
    # 重置关闭信号
    _shutdown._event.clear()
    
    # 创建客户端SSL上下文
    verify = not config.tls.ignore_server_cert_check and config.tls.ca_file is not None
    ssl_context = create_ssl_context_client(
        cafile=config.tls.ca_file,
        verify=verify,
        client_certfile=config.tls.client_cert_file,
        client_keyfile=config.tls.client_key_file,
    )
    
    # 创建本地监听服务器
    server_sock = create_socket(
        config.proxy.listen_host,
        config.proxy.listen_port,
        server=True
    )
    # 设置超时，使 accept() 不会永久阻塞，以便定期检查关闭信号
    server_sock.settimeout(1.0)
    
    logger.info(f"TLS Wrapper 客户端已启动")
    logger.info(f"  本地监听: {format_address(config.proxy.listen_host, config.proxy.listen_port)}")
    logger.info(f"  远程服务器: {format_address(config.proxy.target_host, config.proxy.target_port)}")
    logger.info(f"  服务器证书验证: {'禁用' if config.tls.ignore_server_cert_check else '启用'}")
    logger.info(f"  当前连接数: {counter.value}")
    
    try:
        while not _shutdown.is_set():
            try:
                client_sock, client_addr = server_sock.accept()
            except socket.timeout:
                # 超时后重新检查关闭信号
                continue
            except OSError:
                if _shutdown.is_set():
                    break
                raise
            
            logger.info(f"[连接 #{counter.increment()}] 新连接: "
                       f"{format_address(*client_addr)}")
            
            # 在新线程中处理连接
            t = threading.Thread(
                target=_handle_client_connection,
                args=(client_sock, client_addr, ssl_context, config, counter),
                daemon=True
            )
            t.start()
            
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在关闭...")
    finally:
        _shutdown.set()
        server_sock.close()
        logger.info("客户端已关闭")


def _handle_client_connection(
    client_sock: socket.socket,
    client_addr: Tuple[str, int],
    ssl_context: 'ssl.SSLContext',
    config: AppConfig,
    counter: ConnectionCounter,
) -> None:
    """
    处理单个客户端连接
    
    Args:
        client_sock: 客户端套接字
        client_addr: 客户端地址
        ssl_context: SSL上下文
        config: 应用配置
        counter: 连接计数器
    """
    tag = f"客户端 {format_address(*client_addr)}"
    
    try:
        # 连接到远程TLS Wrapper服务器（自动支持IPv4/IPv6）
        remote_sock = create_outgoing_socket(
            config.proxy.target_host, config.proxy.target_port
        )
        logger.debug(f"[{tag}] 已连接到远程服务器: "
                    f"{format_address(config.proxy.target_host, config.proxy.target_port)}")
        
        # TLS握手
        tls_client_sock = wrap_socket_client(
            remote_sock,
            ssl_context,
            server_hostname=config.proxy.target_host
        )
        
        logger.info(f"[{tag}] TLS握手成功")
        
        # 优化套接字缓冲区
        _tune_socket_buffer(client_sock)
        _tune_socket_buffer(tls_client_sock)
        
        # 双向数据转发
        _forward_data(
            client_sock, tls_client_sock, tag,
            buffer_size=config.proxy.buffer_size
        )
        
    except Exception as e:
        logger.error(f"[{tag}] 连接处理失败: {e}")
    finally:
        # 清理连接
        client_sock.close()
        try:
            remote_sock.close()
        except Exception:
            pass
        
        remaining = counter.decrement()
        logger.info(f"[{tag}] 连接已关闭, 当前连接数: {remaining}")


# ============================================
# 服务器模式
# ============================================

def run_server(config: AppConfig) -> None:
    """
    运行TLS Wrapper服务器
    
    监听TLS加密连接，解密后转发到本地Minecraft服务器。
    可选发送Proxy Protocol v2头部传递客户端真实IP。
    
    数据流:
    TLS客户端(TLS客户端) → [TLS隧道] → TLS服务器 → [明文TCP] → MC服务器
    
    Args:
        config: 应用配置
    """
    counter = ConnectionCounter()
    
    # 重置关闭信号
    _shutdown._event.clear()
    
    # 创建服务器SSL上下文
    assert config.tls.cert_file is not None, "服务器模式需要指定证书文件"
    assert config.tls.key_file is not None, "服务器模式需要指定私钥文件"
    
    ssl_context = create_ssl_context_server(
        certfile=config.tls.cert_file,
        keyfile=config.tls.key_file,
        cafile=config.tls.ca_file,
        mutual_tls=config.tls.mutual_tls,
        client_ca_file=config.tls.client_ca_file,
        allow_anonymous_ping=config.tls.allow_anonymous_ping,
    )
    
    # 创建TLS监听服务器
    server_sock = create_socket(
        config.proxy.listen_host,
        config.proxy.listen_port,
        server=True
    )
    # 设置超时，使 accept() 不会永久阻塞，以便定期检查关闭信号
    server_sock.settimeout(1.0)
    
    logger.info(f"TLS Wrapper 服务器已启动")
    logger.info(f"  监听地址: {format_address(config.proxy.listen_host, config.proxy.listen_port)}")
    logger.info(f"  目标MC服务器: {format_address(config.proxy.target_host, config.proxy.target_port)}")
    logger.info(f"  Proxy Protocol v2: {'启用' if config.proxy.proxy_protocol else '禁用'}")
    logger.info(f"  双向TLS (mTLS): {'启用' if config.tls.mutual_tls else '禁用'}")
    logger.info(f"  当前连接数: {counter.value}")
    
    try:
        while not _shutdown.is_set():
            try:
                raw_sock, client_addr = server_sock.accept()
            except socket.timeout:
                # 超时后重新检查关闭信号
                continue
            except OSError:
                if _shutdown.is_set():
                    break
                raise
            
            logger.info(f"[连接 #{counter.increment()}] 新连接: "
                       f"{format_address(*client_addr)}")
            
            # 在新线程中处理连接
            t = threading.Thread(
                target=_handle_server_connection,
                args=(raw_sock, client_addr, ssl_context, config, counter),
                daemon=True
            )
            t.start()
            
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在关闭...")
    finally:
        _shutdown.set()
        server_sock.close()
        logger.info("服务器已关闭")


def _handle_server_connection(
    raw_sock: socket.socket,
    client_addr: Tuple[str, int],
    ssl_context: 'ssl.SSLContext',
    config: AppConfig,
    counter: ConnectionCounter,
) -> None:
    """
    处理单个服务器端连接
    
    Args:
        raw_sock: 原始套接字
        client_addr: 客户端地址
        ssl_context: SSL上下文
        config: 应用配置
        counter: 连接计数器
    """
    tag = f"服务器 {format_address(*client_addr)}"
    target_sock = None

    try:
        # 先探测连接类型：TLS ClientHello 首字节为 0x16，否则为明文
        readable, _, _ = select.select([raw_sock], [], [], 5.0)
        if not readable:
            logger.info(f"[{tag}] 5秒内未收到数据，关闭连接")
            return

        first_byte = raw_sock.recv(1, socket.MSG_PEEK)
        if not first_byte:
            return

        if first_byte[0] == 0x16:
            # TLS ClientHello → 正常的TLS代理流程
            tls_server_sock = wrap_socket_server(raw_sock, ssl_context)
            logger.info(f"[{tag}] TLS握手成功")

            # 连接到本地Minecraft服务器
            target_sock = create_outgoing_socket(
                config.proxy.target_host, config.proxy.target_port
            )
            logger.debug(f"[{tag}] 已连接到MC服务器: "
                        f"{format_address(config.proxy.target_host, config.proxy.target_port)}")

            # 如果启用了Proxy Protocol v2，发送头部
            if config.proxy.proxy_protocol:
                proxy_addr = get_local_address(raw_sock)
                send_proxy_protocol(target_sock, client_addr, proxy_addr)
                logger.debug(f"[{tag}] 已发送Proxy Protocol v2头部")

            # ===== 身份验证拦截（如果配置了 identity_store） =====
            identity_store: Optional[IdentityStore] = getattr(config.tls, 'identity_store', None)
            if identity_store is not None and identity_store.count > 0:
                # 先用 peek_handshake 窥探握手包 next_state，不消费数据。
                # 对 STATUS (Ping) 连接不执行任何身份验证，让 _forward_data 直接透传。
                from .login_interceptor import intercept_login, write_login_disconnect

                peek_result = peek_handshake(tls_server_sock)
                if peek_result is None:
                    logger.debug(f"[{tag}] 无法窥探握手包，跳过身份验证")
                else:
                    handshake_info, total_size = peek_result
                    if handshake_info.is_status():
                        logger.debug(f"[{tag}] 状态查询，跳过身份验证")
                    else:
                        # LOGIN 连接 → 执行身份验证拦截
                        result, handshake_data, login_start_data = intercept_login(
                            tls_server_sock, identity_store
                        )

                        if result is None:
                            logger.info(f"[{tag}] 身份验证过程中连接断开")
                            return

                        if not result.allowed:
                            write_login_disconnect(tls_server_sock, result.kick_message_json)
                            logger.warning(
                                f"[{tag}] ❌ 身份验证拒绝: "
                                f"指纹={result.fingerprint[:20] if result.fingerprint else 'N/A'}... "
                                f"用户={result.username}"
                            )
                            return

                        logger.info(
                            f"[{tag}] ✅ 身份验证通过: "
                            f"用户={result.username}, "
                            f"指纹={result.fingerprint[:20] if result.fingerprint else 'N/A'}..."
                        )

                        # 写入之前消费的 Handshake 和 Login Start 数据包（需加回长度前缀）
                        if handshake_data:
                            target_sock.sendall(
                                write_varint(len(handshake_data)) + handshake_data
                            )
                        if login_start_data:
                            target_sock.sendall(
                                write_varint(len(login_start_data)) + login_start_data
                            )
            else:
                # 未配置身份映射，记录日志但放行（已有 mTLS 传输层校验）
                if config.tls.mutual_tls:
                    logger.info(f"[{tag}] 未配置身份映射，仅依赖传输层 mTLS 验证")
                else:
                    logger.info(f"[{tag}] 未配置身份映射，无 mTLS 验证")

            # 优化套接字缓冲区
            _tune_socket_buffer(tls_server_sock)
            _tune_socket_buffer(target_sock)
            
            # 双向数据转发
            _forward_data(
                tls_server_sock, target_sock, tag,
                buffer_size=config.proxy.buffer_size
            )
        else:
            # 明文连接 → 尝试Minecraft协议处理
            _handle_plaintext_connection(raw_sock, tag, config)

    except Exception as e:
        logger.error(f"[{tag}] 连接处理失败: {e}")
    finally:
        # 清理连接
        raw_sock.close()
        if target_sock is not None:
            try:
                target_sock.close()
            except Exception:
                pass

        remaining = counter.decrement()
        logger.info(f"[{tag}] 连接已关闭, 当前连接数: {remaining}")


# ============================================
# 明文Minecraft协议处理
# ============================================

def _handle_plaintext_connection(
    raw_sock: socket.socket,
    tag: str,
    config: AppConfig,
) -> None:
    """
    处理明文（非TLS）Minecraft连接

    当客户端直接以明文TCP连接时（未使用TLS-Wrap客户端）：
    - 检测Minecraft握手包
    - 如果握手包表明是状态查询（服务器列表Ping），返回提示信息的响应
    - 如果握手包表明是登录请求，发送踢出消息

    Args:
        raw_sock: 客户端原始套接字
        tag: 日志标签
        config: 应用配置（用于获取服务器名称）
    """
    try:
        logger.info(f"[{tag}] 检测到明文连接，尝试Minecraft协议处理")

        # 读取握手包
        packet_data = read_packet(raw_sock)

        # 解析握手包
        handshake = parse_handshake(packet_data)
        if handshake is None:
            logger.info(f"[{tag}] 无法解析Minecraft握手包，忽略连接")
            return

        logger.info(
            f"[{tag}] 明文握手: 协议={handshake.protocol_version}, "
            f"地址={handshake.server_address}:{handshake.server_port}, "
            f"状态={'Ping' if handshake.is_status() else 'Login'}"
        )

        if handshake.is_status():
            # 状态查询 → 返回提示信息
            handle_status_ping(raw_sock, server_name=config.proxy.server_name)
        elif handshake.is_login():
            # 登录请求 → 踢出提示使用TLS-Wrap
            send_kick(raw_sock, server_name=config.proxy.server_name)
        else:
            logger.debug(f"[{tag}] 未知握手状态: {handshake.next_state}")

    except (ConnectionError, OSError, ValueError) as e:
        logger.debug(f"[{tag}] 明文连接处理结束: {e}")
    except Exception as e:
        logger.error(f"[{tag}] 明文连接处理异常: {e}")