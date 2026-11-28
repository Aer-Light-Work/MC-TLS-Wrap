"""
核心代理逻辑模块

实现MC-TLS-Wrap的代理服务器核心功能，包括:
- 客户端模式: 本地监听明文TCP，通过TLS连接到远程MC-TLS-Wrap服务器
- 服务器模式: 监听TLS连接，解密后转发到本地Minecraft服务器

支持 frp 风格多隧道：AppConfig.tunnels 中的每条 TunnelSpec 拥有独立的
SSLContext、监听 socket、accept 线程与（服务器侧）身份映射；所有 accept
循环共享同一个全局关闭信号。
"""

import select
import socket
import threading
from typing import Optional, Tuple

from .config import AppConfig, TunnelSpec
from .http_page import serve_status_page
from .identity_store import IdentityStore
from .minecraft_protocol import (
    handle_status_ping,
    parse_handshake,
    peek_handshake,
    read_packet,
    send_kick,
    write_varint,
)
from .proxy_protocol import send_proxy_protocol
from .tls import (
    create_ssl_context_client,
    create_ssl_context_server,
    wrap_socket_client,
    wrap_socket_server,
)
from .utils import (
    create_outgoing_socket,
    create_socket,
    format_address,
    get_local_address,
    get_logger,
)

logger = get_logger(__name__)


# ============================================
# 连接计数器（用于日志和统计）
# ============================================

class ShutdownEvent:
    """
    全局关闭信号，用于优雅退出。

    除线程 Event 外，还维护一组 socketpair "唤醒端"：中继线程把每个
    唤醒端的可读句柄放入 select 读集；set() 时向所有唤醒端写端各写 1 字节，
    使阻塞在 select 的中继线程被即时唤醒，从而无需高频轮询（Windows 无
    eventfd，socketpair 自 3.5 起可用）。
    """

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._wakers: list = []  # socketpair 的写端

    def clear(self) -> None:
        self._event.clear()

    def set(self) -> None:
        self._event.set()
        with self._lock:
            for w in self._wakers:
                try:
                    w.send(b"\x00")
                except OSError:
                    pass

    def is_set(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: Optional[float] = None) -> None:
        self._event.wait(timeout=timeout)

    def attach_waker(self, w) -> None:
        with self._lock:
            self._wakers.append(w)

    def detach_waker(self, w) -> None:
        with self._lock:
            try:
                self._wakers.remove(w)
            except ValueError:
                pass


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


# 全局关闭信号（所有隧道、所有中继线程共享）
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


def _ssl_pending(sock: socket.socket) -> bool:
    """SSLSocket 内部已解密但 select() 看不到的缓冲数据是否存在。"""
    try:
        return hasattr(sock, 'pending') and sock.pending() > 0
    except Exception:
        return False


def _safe_shutdown_wr(sock: socket.socket) -> None:
    """
    传播半关闭： shuts down 写端，向对端发出 EOF。

    注意 SSLSocket.shutdown(SHUT_WR) 在 CPython 中不发送 TLS close_notify，
    仅传递底层 TCP FIN；对 Minecraft 后端而言这已足够。任何失败都忽略
    （最坏退化为完全关闭，由连接处理器的 finally 完成清理）。
    """
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _relay_one(
    src: socket.socket,
    dst: socket.socket,
    wake_r: socket.socket,
    tag: str,
    direction: str,
    buffer_size: int,
    on_finish,
) -> None:
    """
    单方向中继线程。

    事件驱动：select 监视 (src, wake_r)，无数据时完全阻塞（30s 仅兜底），
    既不再有 50ms 忙轮询，也消除了与反向线程共享单线程导致的 head-of-line 阻塞
    —— 本方向的阻塞 sendall 只影响本方向。

    wake_r 被写入即代表：进程级 _shutdown 触发，或对向线程已结束（on_finish 唤醒）。
    """
    try:
        while not _shutdown.is_set():
            if _ssl_pending(src):
                # SSL 内部有已解密数据（常见于 intercept_login 预读之后），直接处理
                pass
            else:
                rlist, _, _ = select.select([src, wake_r], [], [src], 30.0)
                if not rlist:
                    continue  # 兜底 tick
                if wake_r in rlist:
                    break  # 全局关闭或对向已结束
            try:
                data = src.recv(buffer_size)
            except (ConnectionError, OSError):
                break
            if not data:
                _safe_shutdown_wr(dst)  # 对端 EOF → 半关闭反向写端
                break
            try:
                dst.sendall(data)
            except (ConnectionError, OSError) as e:
                logger.debug("[%s] %s 转发错误: %s", tag, direction, e)
                break
    except Exception as e:
        logger.error("[%s] %s 中继异常: %s", tag, direction, e)
    finally:
        # 唤醒对向线程，使其从 select 返回并结束（避免对向永久空闲挂起）
        if on_finish is not None:
            try:
                on_finish()
            except OSError:
                pass
        logger.debug("[%s] %s 中继结束", tag, direction)


def _pump(a: socket.socket, b: socket.socket, tag: str, buffer_size: int) -> None:
    """
    双向中继拥有者：为每个方向各起一个中继线程，二者通过 socketpair 协同结束。

    - 每方向一个 socketpair：写端注册到全局 _shutdown（进程退出时即时唤醒），
      读端进入该方向线程的 select 集。
    - 某方向结束（EOF/错误/关闭）时写对方的唤醒 socket，使另一方向也结束，
      从而无需轮询即可成对退出。
    - 两线程 join 后才由调用方关闭 socket（规避 Windows 上关闭正被其他线程
      select 的 socket 的竞态）。
    """
    ar, aw = socket.socketpair()   # 唤醒 a→b 方向
    br, bw = socket.socketpair()   # 唤醒 b→a 方向
    _shutdown.attach_waker(aw)
    _shutdown.attach_waker(bw)

    def wake_b():
        bw.send(b"\x00")

    def wake_a():
        aw.send(b"\x00")

    ta = threading.Thread(
        target=_relay_one,
        args=(a, b, ar, tag, "→", buffer_size, wake_b),
        daemon=True,
    )
    tb = threading.Thread(
        target=_relay_one,
        args=(b, a, br, tag, "←", buffer_size, wake_a),
        daemon=True,
    )
    ta.start()
    tb.start()
    try:
        ta.join()
        tb.join()
    finally:
        _shutdown.detach_waker(aw)
        _shutdown.detach_waker(bw)
        for s in (ar, aw, br, bw):
            try:
                s.close()
            except OSError:
                pass


# ============================================
# 客户端模式
# ============================================

def run_client(config: AppConfig) -> None:
    """
    运行MC-TLS-Wrap客户端（多隧道 supervisor）

    对每条隧道：本地监听明文TCP，通过TLS加密转发到远程MC-TLS-Wrap服务器。

    数据流:
    MC客户端 → [本地明文TCP] → TLS客户端 → [TLS隧道] → TLS服务器(MC服务器)

    Args:
        config: 应用配置（config.tunnels 为 N 条隧道）
    """
    counter = ConnectionCounter()
    _shutdown.clear()

    listeners = []   # [(listen_sock, ssl_context, tunnel)]
    threads = []
    try:
        # 逐隧道创建 SSLContext + 监听 socket；任一失败则 fail-fast，
        # finally 会关闭已创建的监听并唤醒所有线程。
        for tunnel in config.tunnels:
            verify = not tunnel.ignore_server_cert_check and tunnel.ca_file is not None
            ssl_context = create_ssl_context_client(
                cafile=tunnel.ca_file,
                verify=verify,
                client_certfile=tunnel.client_cert_file,
                client_keyfile=tunnel.client_key_file,
            )
            server_sock = create_socket(
                tunnel.listen_host, tunnel.listen_port, server=True
            )
            server_sock.settimeout(1.0)
            listeners.append((server_sock, ssl_context, tunnel))

            logger.info(
                "TLS 客户端隧道 [%s] 就绪: 本地 %s → 远程 %s (证书验证: %s)",
                tunnel.name,
                format_address(tunnel.listen_host, tunnel.listen_port),
                format_address(tunnel.target_host, tunnel.target_port),
                "禁用" if tunnel.ignore_server_cert_check else "启用",
            )

        for server_sock, ssl_context, tunnel in listeners:
            th = threading.Thread(
                target=_accept_loop_client,
                args=(server_sock, ssl_context, tunnel, counter),
                daemon=True,
                name=f"accept-{tunnel.name}",
            )
            th.start()
            threads.append(th)

        logger.info("MC-TLS-Wrap 客户端已启动，隧道数: %d", len(listeners))

        while not _shutdown.is_set():
            _shutdown.wait(1.0)

    except KeyboardInterrupt:
        logger.info("收到中断信号，正在关闭...")
    finally:
        _shutdown.set()
        for sock, _, _ in listeners:
            try:
                sock.close()
            except OSError:
                pass
        for th in threads:
            th.join(timeout=2.0)
        logger.info("客户端已关闭")


def _accept_loop_client(
    listen_sock: socket.socket,
    ssl_context,
    tunnel: TunnelSpec,
    counter: ConnectionCounter,
) -> None:
    """单条客户端隧道的 accept 循环。"""
    while not _shutdown.is_set():
        try:
            client_sock, client_addr = listen_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            if _shutdown.is_set():
                break
            logger.error("隧道 [%s] accept 失败，循环退出", tunnel.name)
            break

        logger.info("[连接 #%d] 新客户端连接: %s",
                    counter.increment(), format_address(*client_addr))
        threading.Thread(
            target=_handle_client_connection,
            args=(client_sock, client_addr, ssl_context, tunnel, counter),
            daemon=True,
        ).start()


def _handle_client_connection(
    client_sock: socket.socket,
    client_addr: Tuple[str, int],
    ssl_context,
    tunnel: TunnelSpec,
    counter: ConnectionCounter,
) -> None:
    """
    处理单个客户端连接

    Args:
        client_sock: 客户端套接字
        client_addr: 客户端地址
        ssl_context: 该隧道的 SSL 上下文
        tunnel: 隧道配置
        counter: 连接计数器
    """
    tag = f"[{tunnel.name}] 客户端 {format_address(*client_addr)}"
    remote_sock = None

    try:
        # 连接到远程MC-TLS-Wrap服务器（自动支持IPv4/IPv6）
        remote_sock = create_outgoing_socket(
            tunnel.target_host, tunnel.target_port, timeout=tunnel.connect_timeout
        )
        logger.debug("[%s] 已连接到远程服务器: %s", tag,
                     format_address(tunnel.target_host, tunnel.target_port))

        # TLS握手
        tls_client_sock = wrap_socket_client(
            remote_sock, ssl_context,
            server_hostname=tunnel.sni or tunnel.target_host,
        )
        logger.info("[%s] TLS握手成功", tag)

        # 优化套接字缓冲区
        _tune_socket_buffer(client_sock)
        _tune_socket_buffer(tls_client_sock)

        # 双向数据转发（每方向独立线程）
        _pump(client_sock, tls_client_sock, tag, tunnel.buffer_size)

    except Exception as e:
        logger.error("[%s] 连接处理失败: %s", tag, e)
    finally:
        client_sock.close()
        if remote_sock is not None:
            try:
                remote_sock.close()
            except Exception:
                pass
        remaining = counter.decrement()
        logger.info("[%s] 连接已关闭, 当前连接数: %d", tag, remaining)


# ============================================
# 服务器模式
# ============================================

def run_server(config: AppConfig) -> None:
    """
    运行MC-TLS-Wrap服务器（多隧道 supervisor）

    对每条隧道：监听TLS加密连接，解密后转发到本地Minecraft服务器，
    可选发送Proxy Protocol v2头部传递客户端真实IP，可独立配置身份映射。

    数据流:
    TLS客户端(TLS客户端) → [TLS隧道] → TLS服务器 → [明文TCP] → MC服务器

    Args:
        config: 应用配置（config.tunnels 为 N 条隧道）
    """
    counter = ConnectionCounter()
    _shutdown.clear()

    listeners = []   # [(listen_sock, ssl_context, tunnel)]
    threads = []
    try:
        # 逐隧道创建 SSLContext + 监听 socket；任一失败则 fail-fast。
        for tunnel in config.tunnels:
            assert tunnel.cert_file and tunnel.key_file, \
                f"server 隧道 '{tunnel.name}' 缺少 cert/key"
            ssl_context = create_ssl_context_server(
                certfile=tunnel.cert_file,
                keyfile=tunnel.key_file,
                cafile=tunnel.ca_file,
                mutual_tls=tunnel.mutual_tls,
                client_ca_file=tunnel.client_ca_file,
                allow_anonymous_ping=tunnel.allow_anonymous_ping,
                enable_https_page=tunnel.https_status_page,
            )
            server_sock = create_socket(
                tunnel.listen_host, tunnel.listen_port, server=True
            )
            server_sock.settimeout(1.0)
            listeners.append((server_sock, ssl_context, tunnel))

            n_entries = tunnel.identity_store.count if tunnel.identity_store else 0
            logger.info(
                "TLS 服务器隧道 [%s] 就绪: 监听 %s → 后端 %s "
                "(ProxyProtocol=%s, mTLS=%s, 身份条目=%d)",
                tunnel.name,
                format_address(tunnel.listen_host, tunnel.listen_port),
                format_address(tunnel.target_host, tunnel.target_port),
                tunnel.proxy_protocol,
                tunnel.mutual_tls,
                n_entries,
            )

        for server_sock, ssl_context, tunnel in listeners:
            th = threading.Thread(
                target=_accept_loop_server,
                args=(server_sock, ssl_context, tunnel, counter),
                daemon=True,
                name=f"accept-{tunnel.name}",
            )
            th.start()
            threads.append(th)

        logger.info("MC-TLS-Wrap 服务器已启动，隧道数: %d，当前连接数: %d",
                    len(listeners), counter.value)

        while not _shutdown.is_set():
            _shutdown.wait(1.0)

    except KeyboardInterrupt:
        logger.info("收到中断信号，正在关闭...")
    finally:
        _shutdown.set()
        for sock, _, _ in listeners:
            try:
                sock.close()
            except OSError:
                pass
        for th in threads:
            th.join(timeout=2.0)
        logger.info("服务器已关闭")


def _accept_loop_server(
    listen_sock: socket.socket,
    ssl_context,
    tunnel: TunnelSpec,
    counter: ConnectionCounter,
) -> None:
    """单条服务器隧道的 accept 循环。"""
    while not _shutdown.is_set():
        try:
            raw_sock, client_addr = listen_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            if _shutdown.is_set():
                break
            logger.error("隧道 [%s] accept 失败，循环退出", tunnel.name)
            break

        logger.info("[连接 #%d] 新连接: %s",
                    counter.increment(), format_address(*client_addr))
        threading.Thread(
            target=_handle_server_connection,
            args=(raw_sock, client_addr, ssl_context, tunnel, counter),
            daemon=True,
        ).start()


def _handle_server_connection(
    raw_sock: socket.socket,
    client_addr: Tuple[str, int],
    ssl_context,
    tunnel: TunnelSpec,
    counter: ConnectionCounter,
) -> None:
    """
    处理单个服务器端连接

    Args:
        raw_sock: 原始套接字
        client_addr: 客户端地址
        ssl_context: 该隧道的 SSL 上下文
        tunnel: 隧道配置
        counter: 连接计数器
    """
    tag = f"[{tunnel.name}] 服务器 {format_address(*client_addr)}"
    target_sock = None
    tls_server_sock = None

    try:
        # 先探测连接类型：TLS ClientHello 首字节为 0x16，否则为明文
        readable, _, _ = select.select([raw_sock], [], [], 5.0)
        if not readable:
            logger.info("[%s] 5秒内未收到数据，关闭连接", tag)
            return

        first_byte = raw_sock.recv(1, socket.MSG_PEEK)
        if not first_byte:
            return

        if first_byte[0] == 0x16:
            # TLS ClientHello → 正常的TLS代理流程
            tls_server_sock = wrap_socket_server(raw_sock, ssl_context)
            logger.info("[%s] TLS握手成功", tag)

            # HTTPS 状态提示页：浏览器会协商 ALPN=http/1.1，MC-TLS-Wrap 客户端不发送 ALPN
            if tunnel.https_status_page and tls_server_sock.selected_alpn_protocol() == "http/1.1":
                serve_status_page(tls_server_sock, tunnel.server_name)
                return

            # 连接到本地Minecraft服务器
            target_sock = create_outgoing_socket(
                tunnel.target_host, tunnel.target_port, timeout=tunnel.connect_timeout
            )
            logger.debug("[%s] 已连接到MC服务器: %s", tag,
                         format_address(tunnel.target_host, tunnel.target_port))

            # 如果启用了Proxy Protocol v2，发送头部
            if tunnel.proxy_protocol:
                proxy_addr = get_local_address(raw_sock)
                send_proxy_protocol(target_sock, client_addr, proxy_addr)
                logger.debug("[%s] 已发送Proxy Protocol v2头部", tag)

            # ===== 身份验证拦截（如果该隧道配置了 identity_store） =====
            identity_store: Optional[IdentityStore] = tunnel.identity_store
            if identity_store is not None and identity_store.count > 0:
                # 先用 peek_handshake 窥探握手包 next_state，不消费数据。
                # 对 STATUS (Ping) 连接不执行任何身份验证，让中继层直接透传。
                from .login_interceptor import intercept_login, write_login_disconnect

                peek_result = peek_handshake(tls_server_sock)
                if peek_result is None:
                    logger.debug("[%s] 无法窥探握手包，跳过身份验证", tag)
                else:
                    handshake_info, total_size = peek_result
                    if handshake_info.is_status():
                        logger.debug("[%s] 状态查询，跳过身份验证", tag)
                    else:
                        # LOGIN 连接 → 执行身份验证拦截
                        result, handshake_data, login_start_data = intercept_login(
                            tls_server_sock, identity_store
                        )

                        if result is None:
                            logger.info("[%s] 身份验证过程中连接断开", tag)
                            return

                        if not result.allowed:
                            write_login_disconnect(tls_server_sock, result.kick_message_json)
                            logger.warning(
                                "[%s] ❌ 身份验证拒绝: 指纹=%s... 用户=%s",
                                tag,
                                result.fingerprint[:20] if result.fingerprint else 'N/A',
                                result.username,
                            )
                            return

                        logger.info(
                            "[%s] ✅ 身份验证通过: 用户=%s, 指纹=%s...",
                            tag,
                            result.username,
                            result.fingerprint[:20] if result.fingerprint else 'N/A',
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
                if tunnel.mutual_tls:
                    logger.info("[%s] 未配置身份映射，仅依赖传输层 mTLS 验证", tag)
                else:
                    logger.info("[%s] 未配置身份映射，无 mTLS 验证", tag)

            # 优化套接字缓冲区
            _tune_socket_buffer(tls_server_sock)
            _tune_socket_buffer(target_sock)

            # 双向数据转发（每方向独立线程）
            _pump(tls_server_sock, target_sock, tag, tunnel.buffer_size)
        else:
            # 明文连接 → 尝试Minecraft协议处理
            _handle_plaintext_connection(raw_sock, tag, tunnel)

    except Exception as e:
        logger.error("[%s] 连接处理失败: %s", tag, e)
    finally:
        # 清理连接
        raw_sock.close()
        if target_sock is not None:
            try:
                target_sock.close()
            except Exception:
                pass

        remaining = counter.decrement()
        logger.info("[%s] 连接已关闭, 当前连接数: %d", tag, remaining)


# ============================================
# 明文Minecraft协议处理
# ============================================

def _handle_plaintext_connection(
    raw_sock: socket.socket,
    tag: str,
    tunnel: TunnelSpec,
) -> None:
    """
    处理明文（非TLS）Minecraft连接

    当客户端直接以明文TCP连接时（未使用MC-TLS-Wrap客户端）：
    - 检测Minecraft握手包
    - 如果握手包表明是状态查询（服务器列表Ping），返回提示信息的响应
    - 如果握手包表明是登录请求，发送踢出消息

    Args:
        raw_sock: 客户端原始套接字
        tag: 日志标签
        tunnel: 隧道配置（用于获取该隧道的服务器名称）
    """
    try:
        logger.info("[%s] 检测到明文连接，尝试Minecraft协议处理", tag)

        # 读取握手包
        packet_data = read_packet(raw_sock)

        # 解析握手包
        handshake = parse_handshake(packet_data)
        if handshake is None:
            logger.info("[%s] 无法解析Minecraft握手包，忽略连接", tag)
            return

        logger.info(
            "[%s] 明文握手: 协议=%d, 地址=%s:%d, 状态=%s",
            tag, handshake.protocol_version, handshake.server_address,
            handshake.server_port, 'Ping' if handshake.is_status() else 'Login',
        )

        if handshake.is_status():
            # 状态查询 → 返回提示信息
            handle_status_ping(raw_sock, server_name=tunnel.server_name)
        elif handshake.is_login():
            # 登录请求 → 踢出提示使用MC-TLS-Wrap
            send_kick(raw_sock, server_name=tunnel.server_name)
        else:
            logger.debug("[%s] 未知握手状态: %d", tag, handshake.next_state)

    except (ConnectionError, OSError, ValueError) as e:
        logger.debug("[%s] 明文连接处理结束: %s", tag, e)
    except Exception as e:
        logger.error("[%s] 明文连接处理异常: %s", tag, e)
