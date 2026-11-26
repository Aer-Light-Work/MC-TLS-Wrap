"""
QUIC服务器模块

基于 aioquic 实现 QUIC 服务器，监听 UDP 端口接受 QUIC 连接，
通过 QUIC 流接收数据后转发到本地 Minecraft TCP 服务器。
支持 Proxy Protocol v2 向后端传递客户端真实 IP。

数据流:
  MC客户端 → [UDP/TLS1.3] → QUIC服务器 → [TCP] → MC服务器
"""

import asyncio
import socket
from typing import Optional

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived, HandshakeCompleted, ConnectionTerminated

from tls_wrapper.utils import get_logger
from tls_wrapper.proxy_protocol import send_proxy_protocol
from .quic_context import QuicConfig, create_quic_ssl_context_server, get_alpn_protocol

logger = get_logger(__name__)


class MinecraftQuicServerProtocol(QuicConnectionProtocol):
    """
    Minecraft QUIC 服务器协议实现

    处理单个QUIC连接，接收流上的数据并转发到本地TCP Minecraft服务器。
    每个QUIC流独立处理，对应一个到MC服务器的TCP连接。
    """

    def __init__(self, *args, config: QuicConfig, **kwargs):
        super().__init__(*args, **kwargs)
        self.config = config
        # stream_id -> target_sock 映射
        self._target_connections: dict[int, socket.socket] = {}
        self._transfer_tasks: dict[int, asyncio.Task] = {}

    def quic_event_received(self, event) -> None:
        """处理QUIC事件"""
        if isinstance(event, HandshakeCompleted):
            logger.info(
                f"QUIC握手完成: {self._peer_address[0]}:{self._peer_address[1]} "
                f"(ALPN: {event.alpn_protocol})"
            )
        elif isinstance(event, StreamDataReceived):
            self._handle_stream_data(event)
        elif isinstance(event, ConnectionTerminated):
            logger.info(f"QUIC连接终止: {event.error_code}")
            self._cleanup_all()

    def _handle_stream_data(self, event: StreamDataReceived) -> None:
        """
        处理流数据接收事件

        对于新流，建立到本地MC服务器的TCP连接。
        对于已有流，将数据转发到对应的TCP连接。
        """
        stream_id = event.stream_id

        # 新流：建立到MC服务器的TCP连接
        if stream_id not in self._target_connections:
            try:
                target_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                target_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                target_sock.connect((self.config.target_host, self.config.target_port))
                self._target_connections[stream_id] = target_sock

                # 如果启用了Proxy Protocol v2，发送头部
                if self.config.proxy_protocol:
                    client_addr = self._peer_address
                    proxy_addr = self._local_address
                    send_proxy_protocol(target_sock, client_addr, proxy_addr)

                # 启动从TCP到QUIC的转发任务
                task = asyncio.create_task(
                    self._tcp_to_quic_transfer(stream_id, target_sock)
                )
                self._transfer_tasks[stream_id] = task

                logger.debug(
                    f"流 #{stream_id}: 已连接到MC服务器 "
                    f"{self.config.target_host}:{self.config.target_port}"
                )
            except Exception as e:
                logger.error(f"流 #{stream_id}: 连接MC服务器失败: {e}")
                return

        # 将QUIC流数据转发到TCP
        target_sock = self._target_connections.get(stream_id)
        if target_sock and event.data:
            try:
                target_sock.sendall(event.data)
                logger.debug(f"流 #{stream_id}: 转发 {len(event.data)} 字节 → MC")
            except Exception as e:
                logger.error(f"流 #{stream_id}: TCP发送失败: {e}")
                self._cleanup_stream(stream_id)

        # 如果流关闭了，清理连接
        if event.end_stream:
            self._cleanup_stream(stream_id)

    async def _tcp_to_quic_transfer(self, stream_id: int, target_sock: socket.socket) -> None:
        """
        从TCP MC服务器读取数据并发送到QUIC流

        Args:
            stream_id: QUIC流ID
            target_sock: 到MC服务器的TCP套接字
        """
        loop = asyncio.get_event_loop()
        buffer_size = self.config.buffer_size

        try:
            while True:
                # 使用线程池执行阻塞的recv操作
                data = await loop.run_in_executor(
                    None, lambda: target_sock.recv(buffer_size)
                )

                if not data:
                    logger.debug(f"流 #{stream_id}: TCP连接关闭")
                    # 关闭QUIC流
                    self._quic.send_stream_data(stream_id, data, end_stream=True)
                    self._quic.flush()
                    break

                # 发送到QUIC流
                self._quic.send_stream_data(stream_id, data)
                self._quic.flush()
                logger.debug(f"流 #{stream_id}: 转发 {len(data)} 字节 ← MC")

        except Exception as e:
            logger.debug(f"流 #{stream_id}: TCP→QUIC转发结束: {e}")
        finally:
            self._cleanup_stream(stream_id)

    def _cleanup_stream(self, stream_id: int) -> None:
        """清理单个流的资源"""
        # 关闭TCP连接
        sock = self._target_connections.pop(stream_id, None)
        if sock:
            try:
                sock.close()
            except Exception:
                pass

        # 取消转发任务
        task = self._transfer_tasks.pop(stream_id, None)
        if task and not task.done():
            task.cancel()

        logger.debug(f"流 #{stream_id}: 资源已清理")

    def _cleanup_all(self) -> None:
        """清理所有流的资源"""
        for stream_id in list(self._target_connections.keys()):
            self._cleanup_stream(stream_id)

        for task in self._transfer_tasks.values():
            if not task.done():
                task.cancel()
        self._transfer_tasks.clear()


async def run_quic_server(config: QuicConfig) -> None:
    """
    启动QUIC服务器

    使用 asyncio 事件循环运行 aioquic 服务器。

    Args:
        config: QUIC配置
    """
    assert config.cert_file is not None, "QUIC服务器需要指定证书文件"
    assert config.key_file is not None, "QUIC服务器需要指定私钥文件"

    # 创建QUIC配置
    quic_config = QuicConfiguration(
        alpn_protocols=[get_alpn_protocol()],
        is_client=False,
        max_data=config.max_data,
        max_stream_data=config.max_stream_data,
        max_streams=config.max_streams,
        idle_timeout=config.idle_timeout,
    )

    # 加载TLS证书
    quic_config.load_cert_chain(config.cert_file, config.key_file)

    # 加载CA证书（如果提供）
    if config.ca_file:
        with open(config.ca_file, "rb") as f:
            quic_config.cafile = config.ca_file

    logger.info("QUIC 服务器启动中")
    logger.info(f"  监听: {config.listen_host}:{config.listen_port}")
    logger.info(f"  目标MC服务器: {config.target_host}:{config.target_port}")
    logger.info(f"  ALPN: {get_alpn_protocol()}")
    logger.info(f"  0-RTT: {'启用' if config.zero_rtt else '禁用'}")
    logger.info(f"  Proxy Protocol v2: {'启用' if config.proxy_protocol else '禁用'}")

    # 创建服务器工厂
    def protocol_factory(*args, **kwargs):
        return MinecraftQuicServerProtocol(
            *args, config=config, **kwargs
        )

    # 启动服务器
    await serve(
        host=config.listen_host,
        port=config.listen_port,
        configuration=quic_config,
        create_protocol=protocol_factory,
    )

    logger.info("QUIC 服务器已就绪，等待连接...")

    # 保持运行
    try:
        await asyncio.Future()  # 永久等待
    except asyncio.CancelledError:
        logger.info("QUIC 服务器正在关闭...")


def start_quic_server(config: QuicConfig) -> None:
    """
    启动QUIC服务器的同步入口

    Args:
        config: QUIC配置
    """
    try:
        asyncio.run(run_quic_server(config))
    except KeyboardInterrupt:
        logger.info("收到中断信号，QUIC服务器已关闭")