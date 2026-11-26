"""
QUIC客户端模块

基于 aioquic 实现 QUIC 客户端，本地监听 TCP 端口，
将来自 Minecraft 客户端的 TCP 流量包装到 QUIC 连接中。
支持 0-RTT 快速连接和 mTLS。

数据流:
  MC客户端 → [TCP] → QUIC客户端 → [UDP/TLS1.3] → QUIC服务器
"""

import asyncio
import socket
import ssl
from typing import Optional

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived, HandshakeCompleted, ConnectionTerminated

from tls_wrapper.utils import get_logger
from .quic_context import QuicConfig, create_quic_ssl_context_client, get_alpn_protocol

logger = get_logger(__name__)


class MinecraftQuicClientProtocol(QuicConnectionProtocol):
    """
    Minecraft QUIC 客户端协议实现

    建立到QUIC服务器的连接后，创建QUIC流来转发数据。
    """

    def __init__(self, *args, config: QuicConfig, **kwargs):
        super().__init__(*args, **kwargs)
        self.config = config
        self._connected_event = asyncio.Event()
        self._streams: dict[int, asyncio.Queue] = {}

    def quic_event_received(self, event) -> None:
        """处理QUIC事件"""
        if isinstance(event, HandshakeCompleted):
            logger.info(f"QUIC握手完成 (ALPN: {event.alpn_protocol})")
            self._connected_event.set()
        elif isinstance(event, StreamDataReceived):
            # 将数据放入对应流的队列
            stream_id = event.stream_id
            if stream_id in self._streams:
                self._streams[stream_id].put_nowait(
                    (event.data, event.end_stream)
                )
        elif isinstance(event, ConnectionTerminated):
            logger.info(f"QUIC连接终止: {event.error_code}")
            # 通知所有流结束
            for q in self._streams.values():
                q.put_nowait((b"", True))

    async def wait_connected(self) -> None:
        """等待连接建立"""
        await self._connected_event.wait()

    def create_stream(self) -> tuple[int, asyncio.Queue]:
        """
        创建新的QUIC流

        Returns:
            tuple: (stream_id, data_queue) 流ID和数据接收队列
        """
        stream_id = self._quic.get_next_available_stream_id()
        queue: asyncio.Queue = asyncio.Queue()
        self._streams[stream_id] = queue
        return stream_id, queue


async def run_quic_client(config: QuicConfig) -> None:
    """
    启动QUIC客户端

    本地监听TCP端口，接受MC客户端连接，通过QUIC转发到远程服务器。
    每个MC客户端TCP连接对应一个QUIC流。

    Args:
        config: QUIC配置
    """
    # 创建QUIC配置
    quic_config = QuicConfiguration(
        alpn_protocols=[get_alpn_protocol()],
        is_client=True,
        max_data=config.max_data,
        max_stream_data=config.max_stream_data,
        max_streams=config.max_streams,
        idle_timeout=config.idle_timeout,
    )

    # 配置证书验证
    if config.ca_file:
        quic_config.load_verify_locations(config.ca_file)

    if config.ignore_cert_check:
        quic_config.verify_mode = ssl.CERT_NONE
        logger.warning("跳过服务器证书验证（不安全，仅用于测试）")

    # 加载客户端mTLS证书
    if config.client_cert_file and config.client_key_file:
        quic_config.load_cert_chain(config.client_cert_file, config.client_key_file)
        logger.info("已加载客户端mTLS证书")

    # 创建TCP监听服务器
    loop = asyncio.get_event_loop()
    server = await loop.create_server(
        lambda: McTcpProtocol(config),
        config.listen_host,
        config.listen_port,
    )

    logger.info("QUIC 客户端启动中")
    logger.info(f"  本地TCP监听: {config.listen_host}:{config.listen_port}")
    logger.info(f"  远程QUIC服务器: {config.target_host}:{config.listen_port}")
    logger.info(f"  ALPN: {get_alpn_protocol()}")
    logger.info(f"  0-RTT: {'启用' if config.zero_rtt else '禁用'}")

    async with server:
        await server.serve_forever()


class McTcpProtocol(asyncio.Protocol):
    """
    本地TCP协议处理

    接受MC客户端的TCP连接，为每个连接创建QUIC流进行转发。
    """

    def __init__(self, config: QuicConfig):
        self.config = config
        self.transport: Optional[asyncio.Transport] = None
        self._quic_protocol: Optional[MinecraftQuicClientProtocol] = None
        self._stream_id: Optional[int] = None
        self._stream_queue: Optional[asyncio.Queue] = None
        self._transfer_task: Optional[asyncio.Task] = None
        self._peer_info: str = ""

    def connection_made(self, transport: asyncio.Transport) -> None:
        """TCP连接建立"""
        self.transport = transport
        peername = transport.get_extra_info("peername")
        self._peer_info = f"{peername[0]}:{peername[1]}" if peername else "unknown"
        logger.info(f"MC客户端已连接: {self._peer_info}")

        # 启动QUIC连接和转发
        asyncio.create_task(self._setup_quic())

    def data_received(self, data: bytes) -> None:
        """接收到MC客户端数据，转发到QUIC流"""
        if self._quic_protocol and self._stream_id is not None:
            self._quic_protocol._quic.send_stream_data(self._stream_id, data)
            self._quic_protocol._quic.flush()
            logger.debug(f"流 #{self._stream_id}: 转发 {len(data)} 字节 → QUIC")

    def connection_lost(self, exc) -> None:
        """TCP连接丢失"""
        logger.info(f"MC客户端断开: {self._peer_info}")
        self._cleanup()

    async def _setup_quic(self) -> None:
        """建立QUIC连接并创建流"""
        try:
            quic_config = QuicConfiguration(
                alpn_protocols=[get_alpn_protocol()],
                is_client=True,
                max_data=self.config.max_data,
                max_stream_data=self.config.max_stream_data,
                max_streams=self.config.max_streams,
                idle_timeout=self.config.idle_timeout,
            )

            if self.config.ca_file:
                quic_config.load_verify_locations(self.config.ca_file)

            if self.config.ignore_cert_check:
                quic_config.verify_mode = ssl.CERT_NONE

            if self.config.client_cert_file and self.config.client_key_file:
                quic_config.load_cert_chain(
                    self.config.client_cert_file, self.config.client_key_file
                )

            # 连接到QUIC服务器
            self._quic_protocol = await connect(
                host=self.config.target_host,
                port=self.config.listen_port,
                configuration=quic_config,
                create_protocol=lambda *args, **kwargs: MinecraftQuicClientProtocol(
                    *args, config=self.config, **kwargs
                ),
            )

            # 等待握手完成
            await self._quic_protocol.wait_connected()

            # 创建QUIC流
            self._stream_id, self._stream_queue = self._quic_protocol.create_stream()
            logger.debug(f"QUIC流 #{self._stream_id} 已创建")

            # 启动从QUIC到TCP的反向转发
            self._transfer_task = asyncio.create_task(
                self._quic_to_tcp_transfer()
            )

        except Exception as e:
            logger.error(f"建立QUIC连接失败: {e}")
            self._cleanup()

    async def _quic_to_tcp_transfer(self) -> None:
        """从QUIC流读取数据并转发到本地TCP"""
        try:
            while True:
                data, end_stream = await self._stream_queue.get()

                if self.transport and not self.transport.is_closing():
                    if data:
                        self.transport.write(data)
                        logger.debug(
                            f"流 #{self._stream_id}: 转发 {len(data)} 字节 ← QUIC"
                        )

                    if end_stream:
                        logger.debug(f"流 #{self._stream_id}: QUIC流关闭")
                        break
                else:
                    break
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.debug(f"QUIC→TCP转发结束: {e}")
        finally:
            self._cleanup()

    def _cleanup(self) -> None:
        """清理资源"""
        if self.transport and not self.transport.is_closing():
            self.transport.close()

        if self._transfer_task and not self._transfer_task.done():
            self._transfer_task.cancel()

        if self._stream_id is not None and self._quic_protocol:
            self._quic_protocol._streams.pop(self._stream_id, None)


def start_quic_client(config: QuicConfig) -> None:
    """
    启动QUIC客户端的同步入口

    Args:
        config: QUIC配置
    """
    try:
        asyncio.run(run_quic_client(config))
    except KeyboardInterrupt:
        logger.info("收到中断信号，QUIC客户端已关闭")