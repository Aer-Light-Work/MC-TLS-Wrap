"""
QUIC 服务器模块（aioquic 1.x）

监听 UDP 端口接受 QUIC 连接；每条由客户端发起的 QUIC 双向流对应一条到本地
Minecraft TCP 后端的 asyncio 连接。全程非阻塞（事件循环内不做同步 socket 调用），
可选向后端发送 Proxy Protocol v2 头部传递客户端真实地址。

数据流:
  MC客户端 → [UDP/QUIC] → QUIC服务器 → [asyncio TCP] → MC服务器
"""

import asyncio
from typing import Optional, Tuple

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted

from tls_wrapper.proxy_protocol import PP2Command, PP2Family, PP2Version, ProxyProtocolHeader
from tls_wrapper.utils import get_logger

from ._relay import close_writer, join_either, pump
from .quic_context import QuicConfig, build_server_configuration, get_alpn_protocol

logger = get_logger(__name__)


class MinecraftQuicServerProtocol(QuicConnectionProtocol):
    """
    单个 QUIC 连接的服务器协议。

    复用基类的 reader/writer 路由：每条客户端流触发一次 _on_stream，在其中建立
    后端 TCP 连接并双向中继。
    """

    def __init__(self, quic, *, config: QuicConfig, stream_handler=None, **kwargs):
        self.config = config
        self._peer_addr: Optional[Tuple] = None
        self._stream_tasks: "set[asyncio.Task]" = set()
        # 忽略 serve() 传入的 stream_handler，绑定自身同步回调
        super().__init__(quic, stream_handler=self._on_stream, **kwargs)

    def datagram_received(self, data, addr) -> None:
        # 捕获对端真实 UDP 地址（proxy protocol 用）；连接迁移下取首包地址即可
        if self._peer_addr is None:
            self._peer_addr = tuple(addr)[:2]
        super().datagram_received(data, addr)

    def quic_event_received(self, event) -> None:
        if isinstance(event, HandshakeCompleted):
            logger.info(
                "QUIC 握手完成: %s (ALPN=%s)",
                self._peer_addr, event.alpn_protocol,
            )
        elif isinstance(event, ConnectionTerminated):
            logger.info("QUIC 连接终止: error_code=%d", event.error_code)
        # reader/writer 的建立与 EOF 交由基类处理
        super().quic_event_received(event)

    def _on_stream(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """基类对每条客户端流的同步回调 → 转为后台任务。"""
        task = asyncio.create_task(self._handle_stream(reader, writer))
        self._stream_tasks.add(task)
        task.add_done_callback(self._stream_tasks.discard)

    async def _handle_stream(
        self, r: asyncio.StreamReader, w: asyncio.StreamWriter
    ) -> None:
        """把一条 QUIC 流中继到一条后端 TCP 连接。"""
        backend_r: Optional[asyncio.StreamReader] = None
        backend_w: Optional[asyncio.StreamWriter] = None
        try:
            backend_r, backend_w = await asyncio.open_connection(
                self.config.target_host, self.config.target_port
            )

            if self.config.proxy_protocol:
                self._write_proxy_protocol(backend_w)

            logger.debug("流已连接后端 %s:%d", self.config.target_host, self.config.target_port)

            t_q2t = asyncio.create_task(
                pump(r, backend_w, self.config.buffer_size, "QUIC→TCP")
            )
            t_t2q = asyncio.create_task(
                pump(backend_r, w, self.config.buffer_size, "TCP→QUIC")
            )
            await join_either(t_q2t, t_t2q)
        except Exception as e:  # noqa: BLE001 - 单流失败不应影响其它流/连接
            logger.error("QUIC 流处理失败: %s", e)
        finally:
            close_writer(w)
            close_writer(backend_w)

    def _write_proxy_protocol(self, backend_w: asyncio.StreamWriter) -> None:
        if not self._peer_addr:
            return
        client_host, client_port = self._peer_addr
        family = PP2Family.TCP6 if ":" in str(client_host) else PP2Family.TCP4
        header = ProxyProtocolHeader(
            version=PP2Version.V2,
            command=PP2Command.PROXY,
            family=family,
            src_addr=str(client_host),
            src_port=int(client_port),
            dst_addr=str(self.config.listen_host),
            dst_port=int(self.config.listen_port),
        )
        backend_w.write(header.encode())


async def run_quic_server(config: QuicConfig) -> None:
    """
    启动 QUIC 服务器（保持单条 listen→target 隧道）。

    Args:
        config: QUIC 配置（含 cert_file/key_file）
    """
    quic_config = build_server_configuration(config)

    logger.info("QUIC 服务器启动中")
    logger.info("  监听: %s:%s", config.listen_host, config.listen_port)
    logger.info("  目标MC服务器: %s:%s", config.target_host, config.target_port)
    logger.info("  ALPN: %s", get_alpn_protocol())
    logger.info("  Proxy Protocol v2: %s", "启用" if config.proxy_protocol else "禁用")

    server = await serve(
        config.listen_host,
        config.listen_port,
        configuration=quic_config,
        create_protocol=lambda *args, **kwargs: MinecraftQuicServerProtocol(
            *args, config=config, **kwargs
        ),
    )
    logger.info("QUIC 服务器已就绪，等待连接...")

    try:
        await asyncio.Future()  # 运行至被取消（Ctrl+C → KeyboardInterrupt → asyncio.run 取消任务）
    except asyncio.CancelledError:
        logger.info("QUIC 服务器正在关闭...")
        raise
    finally:
        server.close()


def start_quic_server(config: QuicConfig) -> None:
    """QUIC 服务器同步入口。"""
    try:
        asyncio.run(run_quic_server(config))
    except KeyboardInterrupt:
        logger.info("收到中断信号，QUIC 服务器已关闭")
