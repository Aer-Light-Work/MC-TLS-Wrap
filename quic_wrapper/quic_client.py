"""
QUIC 客户端模块（aioquic 1.x）

本地监听一个 TCP 端口，接受 Minecraft 客户端连接；与远程 QUIC 服务器之间只维持
**一条共享 QUIC 连接**，每条本地 TCP 连接在该共享连接上开一条新的双向 QUIC 流
（真正的多路复用），而非各自新建 QUIC 连接。

数据流:
  MC客户端 → [本地明文TCP] → QUIC客户端 → [UDP/QUIC] → QUIC服务器
"""

import asyncio

from aioquic.asyncio import connect

from tls_wrapper.utils import get_logger

from ._relay import close_writer, join_either, pump
from .quic_context import QuicConfig, build_client_configuration, get_alpn_protocol

logger = get_logger(__name__)


async def _open_stream(protocol):
    """
    在共享 QUIC 连接上原子地开一条新双向流，返回 (reader, writer)。

    aioquic 1.3 的 create_stream() 依赖 get_next_available_stream_id()，而该计数器
    直到 send_stream_data 真正创建流时才自增；并发多次调用会拿到同一 stream_id 而冲突。
    这里在事件循环的单个同步步内：取 id → 立即 send_stream_data(b"") 触发创建(计数+4)
    → 用 _create_stream 取回 reader/writer，确保每条连接拿到互不相同的流。
    """
    quic = protocol._quic
    stream_id = quic.get_next_available_stream_id()
    quic.send_stream_data(stream_id, b"")  # 分配并推进 bidi 计数
    protocol.transmit()
    return protocol._create_stream(stream_id)


async def _handle_local(
    local_r: asyncio.StreamReader,
    local_w: asyncio.StreamWriter,
    protocol,
    config: QuicConfig,
) -> None:
    """把一条本地 TCP 连接中继到共享 QUIC 连接上的一条新双向流。"""
    peer = local_w.get_extra_info("peername")
    tag = f"MC客户端 {peer[0]}:{peer[1]}" if peer else "MC客户端"
    quic_r = None
    quic_w = None
    try:
        quic_r, quic_w = await _open_stream(protocol)
        logger.debug("[%s] 已建立 QUIC 流", tag)

        t_l2q = asyncio.create_task(pump(local_r, quic_w, config.buffer_size, "TCP→QUIC"))
        t_q2l = asyncio.create_task(pump(quic_r, local_w, config.buffer_size, "QUIC→TCP"))
        await join_either(t_l2q, t_q2l)
    except Exception as e:  # noqa: BLE001 - 单连接失败不影响其它连接
        logger.error("[%s] 中继失败: %s", tag, e)
    finally:
        close_writer(quic_w)    # 向服务器发该流 FIN
        close_writer(local_w)
        logger.debug("[%s] 连接已关闭", tag)


async def run_quic_client(config: QuicConfig) -> None:
    """
    启动 QUIC 客户端（单条共享 QUIC 连接 + 每 TCP 连接一条流）。

    Args:
        config: QUIC 配置（target_host/target_port 指向远程 QUIC 服务器）
    """
    quic_config = build_client_configuration(config)

    async with connect(
        config.target_host, config.target_port, configuration=quic_config
    ) as protocol:
        logger.info("已连接到远程 QUIC 服务器: %s:%d", config.target_host, config.target_port)

        server = await asyncio.start_server(
            lambda r, w: _handle_local(r, w, protocol, config),
            config.listen_host,
            config.listen_port,
        )

        logger.info("QUIC 客户端启动中")
        logger.info("  本地TCP监听: %s:%d", config.listen_host, config.listen_port)
        logger.info("  远程QUIC服务器: %s:%d", config.target_host, config.target_port)
        logger.info("  ALPN: %s", get_alpn_protocol())

        async with server:
            await server.serve_forever()


def start_quic_client(config: QuicConfig) -> None:
    """QUIC 客户端同步入口。"""
    try:
        asyncio.run(run_quic_client(config))
    except KeyboardInterrupt:
        logger.info("收到中断信号，QUIC 客户端已关闭")
