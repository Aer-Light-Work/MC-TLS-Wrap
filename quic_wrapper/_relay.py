"""
QUIC 中继复用工具

server 与 client 都用 asyncio 的 StreamReader/StreamWriter 做双向拷贝，
二者共享本模块的 pump / join / close 原语。
"""

import asyncio
from typing import Optional

from tls_wrapper.utils import get_logger

logger = get_logger(__name__)


async def pump(
    reader: asyncio.StreamReader,
    writer: Optional[asyncio.StreamWriter],
    buffer_size: int,
    tag: str = "",
) -> None:
    """
    从 reader 读到 EOF 并写入 writer。

    结束（EOF/错误/取消）后尝试对 writer 半关闭（write_eof：TCP 发 FIN，
    QUIC 流发 end_stream），以便对向 pump 也能收敛。writer 为 None 时仅排空读侧。
    """
    try:
        while True:
            data = await reader.read(buffer_size)
            if not data:
                break
            if writer is None or writer.is_closing():
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError, OSError) as e:
        logger.debug("[%s] 中继读端结束: %s", tag, e)
    finally:
        if writer is not None:
            try:
                if not writer.is_closing():
                    writer.write_eof()
            except Exception:  # noqa: BLE001 - 半关闭尽力而为
                pass


async def join_either(*tasks: "asyncio.Task") -> None:
    """
    等待任一任务完成即返回，并取消仍未完成的其它任务。

    双向中继中一个方向结束（EOF/错误）意味着该连接应整体收尾。
    """
    if not tasks:
        return
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for t in pending:
        t.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    # 触发未显式处理的任务异常（若有），避免 "exception never retrieved"
    for t in done:
        if not t.cancelled() and t.exception() is not None:
            logger.debug("中继任务异常: %s", t.exception())


def close_writer(writer: Optional[asyncio.StreamWriter]) -> None:
    """安全关闭 StreamWriter（幂等、吞异常）。"""
    if writer is None:
        return
    try:
        if not writer.is_closing():
            writer.close()
    except Exception:  # noqa: BLE001
        pass
