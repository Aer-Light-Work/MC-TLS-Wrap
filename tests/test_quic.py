"""
tests/test_quic.py — QUIC 模块（aioquic 1.x）测试。

- 构造器回归锁：确保 build_*_configuration 不再使用已移除的 QuicConfiguration
  参数（旧代码正因 max_streams kwarg 在 import/运行期崩溃）。
- 端到端 echo：真实 UDP 握手 + 单连接多流中继。

无 aioquic 或缺证书时整体跳过（QUIC 为可选依赖）。
"""

import asyncio
import os

import pytest

pytest.importorskip("aioquic")

from aioquic.asyncio import QuicConnectionProtocol  # noqa: E402  验证 1.x API 存在

from quic_wrapper.quic_client import run_quic_client  # noqa: E402
from quic_wrapper.quic_context import (  # noqa: E402
    QuicConfig,
    build_client_configuration,
    build_server_configuration,
)
from quic_wrapper.quic_server import run_quic_server  # noqa: E402

CERT = "certs/server.crt"
KEY = "certs/server.key"
_CA = "certs/ca.crt"

needs_certs = pytest.mark.skipif(
    not (os.path.exists(CERT) and os.path.exists(KEY)),
    reason="需要 certs/server.crt 与 certs/server.key",
)


class TestConfigBuilders:
    """构造器回归锁：直接锁死旧崩溃点（max_streams kwarg 等）。"""

    @needs_certs
    def test_build_server_configuration_ok(self):
        cfg = QuicConfig(cert_file=CERT, key_file=KEY, target_host="127.0.0.1", target_port=1)
        qc = build_server_configuration(cfg)
        assert qc.is_client is False
        assert qc.certificate is not None  # load_cert_chain 生效
        # aioquic 1.x 已无 max_streams 属性——若构造误传会 TypeError，此处即回归锁
        assert not hasattr(qc, "max_streams")

    def test_build_client_configuration_ok(self):
        cfg = QuicConfig(target_host="remote.example", target_port=4433, ignore_cert_check=True)
        qc = build_client_configuration(cfg)
        assert qc.is_client is True
        assert qc.server_name == "remote.example"

    def test_server_config_requires_cert(self):
        with pytest.raises(ValueError):
            build_server_configuration(QuicConfig())  # 无 cert/key

    def test_protocol_base_available(self):
        # 1.x QuicConnectionProtocol 应暴露 create_stream / transmit
        assert hasattr(QuicConnectionProtocol, "create_stream")
        assert hasattr(QuicConnectionProtocol, "transmit")
        assert not hasattr(QuicConnectionProtocol, "flush")  # flush 已从 1.x 移除


@needs_certs
class TestQuicEndToEnd:
    def _echo_handler(self, reader, writer):
        async def _serve():
            try:
                data = await reader.read(4096)
                if data:
                    writer.write(b"E:" + data)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                if not writer.is_closing():
                    writer.close()

        return asyncio.ensure_future(_serve())

    def test_quic_e2e_echo(self):
        ECHO_PORT, QUIC_PORT, CLI_PORT = 45435, 45433, 45434

        async def _run():
            echo_srv = await asyncio.start_server(
                lambda r, w: self._echo_handler(r, w), "127.0.0.1", ECHO_PORT
            )

            srv_cfg = QuicConfig(
                cert_file=CERT, key_file=KEY,
                listen_host="127.0.0.1", listen_port=QUIC_PORT,
                target_host="127.0.0.1", target_port=ECHO_PORT,
            )
            cli_cfg = QuicConfig(
                listen_host="127.0.0.1", listen_port=CLI_PORT,
                target_host="127.0.0.1", target_port=QUIC_PORT,
                ignore_cert_check=True,
            )

            srv_task = asyncio.create_task(run_quic_server(srv_cfg))
            await asyncio.sleep(0.4)  # 等待 UDP 绑定
            cli_task = asyncio.create_task(run_quic_client(cli_cfg))

            result = None
            try:
                await asyncio.sleep(0.6)  # 等待 QUIC 握手 + 本地监听就绪
                r, w = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", CLI_PORT), timeout=5
                )
                w.write(b"quic-hello")
                await w.drain()
                result = await asyncio.wait_for(r.read(100), timeout=5)
                w.close()
            finally:
                for t in (cli_task, srv_task):
                    t.cancel()
                await asyncio.wait([cli_task, srv_task], timeout=5)
                echo_srv.close()
                await echo_srv.wait_closed()

            return result

        got = asyncio.run(asyncio.wait_for(_run(), timeout=20))
        assert got == b"E:quic-hello", got

    def test_multiplex_two_streams_single_connection(self):
        """两条并发本地 TCP 连接应复用同一条 QUIC 连接（各自一条流）。"""
        ECHO_PORT, QUIC_PORT, CLI_PORT = 45445, 45443, 45444

        async def _run():
            echo_srv = await asyncio.start_server(
                lambda r, w: self._echo_handler(r, w), "127.0.0.1", ECHO_PORT
            )
            srv_cfg = QuicConfig(
                cert_file=CERT, key_file=KEY,
                listen_host="127.0.0.1", listen_port=QUIC_PORT,
                target_host="127.0.0.1", target_port=ECHO_PORT,
            )
            cli_cfg = QuicConfig(
                listen_host="127.0.0.1", listen_port=CLI_PORT,
                target_host="127.0.0.1", target_port=QUIC_PORT,
                ignore_cert_check=True,
            )
            srv_task = asyncio.create_task(run_quic_server(srv_cfg))
            await asyncio.sleep(0.4)
            cli_task = asyncio.create_task(run_quic_client(cli_cfg))

            results = []
            try:
                await asyncio.sleep(0.6)

                async def one(msg: bytes) -> bytes:
                    r, w = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", CLI_PORT), timeout=5
                    )
                    w.write(msg)
                    await w.drain()
                    data = await asyncio.wait_for(r.read(100), timeout=5)
                    w.close()
                    return data

                results = await asyncio.gather(one(b"A"), one(b"B"))
            finally:
                for t in (cli_task, srv_task):
                    t.cancel()
                await asyncio.wait([cli_task, srv_task], timeout=5)
                echo_srv.close()
                await echo_srv.wait_closed()
            return results

        got = asyncio.run(asyncio.wait_for(_run(), timeout=20))
        assert sorted(got) == [b"E:A", b"E:B"], got
