"""
tests/test_proxy_multitunnel.py — 多隧道 supervisor 冒烟测试。

用仓库现有证书起两条 server 隧道（不同端口、不同 server_name），
以明文 Minecraft status 握手分别 ping，验证各隧道返回自己的 server_name，
从而覆盖：逐隧道 SSLContext/监听/accept 线程、连接类型分类、明文分支、
supervisor 的启动与优雅关闭。
"""

import socket
import threading
import time

import pytest

import tls_wrapper.proxy as P
from tls_wrapper.config import AppConfig, TunnelSpec
from tls_wrapper.minecraft_protocol import write_string, write_varint

CERT = "certs/server.crt"
KEY = "certs/server.key"


def _certs_available():
    import os
    return os.path.exists(CERT) and os.path.exists(KEY)


pytestmark = pytest.mark.skipif(
    not _certs_available(), reason="需要 certs/server.crt 与 certs/server.key"
)


def _make_tunnel(port: int, server_name: str) -> TunnelSpec:
    return TunnelSpec(
        name=f"t{port}",
        listen_host="127.0.0.1", listen_port=port,
        target_host="127.0.0.1", target_port=1,  # 明文分支不连后端
        cert_file=CERT, key_file=KEY,
        server_name=server_name,
    )


def _read_packet(sock) -> bytes:
    """读取一个 VarInt 长度前缀 + 包体。"""
    sock.settimeout(3.0)
    varint = bytearray()
    while True:
        b = sock.recv(1)
        if not b:
            break
        varint.append(b[0])
        if (b[0] & 0x80) == 0:
            break
    length, _ = _decode_varint(bytes(varint))
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            break
        body += chunk
    return body


def _decode_varint(data: bytes) -> tuple:
    val = 0
    shift = 0
    for i, byte in enumerate(data):
        val |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return val, i + 1
        shift += 7
    return val, len(data)


def _status_handshake(address: str, port: int) -> bytes:
    body = (
        write_varint(0)            # 包 ID = Handshake
        + write_varint(767)        # 协议版本
        + write_string(address)
        + port.to_bytes(2, "big")  # 服务器端口（UnsignedShort）
        + write_varint(1)          # next_state = 1 (Status)
    )
    return write_varint(len(body)) + body


def _status_request() -> bytes:
    body = write_varint(0)  # Status Request 包 ID
    return write_varint(len(body)) + body


def _ping_status(port: int) -> bytes:
    """向 127.0.0.1:port 发起明文 status 查询，返回响应包体原始字节。"""
    deadline = time.time() + 5.0
    last_err = None
    while time.time() < deadline:
        s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            s.sendall(_status_handshake("127.0.0.1", port))
            s.sendall(_status_request())
            body = _read_packet(s)
            return body
        except (ConnectionError, socket.timeout, OSError) as e:
            last_err = e
            time.sleep(0.1)
        finally:
            try:
                s.close()
            except OSError:
                pass
    raise AssertionError(f"status ping 始终失败: {last_err}")


class TestMultiTunnelServer:
    def test_two_tunnels_respect_own_server_name(self):
        # 选两个高位端口，避免冲突
        port_a, port_b = 41565, 41575
        cfg = AppConfig(
            tunnels=[
                _make_tunnel(port_a, "LOBBY_ALPHA"),
                _make_tunnel(port_b, "LOBBY_BETA"),
            ],
            mode="server",
        )

        runner = threading.Thread(target=P.run_server, args=(cfg,), daemon=True)
        runner.start()
        try:
            resp_a = _ping_status(port_a)
            resp_b = _ping_status(port_b)
        finally:
            P._shutdown.set()
            runner.join(timeout=4.0)

        assert b"LOBBY_ALPHA" in resp_a, resp_a[:80]
        assert b"LOBBY_BETA" in resp_b, resp_b[:80]
        # 交叉验证：A 的响应不应含 B 的名字
        assert b"LOBBY_BETA" not in resp_a
        assert runner is not None

    def test_all_tunnels_shut_down_together(self):
        port_a, port_b = 41585, 41595
        cfg = AppConfig(
            tunnels=[
                _make_tunnel(port_a, "X1"),
                _make_tunnel(port_b, "X2"),
            ],
            mode="server",
        )
        runner = threading.Thread(target=P.run_server, args=(cfg,), daemon=True)
        runner.start()
        _ping_status(port_a)  # 确保已就绪
        P._shutdown.set()
        runner.join(timeout=4.0)
        assert not runner.is_alive(), "run_server 未在关闭信号后退出"
