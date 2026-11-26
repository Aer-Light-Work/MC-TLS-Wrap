"""
tests/test_proxy_relay.py — 中继层（_pump/_relay_one）行为测试。

用 loopback socketpair 直接测试中继，不依赖 TLS/证书。
"""

import socket
import threading
import time

import pytest

import tls_wrapper.proxy as P


@pytest.fixture(autouse=True)
def _reset_shutdown():
    """每个测试前后重置全局关闭信号，避免 set() 泄漏到其他用例。"""
    P._shutdown.clear()
    yield
    P._shutdown.clear()


def _recv_exact(sock, n, timeout=2.0):
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


class TestBidirectionalRelay:
    def test_forward_both_directions(self):
        c1, c2 = socket.socketpair()   # c1=中继客户端侧, c2=测试扮演客户端
        b1, b2 = socket.socketpair()   # b1=中继后端侧, b2=测试扮演后端

        pump = threading.Thread(target=P._pump, args=(c1, b1, "test", 4096), daemon=True)
        pump.start()
        try:
            # 客户端 → 后端
            c2.sendall(b"HELLO")
            assert _recv_exact(b2, 5) == b"HELLO"
            # 后端 → 客户端
            b2.sendall(b"WORLD!")
            assert _recv_exact(c2, 6) == b"WORLD!"
        finally:
            c2.close()
            b2.close()
            pump.join(timeout=3.0)
        assert not pump.is_alive()

    def test_large_payload_integrity(self):
        c1, c2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        payload = bytes(range(256)) * 4096  # ~1MB

        pump = threading.Thread(target=P._pump, args=(c1, b1, "test", 65536), daemon=True)
        pump.start()
        received = {"buf": b""}

        def reader():
            b2.settimeout(5.0)
            while True:
                try:
                    chunk = b2.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                received["buf"] += chunk
                if len(received["buf"]) >= len(payload):
                    break

        rt = threading.Thread(target=reader, daemon=True)
        rt.start()
        c2.sendall(payload)
        rt.join(timeout=6.0)
        assert received["buf"] == payload

        c2.close()
        b2.close()
        pump.join(timeout=3.0)


class TestHalfClose:
    def test_peer_eof_propagates_shutdown_wr(self):
        # 客户端写端关闭 → 后端应读到 EOF（中继向 dst 传播半关闭）
        c1, c2 = socket.socketpair()
        b1, b2 = socket.socketpair()

        pump = threading.Thread(target=P._pump, args=(c1, b1, "test", 4096), daemon=True)
        pump.start()

        b2.sendall(b"PING")
        assert _recv_exact(c2, 4) == b"PING"

        # 关闭客户端写端：先 shutdown(SHUT_WR) 制造单向 EOF
        c2.shutdown(socket.SHUT_WR)
        b2.settimeout(3.0)
        # 后端应收到空数据（EOF），因为中继对 b1 执行了 shutdown(SHUT_WR)
        assert b2.recv(10) == b""

        c2.close()
        b2.close()
        pump.join(timeout=3.0)
        assert not pump.is_alive()


class TestNoHeadOfLineBlocking:
    def test_blocked_direction_does_not_stall_reverse(self):
        c1, c2 = socket.socketpair()
        b1, b2 = socket.socketpair()

        pump = threading.Thread(target=P._pump, args=(c1, b1, "test", 65536), daemon=True)
        pump.start()

        # a→b 方向灌大量数据但不从 b2 读 → 中继 sendall(b1) 阻塞（填满内核缓冲）
        stop = threading.Event()

        def flood():
            c2.settimeout(5.0)
            big = b"X" * (1 << 16)
            try:
                while not stop.is_set():
                    c2.sendall(big)
            except OSError:
                pass

        ft = threading.Thread(target=flood, daemon=True)
        ft.start()

        # 关键：反向 b→a 仍应流通（证明双线程消除 HOL）
        token = b"REVERSE-OK"
        b2.settimeout(3.0)
        b2.sendall(token)
        got = _recv_exact(c2, len(token), timeout=3.0)

        stop.set()
        ft.join(timeout=3.0)
        c2.close()
        b2.close()
        pump.join(timeout=3.0)

        assert got == token


class TestShutdownWakeup:
    def test_global_shutdown_wakes_idle_pump_quickly(self):
        # 空闲中继应在 _shutdown.set() 后 <100ms 返回（靠 waker，而非 30s 兜底超时）
        c1, c2 = socket.socketpair()
        b1, b2 = socket.socketpair()

        done = threading.Event()

        def run():
            P._pump(c1, b1, "test", 4096)
            done.set()

        pump = threading.Thread(target=run, daemon=True)
        pump.start()

        time.sleep(0.1)  # 让两方向线程进入 select 阻塞
        t0 = time.perf_counter()
        P._shutdown.set()
        woke = done.wait(timeout=1.0)
        elapsed = time.perf_counter() - t0

        c2.close()
        b2.close()
        pump.join(timeout=2.0)

        assert woke, "_pump 未在 1s 内返回"
        assert elapsed < 0.1, f"唤醒耗时 {elapsed:.3f}s，疑似依赖轮询而非 waker"
