"""
tests/test_https_page.py — HTTPS 状态提示页测试。

覆盖：HTML 构建/转义、配置项（CLI 与 TOML）、真实 TLS 回环双路径：
浏览器(ALPN=http/1.1) → 提示页；MC-TLS-Wrap 风格客户端(无 ALPN) → 正常代理转发。
"""

import socket
import ssl
import threading
import time

import pytest

import tls_wrapper.proxy as P
from tls_wrapper.config import (
    AppConfig,
    TunnelSpec,
    load_config_file,
    parse_server_args,
)
from tls_wrapper.http_page import build_status_page

CERT = "certs/server.crt"
KEY = "certs/server.key"
CA = "certs/ca.crt"

needs_certs = pytest.mark.skipif(
    not (all(__import__("os").path.exists(p) for p in (CERT, KEY, CA))),
    reason="需要 certs/ 下的测试证书",
)


class TestPageBuild:
    def test_contains_name_and_hint(self):
        html = build_status_page("MyWorld").decode("utf-8")
        assert "MyWorld" in html
        assert "MC-TLS-Wrap" in html
        assert "Minecraft" in html

    def test_escapes_server_name(self):
        html = build_status_page('<script>x</script>').decode("utf-8")
        assert "<script>" not in html
        assert "&lt;script&gt;" in html


class TestConfigOption:
    def test_cli_flag(self):
        cfg = parse_server_args([
            "--cert", "c", "--key", "k", "--https-status-page",
        ])
        assert cfg.tunnels[0].https_status_page is True

    def test_default_off(self):
        cfg = parse_server_args(["--cert", "c", "--key", "k"])
        assert cfg.tunnels[0].https_status_page is False

    def test_toml_key(self, tmp_path):
        path = tmp_path / "s.toml"
        path.write_text(
            '[[tunnel]]\nlisten="127.0.0.1:1"\ntarget="127.0.0.1:2"\n'
            'cert="c"\nkey="k"\nhttps_status_page=true\n',
            encoding="utf-8",
        )
        cfg = load_config_file(str(path), "server")
        assert cfg.tunnels[0].https_status_page is True


def _browser_client(port: int, server_hostname: str, alpn) -> tuple:
    """返回 (ssl_sock, selected_alpn)"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(CA)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    s = ctx.wrap_socket(raw, server_hostname=server_hostname)
    return s, s.selected_alpn_protocol()


@needs_certs
class TestHttpsPageEndToEnd:
    PORT = 41601
    TARGET = 41602

    def _start_stack(self, https_page: bool, server_name: str):
        """启动 run_server(单隧道) + echo 假后端，返回停止函数。"""
        tunnel = TunnelSpec(
            name="page-test",
            listen_host="127.0.0.1", listen_port=self.PORT,
            target_host="127.0.0.1", target_port=self.TARGET,
            cert_file=CERT, key_file=KEY,
            server_name=server_name,
            https_status_page=https_page,
        )
        cfg = AppConfig(tunnels=[tunnel], mode="server")

        stop_backend = threading.Event()

        def backend():
            ls = socket.socket()
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", self.TARGET))
            ls.listen(4)
            ls.settimeout(0.5)
            while not stop_backend.is_set():
                try:
                    conn, _ = ls.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                def echo(cc):
                    cc.settimeout(10)
                    try:
                        while not stop_backend.is_set():
                            d = cc.recv(4096)
                            if not d:
                                break
                            cc.sendall(d)  # echo 原样回传
                    except OSError:
                        pass
                    finally:
                        cc.close()
                threading.Thread(target=echo, args=(conn,), daemon=True).start()
            ls.close()

        bt = threading.Thread(target=backend, daemon=True)
        bt.start()
        runner = threading.Thread(target=P.run_server, args=(cfg,), daemon=True)
        runner.start()
        time.sleep(0.6)

        def cleanup():
            P._shutdown.set()
            stop_backend.set()
            runner.join(timeout=4)
            bt.join(timeout=4)

        return cleanup

    def test_browser_gets_status_page(self):
        cleanup = self._start_stack(https_page=True, server_name="TestWorld")
        try:
            s, alpn = _browser_client(self.PORT, "127.0.0.1", ["http/1.1"])
            assert alpn == "http/1.1"
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            s.settimeout(5)
            resp = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
            s.close()
            assert resp.startswith(b"HTTP/1.1 200 OK")
            assert b"TestWorld" in resp
            assert b"Minecraft" in resp
            assert b"Content-Type: text/html" in resp
        finally:
            cleanup()

    def test_no_alpn_client_uses_proxy_path(self):
        """无 ALPN 的 MC-TLS-Wrap 风格客户端：数据透传到后端并被 echo 回来，而非收到提示页。"""
        cleanup = self._start_stack(https_page=True, server_name="TestWorld")
        try:
            s, alpn = _browser_client(self.PORT, "127.0.0.1", None)
            assert alpn is None
            s.sendall(b"MC-PAYLOAD-123")
            s.settimeout(5)
            got = b""
            while got != b"MC-PAYLOAD-123":
                chunk = s.recv(64)
                if not chunk:
                    break
                got += chunk
            s.close()
            assert got == b"MC-PAYLOAD-123"
            assert not got.startswith(b"HTTP/1.1")
        finally:
            cleanup()

    def test_page_disabled_no_alpn_advertised(self):
        """默认关闭时服务器不协商 ALPN，浏览器连接也不会得到提示页。"""
        cleanup = self._start_stack(https_page=False, server_name="Quiet")
        try:
            s, alpn = _browser_client(self.PORT, "127.0.0.1", ["http/1.1"])
            assert alpn is None  # 服务器未启用页面 → 不协商 ALPN
            s.close()
        finally:
            cleanup()
