"""
HTTPS 状态提示页模块

当隧道开启 https_status_page 时，浏览器（ALPN 协商到 http/1.1）连接到
TLS 端口会看到本提示页，而非 Minecraft 流量代理。仅使用标准库实现最小
HTTP/1.1 响应（Connection: close，不保持活动连接）。
"""

import html
import socket

from .utils import get_logger

logger = get_logger(__name__)

_MAX_REQUEST_BYTES = 16384
_READ_TIMEOUT = 5.0

_PAGE_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{name} — MC-TLS-Wrap  protected</title>
<style>
  body {{ margin:0; min-height:100vh; display:flex; align-items:center;
         justify-content:center; background:#12141c; color:#e8eaf0;
         font-family:system-ui,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif; }}
  .card {{ max-width:560px; margin:24px; padding:40px 48px; background:#1b1e2b;
          border:1px solid #2c3145; border-radius:16px; text-align:center; }}
  h1 {{ font-size:26px; margin:0 0 8px; }}
  .mc {{ color:#7fd18a; }}
  p {{ line-height:1.7; color:#b8bdcc; margin:14px 0; }}
  .en {{ font-size:14px; color:#8a90a3; }}
  .badge {{ display:inline-block; margin-top:18px; padding:6px 14px;
           border-radius:999px; background:#26324a; color:#9fc1ff; font-size:13px; }}
</style>
</head>
<body>
  <div class="card">
    <h1>⛏️ <span class="mc">{name}</span></h1>
    <p>这是一个 <strong>Minecraft Java 版服务器</strong>，已启用
       <strong>MC-TLS-Wrap</strong> 加密隧道。<br>
       浏览器无法直接游玩——请使用 Minecraft 客户端，并安装
       MC-TLS-Wrap 客户端连接本服务器。</p>
    <p class="en">This is a Minecraft server protected by MC-TLS-Wrap.<br>
       Please connect with the Minecraft client via a MC-TLS-Wrap client.</p>
    <div class="badge">TLS 1.3 · Minecraft Java Edition</div>
  </div>
</body>
</html>
"""


def build_status_page(server_name: str) -> bytes:
    """渲染提示页 HTML（server_name 做 HTML 转义）。"""
    return _PAGE_TEMPLATE.format(name=html.escape(server_name, quote=True)).encode("utf-8")


def _read_http_request(ssl_sock: socket.socket) -> bool:
    """
    读取并简单校验 HTTP 请求头部（读到 \\r\\n\\r\\n 或超限为止）。

    Returns:
        bool: 是否像一个以 "GET " / "HEAD " 开头的 HTTP 请求
    """
    ssl_sock.settimeout(_READ_TIMEOUT)
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < _MAX_REQUEST_BYTES:
        chunk = ssl_sock.recv(4096)
        if not chunk:
            return False
        buf += chunk
    return buf.startswith((b"GET ", b"HEAD "))


def serve_status_page(ssl_sock: socket.socket, server_name: str) -> None:
    """
    在已握手的 TLS 连接上返回 HTTPS 提示页（尽力而为，出错即静默关闭）。

    Args:
        ssl_sock: 已完成 TLS 握手的服务器端 SSLSocket
        server_name: 隧道服务器名称
    """
    try:
        if not _read_http_request(ssl_sock):
            logger.debug("HTTPS 连接收到非 HTTP 请求，关闭")
            return

        body = build_status_page(server_name)
        head = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "Server: MC-TLS-Wrap\r\n"
            "\r\n"
        ).encode("ascii")
        ssl_sock.sendall(head + body)
        logger.info("已向浏览器返回 HTTPS 状态提示页")
    except (ConnectionError, OSError, socket.timeout) as e:
        logger.debug("HTTPS 提示页发送中断: %s", e)
