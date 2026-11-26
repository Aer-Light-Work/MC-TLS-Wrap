"""
QUIC Wrapper - 为Minecraft TCP流量添加QUIC加密层

使用 aioquic 库实现 QUIC 协议，提供比 TLS over TCP 更好的性能。
QUIC 基于 UDP，支持 0-RTT 连接建立、多路复用和连接迁移。

依赖: aioquic>=0.9.0
"""

__version__ = "1.0.0"
