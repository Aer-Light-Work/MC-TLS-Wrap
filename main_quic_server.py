#!/usr/bin/env python3
"""
QUIC Wrapper 服务器入口

监听 UDP 端口，接受 QUIC 连接，解密后转发到本地 Minecraft TCP 服务器。

使用方法:
    python main_quic_server.py --cert certs/server.crt --key certs/server.key
    python main_quic_server.py --cert certs/server.crt --key certs/server.key --proxy-protocol
"""

import signal
import sys

from quic_wrapper.quic_context import QuicConfig
from quic_wrapper.quic_server import start_quic_server
from tls_wrapper.utils import get_logger


def parse_args() -> QuicConfig:
    """解析命令行参数"""
    import argparse

    parser = argparse.ArgumentParser(
        prog="quic-wrapper-server",
        description="Minecraft QUIC Wrapper - 服务器模式 (基于 UDP + TLS 1.3)"
    )

    parser.add_argument(
        "-l", "--listen",
        default="0.0.0.0:4433",
        help="监听地址和端口 (默认: 0.0.0.0:4433)"
    )
    parser.add_argument(
        "-t", "--target",
        default="127.0.0.1:25565",
        help="目标Minecraft服务器地址 (默认: 127.0.0.1:25565)"
    )
    parser.add_argument(
        "--cert",
        required=True,
        help="TLS证书文件路径"
    )
    parser.add_argument(
        "--key",
        required=True,
        help="TLS私钥文件路径"
    )
    parser.add_argument(
        "--ca",
        help="CA证书文件路径（用于mTLS验证客户端）"
    )
    parser.add_argument(
        "--mutual-tls",
        action="store_true",
        default=False,
        help="启用双向TLS验证（mTLS）"
    )
    parser.add_argument(
        "--proxy-protocol",
        action="store_true",
        default=False,
        help="启用Proxy Protocol v2"
    )
    parser.add_argument(
        "--max-data",
        type=int,
        default=1_048_576,
        help="QUIC最大数据量 (默认: 1048576)"
    )
    parser.add_argument(
        "--max-streams",
        type=int,
        default=100,
        help="最大并发流数 (默认: 100)"
    )
    parser.add_argument(
        "--idle-timeout",
        type=int,
        default=600,
        help="空闲超时秒数 (默认: 600)"
    )
    parser.add_argument(
        "--buffer-size",
        type=int,
        default=8192,
        help="缓冲区大小 (默认: 8192)"
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
        help="日志级别"
    )
    parser.add_argument(
        "--log-file",
        help="日志输出文件路径"
    )

    args = parser.parse_args()

    # 解析地址
    listen_host, listen_port = args.listen.rsplit(":", 1)
    target_host, target_port = args.target.rsplit(":", 1)

    # 日志设置
    import logging
    handlers = [logging.StreamHandler()]
    if args.log_file:
        import os
        log_dir = os.path.dirname(args.log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        handlers.append(logging.FileHandler(args.log_file, encoding="utf-8"))

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers,
    )

    # 构建配置
    config = QuicConfig(
        cert_file=args.cert,
        key_file=args.key,
        ca_file=args.ca,
        listen_host=listen_host,
        listen_port=int(listen_port),
        target_host=target_host,
        target_port=int(target_port),
        max_data=args.max_data,
        max_streams=args.max_streams,
        idle_timeout=args.idle_timeout,
        buffer_size=args.buffer_size,
        proxy_protocol=args.proxy_protocol,
    )

    return config


def main() -> None:
    """主函数"""
    config = parse_args()
    logger = get_logger("main")
    logger.info("QUIC Wrapper 服务器启动中...")

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
    signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0))

    try:
        start_quic_server(config)
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在退出...")
    except Exception as e:
        logger.error(f"服务器运行异常: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
