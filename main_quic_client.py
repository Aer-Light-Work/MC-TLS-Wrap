#!/usr/bin/env python3
"""
QUIC Wrapper 客户端入口

本地监听 TCP 端口，将来自 Minecraft 客户端的 TCP 流量
包装到 QUIC (UDP + TLS 1.3) 连接中。

使用方法:
    python main_quic_client.py -s server.example.com:4433
    python main_quic_client.py -s server.example.com:4433 --ca certs/ca.crt
    python main_quic_client.py -s server.example.com:4433 --ignore-cert-check
"""

import signal
import sys

from quic_wrapper.quic_client import start_quic_client
from quic_wrapper.quic_context import QuicConfig
from tls_wrapper.utils import get_logger


def parse_args() -> QuicConfig:
    """解析命令行参数"""
    import argparse

    parser = argparse.ArgumentParser(
        prog="quic-wrapper-client",
        description="Minecraft QUIC Wrapper - 客户端模式 (基于 UDP + TLS 1.3)"
    )

    parser.add_argument(
        "-s", "--server",
        required=True,
        help="远程QUIC Wrapper服务器地址 (host:port)"
    )
    parser.add_argument(
        "-l", "--listen",
        default="127.0.0.1:25565",
        help="本地TCP监听地址 (默认: 127.0.0.1:25565)"
    )
    parser.add_argument(
        "--ca",
        help="CA证书文件路径（用于验证服务器证书）"
    )
    parser.add_argument(
        "--ignore-cert-check",
        action="store_true",
        default=False,
        help="跳过服务器证书验证（不安全，仅用于本地测试）"
    )
    parser.add_argument(
        "--client-cert",
        help="客户端证书路径（用于mTLS）"
    )
    parser.add_argument(
        "--client-key",
        help="客户端私钥路径（用于mTLS）"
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
    server_host, server_port = args.server.rsplit(":", 1)

    # 日志设置
    import logging
    import os
    handlers = [logging.StreamHandler()]
    if args.log_file:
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
        listen_host=listen_host,
        listen_port=int(listen_port),
        target_host=server_host,
        target_port=int(server_port),
        ca_file=args.ca,
        ignore_cert_check=args.ignore_cert_check,
        client_cert_file=args.client_cert,
        client_key_file=args.client_key,
        max_data=args.max_data,
        max_streams=args.max_streams,
        idle_timeout=args.idle_timeout,
        buffer_size=args.buffer_size,
    )

    return config


def main() -> None:
    """主函数"""
    config = parse_args()
    logger = get_logger("main")
    logger.info("QUIC Wrapper 客户端启动中...")

    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
    signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0))

    try:
        start_quic_client(config)
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在退出...")
    except Exception as e:
        logger.error(f"客户端运行异常: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
