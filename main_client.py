#!/usr/bin/env python3
"""
MC-TLS-Wrap 客户端入口

在本地监听明文TCP连接，通过TLS加密转发到远程MC-TLS-Wrap服务器。

使用方法:
    python main_client.py -s <远程服务器地址:端口>
    python main_client.py -s example.com:25565 -l 127.0.0.1:25565
    python main_client.py -s example.com:25565 --ca-cert certs/ca.crt
    python main_client.py --config config.example.toml    # frp 风格多隧道
"""

import sys

from tls_wrapper.config import parse_client_args, setup_logging
from tls_wrapper.proxy import run_client
from tls_wrapper.utils import get_logger


def main() -> None:
    """客户端主函数"""
    # 解析命令行参数
    config = parse_client_args()

    # 设置日志系统
    setup_logging(config.log)

    logger = get_logger("main")
    logger.info("MC-TLS-Wrap 客户端启动中...")

    try:
        # 运行客户端
        run_client(config)
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在退出...")
    except Exception as e:
        logger.error(f"客户端运行异常: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
