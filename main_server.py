#!/usr/bin/env python3
"""
MC-TLS-Wrap 服务器入口

监听TLS加密连接，解密后转发到本地Minecraft服务器。
可选支持Proxy Protocol v2向后端传递真实客户端IP。

使用方法:
    python main_server.py --cert certs/server.crt --key certs/server.key
    python main_server.py --cert certs/server.crt --key certs/server.key --proxy-protocol
    python main_server.py --cert certs/server.crt --key certs/server.key -t 127.0.0.1:25566
    python main_server.py --config config.example.toml    # frp 风格多隧道
"""

import sys

from tls_wrapper.config import parse_server_args, setup_logging
from tls_wrapper.proxy import run_server
from tls_wrapper.utils import get_logger


def main() -> None:
    """服务器主函数"""
    # 解析命令行参数（可能加载 --config 多隧道配置文件）
    config = parse_server_args()

    # 设置日志系统
    setup_logging(config.log)

    logger = get_logger("main")
    logger.info("MC-TLS-Wrap 服务器启动中...")

    # 注册信号处理器，实现优雅关闭
    try:
        # 运行服务器
        run_server(config)
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在退出...")
    except Exception as e:
        logger.error(f"服务器运行异常: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
