#!/usr/bin/env python3
"""
TLS Wrapper 服务器入口

监听TLS加密连接，解密后转发到本地Minecraft服务器。
可选支持Proxy Protocol v2向后端传递真实客户端IP。

使用方法:
    python main_server.py --cert certs/server.crt --key certs/server.key
    python main_server.py --cert certs/server.crt --key certs/server.key --proxy-protocol
    python main_server.py --cert certs/server.crt --key certs/server.key -t 127.0.0.1:25566
"""

import sys
import os

from tls_wrapper.config import parse_server_args, setup_logging
from tls_wrapper.proxy import run_server
from tls_wrapper.identity_store import IdentityStore
from tls_wrapper.utils import get_logger


def main() -> None:
    """服务器主函数"""
    # 解析命令行参数
    config = parse_server_args()
    
    # 设置日志系统
    setup_logging(config.log)
    
    logger = get_logger("main")
    logger.info("TLS Wrapper 服务器启动中...")
    
    # 如果配置了身份映射文件，加载 IdentityStore
    if config.tls.identity_map_file:
        if not os.path.exists(config.tls.identity_map_file):
            logger.warning(
                f"身份映射文件不存在: {config.tls.identity_map_file}，将创建默认文件"
            )
        try:
            identity_store = IdentityStore(config.tls.identity_map_file)
            identity_store.load()
            config.tls.identity_store = identity_store
            logger.info(
                f"已加载身份映射: {identity_store.count} 个条目, "
                f"认证模式: {identity_store.auth_mode}"
            )
        except (ValueError, OSError) as e:
            logger.error(f"加载身份映射文件失败: {e}")
            logger.error("请检查文件格式，或取消 --identity-map 参数以禁用此功能")
            sys.exit(1)
    else:
        logger.info("未配置身份映射 (--identity-map)，将仅使用传输层 mTLS 验证（如有启用）")
    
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