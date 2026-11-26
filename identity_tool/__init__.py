"""
身份映射管理工具

提供命令行界面，用于管理 TLS Wrapper 的身份映射文件 (identity_map.json)。

支持的操作:
  - show:  从证书文件提取 SHA-256 指纹
  - add:   添加/更新证书与 Minecraft 用户名的绑定
  - remove: 删除身份绑定
  - list:  列出所有身份绑定

使用方式:
    python -m identity_tool show --cert client.crt
    python -m identity_tool add --cert client.crt --user Alice --owner "Alice"
    python -m identity_tool list
    python -m identity_tool remove --fingerprint sha256_xxxx...
"""

__version__ = "1.0.0"
