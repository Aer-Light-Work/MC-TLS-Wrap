# TLS-Wrap 项目开发规范（Agent SOP）

本文档供 Agent（AI 或人类开发者）阅读，描述本项目的开发惯例、代码风格和架构约束。

## 1. 项目定位

为 Minecraft TCP 明文流量添加 TLS 1.3 / QUIC 加密层。

```
客户端侧: MC Client → [TCP] → TLS-Wrap Client → [TLS/QUIC] → TLS-Wrap Server → [TCP] → MC Server
```

## 2. 技术栈与依赖策略

### 2.1 Python 版本
- `>=3.10`（pyproject.toml 中约束）
- 3.10 的新特性可用：`match case`、`|` 类型联合、`dataclass` 等

### 2.2 第三方依赖（三原则）

1. **能用 stdlib 解决的问题，绝不用第三方库**
   - `ssl` — TLS 1.3
   - `socket`, `select`, `threading` — TCP、IO 多路复用、并发
   - `argparse` — CLI 参数解析
   - `logging` — 日志
   - `dataclasses` — 配置和数据类

2. **必须的第三方依赖（优化级从高到低）**
   - `cryptography` — 自签名证书生成（cert_tool 模块，可选 `[cert]`）
   - `aioquic` — QUIC 协议支持（quic_wrapper 模块，可选 `[quic]`）

3. **新增依赖须谨慎评估**
   - 评估是否有 stdlib 替代方案
   - 评估依赖链长度（传递依赖越少越好）
   - 评估安全风险（维护是否活跃、有无 CVE 历史）

### 2.3 测试
- **测试框架：** pytest 7.0+
- **配置：** `pyproject.toml` 中 `[tool.pytest.ini_options]`
  - 测试文件：`tests/test_*.py`
  - 执行：`python -m pytest tests/`
  - 参数：`-v`（详细输出）`--tb=short`（简短回溯）
- **安装：** `pip install ".[dev]"` 或 `pip install pytest`
- **测试策略：**
  - 核心模块（VarInt、字符串、握手解析等纯逻辑）—— 完整单元测试
  - 协议模块（read_packet、send_kick 等套接字操作）—— Mock/Fake 测试
  - 代理模块（accept/forward 等网络密集代码）—— 集成测试
- **编写测试：** 每个模块对应一个 `tests/test_<module>.py`，用 `Test*` 类组织
- **当前测试覆盖：** `tests/test_minecraft_protocol.py`（24 用例）、`tests/test_config.py`（23 用例），共 47 条

## 3. 项目结构

```
TLS-Wrap/
├── tls_wrapper/               # TLS 核心库（零外部依赖）
│   ├── __init__.py
│   ├── config.py              # 配置、CLI 参数解析
│   ├── tls.py                 # SSL 上下文、TLS 握手包装
│   ├── proxy.py               # 代理服务器核心（accept → detect → forward）
│   ├── minecraft_protocol.py  # MC 协议编解码（VarInt、String、Packet）
│   ├── proxy_protocol.py      # Proxy Protocol v2
│   └── utils.py               # 套接字创建、地址解析、异常定义
├── quic_wrapper/              # QUIC 子模块（依赖 aioquic）
│   ├── __init__.py
│   ├── quic_context.py
│   ├── quic_server.py
│   └── quic_client.py
├── cert_tool/                 # 证书生成工具（依赖 cryptography）
│   ├── __init__.py
│   ├── __main__.py
│   └── generate.py
├── main_client.py             # TLS 客户端入口
├── main_server.py             # TLS 服务器入口
├── main_quic_client.py        # QUIC 客户端入口
├── main_quic_server.py        # QUIC 服务器入口
├── pyproject.toml             # 项目元数据 + 可选依赖分组
├── AGENT_SOP.md               # ← 本文档
└── README.md                  # 用户文档
```

### 3.1 入口文件 vs 库模块
- `main_*.py` — 只做 CLI 参数解析 + 日志设置 + 调用 `run_*`，不做业务逻辑
- `tls_wrapper/*.py` / `quic_wrapper/*.py` — 业务逻辑，不直接处理 `sys.argv`

## 4. 代码规范

### 4.1 命名风格
| 类别 | 风格 | 示例 |
|------|------|------|
| 模块/包 | snake_case | `tls_wrapper`, `minecraft_protocol` |
| 类 | PascalCase | `ShutdownEvent`, `ConnectionCounter` |
| 函数/方法 | snake_case | `run_server()`, `_forward_data()` |
| 私有函数/属性 | `_` 前缀 | `_shutdown`, `_handle_plaintext_connection()` |
| 常量 | UPPER_CASE | `KICK_MESSAGE_TEMPLATE`, `PP2_SIGNATURE` |

### 4.2 注释规范
- 模块头：docstring 说明模块职责
- 公共函数：Args / Returns / Raises 三段式
- 私有函数：单行或简短 docstring
- 复杂逻辑：内联注释说明"为什么这样做"

### 4.3 导入规范
```python
# 标准库
import socket
import ssl

# 第三方
try:
    from cryptography import x509
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

# 项目内部
from .tls import wrap_socket_server
from .utils import get_logger
```

### 4.4 错误处理
- 业务异常定义在 `utils.py`：`ConnectionError`、`TLSConfigurationError`、`ProxyProtocolError`
- 外部连接错误：捕获 `(ConnectionError, OSError)`，避免裸 `except Exception`
- 优雅关闭使用 `ShutdownEvent`（`threading.Event`）+ `socket.settimeout(1.0)`

## 5. 架构设计模式

### 5.1 代理服务器核心流程（proxy.py）

```
accept()
  → select() 5s 超时探测首字节
  → 首字节 == 0x16 ? TLS : Plaintext
      ├─ TLS: ssl_context.wrap_socket() → connect(target) → _forward_data()
      └─ Plaintext: read_packet() → parse_handshake()
           ├─ Status Ping → send Status Response + Pong
           └─ Login → send Login Disconnect (kick)
```

### 5.2 优雅关闭机制

```
Ctrl+C
  → KeyboardInterrupt
  → _shutdown.set()            # 设置关闭信号
  → server_sock.close()        # 关闭监听 socket（accept 抛出 OSError）
  → _forward_data 循环检查 _shutdown.is_set() → 退出
  → daemon 线程随主进程退出
```

### 5.3 配置系统
- 使用 `dataclass` 定义配置类（`TLSConfig`、`ProxyConfig`、`LogConfig`、`AppConfig`）
- 用 `argparse` 解析 CLI 参数
- 解析后的值直接赋给 dataclass 字段，不混用

## 6. CLI 参数索引

| 入口 | 关键参数 |
|------|----------|
| `main_server.py` | `--cert` `--key` `--mutual-tls` `--proxy-protocol` `--server-name` `--buffer-size` |
| `main_client.py` | `-s` `--ca-cert` `--ignore-server-cert-check` `--client-cert` `--client-key` |
| `main_quic_server.py` | `--cert` `--key` `--ca` `--mutual-tls` `--proxy-protocol` `--max-data` `--idle-timeout` |
| `main_quic_client.py` | `-s` `--ca` `--ignore-cert-check` `--client-cert` `--client-key` `--max-data` |
| `python -m cert_tool` | `--create-ca` `--ca-cert` `--ca-key` `--key-type` `-i` |

## 7. 可选依赖分组

```toml
# pyproject.toml
[project.optional-dependencies]
cert = ["cryptography>=41.0.0"]       # 证书工具
quic = ["aioquic>=0.9.0"]             # QUIC 支持
all  = ["cryptography>=41.0.0", "aioquic>=0.9.0"]
dev  = ["cryptography>=41.0.0", "aioquic>=0.9.0", "pytest>=7.0", ...]
```

引入可选依赖时，模块中使用 `try/except ImportError` 降级：
```python
try:
    from aioquic.asyncio import serve
except ImportError:
    # 功能不可用时给出清晰提示
    pass
```

## 8. 已解决的问题记录

### 8.1 踢出消息换行不生效（MC 1.21.1+）
- **根因：** 旧代码用 `message.replace('\\', '\\\\')` 手动转义 JSON，导致 `\n` 被转成 `\\\\n`
- **结果：** MC 收到字面字符 `\n`，而非换行符，断开画面不换行
- **方案：** 改用 `json.dumps({"text": message}, ensure_ascii=False)`，标准库自动正确转义

### 8.2 转发延迟（MOTD / Ping 慢）
- **根因：** `_forward_data` 中 `select.select([], [], [], 1.0)` 的 1 秒超时
- **结果：** 每批数据最多等 1 秒才被处理，小包交互（MOTD Ping）延迟显著
- **方案：** 改为 `select(None)` 无超时。关闭信号兼容性通过 socket 断开时的自然可读状态保证

### 8.3 缓冲区过小
- **根因：** 默认 `buffer_size=8192`，TLS 记录（通常 16KB）需多次 recv
- **方案：** `_forward_data` 默认改为 `65536`（64KB）；新增 `_tune_socket_buffer()` 将 socket 收发缓冲区设为 256KB

## 9. MC 协议注意事项

- 数据包格式：`VarInt(length) + VarInt(packet_id) + payload`
- VarInt：7 位编码，最多 5 字节，高位表示"还有后续字节"
- 握手包 `0x00`：`VarInt(protocol_ver) + String(addr) + UShort(port) + VarInt(next_state)`
  - `next_state = 1` → Status（服务器列表 Ping）
  - `next_state = 2` → Login（实际加入）
- 踢出包 `Login Disconnect (0x00)`：`String(JSON_chat)`
- 换行符在 JSON 中必须转义为 `\\n`，否则客户端不渲染

## 10. 常见坑

| 坑 | 解决方案 |
|----|----------|
| Windows 上 Ctrl+C 无法中断 `accept()` | `socket.settimeout(1.0)` + `ShutdownEvent` 循环检查 |
| IPv6 地址 `::1` 被误判为 `host:port` | `count(":") > 1` → IPv6，否则 `rsplit(":", 1)` |
| Pylance / type checker 误报第三方库 | 运行时导入正常即可，type 标注可选 |
| `RSAPrivateKey` 和 `Ed25519PrivateKey` 签名方式不同 | Ed25519 传 `algorithm=None`，RSA 传 `hashes.SHA256()` |
| JSON 中的 `\n` 被实际换行替代 | 字符串中写 `\\n`（双反斜杠） |