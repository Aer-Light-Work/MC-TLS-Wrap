# MC-TLS-Wrap for Minecraft

> **阅读前须知**
>
> 本项目为个人兴趣项目，并非严肃或生产级项目；开发高度借助 AI Agent 辅助，本文档亦由 Agent 编写。
> 因此文档内容不具备客观性与权威性，可能存在偏差或不准确之处。请以实际代码行为与实际测试结果为准，关键结论请自行核验。

为 Minecraft TCP 明文流量添加 TLS 1.3 加密层的工具。

## 架构

```
客户端侧：
  Minecraft客户端 → [本地明文TCP] → MC-TLS-Wrap Client → [TLS隧道]

服务器侧：
  [TLS隧道] → MC-TLS-Wrap Server → [明文TCP] → Minecraft服务器
```

## 特性

- **TLS 1.3 加密** — 使用 Python 自带 `ssl` 模块，仅支持 TLS 1.3
- **自签名证书生成** — 内置 CLI 工具，支持自定义 SAN/DNS 扩展
- **Proxy Protocol v2** — 可选支持，后端可获取客户端真实 IP
- **多线程连接处理** — 支持多玩家同时连接
- **零依赖运行** — 核心功能仅需 Python 3.11+
- **HTTPS 提示页（可选）** — 浏览器直连 TLS 端口时返回"这是 Minecraft 服务器"的网页提示

## 项目结构

```
MC-TLS-Wrap/
├── tls_wrapper/               # TLS 核心库
│   ├── __init__.py
│   ├── config.py              # 配置管理和 CLI 参数解析
│   ├── tls.py                 # TLS/SSL 上下文和证书处理
│   ├── proxy.py               # TLS 代理服务器核心逻辑
│   ├── proxy_protocol.py      # Proxy Protocol v2 实现
│   └── utils.py               # 日志和工具函数
├── quic_wrapper/              # QUIC 子模块
│   ├── __init__.py
│   ├── quic_context.py        # QUIC 上下文和配置
│   ├── quic_server.py         # QUIC 服务器 (aioquic)
│   └── quic_client.py         # QUIC 客户端 (aioquic)
├── cert_tool/                 # 证书生成工具
│   ├── __init__.py
│   ├── __main__.py
│   └── generate.py            # 交互式/命令行证书生成
├── main_client.py             # TLS 客户端入口
├── main_server.py             # TLS 服务器入口
├── main_quic_client.py        # QUIC 客户端入口
├── main_quic_server.py        # QUIC 服务器入口
├── pyproject.toml             # 项目配置和依赖
└── README.md                  # 本文件
```

## 快速开始

### 1. 安装与运行

项目元数据集中在 `pyproject.toml`，支持 **uv**（推荐）、**pixi**、传统 **pip** 三种方式，任选其一。

> 核心代理功能不需要额外依赖（Python 3.11+ 自带 `ssl` 模块），`cryptography` 仅用于证书生成工具，`aioquic ≥ 1.0` 仅用于 QUIC 模式。

**方式一：uv（推荐，快速）**

```bash
uv sync --all-extras          # 创建 .venv 并安装全部可选依赖（含 dev）
uv sync --extra cert          # 仅核心 + 证书工具
uv sync --extra quic          # 核心 + QUIC 支持

# 运行（uv run 自动使用项目 .venv）
uv run python main_server.py --cert certs/server.crt --key certs/server.key
uv run python main_client.py -s example.com:25565
uv run pytest                 # 测试
uv run ruff check . && uv run mypy tls_wrapper quic_wrapper   # 静态检查
```

**方式二：pixi（conda 环境管理，自带 Python 与任务编排）**

pixi 直接读取 `pyproject.toml` 的 `[tool.pixi]` 段，无需额外配置文件。
预定义环境：`default`（核心+证书工具）/ `quic`（+ QUIC）/ `dev`（开发全量）。

```bash
pixi run server -- --cert certs/server.crt --key certs/server.key   # 任务 + 透传参数
pixi run client -- -s example.com:25565
pixi run quic-server -- --cert certs/server.crt --key certs/server.key
pixi run -e dev test         # pytest（dev 环境）
pixi run -e dev lint         # ruff
pixi run -e dev typecheck    # mypy

pixi shell -e quic     # 进入对应环境的交互 shell
pixi run -e dev python main_server.py --help   # 指定环境直接执行命令
```

可用任务列表见 `pixi task list`（server / client / quic-server / quic-client / test / lint / typecheck）。

**方式三：pip（传统虚拟环境）**

```bash
pip install .                 # 仅核心
pip install ".[cert]"         # + 证书生成工具
pip install ".[quic]"         # + QUIC 支持
pip install ".[all]"          # + 所有功能
pip install -e ".[dev]"       # 开发模式
```

### 2. 生成证书

**交互式模式：**

```bash
python -m cert_tool -i
```

**命令行模式：**

```bash
python -m cert_tool \
  --cn my.server.com \
  --dns my.server.com mc.example.com \
  --ip 192.168.1.100 \
  -o ./certs
```

### 3. 启动服务器

```bash
python main_server.py \
  --cert certs/server.crt \
  --key certs/server.key \
  -t 127.0.0.1:25565 \
  --proxy-protocol
```

### 4. 启动客户端

```bash
python main_client.py \
  -s your-server.com:25565 \
  --ca-cert certs/server.crt
```

### 5. 连接 Minecraft

将 Minecraft 客户端的服务器地址设置为 `127.0.0.1:25565`（或客户端监听的其他地址），即可通过 TLS 加密隧道连接到远程服务器。

## 详细使用说明

### 证书生成工具

```bash
# 查看所有选项
python -m cert_tool --help

# 交互式配置（推荐）
python -m cert_tool -i

# 快速生成（使用默认值）
python -m cert_tool
```

**默认 SAN 条目：** `localhost` 和 `127.0.0.1` 会自动添加。

### 服务器模式

```bash
python main_server.py --help
```

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-l, --listen` | 监听地址和端口 | `0.0.0.0:25565` |
| `-t, --target` | 目标 MC 服务器地址 | `127.0.0.1:25565` |
| `--cert` | TLS 证书路径 | (必填) |
| `--key` | TLS 私钥路径 | (必填) |
| `--proxy-protocol` | 启用 Proxy Protocol v2 | 禁用 |
| `--mutual-tls` | 启用双向 TLS 验证 (mTLS) | 禁用 |
| `--client-ca` | 客户端 CA 证书路径（验证客户端） | 系统默认 CA |
| `--buffer-size` | 缓冲区大小(字节) | `65536` |
| `--server-name` | 服务器名称（踢出/状态消息显示） | `Minecraft Server` |
| `--https-status-page` | 浏览器访问时返回 HTTPS 提示页（ALPN 区分） | 禁用 |
| `--log-level` | 日志级别 | `INFO` |
| `--log-file` | 日志文件路径 | 仅控制台 |

### 客户端模式

```bash
python main_client.py --help
```

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-s, --server` | 远程 MC-TLS-Wrap 服务器 | (必填) |
| `-l, --listen` | 本地监听地址和端口 | `127.0.0.1:25565` |
| `--ca-cert` | CA 证书路径（验证服务器） | 系统默认 CA |
| `--ignore-server-cert-check` | 跳过服务器证书验证 | 禁用 |
| `--client-cert` | 客户端证书路径（用于 mTLS） | 无 |
| `--client-key` | 客户端私钥路径（用于 mTLS） | 无 |
| `--log-level` | 日志级别 | `INFO` |
| `--log-file` | 日志文件路径 | 仅控制台 |

> 以上 `--cert`/`--key` 等连接类参数在提供 `--config` 时会被忽略（改用配置文件）。

### 多隧道配置文件（frp 风格）

单条命令行只能描述一条 `listen→target` 隧道。若要像 frp 一样在一个进程里
同时托管多条隧道（不同端口 / 不同证书 / 各自的身份映射），使用 TOML 配置文件：

```bash
# 服务器：一个进程托管 lobby(25565) + minigame(25575) 两条隧道
python main_server.py --config config.example.toml

# 客户端：本地开多个口，分别 TLS 连到不同远程服务器
python main_client.py --config config.example.client.toml
```

- 格式为 TOML，使用 Python 3.11+ 内置 `tomllib` 解析，**零第三方依赖**。
- 结构：可选 `[log]` + 可选 `[defaults]` + 一个或多个 `[[tunnel]]`。
- 优先级：`[[tunnel]]` 内的键 ＞ `[defaults]` 内的键 ＞ 内置默认值。
- `--log-level` / `--log-file` 可覆盖配置文件 `[log]`；其余连接类参数在 `--config` 下失效。
- 每条隧道拥有**独立的 SSLContext、监听端口与（服务器侧）身份映射**；共享同一优雅关闭信号。
- 完整可运行示例见仓库根目录 [`config.example.toml`](config.example.toml)。

**服务器 `[[tunnel]]` 键：**

| 键 | 说明 | 必填 |
|----|------|------|
| `name` | 隧道名（日志/错误定位用） | 否（默认 `tunnel-N`） |
| `listen` / `target` | 本端 TLS 监听 / 后端明文地址 `host:port` | 是 |
| `cert` / `key` | TLS 证书 / 私钥 | 是 |
| `mutual_tls` / `client_ca` | 启用 mTLS / 客户端验证 CA | 否 |
| `identity_map` | 该隧道独立的身份映射 JSON | 否 |
| `proxy_protocol` | 向后端发送 PPv2 头部 | 否 |
| `server_name` | 明文探测/踢出消息展示名 | 否 |
| `allow_anonymous_ping` | 允许无证书 Ping 服务器列表 | 否（默认 true） |
| `https_status_page` | 浏览器(ALPN=http/1.1)访问时返回 HTTPS 提示页 | 否（默认 false） |
| `buffer_size` / `connect_timeout` | 中继缓冲区 / 后端连接超时 | 否（可用 `[defaults]`） |

**客户端 `[[tunnel]]` 键：**

| 键 | 说明 | 必填 |
|----|------|------|
| `name` | 隧道名 | 否 |
| `listen` / `target` | 本地明文监听 / 远程 TLS 服务器 | 是 |
| `ca_cert` | 验证服务器证书的 CA | 与 `ignore_server_cert_check` 二选一 |
| `client_cert` / `client_key` | mTLS 出示的客户端证书 | 否 |
| `sni` | 覆盖 TLS SNI（默认用 target 主机名） | 否 |
| `ignore_server_cert_check` | 跳过服务器证书校验（不安全） | 否 |
| `buffer_size` / `connect_timeout` | 同服务器 | 否 |

**示例（服务器两条隧道）：**

```toml
[defaults]
buffer_size = 65536

[[tunnel]]
name = "lobby"
listen = "0.0.0.0:25565"
target = "127.0.0.1:25565"
cert = "certs/server.crt"
key  = "certs/server.key"
mutual_tls = true
client_ca = "certs/ca.crt"
identity_map = "identity_map.json"
server_name = "Lobby"

[[tunnel]]
name = "minigame"
listen = "0.0.0.0:25575"
target = "127.0.0.1:25575"
cert = "certs/minigame.crt"
key  = "certs/minigame.key"
server_name = "Minigame"
```

### Proxy Protocol v2

当服务器启用 `--proxy-protocol` 时，MC-TLS-Wrap 会在转发连接到后端 Minecraft 服务器前发送 Proxy Protocol v2 头部。

**支持场景：**
- Velocity / BungeeCord 等代理需要获取玩家真实 IP
- 防火墙或安全策略需要基于真实 IP 做判断

**头部内容：**
- 签名: `\r\n\r\n\x00\r\n\r\n` (12字节)
- 版本: v2
- 命令: PROXY
- 地址族: TCP4 / TCP6
- 源地址: 客户端真实 IP 和端口
- 目标地址: 代理监听 IP 和端口

## 部署拓扑

### 场景一：本地客户端 + 远程服务器

```
玩家PC:                              服务器:
┌─────────────┐                     ┌──────────────────────────┐
│ MC 客户端   │──明文TCP──→         │ MC-TLS-Wrap Server       │
│             │                     │   │                      │
│ MC-TLS-Wrap │──TLS隧道──→         │   ↓                      │
│ Client      │                     │ MC Server (25565)        │
│             │←──TLS隧道──         │                          │
└─────────────┘                     └──────────────────────────┘
```

### 场景二：与 Velocity/BungeeCord 配合

```
玩家PC:                              服务器:
┌─────────────┐                     ┌──────────────────────────┐
│ MC 客户端   │──明文TCP──→         │ MC-TLS-Wrap Server       │
│             │                     │   │  + Proxy Protocol v2  │
│ MC-TLS-Wrap │──TLS隧道──→         │   ↓                      │
│ Client      │                     │ Velocity/BungeeCord      │
│             │←──TLS隧道──         │   ↓                      │
└─────────────┘                     │ MC Server                │
                                    └──────────────────────────┘
```

## 双向 TLS (mTLS)

服务器可以启用 `--mutual-tls` 要求客户端提供有效证书，限制可连接的客户端。

### 启用 mTLS

**服务器端：**

```bash
# 使用自定义 CA 验证客户端证书
python main_server.py \
  --cert certs/server.crt \
  --key certs/server.key \
  --mutual-tls \
  --client-ca certs/client-ca.crt
```

**客户端（需要提供客户端证书）：**

```bash
python main_client.py \
  -s your-server.com:25565 \
  --ca-cert certs/server.crt \
  --client-cert certs/client.crt \
  --client-key certs/client.key
```

### 跳过证书验证（本地测试）

客户端可以通过 `--ignore-server-cert-check` 跳过服务器证书验证，便于本地快速测试：

```bash
python main_client.py \
  -s 127.0.0.1:25565 \
  --ignore-server-cert-check
```

> ⚠️ 此选项不安全，仅建议在本地测试环境使用。

### 证书身份认证 (Certificate-Bound Identity)

MC-TLS-Wrap 可以将 mTLS 证书绑定到具体的 Minecraft 用户名或 UUID，实现更安全的身份验证。

**核心原理：** 每个玩家的 X.509 客户端证书的 SHA-256 指纹作为不可伪造的身份标识，
通过 `identity_map.json` 映射到允许的用户名/UUID，在 Login Start 阶段拦截验证。

#### 快速配置

```bash
# 1. 提取客户端证书指纹
python -m identity_tool show --cert certs/client-alice.crt

# 2. 添加身份绑定
python -m identity_tool add \
  --cert certs/client-alice.crt \
  --user Alice \
  --owner "Alice"

# 3. 启动服务器（启用 mTLS + 身份映射）
python main_server.py \
  --cert certs/server.crt \
  --key certs/server.key \
  --mutual-tls \
  --client-ca certs/client-ca.crt \
  --identity-map ./identity_map.json
```

#### identity_map.json 格式

```json
{
  "version": 1,
  "auth_mode": "username",
  "identities": {
    "sha256_<64位十六进制指纹>": {
      "owner": "Alice",
      "allowed_users": ["Alice", "Alice123"],
      "allowed_uuids": [],
      "role": "member"
    }
  }
}
```

#### 服务器参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--identity-map` | 证书身份映射 JSON 文件路径 | 无（不启用） |

#### CLI 管理工具

```bash
python -m identity_tool --help

# 显示证书指纹
python -m identity_tool show --cert certs/client.crt

# 添加身份绑定
python -m identity_tool add --cert certs/client.crt --user Alice --owner "Alice"

# 列出所有绑定
python -m identity_tool list

# 删除绑定
python -m identity_tool remove --fingerprint sha256_xxxx...
```

详细文档请参考 [docs/identity-auth.md](docs/identity-auth.md)。

## QUIC 模式

QUIC 基于 UDP + TLS 1.3，相比 TLS over TCP 有以下优势：

- **0-RTT 快速连接** — 减少握手延迟
- **多路复用** — 单个连接支持多个并发流
- **连接迁移** — 网络切换时保持连接
- **无队头阻塞** — 流之间互不影响

### QUIC 服务器

```bash
python main_quic_server.py \
  --cert certs/server.crt \
  --key certs/server.key \
  -t 127.0.0.1:25565 \
  --proxy-protocol
```

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-l, --listen` | 监听地址和端口 (UDP) | `0.0.0.0:4433` |
| `-t, --target` | 目标 MC 服务器地址 | `127.0.0.1:25565` |
| `--cert` | TLS 证书路径 | (必填) |
| `--key` | TLS 私钥路径 | (必填) |
| `--ca` | 客户端 CA 证书 (mTLS) | 无 |
| `--proxy-protocol` | 启用 Proxy Protocol v2 | 禁用 |
| `--max-data` | 连接级流控上限(字节) | `1048576` |
| `--buffer-size` | 中继缓冲区大小(字节) | `65536` |
| `--idle-timeout` | 空闲超时 (秒) | `600` |

> QUIC 侧已重写适配 **aioquic ≥ 1.x**：`max_streams` 由 aioquic 内部管理(默认 128，随 MAX_STREAMS 动态增长)，命令行不再提供 `--max-streams`。客户端与每个远程服务器维持**单条共享 QUIC 连接**，每条玩家 TCP 连接复用一条双向流。

### QUIC 客户端

```bash
python main_quic_client.py \
  -s your-server.com:4433 \
  --ca certs/server.crt
```

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `-s, --server` | 远程 QUIC 服务器地址 | (必填) |
| `-l, --listen` | 本地 TCP 监听地址 | `127.0.0.1:25565` |
| `--ca` | CA 证书路径 | 系统默认 CA |
| `--ignore-cert-check` | 跳过证书验证 | 禁用 |
| `--client-cert` | mTLS 客户端证书 | 无 |
| `--client-key` | mTLS 客户端私钥 | 无 |
| `--buffer-size` | 中继缓冲区大小(字节) | `65536` |

### QUIC 部署拓扑

```
玩家PC:                              服务器:
┌─────────────┐                     ┌──────────────────────────┐
│ MC 客户端   │──TCP──→             │ QUIC Wrapper Server      │
│             │                     │   (UDP + TLS 1.3)        │
│ QUIC Wrapper│──QUIC/UDP──→        │   │                      │
│ Client      │                     │   ↓                      │
│             │←──QUIC/UDP──        │ MC Server (25565)        │
└─────────────┘                     └──────────────────────────┘
```

## 明文连接检测

MC-TLS-Wrap 服务器会自动检测连接类型：

- **TLS 连接（首字节 0x16）**：正常 TLS 代理流程，加密后转发到后端 MC 服务器
- **明文连接**：检测 Minecraft 握手包，提示用户使用 MC-TLS-Wrap

当客户端直接以明文 TCP 连接时（未使用 MC-TLS-Wrap 客户端），服务器会：

1. **服务器列表 Ping**：返回自定义状态信息，告知服务器需要 MC-TLS-Wrap
2. **登录请求**：发送踢出数据包（Login Disconnect），提示使用 MC-TLS-Wrap

踢出消息内容可通过 `--server-name` 自定义。

## HTTPS 状态提示页（可选，默认关闭）

Minecraft 服务器端口被浏览器直接访问时，通常只会得到"无法访问"的错误。
开启本功能后，服务器会复用**同一套证书与端口**，通过 **ALPN** 自动区分两类客户端：

- **浏览器**（TLS 握手中协商 `http/1.1`）→ 返回一个 HTTPS 提示网页：说明这是一个
  受 MC-TLS-Wrap 保护的 Minecraft 服务器，需要使用 MC-TLS-Wrap 客户端连接
- **MC-TLS-Wrap 客户端**（不发送 ALPN）→ 照常走 Minecraft TLS 代理流程，互不影响

```bash
# 命令行（单隧道）
python main_server.py --cert certs/server.crt --key certs/server.key --https-status-page
```

```toml
# 配置文件（每隧道独立开关）
[[tunnel]]
name = "lobby"
listen = "0.0.0.0:25565"
target = "127.0.0.1:25565"
cert = "certs/server.crt"
key = "certs/server.key"
https_status_page = true
server_name = "Lobby"     # 提示页展示的服务器名
```

注意：

- 提示页中显示的名称取自该隧道的 `server_name`（纯标准库实现，无额外依赖）
- 与 mTLS 共存时：若该隧道原本 `mutual_tls=true` 且禁止匿名 Ping（`allow_anonymous_ping=false`），
  开启提示页会将 TLS 层客户端证书降级为**可选**（否则无证书的浏览器无法握手）；
  Minecraft 登录仍由身份映射（Login Interceptor）严格把关，安全性不受影响
- 浏览器对 `https://` 端口的证书告警与自签证书策略一致，属预期行为

## 安全说明

- TLS 1.3 是当前最安全的 TLS 版本
- 仅使用强密码套件：`TLS_AES_256_GCM_SHA384`、`TLS_CHACHA20_POLY1305_SHA256`
- 自签名证书适合内网/个人使用，公网环境建议使用正规 CA 证书
- 客户端可配置 `--ca-cert` 验证服务器证书，防止中间人攻击
- 启用 `--mutual-tls` 可确保只有持有有效客户端证书的用户才能连接
- 明文连接检测会自动踢除非 MC-TLS-Wrap 客户端并给出使用提示

## 许可证

MIT License
