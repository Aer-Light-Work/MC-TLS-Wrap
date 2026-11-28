# 证书身份认证 (Certificate-Bound Identity)

> **阅读前须知**：本项目为个人兴趣项目，高度借助 AI Agent 辅助开发，本文档亦由 Agent 编写，内容不具备客观性与权威性。请以实际代码行为与测试结果为准，关键结论请自行核验。

> **适用范围与局限性**：证书身份认证（Certificate-Bound Identity, CBI）的主要优势体现在**离线模式服务器**（`online-mode=false`）：这类服务器没有 Mojang 会话服务的账号校验，用客户端证书指纹绑定玩家身份才有明显意义。在**在线模式**（`online-mode=true`）下，Minecraft 已通过 Mojang 登录服务校验玩家身份，本项目的证书身份映射无法合理、独立地校验玩家身份；若要在在线模式下把证书与玩家绑定，必须额外引入登录体系，例如游戏内模组/插件，或在游戏外单独实现网页登录流程。因此，在在线模式下，本项目带来的仅是 TLS 1.3 加密与双向 TLS（mTLS）所提供的额外安全性，以及由用户自行选择验证 CA 证书、从而避免中间人攻击（MITM）的能力。请勿将证书身份认证描述为在线模式下的身份验证改进。

> **离线模式下的额外校验手段**：在离线模式（`online-mode=false`）服务器中，常见的额外身份校验手段是加装游戏内模组/插件，或在游戏外单独做网页登录流程；这些做法在部署和维护上都较为繁琐。证书身份认证试图以证书指纹绑定玩家身份的方式，替代或简化这类外部登录体系，从而免去额外搭建登录服务的负担；但它并非完全免维护，客户端证书的签发、分发与吊销，以及证书指纹到玩家身份的映射，仍需管理员持续管理。

> 本文档介绍 MC-TLS-Wrap 的证书身份认证系统。  
> 该系统将 mTLS 从「传输层身份验证」提升到「应用层身份绑定」，
> 每个玩家的 X.509 客户端证书即为其 Minecraft 账号的数字身份凭证。

---

## 目录

1. [概念概述](#1-概念概述)
2. [工作流程](#2-工作流程)
3. [快速配置指南](#3-快速配置指南)
4. [identity_map.json 参考](#4-identity_mapjson-参考)
5. [CLI 工具使用指南](#5-cli-工具使用指南)
6. [认证模式详解](#6-认证模式详解)
7. [安全说明](#7-安全说明)
8. [故障排除](#8-故障排除)
9. [未来计划](#9-未来计划)

---

## 1. 概念概述

### 问题

传统的 Minecraft 服务器认证方式存在安全缺陷：
- **离线模式 (offline-mode)**：任何人都可以用任意用户名登录，无法验证身份
- **没有持久的身份凭证**：没有将登录凭证和物理客户端绑定的机制

### 解决方案

MC-TLS-Wrap 的证书身份认证系统通过以下方式解决此问题：

```
┌─────────────────────────────────────────────────────┐
│               MC-TLS-Wrap (CBI 模式)                  │
│                                                      │
│  1. TLS 握手层                                        │
│     └ 验证客户端证书（mTLS）                            │
│                                                      │
│  2. 证书身份提取层                                     │
│     └ 读取证书 SHA-256 指纹                           │
│                                                      │
│  3. 身份映射层                                        │
│     └ identity_map.json                               │
│     └ 证书指纹 → 允许的用户名/UUID                     │
│                                                      │
│  4. Login 拦截层                                      │
│     └ 拦截 Minecraft Login Start 包                   │
│     └ 验证声明的用户名/UUID 是否与证书绑定的身份匹配     │
│     └ 如果不匹配 → Login Disconnect                    │
└─────────────────────────────────────────────────────┘
```

### 核心原理

每个玩家拥有唯一的 X.509 客户端证书（由管理员 CA 签发），证书的 SHA-256 指纹作为不可伪造的身份标识，绑定到允许的 Minecraft 用户名或 UUID 上。

---

## 2. 工作流程

### 完整的客户端连接流程

```
Alice (证书: alice.crt, 指纹: sha256_aaaa...)
  │
  ├── TCP 连接到 MC-TLS-Wrap 服务器
  │
  ├── TLS 1.3 握手
  │   ├── 服务器出示 server.crt
  │   └── 客户端出示 alice.crt
  │
  ├── TLS 握手完成
  │   └── 提取证书指纹: sha256_aaaa...
  │
  ├── 读取 Minecraft Handshake 包
  │   └── next_state = 2 (Login)
  │
  ├── 读取 Minecraft Login Start 包
  │   └── username = "Alice"
  │
  ├── 查询 identity_map.json:
  │   ├── sha256_aaaa... → {
  │   │     owner: "Alice",
  │   │     allowed_users: ["Alice", "Alice123"]
  │   │   }
  │   └── "Alice" ∈ allowed_users ✓
  │
  └── ✅ 身份验证通过
      └── 将 Handshake + Login Start 转发到后端 MC 服务器
      └── 开始双向数据转发
```

### 连接拒绝场景

```
Eve (证书: eve.crt, 指纹: sha256_eeee...)
  │
  ├── ...TLS 握手成功...
  ├── Login Start(username = "Alice")
  │
  └── 查询 identity_map.json:
      ├── sha256_eeee... → {
      │     owner: "Eve",
      │     allowed_users: ["Eve"]
      │   }
      └── "Alice" ∉ ["Eve"] ✗
          └── 发送 Login Disconnect:
              "此证书未授权使用用户名 'Alice'"
```

---

## 3. 快速配置指南

### 前提条件

- 已安装 MC-TLS-Wrap（含 `cryptography` 依赖）
- 已启用 mTLS（服务器端有 CA，每个客户端有证书）

### 步骤 1: 生成客户端证书

使用内置的证书生成工具，或您已有的 CA 签发客户端证书：

```bash
python -m cert_tool --cn alice --dns alice -o certs/client-alice.crt
```

### 步骤 2: 提取证书指纹

```bash
python -m identity_tool show --cert certs/client-alice.crt
# 输出:
# 证书: certs/client-alice.crt
# SHA-256 指纹: sha256_a1b2c3d4e5f67890abcdef...
```

### 步骤 3: 添加身份绑定

```bash
# 用户名模式
python -m identity_tool add \
  --cert certs/client-alice.crt \
  --user Alice \
  --user Alice123 \
  --owner "Alice"

# UUID 模式
python -m identity_tool add \
  --fingerprint sha256_a1b2c3d4e5f67890abcdef... \
  --uuid xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
  --owner "Alice"
```

### 步骤 4: 启动服务器

```bash
python main_server.py \
  --cert certs/server.crt \
  --key certs/server.key \
  --mutual-tls \
  --client-ca certs/client-ca.crt \
  --identity-map ./identity_map.json
```

> **多隧道模式：** 使用 `--config` 时，身份映射改为每条隧道的 `identity_map`
> 键（见 README「多隧道配置文件」与 `config.example.toml`）。每条隧道拥有**独立的
> IdentityStore 实例**，互不影响——即不同监听端口可绑定各自的证书→用户映射。

### 步骤 5: 启动客户端

```bash
python main_client.py \
  -s your-server.com:25565 \
  --ca-cert certs/server.crt \
  --client-cert certs/client-alice.crt \
  --client-key certs/client-alice.key
```

### 步骤 6: 验证

连接后，服务器日志中应显示：

```
指纹 sha256_a1b2c3d4e5f6...: ✅ 身份验证通过 (用户=Alice, 持有人=Alice)
```

---

## 4. identity_map.json 参考

### 完整格式

```json
{
  "version": 1,
  "auth_mode": "username",
  "identities": {
    "sha256_a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890": {
      "owner": "Alice",
      "allowed_users": ["Alice", "Alice123"],
      "allowed_uuids": [],
      "role": "member",
      "comment": "Alice's personal certificate"
    }
  }
}
```

### 字段说明

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| `version` | int | 是 | 格式版本，当前为 `1` |
| `auth_mode` | string | 是 | 认证模式：`"username"` 或 `"uuid"` |
| `identities` | object | 是 | 证书指纹到身份条目的映射 |
| `identities.<fingerprint>.owner` | string | 是 | 证书持有人名称（用于显示） |
| `identities.<fingerprint>.allowed_users` | string[] | 否 | 允许的 Minecraft 用户名列表 |
| `identities.<fingerprint>.allowed_uuids` | string[] | 否 | 允许的 UUID 列表 |
| `identities.<fingerprint>.role` | string | 否 | 角色标签（用于分组管理） |
| `identities.<fingerprint>.comment` | string | 否 | 备注信息 |

### 注意事项

- **每个指纹必须唯一**，不能将同一指纹添加到多个条目中
- **至少需要 `allowed_users` 或 `allowed_uuids` 之一**，可以同时存在
- **指纹格式**：必须是 `sha256_` 前缀 + 64 位小写十六进制字符
- **UUID 格式**：标准 UUID 字符串格式 `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
- 当 `auth_mode` 为 `"username"` 时，系统检查 `allowed_users`
- 当 `auth_mode` 为 `"uuid"` 时，系统用 `OfflinePlayer:<username>` 的 MD5 计算出 UUID，检查 `allowed_uuids`

---

## 5. CLI 工具使用指南

### 全局选项

```bash
python -m identity_tool --help
python -m identity_tool --map /path/to/identity_map.json <subcommand>
```

### show — 显示证书指纹

```bash
python -m identity_tool show \
  --cert path/to/client.crt
```

从 PEM 或 DER 格式的 X.509 证书文件中提取 SHA-256 指纹。  
可用于在 `add` 命令中手动指定指纹，或验证证书文件。

### add — 添加/更新身份绑定

```bash
# 从证书文件添加（推荐）
python -m identity_tool add \
  --cert path/to/client.crt \
  --user Alice --user Alice123 \
  --owner "Alice"

# 直接指定指纹添加
python -m identity_tool add \
  --fingerprint sha256_a1b2c3d4e5f6... \
  --uuid xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
  --owner "Alice"

# 同时指定用户名和 UUID
python -m identity_tool add \
  --cert path/to/client.crt \
  --user Alice \
  --uuid xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
  --owner "Alice" \
  --role admin \
  --comment "Server admin certificate"
```

**参数说明：**

| 参数 | 说明 |
|------|------|
| `--cert` | 客户端证书路径（与 `--fingerprint` 二选一） |
| `--fingerprint` | 证书指纹（与 `--cert` 二选一） |
| `--user` | 允许的用户名，可多次指定 |
| `--uuid` | 允许的 UUID，可多次指定 |
| `--owner` | 证书持有人名称（必填，用于踢出消息显示） |
| `--role` | 角色标签（可选，用于分组） |
| `--comment` | 备注信息（可选） |

### remove — 删除身份绑定

```bash
python -m identity_tool remove \
  --fingerprint sha256_a1b2c3d4e5f6...
```

### list — 列出所有身份绑定

```bash
python -m identity_tool list
```

输出示例：

```
身份映射文件: identity_map.json
认证模式: username
条目数: 2

1. 指纹: sha256_a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890
   持有人: Alice
   允许的用户: Alice, Alice123
   角色: member

2. 指纹: sha256_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
   持有人: Bob
   允许的 UUID: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
   角色: admin
```

---

## 6. 认证模式详解

### username 模式（默认）

```
auth_mode: "username"

验证逻辑:
  1. 从 TLS 证书提取指纹 fp
  2. 从 Login Start 获取 username
  3. 查询 identity_map: identity = map[fp]
  4. 检查: username ∈ identity.allowed_users

踢出消息:
  证书持有人 {owner} 未授权使用用户名 '{claimed_username}'
  请使用正确的账号登录，或联系管理员更新身份映射
```

**适用场景：** 一般的离线模式服务器，只需要验证用户名匹配。

### uuid 模式

```
auth_mode: "uuid"

验证逻辑:
  1. 从 TLS 证书提取指纹 fp
  2. 从 Login Start 获取 username
  3. 计算 offline UUID: UUID = MD5("OfflinePlayer:" + username)
  4. 查询 identity_map: identity = map[fp]
  5. 检查: computed_uuid ∈ identity.allowed_uuids

踢出消息:
  证书持有人 {owner} 的离线 UUID 与声明的用户名 '{claimed_username}' 不匹配
  请使用正确的账号登录，或联系管理员更新身份映射
```

**适用场景：** 服务器使用离线 UUID 做权限管理（如 LuckPerms 等插件），
需要确保证书与特定的 UUID 而非用户名绑定，防止用户名被篡改。

### UUID 解析策略接口

系统设计了可扩展的 `UUIDResolver` 抽象基类，便于将来实现其他 UUID 解析策略：

```python
class UUIDResolver(ABC):
    @abstractmethod
    def resolve(self, username: str) -> Optional[uuid.UUID]:
        ...

class OfflineResolver(UUIDResolver):
    """MD5("OfflinePlayer:<username>")"""

class MojangResolver(UUIDResolver):
    """(未来) 通过 Mojang API 查询正版 UUID"""
```

已实现的 `OfflineResolver` 使用与 Java 版完全一致的计算方式：
`UUID.nameUUIDFromBytes("OfflinePlayer:<username>".getBytes("UTF-8"))`。

---

## 7. 安全说明

1. **传输层安全**：认证系统依赖于 mTLS 传输层的安全性。未启用 `--mutual-tls` 时，
   没有客户端证书校验，身份映射验证无法生效。

2. **证书管理**：
   - 建议使用独立的 CA 签发客户端证书
   - 证书私钥必须妥善保管，泄露后应立即吊销证书并从 identity_map 中删除对应条目
   - 定期轮换 CA 证书

3. **身份映射文件保护**：
   - `identity_map.json` 包含敏感的身份绑定信息，应设置适当文件权限
   - 建议将此文件纳入版本控制（如 Git）以追踪变更历史

4. **UUID 模式的局限**：
   - 当前仅支持离线模式 UUID 计算方式
   - 对于正版服务器（online-mode=true），UUID 由 Mojang 颁发，身份验证应信任后端服务器决策
   - 正版 UUID 的验证可作为未来扩展实现

5. **日志安全**：
   - 建议启用 `--log-file` 记录所有认证事件
   - 日志中包含证书指纹前缀，便于审计但不会泄露完整指纹

---

## 8. 故障排除

### 连接被踢出："无法获取您的客户端证书"

**原因**：TLS 握手时未提供客户端证书，或证书验证失败。

**解决**：
- 确认客户端使用了 `--client-cert` 和 `--client-key` 参数
- 确认客户端证书由服务器信任的 CA 签发
- 确认服务器启用了 `--mutual-tls` 和 `--client-ca`

### 连接被踢出："未在身份映射中找到此证书"

**原因**：客户端证书通过了 TLS 验证，但证书指纹未在 `identity_map.json` 中注册。

**解决**：
- 使用 `identity_tool show --cert client.crt` 提取指纹
- 使用 `identity_tool add --cert client.crt --user <username> --owner <name>` 添加映射

### 连接被踢出："此证书未授权使用用户名"

**原因**：声明的用户名不在证书允许的用户名列表中。

**解决**：
- 使用 `identity_tool list` 查看当前映射
- 如果允许，使用 `identity_tool add` 更新允许的用户列表
- 确认客户端使用的用户名正确

### 服务器启动时加载身份映射失败

**原因**：`identity_map.json` 格式错误。

**解决**：
- 使用 `python -m identity_tool list` 检查文件是否可正常解析
- 手动检查 JSON 文件是否符合规范
- 确认 `auth_mode` 的值为 `"username"` 或 `"uuid"`
- 检查指纹格式是否为 `sha256_` 前缀 + 64 位十六进制

### 明文连接检测（非 TLS 连接）

当客户端直接以明文 TCP 连接时（未使用 MC-TLS-Wrap 客户端），服务器会：
- 服务器列表 Ping：返回提示信息，告知需要 MC-TLS-Wrap
- 登录请求：发送踢出消息，提示使用 MC-TLS-Wrap

---

## 9. 未来计划

### 方案 B: 身份注册中心

支持通过远程 API 验证证书身份，适合大型服务器网络统一管理。

核心变更：
- 新增 `IdentityResolver` 接口，支持远程查询
- `identity_map.json` 可作为本地缓存存在
- 支持 API 热更新映射条目

### 方案 C: 纯身份传递

不拦截登录，仅在 Proxy Protocol TLV 中附加证书身份信息，后端的 Velocity/Paper 插件处理。

核心变更：
- 修改 Proxy Protocol v2 发送逻辑，添加自定义 TLV 类型
- 后端需要安装支持解析此 TLV 的插件

### Mojang 正版 UUID 支持

通过 `MojangResolver` 实现，利用 Mojang API 查询正版玩家的 UUID，
取代当前的离线 MD5 计算方式，适用于正版服务器环境的 UUID 绑定。

### 热重载

支持在服务器运行时监控 `identity_map.json` 文件变化并自动重新加载，
无需重启 MC-TLS-Wrap 服务。