# THREAT MODEL — POPOPX Service Suite

- 版本：本轮安全加固后的工作树（2026-12-07）；基线 `main@e5c5395`。
- 方法：资产 → 信任边界 → 威胁（STRIDE 取向）→ 缓解（指到代码机制）→ 残余风险。
  每一条残余都标注处置：`accepted`（接受并记录）/ `needs-decision`（需人工确认）/
  `deferred`（暂缓，含原因）。

## 1. 资产

| 资产 | 位置 | 暴露面 |
|---|---|---|
| Admin root token | env 文件 | 控制台/CLI/`?token=` |
| Vault key（及旧钥） | env 文件 | 静态加密根 |
| Pairwise 会话 secret、渠道 identity/epoch key | SQLite（vault 密封） | 节点/客户端协议 |
| 联系人及显示名、来电/工作流 payload | SQLite（明文列） | 管理 API、备份 |
| 计费余额与台账 | SQLite | 管理 API、支付连接器 |
| 支付/商务事件 | SQLite | provider webhook |
| 服务令牌（`pxs_`/`pxa_`）与审计 | SQLite | 管理 API |
| 插件秘密（Slack/Discord webhook、DAV 口令等） | SQLite（vault 密封） | 插件路由 |

## 2. 信任边界

```
浏览器(控制台/H5) ──TLS 反代──> 网关(FastAPI) ──ws──> 本地 node（无认证 API）
   │                                │  ├── SQLite（本机文件，0600/0700）
   │                                │  ├── 插件（同进程）
   │                                │  └── 外部：AI API / RPC / DAV / 商户 webhook
   └── 支付/商务 provider ──webhook──┘
```

- 反代是唯一公网入口；网关默认只听 loopback。
- provider webhook 是未认证公网输入，靠签名 + 幂等 + 限额。
- node 的 WS API **没有任何认证**：网关是它唯一的网络前置，因此 loopback 是默认，
  `wss + POPOPX_NODE_ALLOW_REMOTE=1` 是显式"我信任这个 TLS 终止点"的声明。
- 插件与网关共享进程、DB 句柄与内存：**插件不是安全边界**，只安装可信插件。

## 3. 威胁与缓解

| # | 威胁（类别） | 路径 | 缓解（代码机制） | 残余 |
|---|---|---|---|---|
| T1 | DNS rebinding / 跨站请求（Spoofing/CSRF） | 恶意域名解析到 127.0.0.1；跨站页面携带 token 调用 | `HostOriginMiddleware`：Host 白名单（生产按 PUBLIC_BASE_URL+loopback 派生）；携带 Origin 必须同源，`null` 拒绝；全响应 `Referrer-Policy: no-referrer`、`nosniff`、`DENY` | 非浏览器客户端不发 Origin，属预期；`?token=` 语法保留（兼容），会进反代日志 |
| T2 | XFF 伪造客户端 IP（Spoofing） | `X-Forwarded-For: 127.0.0.1` 绕过"仅本机"目录写 | 仅配置了 `POPOPX_TRUSTED_PROXIES` 时 uvicorn 才 `proxy_headers=True`，且 `forwarded_allow_ips` 精确等于该列表；生产拒绝 `*` 与 /0 | 反代若把外部请求的 XFF 原样透传，仍由反代配置负责 |
| T3 | 未认证 node 暴露（Elevation） | 网关指向公网 `ws://`/未授权 `wss://` | 配置层：`ws://` 只允许 loopback；远程必须 `wss://` + `NODE_ALLOW_REMOTE=1`；生产缺省拒绝并告警"wss≠认证" | node 协议无认证是上游设计 → `needs-decision`（网关无法假装补上） |
| T4 | 数据库文件被拷走（Info disclosure) | 备份/同机低权用户 | vault 密封敏感列；DB 目录/文件启动检查（组/其他可写拒启、世界可读告警）；备份 `0600` + 完整性校验 | 联系人名、消息体、payload 等业务列仍明文 → 依赖主机访问控制与磁盘加密（部署职责，记录） |
| T5 | 换钥导致不可读/静默回退（Tampering/Availability） | 轮换后旧密文无 key id | `vault2:<keyid>` + active/old ring；读失败 fail-closed；`migrate-secrets` dry-run + 自动 `.bak` + 乐观锁写回 | 旧钥被移除后其密文必然打不开（预期） |
| T6 | Webhook 重放（Spoofing/Replay） | 截获合法回调重发 | 支付：HMAC 300 s 窗口 + `payment_events` 主键幂等 + 退款/回收幂等；商务：事件 ID 主键 + 单向状态机 | 商务无时间窗 → `accepted`（有状态机兜底） |
| T7 | H5 链接重放（Spoofing） | 截获签名 URL 在窗口内重放 | V1：300 s 双向窗口 + `compare_digest` + 反代限流 + no-referrer；V2（服务端就绪、默认关）：`popopx_nonce` 进签名 + schema v5 主键原子消费（重放 `nonce: replay`） | V1 在开关关闭时仍是 bearer 语义 → `accepted`；V2 需 iOS 升级后灰度打开，计划见 `H5_AUTH_V2.md` |
| T8 | 大体积请求/慢速耗尽（DoS） | `await request.body()` 无界 | 统一 `read_bounded`：Content-Length 先判、流式累计；JSON 1 MiB、webhook 512 KiB、插件 8–64 KiB；超限 413 | 网关无内置全局限流 → `deferred`（部署 nginx `limit_req`，清单给出配置与验证） |
| T9 | 连接器 SSRF（Info disclosure） | docs adapter 抓取任意 host；web3 RPC；DAV | docs：精确 host 白名单 + `strip_pii`；web3：拒绝 metadata 字面量/链路本地，生产拒绝远程明文 http；DAV：`allow_private` 仅管理员 opt-in | 运行期不做 DNS 钉 IP（配置面=管理员信任边界）；DAV 明文凭据仅限受信网段 → `accepted` |
| T10 | 恶意插件（Elevation） | 安装第三方插件 | 默认关闭 + 显式 toggle + meter + `url_prefix` ACL + `callback_kinds`；隔离设计（broker/IPC/cgroup/出口 allowlist）见 `docs/engineering/PLUGIN_SANDBOX_DESIGN.md` | 同进程无沙箱 → 仍为 `needs-decision`（实现是架构变更；P1 完成前生产只装可信插件） |
| T11 | 令牌泄漏（Info disclosure） | Referer、反代日志、屏幕 | no-referrer；控制台 token 存 `sessionStorage`（关标签页即弃）；audit 只记 path | `?token=` 兼容语法保留；屏幕/剪贴板不在网关控制内 |
| T12 | 越权（Elevation） | 作用域令牌越界 | `admin_required` 默认拒绝；`/api/v1/admin/*` root-only；`pxa_` 作用域为闭集且 `core:admin` 不可授予；`pxs_` 按服务隔离并写审计；吊销/过期即时生效 | 查询参数令牌进入日志（与 T11 同） |
| T13 | 计费竞态/双花（Tampering） | 并发扣费、重放请求 | `BEGIN IMMEDIATE` 事务内余额检查+扣款+台账；`idempotency_key` UNIQUE + IntegrityError 回放；`CHECK(balance>=0)`；退款/回收钳制 | 跨进程仅靠 SQLite 事务语义（单进程设计已覆盖）→ 记录 |
| T14 | 迁移中断（Tampering/Availability） | 进程在 schema 升级中崩溃 | `PRAGMA user_version` 每步只推进到"本步完成"；迁移前 `.pre-migration-v<N>.bak` + integrity_check + 0600；v4 `ALTER` 用 table_info 守卫 | 备份与 DB 同盘时磁盘故障同时丢 → 运维应异地备份 |
| T15 | Outbox 崩溃孤儿（Availability） | 领取后崩溃留下 `in_flight` | `claimed_at_ms` + 10 分钟阈值重排；attempts ≥ 8 → abandoned；NULL 声明视为过期（v4 之前遗留） | 重排可能造成重复投递 → 计费按幂等键兜底（`accepted`） |
| T16 | 控制台 XSS/CSP（Tampering） | 注入脚本读取 sessionStorage | 控制台是自托管单文件、无外部资源；服务端输出 JSON/静态文件，无服务端模板拼接用户输入；CSP 按内联脚本 sha256 放行（无 `unsafe-eval`、无外部源），H5 页面 `script-src 'none'`，重复 `Host` 头 400 | 控制台 `style-src` 仍含 `unsafe-inline`（内联样式属性，无脚本风险）；2026-12-07 headless-Chrome 冒烟零 CSP 拒绝，未纳入 CI |

## 4. 安全假设

- 主机与部署目录由运维控制；网关进程不以 root 运行；env 文件与 DB 权限符合清单。
- 反代正确设置 `Host`/`X-Forwarded-*`，并按清单限流。
- 管理员只安装可信插件；AI 端点、RPC、DAV 地址由管理员配置（不是终端用户输入）。
- node 与网关同机（默认）或经可信 TLS 终止点（显式 opt-in）。

## 5. 本轮未覆盖 / 未验证

- 未对真实反代（nginx/Cloudflare）、真实 node、真实商户 webhook 做联调。
- 未做浏览器点击级的前端安全回归（本轮只有 pytest/TestClient 层面的路由断言）。
- 依赖升级矩阵（`cryptography`/`fastapi` 代际）未执行 → `needs-decision`，见
  `docs/audit/FINAL_REMEDIATION_REPORT.md` 第 15 节。
