# POPOPX Agent Service Infrastructure — P0 安全审计

- 审计日期：2026-12-11
- 审计基线：`main` @ `37b79e2`（工作树 clean，唯一未跟踪文件 `1207upprompt.md`，按项目约定不动）
- 行号校订：2026-12-12 已在 `main` @ `f4cc4a4` 上逐条打印核对；被 P1 删除/替换的旧实现保留 `37b79e2` 基线行号并就地标注
- 审计对象：`gateway/`（Python 3.9/3.11 · FastAPI · SQLite）
- 审计方式：源码逐行阅读 + 仓库自带 AST 路由普查 + 本机全量自检/pytest + 三层令牌行为核对
- 审计边界：**全部证据来自源码与本地 Host 测试**。未对任何真实 Stripe / Shopify / WooCommerce / Slack / Discord / CardDAV / CalDAV / 真实 Mac Node / 真实 SMP 中继发起联调；凡涉及"生产外部系统"的结论均已标注为未验证（见 §9）。

---

## 1. 执行摘要

现状是一套**单运营者、单进程、自托管**的高完成度实现：三层令牌（root / `pxa_` / `pxs_`）已经落地，105 条声明式路由全部经过启动期 AST 门禁，9 条公开路由是唯一白名单；`pxs_` 采用封闭动作表而非通用路径匹配，插件层用 404/402/503 区分"被禁用 / 欠费熔断 / 节点离线"。这些是本次升级必须继承的资产。

本次升级要解决的是四个**结构性**差距，而不是零散缺陷：

| 编号 | 差距 | 风险 | 修复阶段 |
|---|---|---|---|
| AUD-01 | PAP 管理平面完全依赖 root/admin 令牌，没有可绑定到 `agent_id`/`product_id`/capability 白名单的代理身份 | 高 | P1 |
| AUD-02 | PAP 出站回调绕过了本仓库已有的 pinned-IP SSRF 传输，注册后重解析可被 DNS rebinding 利用 | 高 | P1 |
| AUD-03 | 计算分配批准是无签名的 JSON 布尔对象，任何能改请求体的人都能"批准" | 高 | P1 |
| AUD-04 | 账务是单账户预付费余额，非多租户不可变双录账本，无法表达预留/捕获/退款与价格快照 | 中 | P2 |

另有六项中低风险差距（NAT 拉取缺失、服务目录调用面与 MCP 缺失、健康探针、频道密钥信任边界与 vault 弱密钥、单进程内存态、匿名健康端点信息暴露），逐项见 §8。

**P1 状态（2026-12-11）**：AUD-01/02/03/05/08 已关闭，AUD-13 的文档义务已完成（代码级管线隔离留在 P3）；AUD-04 进入 P2，AUD-06 进入 P3，AUD-07/11 进入 Phase 4。关闭证据与偏差见 §11。

---

## 2. 基线实测（可复现）

环境：仓库内 `.venv`，Python 3.9.6，pytest 8.4.2，全部轮子（含 `cryptography`、`qrcode`、`httpx`、`websockets`）。

| 命令（在 `gateway/` 下） | 结果 | 退出码 |
|---|---|---|
| `../.venv/bin/python -m app.main --self-test` | `self-test: 3695 checks passed across 44 groups` | 0 |
| `../.venv/bin/python -m pytest -q` | `227 passed in 9.69s` | 0 |
| `../.venv/bin/python -c "from app import main; print(len(main.route_census()))"` | `105`（声明式路由；插件路由另计 70，合计 175） | 0 |

CI 侧另有既有门禁（不在本次本机复跑范围内，P1 起每个阶段收尾必须保持绿色）：

- Python 3.9 与 3.11 双档自检各 `3695 checks / 44 groups`；
- 无轮子档 `3439 checks / 41 groups`，且恰好 3 个具名 SKIPPED 组（`app.crypto_service.crypto_self_test`、`app.opaque_invite_codec.opaque_invite_self_test`、`app.main.http_self_test`）；
- 编译门禁 ≥50 个 gateway 文件；
- 依赖审计基线；
- 总计 8 个 job，`CI Gate` 汇总。

> 注意：系统 `python3` 缺 `qrcode`，HTTP 自检组会因部分轮子状态失败（`the_invite_route_returns_a_QR_of_the_opaque_link`）。这不是产品缺陷，是本机解释器选错；上述基线一律以项目 `.venv` 为准。

**P1 交付后复测（2026-12-11，工作树）**：自检 `3780 checks / 46 groups`（3.9.6 与 3.11.18 一致）、wheel-less `3501 / 43`（两个解释器一致，3 个具名 SKIPPED）、pytest `266 passed / 20 files`（两个解释器一致）、路由 `113` 声明式 / 9 公开 / 183 总数（插件 70）、`.env.example` 72 键。逐项命令见 §11.1。

---

## 3. 信任边界与资产

### 3.1 边界图（文字版）

```
外部操作者(浏览器) ── root/pxa_ ──┐
服务账户(商家后端) ── pxs_ ───────┤
PAP 对端(未来 pxag_) ───────────┐ │
                                ▼ ▼
                        [此仓库网关进程]
                        │   ├─ SQLite（WAL，线程本地连接）
                        │   ├─ vault（可选 AES-GCM 密钥环）
                        │   └─ 单进程内存态（调度器/批准门/连接句柄）
                        ▼
        出站：SMP 中继 · Mac Node(WSS) · 支付/电商/文档/IM 适配器 · PAP endpoint
```

### 3.2 必须保持的产品边界（来自任务书，写入验收）

1. 本套件是**自托管服务身份与服务协作基础设施**；不得演变为中心化用户身份服务器、聊天消息服务器，或 Mac Node 的强制启动依赖。
2. PAP Hub 传输**不是端到端加密**，Hub 可见载荷。PAP 载荷只允许 `task_id`、`capability`、对象引用与掩码参数；严禁聊天正文、用户私钥、敏感文件原文。
3. 完整保留 root / `pxa_` / `pxs_` 三层令牌与加密频道、Privacy SSO、AlertOps、Workflow Webhook 等既有协议。
4. 不得破坏 8/8 CI 与 `3695/227` 基线；计数串是门禁，必须随实测同步。
5. 未经真实外部系统跑通的集成，必须标注未验证。

### 3.3 频道 epoch 密钥信任边界（AUD-08a）

`gateway/app/crypto_service.py` 的频道加密（`popopx.channel.enc.v1`）中，epoch 密钥（`ku`）由网关侧持有并封装下发（`:451-457`、`:1133-1147`）。这意味着：

- **SMP/中继看不到明文**（盲中继成立）；
- 但**网关运营者理论上可解出频道内容**（除非部署者把网关视为受信方）；
- 本仓库文档此前未把这条边界写成明确的一句话。P1 必须在 `docs/IDENTITY_AND_AUTHORIZATION.md` 与 PAP/频道文档中显式披露，禁止用"零知识"一词描述整个网关。

### 3.4 PAP 载荷义务（AUD-13）

`docs/PAP-PROTOCOL-V1.md` 已声明"签名不加密"。但代码层目前只校验形状/大小（64 KiB、深度 12、整数），不识别"这看起来像聊天正文"。P1 的交付义务是：在协议文档与调用示例中给出**允许字段清单**与反例，并在统一调用管线（P3）里对 `zero_retention` 与正文类能力做硬隔离；不引入基于内容的启发式拦截（会误伤且不可证明）。

---

## 4. 鉴权体系现状（机制层）

### 4.1 三层令牌

| 层 | 前缀/形态 | 存储 | 解析 | 典型能力 |
|---|---|---|---|---|
| Root | `POPOPX_ADMIN_TOKEN`（≥24 字符，生产拒绝弱值） | 不落库，启动时注入 | 常量时间比较 | 一切；但被刻意排除在审计之外 |
| Scoped Admin | `pxa_…` | `admin_tokens`：SHA-256 + 16 字符前缀 | 每请求查库（撤销即时生效） | `core:<resource>:ro/rw`、`plugin:<id>:ro/rw`、`*`；`core:admin` 与未知插件仅 root |
| Service Account | `pxs_…` | `service_tokens`：SHA-256 + 前缀，绑定单个 `service_id` | 每请求查库 | 封闭 6 个 scope：`catalog:read`、`catalog:write`、`plugin:invoke`、`channel:publish`、`booking:manage`、`metering:read` |

`admin_auth.presented_credential` 接受 `X-Popopx-Admin-Token`、`X-Admin-Token`、`Authorization: Bearer` 与 `?token=`（AUD-12，见 §8）。

### 4.2 中间件顺序与门禁

`app/main.py:4111` 的 `admin_gate` 在每个请求上：

1. 分类 `catalog_path` / `plugin_path` / `core_path`（公开路由与公开插件后缀除外）；
2. 先解析 `pxs_`：`scoped_acl.resolve_presented` → `scoped_acl.authorize`（纯函数封闭动作表）→ 审计（target 为净化后的标识符，绝不含路径/查询/正文）→ 拒绝即 403 `insufficient_scope`；
3. 再解析 `pxa`/root：`admin_auth.resolve_presented` → `scope_allows(resource_for_path(...))`；写方法需要 `:rw`；
4. 处理器内再次调用 `admin_required(request[, root_only=True])`，保证"路由被门禁覆盖"在声明处可审计。

启动期 `assert_routes_are_gated`（`app/main.py:6110`）用 AST 解析 `create_app`，拒绝任何"非公开且未调用 `admin_required`"的声明式路由，也拒绝受保护处理器缺少 `request` 参数。`PUBLIC_ROUTE_KEYS`（`app/main.py:5971`）是唯一公开白名单，且有自检断言其内容（`app/main.py:6660`）。

### 4.3 `pxs_` 特权隔离（封闭动作表）

`scoped_acl.authorize`（`security/scoped_acl.py:346`）不是"路径前缀放行"，而是显式枚举：

- 目录：只允许 `GET/POST /api/catalog/services`、`GET/DELETE /{id}`、`POST /{id}/lifecycle`、`GET/POST /{id}/usage`；`review` 一律 `operator_only`；写操作必须 `grant_owns`，否则 `foreign_service`。
- 频道：只允许 `POST /api/v1/channels`、`PUT /{id}/uri`、`POST /{id}/rotate`。
- 插件：只允许已挂载前缀且 `plugin:invoke` + `allowed_plugins` 名单命中。
- 卡片结算：`POST /api/v1/cards/{id}/settle` 需要 `booking:manage`，审计 target 为空（卡片 id 可能内嵌联系人 id）。
- 其余一切 → `unmapped_route`。

服务令牌的每一次允许/拒绝都写 `service_token_audit`（无路径、无查询、无正文、无 IP），并做行数上限裁剪。

### 4.4 撤销与只读

- `pxa_`/`pxs_` 每次请求都从库里解析 `revoked_at`，撤销即时生效；
- 只读令牌调写方法在中间件层被 `scope_allows(..., write=True)` 拒绝（403），不依赖处理器自觉；
- root 令牌不落库、不入审计（运营者日常轮询噪声考虑），这是既有设计，P1 不改。

### 4.5 插件门（禁用 ≠ 欠费）

`PluginGate.status`（`app/plugins/__init__.py:259`）返回 `disabled`(404) / `node_down`(503) / `fused`(402) / `usable`。P1/P2/P3 的 MCP 与服务调用面必须复用同一 `GateDecision`，禁止另造一套"不存在/不可用"的判断。

---

## 5. 完整 API 路由权限矩阵

说明：

- "声明式路由"指在 `create_app` 中直接声明的 105 条；插件路由 70 条由插件 `create_router` 提供，挂载前同样受 `admin_gate` 与 `PluginGate` 约束。
- `Admin(core:x)` 表示 root 或持有 `core:x:ro|rw` 的 `pxa_`；写方法需要 `:rw`。
- `Root` 表示 `admin_required(request, root_only=True)`，`pxa_` 一律 403。
- `pxs` 列非空表示该路由可被服务令牌命中（仍受 `grant_owns` / `allowed_plugins` 约束）；空白表示 `pxs_` 会得到 `unmapped_route` 拒绝。
- 目录写路由另有 `catalog_local_only`（默认 `POPOPX_CATALOG_LOCAL_WRITES=1`，仅 loopback 客户端可写）。
- 公开路由不等于无校验：支付/电商 webhook 在处理器内做 HMAC；工作流触发在处理器内校验订阅令牌。

### 5.1 公开路由（9 条，白名单）

| 方法 | 路径 | 处理器内校验 |
|---|---|---|
| GET | `/healthz` | 无（AUD-11） |
| GET | `/` | 无（控制台静态页） |
| GET | `/h5/{article_id}` | 文章可见性 |
| POST | `/api/v1/verifyH5Auth` | H5 票据签名 |
| POST | `/api/v1/workflows/trigger` | 订阅令牌 / 审批 |
| GET | `/api/catalog/services` | published-only |
| GET | `/api/catalog/services/{service_id}` | published-only，非发布态按 404 隐藏 |
| POST | `/api/v1/connectors/payment/webhook` | `Stripe-Signature` / `X-Popopx-Signature` HMAC + 时间窗 + 幂等 |
| POST | `/api/v1/connectors/commerce/webhook` | Shopify/Woo base64 HMAC + 去重 |

### 5.2 管理面与运维（12 条）

| 方法 | 路径 | 凭证 | pxs |
|---|---|---|---|
| GET | `/api/v1/status` | Admin(core:status) | |
| GET/POST | `/api/v1/admin/tokens` | Root | |
| GET | `/api/v1/admin/tokens/audit` | Root | |
| DELETE | `/api/v1/admin/tokens/{token_id}` | Root | |
| GET/POST | `/api/v1/admin/service-tokens` | Root | |
| GET | `/api/v1/admin/service-tokens/audit` | Root | |
| DELETE | `/api/v1/admin/service-tokens/{token_id}` | Root | |
| GET/PUT | `/api/v1/admin/runtime-config` | Root | |
| GET | `/api/v1/diagnostics` | Admin(core:diagnostics) | |

### 5.3 节点、联系人、消息与卡片（17 条）

| 方法 | 路径 | 凭证 | pxs |
|---|---|---|---|
| POST | `/api/v1/node/address` | Admin(core:node) | |
| POST | `/api/v1/node/accept` | Admin(core:node) | |
| GET | `/api/v1/node/contacts` | Admin(core:node) | |
| PUT | `/api/v1/node/profile` | Admin(core:node) | |
| POST | `/api/v1/send/text` | Admin(core:send) | |
| GET | `/api/v1/contacts` | Admin(core:contacts) | |
| POST | `/api/v1/contacts/sync` | Admin(core:contacts) | |
| POST | `/api/v1/contacts/{contact_id}/handshake` | Admin(core:contacts) | |
| DELETE | `/api/v1/contacts/{contact_id}/session` | Admin(core:contacts) | |
| GET/POST | `/api/v1/menu` | Admin(core:menu) | |
| POST | `/api/v1/menu/push` | Admin(core:menu) | |
| GET/POST | `/api/v1/cards` | Admin(core:cards) | |
| GET | `/api/v1/cards/{card_id}` | Admin(core:cards) | |
| POST | `/api/v1/cards/{card_id}/update` | Admin(core:cards) | |
| POST | `/api/v1/cards/{card_id}/settle` | Admin(core:cards) | `booking:manage` |

### 5.4 频道、邀请、文章（14 条）

| 方法 | 路径 | 凭证 | pxs |
|---|---|---|---|
| GET/POST | `/api/v1/channels` | Admin(core:channels) | POST: `channel:publish` |
| GET | `/api/v1/channels/{channel_id}` | Admin(core:channels) | |
| PUT | `/api/v1/channels/{channel_id}/uri` | Admin(core:channels) | `channel:publish` |
| POST | `/api/v1/channels/{channel_id}/rotate` | Admin(core:channels) | `channel:publish` |
| GET/POST | `/api/v1/channels/{channel_id}/members` | Admin(core:channels) | |
| DELETE | `/api/v1/channels/{channel_id}/members/{contact_id}` | Admin(core:channels) | |
| POST | `/api/v1/invite-links` | Admin(core:invite-links) | |
| GET | `/api/v1/invite-links/audit` | Admin(core:invite-links) | |
| GET | `/api/v1/articles` | Admin(core:articles) | |
| GET/PUT | `/api/v1/articles/{article_id}` | Admin(core:articles) | |
| POST | `/api/v1/articles/{article_id}/send` | Admin(core:articles) | |

### 5.5 账务与凭证（8 条）

| 方法 | 路径 | 凭证 |
|---|---|---|
| GET | `/api/v1/billing/account` | Admin(core:billing) |
| GET | `/api/v1/billing/ledger` | Admin(core:billing) |
| POST | `/api/v1/billing/online` | Admin(core:billing) |
| POST | `/api/v1/billing/suspend` | Admin(core:billing) |
| POST | `/api/v1/billing/grant` | Admin(core:billing) |
| GET | `/api/v1/vouchers` | Admin(core:vouchers) |
| POST | `/api/v1/vouchers/verify` | Admin(core:vouchers) |
| POST | `/api/v1/vouchers/redeem` | Admin(core:vouchers) |

### 5.6 插件总览、回调、出站、设置、数据生命周期（12 条）

| 方法 | 路径 | 凭证 |
|---|---|---|
| GET | `/api/v1/plugins` | Admin(core:plugins) |
| GET | `/api/v1/plugins/{plugin_id}/status` | Admin(plugin:<id>)；未知插件仅 Root |
| GET | `/api/v1/callbacks` | Admin(core:callbacks) |
| GET | `/api/v1/outbox` | Admin(core:outbox) |
| POST | `/api/v1/outbox/drain` | Admin(core:outbox) |
| DELETE | `/api/v1/outbox/{outbox_id}` | Admin(core:outbox) |
| POST | `/api/v1/outbox/{outbox_id}/retry` | Admin(core:outbox) |
| GET | `/api/v1/settings` | Admin(core:settings) |
| PUT | `/api/v1/settings/{key}` | Admin(core:settings) |
| GET | `/api/v1/data-lifecycle/policies` | Admin(core:data-lifecycle) |
| PUT | `/api/v1/data-lifecycle/policies/{policy_id}` | Admin(core:data-lifecycle) |
| POST | `/api/v1/data-lifecycle/erase` | Admin(core:data-lifecycle) |

### 5.7 计算与 PAP（17 条；P0 审计时 9 条）

| 方法 | 路径 | 凭证 | 备注 |
|---|---|---|---|
| POST | `/api/v1/compute/allocate` | Admin(core:compute) | P1 已改为 `pxca1.` 签名批准（AUD-03 关闭） |
| GET | `/api/v1/compute/nodes` | Admin(core:compute) | |
| POST | `/api/v1/compute/nodes/{node_id}/heartbeat` | Admin(core:compute) | |
| POST | `/api/v1/compute/workspaces/{workspace_id}/cleanup` | Admin(core:compute) | |
| POST | `/api/v1/pap/register` | Admin(core:pap) | P1 已支持 `pxag_`（pap:register） |
| GET | `/api/v1/pap/agents` | Admin(core:pap) | |
| POST | `/api/v1/pap/dispatch` | Admin(core:pap) | |
| GET | `/api/v1/pap/tasks/{task_id}` | Admin(core:pap) | |
| POST | `/api/v1/pap/callback` | Admin(core:pap) | P1 已支持 `pxag_`（pap:callback） |
| POST | `/api/v1/pap/heartbeat` | Admin / `pxag_(pap:heartbeat)` | P1 新增；凭据只能代表自己 |
| POST | `/api/v1/pap/lease` | Admin / `pxag_(pap:lease)` | P1 新增；NAT 拉取，返回 `pls_…` 租约 |
| POST | `/api/v1/pap/tasks/{task_id}/ack` | Admin / `pxag_(pap:lease)` | P1 新增；确认需持有租约 |
| GET | `/api/v1/pap/agent-credentials` | Root only | P1 新增；列出哈希前缀与作用域 |
| POST | `/api/v1/pap/agent-credentials` | Root only | P1 新增；明文只出现一次 |
| POST | `/api/v1/pap/agent-credentials/{credential_id}/revoke` | Root only | P1 新增；下一次请求即 401 |
| GET | `/api/v1/pap/agent-credentials/audit` | Root only | P1 新增；有界、无令牌材料 |
| POST | `/api/v1/compute/approvals` | Admin(core:compute) | P1 新增；铸造 `pxca1.` 令牌 |

### 5.8 服务目录（8 条）

| 方法 | 路径 | 凭证 | pxs |
|---|---|---|---|
| GET | `/api/v1/admin/catalog/services` | Root | |
| POST | `/api/catalog/services` | Admin + loopback | `catalog:write` |
| POST | `/api/catalog/services/{service_id}/lifecycle` | Admin + loopback | `catalog:write` + 属主 |
| POST | `/api/catalog/services/{service_id}/review` | Root + loopback | `operator_only` |
| DELETE | `/api/catalog/services/{service_id}` | Admin + loopback | `catalog:write` + 属主 |
| POST | `/api/catalog/services/{service_id}/usage` | Admin | `catalog:write` + 属主 |
| GET | `/api/catalog/services/{service_id}/usage` | Admin | `metering:read` + 属主 |

> 公开详情 `GET /api/catalog/services/{service_id}` 见 §5.1。

### 5.9 连接器（17 条）

| 方法 | 路径 | 凭证 |
|---|---|---|
| POST | `/api/v1/connectors/payment/checkout` | Admin(core:connectors) |
| GET | `/api/v1/connectors/payment/sessions` | Admin(core:connectors) |
| GET | `/api/v1/connectors/payment/sessions/{session_id}` | Admin(core:connectors) |
| GET | `/api/v1/connectors/payment/refunds` | Admin(core:connectors) |
| POST | `/api/v1/admin/connectors/payment/refund` | Root（另需退款密钥 HMAC） |
| POST/GET | `/api/v1/connectors/commerce/skus` | Admin(core:connectors) |
| POST/GET | `/api/v1/connectors/commerce/orders` | Admin(core:connectors) |
| POST | `/api/v1/connectors/commerce/orders/{order_id}/confirm` | Admin(core:connectors) |
| POST | `/api/v1/connectors/commerce/orders/{order_id}/fulfill` | Admin(core:connectors) |
| POST | `/api/v1/connectors/commerce/orders/{order_id}/refund` | Admin(core:connectors) |
| POST/GET | `/api/v1/connectors/docs/receivers` | Admin(core:connectors) |
| POST | `/api/v1/connectors/docs/receivers/{receiver_id}/active` | Admin(core:connectors) |
| POST | `/api/v1/connectors/docs/receivers/{receiver_id}/push` | Admin(core:connectors) |
| POST | `/api/v1/connectors/docs/receivers/{receiver_id}/pull` | Admin(core:connectors) |

> 支付/电商 webhook 两条公开路由见 §5.1。

### 5.10 插件路由（70 条）

统一凭证：`Admin(plugin:<plugin_id>:ro|rw)`（root 或带对应 `plugin:` scope 的 `pxa_`）；`pxs_` 需 `plugin:invoke` 且插件在 `allowed_plugins` 内。所有插件路由另外受 `PluginGate`（404/503/402）与启动期路由门禁约束。

- `ai_agent`（`plugin:ai_agent`，6 条）：`DELETE/GET /api/v1/plugins/ai/history`、`GET /api/v1/plugins/ai/status`、`GET /api/v1/plugins/ai/transcript/{contact_id}/export`、`POST /api/v1/plugins/ai/chat`、`POST /api/v1/plugins/ai/configure`
- `alert_ops`（`plugin:alert_ops`，10 条）：`DELETE/GET/POST /api/v1/plugins/alerts/targets`、`GET /api/v1/plugins/alerts`、`GET /api/v1/plugins/alerts/`、`GET /api/v1/plugins/alerts/status`、`GET /api/v1/plugins/alerts/{alert_id}`、`POST /api/v1/plugins/alerts/webhook`、`POST /api/v1/plugins/alerts/{alert_id}/ack`、`POST /api/v1/plugins/alerts/{alert_id}/resolve`
- `privacy_sso`（`plugin:privacy_sso`，6 条）：`GET /api/v1/plugins/sso/audit`、`GET /api/v1/plugins/sso/sessions/{session_id}`、`GET /api/v1/plugins/sso/status`、`POST /api/v1/plugins/sso/sessions`、`POST /api/v1/plugins/sso/sessions/{session_id}/cancel`、`POST /api/v1/plugins/sso/verify`
- `polls`（`plugin:polls`，8 条）：`GET/POST /api/v1/plugins/polls`、`GET /api/v1/plugins/polls/status`、`GET /api/v1/plugins/polls/{poll_id}`、`GET /api/v1/plugins/polls/{poll_id}/results`、`POST /api/v1/plugins/polls/{poll_id}/close`、`POST /api/v1/plugins/polls/{poll_id}/refresh`、`POST /api/v1/plugins/polls/{poll_id}/reopen`
- `web3_bridge`（`plugin:web3_bridge`，9 条）：`DELETE/GET/POST/PATCH` 于 `/api/v1/plugins/web3/watchers` 与 `/watchers/{watch_id}`、`DELETE/GET/POST /api/v1/plugins/web3/whitelist`、`GET /api/v1/plugins/web3/events`、`GET /api/v1/plugins/web3/status`
- `workflow_webhook`（`plugin:workflow_webhook`，12 条）：`GET /api/v1/plugins/workflow/status|approvals|audit|deliveries`、`GET/POST/PATCH/DELETE /subscriptions` 与 `POST /subscriptions/{id}/test`、`GET/POST/DELETE /tokens` 与 `/tokens/{id}`
- `carddav_connector`（`plugin:carddav_connector`，6 条）：`GET /api/v1/plugins/carddav/audit|config|status`、`POST /api/v1/plugins/carddav/probe|query`、`PUT /api/v1/plugins/carddav/config`
- `caldav_connector`（`plugin:caldav_connector`，6 条）：`GET /api/v1/plugins/caldav/audit|config|status`、`POST /api/v1/plugins/caldav/freebusy|probe`、`PUT /api/v1/plugins/caldav/config`
- `slack_discord`（`plugin:slack_discord`，7 条）：`DELETE/GET/POST/PATCH` 于 `/api/v1/plugins/slackdiscord/workspaces` 与 `/{workspace_id}`、`GET /api/v1/plugins/slackdiscord/audit|status`、`POST /api/v1/plugins/slackdiscord/send`

> 合计：105 声明式（96 受保护 + 9 公开）+ 70 插件 = **175 条路由**；其中 Root-only 13 条、公开 9 条。

---

## 6. 关键保证的代码证据

| 保证 | 证据 |
|---|---|
| 所有声明式路由统一鉴权 | `app/main.py:6110` `assert_routes_are_gated`，启动即执行；`app/main.py:6123` 拒绝非公开未鉴权路由 |
| 公开路由唯一白名单 | `app/main.py:5971` `PUBLIC_ROUTE_KEYS`；`app/main.py:6660` 自检断言 |
| `pxs_` 封闭动作表 | `security/scoped_acl.py:346` `authorize`；`:423` `operator_only`；`:412` `foreign_service`；`:458` `unmapped_route` |
| 只读令牌写阻断 | `admin_auth.scope_allows(..., write=...)`（`app/main.py:4240`），`pxa_` 与 `pxs_` 均在中间件层拦截 |
| 服务令牌即时撤销 | `scoped_acl.resolve_presented` 每请求查 `revoked_at` |
| 插件禁用/欠费区分 | `app/plugins/__init__.py:259` `PluginGate.status`；404/503/402 具名 reason |
| 目录 `service_id` 绑定 | `catalog_register` 调 `scoped_acl.grant_owns`，外来 `service_id` 记 deny 审计；usage/lifecycle 同 |
| 目录写仅 loopback | `app/main.py:5571` `catalog_local_only` |
| 出站 SSRF 已有强实现（连接器） | `app/connectors.py:269` `normalize_endpoint_url`（解析全部 DNS、拒绝 metadata/link-local/私有地址）；`:351` `_pinned_connection`（钉 IP、保留 Host/SNI）；`:373` `request_pinned`（不跟随重定向、禁代理、限读） |
| 信封签名规则 | `app/pap/envelope.py:139-258` canonical/Ed25519/域前缀/9 字段闭集/不允许 float |
| PAP 重放账本 | `pap_replays` 表 + 24h 保留；同字节重放映射同一 `task_id` 幂等 |
| 生产 vault 拒绝缺失 | `config` 生产校验 + `security_checks.production_findings`；`vault.parse_vault_key` 强制恰好 32 字节 |

---

## 7. 模块审计

### 7.1 PAP 信封（`app/pap/envelope.py`）

强项：键序/空白/UTF-8/整数四规则固定；签名域前缀 `popopx.pap.v1\n`；字段闭集（多一个键即拒绝）；载荷 64 KiB、深度 12、float 按名拒绝；生命周期 ≤15 min、时钟偏移 ≤5 min；nonce 16–64 字符；回调载荷闭集且 `failed` 必带 `error`。这套规则足以让另外两个仓库复刻字节。

义务：签名 ≠ 加密。P1 文档必须再次显式声明并给载荷反例（见 §3.4）。

### 7.2 PAP 调度器（`app/pap/scheduler.py`）

强项：注册即心跳；健康由心跳派生（90 s healthy / 300 s degraded）；3 次失败熔断；候选排序（失败数→在途任务→心跳）；投递 3 次尝试、任务 8 次尝试、4 s 超时；惰性超时；nonce 重放账本。`validate_endpoint`（`:183`）允许 http 仅限 loopback/RFC1918，拒绝 metadata/link-local。

差距：

- **AUD-01（高）**：审计时 5 条 PAP 路由全部 `admin_required(request)`（审计基线 `37b79e2` 行号 `app/main.py:5292-5334`；P1 后为 12 条，见 `app/main.py:5396-5531`），没有绑定 `agent_id`/`product_id`/capability 的代理身份；任何持有 console `pxa_` 令牌的人都能以任意 `source_product` 派发。
- **AUD-02（高）**：审计时的默认投递 `http_fetcher`（现 `:239`）用标准 `urllib` + `_NoRedirect`（现 `:232`），在投递时**不重新解析、不钉 IP、不做地址分类**。注册时校验过的 endpoint 可在之后被 DNS rebinding 指向内网；虽然有重定向拦截，但 rebinding 不依赖重定向。P1 后网关注入 `app/pap/transport.py` 的 `pinned_fetcher`（`app/main.py:3280`），`http_fetcher` 仅保留为测试/默认接缝。
- **AUD-05（中）**：只有 push。NAT 后/仅回环的 Mac Node 无法接收；没有拉取/租约队列。任务超时是"读时惰性判定"，没有后台 worker（AUD-10，信息级）。
- 观察：`dispatch` 的签名校验在调度器内以注册公钥验证信封，方向正确；但接收方对 Hub 的信任模型（Hub 可见载荷）需按 §3.4 披露。

### 7.3 计算授权（`app/compute/authorizer.py`）

**AUD-03（高）**：批准凭据是请求体内 `{"approval": {"approved": true, "approval_id": "…"}}`（审计基线 `37b79e2` 行号 `:73-88`、`:171-176`；P1 后旧形状不再读取）。它没有签名、没有绑定 `task_id`/capability/节点/有效期、没有单次使用约束。能改写请求体的中间人（或误配的反向代理）可以伪造批准。现有自检只证明"字符串 `"yes"` 和 `1` 不算批准"，证明不了"批准不可伪造"。P1 改为 `pxca1.` 签名凭据（绑定 `task_id` + `capability` + `node_id` + 过期 + 单次使用），并更新控制台。

**P1 已关闭（2026-12-11）**：`pxca1.` 令牌由 `app/compute/approvals.py` 铸造/消费，MAC 覆盖域前缀 + 规范化载荷；`compute_approvals` 行在分配事务内翻 `consumed`；旧布尔形状完全不再读取。证据：`tests/test_compute.py`（23 项）与 `app.compute.approvals` 自检 26 项。

### 7.4 账务（`app/billing_service.py`）

**AUD-04（中）**：`billing_account` 是单行（`id=1`）预付费账户，`billing_ledger` 是单账户追加式流水（`kind` = grant/consume/refund/reversal，整数金额，`UNIQUE idempotency_key`）。它没有组织钱包、复式分录（每笔交易借贷相抵）、价格快照、预留/捕获两阶段。P2 以**新增模块 + 新表**方式落地，不改既有表/路由语义；默认自托管无代金券模式保留。

### 7.5 vault 与生产基线（`app/vault.py`、`app/config.py`、`app/security_checks.py`）

- 生产启动强制 `POPOPX_VAULT_KEY`，长度必须恰好 32 字节（base64/hex），否则拒绝启动；`production_findings` 再断言一次。
- **AUD-08b（中）— P1 已关闭（2026-12-11）**：`vault.weak_key_reason()` 用客观的"短单元重复"规则（周期 ≤16 字节）识别占位密钥；`production` 启动拒绝，开发模式追加警告，`POPOPX_VAULT_KEYS_OLD` 不检查（只读，拒绝会让轮换中途的密文打不开）。不引入熵估计。证据：`tests/test_security_hardening.py` 3 项新用例 + `app.vault` 44 项自检。
- 无 key 时 vault 禁用、明文写入——这是开发默认；生产由启动校验兜底。文档必须写清"生产无 key 不可启动"。

### 7.6 连接器出站（对照基线）

`app/connectors.py` 已实现本任务书 P1 要求的全部连接级硬化：全量 DNS 解析、metadata/link-local/私有地址拒绝（显式 `allow_private` 例外）、连接钉 IP、保留 Host/SNI、不跟随重定向、禁代理、限读。P1 的做法是**复用/搬迁这套实现给 PAP**，而不是新写一套。

### 7.7 单进程状态清单（AUD-09/AUD-10，信息级）

| 状态 | 位置 | 重启行为 | 影响 |
|---|---|---|---|
| `ActionApprovalGate` 待批准单 | `presets/action_approval.py` | fail-closed（重启后旧 receipt 全部失效） | 正确但需文档说明 |
| PAP 调度器 | `app/pap/scheduler.py` | 无 worker；任务/租约状态在 SQLite，超时惰性判定 | 单实例假设；多实例会重复投递 |
| Agent Bridge WS | `app/agent_bridge.py` | 单进程连接句柄 | 不得多实例共享同一 node |
| runtime-config 覆盖 | `app/runtime_config.py` | 内存 + vault | 修改即时生效、重启保留（vault） |

结论：本套件当前是**单实例**设计；P1 的拉取/租约队列也必须保持单实例语义（租约行级 `BEGIN IMMEDIATE`），并在文档写明"多实例部署需外部协调"。

---

## 8. 发现清单

| ID | 严重度 | 发现 | 证据 | 修复阶段 | 验收方式 |
|---|---|---|---|---|---|
| AUD-01 | 高 | PAP 管理面依赖 admin/root，无代理身份与 capability 白名单 | 审计基线 `app/main.py:5292-5334`；P1 后 `app/main.py:5396-5531`；`docs/PAP-PROTOCOL-V1.md` | P1 | `pxag_` 令牌 + `pap:*` scope + 负向测试（跨 agent、跨 capability、只读、撤销） |
| AUD-02 | 高 | PAP 投递未钉 DNS，可被 rebinding 指向内网 | 审计基线 `app/pap/scheduler.py:215-245`（现 `:232-252`；P1 改为 `app/pap/transport.py`） | P1 | 解析/钉 IP/拒私有地址/拒重定向的注入式测试 |
| AUD-03 | 高 | 计算批准为无签名 JSON 布尔 | 审计基线 `app/compute/authorizer.py:73-88,171-176`（P1 后旧形状不读取） | P1 | `pxca1.` 签名凭据 + 单次使用 + 过期 + 跨 task/capability 拒绝 |
| AUD-04 | 中 | 单账户预付费，无多租户双录/价格快照/预留捕获 | `app/billing_service.py` | P2 | 并发、幂等、双录平衡、快照不可变、失败退款测试 |
| AUD-05 | 中 | 无 NAT 拉取/租约队列 | `pap_tasks` 仅 push 状态 | P1 | pull→lease→ack 闭环 + 租约过期回收 + 重放幂等 |
| AUD-06 | 中 | 无统一 `/api/v1/services` 调用面与 MCP 网关 | 无对应模块 | P3 | 目录仅发布态；invoke 全链路鉴权/预算/计量/脱敏审计；MCP `tools/call` 不绕过 |
| AUD-07 | 低 | 无 `/health/live`、`/health/ready` | `app/main.py:4265` 仅 `/healthz` | Phase 4 | 两探针零敏感环境泄漏；加入 `PUBLIC_ROUTE_KEYS` 与 AST 门禁 |
| AUD-08 | 中 | 频道 epoch 密钥由网关持有未显式披露；vault 弱密钥不拒 | `crypto_service.py:451-457,1133-1147`；审计基线 `vault.py:119`（P1 新增弱密钥规则 `vault.py:142`） | P1 | 文档披露 + 弱密钥拒绝自检 |
| AUD-09 | 信息 | 批准门为内存态（重启 fail-closed） | `presets/action_approval.py` | 文档 | 运维文档写明 |
| AUD-10 | 信息 | 单实例调度器、惰性超时 | `app/pap/scheduler.py` | 文档 | 部署文档写明 |
| AUD-11 | 低 | `/healthz` 匿名返回 `service_id` 与 `node_connected` | `app/main.py:4265-4278` | Phase 4 | `/health/live` 最小化；`/healthz` 保留兼容 |
| AUD-12 | 低 | 令牌可经 `?token=` 查询参数传入 | `admin_auth.presented_credential` | 文档/后续 | 文档建议仅 header；不破坏兼容 |
| AUD-13 | 义务 | PAP 载荷非 E2E，代码不识别正文 | `envelope.py` 仅形状校验 | P1/P3 | 文档允许字段清单 + 管线 `zero_retention` 硬隔离 |

---

## 9. 未验证事项（诚实声明）

1. 所有支付（Stripe/`X-Popopx-Signature`）、电商（Shopify/Woo）、文档、CardDAV/CalDAV、Slack/Discord 的**真实外部投递**均未在本机验证；本审计只证明代码路径与 HMAC/去重逻辑存在。
2. 未连接真实 Mac Node、真实 SMP 中继、真实邮件/IM；`docker build` 未验证。
3. 未做黑盒渗透测试；AUD-02 的修复已由注入式测试证明（`tests/test_pap_ssrf.py` 6 项：注册时公网/投递时 rebinding 到 loopback 与 metadata 被拒、显式开关放行 loopback、重定向拒绝），但未在真实 DNS 服务上做过攻击演练。
4. 控制台仅验证"源码调用形状"；浏览器点击级验证留待各阶段 UI 改动后执行。
5. CI 8/8 与双档计数以远端运行结果为准；本机只复现了 3.9.6 全轮子档。

---

## 10. 附录

### 10.1 复现命令

```bash
cd gateway
../.venv/bin/python -m app.main --self-test   # P0: 3695/44 → P1: 3780 checks / 46 groups
../.venv/bin/python -m pytest -q              # P0: 227 → P1: 266 passed
../.venv/bin/python - <<'PY'
from app import main
routes = main.route_census()
print(len(routes))            # P0: 105 → P1: 113
print(len(main.PUBLIC_ROUTE_KEYS))  # 9
PY
```

### 10.2 公开路由白名单（源码 `app/main.py:5971`）

`GET /healthz`、`GET /`、`GET /h5/{article_id}`、`POST /api/v1/verifyH5Auth`、`POST /api/v1/workflows/trigger`、`GET /api/catalog/services`、`GET /api/catalog/services/{service_id}`、`POST /api/v1/connectors/payment/webhook`、`POST /api/v1/connectors/commerce/webhook`。

### 10.3 相关文档

`docs/PAP-PROTOCOL-V1.md` / `.zh-CN.md`、`docs/IDENTITY_AND_AUTHORIZATION.md`、`docs/security/THREAT_MODEL.md`、`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`、`docs/security/CRYPTOGRAPHY_REVIEW.md`、`docs/security/H5_AUTH_V2.md`。

---

## 11. P1 交付更新（2026-12-11）

### 11.1 实测门禁（本机工作树）

| 项目 | 命令（`gateway/` 下） | 结果 |
|---|---|---|
| 自检 3.9.6 | `../.venv/bin/python -m app.main --self-test` | `3780 checks passed across 46 groups`，exit 0 |
| 自检 3.11.18 | `/tmp/wheeled-311/bin/python -m app.main --self-test` | `3780 / 46`，exit 0 |
| wheel-less 3.9.6 | `/tmp/wheelless-probe/bin/python -m app.main --self-test` | `3501 / 43`，3 个具名 SKIPPED，exit 0 |
| wheel-less 3.11.18 | `/tmp/wheelless-311/bin/python -m app.main --self-test` | `3501 / 43`，同上，exit 0 |
| pytest 3.9.6 | `../.venv/bin/python -m pytest tests -q` | `266 passed in 9.64s` |
| pytest 3.11.18 | `/tmp/wheeled-311/bin/python -m pytest tests -q` | `266 passed, 1 warning in 7.93s`（Starlette httpx 弃用警告，既有） |
| 路由 | `main.route_census()` | `113` 声明式 / 9 公开 / 183 总数（插件 70） |
| 环境键 | `.env.example` 计数 | 72 |

自检增量（相对 P0 的 3695/44）：`app.pap` 66、`app.compute.registry` 29、
`app.compute.authorizer` 31、`app.compute.approvals` 26、`security.agent_identity`
27、`app.vault` 44（弱密钥不新增自检项，由 pytest 3 项覆盖）、
`app.main.http_self_test` 123。wheeled 与 wheel-less 的差为 279（三组需要轮子）。

### 11.2 AUD 关闭证据

| ID | 状态 | 证据（代码 / 测试） |
|---|---|---|
| AUD-01 | **关闭** | `security/agent_identity.py`（`pxag_`、六作用域、路由表、`agent_credential_audit`）；`tests/test_agent_identity.py` 12 项；中间件对 `pxag_` 只在 PAP 路径识别，未映射即 403 |
| AUD-02 | **关闭** | `app/pap/transport.py` 复用 `connectors.request_pinned`：单次解析、钉 IP、metadata/link-local 拒绝、私网需 `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS=1`、重定向 `redirect_refused`；`tests/test_pap_ssrf.py` 6 项 |
| AUD-03 | **关闭** | `app/compute/approvals.py`（`pxca1.`、域分隔 MAC、单次消费）；`tests/test_compute.py` 重写为 23 项；旧布尔形状不读 |
| AUD-05 | **关闭** | `POST /api/v1/pap/lease` + `/ack` + `pap_leases`；TTL = `min(now+60000, expires_at)`；`tests/test_pap_pull.py` 6 项（领取/确认/重放/租约过期/foreign/superseded） |
| AUD-08 | **关闭** | `docs/IDENTITY_AND_AUTHORIZATION.md` §4（网关持钥边界）；`vault.weak_key_reason()` 生产拒绝 + 开发警告；`tests/test_security_hardening.py` 3 项新用例 |
| AUD-13 | **文档完成** | 身份文档 §5：允许字段、反例、结构性限制、发送方责任；代码级正文隔离留 P3 |
| AUD-04/06/07/09/10/11/12 | 按原计划 | P2/P3/Phase 4/文档 |

### 11.3 与审计时假设的差异（如实记录）

- 计划/审计设想的 `agent_identities` 新表没有出现：身份直接扩展 `pap_agents`（v8 加
  `transport`/`org_id`/`display_name`/`status`），避免两张表描述同一代理。
- `pxag_` 凭据**没有到期时间**，只有 `active`/`revoked`；吊销即时。
- `agent_grants` 表已在 v8 建好但无读写路径，不能当作已生效的委派机制。
- 组织的创建/暂停没有管理路由；注册只校验预置行。
- PAP 载荷的"禁止聊天正文/私钥"是**协议义务**而非代码扫描器；Hub 按原样可见载荷。
- 真实 relay / Mac Node / 多组织部署未联调；控制台 PAP 与 runtime 面板未在浏览器中点击验证。
