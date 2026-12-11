# POPOPX Agent Service Infrastructure — 升级总计划（UPGRADE_MASTER_PLAN）

- 版本：P0 计划 v1（2026-12-11）
- 基线：`main` @ `37b79e2`；审计见 `docs/SECURITY_AUDIT.md`
- 执行者：本仓库（`popopx-service-suite`）单侧交付；对端仓库（bot-studio、macOS node）只通过协议文档与测试向量协作
- 铁律：不破坏 root / `pxa_` / `pxs_` 三层令牌；不破坏 8/8 CI 与 `3695/227` 基线；不把 Host/Mock 测试包装成真实外部联调；不执行 `git reset`/`git clean`/改历史/擅自 Release/未经授权 push；`1207upprompt.md` 保持未跟踪且不修改

---

## 1. 目标与非目标

### 1.1 目标

1. **P1 身份与调度**：让 PAP 对端用绑定 `agent_id` + `product_id` + capability 白名单的细粒度凭据工作，去掉对 admin/root 的依赖；补 NAT 出站的拉取/租约；把 PAP 出站提升到与连接器同级的 pinned-IP SSRF 防护；把计算批准从 JSON 布尔换成签名、绑定、单次使用的凭据。
2. **P2 账务**：新增不可变多租户双录 POPX-CP 账本（预留/捕获/退款、价格快照、整数最小单位、唯一幂等键、`BEGIN IMMEDIATE`），既有单账户账务原样保留。
3. **P3 统一服务面**：`/api/v1/services` 只暴露已发布服务；统一调用管线（鉴权→组织/服务许可→预算预留→执行→计量→脱敏审计，`zero_retention` 不落正文）；MCP 治理网关，100% 调用经过同一管线。
4. **Phase 4 验收**：权限/越权/租户隔离/撤销/只读/插件禁用/SSRF/账本并发/MCP 的自动化矩阵；`/health/live`、`/health/ready`；README 双胞胎与协议/身份/账务/MCP 文档；中文交付报告（精确计数、退出码、新文件、未验证的外部集成）。

### 1.2 非目标

- 不把本套件变成中心化用户身份服务器或聊天消息服务器；不存聊天正文；不做用户私钥托管。
- 不改变 PAP v1 信封的 9 字段与签名规则（拉取/租约是传输层新增，不改信封）。
- 不强制 Mac Node 依赖本套件启动；不引入必需的外部数据库/消息队列。
- 不重写既有插件协议、加密频道协议、Privacy SSO/AlertOps/Workflow Webhook 行为。
- 不为"多实例调度"引入分布式锁；本套件保持单实例语义并在文档声明。

---

## 2. 目标架构（增量）

```
                       ┌──────────────────────────────┐
  root / pxa_ / pxs_   │  admin_gate（既有）          │
  pxag_（新增）────────▶│  agent_gate（P1 增量）       │
                       └──────────────┬───────────────┘
                                      ▼
  /api/v1/pap/* ── PAP Hub（push + pull/lease）── pap_tasks / pap_leases
                                      │
                                      ▼
                     outbound pinned transport（复用 connectors 实现）
                                      │
  /api/v1/services/*（P3）── 统一调用管线 ── ledger（P2）── 计量/审计
                                      │
  /api/v1/mcp（P3）──── JSON-RPC ──────┘（不允许绕过）
```

### 2.1 凭据层级（新增后）

| 层 | 前缀 | 绑定 | 作用域 |
|---|---|---|---|
| Root | 环境变量 | 无 | 全部 |
| Scoped Admin | `pxa_` | 无（scope 限定） | `core:*` / `plugin:*` |
| Service Account | `pxs_` | 单个 `service_id` | 六个封闭 scope |
| **Agent（新增）** | `pxag_` | 单个 `agent_id` + `product_id` | `pap:register` / `pap:heartbeat` / `pap:dispatch` / `pap:callback` / `pap:status` + capability 白名单 |
| **Compute 批准（新增）** | `pxca1.` | 一次分配请求 | 绑定 `task_id` + `capability` + `node_id`/`workspace_id` + 过期，单次使用 |

---

## 3. P1 — Agent 身份、PAP 硬化、签名批准

### 3.1 数据模型（schema v8，全部增量）

新表（`app/database.py` 的 DDL + v7→v8 迁移，迁移前既有备份机制不变）：

| 表 | 关键列 | 说明 |
|---|---|---|
| `organizations` | `org_id` PK, `display_name`, `status`(active/suspended), `created_at_ms` | 租户根；默认单组织 |
| `agent_identities` | `agent_id` PK, `org_id` FK, `product`（`SOURCE_PRODUCTS` 闭集）, `display_name`, `public_key`, `capabilities_json`, `endpoint`, `transport`(push/pull), `status`, `consecutive_failures`, `updated_at_ms` | 复用/扩展既有 `pap_agents` 语义；若取舍成本高则在 v8 中把 `pap_agents` 扩列而不是新建重复表（实现时以"不复制事实"为准） |
| `agent_credentials` | `token_id` PK, `agent_id`, `token_sha256` UNIQUE, `token_prefix`(16), `scopes_json`, `capabilities_json`, `created_at_ms`, `expires_at_ms`, `revoked_at_ms`, `last_used_at_ms` | 只存哈希 + 前缀；明文只在铸造响应出现一次 |
| `agent_grants` | `grant_id` PK, `org_id`, `agent_id`(可空=组织级), `capability_pattern`, `valid_from_ms`, `valid_to_ms`, `revoked_at_ms`, `issued_by` | 委派/临时/可撤销；与 credential 白名单取交集 |
| `agent_credential_audit` | `id`, `token_id`, `agent_id`, `target`, `action`, `outcome`, `reason`, `created_at_ms` | 与 `service_token_audit` 同风格：无路径/查询/正文/IP，行数上限 |
| `pap_leases` | `lease_id` PK, `task_id` UNIQUE, `agent_id`, `capability`, `issued_at_ms`, `expires_at_ms`, `acked_at_ms`, `ack_status` | 拉取租约；`lease_id` 随机不可猜 |
| `compute_approvals` | `jti` PK, `task_id`, `capability`, `node_id`, `workspace_id`, `issued_at_ms`, `expires_at_ms`, `used_at_ms` | 单次使用；与分配同事务标记 |

迁移要求：`SCHEMA_VERSION = 8`；旧库升级前备份、失败 fail-closed；新表索引（`agent_credentials(token_prefix)`、`pap_leases(agent_id, expires_at_ms)`、`compute_approvals(task_id)`）。

### 3.2 `gateway/security/agent_identity.py`

镜像 `scoped_acl.py` 的结构与不变量：

- `TOKEN_PREFIX = "pxag_"`，`SCOPES = ("pap:register", "pap:heartbeat", "pap:dispatch", "pap:callback", "pap:status")`；
- `mint()`：生成 `pxag_<32 bytes urlsafe>`，落库 SHA-256 + 16 字符前缀，返回明文一次；
- `resolve_presented()`：常量时间比较，每请求查 `revoked_at`/`expires_at`；更新 `last_used_at`（节流写）；
- `authorize(grant, action, *, capability=None, task=None)`：封闭动作表，拒绝 `product` 与注册时不一致、capability 不在白名单、跨 agent 取任务/回调；
- 审计 `record_audit()`：target 只允许安全标识符形状；无 PII；
- self-test：≥60 检查（前缀隔离、哈希存储、撤销即时性、过期、跨 agent、跨 capability、只读动作、审计脱敏）。
  实测：27 项自检 + 12 项 pytest（无过期列，见 §3.10 偏差）。

### 3.3 路由与中间件

| 变更 | 路由 | 鉴权 |
|---|---|---|
| 修改 | `POST /api/v1/pap/register` | `pxag_(pap:register)` 仅可注册/更新自身；admin 仍可用（兼容） |
| 修改 | `GET /api/v1/pap/agents` | admin；`pxag_(pap:status)` 仅见本组织/自身（按实现取舍，最小暴露） |
| 修改 | `POST /api/v1/pap/dispatch` | `pxag_(pap:dispatch)` + capability 白名单；admin 仍可用 |
| 修改 | `GET /api/v1/pap/tasks/{task_id}` | `pxag_(pap:status)` 仅自身任务；admin 仍可用 |
| 修改 | `POST /api/v1/pap/callback` | `pxag_(pap:callback)` 仅自身任务；admin 仍可用 |
| 新增 | `POST /api/v1/pap/lease` | `pxag_(pap:status)`；返回一条可执行任务 + `lease_id` + 过期时间 |
| 新增 | `POST /api/v1/pap/tasks/{task_id}/ack` | `pxag_(pap:callback)`；`{lease_id, status, result?, error?}`，复用 `normalize_callback_payload` |
| 新增 | `GET/POST /api/v1/admin/agent-credentials` | Root |
| 新增 | `GET /api/v1/admin/agent-credentials/audit` | Root |
| 新增 | `DELETE /api/v1/admin/agent-credentials/{token_id}` | Root |

声明式路由从 105 → **113**（实测；计划原估 111），公开仍 9 条，合计 183（含插件 70）。`PUBLIC_ROUTE_KEYS` 不变；AST 门禁自动覆盖新路由（每个处理器仍必须 `request` + 鉴权调用）。

中间件：`admin_gate` 在解析 `pxs_` 之前先识别 `pxag_`，仅对 `/api/v1/pap/` 路径解析；其他路径上的 `pxag_` 按未知令牌处理（401）。处理器内 `pap_agent_required(request, scope, capability=…)` 做细粒度判定；admin 令牌走既有 `admin_required`。

### 3.4 拉取/租约状态机（与 push 共存）

```
queued ──push成功──▶ dispatched ──callback──▶ succeeded/failed
   │                    │
   │                    └─超时─▶ timed_out
   └──lease──▶ leased ──ack──▶ succeeded/failed
                 └─租约过期──▶ queued（attempts+1，≤MAX_TASK_ATTEMPTS）
```

- `register` 增加可选 `transport`（`push`|`pull`，默认 `push`）；pull 代理不再尝试 push；
- `lease` 用 `BEGIN IMMEDIATE` 原子选一条 `queued` 且 capability 在白名单内的任务，写入 `pap_leases`，任务置 `leased`；
- `ack` 校验 `lease_id` 所有权、未过期、任务状态；重复 ack 同内容幂等返回，内容不同 409；
- 惰性回收：`lease`/`task` 读取时把过期租约退回 `queued`；不引入后台线程；
- 现有 push 行为、`MAX_TASK_ATTEMPTS=8`、nonce 重放语义不变。

### 3.5 PAP 出站 SSRF（复用既有强实现）

- 将 `app/connectors.py` 的 `normalize_endpoint_url`、`_pinned_connection`、`request_pinned` 抽取为 `gateway/app/net_guard.py`（纯 stdlib），`connectors` 保留同名再导出，行为与测试不变；
- 新增 `gateway/app/pap/transport.py`：注册时仍做形状/协议校验；**投递时重新解析并钉 IP**，拒绝 metadata/link-local/私有地址与重定向；
- 私网例外：`POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS`（默认 `0`）。本地 loopback/RFC1918 部署必须显式开启；协议文档写迁移说明；
- 测试注入 resolver/fetcher：证明注册时公网、投递时 rebinding 到 `127.0.0.1`/`169.254.169.254` 被拒；证明显式开关下 loopback 可用；既有测试用注入 fetcher 不受影响。

### 3.6 签名计算批准（`pxca1.`）

- 模块 `gateway/app/compute/approvals.py`：
  - 令牌格式 `pxca1.<payload_b64url>.<hmac_b64url>`；payload 实测 = `{approval_id, task_id, capability, workspace_id, node_id, org_id, issued_at_ms, expires_at_ms}`（比计划的 `jti` 多了 org 与显式 approval_id）；
  - HMAC-SHA256 密钥：`SHA-256(域前缀 + (POPOPX_COMPUTE_APPROVAL_KEY 或 root token))`，域分隔派生（实测实现，未用 HKDF/vault；环境键为空回退 root token，不存在"无钥"分支）；
  - 铸造路由 `POST /api/v1/compute/approvals`（admin，`core:compute:rw`）→ 返回令牌与过期；写 `compute_approvals`；
  - `authorize_allocation` 改为：解析令牌 → 验签 → 查 `jti` 未用未过期 → 绑定字段与请求一致 → 在创建分配的同一事务中标记 `used_at_ms`；任何失败按既有审计链拒绝，绝不接受布尔；
- 控制台 `console/src/panels/runtime.tsx` 改为"先铸造、再带 token 分配"；
- 测试：伪造签名、改 task/capability/node、过期、重放、已用、正确路径成功；现有 `test_compute.py` 全部改写为新契约。

### 3.7 vault 弱密钥与频道边界文档

- `vault.py` 增加 `weak_key_reason(raw)`：全同字节、`00…00`、`11…11`、常见 ASCII 占位串 → 生产启动拒绝；开发模式仅警告；
- `docs/IDENTITY_AND_AUTHORIZATION.md` 写明：频道 epoch 密钥由网关持有（盲中继 ≠ 对网关零知识）、PAP 非 E2E、载荷允许字段与反例；
- `docs/PAP-PROTOCOL-V1.md` 与 `.zh-CN.md` 增补拉取/租约、信任边界、迁移开关。

### 3.8 P1 验收门禁

- 自检组新增 `security.agent_identity`、`app.pap.transport`、`app.compute.approvals`（名称实现时定，追加到 `SELF_TEST_MODULES`）；计数以实测为准；
- pytest 新增 `tests/test_agent_identity.py`、`tests/test_pap_pull.py`、`tests/test_pap_ssrf.py`、改写 `tests/test_compute.py`；
- 既有 227 项全绿；wheel-less 档 3 个 SKIP 组保持不变；
- 路由计数：111 声明式 / 9 公开 / 70 插件；README 计数在 Phase 4 统一再钉（P1 若 README 已写"105"则同 commit 更新）；
- 所有新环境键写入 `.env.example`（config 自检强制）。

> **P1 实测（2026-12-11，工作树）**：自检 `3780 checks / 46 groups`（3.9.6 与 3.11.18
> 双解释器一致），wheel-less `3501 / 43`（两个解释器一致，3 个具名 SKIPPED）；pytest
> `266 passed / 20 files`（3.9 与 3.11 一致；计 3 项弱密钥用例）；路由 **113 声明式 /
> 9 公开 / 183 总数（插件 70）**；`.env.example` 72 键。计划里的 227 项 pytest 基线
> 已随各批功能增长，以实测数为门禁。

### 3.9 P1 风险与回滚

| 风险 | 缓解 |
|---|---|
| 私有 endpoint 默认拒绝破坏本地 push | 文档 + 迁移开关；P1 发布说明置顶 |
| 控制台批准流程变更 | 同 commit 更新 `runtime.tsx`；若 `index.html` 为提交产物，必须重建并核对字节 |
| schema v8 迁移失败 | 复用既有"迁移前备份 + fail-closed"；先在临时库演练 |
| 中间件新增 `pxag_` 分支影响 `pxa_`/`pxs_` | 分支按前缀严格隔离；负向测试证明 `pxag_` 不能访问非 PAP 路由 |

### 3.10 P1 实施记录与偏差（2026-12-11）

已落地：schema v8（`organizations`、`agent_credentials`、`agent_grants`、
`agent_credential_audit`、`pap_leases`、`compute_approvals`；`pap_agents` 扩
`transport`/`org_id`/`display_name`/`status`；`pap_tasks` +`leased`）、
`security/agent_identity.py`、`app/pap/transport.py`、`app/compute/approvals.py`、
PAP 拉取/租约、四层凭据、签名批准、控制台 PAP/runtime 面板、协议文档双语言、
`docs/IDENTITY_AND_AUTHORIZATION.md`、vault 弱密钥拒绝。

与计划的偏差（逐项具名）：

| 计划 | 实际 | 判断 |
|---|---|---|
| `agent_identities` 新表 | 扩列既有 `pap_agents` | 计划自带的取舍分支，避免复制事实 |
| 凭据路由 `/api/v1/admin/agent-credentials` | `/api/v1/pap/agent-credentials*`，root-only | 同前缀便于审计；`pxag_` 未映射即拒绝 |
| `agent_credentials.expires_at_ms` | 无到期列，`active`/`revoked` 两态 | **未实现**，见 §3.11 缺口 |
| `agent_grants` 委派 | 表已建，无读写路径 | 占位，不可宣传为已生效 |
| `net_guard.py` 抽取 | 直接复用 `app/connectors.request_pinned` | 目标（同一 SSRF 实现）达成，少一次搬动 |
| 租约作用域分 `pap:status`/`pap:callback` | 领取与确认共用 `pap:lease` | 同一客户端语义，作用域更少 |
| 自检组 `app.pap.transport` | 无独立组；`app.pap` 66 项含传输 | 计数以实测为准 |
| `agent_identity` 自检 ≥60 | 27 自检 + 12 pytest | 覆盖到位但项数少于设想 |

### 3.11 P1 遗留缺口（如实记录，不阻塞 P2）

- `pxag_` 凭据无到期时间，只能吊销；
- `organizations` 只有注册时读取校验，无管理路由（建组织需受控 DB 操作）；
- PAP 载荷无字段级敏感内容扫描（结构性限制 + 发送方责任，见身份文档 §5.3）；
- 真实 relay / Mac Node / 多组织的联调未执行（Host 测试与注入 fetcher 全覆盖）。

---

## 4. P2 — 不可变双录 POPX-CP 账本

### 4.1 原则

- **纯增量**：新模块 `gateway/app/ledger.py` + schema v9；既有 `billing_service` 表与路由不改语义；
- 整数最小单位（`amount_minor`），禁止浮点；
- 每笔交易至少两分录，`SUM(amount_minor)=0`；分录不可 UPDATE/DELETE（触发器或应用层双保险）；
- 价格在调用时快照，后续改价不影响已发生交易；
- `BEGIN IMMEDIATE` + 唯一幂等键防双扣/负余额；
- 默认自托管无代金券模式不变；账本路由由 `POPOPX_LEDGER_ENABLED`（默认 `0`）显式开启。

### 4.2 表（schema v9）

`organization_wallets`（`org_id` PK, `currency`='POPX-CP', `balance_minor`, `status`, `updated_at_ms`）、`ledger_transactions`（`txn_id` PK, `org_id`, `kind`=grant/reserve/capture/refund/reversal, `idempotency_key` UNIQUE, `created_at_ms`, `metadata_json` 脱敏）、`ledger_entries`（`entry_id` PK, `txn_id` FK, `account`=wallet/escrow/revenue, `amount_minor`, `balance_after_minor`）、`pricing_rules`（`rule_id`, `service_id`, `meter`, `unit_price_minor`, `version`, `effective_from_ms`）、`pricing_snapshots`（`snapshot_id`, `txn_id`, `rule_id`, `unit_price_minor`, `units`, `amount_minor`）、`refund_records`（`refund_id`, `txn_id`, `amount_minor`, `reason`, `created_at_ms`）。

### 4.3 生命周期

```
reserve（wallet → escrow） → capture（escrow → revenue） → 完成
        └─ 失败/取消 → refund/reversal（escrow → wallet） → refund_records
```

- 预留幂等键 = `reserve:<service>:<task>`；捕获/退款同；
- 余额不足 → 409/402（沿用插件门的语义，不混用）；
- 并发测试：多线程同时 reserve，断言只有可支付数量的请求成功、余额永不为负、分录平衡。

### 4.4 路由（config-gated）

`GET /api/v1/billing/wallet`、`POST /api/v1/billing/wallet/reserve`、`POST /api/v1/billing/wallet/capture`、`POST /api/v1/billing/wallet/refund`、`GET /api/v1/billing/wallet/statement`、admin 价格规则 CRUD。全部 admin（root 或 `core:billing:*`），默认关闭时返回 404（与插件门一致的"功能未启用"语义需文档化）。

### 4.5 P2 验收

并发/幂等/快照/失败退款/双录平衡测试；`docs/BILLING_ARCHITECTURE.md`；计数按实测再钉。

---

## 5. P3 — 统一服务目录调用面与 MCP 网关

### 5.1 `/api/v1/services`

- 只返回 `published`；草稿/拒绝/暂停/墓碑一律不可见（详情 404，与既有 catalog 行为一致）；
- 字段：`service_id`、版本、输入/输出 schema、价格（来自 pricing 快照口径）、健康（来自节点/插件门）；
- 公开读取可加入 `PUBLIC_ROUTE_KEYS`（`GET` 两条），写/调用需要凭证。

### 5.2 统一调用管线

`POST /api/v1/services/{service_id}/invoke`（及其内部复用）：

1. 凭证解析（root/pxa/pxs/**pxag**/未来 MCP 会话）；
2. 组织与服务许可（`grant_owns`、组织状态、插件门）；
3. 预算预留（P2 账本开启时；关闭时沿用既有计费）；
4. 执行（只经插件/服务注册表，不直达内部对象）；
5. 计量与捕获；
6. 脱敏审计（无正文；`zero_retention` 能力不落请求/响应正文，测试用哨兵字符串证明）。

### 5.3 MCP 治理网关

- `POST /api/v1/mcp`，JSON-RPC 2.0：`initialize`、`tools/list`、`tools/call`；
- 每个工具映射到一个已发布服务/capability；`tools/call` 必须经过 §5.2 的同一管线；
- 配置 `POPOPX_MCP_ENABLED`（默认 `0`）；启用后仍需凭证；
- 不允许任何"直通插件"的旁路；测试构造旁路调用并断言被拒。

### 5.4 P3 验收

`docs/MCP_INTEGRATION.md`；服务目录零泄漏测试（draft/rejected/suspended 不可见）；MCP 端到端鉴权/计量/审计；`zero_retention` 哨兵测试。

---

## 6. Phase 4 — 测试矩阵、健康探针与文档

### 6.1 自动化矩阵

| 维度 | 用例 |
|---|---|
| 权限/越权 | 跨组织、跨 `service_id`、只读令牌写、撤销即时性、插件禁用、`pxag_` 跨 agent/跨 capability |
| PAP | 租约闭环、租约过期回收、重复 ack、nonce 重放、push 兼容 |
| SSRF | DNS rebinding、metadata 地址、重定向、显式私网开关 |
| 账本 | 并发 reserve、幂等重放、价格快照、失败退款、双录平衡 |
| MCP | 端到端鉴权+计量+审计、旁路拒绝、`zero_retention` |

### 6.2 健康探针

- `GET /health/live`：进程存活，零敏感环境值；
- `GET /health/ready`：DB 可读、vault 状态（有/无 key，不回显）、账本开关（若启用）、节点连接状态的最小布尔；
- 两者加入 `PUBLIC_ROUTE_KEYS`（公开路由 9 → 11），AST 门禁自动覆盖；同步更新 §10.2 审计文档与 README。

### 6.3 文档与计数

- `README.md` + `README.cn.md` 同一 commit 更新（路由/测试/环境键计数）；
- `docs/PAP-PROTOCOL-V1.md` + `.zh-CN.md`、`docs/IDENTITY_AND_AUTHORIZATION.md`、`docs/BILLING_ARCHITECTURE.md`、`docs/MCP_INTEGRATION.md`；
- CI 计数串（自检/分组/pytest/wheel-less SKIP 组/编译文件数）按**实测**再钉，禁止凭估计改数；
- 中文交付报告：每项计数、退出码、新文件、未验证的真实外部集成清单。

---

## 7. 兼容性矩阵

| 对象 | 变更 | 兼容策略 |
|---|---|---|
| root / `pxa_` / `pxs_` | 不变 | 既有路由全部保留；PAP 路由继续接受 admin |
| PAP v1 信封 | 不变 | 拉取/租约只新增传输与路由，不改 9 字段/签名 |
| 控制台 compute 批准 | 变 | 同 commit 更新 `runtime.tsx`；重建提交产物（如存在）并核对 |
| 插件协议 | 不变 | MCP/服务调用只复用 `PluginGate` 与插件路由，不侵入插件内部 |
| 环境变量 | 新增 | 每个新键写入 `.env.example`；config 自检强制 |
| CI/README 计数 | 变 | 每阶段收尾实测后再钉；同 commit 更新 |
| `catalog_local_writes` | 不变 | 默认仅 loopback 写 |
| `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS` | 新增，默认 `0` | 本地部署迁移说明 |

### 7.1 新增环境变量（计划）

`POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS`、`POPOPX_COMPUTE_APPROVAL_KEY`、`POPOPX_LEDGER_ENABLED`、`POPOPX_MCP_ENABLED`。实现时若增减，以 `.env.example` 与 config 自检为准。

---

## 8. 阶段门禁（每个阶段收尾必须全部满足）

1. `../.venv/bin/python -m app.main --self-test` 退出码 0，计数与写下的数字一致；
2. `../.venv/bin/python -m pytest -q` 全绿；
3. wheel-less（无 `cryptography` 的解释器）自检通过，SKIP 组仍恰好 3 个且具名；
4. 编译门禁覆盖文件数不低于既有门槛；
5. `route_census()` 声明式路由数与公开路由数与文档一致；`assert_routes_are_gated` 启动通过；
6. 新增环境键全部出现在 `.env.example`；
7. 本阶段新增负向测试（越权/伪造/重放）至少各一条，且证明失败原因正确；
8. 未验证的外部集成在交付报告中具名列出。

---

## 9. 风险登记

| ID | 风险 | 概率 | 影响 | 缓解 |
|---|---|---|---|---|
| R1 | 控制台批准改造导致 UI 不可用 | 中 | 高 | 同 commit 改源码并构建；浏览器级验证 |
| R2 | 计数门禁漂移导致 CI 红 | 高 | 中 | 每阶段实测后再钉；本地先跑两档 |
| R3 | schema 迁移损坏既有库 | 低 | 高 | 迁移前备份 + fail-closed；临时库演练 |
| R4 | PAP 私网默认拒绝影响本地节点 | 中 | 中 | 迁移开关 + 发布说明置顶 |
| R5 | `pxag_` 中间件分支误放行 | 低 | 高 | 前缀严格隔离 + 跨路由负向测试 |
| R6 | 账本并发下 SQLite 锁争用 | 中 | 中 | `BEGIN IMMEDIATE` + 短事务 + 重试边界；压测记录 |
| R7 | MCP 被当成"新后门" | 中 | 高 | 强制走统一管线；旁路测试；默认关闭 |
| R8 | 单实例假设被误用于多实例 | 中 | 中 | 部署文档显式声明 |

---

## 10. 交付物清单

### P1
`gateway/security/agent_identity.py`、`gateway/app/pap/transport.py`、`gateway/app/compute/approvals.py`、`gateway/app/net_guard.py`、`gateway/app/database.py`（v8）、`gateway/app/main.py`（PAP 路由/中间件/新路由）、`gateway/app/pap/scheduler.py`（lease/ack/transport）、`gateway/app/compute/authorizer.py`、`gateway/app/vault.py`、`console/src/panels/runtime.tsx`、`gateway/tests/test_agent_identity.py`、`test_pap_pull.py`、`test_pap_ssrf.py`、`test_compute.py`（改写）、`docs/IDENTITY_AND_AUTHORIZATION.md`、`docs/PAP-PROTOCOL-V1*.md`、`.env.example`。

### P2
`gateway/app/ledger.py`、`gateway/app/database.py`（v9）、`gateway/app/main.py`（账本路由）、`gateway/tests/test_ledger.py`、`docs/BILLING_ARCHITECTURE.md`。

### P3
`gateway/app/services_catalog.py`（或复用 `marketplace/` 的只读投影）、`gateway/app/invoke.py`、`gateway/app/mcp_gateway.py`、`gateway/app/main.py`（路由）、`gateway/tests/test_services_invoke.py`、`test_mcp.py`、`docs/MCP_INTEGRATION.md`。

### Phase 4
`gateway/tests/*`（矩阵）、`gateway/app/main.py`（健康探针）、`README.md`/`README.cn.md`、全部文档刷新、CI 计数再钉、中文交付报告。

---

## 11. 执行顺序与当前状态

- [x] P0：基线复现、路由普查、`docs/SECURITY_AUDIT.md`、本计划
- [x] P1：身份/租约/SSRF/签名批准（2026-12-11；实测与偏差见 §3.10，遗留见 §3.11）
- [ ] P2：双录账本
- [ ] P3：统一服务面与 MCP
- [ ] Phase 4：矩阵、探针、文档、交付报告

> 每个阶段完成后先在本机 `self-test` + `pytest` 取证，再决定是否提交；提交/推送需单独授权，本计划不包含 push/Release。
