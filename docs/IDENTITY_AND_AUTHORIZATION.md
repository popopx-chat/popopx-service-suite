<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# 身份、授权与信任边界

- 版本：P1 交付（schema v8），2026-12-11，基线 `main@37b79e2` + 本轮工作树。
- 读者：网关运维、PAP 对端实现者、审计人员。
- 证据边界：本文每条规则都能指到代码模块与自检/pytest 断言；凡未在真实外部系统
  上联调过的，均按"未验证"标注（见 §8）。

本文回答三个问题：**谁在调用网关、凭据怎么分级、网关自己能看到什么**。PAP 的线
格式见 [`PAP-PROTOCOL-V1.zh-CN.md`](PAP-PROTOCOL-V1.zh-CN.md)，此处不重复。

---

## 1. 五类凭据总览

| 凭据 | 形态 | 存储 | 范围 | 签发/吊销 | 审计 |
|---|---|---|---|---|---|
| **Root** `POPOPX_ADMIN_TOKEN` | 运维自定字符串（≥24 字符，非模板值） | **不落库**，只在 env 文件 | 全部管理面；`/api/v1/admin/*` 与凭据管理仅它可用 | 运维改 env | 各管理路由自带审计 |
| **`pxa_`** 作用域管理令牌 | `pxa_` + 43 字符 | 仅 SHA-256 + 前缀 | `core:<resource>:ro\|rw`、`plugin:<id>:ro\|rw`、`*`；`core:admin` **不可授予** | Root 铸造/吊销（4 条路由） | `admin_token_audit`（有界） |
| **`pxs_`** 服务账户令牌 | `pxs_` + 43 字符 | 仅 SHA-256 + 16 字符前缀 | 六项闭集：`catalog:read/write`、`plugin:invoke`、`channel:publish`、`booking:manage`、`metering:read` | Root 铸造/吊销；`plugin:invoke` 必须附 `allowed_plugins` | `service_token_audit`（有界） |
| **`pxag_`** PAP 代理凭据 | `pxag_` + 43 字符 | 仅 SHA-256 + 16 字符前缀 | 六项闭集，按路由精确匹配（§2） | Root 铸造/吊销（`/api/v1/pap/agent-credentials*`） | `agent_credential_audit`（上限 5000 行） |
| **`pxca1.`** 计算批准令牌 | `pxca1.<payload>.<hmac>` | 只存 `compute_approvals` 的 `jti` 行 | **一次分配请求**：绑定 `task_id`+`capability`+`workspace_id`+`node_id`+`org_id`+过期 | 管理面铸造；任何失败都不接受布尔"批准" | `compute_approvals` 状态机 |

四条通用规则：

1. **明文只出现一次。** 三类派生令牌（`pxa_`/`pxs_`/`pxag_`）的明文只在铸造响应
   里返回；数据库里只有哈希，拿 `gateway.db` 副本不能重放。
2. **拒绝是可见的。** 已识别的 `pxs_`/`pxag_` 拒绝会写审计；未知 `pxag_` 不写
   审计行（否则猜 token 就能把审计表填满）。
3. **前缀先分流，再查表。** `pxag_` 只在 `/api/v1/pap/` 路径上被识别；放在其他
   路径一律按未知令牌 401，不进入任何其他凭据层。
4. **吊销即时。** 三层令牌的吊销/过期都在**每次请求**查库判定，不依赖缓存。

`pxca1.` 不是身份，是"一次性能力授权"：MAC 密钥由
`POPOPX_COMPUTE_APPROVAL_KEY` 经域分隔 SHA-256 派生；未设置时回退到 root token
（同一网关的多 worker 与重启后未消费的批准仍一致）。令牌解析成功还不够——`jti`
行必须在**创建分配的同事务**里从 `pending` 翻成 `consumed`。

---

## 2. `pxag_`：PAP 代理身份

### 2.1 绑定

一张 `pxag_` 凭据在铸造时绑定：

- **一个 `agent_id`**（必须是已注册的 `pap_agents` 行）；
- 可选 `org_id`，必须与代理自身的组织一致；
- 一个非空的 `pap:*` 作用域子集（闭集，见 §2.2）。

凭据与代理、组织、任务的三处绑定在**处理器内**强制，而不是只靠中间件：

| 动作 | 绑定检查 | 失败码 |
|---|---|---|
| `register` | 凭据只能注册/更新**自己**的 `agent_id` | `agent_credential_mismatch` 403 |
| `dispatch` | 信封签名钥必须属于凭据的 `agent_id`，不能只是同产品 | `agent_credential_mismatch` 403 |
| `callback` | 任务的目标代理必须就是凭据的 `agent_id` | `agent_credential_mismatch` 403 |
| `heartbeat`/`lease`/`ack` | 请求体里的 `agent_id` 只能是凭据自己的；缺省即自己 | `agent_credential_mismatch` 403 |

代理状态同样在动作路径上判定：`pap_agents.status != 'active'` → `agent_disabled`
409；注册时引用的组织不存在 → `org_unknown`，组织非 `active` → `org_suspended`
409。

### 2.2 作用域与路由是同一张表

| 路由 | 方法 | 作用域 |
|---|---|---|
| `/api/v1/pap/register` | POST | `pap:register` |
| `/api/v1/pap/heartbeat` | POST | `pap:heartbeat` |
| `/api/v1/pap/dispatch` | POST | `pap:dispatch` |
| `/api/v1/pap/callback` | POST | `pap:callback` |
| `/api/v1/pap/lease` | POST | `pap:lease` |
| `/api/v1/pap/tasks/{task_id}/ack` | POST | `pap:lease` |
| `/api/v1/pap/tasks/{task_id}` | GET | `pap:status` |

`pap:lease` 同时覆盖领取与确认：能取走任务的客户端就是报告任务完成的同一个客户端。
`ROUTE_SCOPES` 之外的一切 PAP 路由（包括代理列表、建任务、凭据管理本身）对
`pxag_` 一律 `admin_only_route` 403——**未映射 = 拒绝**，不是"默认放行"。管理令牌
（root/`pxa_`）走原有路径，行为不变。

### 2.3 生命周期

- 铸造：Root 调 `POST /api/v1/pap/agent-credentials`，响应里带一次明文；代理可
  在同一响应中得到自己的 `credential_id`（用于排障，不可用于认证）。
- 使用：`last_used_ms` 每 60 秒最多刷新一次，避免每请求写库。
- 吊销：`POST /api/v1/pap/agent-credentials/{credential_id}/revoke`，下一次请求
  即 401 并写审计。`status` 只有 `active`/`revoked` 两态——**本版没有到期时间列**，
  生命周期由吊销管理（与 plan 的 `expires_at_ms` 设想不同，见 §7 偏差）。
- 轮换：先铸新凭据、切换客户端、再吊销旧凭据；旧凭据不共享明文，不能"改"。

---

## 3. 请求如何被判定

按 `app/main.py` 的中间件顺序：

1. **Host/Origin 中间件**：Host 白名单，携带 Origin 必须同源，`null` 拒绝。
2. **公开路由白名单**：`PUBLIC_ROUTE_KEYS` 中的路径完全跳过凭据判定（9 条，AST
   门禁保证每条声明式路由都登记）。
3. **`/api/v1/pap/` + `pxag_`** → 代理层：查哈希、判 `status`、查 `ROUTE_SCOPES`；
   拒绝原因写 `agent_credential_audit`。
4. **`pxs_`** → 服务账户层：闭集作用域 + 插件白名单 + 审计。
5. **其余** → 管理面：root 常量时间比较，或 `pxa_` 作用域判定；`_WEAK_TOKENS`
   与 <24 字符在任何环境都拒绝启动。

处理器内部再做业务绑定判定（§2.1）。这意味着即使中间件被未来改动绕过一层，绑定
检查仍在动作路径上，且测试对每一层各有独立负例。

---

## 4. 网关持有什么：频道密钥的信任边界

网关**不是**零知识于运行它的机器。`gateway/app/vault.py` 的模块注释写得很直白：
它持有

- `eco_sessions.secret_hex` —— 每个联系人会话的 pairwise 秘密；
- `channels.identity_sec_b64url` —— 频道 Ed25519 身份的**私钥**；
- `channel_epochs.key_b64url` —— 每个频道每一代（epoch）的对称密钥；
- `workflow_subscriptions.secret`、`dav_endpoints.password`、
  `slack_discord_workspaces.{webhook_url,secret}`。

这些列在 SQLite 里是 `vault2:`（或旧 `vault1:`）密文，前提是配置了
`POPOPX_VAULT_KEY`；进程使用它们时在内存里是明文。
`Gateway.channel_material()` 明确写着"只在本进程内返回，不是响应形状，没有任何
路由暴露它"——但它确实会把身份私钥与当前 epoch 密钥交给同进程的 presets。

因此：

- **"盲中继"** 指 SMP relay 只转发封好的信封、不掌握明文；它不等于"网关也看不见"。
  频道消息对**订阅者**是端到端加密的；对**铸造该频道的网关**不是。
- epoch 1 的密钥在公开 URI 的 fragment 里（订阅者第一次拿到密钥的唯一合法通道）；
  轮换用 epoch 1 密钥封一条 `ku` 交付当前 epoch。任何拿到 URI 的人都能解开 epoch 1
  的消息，这是协议设计，不是网关能补的洞。
- `zero-knowledge` 一词在本仓库只用于"零订阅者记录 / 中继不可读"的**订阅模型**，
  不能对外表述为"网关对内容零知识"。

---

## 5. PAP 不是端到端加密

PAP 信封是**签名的明文 JSON**：Ed25519 证明"是谁发的、发给哪个能力"，不隐藏
"发了什么"。本网关就是中枢（Hub），Hub 侧可见载荷的全部内容，也会把任务行
（`result_json` 等）写进自己的 SQLite。签名与规范化解决真实性/重放/有界寿命，
不解决机密性。

### 5.1 允许进入载荷的字段

- `task_id` 与 `target_capability`（信封层已有）；
- **对象引用**：频道 id、联系人/成员的不透明 id、内容对象 id、节点/工作区 id；
- **掩码或截断后的参数**：脱敏后的关键词、计数、大小、模型名、token 上限；
- **状态与错误码**：结果状态、稳定的错误码、耗时/用量计数。

### 5.2 反例（一经发现即按缺陷处理）

- ❌ 聊天正文、消息附件原文、语音转写全文；
- ❌ 用户私钥、种子、pairwise 会话 secret、频道 epoch 密钥；
- ❌ 任何凭据：root/`pxa_`/`pxs_`/`pxag_`/`pxca1.`、DAV 口令、webhook secret；
- ❌ 未脱敏的联系人档案（姓名+号码+地址的组合）、医疗/金融原文；
- ❌ 接收方执行任务**不需要**的一切个人数据——"可能有用"不是理由。

### 5.3 强制程度（如实说明）

代码在**结构**上强制：必须是 JSON 对象、只允许 JSON 值（浮点拒绝）、嵌套 ≤12、
规范化 ≤65536 字节，HTTP 层 1 MiB 闸。代码**不**按字段名语义扫描"聊天正文"或
"私钥"——那既不可判定也容易漏。载荷最小化是**发送方（产品侧）的责任**，由协议
评审与本文的反例清单约束。Hub 会按原样看到并存储你发来的载荷。

---

## 6. 密钥与配置的防呆

- **弱 vault 密钥**：`vault.weak_key_reason()` 以"短单元重复"为客观规则（全同
  字节、`00…00`、`password` 重复等，周期 ≤16 字节）。`POPOPX_ENV=production`
  下启动直接拒绝；开发模式只追加警告。`POPOPX_VAULT_KEYS_OLD` 不检查——旧钥只读，
  拒绝会让轮换中途的密文永远打不开。
- **弱 root token**：模板值（`change-me`、`secret`、`password`…）或 <24 字符在
  **任何环境**都拒绝启动。
- **vault 轮换**：新写用 `POPOPX_VAULT_KEY`，旧密文经 `POPOPX_VAULT_KEYS_OLD`
  仍可读；`--migrate-secrets` 重封后按 key id 报告零残留，再移除旧钥。
- **vault 关闭**：开发默认允许（明文列），`production` 拒绝无 vault 启动。

## 7. 与计划（`UPGRADE_MASTER_PLAN.md` §3）的偏差

| 计划 | 实际 | 原因 |
|---|---|---|
| 新建 `agent_identities` 表 | 扩列既有 `pap_agents`（v8 增 `transport`/`org_id`/`display_name`/`status`） | 计划允许"不复制事实"分支；避免两张表描述同一代理 |
| 凭据路由在 `/api/v1/admin/agent-credentials` | 在 `/api/v1/pap/agent-credentials*`，root-only | 与 PAP 路由同前缀便于审计；`pxag_` 的"未映射即拒绝"保证代理碰不到 |
| `expires_at_ms` 列 | 无到期列，只有 `active`/`revoked` | 未实现；见 §8 风险 |
| `agent_grants` 委派表 | 表已建（v8 DDL），**无读写路径** | 占位，不可当作已生效机制 |
| `net_guard.py` 抽取 | 无此文件；`app/pap/transport.py` 直接复用 `app/connectors.request_pinned` | 少一层搬动，行为与既有 SSRF 测试同源；计划目标是"复用强实现"，已达成 |
| `agent_identity` 自检 ≥60 项 | 27 项自检 + 12 项 pytest | 以实测计；覆盖前缀隔离、哈希存储、吊销、跨代理、作用域、审计脱敏 |

## 8. 未验证 / 已知缺口

- **未做真实外部联调**：没有对真实 relay、真实 Mac Node、真实多组织部署跑过；
  本文的"组织"行为只在 Host 测试里用预置行验证。
- **组织没有管理路由**：`organizations` 表只有注册时的读取校验；建立/暂停组织
  目前需要受控的数据库操作。单组织、`org_id` 留空的部署不受影响。
- **凭据不过期**：只有吊销，没有 `expires_at`；长期未用的 `pxag_` 不会自动失效。
- **载荷语义**：§5.2 的反例清单没有代码级扫描器，靠发送方与评审。
- **网关可见性**：§4/§5 的边界是设计事实，不是可配置项；部署方若要求"网关也
  不可见"，需要不同的协议（PAP 加密载荷或端到端频道），本仓库不提供。
