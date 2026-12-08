# DATA LIFECYCLE — POPOPX Service Suite

- 范围：网关自身 SQLite 中的数据分类、保留/删除机制、可执行操作与运维责任。
- 事实来源：`gateway/app/database.py` 的 DDL、`gateway/app/data_lifecycle/`、
  `gateway/app/vault.py` 的 `MIGRATION_TARGETS`、各插件的清洗代码。
- 本文只描述代码实际做到的事；没有做到的（例如"自动清除所有业务表"）明确列为运维责任。

## 1. 数据清单（按表）

| 类别 | 表 | 内容 | 保护/保留 |
|---|---|---|---|
| 身份与联系人 | `contacts` | pairwise_uid、显示名、首/末见时间、blocked | 明文；无自动过期（运维决定） |
| 会话秘密 | `eco_sessions.secret_hex` | pairwise 会话密钥 | vault 密封 |
| 渠道 | `channels.identity_sec_b64url`、`channel_epochs.key_b64url`、`channel_members` | 渠道身份/epoch key/成员 | 前两者 vault 密封；成员关系明文 |
| 计费 | `billing_account`、`billing_ledger`、`vouchers` | 余额、台账、凭证 | 明文；台账按财务要求长期保留 |
| 消息与回调 | `callbacks`、`menus`、`cards`、`card_actions`、`outbox` | 入站 payload、卡片与投递内容 | 明文；`outbox` 发送后可清理（见 §5） |
| 工作流 | `workflow_subscriptions.secret`、`workflow_deliveries`、`workflow_tokens`、`workflow_approvals`、`workflow_triggers` | 订阅秘密、投递与触发记录 | 秘密 vault 密封；其余明文 |
| 插件 | `dav_endpoints.password`、`slack_discord_workspaces.webhook_url/secret`、`ai_messages`、`polls`、`alerts`、`web3_*` | 插件配置、AI 对话、投票、告警、链上观察 | 秘密 vault 密封；其余明文 |
| 令牌与审计 | `admin_tokens`、`admin_token_audit`、`service_tokens`、`service_token_audit`、`connector_audit`、`invite_link_audit` | 令牌哈希/前缀、审计行 | 明文；审计设计为最小化（无 PII、只记 path/target/outcome） |
| 隐私生命周期 | `data_lifecycle_policies`、`data_lifecycle_tasks`、`data_lifecycle_ephemeral`、`data_lifecycle_audit` | 策略、任务状态、临时元数据、审计 | `zero_retention` 的明文只在内存；见 §2–§4 |
| 算力 | `compute_nodes`、`compute_allocations`、`compute_audit` | 节点与分配记录 | 明文；默认拒绝授权链 |
| 商业连接器 | `payment_*`、`commerce_*`、`docs_*`、`usage_meter` | 支付/订单/文档同步/计量 | 不含卡号；事件按业务保留 |

vault 密封列是闭集（`MIGRATION_TARGETS`，7 个表/列对）；不在其中的列**不会**被
`--migrate-secrets` 处理。

## 2. 三种保留模式（`data_lifecycle/policy.py`）

| 模式 | 行为 | TTL |
|---|---|---|
| `zero_retention` | payload 只进 `ZeroRetentionBroker` 的**内存**暂存；不写正文到 DB；工具用完即弃 | 不适用 |
| `ephemeral` | 允许受限临时区 `TempArea`（目录 0700、文件 0600、名字无路径分隔符），元数据行带 `expires_at_ms` | 默认 3600 s；下限 60 s、上限 30 天 |
| `user_owned` | 数据留在用户自己的工作区，网关只记元数据 | 不适用 |

内置策略的 `policy_id` 等于模式名；可用 `PUT /api/v1/data-lifecycle/policies/{policy_id}`
覆盖 TTL 等参数，`GET` 只看不写。

## 3. 删除操作（API）

`POST /api/v1/data-lifecycle/erase`（admin token），body 三选一：

```json
{"scope": "task", "task_id": "task-123"}
{"scope": "workspace", "workspace_id": "ws-9"}
{"scope": "expired"}
```

- `task`：清内存缓冲（`ZeroRetentionBroker.discard`）、删 `data_lifecycle_ephemeral` 与
  `data_lifecycle_tasks` 行、经 `TempArea.remove` 删附件（拒绝解析到根目录之外的路径）。
- `workspace`：清该工作区全部内存缓冲与生命周期行/附件。
- `expired`：`sweep_expired`，删除所有 `expires_at_ms <= now` 的行与附件。
- 幂等：重复删除返回 0，不报错（断线重试安全）。
- 每次操作写 `data_lifecycle_audit`（action/mode/task_id/principal/status，字段有长度上限，
  不存 payload）。

已验证：`app.data_lifecycle.policy`（20 项）、`cleanup`（14 项）、`audit`（14 项）自检，
以及 pytest `test_data_lifecycle.py`。

## 4. 插件侧清洗

- `presets.utility_service`：入站文本先本地清洗（电话/卡号等）再落库；`redact_inbound`
  在 INSERT 之前执行，回复走 `deliver_ephemeral`。
- `connectors.docs_adapter`：出站前 `strip_pii`（强制），深/宽皆有上限；host 必须命中
  精确白名单。
- `presets.official_channel`：`subscriber_recorded=False` 路径不落订阅者行；epoch-1
  迟到订阅只拿到 `ku`。
- AI 插件：请求体仅四键、无工具调用；对话行存 `ai_messages`（明文），是否保留由插件
  开关与运维策略决定。

## 5. 运维责任（代码没有替你做的事）

1. **非生命周期表的保留策略**：`contacts`、`callbacks`、`outbox`、`alerts`、
   `ai_messages` 等没有内建 TTL。需要按业务/合规决定保留期；任何批量删除前必须
   先做已验证备份（见 BACKUP_AND_RESTORE.md），并在维护窗口执行。
2. **outbox 清理**：`sent`/`abandoned` 行可定期归档删除；不要删 `queued`/`in_flight`
   （会让待发消息永久消失）。
3. **备份中的个人数据**：备份与主库同等敏感；保留期与访问控制同主库。
4. **DSAR/删除请求**：按 §3 的 `erase` 处理生命周期数据；其他表目前没有一键删除接口，
   需要 DBA 级操作并记录审计——这是本轮的已知缺口（`deferred`，列入最终报告剩余风险）。

## 6. 边界与诚实声明

- 本项目没有做 GDPR/PIPL 合规认证；本文只描述技术机制。
- `zero_retention` 保证的是"网关不把正文写入 SQLite 或临时文件"；操作系统 swap、
  核心转储与管理员调试不属于该保证范围（部署侧可关闭 core dump）。
- 密钥（vault key）丢失 = 密封列不可恢复；删除 vault key 不是"删除数据"，是"永久丢失数据"。
