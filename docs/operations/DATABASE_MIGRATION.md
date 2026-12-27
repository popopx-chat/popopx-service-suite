# DATABASE MIGRATION — POPOPX Service Suite

- 数据库：单文件 SQLite（WAL，`isolation_level=None`，显式 `BEGIN IMMEDIATE`）。
- 当前 schema 版本：`SCHEMA_VERSION = 18`（`gateway/app/database.py`）。
- 原则：**升级自动、密封显式、回滚靠备份**。任何写操作前先有已验证备份。

## 1. Schema 版本

| user_version | 变更 | 迁移方式 |
|---|---|---|
| 1 | 初始回调/会话/计费表 | 全新文件直接 `executescript(_DDL)` |
| 2 | `callbacks` 重建（状态/处理器/去重列） | 重建表 + 数据搬迁，一步一个事务 |
| 3 | `catalog_services` 状态词汇扩展（`status_reason`） | 重建表（SQLite 不能原地改 CHECK） |
| 4 | `outbox.claimed_at_ms`（崩溃认领恢复） | `ALTER TABLE ... ADD COLUMN`，用 `PRAGMA table_info` 守卫 |
| 5 | `h5_auth_nonces`（H5 V2 一次性 nonce 消费） | `CREATE TABLE/INDEX IF NOT EXISTS`，无数据搬迁 |
| 6 | `runtime_config` + `runtime_config_audit`（加密运行配置密封存储与审计） | `CREATE TABLE/INDEX IF NOT EXISTS`，仅记书签，无数据搬迁 |
| 7 | PAP 调度表：`pap_agents`、`pap_tasks`、`pap_replays` + 索引 | 新表由 `executescript(_DDL)` 建好，本步只记书签 |
| 8 | `pap_agents` 增 `transport`/`org_id` 列；`pap_tasks` CHECK 扩宽 | `ALTER TABLE`（列守卫）+ 重建表搬迁，一步一个事务 |
| 9 | 店铺商务表（`store_*`：资料、商品、库存、报价、订单、支付配置、目录与 MCP 审计等，见 `_DDL`） | 全部为新表/索引/触发器，本步只记书签 |
| 10 | 四个 CHECK 词汇扩宽：商品种类、报价与订单履约、账本礼品卡种类 | 重建表搬迁（`foreign_keys=OFF` 在事务外，复制后 `foreign_key_check` 再 COMMIT） |
| 11 | 账本 `kind` 词汇扩宽：`usage_reserve`/`usage_capture`/`usage_release`/`usage_refund` | 条件重建 `ledger_transactions`（旧表 SQL 缺 `usage_reserve` 才触发），append-only 触发器随重建恢复，复制后 `foreign_key_check` |
| 12 | 商务套件表（`biz_*`：商户、卡片、同意、商务订单/预约/工作流/ERP 桥与审计等，见 `_DDL`） | 全部为新表/索引/触发器，本步只做 `foreign_key_check` 并记书签 |
| 13 | `biz_customer_consents.revoked_reason`（客户自助断开时在同意行上记录原因） | `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT ''`（`table_info` 守卫）；常量默认值不重写任何行 |
| 14 | 节点托管表（`biz_connect_contacts`、`biz_contact_bindings`、`notify_events`、`broadcast_campaigns`、`broadcast_deliveries`、`auto_reply_rules` 及索引） | 全部为新表/索引，`_DDL` 的 `CREATE IF NOT EXISTS` 即迁移；本步只做版本书签 |
| 15 | `store_payment_config` 单例重建：`provider` CHECK 扩宽加入 `direct_address`，新增 `direct_address`/`direct_network`/`direct_instructions` 与 `btcpay_store_id`/`btcpay_api_key_sealed`/`btcpay_xpub`/`btcpay_webhook_id`/`btcpay_public_url` | 按 `PRAGMA table_info` 动态列清单复制旧行，`foreign_keys=OFF` 在事务外、`BEGIN IMMEDIATE`，`foreign_key_check` 干净后写 `user_version=15` 并 COMMIT，最后恢复 `foreign_keys=ON` |
| 16 | 视频号内容表 `biz_video_items`（新表/索引）与 `broadcast_campaigns` 新增 `merchant_id`/`card_json`（双帧推送卡片）| `biz_video_items` 由 `_DDL` 的 `CREATE ... IF NOT EXISTS` 建好；`broadcast_campaigns` 两列用 `PRAGMA table_info` 守卫的 `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT ''` 补上；`foreign_key_check` 干净后写 `user_version=16` |
| 17 | `store_payment_config` 单例重建：`provider` CHECK 扩宽加入 `selfhosted_crypto`，新增 `gateway_base_url`/`gateway_api_key_sealed`/`gateway_webhook_secret_sealed`/`enabled_assets_json`/`gateway_status_json`/`gateway_checked_at_ms`/`gateway_sweep_json` 等网关列；新增 `store_crypto_channels`（逐订单币种通道，唯一 `external_id` 与 `(order_id, asset)`）与 `store_crypto_webhook_audit`（仅脱敏原因码）两张表及索引 | 新表由 `_DDL` 的 `CREATE ... IF NOT EXISTS` 建好；`store_payment_config` 按 `PRAGMA table_info` 动态列清单复制旧行，`foreign_keys=OFF` 在事务外、`BEGIN IMMEDIATE`，`foreign_key_check` 干净后写 `user_version=17` 并 COMMIT，最后恢复 `foreign_keys=ON`（重建表同时预置 v18 两列） |
| 18 | `store_payment_config` 新增 `gateway_wallets_json`（各币种收款钱包地址）与 `gateway_payout_secret_sealed`（Vault 封存的自动出款凭据） | `PRAGMA table_info` 守卫的增量 `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT ...`，无需重建表；`foreign_key_check` 干净后写 `user_version=18`；对已在 v17 的旧文件补列，幂等且保留既有行 |

每一步在**本步完成时**才写 `PRAGMA user_version=<本步版本>`，中途崩溃会从该步重入；
v4/v13/v16/v18 的列检测、v5–v7/v9/v12/v14 的 `IF NOT EXISTS`、v11 的词汇探测与 v15/v17 的列/CHECK
探测保证重启不会重复建对象/重复重建。
v4 步骤明确写 `PRAGMA user_version=4`（此前直接跳到 `SCHEMA_VERSION`，跨多级升级会跳步）；
v10/v11/v15/v17 的重建沿用 SQLite 官方表重建流程：外键执法在事务外关闭（事务内 PRAGMA 是 no-op），
重建只改 CHECK 词汇/补列，列值与账本哈希不变，哈希链在重建后原样通过 `verify_chain()`。

## 2. 启动时的自动迁移（代码行为）

`Database._ensure_bootstrapped()`：

1. 全新文件：执行 DDL，直接标记为当前版本（无备份需求）。
2. 已有文件且 `0 < user_version < SCHEMA_VERSION`：先调用
   `_backup_before_migration()` 生成
   `<db>.pre-migration-v<旧版本>-<UTC>.bak`，再逐步迁移。
3. 备份要求：SQLite backup API 在线复制 → `PRAGMA integrity_check` 必须为 `ok` →
   文件 `0600`（`O_CREAT|O_EXCL`）→ 任何失败删除半成品并**拒绝迁移**（fail-closed）。
4. 迁移本身在事务内；失败回滚并保留备份。

操作者不需要手工跑 schema 迁移，但**必须**在升级前确认磁盘空间足够放一份完整备份。

### 2.1 从 v1.2.0（schema 13）或更早版本升级到 v18

- `v1.2.0`（annotated tag `v1.2.0`，peeled `894d387`）的 `SCHEMA_VERSION` 是 **13**；升级到
  当前树要跨 **5 步**（v14…v18）。`v1.1.0`（tag 对象 `2b38c10`，peeled `e5c5395`）的
  `SCHEMA_VERSION` 是 **3**；升级到当前树要跨 **15 步**（v4…v18）。全部由新代码首启时自动
  完成，逐步提交、逐步写 `user_version`。
- 升级前**必须**热备：在旧版本仍在运行（最好已停写）时做一份 `integrity_check` 干净的在线
  备份（0600，与库目录分离，见 §2 第 2 条与 `BACKUP_AND_RESTORE.md`），并确认磁盘还能放下
  新代码自动生成的 `<db>.pre-migration-v<旧版本>-<UTC>.bak`（从 v1.2.0 升级为 `v13`，从
  v1.1.0 升级为 `v3`）。自动备份发生在迁移开始时，不能替代升级前的那一份运维备份。
- 升级后验收：`PRAGMA user_version` = 18、`PRAGMA integrity_check` = ok、
  `/health/ready` 回 `200 {"status":"ready","version":"1.2.1","schema_version":18}`。
  `/healthz` 的 `node_connected` 只反映本机 `127.0.0.1:5225` 节点：没有节点时为 `false`
  是预期降级，不参与迁移成败判定。
- **不支持数据库降级**：迁移单向，`v1.2.0` 或 `v1.1.0` 代码无法打开 v18 库；要回退只能恢复
  升级前备份（§4），不存在"把 schema 迁回去"的路径。

## 3. Vault 密封迁移（显式 CLI）

schema 迁移不会加密既有明文秘密。首次启用 vault 或轮换密钥时：

```bash
# 在网关代码目录，使用部署 venv，指向同一个 env 文件
cd gateway

# 1) 只读演练：报告将做什么，不写任何东西
POPOPX_ENV_FILE=/etc/popopx-service-suite/env \
  ../venv/bin/python -m app.main --migrate-secrets --migrate-dry-run

# 输出形如：
#   channels               identity_sec_b64url   sealed=0  rotated=0  already-sealed-or-empty=3  errors=0
#   ...
#   secrets (dry run, nothing written): 2 sealed, 0 rotated, 3 already sealed or empty, 0 errors

# 2) 真执行：自动创建 <db>.pre-vault-migration-<UTC>.bak 并打印备份路径
POPOPX_ENV_FILE=/etc/popopx-service-suite/env \
  ../venv/bin/python -m app.main --migrate-secrets
```

要点：

- 迁移前**停服务**（或至少停止写入）是最稳妥的；代码用"旧值相等才 UPDATE"的乐观锁
  避免覆盖在线写入，但备份是在线备份，不是一致性快照。
- `errors > 0` 时退出码为 1：说明有密文没有任何配置钥匙能打开。**不要**删改这些行，
  先找回对应的 `POPOPX_VAULT_KEYS_OLD`。
- 报告只含表/列名、计数与失败原因，不含秘密值。
- 退出码：0 = 成功（或演练）；1 = 有行打不开；3 = 配置缺失（如无 vault key）。

轮换顺序（安全）：

1. 生成新钥 → `POPOPX_VAULT_KEY=<新>`，旧钥移入 `POPOPX_VAULT_KEYS_OLD=<旧>`；
2. 重启（旧密文仍可读）→ dry-run → 真迁移（重封，计入 `rotated`）；
3. 确认 `errors=0` 且抽查业务正常 → 从 `VAULT_KEYS_OLD` 移除旧钥 → 再重启。

## 4. 回滚（恢复备份；不支持原地降级）

- schema 迁移失败：进程不会启动；把 `.pre-migration-v<N>-*.bak` 复制回数据库路径
  （先停服务、移走 `-wal`/`-shm`），再把 `user_version` 留给下一次启动重新迁移。
- **降级不是一条迁移路径**：代码只向前迁移，用 `v1.2.0` 或 `v1.1.0` 打开 v18 库不受支持。
  所谓"降级"只能是恢复升级前备份（等价于回到旧 schema 的数据快照），恢复后若要再升级，仍走
  §2 的自动迁移并重新做备份。
- vault 迁移失败/不理想：恢复 `.pre-vault-migration-*.bak`，并保持原 env（旧钥仍在
  ring 中，密文可读）。
- 回滚后必须验证：`PRAGMA integrity_check` = ok、`PRAGMA user_version` 符合预期、
  `/healthz` 200、`--self-test` 的 `app.database` 组通过。

## 5. 验证命令

```bash
DB=/var/lib/popopx-service-suite/gateway.db
sqlite3 "$DB" 'PRAGMA user_version;'                 # 18
sqlite3 "$DB" 'PRAGMA integrity_check;'              # ok
sqlite3 "$DB" 'PRAGMA table_info(outbox);' | grep -c claimed_at_ms   # 1
sqlite3 "$DB" "SELECT count(*) FROM sqlite_master WHERE name='h5_auth_nonces';"  # 1
sqlite3 "$DB" "SELECT count(*) FROM sqlite_master WHERE name IN ('suite_entitlements','suite_usage_events','suite_channel_sessions');"  # 3（v11 起）
sqlite3 "$DB" "SELECT sql FROM sqlite_master WHERE name='ledger_transactions';" | grep -c usage_reserve  # 1
sqlite3 "$DB" "SELECT count(*) FROM sqlite_master WHERE name='biz_customer_consents';"  # 1（v12 起）
sqlite3 "$DB" 'PRAGMA table_info(biz_customer_consents);' | grep -c revoked_reason  # 1（v13 起）
sqlite3 "$DB" "SELECT count(*) FROM sqlite_master WHERE name IN ('notify_events','broadcast_campaigns','broadcast_deliveries','auto_reply_rules');"  # 4（v14 起）
sqlite3 "$DB" 'PRAGMA table_info(store_payment_config);' | grep -cE 'direct_address|btcpay_api_key_sealed'  # 2（v15 起）
sqlite3 "$DB" "SELECT count(*) FROM sqlite_master WHERE name='biz_video_items';"  # 1（v16 起）
sqlite3 "$DB" 'PRAGMA table_info(broadcast_campaigns);' | grep -cE 'merchant_id|card_json'  # 2（v16 起）
sqlite3 "$DB" "SELECT count(*) FROM sqlite_master WHERE name IN ('store_crypto_channels','store_crypto_webhook_audit');"  # 2（v17 起）
sqlite3 "$DB" 'PRAGMA table_info(store_payment_config);' | grep -cE 'gateway_wallets_json|gateway_payout_secret_sealed'  # 2（v18 起）
sqlite3 "$DB" 'PRAGMA journal_mode;'                 # wal
```

自检的 `app.database` 组（129 项）覆盖：v2/v3 升级写一个预迁移备份、备份存在且
`integrity_check` ok、备份 `0600`、v4 列存在、v5 表与索引存在、重复 nonce 主键拒绝、
外键/检查约束行为。pytest 侧
`test_security_hardening.py` 另有 `backup_to` 的权限/覆盖拒绝断言。

## 6. 禁止事项

- 不要对生产库执行未备份的 `ALTER`/`DELETE`，也不要手改 `user_version` 跳过步骤。
- 不要把 vault 迁移与 schema 升级合并成"一步到位"的脚本；两者失败模式不同，备份
  命名也不同，混在一起会让回滚目标不明确。
- 不要在未确认客户端兼容性的情况下更改 `vault2:` 线格式或信封格式——属于协议破坏性
  变更，需人工确认。
