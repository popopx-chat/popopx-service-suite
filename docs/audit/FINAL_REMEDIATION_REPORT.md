# FINAL REMEDIATION REPORT — POPOPX Service Suite

> **历史记录（第一轮）**：本报告的数字与结论固定在第二轮回溯之前。第二轮 RC 复核把
> 工作树推进到 self-test **3516/40**、wheel-less **3307/37**、pytest **158**，并新增
> H5 V2、CSP、依赖清理等改动；当前状态以 `RELEASE_CANDIDATE_REPORT.md` 为准。

- 审计与修复日期：2026-12-07
- 基线：`main@e5c5395`（self-test 3460/40，wheel-less 3271/37，pytest 125）
- 当前工作树（**未提交、未打 tag**）：self-test **3490/40**、wheel-less **3281/37**、pytest **148 passed**
- 约束遵守：全程未接触生产密钥/生产数据库/真实外部账号；未调用真实支付接口；未做任何不可逆迁移
  （vault 迁移仅在临时库上验证 dry-run 与真执行）；未提交 Git。
- 配套文档：`docs/audit/BASELINE.md`（原始状态）、`SECURITY_FINDINGS.md`（逐条发现与证据）、
  `REMEDIATION_TRACKER.md`（状态表）、`docs/security/`、`docs/privacy/`、`docs/operations/`、
  `docs/engineering/`。

---

## 1. 项目原始安全状态

基线 `e5c5395` 是一个单进程 FastAPI 网关（约 59 张 SQLite 表、168 条路由、9 个插件、
H5 页面 + 自托管管理控制台），功能面（计费、连接器、市场、预设、算力授权）已完成，
但安全面存在系统性缺口。原始状态的关键事实（详见 BASELINE）：

- **秘密可明文落库**：`POPOPX_VAULT_KEY` 缺省时应用照常启动，7 组敏感列以明文写入。
- **无密钥版本管理**：单一静态密钥，无 key id、无轮换路径、无迁移工具。
- **代理信任全开放**：`forwarded_allow_ips="*"`，任何来源的 `X-Forwarded-*` 都被采信；
  无 Host/Origin 校验，存在 DNS rebinding / CSRF 形状。
- **认证边界未审计**：root / scoped / service 三层令牌体系已存在但未经安全复核。
- **密码学细节缺陷**：信封不绑定 epoch；卡片 seal 的 preimage 未转义分隔符且无时间窗；
  跨语言 fixture 缺字段时静默跳过比较。
- **无生产启动检查**：DEBUG、弱 token、`*` 代理等危险配置在生产环境不会被拒绝。
- **资源边界缺失**：请求体无上限；outbox `in_flight` 孤儿行永不回收。
- **运维文档缺失**：迁移、备份恢复、部署安全、生产检查清单均不存在。
- **依赖告警**：pip-audit 实测 4 个包共 15 条已知告警（见 §15）。

## 2. 发现的问题总数

**29 项**（P0 12 / P1 9 / P2 8）。每条发现的对象、证据与修复叙事见 `SECURITY_FINDINGS.md`。

## 3. P0/P1/P2 各自数量与最终状态

| 级别 | 总数 | fixed | partial | accepted | deferred | needs-decision |
|---|---|---|---|---|---|---|
| P0 | 12 | 11 | 0 | 1 | 0 | 0 |
| P1 | 9 | 4 | 0 | 2 | 2 | 1 |
| P2 | 8 | 4 | 1 | 1 | 1 | 1 |
| **合计** | **29** | **19** | **1** | **4** | **3** | **2** |

另有两个"已修项内的未决子项"：卡片 seal 是否启用（P0-05-02 子项）与 H5 一次性 nonce
（P0-05-03 子项），均需人工确认（见 §6 与 `REMEDIATION_TRACKER.md` 文末）。

## 4. 已修复数量

**19 项 fixed + 1 项 partial**（P2-08-01：三枚安全响应头已对全部响应落地，完整 CSP 需
nonce/hash 改造，转为 deferred）。

其中两项是"审计后确认无缺陷、补测试固化"：P0-04-01（管理面三层判定）与
P0-06-01（计费并发/幂等/钳制），并非虚构修复。主要修复：

- `app/security_checks.py` + `config.py`：生产启动聚合检查，一次列出全部致命项并拒绝启动；
- `app/vault.py`：`vault2:<keyid>:<blob>`、active+old key ring、`vault1:` 兼容读、
  `--migrate-secrets --migrate-dry-run`、备份→乐观锁写回→fail-closed；
- `app/http_security.py`：Host 白名单、Origin 同源校验（`null` 拒绝）、安全头；
- uvicorn 代理信任仅在显式配置时启用；
- `body_limits.py` + 各插件上限：1 MiB JSON / 512 KiB webhook / 8–64 KiB 插件；
- `database.py`：预迁移备份（integrity→0600→失败拒绝）、schema v4、outbox 崩溃恢复；
- `crypto_service.py`：epoch 绑定、seal 转义+新鲜度窗、`fixture_incomplete` 具名拒绝；
- 全新 `gateway/tests/test_security_hardening.py`（23 项）。

## 5. 未修复数量

**29 − 19 = 10 项未修复**，构成：1 partial + 4 accepted + 3 deferred + 2 needs-decision。

- **accepted（4，已评估并明确接受残余风险）**：
  - P0-05-03 H5 链接 ±300s 重放：300s 双向窗 + `compare_digest` + no-referrer + 反代限流清单；
    协议级 nonce 属客户端破坏性升级，列入待确认。
  - P1-02-01 商务 webhook 无时间窗：事件 ID 主键幂等 + 单向状态机兜底。
  - P1-03-02 DAV 明文 Basic 凭据：`allow_private` 为管理员显式 opt-in，文档限定受信网段。
  - P2-03-01 错误体统一：`GatewayError` 全局 handler 已统一，逐插件边界抽查未发现泄漏。
- **deferred（3）/ needs-decision（2）**：见 §6。

## 6. 暂缓处理数量及原因

| 项 | 状态 | 原因 |
|---|---|---|
| P1-09-02 网关层限流 | deferred | 单进程内存限流语义弱；职责归属反代（nginx `limit_req` 配置与验证步骤已写入 PRODUCTION_SECURITY_CHECKLIST §2），仓库内无外部反代无法验证 |
| P1-05-01 AI 响应字节上限 | deferred | httpx 需改流式会重做全部测试替身；AI 端点属管理员信任边界，风险可接受 |
| P2-02-01 请求 ID/结构化日志 | deferred | 现状为分级日志 + 审计表（刻意最小化 PII）；改造属可观测性工程，超出安全修复范围 |
| P1-01-01 插件沙箱 | needs-decision | 进程/容器隔离是架构变更，须人工拍板 |
| P2-06-01 依赖升级矩阵 | needs-decision | 实测 15 条告警的修复版本跨越 fastapi/starlette 代际（cryptography≥46、starlette 1.x、anyio 4.14.2、python-dotenv 1.2.2），需独立分支全量回归后再合并 |

**等待人工确认（4 项，未实施）**：① 卡片 seal 是否启用（签名密钥来源 + 隐私影响评估）；
② H5 一次性 nonce（需 iOS `PopopxH5Launcher` 联动，协议破坏性升级）；
③ 插件进程/容器隔离；④ 依赖升级矩阵。

## 7. 修改文件清单

**修改（20 个已跟踪文件）**：

| 文件 | +/− | 内容 |
|---|---|---|
| `gateway/app/vault.py` | +246/−64 | vault2 格式、key ring、轮换 CLI、AEAD 导入顺序修复 |
| `gateway/app/config.py` | +301/−2 | 生产校验、node/RPC 规则、代理解析、allowed hosts、组可读警告 |
| `gateway/app/main.py` | +133/−18 | 限流读取接线、413/400、中间件、启动检查、outbox 恢复、CLI |
| `gateway/app/database.py` | +115/−1 | 预迁移备份、backup_to、schema v4、分步 user_version |
| `gateway/app/crypto_service.py` | +113/−6 | epoch 绑定、seal 转义/新鲜度、fixture_incomplete |
| `gateway/app/plugins/*.py`（8 个） | +53/−13 | `await request.body()` → `read_bounded`，各自错误形状不变 |
| `gateway/presets/official_channel/__init__.py` | +5/−2 | 传当前 epoch |
| `gateway/tests/test_presets.py` | +1/−0 | epoch 参数适配 |
| `.env.example` | +36/−7 | 5 个新键，活动键 64→69 |
| `.github/workflows/ci.yml` | +12/−12 | 三条计数门禁重钉（3490/3281/148） |
| `README.md` / `README.cn.md` | +26/−26 各 | 计数、69 键、8 处 stale 引用重测重指 |
| `CHANGELOG.md` | +30/−0 | Unreleased 安全段 |

**新增代码（4 个）**：`gateway/app/body_limits.py`（70 行）、`gateway/app/http_security.py`
（180 行）、`gateway/app/security_checks.py`（136 行）、`gateway/tests/test_security_hardening.py`
（459 行）。

**新增文档（12 个，另有本报告）**：`docs/audit/BASELINE.md`、`SECURITY_FINDINGS.md`、
`REMEDIATION_TRACKER.md`、`FINAL_REMEDIATION_REPORT.md`；`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`、
`CRYPTOGRAPHY_REVIEW.md`、`THREAT_MODEL.md`；`docs/privacy/DATA_LIFECYCLE.md`；
`docs/operations/DATABASE_MIGRATION.md`、`BACKUP_AND_RESTORE.md`、`DEPLOYMENT_SECURITY.md`；
`docs/engineering/TEST_STRATEGY.md`、`CHANGELOG.md`。

## 8. 新增测试清单

- **`gateway/tests/test_security_hardening.py`（23 项）**：
  - `read_bounded` 三条边界（声明超限 / 坏 Content-Length / 无 Content-Length 流式累计）；
  - `production_findings`（干净配置静默、缺 vault、明文 http、组可写 DB、开发静默、聚合两条错误）；
  - `load_config`（远端 `ws://` 拒绝、生产 wss 无 opt-in 拒绝、开发降级警告、旧钥无 active 钥拒绝）；
  - Host 白名单（正确 host 200 / 外来 host 400 / 错端口 400）；
  - Origin（同源 200 / 跨域 403 / `null` 403 / 无 Origin 200）；
  - 401 拒绝响应也带三枚安全头；
  - 1 MiB+ JSON → 413 `body_too_large`；600 KiB payment webhook → 413；
  - `backup_to`（integrity、0600、拒绝覆盖）；新库不产生预迁移 `.bak`；
  - outbox 崩溃恢复四态（stale=1 / fresh=now / orphan=NULL / exhausted=8）；
  - CLI `--migrate-secrets --migrate-dry-run` 不写库不产备份；真执行产 `.bak` 且行变 `vault2:`。
- **自检组内新增（wheeled 3460→3490，+30；wheel-less 3271→3281，+10）**：
  `app.vault`（key id、vault1 兼容、ring、未知钥拒绝、dry-run、移除旧钥 fail-closed）、
  `app.crypto_service`（seal 转义负向、新鲜度、epoch 范围/绑定、fixture 完整性）、
  `app.database`（预迁移备份、v4 列）、`app.config`（node/代理/允许 host 规则）、
  `presets.action_approval`。wheel-less 增量少 20 项 = 依赖 `cryptography` 的断言在无 wheel 档具名降级。

## 9. 测试通过与失败情况（本次最终形态实测）

| 门禁 | 命令 | 结果 | rc |
|---|---|---|---|
| 自检（3.9.6 / fastapi 0.128.8） | `../.venv/bin/python -m app.main --self-test` | **3490 checks / 40 groups，0 SKIPPED** | 0 |
| pytest | `../.venv/bin/python -m pytest tests -q` | **148 passed**（40 adapter + 108 dedicated） | 0 |
| wheel-less（`venv --without-pip`，3.9.6） | `/tmp/wl/bin/python -m app.main --self-test` | **3281 / 37**，3 个具名 SKIPPED | 0 |
| 3.9 语法门 | `/usr/bin/python3 -m py_compile app/*.py app/plugins/*.py tests/*.py` | OK | 0 |

- 计数恒等式：`3281 + 11（crypto_self_test）+ 50 + 93 + 31（vault wheel-only）+ 18 + 4 + 2 = 3490`。
- **开发中发现的真实失败（已修复）**：wheel-less 档 `app.vault.an_enabled_box_without_the_wheel_refuses_to_open`
  抛 `ModuleNotFoundError` 而非具名 `VaultUnavailable` —— 新 key ring 代码在解析 key 之前导入
  `cryptography`，属产品缺陷；修复为 key 解析先行、AEAD 导入后置。修复前 3281 红，修复后绿。
- **CI**：三条计数门禁（3490/40、3281/37、148 passed）已随本次改动重钉；CI 远端运行
  要等提交推送后才有证据（本轮未提交，故无 run id 可引）。
- 早前一次本机 3.9 系统解释器 `http_self_test` 失败诊断为缺 `qrcode` 轮子（环境问题），
  未削弱测试；wheeled CI 腿环境有轮子。

## 10. 数据库迁移说明

- **Schema v3 → v4（自动）**：唯一变更是 `ALTER TABLE outbox ADD COLUMN claimed_at_ms INTEGER`
  （字段已存在则跳过），非破坏性、幂等；每步一个事务并用 `user_version` 分步书签，
  v3 步骤不再直接跳最新版本。
- **启动时自动备份**：任何迁移前先做在线 API 备份 → `integrity_check` → 落盘 `0600`，
  命名为 `.pre-migration-v<N>-<UTC>.bak`；备份失败则拒绝迁移、进程不启动。
- **Vault 密封迁移（显式 CLI，非自动）**：`--migrate-secrets --migrate-dry-run` 只统计不写库；
  真执行前自动做 `.pre-vault-migration-*.bak`（integrity 验证 + 0600），逐行乐观锁写回，
  任何配置钥都打不开的行绝不覆盖，失败 fail-closed。
- **升级无需手工 SQL**；但必须确认磁盘空间可容纳一份完整备份。回滚见 §14。
- 细节与验证命令：`docs/operations/DATABASE_MIGRATION.md`。

## 11. 配置变更说明

`.env.example` 活动键 **64 → 69**（`grep -cE '^[A-Z0-9_]+='` 实测 69）：

| 新键 | 作用 | 默认/缺省行为 |
|---|---|---|
| `POPOPX_ENV` | `production` 时启用聚合启动检查与严格规则 | 未设 = 开发模式（危险配置仅警告） |
| `POPOPX_TRUSTED_PROXIES` | 显式信任的反代 IP/CIDR | 未设 = 不采信任何 `X-Forwarded-*` |
| `POPOPX_ALLOWED_HOSTS` | Host 白名单 | 生产未设时由 `PUBLIC_BASE_URL` 主机 + 回环派生 |
| `POPOPX_NODE_ALLOW_REMOTE` | `1` 才允许远程 wss node | 未设 = 仅 loopback `ws://` |
| `VAULT_KEYS_OLD` | 轮换期间的旧密钥环 | 无 active 钥时配置该项被拒绝 |

行为变化（无需新键）：生产拒绝 DEBUG、<24 字符 admin token、`*`//0 代理、非 https 公网源、
组/世界可写的 DB 目录/文件；webhook secret 下限 16 字节；`load_config` 对组可读 env 文件告警。

## 12. API 或协议兼容性影响

| 变更 | 影响 | 客户端需配合 |
|---|---|---|
| Host/Origin 校验 | 浏览器跨域调用从未被支持；非浏览器客户端不发 Origin | 否 |
| 代理信任需显式配置 | 有反代的部署须配置 `POPOPX_TRUSTED_PROXIES`，否则不再采信 XFF | 否（部署配置） |
| JSON 1 MiB / webhook 512 KiB 上限 | 超限 → **413 `body_too_large`**（新增响应形状） | 否（正常 payload 远小于上限） |
| `outbox.claimed_at_ms`（schema v4） | 启动自动迁移；NULL 视为过期声明 | 否 |
| `open_envelope(expected_epoch=…)` | 纯增量参数，线格式不变 | 否 |
| `vault2:` 落库格式 | 仅内部格式；`vault1:` 仍可读 | 否 |
| 远端 `ws://` node | 直接拒绝（仅 loopback 允许明文）；远程须 `wss://` + `POPOPX_NODE_ALLOW_REMOTE=1` | **是**（跨机 node 部署） |
| 安全响应头 | 所有响应（含 401/403/400/413）带 `Referrer-Policy: no-referrer` 等三枚头 | 否 |

无路由删除；公开路由集合不变（仍为 9 条，含既有 2 个 webhook）；控制台与 H5 页面未改动。

## 13. 部署升级步骤

1. 按 `BACKUP_AND_RESTORE.md` 生成一份已验证备份（独立于自动预迁移备份）。
2. 拉取新代码、更新 venv 依赖（目标机 3.9/3.11 均支持）。
3. `POPOPX_ENV=production` 先跑启动检查；失败就地修复，不放松检查。
4. 如涉及 vault 启用/轮换：先 `--migrate-secrets --migrate-dry-run` 看统计，再真执行。
5. 重启单元（`systemctl restart popopx-gateway` / `launchctl kickstart -k`），确认无 `ConfigError`。
6. 跑 `PRODUCTION_SECURITY_CHECKLIST.md` 的上线后 10 分钟只读探针（healthz 200、无 token 401、
   外来 Host 400、跨域 Origin 403、超限体 413、安全头 grep）。
7. 失败即回滚（§14）。完整步骤与反代配置：`docs/operations/DEPLOYMENT_SECURITY.md` §5。

## 14. 回滚方案

- **schema 迁移失败**：进程不会启动；停服、移走 `-wal`/`-shm`，把 `.pre-migration-v<N>-*.bak`
  复制回数据库路径，旧代码启动时按 `user_version` 重新迁移。
- **vault 迁移失败/不理想**：恢复 `.pre-vault-migration-*.bak` 并保持原 env（旧钥仍在 ring 中，密文可读）。
- **代码回退到旧版本**：旧代码读不了 `vault2:` 密文 —— 必须同时恢复 vault 迁移前的数据库备份
  （或先把密文迁回 `vault1:`，旧钥仍在 env 时可行），否则加密列不可读。
- **回滚后验证**：`PRAGMA integrity_check` = ok、`user_version` 符合预期、`/healthz` 200、
  `--self-test` 的 `app.database` 与 `app.vault` 组通过。

## 15. 剩余风险

- **已接受（4 项）**：H5 300s 重放窗；商务 webhook 无时间窗（幂等 + 状态机兜底）；
  DAV 明文凭据（管理员 opt-in）；错误体统一（抽查无泄漏）。理由见 `REMEDIATION_TRACKER.md`。
- **暂缓（3 项）**：网关层限流（依赖反代）、AI 响应字节上限、请求 ID/结构化日志。
- **待人工决策（2 项）**：插件沙箱（架构变更）；依赖升级矩阵 —— pip-audit 2026-12-07 实测
  **4 包 15 条告警**：cryptography 45.0.7 ×7（修复 46.0.5–50.0.1）、starlette 0.49.3 ×5
  （修复 1.0.1–1.3.1）、anyio 4.12.1 ×2（→4.14.2）、python-dotenv 1.2.1 ×1（→1.2.2）；
  现有钉死区间（`cryptography>=42,<46`、`fastapi>=0.111,<1.0`）刻意阻挡修复版本。
- **未验证项（诚实声明）**：真实 Stripe/Shopify/Woo 回调、真实 node/relay 卡片渲染、
  浏览器手工点击控制台、`docker build`、真实反代后的 Host/Origin 行为、macOS 安装器
  `KeepAlive`/`--uninstall`；CI 远端尚无本次改动的 run（未提交）。
- **结构性残余**：单进程设计无跨进程限流/一致性；无 CSP（三枚头之外的脚本策略）；node WS
  本身无认证（wss 只提供传输安全，文档已写明）。

## 16. 上线前检查清单

- [ ] `POPOPX_ENV=production` 已设置，且服务在该值下能通过启动检查
- [ ] `POPOPX_VAULT_KEY` 仅存在于 `0600` env 文件/密钥管理系统，未进 Git/镜像/命令行
- [ ] 如曾轮换：`--migrate-secrets` 已跑完且 `errors=0`，再考虑移除旧钥
- [ ] TLS 在反代终止，`POPOPX_PUBLIC_BASE_URL` 为 https
- [ ] `POPOPX_TRUSTED_PROXIES` 为精确 IP/CIDR；`POPOPX_ALLOWED_HOSTS` 已按域名配置
- [ ] 反代对 `/api/v1/verifyH5Auth`、两个 webhook、`/api/catalog/*` 配置了 `limit_req`
- [ ] 升级前备份已生成并验证（integrity ok、0600），磁盘空间足够
- [ ] 目标机上 `--self-test`（3490/40）与 `pytest -q`（148）通过
- [ ] 上线后 10 分钟只读探针全部符合预期（200/401/400/403/413/安全头）
- [ ] 日志无 `ConfigError`，无秘密值回显
- [ ] 回滚路径已演练（§14），数据库备份与旧 env 可用
- [ ] 依赖升级决策（P2-06-01）与插件沙箱（P1-01-01）已拍板或明确接受残余风险
- [ ] 只安装可信插件（插件不是沙箱）
- [ ] 卡片 seal 与 H5 nonce 两项待决事项已书面决策（启用/不启用及理由）

---

**交付状态**：全部改动位于未提交工作树；4 个待人工确认项见 §6。发布动作（commit / tag / CI 推送）
需另行确认后执行。
