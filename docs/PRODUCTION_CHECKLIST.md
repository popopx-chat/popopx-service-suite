# PRODUCTION CHECKLIST — POPOPX Service Suite

- 适用版本：`v1.2.1`（annotated tag，2026-12-27 发布；schema v18，版本字面量 1.2.1）。
- 定位：这是一页式上线清单，回答"生产环境要打开什么、默认关着什么、怎么开、怎么回滚"。
  逐项命令、nginx 片段与主机基线的完整版在
  [`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`](security/PRODUCTION_SECURITY_CHECKLIST.md)，
  本文不重复其细节，只把上线当天会用到的东西按顺序排好。
- 原则：**每个"已加固"的说法都必须指向一个默认值或一条命令**；默认关闭的能力
  不写成已启用。

## 0. 安装来源、零配置边界与节点预期降级

### 0.1 一键安装只从不可变源执行

- 生产安装**不得**执行 `main` 分支上的脚本——它的字节每天都可能变。开发者跟分支才用
  `main` 检出里的 `./scripts/quickstart.sh`。
- 当前 Latest Release 是 **`v1.2.1`（annotated tag，2026-12-27）**，quickstart 直接钉
  `refs/tags/v1.2.1`（URL 里写 `v1.2.1`），摘要从 tag 内文件重取，不要复制到更晚的树。
  `v1.2.0`（2026-12-13，tag 对象 `da51b11e`，peeled `894d387`）是前一版 Release，其
  quickstart 摘要仅适用于该 tag；`v1.1.0`（2026-12-05，tag 对象 `2b38c10`，peeled
  `e5c5395`）早于 `scripts/quickstart.sh`（该脚本随 1.2.0 树引入），要与它对齐的安装用
  该 tag 自带的 `install_macos.sh` / `install_ubuntu22.sh` / `docker-compose.yml`：

```bash
PIN=v1.2.1
curl -fsSL "https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/$PIN/scripts/quickstart.sh" -o /tmp/popopx-quickstart.sh
echo "8501b0f5fc275706b94e5796c67b010c1262d974ab278414cbaae90d5e8bf9ca  /tmp/popopx-quickstart.sh" | shasum -a 256 -c -   # Linux: sha256sum -c -
POPOPX_QUICKSTART_TARBALL="https://github.com/popopx-chat/popopx-service-suite/archive/$PIN.tar.gz" bash /tmp/popopx-quickstart.sh
```

- 摘要不符即停止：删文件、不执行。`POPOPX_QUICKSTART_TARBALL` 必须与 `PIN` 同源——只钉脚本
  不钉 tarball，脚本仍会回去拉 `main` 的源码包。

### 0.2 零配置仅限本地/首启，生产必须显式关闭

- `POPOPX_ZERO_CONFIG` 三态：`auto`（默认，只补全"未配置"部署）、`on`、`off`
  （`gateway/app/bootstrap.py::resolve_zero_config`）。零配置铸造的是**引导密钥**（admin token、vault master
  key、business signing seed、SQLite），只用于本地评估和首启；密钥落在 `POPOPX_DATA_DIR`
  （0600），管理员令牌只打印一次。
- 生产上线前**必须**同时设置 `POPOPX_ENV=production` 与 `POPOPX_ZERO_CONFIG=off`，并自行
  提供 `POPOPX_ADMIN_TOKEN`（≥24 字符）与 `POPOPX_VAULT_KEY`（32 字节）。生产下
  `ZERO_CONFIG=on` 直接拒启（`ZeroConfigError`），`auto` 是 no-op——不存在"生产首次启动
  自动铸钥"的兜底路径。

### 0.3 `--with-node`：钉版本、验摘要、只回环

- 两个安装器的 `--with-node` 从 `popopx-chat/popopx-chat` 的 GitHub Releases 下载节点二进制，
  校验 SHA2-256（macOS 取 release 的 `.digest` 字段或 body 的
  `SHA2-256(<name>)= <hex>` 行；Ubuntu 优先 `sha256sum`，回退 `shasum -a 256` /
  `openssl`），并把 release tag、asset、digest、size 写进 `.provenance`。
- 生产固定版本：`--node-version TAG`（默认 `latest` 是移动目标，上线必须给具体 tag）。
  离线/已自备二进制用 `--node-bin PATH` 或 `--no-node-download`。docker 模式的
  `--with-node` 用容器镜像，不触发下载。
- 节点控制口只允许回环 `127.0.0.1:5225`；远程部署必须 `wss://` +
  `POPOPX_NODE_ALLOW_REMOTE=1`，并自证 TLS 终止点可信（§1 第 5 条、§7）。
- **预期降级**：本机 5225 上没有节点（或安装时未加 `--with-node`）时，`/healthz` 回
  `"node_connected": false` 是设计内降级——网关照常服务，后台带退避重连。这不是安装失败；
  只有 `/health/live` 不应答或 `/health/ready` 回 503 才按故障处理（§2）。

### 0.4 v1.2.0（schema 13）→ schema v18：先热备，不支持降级

- `v1.2.0` 的 `SCHEMA_VERSION` 是 **13**；当前树是 **18**。新代码首次打开旧库时按步自动迁移
  （`Database._ensure_bootstrapped()`），并在迁移前自动生成一份
  `<db>.pre-migration-v13-<UTC>.bak`。从更旧的 `v1.1.0`（schema **3**）升级仍受支持：自动
  迁移从 v3 逐步走到 v18，并生成 `<db>.pre-migration-v3-<UTC>.bak`。
- 升级前**必须**由运维在旧版本仍运行（最好已停写）时另做一份已验证热备
  （`integrity_check` = ok、0600、与库目录分离，见 §5）：自动备份是在新代码开始迁移时才
  生成的，不能替代升级前的运维备份。同时确认磁盘能再放下一份完整备份。
- **数据库不支持降级**：迁移是单向的，`v1.2.0`（及更早的 `v1.1.0`）代码打开 v18 库不在
  支持范围。唯一"降级"路径是恢复升级前备份（停服务 → 移走 `-wal`/`-shm` → 放回备份 →
  `chmod 600` → `integrity_check`）；签名更新器同样只升不降（§6）。细节见
  [`docs/operations/DATABASE_MIGRATION.md`](operations/DATABASE_MIGRATION.md)。

## 1. 启动即拒绝的硬性条件（`POPOPX_ENV=production`）

`gateway/app/security_checks.py::production_findings()` 聚合下列失败项为一次
`ConfigError`；任何一项不满足，进程不启动：

| # | 条件 | 失败 |
|---|---|---|
| 1 | `POPOPX_VAULT_KEY` 为 32 字节（hex 64 字符或 base64） | 拒启 |
| 2 | `POPOPX_ADMIN_TOKEN` ≥ 24 字符且非示例值 | 拒启 |
| 3 | `POPOPX_LOG_LEVEL` ≠ `DEBUG` | 拒启 |
| 4 | `POPOPX_TRUSTED_PROXIES` 不含 `*`、不含 `…/0` | 拒启 |
| 5 | 远程 node：`wss://` **且** `POPOPX_NODE_ALLOW_REMOTE=1` | 拒启 |
| 6 | `POPOPX_PUBLIC_BASE_URL` 为 `https://`（loopback 例外仅本机冒烟） | 拒启 |
| 7 | DB 目录与文件 mode & `0o022` == 0 | 拒启 |
| 8 | DB 文件不可被组/其他用户读 | 告警（请 `chmod 600`） |
| 9 | `POPOPX_H5_SERVER_SECRET` 为空或 ≥16 字节 | 拒启 |
| 10 | 远程 node（wss + opt-in）"TLS 只保护线路，不认证 peer" | 告警 |

上线前在部署机上跑一次（只读，不打印秘密）：

```bash
sudo -u popopx POPOPX_ENV_FILE=/etc/popopx-service-suite/env \
  /opt/popopx-service-suite/venv/bin/python -c \
  'from app.config import load_config; from app.security_checks import assert_production_ready; assert_production_ready(load_config())' \
  && echo "production checks OK"
```

（在 `gateway/` 目录下执行，或把 `gateway/` 加进 `PYTHONPATH`。）

## 2. 健康探针（2026-12 起三个）

| 路径 | 语义 | 失败条件 | 谁用 |
|---|---|---|---|
| `GET /healthz` | 富状态 JSON：`ok`、`node_connected`、`service_id`、`version` | 进程无法应答 | 人、既有部署（保持不变） |
| `GET /health/live` | **存活**：进程/事件循环应答，`200 {"status":"live","version":"1.2.1"}` | 进程无法应答 | `docker-compose.yml` 的 healthcheck（已接）；外部编排可把它当 systemd/launchd 的 restart 判据（本仓库的 launchd 单位仍按进程退出重启，未改为 HTTP 探测） |
| `GET /health/ready` | **就绪**：SQLite 执行 `SELECT 1` 且 `PRAGMA user_version` == `SCHEMA_VERSION`（v18）；就绪 `200 {"status":"ready","version":"1.2.1","schema_version":18}`，否则 `503`（`database_unavailable` / `schema_mismatch`） | DB 打不开、文件损坏、schema 不是本代码期望的版本 | 负载均衡摘流、滚动升级门 |

三条都是公开路由（不带 `X-Admin-Token`），都不写库；`/health/ready` 的失败是
**fail-closed**：任何异常都回 503，而不是 200。

- `docker-compose.yml` 的 healthcheck 已改为 `/health/live`：数据库问题不应触发
  容器重启（重启治不好 DB，只会循环）。
- 只把 `/health/ready` 给**摘流**用（LB/网关编排）；不要把它设成"重启我"的判据。

验证：

```bash
curl -fsS https://gateway.example.com/health/live  | tee /dev/stderr | grep -q '"status":"live"'
curl -fsS https://gateway.example.com/health/ready | tee /dev/stderr | grep -q '"status":"ready"'
```

## 3. 默认关闭的加固项：策略、启用步骤、回滚

### 3.1 H5 V2 一次性 nonce（`POPOPX_H5_REQUIRE_NONCE`，默认 `0`）

- 现状：服务端已实现并测试；默认发 V1 URL（`uid/ts/sig`，±300 s 内可重放）。
  这是已记录的残余风险，不是"已解决"。
- 打开后：**新签发**的 H5 链接一律带 `popopx_nonce`（32 位小写 hex），首次验证
  成功后原子消费；同一链接再次打开得到 `401 nonce: replay`。这是**产品语义变化**
  （链接从"可重复点开"变成"一次性"）。
- 启用步骤：
  1. 确认所有发链接的一方都能带 nonce（客户端 V2 生成器尚不存在于本仓库；
     见 `docs/security/H5_AUTH_V2.md` §6 的退役顺序）；
  2. 试点服务号设 `POPOPX_H5_REQUIRE_NONCE=1` → 重启；
  3. 观察 401 响应/日志中的 `nonce: required` 计数；
  4. 全量后再保留 V1 拒绝分支至少一个大版本周期。
- 回滚：设回 `0` → 重启。已消费的 nonce 行 1 小时后自然裁剪，无破坏性回滚。

### 3.2 Card Seal（卡片审计封，**未启用**）

- 现状：`cards.sig_hex` 在生产中始终为 NULL；这是决策记录
  （`docs/security/CARD_SEAL_DECISION.md`），不是配置开关，**没有"打开"命令**。
- 不要对外宣称"已签名卡片"或"客户端可验证卡片"：现有客户端既不验证也不显示，
  且 seal 只是本机数据库的篡改证据，不是端到端真实性。
- 启用前置：先决定 kid/会话绑定与取证边界，并与 iOS 仓库联动协议升级；属于
  "先停下、出方案、等确认"的高风险变更。

### 3.3 敏感插件（默认关闭）

`.env.example` 的默认值（每个插件路由只在启用时挂载，关闭时 404）：

| 插件 | 默认 | 说明 |
|---|---|---|
| `POPOPX_PLUGIN_AI_AGENT` | 1 | 需配置模型端点/密钥后才外发 |
| `POPOPX_PLUGIN_ALERT_OPS` | 1 | 出站 webhook 每订阅独立签名 |
| `POPOPX_PLUGIN_PRIVACY_SSO` | 1 | |
| `POPOPX_PLUGIN_POLLS` | 1 | |
| `POPOPX_PLUGIN_WEB3_BRIDGE` | 0 | 链上监听，默认关 |
| `POPOPX_PLUGIN_WORKFLOW_WEBHOOK` | 0 | 出站签名 webhook / 入站 scoped token |
| `POPOPX_PLUGIN_CARDDAV_CONNECTOR` | 0 | 通讯录外联，字段白名单+脱敏 |
| `POPOPX_PLUGIN_CALDAV_CONNECTOR` | 0 | 日历外联，窗口 ≤31 天 |
| `POPOPX_PLUGIN_SLACK_DISCORD` | 0 | 第三方聊天桥 |

启用步骤（任一插件通用）：设 `POPOPX_PLUGIN_<NAME>=1` → 重启 → 在控制台完成端点/
令牌配置 → 用插件 `GET …/status` 确认配置生效。关闭不等于安全边界：插件与网关同
进程，只安装可信插件。计费按每次外联计（见 `docs/BILLING_AND_LEDGER.md`）。

## 4. Vault 密钥轮换（dry-run → apply）

前提：先做一份已验证备份（见 §5）。轮换顺序（详见
[`docs/operations/DATABASE_MIGRATION.md`](operations/DATABASE_MIGRATION.md) §3）：

```bash
cd /opt/popopx-service-suite/gateway
ENV=/etc/popopx-service-suite/env

# 1) 新钥设为 active，旧钥放进 ring（旧密文仍可读），重启
#    生成新钥：openssl rand -hex 32
#    POPOPX_VAULT_KEY=<新>
#    POPOPX_VAULT_KEYS_OLD=<旧>        （至多 4 把，一次轮换一把）

# 2) 只读演练：报告将重封多少行，不写任何东西
POPOPX_ENV_FILE=$ENV ../venv/bin/python -m app.main --migrate-secrets --migrate-dry-run

# 3) 真执行：自动创建 <db>.pre-vault-migration-<UTC>.bak（0600 + integrity_check）
POPOPX_ENV_FILE=$ENV ../venv/bin/python -m app.main --migrate-secrets

# 4) 确认输出 errors=0 且业务抽查正常，再从 VAULT_KEYS_OLD 移除旧钥并重启
```

- 退出码：0 成功/演练，1 有行没有任何配置钥能打开（**不要删改这些行**，先找回旧钥），
  3 配置缺失（如无 vault key）。
- 报告只含表/列名、计数与失败原因，不含秘密值。
- 迁移期间最好停写；代码用"旧值相等才 UPDATE"的乐观锁，但备份是在线备份。

## 5. 备份 / 恢复 / 恢复演练

完整 runbook：[`docs/operations/BACKUP_AND_RESTORE.md`](operations/BACKUP_AND_RESTORE.md)。

- 备份 = 经 `PRAGMA integrity_check` 验证的在线副本（`Database.backup_to`），
  文件名 `<db>.pre-migration-…` / 每日 `gateway-<UTC>.db`；`0600`，备份目录 `0700`，
  与数据库目录分离。
- "未验证的 `cp` 不是备份"；备份与主库同等敏感（含 pairwise 会话密钥密文）。
- 恢复：停服务 → 移走现场（含 `-wal`/`-shm`）→ 放回备份 → `chmod 600` →
  `PRAGMA integrity_check`=ok → 启动 → 跑 §2 探针与
  `PRODUCTION_SECURITY_CHECKLIST.md` §7 的只读验证。
- 每季度至少一次**隔离环境**恢复演练（临时目录），核对 `user_version` 与表清单。

## 6. `popopx-suite` CLI 速查（签名更新）

入口：`scripts/popopx-suite`（或 `python -m updater …`，在 `gateway/` 下）。
协议细节与事务顺序：[`docs/UPDATE_PROTOCOL.md`](UPDATE_PROTOCOL.md)。

```bash
popopx-suite update status    # 版本/mode/layout/manifest host/审计尾（离线，配置坏了也能跑）
popopx-suite update check     # 拉取+验签 manifest，只报告，不改任何东西
popopx-suite update apply     # 立即执行签名更新事务（人工触发，忽略 mode 的自动限制）
popopx-suite update update    # check 后按 POPOPX_AUTO_UPDATE_MODE 决定是否 apply
popopx-suite update daemon    # update 循环（--once 供 cron）
```

- 所有子命令支持 `--json`、`--env`、`--audit-log`、`--health-timeout`、`--mode`；
  退出码：0 成功，1 事务在具名步骤失败（步骤码在输出/JSON 里），2 用法错误。
- 更新是**签名事务**：验签（签名先于解析）→ 校验 artifact SHA-256/大小 →
  热备份（`integrity_check`）→ 原子切换 → 重启 → `/healthz` 探针，失败自动回滚。
  不是 `git pull`。
- 只升不降；单机锁 `.popopx-update.lock`（pid 检查）。内置发布公钥已于 2026-12-13
  仪式替换为生产键（指纹 `sha256(public)` =
  `6db88636d56283bcbe159665f77e3b098d530a413280887c014c2d54b34ac436`，完整值见
  `gateway/updater/manifest.py`）；私钥只存在于仓库 secret
  `POPOPX_RELEASE_SIGNING_KEY`，不在代码树中。发布事件缺失签名时节点仍 fail-closed。

## 7. 单实例边界（写进值班手册）

- **一个数据库文件对应一个网关进程。** SQLite WAL 允许并发读，但本套件的账本、
  outbox 认领、nonce 消费都依赖 `BEGIN IMMEDIATE` 的单写者语义；不要在同一
  `POPOPX_DB_PATH` 上跑两个网关实例（容器副本/多 worker 同理）。
- 需要横向扩展时，边界是"每个实例自己的 store/service 身份 + DB"，不是共享挂载。
  多租户联邦是目录/协议层的事，不是把 SQLite 放 NFS。
- 更新器同样是单机锁，不做编排；滚动升级请按"摘流 → 停旧 → 换树 → 起新 →
  `/health/ready` 通过 → 放流"的顺序由外部编排执行。
- node 只经 `ws://127.0.0.1:5225` 访问，且 node WS API 无认证：远程部署必须
  `wss://` + `POPOPX_NODE_ALLOW_REMOTE=1`，并自证 TLS 终止点可信。

## 8. 上线后 10 分钟验证

1. `GET /health/live`、`GET /health/ready` 均为 200；`GET /healthz` 的
   `version` 与本次部署的版本字面量一致（防"旧进程没退"）。
2. `PRODUCTION_SECURITY_CHECKLIST.md` §7 的只读探针全过
   （401/403/413 只在对应行出现，三个安全头各一次）。
3. `popopx-suite update status` 报告预期版本与 audit 链未断（`audit: OK`）。
4. 日志无 `outbox: recovered` 异常堆积、无 `nonce: required` 意外洪峰（若开了 V2）。

## 9. 变更管理

- 新增 `POPOPX_*` 键必须同步 `.env.example`（自测有漂移门）。
- 自检/pytest/路由计数变化必须与 CI 门禁、README 双语计数同一次提交更新。
- 密码学格式、协议字段、迁移方式的改动：先停下、出方案、等确认。
- 发布边界：`v1.2.1` 已于 2026-12-27 打 annotated tag 并发布 GitHub Release
  （前一版 `v1.2.0` 于 2026-12-13 发布；资产由 `release.yml` 生成、Ed25519 签名并附
  `SHA256SUMS`）；R10 staging 前置项
  （Environment、主机/TLS、隔离 DB、备份演练、商户沙箱、relay、监控、执行窗口）
  仍为外部署主提供项，状态 `BLOCKED_STAGING_PREREQUISITES`。发布 ≠ staging/生产验收。
