# R10 预发阻断项盘点与可程序化补齐结果

- 盘点日期：2026-12-08
- 仓库：`popopx-chat/popopx-service-suite`
- 审计基线：`main @ 93e1710361db862199d4e5720c3c64418e8ab992`
- 工作分支：`chore/staging-admission-tooling`（本地独立分支；本轮未推送、未创建 PR）
- 目标版本：`v1.2.0`（已准备，未打 tag、未创建 Release）
- 总状态：**`BLOCKED_STAGING_PREREQUISITES`**
- 本轮性质：只读盘点 + 本地模板/准入脚本；未创建 GitHub Environment、未创建 secrets、未部署、未执行任何迁移。

本报告回答两个问题：R10 的每一项前置条件现在是什么状态；哪些能在仓库内以“无外部凭据”的方式补齐，
哪些必须由所有者提供真实主机、域名、证书、密钥或测试账号。外部输入的精确键名与格式见
`docs/audit/R10_STAGING_MANUAL_INPUT_CHECKLIST.md`。

## 1. 实时测量（2026-12-08）

以下读数直接来自 GitHub API，不引用历史审计快照：

| 项目 | 实测 | 状态 |
|---|---|---|
| `main` HEAD | `93e1710361db862199d4e5720c3c64418e8ab992`（与远端一致） | — |
| GitHub Environments | `total_count=0`，名称列表为空 | 缺 |
| repository secrets | 名称列表为空（未读取任何值） | 缺 |
| repository variables | 名称列表为空 | 缺 |
| Actions workflows | 仅 `.github/workflows/ci.yml`（`CI`，active）；无预发部署 workflow | 缺 |
| deployments | 记录数为 `0` | 缺 |

测量命令：

```bash
git rev-parse HEAD
gh api repos/popopx-chat/popopx-service-suite/environments --jq '{total_count, names:[.environments[].name]}'
gh secret list --repo popopx-chat/popopx-service-suite --json name
gh variable list --repo popopx-chat/popopx-service-suite --json name
gh api repos/popopx-chat/popopx-service-suite/actions/workflows --jq '{total_count, workflows:[.workflows[]|{name,path,state}]}'
gh api repos/popopx-chat/popopx-service-suite/deployments --jq 'length'
```

结论：当前没有可部署的预发 Environment、主机、数据库、备份目标、测试商户、relay/node 测试对象、
监控端点或执行窗口。R10 不能以本地安装、Actions runner、临时容器或 `docker-compose` 冒充。

## 2. 逐项盘点

“本工作区可补齐”指不需要真实主机、域名、证书、生产凭据或外部账号即可在仓库内完成的模板/检查脚本；
不表示该项已经就绪。表内“本轮产物”仅指本分支新增的本地文件。

| # | 准入项 | 当前实测 | 本工作区可补齐？ | 本轮产物 / 验证 | 仍需外部提供 |
|---|---|---|---|---|---|
| 1 | GitHub 预发 Environment | 不存在（`total_count=0`） | 否 | 无；不得创建空 Environment | Environment 名称与用途说明 |
| 2 | Environment 保护规则 | 不存在 | 否 | 无；不得代替所有者设置审批 | required reviewers、deployment branch、wait timer |
| 3 | 预发主机/集群、区域、服务标识 | 未提供 | 否 | 无；不探测未知主机 | 主机标识、区域、服务名（脱敏）、连通性记录 |
| 4 | 受控部署入口（SSH/agent/API） | 未提供 | 否 | 无；不猜测入口 | SSH/agent/API 入口与最小验证记录 |
| 5 | 最小权限部署身份 | 未提供 | 否 | 无；不创建账号 | 账号、权限清单、最小权限证明 |
| 6 | 预发专用 secrets 来源 | repo/Environment 均为空 | 部分 | `deploy/staging/staging.env.example` 只列键名与占位符；`staging_preflight.py` 拒绝占位符 | GitHub Environment secrets 或等价受控存储；预发/生产隔离证明 |
| 7 | 隔离的预发配置实例 | 不存在 | 部分 | 模板 + 预检脚本校验 `POPOPX_ENV=production`、https origin、代理/主机白名单 | 预发主机或配置中心中的真实配置实例 |
| 8 | 预发数据库位置与持久化挂载 | 未提供 | 部分 | 预检要求绝对 `POPOPX_DB_PATH`、0600 数据库、私有父目录；不创建数据库 | 数据目录、挂载/卷、权限、备份路径 |
| 9 | 备份目标与保留策略 | 仅运行手册 | 部分 | `scripts/staging/backup_restore_drill.py` 可执行在线备份并校验完整性 | 备份存储（路径/桶）、频率、保留期、最近成功记录 |
| 10 | 恢复演练与完整性检查 | 仅运行手册 | **是（工具）** | 同一脚本完成 `.backup` 在线复制、`PRAGMA integrity_check`、临时恢复、表清单比对、清理 | 预发数据库与备份目标；演练执行记录 |
| 11 | 应用回滚目标 | 未提供 | 部分 | 手动清单固定要求部署 commit + 镜像 digest + 执行人 + 验证步骤；仓库不生成镜像 digest | 回滚 commit、镜像 digest、执行人、演练记录 |
| 12 | 测试商户 sandbox 账号 | 未提供 | 否 | 模板列出 `POPOPX_PAYMENT_WEBHOOK_SECRET`、`POPOPX_COMMERCE_WEBHOOK_SECRET` 等键；不生成账号 | Stripe test mode / Shopify/Woo 测试店账号与测试事件 |
| 13 | 支付回调测试端点与密钥 | 未提供 | 部分 | 模板 + 预检校验两个 webhook secret ≥16 字节；不生成真实密钥 | sandbox webhook endpoint、签名密钥、回调验证记录 |
| 14 | relay/node 测试对象与连接配置 | 未提供 | 部分 | 模板 `POPOPX_NODE_WS_URL`/`POPOPX_NODE_ALLOW_REMOTE`；预检可做 TCP/TLS 连通性探针 | node 版本/tag、`NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS`、测试对象地址 |
| 15 | 监控、日志、告警端点与责任人 | 未提供 | 部分 | 模板 + 预检要求/警告 `POPOPX_ALERT_WEBHOOK_TOKEN`/`POPOPX_ALERT_WEBHOOK_SECRET`；不创建监控资源 | 监控/日志/告警系统端点、指标接入、责任人 |
| 16 | 部署负责人与执行窗口 | 未提供 | 否 | 手动清单提供字段；不得代填 | 负责人、窗口、变更单号 |
| 17 | 预发部署 workflow 或受控流程 | 仅 `ci.yml` | 否 | `staging_preflight.py` 是准入检查，不是部署 workflow；不得把 dispatch 当 PR CI | 受控部署流程/审批链，或所有者在环境侧执行 |
| 18 | 部署后健康检查与验收标准 | 部分（文档 A–H） | 部分 | 预检 `--online` 只读验证 `/healthz`、`/api/v1/status`、`/api/v1/channels`、`/api/catalog/services` | 真实部署后的支付回调、备份恢复、回滚演练、零知识频道信封路由验收 |
| 19 | 预发域名与 TLS 证书 | 未提供 | 否 | 预检要求 https 公网 origin、非 loopback、Host 白名单；不签发证书 | 域名、证书/反代 TLS 终止点、证书链与到期时间 |
| 20 | 相关仓库版本基线 | 未固定 | 部分 | 审计报告 §4 列出 Python/node/镜像基线；不生成 digest | node release tag、Python 3.11.x、镜像 digest、依赖 lock |

## 3. 本轮新增的“可程序化补齐”资产

### 3.1 预发环境模板

`deploy/staging/staging.env.example`

- 只包含 `POPOPX_*` 键名、安全默认值和 `CHANGE_ME_*` 占位符；没有任何真实密钥、私钥或生产值。
- 固定 `POPOPX_ENV=production`、https 公网 origin、反向代理白名单、绝对数据库路径；
- 默认关闭 Web3/Workflow/CardDAV/CalDAV/Slack-Discord/AI 插件，保留 Alert/SSO/Polls；
- 明确 `POPOPX_H5_REQUIRE_NONCE=0` 与 `POPOPX_CATALOG_LOCAL_WRITES=1` 的预发口径；
- 预检脚本拒绝 `.example` 文件和任何残留占位符，避免把模板误当配置。

### 3.2 准入预检脚本

`scripts/staging/staging_preflight.py`

- 离线检查：文件存在/权限、required keys、占位符、`POPOPX_ENV=production`、https 公网 origin、
  非 loopback、Host 白名单一致性、绝对 DB 路径、H5 secret 长度、DEBUG 拒绝、webhook secret 长度、
  booking URL/secret 成对、vault key 32 字节、voucher 公钥条件；
- 调用 `gateway/app/config.py` 的 `load_config()`，用与进程相同的校验器复核（清除本地 `POPOPX_*`
  环境变量，避免本机 shell 覆盖文件）；
- `--online`：只读 GET `/healthz`、`/api/v1/status`、`/api/v1/channels`、`/api/catalog/services`；
  `--require-node` 要求 `/healthz` 的 `node_connected=true`；
- `--node-probe`：对 `POPOPX_NODE_WS_URL` 做 TCP 连接；`wss://` 额外做 TLS 握手；
- `--self-test`：不访问网络、不使用真实密钥，覆盖通过/拒绝用例；
- 输出只含键名、级别与原因，不打印任何 secret 值。

### 3.3 备份/恢复演练脚本

`scripts/staging/backup_restore_drill.py`

- 只读打开源库并执行 `PRAGMA integrity_check`；
- 使用 SQLite 在线 backup API 生成 `0600` 备份；
- 校验备份的 `integrity_check`、`user_version`、表清单；
- 临时恢复备份并再次校验 `integrity_check`/`user_version`/表清单，随后清理；
- 不输出行内容；不写源数据库；备份目录要求 `0700`；
- `--self-test` 用临时数据库验证通过路径与损坏文件拒绝路径。

### 3.4 本轮未做的事项

- 未创建 GitHub Environment、secrets、variables；
- 未生成任何真实密钥、证书、私钥或生产凭据；
- 未构建/推送镜像，未生成镜像 digest；
- 未启动预发/生产部署，未执行数据库迁移，未触碰任何真实数据库；
- 未把本地环境、runner 或临时容器当作预发；
- 未创建 `v1.2.0` tag/Release；
- 未修改、暂存或删除未跟踪草稿 `1207upprompt.md`。

## 4. 相关仓库版本基线要求

| 对象 | 基线要求 | 当前仓库状态 | 外部需提供 |
|---|---|---|---|
| 网关 Python | CPython 3.11 唯一正式生产支持（D1） | `gateway/requirements.txt` 已按 3.11 目标；3.9 仅 CI 兼容层 | 预发主机 Python 3.11.x 版本记录 |
| Python 依赖闭包 | 部署机 `gateway/requirements.lock` 与镜像构建记录 | 安装器在目标机生成 lock；仓库只有范围约束 | 实际 lock/镜像构建 digest |
| `popopx-chat` node | 必须固定 release tag，不得用 `latest` | 安装器支持 `--node-version TAG` / `POPOPX_NODE_VERSION` | 经测试的 node tag（例如 `vX.Y.Z-popopx.N`）与二进制校验 |
| SMP/XFTP relay | 测试对象、地址、密钥/公钥与 `.onion` 可达性 | 安装器支持 `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` | 真实测试 relay 地址/密钥；`.onion` 需要 Tor 或 node 侧验证 |
| 镜像（如走容器） | 固定 `repository@sha256:...`，非 `:latest` | `gateway/Dockerfile` 基于 `python:3.11-slim`；compose 用本地 tag | 镜像 registry、构建/签名记录、digest |
| 控制台静态资源 | 如预发需要 console，使用仓库构建产物 | `console/` 源码在仓库；未部署 | 构建产物与部署位置（若需要） |

## 5. 本地门禁实测（2026-12-08，当前工作树）

以下是在本机对当前工作树运行的结果，不是 GitHub Actions 结果；本轮没有提交、推送或创建 PR。

| 门禁 | 命令/环境 | 实测结果 |
|---|---|---|
| 全量 self-test（3.9） | `gateway/` + CPython 3.9.6 + requirements-dev | `3516 checks passed across 40 groups`，rc=0 |
| 全量 self-test（3.11） | `gateway/` + CPython 3.11.18 + requirements-dev | `3516 checks passed across 40 groups`，rc=0 |
| pytest（3.9） | 同上环境 | `166 passed`，rc=0 |
| pytest（3.11） | 同上环境 | `166 passed`，rc=0 |
| 无 wheel 兼容（3.11） | `venv --without-pip`，仅标准库 | `3307 checks passed across 37 groups`，rc=0；3 组按名 SKIPPED：`app.crypto_service.crypto_self_test`、`app.opaque_invite_codec.opaque_invite_self_test`、`app.main.http_self_test` |
| `py_compile`（3.9 / 3.11） | `python -m compileall -q gateway` | 66 个 `.py` 文件均通过；新增 staging 脚本亦通过 `py_compile` |
| 依赖审计（3.9） | 独立 runtime venv + `pip-audit==2.9.0` | 20 条已知通告 / 5 个包；对照基线接受 8 条，新增 0，rc=0 |
| 依赖审计（3.11） | 独立 runtime venv + `pip-audit==2.9.0` | `No known vulnerabilities found`；新增 0，rc=0 |
| 预检脚本自检 | `staging_preflight.py --self-test`（3.9 与 3.11） | 两种解释器均 `17 checks passed`，rc=0 |
| 备份/恢复演练自检 | `backup_restore_drill.py --self-test`（3.9 与 3.11） | 两种解释器均 `9 checks passed`，rc=0 |
| 模板拒绝路径 | 对 `deploy/staging/staging.env.example` 运行预检 | `15 error(s), 1 warning(s)`，rc=1（预期：占位符必须被拒绝） |

说明：3.9 审计中的 8 条接受项仍是 D1 已签署的 3.9 CI 兼容层残余风险；3.11 审计无已知漏洞。
这些数字来自当前未提交工作树，提交后若文件变化应以重新运行结果为准。

### 5.1 复测（2026-12-09，`feat/runtime-config-node-pool` 工作树）

新增加密运行时配置与节点池机制（`app.node_pool`、`app.node_pool_preset`、`app.runtime_config`
三组自检 + 两个 pytest 文件 + 预检脚本 `--require-node-pool` 扩展）后，本节表格全部重测；
上表 2026-12-08 的记录作为历史证据保留，不覆盖。

| 门禁 | 命令/环境 | 实测结果 |
|---|---|---|
| 全量 self-test（3.9） | `.venv` 3.9.6 + requirements-dev | `3622 checks passed across 43 groups`，rc=0 |
| 全量 self-test（3.11） | CPython 3.11.18 + requirements-dev | `3622 checks passed across 43 groups`，rc=0 |
| pytest（3.9） | 同上环境 | `194 passed`，rc=0 |
| pytest（3.11） | 同上环境 | `194 passed`，rc=0 |
| 无 wheel 兼容（3.9） | `venv --without-pip`，仅标准库 | `3381 checks passed across 40 groups`，rc=0；同一组 3 个具名 SKIPPED |
| `py_compile`（3.9 / 3.11） | `python -m compileall -q gateway` | 71 个 `.py` 文件均通过（ci.yml 的 compile-gate 同口径） |
| 依赖审计（3.9） | 独立 runtime venv + `pip-audit==2.9.0` | 20 条已知通告 / 5 个包；对照基线接受 8 条，新增 0，rc=0 |
| 依赖审计（3.11） | 独立 runtime venv + `pip-audit==2.9.0` | `No known vulnerabilities found`；新增 0，rc=0 |
| 预检脚本自检 | `staging_preflight.py --self-test`（3.9 与 3.11，均带 wheel） | 两种解释器均 `26 checks passed`，rc=0；缺 `cryptography` 的解释器为 24 条并具名跳过 vault 用例 |
| 备份/恢复演练自检 | `backup_restore_drill.py --self-test` | `9 checks passed`，rc=0 |
| 模板拒绝路径 | 对 `deploy/staging/staging.env.example` 运行预检 | `16 error(s), 1 warning(s)`，rc=1（预期：占位符必须被拒绝；A/B 复测 HEAD 脚本同为 16/1，非本分支改动） |
| 节点池预检放行 | 构造 vault 行 + 合法 `smp://` 池，`--require-node-pool` | 无 ERROR、无 URI 泄漏（预检自检内覆盖） |

## 6. 当前仍需外部提供的最小集合

1. GitHub `staging` Environment（或等价受控目标）及保护规则。
2. 预发主机/集群、区域、部署入口、最小权限身份。
3. 预发专用 secrets 来源与预发/生产隔离证明。
4. 预发域名与 TLS 证书（或反代 TLS 终止点）。
5. 预发数据库目录、备份目标、保留策略与恢复演练窗口。
6. 测试商户 sandbox、支付/商务回调端点与测试密钥。
7. relay/node 测试对象、node tag、`NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS`。
8. 监控/日志/告警端点与责任人。
9. 回滚 commit + 镜像 digest、执行人与演练记录。
10. 部署负责人、执行窗口、变更记录，以及部署后的验收授权。

逐键输入格式见 `docs/audit/R10_STAGING_MANUAL_INPUT_CHECKLIST.md`。

## 7. 本地验证命令

```bash
# 不依赖主机/密钥的检查器自检
python3 scripts/staging/staging_preflight.py --self-test
python3 scripts/staging/backup_restore_drill.py --self-test

# 所有者填好预发 env 文件之后（示例路径）
python3 scripts/staging/staging_preflight.py \
  --env-file /etc/popopx-service-suite/env \
  --online --require-node --node-probe

# 预发数据库就位后执行备份/恢复演练
python3 scripts/staging/backup_restore_drill.py \
  --db /var/lib/popopx-service-suite/staging/gateway.db \
  --backup-dir /var/backups/popopx-service-suite/staging
```

在预发 env 文件仍是模板或含占位符时，预检会返回非零并以键名报告缺口，不会连接任何主机。

## 8. 结论

**`BLOCKED_STAGING_PREREQUISITES`**

本轮已把“无需外部凭据即可在仓库内完成”的部分补齐为模板、准入预检和备份/恢复演练工具；
但 R10 的实质前置条件——Environment、主机、TLS、secrets、数据库/备份目标、测试商户、relay/node、
监控、回滚目标和执行窗口——仍全部缺失。未创建 tag/Release，未部署预发/生产。所有者在
`docs/audit/R10_STAGING_MANUAL_INPUT_CHECKLIST.md` 中一次性提供外部输入后，才能从 R10 续跑。
