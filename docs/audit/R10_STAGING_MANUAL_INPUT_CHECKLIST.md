# R10 预发人工输入清单（精确键名、格式与目标位置）

- 日期：2026-12-08
- 适用基线：`main @ 93e1710361db862199d4e5720c3c64418e8ab992`
- 用途：所有者一次性提供 R10 所需的外部输入；本文件不是授权，不包含任何真实密钥。
- 当前状态：**`BLOCKED_STAGING_PREREQUISITES`**
- 配套工具：
  - `deploy/staging/staging.env.example`（占位模板）
  - `scripts/staging/staging_preflight.py`（准入预检）
  - `scripts/staging/backup_restore_drill.py`（备份/恢复演练）
  - `docs/audit/R10_STAGING_PREREQUISITES_AUDIT.md`（逐项盘点）

## 1. 先读：安全边界

1. **不要在聊天、Issue、PR、报告或 Git 中粘贴真实密钥、私钥、证书私钥、admin token 或生产凭据。**
   本清单只需要你确认“已放到哪个受控位置”，不需要回传值。
2. 预发凭据必须与生产隔离；不得复用生产数据库、支付密钥、relay/node 凭据或生产商户账号。
3. 不得把本地电脑、GitHub Actions runner、临时容器或本机 `docker-compose` 当作预发环境。
4. 不得创建空 Environment、占位 secrets 或虚假主机来“通过”预检；预检会拒绝占位符。
5. 域名、主机、TLS 证书、SSH/部署入口和测试商户由所有者控制；Qoder 不探测、不猜测未知主机。

## 2. A 组：GitHub 与基础设施（非 secret）

| 项目 | 建议名称 / 键 | 格式示例 | 目标位置 | 验收 |
|---|---|---|---|---|
| 预发 Environment | `staging` | GitHub Environment 名称 | 仓库 Settings → Environments | `gh api repos/<owner>/<repo>/environments` 回读名称 |
| 保护规则 | required reviewers / deployment branch / wait timer | 例如 `main` 或 `release/**`，1 名非作者审查者，等待 0–5 分钟 | Environment protection rules | 回读规则逐项一致 |
| 预发主机标识 | `STAGING_HOST_ID` | `<provider>/<region>/<instance-id>`（脱敏） | GitHub Environment variable 或变更单 | 主机、区域、服务名可追溯 |
| 部署入口 | `STAGING_DEPLOY_ENTRY` | `ssh://<user>@<host>:<port>` 或受控 agent/API 名称 | 所有者控制的部署系统 | 最小权限登录/调用验证记录 |
| 部署身份 | `STAGING_DEPLOY_IDENTITY` | 专用账号名（非管理员） | IAM/主机账号 | 权限清单与最小权限证明 |
| 执行窗口 | `STAGING_WINDOW_UTC` | `2026-12-XXTXX:XXZ/2026-12-XXTXX:XXZ` | 变更单 / Environment variable | 窗口获批记录 |
| 负责人 | `STAGING_DEPLOY_OWNER` | 姓名或值班账号 | 变更单 | 负责人确认 |
| 回滚执行人 | `STAGING_ROLLBACK_OWNER` | 姓名或值班账号 | 变更单 | 回滚演练记录 |
| 监控负责人 | `STAGING_MONITOR_OWNER` | 姓名或值班账号 | 监控系统 / 变更单 | 告警路由可验证 |

## 3. B 组：网关 env 文件（按目标位置注入，不在仓库提交）

### 3.1 目标位置

| 部署方式 | 目标路径 | 权限 | 说明 |
|---|---|---|---|
| Ubuntu 22.04 原生（`install_ubuntu22.sh`） | `/etc/popopx-service-suite/env` | `0600`，root 可读 | systemd `EnvironmentFile=` 的固定路径；安装器会生成一份，可用填好的 staging 版本替换 |
| macOS 原生（`install_macos.sh`） | `/usr/local/etc/popopx-service-suite/env` | `0600` | plist 只导出 `POPOPX_ENV_FILE` |
| Docker Compose | 主机上的 `env_file`（仓库外）或受控 secret 注入 | `0600` | 不要把填好的文件放回仓库；`docker-compose.yml` 的 `.env` 只是默认入口 |
| 其他受控平台 | 平台 secret manager 注入为环境变量 | 仅服务身份可读 | 必须能证明与生产隔离 |

> 本清单中的 `POPOPX_*` 键都由 `gateway/app/config.py` 读取。模板之外的未知键会被忽略，
> 因此请严格使用下列键名。

### 3.2 必填键（缺一即预检失败）

| 键 | 格式 / 示例（占位，不是真实值） | 说明 |
|---|---|---|
| `POPOPX_ENV` | `production` | 预发必须走 production 拒绝路径；不得用 `development` 或 `test` |
| `POPOPX_PUBLIC_BASE_URL` | `https://staging.<your-domain>` | 必须是 https、非 loopback；反代终止 TLS |
| `POPOPX_ALLOWED_HOSTS` | `staging.<your-domain>` | `host` 或 `host:port`，不得带 scheme/path/通配符；必须包含公网主机 |
| `POPOPX_TRUSTED_PROXIES` | `10.0.0.10/32` | 反向代理的精确 IP/CIDR；`*` 会被拒绝 |
| `POPOPX_ADMIN_TOKEN` | `openssl rand -hex 32` 生成（64 hex） | 不进聊天/报告；写入 env 文件或 secret |
| `POPOPX_VAULT_KEY` | `openssl rand -base64 32`（44 字符）或 64 hex | 32 字节；丢失会使已密封频道不可读 |
| `POPOPX_DB_PATH` | `/var/lib/popopx-service-suite/staging/gateway.db` | 绝对路径；目录私有；数据库 0600 |
| `POPOPX_NODE_WS_URL` | `ws://127.0.0.1:5225` 或 `wss://node.<your-domain>:5225` | 非 loopback 必须 `wss://` 且显式 opt-in |
| `POPOPX_NODE_ALLOW_REMOTE` | `0`（同机）或 `1`（受信 wss 终止点） | 只有跨机 wss 才设 `1` |

### 3.3 网关运行键（建议显式填写）

| 键 | 格式 / 示例 | 说明 |
|---|---|---|
| `POPOPX_GATEWAY_HOST` | `127.0.0.1` | 原生部署由反代转发；容器内可 `0.0.0.0`，但主机边界必须限流 |
| `POPOPX_GATEWAY_PORT` | `8080` | 与反代 upstream 一致 |
| `POPOPX_H5_SERVER_SECRET` | `openssl rand -hex 32` | 可空；非空必须 ≥16 字节 |
| `POPOPX_H5_REQUIRE_NONCE` | `0` | 预发保持 V1 兼容；不要在没有全量客户端升级前改 `1` |
| `POPOPX_LOG_LEVEL` | `INFO` | production 拒绝 `DEBUG` |
| `POPOPX_SERVICE_NAME` | `POPOPX 服务号` | 节点资料显示名 |
| `POPOPX_SERVICE_FULL_NAME` | `POPOPX Service Account` | 节点资料全名 |
| `POPOPX_SERVICE_ID` | `popopx.official` | `/healthz` 会回显；预检核对 |
| `POPOPX_NODE_SERVICE_REQUESTS` | `1` | 服务请求通道 |
| `POPOPX_NODE_SEND_FILES` | `0` | 预发默认不需要附件 |
| `POPOPX_CATALOG_LOCAL_WRITES` | `1` | 目录写操作只接受 loopback |

### 3.4 POPX-CP 计量键（保持默认即可）

`POPOPX_OFFICIAL_ED25519_PUBLIC_KEY=` 保持空，除非 `POPOPX_BILLING_REQUIRE_VOUCHER=1`。
若启用 voucher，公钥必须是官方 Ed25519 **公钥**的 base64；私钥永不进网关。

| 键 | 默认 |
|---|---|
| `POPOPX_BILLING_REQUIRE_VOUCHER` | `0` |
| `POPOPX_BILLING_SUSPEND_THRESHOLD` | `0` |
| `POPOPX_CP_PER_CARD` | `1` |
| `POPOPX_CP_PER_MENU_PUSH` | `1` |
| `POPOPX_CP_PER_KEY_ROTATION` | `2` |
| `POPOPX_CP_PER_AI_MESSAGE` | `5` |
| `POPOPX_CP_PER_ALERT` | `2` |
| `POPOPX_CP_PER_SSO_LOGIN` | `1` |
| `POPOPX_CP_PER_POLL` | `1` |
| `POPOPX_CP_PER_WEB3_EVENT` | `1` |
| `POPOPX_CP_PER_WORKFLOW_EVENT` | `1` |
| `POPOPX_CP_PER_CARDDAV_QUERY` | `1` |
| `POPOPX_CP_PER_CALDAV_QUERY` | `1` |
| `POPOPX_CP_PER_SLACK_DISCORD_EVENT` | `1` |

### 3.5 插件开关（预发最小面）

| 键 | 建议值 | 说明 |
|---|---|---|
| `POPOPX_PLUGIN_AI_AGENT` | `0` | 如启用，需提供 `POPOPX_AI_API_KEY`（secret）与 `POPOPX_AI_BASE_URL` |
| `POPOPX_PLUGIN_ALERT_OPS` | `1` | 需要告警接收端点与 token |
| `POPOPX_PLUGIN_PRIVACY_SSO` | `1` | 与 H5 secret 配合 |
| `POPOPX_PLUGIN_POLLS` | `1` | — |
| `POPOPX_PLUGIN_WEB3_BRIDGE` | `0` | 预发不访问公链 |
| `POPOPX_PLUGIN_WORKFLOW_WEBHOOK` | `0` | 需要时再开 |
| `POPOPX_PLUGIN_CARDDAV_CONNECTOR` | `0` | 需要测试 DAV 时再开 |
| `POPOPX_PLUGIN_CALDAV_CONNECTOR` | `0` | 同上 |
| `POPOPX_PLUGIN_SLACK_DISCORD` | `0` | 需要测试时再开 |

### 3.6 告警与商业连接器键（secret，按需）

| 键 | 格式 / 示例 | 目标位置 |
|---|---|---|
| `POPOPX_ALERT_WEBHOOK_TOKEN` | `openssl rand -hex 32` | env 文件 / Environment secret |
| `POPOPX_ALERT_WEBHOOK_SECRET` | ≥16 字节 HMAC secret | 同上；可选第二因子 |
| `POPOPX_ALERT_MIN_SEVERITY` | `warning` | env 文件 |
| `POPOPX_ALERT_RESOLVE_KEYWORDS` | `确认,已处理,ack,resolve` | env 文件 |
| `POPOPX_PAYMENT_WEBHOOK_SECRET` | Stripe test mode 的 `whsec_...`（≥16 字节） | env 文件 / Environment secret |
| `POPOPX_COMMERCE_WEBHOOK_SECRET` | Shopify/Woo 测试店的 webhook secret（≥16 字节） | 同上 |
| `POPOPX_BOOKING_WEBHOOK_URL` | `https://<test-merchant>/<booking-hook>` | env 文件；与下一项成对 |
| `POPOPX_BOOKING_WEBHOOK_SECRET` | ≥16 字节 HMAC secret | 与 URL 成对；空则使用内置 demo |
| `POPOPX_CONNECTOR_ALLOWED_DOMAINS` | `shop-staging.<domain>,docs-staging.<domain>` | 精确裸主机名；不允许 scheme/port/通配符 |
| `POPOPX_AI_API_KEY` | 仅 AI 插件启用时；测试 key | 不要用生产 key |

## 4. C 组：宿主安装器 / node / relay（不是网关 env）

这些值由 `install_ubuntu22.sh`、`install_macos.sh` 或 `/etc/default/popopx-node` 使用，
不写入网关 env 文件。

| 项目 | 键 / 参数 | 格式示例 | 目标位置 | 验收 |
|---|---|---|---|---|
| node release tag | `POPOPX_NODE_VERSION` 或 `--node-version` | `vX.Y.Z-popopx.N`（禁止 `latest`） | 安装命令 / 变更单 | 二进制版本与 SHA256 记录 |
| node 二进制 | `POPOPX_NODE_BIN` 或 `--node-bin` | `/usr/local/bin/popopx-chat` | 主机 | 可执行、版本匹配 |
| 容器镜像 | `POPOPX_NODE_IMAGE`（compose profile） | `<registry>/<image>@sha256:<digest>` | 主机 compose env / secret manager | digest 固定，非 `:latest` |
| SMP relay | `NODE_SMP_SERVERS` | `smp://<PUBLIC_KEY>=@<host>,<onion>.onion[:port]`，空格分隔多个 | `/etc/default/popopx-node` | node 日志连接成功；失败路径也记录 |
| XFTP relay | `NODE_XFTP_SERVERS` | 与 `NODE_SMP_SERVERS` 同形，`xftp://` 前缀 | 同上 | 同上 |
| relay 测试对象 | `STAGING_RELAY_TEST_ID` | 测试 relay 的脱敏标识 | 变更单 | 连接/断开记录 |
| node 测试对象 | `STAGING_NODE_TEST_ID` | 测试 node 的脱敏标识 | 变更单 | 连接/重连记录 |

说明：`NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` 为空时继承 node 二进制内置的 popopx.chat
双栈预设；预发若要可重复，建议显式固定测试 relay，不要把生产流量混入。

## 5. D 组：数据库、备份、监控与测试商户（非 gateway env 的运行数据）

| 项目 | 建议键 | 格式示例 | 目标位置 | 验收 |
|---|---|---|---|---|
| 数据库目录 | `STAGING_DB_DIR` | `/var/lib/popopx-service-suite/staging` | 预发主机 | 0700，服务身份可写 |
| 数据库文件 | `POPOPX_DB_PATH` | `/var/lib/popopx-service-suite/staging/gateway.db` | 网关 env | 0600，`PRAGMA integrity_check=ok` |
| 备份目标 | `STAGING_BACKUP_TARGET` | `/var/backups/popopx-service-suite/staging` 或 `<bucket>/<prefix>` | 备份系统 | 可写、与生产隔离 |
| 保留策略 | `STAGING_BACKUP_RETENTION_DAYS` | `14` | 备份系统 | 实际保留策略回读 |
| RPO / RTO | `STAGING_RPO_MINUTES` / `STAGING_RTO_MINUTES` | `60` / `240` | 变更单 | 演练结果满足 |
| 恢复演练时间 | `STAGING_RESTORE_DRILL_AT` | `2026-12-XXTXX:XXZ` | 变更单 | `backup_restore_drill.py` 输出 |
| 监控端点 | `STAGING_MONITORING_ENDPOINT` | `https://<monitoring>/<path>` | 监控系统 | 指标/日志可查 |
| 告警接收人 | `STAGING_ALERT_OWNER` | 姓名/值班账号 | 监控系统 | 测试告警送达 |
| 支付 sandbox | `STAGING_PAYMENT_PROVIDER` / `STAGING_MERCHANT_ACCOUNT_ID` | `stripe-test` / `<test-account-id>` | 支付控制台 | 明确 test mode，非 live |
| Stripe webhook | `POPOPX_PAYMENT_WEBHOOK_SECRET` | `whsec_<test>` | 网关 env / secret | 测试事件签名通过 |
| Shopify/Woo | `POPOPX_COMMERCE_WEBHOOK_SECRET` + `POPOPX_CONNECTOR_ALLOWED_DOMAINS` | test store host + secret | 网关 env / secret | 测试订单/回调通过 |
| 预订测试 | `POPOPX_BOOKING_WEBHOOK_URL` / `POPOPX_BOOKING_WEBHOOK_SECRET` | `https://<test-merchant>/booking` + secret | 网关 env / secret | 双向 HMAC 通过 |

## 6. E 组：版本与回滚记录

| 项目 | 建议键 | 格式示例 | 目标位置 |
|---|---|---|---|
| 部署 commit | `STAGING_DEPLOY_COMMIT` | 40 位 SHA，例如 `93e1710361db862199d4e5720c3c64418e8ab992`（基线，部署时以冻结点为准） | 变更单 |
| 网关镜像 | `STAGING_IMAGE_DIGEST` | `sha256:<digest>` | registry / 变更单 |
| Python | `STAGING_PYTHON_VERSION` | `3.11.x` | 主机记录 |
| 依赖 lock | `STAGING_REQUIREMENTS_LOCK_SHA` | `sha256:<lock-file-hash>` | 主机 `/opt/.../requirements.lock` |
| node tag | `STAGING_NODE_VERSION` | `vX.Y.Z-popopx.N` | 主机 / 变更单 |
| 回滚 commit | `STAGING_ROLLBACK_COMMIT` | 上一个已验证 SHA | 变更单 |
| 回滚镜像 | `STAGING_ROLLBACK_DIGEST` | `sha256:<digest>` | registry |
| 回滚验证 | `STAGING_ROLLBACK_STEPS` | `/healthz`、登录、回调、DB `integrity_check` | 变更单 |

## 7. 建议的 GitHub Environment secrets / variables 名称

如果使用 GitHub Environment 受控部署，建议（名称可调整，但必须记录实际名称）：

**Secrets（只回读名称，不输出值）**

- `STAGING_SSH_PRIVATE_KEY`（或等价的受控部署凭据）
- `STAGING_ENV_FILE_B64`（若部署流程需要把完整 env 文件写到主机；否则改用主机侧 secret manager）
- `STAGING_BACKUP_CREDENTIAL`（若备份目标需要凭据）
- `STAGING_PAYMENT_WEBHOOK_SECRET`、`STAGING_COMMERCE_WEBHOOK_SECRET`（若不在 env 文件中）

**Variables（非 secret）**

- `STAGING_PUBLIC_BASE_URL`
- `STAGING_HOST_ID`
- `STAGING_DEPLOY_IDENTITY`
- `STAGING_WINDOW_UTC`

> 不得创建空 Environment 或占位 secret 来“占位”。没有真实值时，让 Environment 保持不存在。

## 8. 填好后如何验证

```bash
# 1) 在预发主机上确认 env 文件权限
stat -c '%a %U:%G %n' /etc/popopx-service-suite/env   # 期望 600 root:root
# macOS: stat -f '%OLp %Su:%Sg %N' /usr/local/etc/popopx-service-suite/env

# 2) 静态 + 网关加载器校验（不联网）
python3 scripts/staging/staging_preflight.py \
  --env-file /etc/popopx-service-suite/env

# 3) 部署并启动后，做只读在线校验
python3 scripts/staging/staging_preflight.py \
  --env-file /etc/popopx-service-suite/env \
  --online --require-node --node-probe

# 4) 数据库备份/恢复演练
python3 scripts/staging/backup_restore_drill.py \
  --db /var/lib/popopx-service-suite/staging/gateway.db \
  --backup-dir /var/backups/popopx-service-suite/staging
```

预检返回非零时，按输出中的键名修复；它不会打印 secret 值，也不会连接未知主机。
在线检查只读调用 `/healthz`、`/api/v1/status`、`/api/v1/channels`、`/api/catalog/services`；
支付回调、零知识频道信封路由、回滚演练仍需按 `STAGING_EXECUTION_REQUEST.md` 的 A–H 项单独验收。

## 9. 仍然不能由本清单解除的事项

- 创建 GitHub Environment/保护规则本身（必须由所有者操作）。
- 真实主机、域名、TLS 证书、SSH/agent 入口与最小权限身份。
- 真实测试商户 sandbox、支付回调端点与测试密钥。
- 真实 relay/node 测试对象与 `.onion` 可达性。
- 真实备份存储、监控/日志/告警系统。
- 部署窗口、负责人、回滚执行人与验收授权。

在这些输入到位并由所有者明确授权之前，状态保持 **`BLOCKED_STAGING_PREREQUISITES`**，
不创建 `v1.2.0` tag/Release，不部署预发/生产。
