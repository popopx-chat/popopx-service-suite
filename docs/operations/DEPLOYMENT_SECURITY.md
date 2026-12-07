# DEPLOYMENT SECURITY — POPOPX Service Suite

- 适用：Ubuntu 22.04 systemd 原生安装、macOS 13+ launchd 原生安装、Docker Compose（开发/容器路径）。
- 配套：`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`（逐项勾选）、
  `docs/operations/DATABASE_MIGRATION.md`（升级）、`docs/operations/BACKUP_AND_RESTORE.md`。

## 1. 支持面与路径

| 路径 | 单元/标签 | env 文件 | 状态目录 |
|---|---|---|---|
| Ubuntu 原生（`install_ubuntu22.sh`） | `popopx-gateway.service` | `/etc/popopx-service-suite/env`（`EnvironmentFile=`） | `/var/lib/popopx-service-suite` |
| macOS 原生（`install_macos.sh`） | `com.popopx.gateway` | `/usr/local/etc/popopx-service-suite/env`（plist 只导出 `POPOPX_ENV_FILE`） | `/usr/local/var/popopx-service-suite` |
| Docker Compose | `popopx-gateway`（`network_mode: host`） | `.env`/compose `environment` | 命名卷 `suite-data` |

- 原生安装默认把网关绑到回环（`POPOPX_GATEWAY_HOST=127.0.0.1`，由安装器改写）；
  `.env.example` 的 `0.0.0.0` 是给容器用的默认值，**不要**在原生生产机上照抄。
- compose 走 `network_mode: host` 且默认 `0.0.0.0:8080`：主机即边界，必须用云安全组/
  防火墙把 8080 限制为本机反代可访问，否则等于把无 TLS 的网关直接暴露。

## 2. 必须由反代提供的边界

网关自身不终止 TLS、不内置全局限流。生产必须：

1. TLS 终止在反代（nginx/Caddy/云 LB），`POPOPX_PUBLIC_BASE_URL=https://…`；
2. 反代地址写入 `POPOPX_TRUSTED_PROXIES`（精确 IP/CIDR）；未配置时网关
   `proxy_headers=False`，不采信任何 `X-Forwarded-*`；
3. 反代保留并正确设置 `Host` 头（Host 白名单依赖它），不要改写成内网名；
4. 对 `/api/v1/verifyH5Auth`、两个 webhook、`/api/catalog/*` 施加 `limit_req`
   （配置样例见 PRODUCTION_SECURITY_CHECKLIST §2）；
5. 不允许把 `?token=` 写进任何可被索引的页面或第三方引用。

Host/Origin 行为（`HostOriginMiddleware`）：

- 配置了 `POPOPX_ALLOWED_HOSTS` → 精确匹配（host 或 host:port）；
- 生产未配置 → 由 `PUBLIC_BASE_URL` 的主机 + `127.0.0.1`/`localhost` + 网关端口派生；
- 携带 `Origin` 的请求必须与请求 Host 同源或命中 public origin；`Origin: null` → 403；
- 所有响应（含 401/403/400/413 拒绝）都带 `Referrer-Policy: no-referrer`、
  `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`。

## 3. Node（agent/chat）放置

- 默认 `POPOPX_NODE_WS_URL=ws://127.0.0.1:5225`，网关与 node 同机。
- 跨机：必须 `wss://` + `POPOPX_NODE_ALLOW_REMOTE=1`，并且你确认 TLS 终止点可信。
  **wss 不提供认证**：node 的 WS API 本身无认证，这是上游协议限制，网关不会伪造认证。
- systemd 安装器还会部署 `popopx-node.service`；两者保持同机是默认的安全基线。

## 4. 秘密管理

- `POPOPX_VAULT_KEY` 是静态加密根：只存在于 env 文件（`0600`）或密钥管理系统的注入中；
  绝不进 Git、镜像层、命令行参数或工单。
- 轮换规范见 CRYPTOGRAPHY_REVIEW §1 与 DATABASE_MIGRATION §3；移除旧钥前必须完成
  一次 `--migrate-secrets` 且 `errors=0`。
- 生产 env 文件由安装器创建为 `0600`；`load_config` 对组/世界可读发出警告。

## 5. 升级步骤（原生）

1. **备份**：按 BACKUP_AND_RESTORE §2 生成已验证备份（升级路径还会自动做
   schema 迁移前备份，但手工备份是独立的一份）。
2. 拉取新代码到安装目录（安装器管理的 `src`）；安装/更新 venv 依赖。
3. `POPOPX_ENV=production` 时先跑 §PRODUCTION_SECURITY_CHECKLIST 的启动检查命令：
   失败就地修复，**不要**为了通过而放宽检查。
4. 重启单元（`systemctl restart popopx-gateway` / `launchctl kickstart -k`），
   观察日志无 `ConfigError`。
5. 若本次包含 vault 轮换：按 DATABASE_MIGRATION §3 执行 dry-run → 真迁移。
6. 跑上线后 10 分钟验证（只读探针）。
7. 回滚：停服 → 恢复备份 → 还原旧代码与 env → 启动 → 验证（见 DATABASE_MIGRATION §4）。

## 6. 兼容性影响（本轮发布）

| 变更 | 影响 | 需要客户端配合 |
|---|---|---|
| Host/Origin 校验 | 浏览器跨域调用从未被支持；非浏览器客户端不发 Origin | 否 |
| `POPOPX_TRUSTED_PROXIES` 生效 | 未配置时不再采信 XFF（更安全）；有反代的部署需显式配置 | 否（部署配置） |
| JSON 体 1 MiB / webhook 512 KiB 上限 | 超过即 413 `body_too_large` | 否（正常 payload 远小于上限） |
| `outbox.claimed_at_ms`（schema v4） | 启动自动迁移；旧行 NULL 视为过期声明 | 否 |
| `open_envelope(expected_epoch=…)` | 纯增量参数，线格式不变 | 否 |
| `vault2:` 密封格式 | 仅内部落库格式；`vault1:` 仍可读 | 否 |
| 生产缺 vault key/弱 token/DEBUG 等 | 生产拒启（这正是目的） | 部署必须配齐 env |

## 7. 明确不提供的能力（避免误解）

- 不为 node WS 提供认证或 mTLS 代理；跨机部署的安全性取决于你的 TLS 终止点与网络隔离。
- 不内置全局限流/防 DDoS；这是反代与云防护的职责。
- 不做运行期 DNS 钉 IP（连接器出站以配置白名单 + 管理员信任边界为准）。
- 插件不是沙箱；只安装可信插件。
