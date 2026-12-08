# PRODUCTION SECURITY CHECKLIST — POPOPX Service Suite

- 适用版本：`main` ≥ `e5c5395` + 本轮安全加固（工作树，2026-12-07 实测）
- 原则：本清单的每一项都对应代码里的一个强制点或一条可验证命令。打勾依据是命令输出，
  不是"应该没问题"。
- 生产模式由 `POPOPX_ENV=production` 打开；`security_checks.production_findings()` 会把
  下列第 1 节的失败项**一次性**聚合为 `ConfigError`，进程拒绝启动。开发/测试模式刻意不检查
  （笔记本与 CI 必须能在没有 vault key 时启动）。

## 1. 启动即拒绝的硬性条件（`app/security_checks.py`）

逐项确认 `POPOPX_ENV=production` 时以下全部成立，任何一项不满足都会拒启：

| # | 条件 | 判定 |
|---|---|---|
| 1 | `POPOPX_VAULT_KEY` 非空且可解析为 32 字节（hex 64 字符或 base64） | 缺失 → `ConfigError` |
| 2 | `POPOPX_ADMIN_TOKEN` ≥ 24 字符，且不是示例值 | 同上 |
| 3 | `POPOPX_LOG_LEVEL` ≠ `DEBUG`（DEBUG 会记录消息体） | 同上 |
| 4 | `POPOPX_TRUSTED_PROXIES` 不含 `*`、不含前缀长度 0 的网段（`0.0.0.0/0`、`::/0`） | 同上 |
| 5 | `POPOPX_NODE_WS_URL` 指向非 loopback 时：必须 `wss://` **且** `POPOPX_NODE_ALLOW_REMOTE=1` | 同上 |
| 6 | `POPOPX_PUBLIC_BASE_URL` 为 `https://`（loopback http 例外，仅用于本机冒烟） | 同上 |
| 7 | 数据库目录与数据库文件不可被组/其他用户写（mode & 0o022 == 0） | 同上 |
| 8 | 数据库文件世界可读时只告警；请 `chmod 600` | 警告 |
| 9 | `POPOPX_H5_SERVER_SECRET` 留空或 ≥16 字节（1–15 字节是配置事故） | 拒启 |
| 10 | 远程 node（wss + opt-in）额外警告："wss 只保护线路，不认证 peer" | 警告 |

验证命令（在部署机上、以服务账户执行）：

```bash
sudo -u popopx POPOPX_ENV_FILE=/etc/popopx-service-suite/env \
  /path/to/venv/bin/python -c 'from app.config import load_config; from app.security_checks import assert_production_ready; assert_production_ready(load_config())' \
  && echo "production checks OK"
```

> 注意：该命令会读取 env 文件但**不打印任何秘密值**；失败时输出只有键名、mode 与路径。

## 2. 网络与代理

- [ ] 网关只监听回环或仅经 TLS 反代暴露：生产必须显式设置 `POPOPX_GATEWAY_HOST=127.0.0.1`。注意代码与 `.env.example` 模板默认是 `0.0.0.0`（`config.py` 的 `gateway_host`），只有 macOS 安装器会改写为 `127.0.0.1`；裸跑模板或容器部署时须自行设置。
- [ ] 反代是唯一入口；`POPOPX_TRUSTED_PROXIES` 精确列出反代地址/CIDR（例如
      `127.0.0.1/32`），绝不使用 `*`。未配置时 uvicorn 以 `proxy_headers=False` 启动，
      **任何** `X-Forwarded-For` 都不被采信（`main.py` 的 `proxy_configured` 门）。
- [ ] `POPOPX_ALLOWED_HOSTS` 写明对外的 host（可含端口）：`gateway.example.com`。
      生产未配置时按 `POPOPX_PUBLIC_BASE_URL` + `127.0.0.1`/`localhost` + 网关端口派生。
- [ ] 任何携带 `Origin` 的请求必须与请求 Host 同源（scheme+host+port）或等于
      `PUBLIC_BASE_URL`；`Origin: null` 一律 403。非浏览器客户端不发 Origin，不受影响。
- [ ] 反代对敏感路径强制限流（见下），因为网关自身不内置限流（P1-09-02，部署职责）。

nginx 参考片段（限流按需调整速率；网关侧响应头已含 `Referrer-Policy: no-referrer`、
`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`）：

```nginx
limit_req_zone $binary_remote_addr zone=h5auth:10m rate=30r/m;
limit_req_zone $binary_remote_addr zone=webhook:10m rate=120r/m;
limit_req_zone $binary_remote_addr zone=catalog:10m rate=60r/m;

server {
    listen 443 ssl http2;
    server_name gateway.example.com;
    # ... TLS 配置 ...

    location = /api/v1/verifyH5Auth   { limit_req zone=h5auth burst=10 nodelay; proxy_pass http://127.0.0.1:8080; }
    location = /api/v1/connectors/payment/webhook  { limit_req zone=webhook burst=30 nodelay; proxy_pass http://127.0.0.1:8080; }
    location = /api/v1/connectors/commerce/webhook { limit_req zone=webhook burst=30 nodelay; proxy_pass http://127.0.0.1:8080; }
    location ^~ /api/catalog/        { limit_req zone=catalog burst=20 nodelay; proxy_pass http://127.0.0.1:8080; }
    location /                       { proxy_pass http://127.0.0.1:8080; }
}
```

验证限流生效：`for i in $(seq 1 60); do curl -s -o /dev/null -w '%{http_code}\n' -X POST https://gateway.example.com/api/v1/verifyH5Auth; done | sort | uniq -c`
——必须出现 429/503，否则说明限流没挂上。

## 3. 主机与文件系统

- [ ] 服务解释器为 **CPython 3.11**（D1：3.9 仅为 CI 兼容层，不支持生产；安装器与
      Dockerfile 已强制 3.11）。
- [ ] 数据库目录 `0700`、数据库文件 `0600`，属主为服务账户（启动检查会拒绝 0o022）。
- [ ] env 文件 `0600`，位于工作副本之外（Ubuntu `/etc/popopx-service-suite/env`，
      macOS `/usr/local/etc/popopx-service-suite/env`）；`load_config` 对组/世界可读
      发出 `is mode 0640; it holds POPOPX_ADMIN_TOKEN` 类警告。
- [ ] `POPOPX_VAULT_KEYS_OLD` 只在轮换过渡期设置，且只包含**仍需要读**的旧钥。
- [ ] 备份目录与数据库目录分离，`0700`；备份同样视为秘密材料（见 BACKUP_AND_RESTORE）。
- [ ] 服务账户无交互 shell；sudo 权限只在运维人员手里（本清单不替代主机加固基线）。

## 4. 秘密与令牌

- [ ] `POPOPX_ADMIN_TOKEN` 用 `openssl rand -hex 32` 生成；轮换时先加新、后删旧不可行
      （root token 只有一把）——按"改 env → 重启 → 旧 token 立即失效"的顺序，在维护窗口执行。
- [ ] 控制台/脚本优先用 `X-Admin-Token` 头；`?token=` 查询参数仅为兼容而保留，会进入
      反代访问日志，生产优先禁用（Referrer-Policy 只挡 Referrer，不挡日志）。
- [ ] 服务令牌（`pxs_`）按服务发放、可即时吊销；作用域为闭集，`core:admin` 不可授予。
- [ ] 支付/商务 webhook secret 各自独立且 ≥16 字节（建议 32；`load_config` 拒绝短于此），
      轮换后在对方平台同步更新。
- [ ] AI API key 只在 env 中、只由 AI 插件读取；模型端点由管理员指定（信任边界）。

## 5. 数据面与迁移

- [ ] 升级前先做一次已验证备份（`.bak` 必须通过 `PRAGMA integrity_check`）。
- [ ] 首次启用 vault：先 `--migrate-secrets --migrate-dry-run` 看统计，再执行真迁移
      （自动创建 `.pre-vault-migration-<UTC>.bak` 并打印路径）。见 DATABASE_MIGRATION.md。
- [ ] 轮换 vault key：新钥设为 active、旧钥放 `POPOPX_VAULT_KEYS_OLD` → 重启 → dry-run
      → 真迁移（re-seal）→ 从 `VAULT_KEYS_OLD` 移除旧钥 → 再重启。中途任何一步失败，
      旧钥仍在 ring 里，数据可读。
- [ ] outbox：确认 `queued` 不长期堆积；观察日志 `outbox: recovered N stale in_flight row(s)`。
      崩溃遗留的 `in_flight` 会在 10 分钟后自动重排（attempts ≥ 8 则 abandoned）。

## 6. 业务与协议边界（写进值班手册）

- [ ] Node WS API **无认证**：只允许 loopback；远程部署必须 wss + `NODE_ALLOW_REMOTE=1`
      并自证"TLS 终止点可信"。网关不提供、也不假装提供 node 侧认证。
- [ ] `POPOPX_NODE_WS_URL` 的主机名必须是 ASCII/A-label（`xn--…`）：非 ASCII 主机在
      config 加载即被拒绝（CVE-2026-63374 第一方路径约束，见 D1 文件）。
- [ ] H5 签名链接是 bearer 语义，±300 s 窗口内可重放（已接受残余风险，协议无 nonce）。
      依赖：反代限流 + 不把链接放进公开页面/日志。
- [ ] 支付 webhook 有 300 s 时间窗 + 主键幂等；商务 webhook 无时间窗，靠事件 ID +
      单向状态机（accepted）。两者都要求反代限流。
- [ ] 插件与网关同进程——只安装可信插件；插件开关默认关闭不等于安全边界。
- [ ] 卡片审计 seal 当前未启用写入（`needs-decision`），不要对外宣称存在该能力。

## 7. 上线后 10 分钟验证（全部只读）

```bash
BASE=https://gateway.example.com
TOKEN=...   # 从密钥管理取，不进 shell 历史

curl -sS -o /dev/null -w 'healthz %{http_code}\n' $BASE/healthz                     # 200
curl -sS -o /dev/null -w 'no-token %{http_code}\n' $BASE/api/v1/status              # 401
curl -sS -H "X-Admin-Token: $TOKEN" $BASE/api/v1/status | head -c 200               # ok:true
curl -sS -o /dev/null -w 'bad-host %{http_code}\n' -H 'Host: evil.example' $BASE/healthz   # 400
curl -sS -o /dev/null -w 'cross-origin %{http_code}\n' -H "Origin: https://evil.example" $BASE/healthz  # 403
curl -sS -o /dev/null -w 'origin-ok %{http_code}\n' -H "Origin: $BASE" $BASE/healthz      # 200
head -c 1100000 /dev/zero | curl -sS -o /dev/null -w 'big-body %{http_code}\n' \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' --data-binary @- \
  $BASE/api/v1/cards                                                                       # 413
curl -sSI $BASE/healthz | grep -iE 'referrer-policy|x-content-type-options|x-frame-options'
```

预期：`400/401/403/413` 只在对应行出现；三个安全头各出现一次。

## 8. 备份与恢复

按 `docs/operations/BACKUP_AND_RESTORE.md` 执行：每日已验证备份 + 每周恢复演练。
备份未通过 `integrity_check` 视为不存在；备份文件权限必须 `0600`。

## 9. 变更管理

- [ ] 任何新增 `POPOPX_*` 键必须同步 `.env.example`（自测有漂移门：读键集合必须被文档覆盖）。
- [ ] 任何自测/pytest 计数变化必须与 CI 门禁、README 双语计数同一次提交更新。
- [ ] 密码学格式、协议字段、迁移方式的变化属于"先停下、出方案、等确认"的高风险变更，
      不允许在常规提交里顺手改。
