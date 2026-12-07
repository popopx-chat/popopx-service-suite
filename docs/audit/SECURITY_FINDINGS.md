# SECURITY FINDINGS — POPOPX Service Suite

- 日期：2026-12-07
- 基线：见 `docs/audit/BASELINE.md`（`main@e5c5395`，self-test 3460/40，pytest 125）
- 分级：P0 = 密钥泄露/数据泄露/越权/资金错误/密码学失效/远程控制风险；P1 = 业务边界、
  隐私、可靠性；P2 = 工程质量与运维。
- 状态：`open` / `fixed` / `accepted`（明确接受并记录残余风险）/ `deferred`（暂缓，
  含原因）/ `needs-decision`（架构或协议变更，需人工确认）。
- 每一条都带 file:line 证据；标注"待验证"的内容不作为事实引用。

---

## P0

### P0-01-01 生产模式缺失：vault key 可选，秘密可静默明文落库
- 证据：`gateway/app/config.py:516-523`（`POPOPX_VAULT_KEY` 为空则不报错）；
  `gateway/app/vault.py` 的 `SecretBox(enabled=False)`（未配置时 `seal()` 原样返回）；
  `docs`/README 自述 vault 为可选能力。
- 影响：生产部署忘记配置密钥时，`opaque_invite_codec`、PRIVACY 插件、
  `slack_discord` 等依赖 vault 的列以明文写入 SQLite，且没有任何启动阻断或显著告警。
- 修复：引入 `POPOPX_ENV`（`development|production`）；生产模式缺少/非法私有钥时
  `ConfigError` 拒绝启动；开发模式显式告警。见 `gateway/app/security_checks.py` 与
  `config.py`。
- 关联：P0-07-01、P0-01-02。

### P0-01-02 加密格式无密钥版本、无轮换；迁移程序无 dry-run/备份
- 证据：`gateway/app/vault.py:60` 单一 `vault1:` 前缀，密文不携带 key id；
  `gateway/app/main.py:8096-8115` `--migrate-secrets` 只做"明文→密封"，无 `--dry-run`，
  无迁移前备份。
- 影响：一旦更换 `POPOPX_VAULT_KEY`，旧密文无法区分"用哪把钥匙"，无法安全轮换；
  迁移失败没有回滚路径。
- 修复：`vault2:<keyid>:<blob>` 格式（key id = SHA-256(key) 前 16 hex）；`SecretBox`
  支持 active + old key ring；`vault1:` 按 active→old 顺序兼容读取；`migrate_secrets`
  增加 `--dry-run`、默认 SQLite 备份 + `integrity_check`、按表统计与失败记录、
  乐观锁保证失败不覆盖原值。旧数据始终可读；轮换失败不回写。
- 关联：文档 `docs/operations/DATABASE_MIGRATION.md`、`docs/security/CRYPTOGRAPHY_REVIEW.md`。

### P0-02-01 Agent WebSocket 无认证且网关允许任意 `ws://` 主机
- 证据：`gateway/app/config.py:527` 接受任意 host 的 `ws//wss://`；
  `gateway/app/agent_bridge.py` 文档自述节点 WS API 无认证、仅应本机；
  `agent_bridge.py:966` 连接参数（`max_size=16MiB`、ping 20s）。
- 影响：把 `POPOPX_NODE_WS_URL` 配成 `ws://<公网IP>:5225` 会把无认证、明文、
  可远程控制的节点 API 暴露到网络；协议本身无法加认证。
- 修复：启动校验：`ws://` 仅允许 loopback；非 loopback 必须 `wss://` 且显式
  `POPOPX_NODE_ALLOW_REMOTE=1`；生产模式默认拒绝远程。文档明确"wss 只是 TLS，
  不等于认证"，兼容性限制写入 DEPLOYMENT_SECURITY.md 与 THREAT_MODEL.md。
- 关联：P0-07-01。

### P0-03-01 反向代理信任过宽：`forwarded_allow_ips="*"` 可伪造客户端 IP
- 证据：`gateway/app/main.py:8191-8199`（`proxy_headers=True`、
  `forwarded_allow_ips="*"`）；受影响的决策点为 `main.py:5078-5088`
  `catalog_local_only()`（5 条目录写路由仅允许 loopback）。
- 影响：任何能访问网关的客户端发送 `X-Forwarded-For: 127.0.0.1` 即被 uvicorn 采信，
  绕过目录写路由的"仅本机"限制；若网关前置了非本机代理，所有基于 IP 的判断失真。
- 修复：新增 `POPOPX_TRUSTED_PROXIES`（IP/CIDR 列表）；未配置时 `proxy_headers=False`
  （不采信任何 XFF）；生产模式拒绝 `*`/`0.0.0.0/0`；启动日志打印信任链摘要（不含秘密）。
- 关联：P0-03-02、P0-07-01。

### P0-03-02 无 Host / Origin 校验
- 证据：`main.py` 全文件无 `Host` 校验、无 `Origin` 读取、无 `CORSMiddleware`
  （grep 零命中）；`admin_gate`（`main.py:3886-3997`）只做凭证/作用域。
- 影响：DNS 重绑定/恶意反代可让浏览器以攻击者域名访问控制台并携带 cookie/令牌；
  跨站页面可向 `?token=` 端点发起请求（配合查询参数令牌）。
- 修复：新增安全中间件：
  - `POPOPX_ALLOWED_HOSTS` 配置后强制 `Host` 精确匹配（生产模式未配置时按
    `PUBLIC_BASE_URL` + 本机回环派生）；
  - 任何携带 `Origin` 的请求必须"同源"（Origin 的 scheme/host/port == 请求 Host/
    scheme）或命中允许集合，否则 403；
  - 全响应加 `Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`、
    `X-Frame-Options: DENY`（压低 `?token=` 经 Referer / iframe 的泄露面）。
- 兼容性：非浏览器客户端不发 Origin，不受影响；跨域浏览器调用从未被 CORS 支持。

### P0-04-01 管理面审计结论：未发现越权缺陷（正向记录）
- 核对：`admin_required`（`main.py:3728-3780`）默认拒绝；`/api/v1/admin/*`
  root-only（`main.py:4133-4218`、`5105`、`5236`、`5348`）；`pxa_` 作用域为闭集且
  `core:admin` 不可授予（`admin_auth.py` 的 `parse_scope`）；`pxs_` 服务令牌按
  `ADMIN_PLUGIN_PREFIXES` 隔离并写审计（`main.py:3917-3938`）；吊销/过期即时生效。
- 残余：查询参数令牌（`admin_auth.py:205-222`）会进入前置代理访问日志；通过
  Referrer-Policy 与部署文档缓解，保留语法以免破坏既有脚本（API 兼容性要求）。
- 本轮补充测试：见 `gateway/tests/test_security_hardening.py`（伪造 XFF 不改身份、
  跨插件作用域 403、吊销后 401）。

### P0-05-01 `open_envelope` 不校验/不绑定 epoch
- 证据：`gateway/app/crypto_service.py:1133` `epoch = int(envelope["epoch"])`
  无范围校验；解密只用调用方传入的 `epoch_key`，不校验 envelope epoch 与 key 所属
  epoch 一致（对比写侧 `epoch_secret_plaintext` 在 `crypto_service.py:1067` 做定界）。
- 影响：持有旧 epoch key 的一方可让旧 envelope 通过验签解密（"拒绝过期 key/消息/
  epoch"要求未满足）。服务端封装路径由 `main.py` 的吊销表兜底，但 reference/客户端
  路径没有防线。
- 修复：`open_envelope(..., expected_epoch=None)`；epoch 必须为 `1..2**31-1` 的整数；
  传入 `expected_epoch` 时严格相等，否则 `EcoError("epoch_mismatch")`。presets 与
  测试在已知 epoch 处传入该参数。纯增量参数，不改变线格式。

### P0-05-02 卡片审计 seal：字段拼接无转义、无时间窗、生产从未启用
- 证据：`crypto_service.py:955-957` `"%s|%s|%d|%d"`；`verify_card_seal`
  （`crypto_service.py:983-993`）无时间窗；`main.py:1049-1078` 的 cards INSERT
  将 `sig_hex` 硬编码 NULL，`seal_card` 无生产调用点。
- 影响：(a) `id="a|b", title="c"` 与 `id="a", title="b|c"` 产生同一 preimage；
  (b) 当前没有生产方写入 seal，文档中的"审计封印"能力实际不存在。
- 修复：preimage 对 `\` 与 `|` 做转义（生产无写入方，无兼容性代价）；
  `verify_card_seal` 增加可选 `max_age_ms`；文档如实标注"仅服务端审计用途、当前未启用"。
  是否启用写入（需要决定签名密钥来源与隐私含义）留作 `needs-decision`。

### P0-05-03 H5 签名 URL 在 ±300s 窗口内可重放
- 证据：`crypto_service.py:104`（`H5_MAX_SKEW_SECONDS = 300`）、`:939-945`
  （时间窗 + `compare_digest`，无 nonce 台账）。
- 影响：签名 URL 是 bearer 语义；窗口内被截获可重放。客户端协议不携带 nonce，
  服务端无法在不破坏页面刷新/多标签的前提下做一次性校验。
- 处理：`accepted`（记录残余风险）。缓解：300s 窗口、Referrer-Policy no-referrer、
  部署层对 `/api/v1/verifyH5Auth` 限流（写入 PRODUCTION_SECURITY_CHECKLIST 与
  DEPLOYMENT_SECURITY）。协议级 nonce 需要客户端联动，标记 `needs-decision`。

### P0-05-04 跨实现 fixture 工具在缺字段时静默跳过比对
- 证据：`crypto_service.py:1726-1728`（`if theirs is None: continue`）。
- 影响：fixture 缺 `aad`/`preimage` 时，交叉校验退化为"只打开成功"，无法证明两侧
  派生的 AAD/preimage 一致。
- 修复：缺字段改为 `fixture_incomplete` 错误；tamper 模式保持现有语义。

### P0-06-01 计费一致性与并发：未发现 P0 缺陷（正向记录）
- 核对：`charge`/`_charge_txn` 在 `BEGIN IMMEDIATE` 内完成余额检查+扣款+台账
  （`billing_service.py:446-593`）；`billing_ledger.idempotency_key UNIQUE`，
  IntegrityError 后回滚并按 key 回放（`_resolve_integrity`）；余额 CHECK(`>=0`)；
  退款/回收上限与钳制；self-test 含并发压测与"输家竞态"模拟。
- 残余：跨进程崩溃一致性依赖 SQLite 事务语义（已由 WAL + 单进程设计覆盖），
  不新增修改。

### P0-07-01 无生产安全启动检查
- 证据：`config.py` 无 `POPOPX_ENV`；DEBUG 仅警告（`config.py:602-603`）；无 DB 目录
  权限检查；无弱代理/Host 配置拒绝；无"生产必须 vault key"。
- 修复：新增 `gateway/app/security_checks.py`，集中执行 §P0-01/02/03 与下列检查，
  生产模式聚合报错（一次性列出全部问题，绝不回显秘密值）：
  vault key、admin token 强度、DEBUG、trusted proxies 宽度、node 远程约束、
  DB 文件/目录权限（组/其他可写拒绝，世界可读告警）、H5 secret 长度、public URL 协议。
- 交付：`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`。

---

## P1

### P1-07-01 数据库迁移无预迁移备份与完整性校验
- 证据：`gateway/app/database.py` `_migrate`/`_ensure_bootstrapped` 直接执行
  v1→v2→v3 重建，无备份；`grep -n "backup"` 零命中。
- 修复：迁移前用 SQLite backup API 生成 `<db>.pre-migration-v<N>-<UTC>.bak`，
  备份后 `PRAGMA integrity_check` 必须为 ok，否则拒绝迁移；新文件 chmod 0600；
  备份失败即中止（fail-closed）。见 `docs/operations/DATABASE_MIGRATION.md`。

### P1-08-01 Outbox：`in_flight` 孤儿与重复入队
- 证据：`main.py:1470` 只排空 `status='queued'`；进程在 `main.py:1507-1510`
  领取后崩溃会永久留下 `in_flight`；`enqueue`（`main.py:1426-1452`）无唯一约束。
- 修复：启动与每次 drain 前把超过阈值（10 分钟）的 `in_flight` 重新排队
  （保留 attempts，达到上限则 abandoned）；enqueue 的幂等由计费键在投递时兜底，
  重复发送风险记录为残余（`accepted`，加文档与后续 schema 迁移建议）。
- 关联：P1-07（schema 变更需迁移）。

### P1-09-01 核心路由请求体无上限
- 证据：`main.py:3692-3710`（`await request.body()` 无界）；
  `main.py:5337/5349/5416` webhook 自读原始体。
- 修复：统一有界读取（JSON 上限 1 MiB → 413 `body_too_large`；原始 webhook 上限
  512 KiB，保留适配器自身 256 KiB 语义）；`Content-Length` 先判后读，流式累计。
- 关联：P1-02（webhook 大小门）。

### P1-09-02 公开端点无网关层限流
- 证据：仅 AI 插件按联系人限流（`ai_agent_plugin.py:1104-1154`）；`verifyH5Auth`
  的限流注释把责任推给 nginx（`main.py:4027-4029`）；`/api/catalog/services*`、
  两个 webhook 无网关限流。
- 处理：`deferred`（部署职责）：单进程内存限流在多副本/重启下语义弱，且网关已有
  nginx 前置规范。交付 `PRODUCTION_SECURITY_CHECKLIST.md` 的强制 nginx `limit_req`
  配置与验证命令；若后续需要内置限流，应基于 P0-03 修复后的可信客户端 IP 实现。

### P1-01-01 插件隔离为"进程内信任"，无沙箱
- 证据：插件与网关同进程、同一 DB 句柄（`plugins/__init__.py` 的 `Deps`）；
  隔离手段是 toggle / meter / `url_prefix` ACL / `callback_kinds`，不是安全边界。
- 处理：`needs-decision`（真正的进程/容器隔离是架构变更）。文档写明"只安装可信
  插件"，THREAT_MODEL 记录为残余风险。

### P1-02-01 商务 webhook 无时间戳窗口
- 证据：Shopify/Woo base64 HMAC 不携带时间戳（`connectors/__init__.py:177-191`）；
  依靠 `commerce_events` 主键 + 单向状态机（`commerce_adapter.py:538-588`）。
- 处理：`accepted`；文档说明"重放受事件 ID 与状态单调性保护，不提供时间窗"。

### P1-03-01 web3 RPC URL 无 SSRF 护栏（仅环境变量）
- 证据：`web3_bridge_plugin.py:2288-2294` 直接 `httpx.post(url)`；URL 仅来自
  `config.web3_evm_rpc_url`/`web3_solana_rpc_url`（`config.py:563-564`，默认公网
  https，允许 http）。
- 修复（部分）：生产模式拒绝非 loopback 的 `http://` RPC；拒绝对 metadata 字面量
  地址；文档记录"配置面=管理员信任边界，运行期不做 DNS 钉 IP"。
- 关联：P0-07-01。

### P1-03-02 DAV `allow_private` + http 会明文发送 Basic 凭据
- 证据：`connectors.py:339-340`（仅当全部地址私有才允许 http）；
  carddav/caldav 保存 Basic 凭据。
- 处理：`accepted`（管理员显式 opt-in 的自托管场景）；文档警告"LAN 明文凭据仅限
  受信网段"；生产 checklist 要求该开关与网络分段配合。

### P1-05-01 AI 插件：无工具调用（好），但模型响应无字节上限
- 证据：请求体仅 4 键（`ai_agent_plugin.py:937-949`），无 tools/exec；
  响应 `response.json()` 前无大小门（`ai_agent_plugin.py:1280-1318`）。
- 处理：模型端点由管理员配置（可信边界）；响应上限列入 P2-05 测试与后续加固，
  当前 `deferred`（httpx 流式改造需评估测试替身）。

---

## P2

| ID | 发现 | 证据 | 状态 |
|---|---|---|---|
| P2-01-01 | 新配置键必须同步 `.env.example` 与自测漂移门 | `config.py` self_test 的 `env.example` 漂移断言 | 随 P0 修复同步 |
| P2-02-01 | 无请求 ID / 结构化日志；审计只记 path（刻意） | `admin_auth.record_audit`、`main.py` 日志点 | deferred（记录） |
| P2-03-01 | 错误体基本统一（`GatewayError`），插件边界需逐点核对 | `main.py` exception handlers | accepted（本轮核对） |
| P2-04-01 | README 双语/CHANGELOG 计数必须随测试变化同步 | `README.md:908-922`、CI 门禁 | 本轮同步 |
| P2-05-01 | 测试分层：安全/并发/密码学回归缺少独立 pytest 文件 | `gateway/tests/` | 本轮新增 `test_security_hardening.py` |
| P2-06-01 | 依赖区间阻挡安全修复（cryptography `<46.0`、fastapi/starlette 代际） | `gateway/requirements.txt`；pip-audit 结果 | needs-decision（升级矩阵见 CHANGELOG/报告） |
| P2-07-01 | 部署/备份/恢复/回滚文档缺失 | 本审计 | 本轮交付 3 份 operations 文档 |
| P2-08-01 | 无 CSP/安全响应头 | `main.py` 响应构造 | 本轮加最小安全头；CSP 完整策略 deferred |
