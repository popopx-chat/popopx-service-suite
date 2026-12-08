# BASELINE — POPOPX Service Suite 安全基线（Phase 0）

- 审计日期：2026-12-07（Asia/Shanghai 工作环境）
- 仓库：`/Users/elliot/popopx-chat/popopx-service-suite`
- 分支 / 顶端提交：`main` / `e5c5395`（`chore(release): v1.1.0`）
- 工作区状态：干净；唯一未跟踪文件为任务书 `1207upprompt.md`
- 审计方式：只读代码走查 + 本机可复现测量。所有计数与行为均以本次实测为准；无法在本仓库内确认的项标记 **待验证**。

本文档只记录"当前是什么"。缺陷分类与修复计划见 `docs/audit/SECURITY_FINDINGS.md` 与
`docs/audit/REMEDIATION_TRACKER.md`。

---

## 1. 目录结构

```
.
├── gateway/                 # 唯一服务端运行时（FastAPI）
│   ├── app/                 # 网关核心：config、main、database、billing_service、
│   │   │                    # admin_auth、scoped_acl、vault、crypto_service、
│   │   │                    # agent_bridge、privacy、connectors、webhooks…
│   │   ├── plugins/         # 9 个插件（含 PLUGIN_SPEC 注册表）
│   │   └── static/index.html# 内置管理控制台（构建产物，单文件）
│   ├── connectors/          # payment / commerce / docs 连接器
│   ├── marketplace/         # 服务目录、manifest、计量
│   ├── presets/             # 官方预设（实用服务号、零知识频道、预约、审批…）
│   ├── security/            # scoped ACL（pxs_ 服务令牌）
│   ├── tests/               # pytest 125 例
│   ├── requirements.txt     # 运行时依赖（8 行含注释）
│   └── Dockerfile
├── console/                 # React+Vite+glisse 源码；构建到 gateway/app/static/
├── official_tools/          # 优惠券生成、Swift 密码学 oracle
├── scripts/ci/              # 链接自查等 CI 辅助脚本
├── install_macos.sh         # macOS launchd 安装器（默认 127.0.0.1）
├── install_ubuntu22.sh      # Ubuntu 安装器
├── docker-compose.yml
├── .env.example             # 64 个活动键
├── .github/workflows/ci.yml # 3.9 + 3.11 self-test、pytest、wheel-less 腿
├── README.md / README.cn.md / CHANGELOG.md
└── docs/                    # 本审计新增的文档目录
```

文档责任：`README.md` 为 GitHub 默认（英文），`README.cn.md` 为中文镜像；两者必须同一提交内同步
（本项目既有约束）。`CHANGELOG.md` 为英文。

---

## 2. 构建与测试基线（本机实测 2026-12-07）

| 项 | 结果 | 复现命令 |
|---|---|---|
| self-test | 见 §2.1 实测输出 | `cd gateway && ../.venv/bin/python -m app.main --self-test` |
| pytest | `125 passed in 5.11s` | `cd gateway && ../.venv/bin/python -m pytest` |
| 本机 Python | 3.9.6（项目根 `.venv`） | `.venv/bin/python -V` |
| CI Python 范围 | 3.9 / 3.11（`ubuntu-24.04`，`ubuntu-latest` 无 3.9） | `.github/workflows/ci.yml:12-25` |
| wheel-less 腿 | 3271 checks / 37 groups，3 个具名 SKIPPED | `.github/workflows/ci.yml:104` |
| 控制台构建产物 | `gateway/app/static/index.html`，1,335,990 字节 | 见 §8 |

CI 把计数当门禁：`.github/workflows/ci.yml:46` 断言
`self-test: 3460 checks passed across 40 groups`（不允许 SKIPPED），`:59` 断言
`^125 passed`，`:104` 断言 wheel-less 的 `3271/37`。任何自测计数变化必须在同一提交内更新
ci.yml 与 README 双语文案。

### 2.1 self-test 实测

命令与输出（本次会话；运行日志存 `/tmp/baseline_selftest.log`）：

```
cd gateway && ../.venv/bin/python -m app.main --self-test
…
self-test: 3460 checks passed across 40 groups
```

`--self-test` 覆盖 35 个模块（`main.py` 的 `SELF_TEST_MODULES`），另有 process/diagnostics
附加组。self-test 的设计目标：无 wheel 时降级到 3271/37，且 3 个 SKIPPED 必须具名
（`crypto_self_test` 6、`opaque_invite_self_test` 50、`http_self_test` 93；见 README 与 CI 注释）。

---

## 3. API 路由基线

- 声明路由：**98** 条（`python -m app.main --print-routes` 实测输出
  `routes: 98, all guarded or explicitly public`）。导出逻辑在 `main.py` 的
  `route_census()` / `assert_routes_are_gated()`（约 `main.py:5493-5642`）。
- 运行期挂载：默认插件开关下 **129** 条（128 APIRoute + 1 Route）。插件路由按
  `PLUGIN_SPEC` 动态 `include_router`，`route_census` 的 AST 统计看不见它们
  （`main.py` 自述盲区）。
- 公开路由：**9** 条，逐条理由写在 `main.py:5468-5490` 与 `PUBLIC_ROUTE_KEYS`（`main.py:5478`）：

  | 方法 | 路径 | 理由 |
  |---|---|---|
  | GET | `/healthz` | 存活探测，不返回敏感数据 |
  | GET | `/` | 控制台静态壳 |
  | GET | `/h5/{article_id}` | 手机 H5 页面（页面内签名校验） |
  | POST | `/api/v1/verifyH5Auth` | H5 签名校验（无速率限制，见 §11） |
  | POST | `/api/v1/workflows/trigger` | 工作流触发（token 作用域在插件内校验） |
  | GET | `/api/catalog/services` | 公开目录（仅已发布） |
  | GET | `/api/catalog/services/{service_id}` | 公开目录详情 |
  | POST | `/api/v1/connectors/payment/webhook` | 支付回调（HMAC 验签） |
  | POST | `/api/v1/connectors/commerce/webhook` | 电商回调（HMAC 验签/状态机） |

- 其余 `/api/v1/*`、`/api/v1/plugins/*`、`/api/catalog/services*` 全部经过
  `admin_gate` 中间件（`main.py:3886-3997`）与处理函数内的 `admin_required`
  （`main.py:3728-3780`）。启动时 `assert_routes_are_gated()` 拒绝未加守卫且不在公开
  清单中的声明路由（`main.py:5460`）。
- 插件公开豁免是窄集合：`PUBLIC_PLUGIN_SUFFIXES = ("/webhook","/verify","/callback")`
  （`main.py:3449`）与唯一模板路由 `GET /api/v1/plugins/sso/sessions/{session_id}`
  （`main.py:3462-3464`，二维码轮询）。

---

## 4. 数据库基线

- 引擎：SQLite（WAL）。`Database.connection()`：`isolation_level=None`、
  `journal_mode=WAL`、`foreign_keys=ON`、`busy_timeout`、`synchronous=NORMAL`、
  新库文件 `chmod 0600`（`app/database.py` 连接工厂）。
- 事务：读改写一律 `BEGIN IMMEDIATE`（`transaction(immediate=True)`，`database.py:1156`）。
- schema 版本：`SCHEMA_VERSION = 3`（`app/database.py:56`）；迁移由 `PRAGMA user_version`
  驱动，v1→v2（callbacks.status CHECK 扩宽）、v2→v3（catalog 生命周期）各自单事务原地重建。
  **迁移前没有自动备份**（`database.py` 内无 backup/bak 逻辑；见 §11 缺陷 P1-07）。
- 运行期表：默认配置启动后 **57** 张（本机实测 `sqlite_schema` 计数）。其中 56 张在
  `database.py` 的 `_DDL` 中声明，3 张 `web3_*` 表由 web3 插件模块创建。
- 关键表：`billing_account`（CHECK id=1、`balance>=0`）、`billing_ledger`
  （`idempotency_key UNIQUE`）、`callbacks`（`dedupe_key UNIQUE`）、`outbox`、
  `admin_tokens`/`admin_token_audit`（仅存 SHA-256+16 字符前缀）、`service_tokens`/
  `service_token_audit`、`channel_epochs`/`channel_members`、`payment_events`/
  `payment_sessions`/`payment_refunds`、`commerce_events`/`commerce_orders`、
  `data_lifecycle_*`、`workflow_*`、`vouchers` 等。
- 计费不变量：`balance == lifetime_granted - lifetime_spent`，账户单行（CHECK id=1），
  扣款在 `BEGIN IMMEDIATE` 事务内完成，幂等重放回放原结果
  （`app/billing_service.py` 的 `charge`/`_charge_txn`/`_resolve_integrity`）。

---

## 5. 插件注册表（`gateway/app/plugins/__init__.py:89-170`）

| plugin_id | url_prefix | toggle / meter | 默认 | callback_kinds |
|---|---|---|---|---|
| ai_agent | `/api/v1/plugins/ai` | ai_agent / ai_message | **on** | `text` |
| alert_ops | `/api/v1/plugins/alerts` | alert_ops / alert | **on** | `card_callback` |
| privacy_sso | `/api/v1/plugins/sso` | privacy_sso / sso_login | **on** | `sso_scan` |
| polls | `/api/v1/plugins/polls` | polls / poll | **on** | `card_callback` |
| web3_bridge | `/api/v1/plugins/web3` | web3_bridge / web3_event | off | `system` |
| workflow_webhook | `/api/v1/plugins/workflow` | workflow_webhook / workflow_event | off | `card_callback` |
| carddav_connector | `/api/v1/plugins/carddav` | carddav_connector / carddav_query | off | `()` |
| caldav_connector | `/api/v1/plugins/caldav` | caldav_connector / caldav_query | off | `()` |
| slack_discord | `/api/v1/plugins/slackdiscord` | slack_discord / slack_discord_event | off | `()` |

默认值定义在 `app/config.py:497-507`，被 self-test 固化。插件没有显式"权限声明"字段；
实际权限模型 = toggle + meter + `url_prefix`（ACL 资源键）+ `callback_kinds`。
插件路径无凭证一律 401（早于插件自己的 404）；`pxs_` 服务令牌按
`ADMIN_PLUGIN_PREFIXES` 映射插件作用域，越权 403 `insufficient_scope`
（`main.py:3917-3938`）。

---

## 6. 环境变量基线

`.env.example` 共 **64** 个活动键（`grep -c '^[A-Z_][A-Z0-9_]*='`）。self-test 强制
示例键集合与 `load_config` 读取键集合互为子集（唯一允许的差集是
`POPOPX_ENV_FILE` 与 `POPOPX_NODE_IMAGE`），且示例里的数值默认值必须等于真实默认值
（`config.py` 的 `self_test`）。

| 类别 | 键 |
|---|---|
| 必填/核心 | `POPOPX_ADMIN_TOKEN`、`POPOPX_PUBLIC_BASE_URL`、`POPOPX_DB_PATH`、`POPOPX_SERVICE_ID` |
| 监听 | `POPOPX_GATEWAY_HOST`、`POPOPX_GATEWAY_PORT` |
| 节点 | `POPOPX_NODE_WS_URL`、`POPOPX_NODE_RECONNECT_SECONDS`、`POPOPX_NODE_COMMAND_TIMEOUT_SECONDS`、`POPOPX_NODE_SERVICE_REQUESTS`、`POPOPX_NODE_SEND_FILES`、`POPOPX_NODE_IMAGE` |
| 加密/密钥 | `POPOPX_VAULT_KEY`、`POPOPX_H5_SERVER_SECRET`、`POPOPX_OFFICIAL_ED25519_PUBLIC_KEY`、`POPOPX_PAYMENT_WEBHOOK_SECRET`、`POPOPX_COMMERCE_WEBHOOK_SECRET`、`POPOPX_BOOKING_WEBHOOK_SECRET`、`POPOPX_ALERT_WEBHOOK_TOKEN`、`POPOPX_ALERT_WEBHOOK_SECRET` |
| 计费 | `POPOPX_BILLING_REQUIRE_VOUCHER`、`POPOPX_BILLING_SUSPEND_THRESHOLD`、12 个 `POPOPX_CP_PER_*` |
| AI | `POPOPX_AI_API_KEY/BASE_URL/MODEL/MAX_TOKENS/SYSTEM_PROMPT/TIMEOUT_SECONDS/RATE_LIMIT_MESSAGES/RATE_LIMIT_WINDOW_SECONDS` |
| 插件开关 | 9 个 `POPOPX_PLUGIN_*` |
| 其他 | `POPOPX_LOG_LEVEL`、`POPOPX_CATALOG_LOCAL_WRITES`、`POPOPX_CONNECTOR_ALLOWED_DOMAINS`、`POPOPX_BOOKING_WEBHOOK_URL`、`POPOPX_WEB3_EVM_RPC_URL`、`POPOPX_WEB3_SOLANA_RPC_URL`、`POPOPX_WEB3_POLL_INTERVAL_SECONDS`、`POPOPX_SSO_TTL_SECONDS`、`POPOPX_SSO_POLL_INTERVAL_MS`、`POPOPX_ALERT_MIN_SEVERITY`、`POPOPX_ALERT_RESOLVE_KEYWORDS`、`POPOPX_SERVICE_NAME`、`POPOPX_SERVICE_FULL_NAME` |

完整清单以 `.env.example` 为准。加载器是自己实现的 dotenv 子集（不执行、不插值），
优先级 env > 文件，`ConfigError` 拒绝弱值/错编码。

---

## 7. 网络监听与暴露面

| 组件 | 默认监听 | 证据 |
|---|---|---|
| Gateway | `0.0.0.0:8080` | `config.py:533-534`（`GATEWAY_HOST` 默认 `"0.0.0.0"`，`GATEWAY_PORT` 默认 8080）；`.env.example:28-29` |
| Gateway（macOS 安装器） | `127.0.0.1:8080`；`--lan` 才 `0.0.0.0` | `install_macos.sh:66`（`BIND_HOST="${POPOPX_BIND_HOST:-127.0.0.1}"`）、`:157`、`:215` 警告文案 |
| Gateway（docker-compose） | `0.0.0.0:$PORT` | `docker-compose.yml:17,51` |
| chat 节点 | 仅 `127.0.0.1:5225`（节点自身行为） | `docker-compose.yml:7-17` 注释；`install_macos.sh` 同述 |
| 网关→节点 | `ws://127.0.0.1:5225`（默认） | `config.py:527`；`agent_bridge.py:966`（`websockets.connect(..., max_size=16 MiB, ping_interval=20, ping_timeout=20)`） |

设计意图：网关对 LAN/公网提供 H5 与 API，节点只给本机；`0.0.0.0` 是**有意的**默认，
不是事故。但由此产生的信任边界（代理、Host、XFF）当前没有完整防护，见 §11。

启动参数：`main.py:8191-8199` `uvicorn.run(..., proxy_headers=True, forwarded_allow_ips="*",
access_log=False)`。`forwarded_allow_ips="*"` 与"只信任已配置代理"的要求冲突（P0-03，
已确认）。

---

## 8. 管理控制台与静态资源

- 源码：`console/`（React + Vite + glisse）。构建：`console/vite.config.ts:60`
  `outDir: "../gateway/app/static"`。
- 产物：`gateway/app/static/index.html`，1,335,990 字节，单文件自托管；`GET /` 返回
  `FileResponse`（`main.py:4070-4086`）。文件缺失时返回 503 提示。
- 外链检查：产物内没有 CDN/外部脚本；出现的 `https://` 均为示例文案
  （`hooks.slack.com/services/…`、`flow.example.com` 等）与 React 错误链接文档。
- 控制台 XSS：H5 页面走 `html_escape`（`main.py:3545-3566`）；控制台自身为静态壳，
  数据经 JSON API。CSP、token 存储方式属 P2-08 审计范围（当前无 CSP 头）。

---

## 9. 认证与授权入口

| 入口 | 机制 | 证据 |
|---|---|---|
| 管理 API（根令牌） | `POPOPX_ADMIN_TOKEN`，常量时间比较，不落库 | `admin_auth.py`；`config.py` 要求 ≥24 字符且不在弱口令集合 |
| 管理 API（`pxa_`） | 受限令牌：只存 SHA-256+16 字符前缀；闭集 scope 语法 `core|plugin:<resource>:ro|rw`；可吊销/过期；审计表上限 5000 | `admin_auth.py:1-614` |
| 管理 API（`pxs_`） | 服务账户令牌：六类作用域、吊销、审计 | `gateway/security/scoped_acl.py` |
| 凭证来源 | `X-Popopx-Admin-Token` → `X-Admin-Token` → `Authorization: Bearer` → `?token=` | `admin_auth.py:205-222`（query 参数可入访问日志/代理日志，见 §11） |
| H5 签名 | HMAC-SHA256 签 `uid&ts`，窗口 ±300s，`hmac.compare_digest` | `crypto_service.py:104,869-945` |
| 支付/商务 webhook | HMAC-SHA256、常量时间、300s 时间窗、事件表主键幂等 | `gateway/connectors/__init__.py:40,129-191`；`payment_adapter.py`、`commerce_adapter.py` |
| 工作流触发 | `workflow_tokens`（哈希存储、作用域、吊销、过期） | `workflow_webhook_plugin.py:598-662` |
| 邀请链接 | HKDF+ChaCha20-Poly1305 封闭码，公钥格式不暴露 `smpN` | `opaque_invite_codec.py` |

admin 中间件对每个 `pxs_` 决策写审计；根令牌刻意不逐次审计。`catalog_local_only`
（`main.py:5078-5088`）在 `POPOPX_CATALOG_LOCAL_WRITES=1`（默认）时只允许 loopback
调用 5 条目录写路由，但该判断依赖 `request.client.host`，会被 §11 的 XFF 信任问题
绕过。

---

## 10. 密码学使用点（只列现状）

| 用途 | 算法/库 | 位置 |
|---|---|---|
| Vault（落库加密） | ChaCha20-Poly1305 + HKDF-SHA256；12B `os.urandom` nonce；`vault1:` 前缀；AAD 绑定表/列/主题 | `app/vault.py:60-200` |
| 频道信封 | Ed25519 验签（先验签后解密）+ ChaCha20-Poly1305；nonce 12B | `app/crypto_service.py:1104-1156` |
| 频道 epoch 密钥 | `secrets.token_bytes(32)`；轮换/吊销状态在 `main.py`（`channel_epoch_key`/`epoch_key_for_sealing`） | `crypto_service.py:1166`；`main.py:1696,1894` |
| H5 签名 | HMAC-SHA256 | `crypto_service.py:869-945` |
| 卡片审计 seal | HMAC-SHA256，`id|title|credits|ts` 拼接 | `crypto_service.py:955-993`；生产路径 `sig_hex` 恒为 NULL（`main.py:1049-1078` 的 INSERT 硬编码 NULL），`seal_card` 实际未被调用 |
| 邀请码 | HKDF + ChaCha20-Poly1305 | `opaque_invite_codec.py:132-135` |
| 管理令牌哈希 | SHA-256 + 前缀 | `admin_auth.py` |
| 优惠券验证 | Ed25519 | `crypto_service.py:1310-1313` |

所有曲线/AEAD 均来自 `cryptography` 库，没有自实现密码学。缺失的负向能力见 §11。

---

## 11. 已确认的安全默认值缺陷（基线事实，详细分级见 SECURITY_FINDINGS.md）

以下各项均为本次实测确认（含 file:line）：

1. **反向代理信任过宽**：`main.py:8198-8199` `proxy_headers=True, forwarded_allow_ips="*"`。
   任何来源的 `X-Forwarded-For` 都会被采信，进而改写 `request.client.host`；
   `catalog_local_only`（`main.py:5078-5088`）的 loopback 判定因此可被
   `X-Forwarded-For: 127.0.0.1` 绕过（前提：请求能到达网关）。无 Host 校验、无 Origin
   校验、无 CORS 中间件（grep 全文件无 `add_middleware`）。
2. **请求体无大小上限**：`main.py:3692-3710` `json_body` 直接 `await request.body()`；
   支付/商务 webhook 也自行读原始体（`main.py:5337,5349,5416` 附近）。插件侧有读后检查，
   核心路由没有。
3. **无生产模式**：`config.py` 没有 `POPOPX_ENV` 概念；`POPOPX_VAULT_KEY` 可选
   （`config.py:516-523`），缺失时 `vault` 自动禁用（`vault.py` 的 `SecretBox(enabled=False)`），
   生产环境不会拒绝启动。DEBUG 日志仅警告（`config.py:602-603`）。
4. **节点 URL 无本机约束**：`config.py:527` 接受任意 host 的 `ws://`；节点 API 无认证
   （`agent_bridge.py` 文档自述），`ws://` 到非 loopback 会把无认证 API 暴露到网络。
5. **查询参数令牌**：`admin_auth.py:205-222` 接受 `?token=`；应用自身 `access_log=False`
   且审计只存 `request.url.path`，但前置 nginx/CDN 默认记录完整 URI（部署文档需强制约束）。
6. **出站 outbox 崩溃孤儿**：`main.py:1470` 只排空 `status='queued'`；进程在
   `main.py:1507-1510` 领取后崩溃会留下永久 `in_flight` 行，无回收器。`enqueue`
   （`main.py:1426-1452`）无唯一键，重复入队会重复发送（计费仍靠幂等键，不会重复扣款）。
7. **入站去重键边界**：`main.py:3015` `dedupe = "c%d:i%d" % (contact, item_id or 0)`；
   `item_id` 缺失为 0 时，同一联系人的不同消息在节点不提供 item_id 的情况下会被当作
   重放丢弃。节点是否会对合法消息给出 `item_id=0`：**待验证**。
8. **频道信封 epoch 未绑定**：`crypto_service.py:1133` `epoch = int(envelope["epoch"])`
   无范围校验，也不校验其与传入 `epoch_key` 所属 epoch 一致；旧 epoch 信封在调用方
   给对旧 key 时仍可验签解密。服务端封装路径靠 `main.py` 的吊销表兜底，客户端/reference
   路径没有防线。
9. **卡片 seal 前置拼接无转义且无时间窗**：`crypto_service.py:955-957`
   `"%s|%s|%d|%d"` 字段可移位；`verify_card_seal`（`:983-993`）不校验时间。生产代码
   不调用 `seal_card`，`cards.sig_hex` 恒 NULL（`main.py:1049-1078`）——审计能力实际未启用。
10. **依赖区间排除修复版本**：`gateway/requirements.txt` `cryptography>=42.0,<46.0`，
    而本环境 45.0.7 的已知公告修复版本为 46.0.5+（pip-audit 实测，见 §12）。
11. **无全局速率限制**：只有 AI 插件按联系人限流（`ai_agent_plugin.py:1104-1154`，
    默认 20 条/300s）。`verifyH5Auth`、公开目录 GET、两个 webhook 无网关层限流；
    代码注释把 `verifyH5Auth` 的限流责任交给前置 nginx。
12. **数据库迁移无预迁移备份**：`database.py` 的 `_migrate` 直接单事务重建，没有备份/
    校验点（安装器只备份 `.env`，`install_ubuntu22.sh:279-281`、`install_macos.sh:596-598`）。

另有若干"实现正确但缺测试"的缺口（重定向不跟随、DNS 重绑钉 IP、web3 回执认领、
workflow URL SSRF 负向等），列入测试体系文档（P2-05 / TEST_STRATEGY.md）。

---

## 12. 依赖安全状态（pip-audit 实测 2026-12-07）

方法：`pip-audit`（临时 venv `/tmp/pipaudit-venv`，绕开本机 SOCKS 代理直连 PyPI）
审计项目 `.venv/lib/python3.9/site-packages`。该目录同时含工具链包（pip/setuptools/
pytest），下表按"运行时相关 / 工具链"分列：

| 包 | 当前版本 | 公告 | 修复版本 | 是否运行时依赖 |
|---|---|---|---|---|
| cryptography | 45.0.7 | PYSEC-2026-36/35/2141/3552/3553/3554、GHSA-537c-gmf6-5ccf | 46.0.5–50.0.0 | 是（requirements 上限 `<46.0` 挡住修复） |
| starlette | 0.49.3 | PYSEC-2026-161/249/248/2281/2280 | 1.0.1–1.3.1 | 是（fastapi 0.128.8 要求 `<1.0.0`） |
| anyio | 4.12.1 | PYSEC-2026-4025/4024 | 4.14.2 | 是（starlette/httpx 传递） |
| python-dotenv | 1.2.1 | PYSEC-2026-2270 | 1.2.2 | 是（uvicorn[standard] 附加） |
| pytest | 8.4.2 | PYSEC-2026-1845 | 9.0.3 | 否（dev） |
| pip | 21.2.4 | 7 条（PYSEC-2023-228 等） | 23.3–26.2 | 否（venv 自带） |
| setuptools | 58.0.4 | 5 条（PYSEC-2022-43012 等） | 65.5.1–84.1.0 | 否（venv 自带） |

本次审计中 `fastapi`、`uvicorn`、`pydantic`、`httpx`、`websockets`、`qrcode` 无公告命中。
上述版本是本机 `.venv` 的快照；CI/Docker 每次按 requirements 范围重新解析，不构成锁定。
处理方案与升级路径见 P2-06（供应链治理）与 `docs/engineering/CHANGELOG.md`。

---

## 13. 现有安全测试覆盖（摘要）

- 主机侧 self-test 覆盖：管理员令牌语法/矩阵/生命周期/审计、vault 往返与篡改/错 key/
  迁移幂等、H5 签名窗口与拒绝、信封篡改/错 key/错频道、计费并发（`_hammer`、输家竞态）、
  inbound 去重、出站幂等、SSRF 黑名单（metadata/loopback/私有/非 ASCII/用户信息）、
  webhook 伪造/过期/重放、跨插件作用域 403、工作流 token 作用域/吊销/过期。
- pytest 125 例：适配器 40 + 专用 85（含 ACL、生命周期、目录、审批、支付、商务、文档）。
- 缺口（本轮新增修复与测试的目标）：见 §11.12 与 `docs/engineering/TEST_STRATEGY.md`。

---

## 14. 待验证清单

以下无法仅凭仓库内代码确认，按纪律标记"待验证"，不得作为既成事实引用：

1. chat 节点是否会在合法入站消息上给出 `item_id=0`（影响去重键误判，`main.py:3015`）。
2. iOS/Android 客户端 `open_envelope` 对旧 epoch/越界 epoch 的行为（仓库内只有 reference
   实现与 oracle，客户端在另一个仓库：`popopx-chat/apps/ios/**`）。
3. 前置 nginx/CDN 是否记录查询串（`?token=` 泄露风险取决于部署配置）。
4. Stripe/Shopify/Woo/Node-RED/DAV 等真实第三方服务的线上交付行为（本轮不访问外部服务）。
5. macOS `launchd` 的 `KeepAlive` 与 `kill -9`、真实 launchd 下的 `--uninstall` 行为
   （安装器文档自述未验证项，历史记录一致）。
6. 生产数据库的实际权限位与代理拓扑（本机无法代表生产）。

---

## 15. 基线结论

1. 仓库已有相当扎实的安全基础：scoped/可吊销管理令牌、AEAD vault、计费
   `BEGIN IMMEDIATE` + 幂等台账、入站去重、SSRF 黑名单、webhook HMAC 时间窗、
   98 条声明路由的启动期守卫断言。
2. Phase 0 确认的最高优先级缺口集中在**部署信任边界**（P0-03 XFF/代理/Host/Origin）、
   **生产模式缺失**（P0-01/07 vault key 与安全启动检查）、**节点连接约束**（P0-02）
   与**核心入口资源保护**（请求体上限、公开端点限流策略）。
3. 所有后续修复必须保持 API/DB 向后兼容；计数型门禁（3460/40、125、3271/37）如需
   变化，在同一提交内同步更新 CI 与 README 双语。
