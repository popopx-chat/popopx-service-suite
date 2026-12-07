# REMEDIATION TRACKER — POPOPX Service Suite

- 基线：`main@e5c5395`（2026-12-07 审计，self-test 3460/40，pytest 125）。
- 当前工作树（未提交）：self-test **3516/40**、wheel-less **3307/37**、pytest **158 passed**
  （2026-12-07 第二轮实测；命令与条件见 TEST_STRATEGY）。
- 第二轮（RC 复核）新增 4 条 finding 行（P0-01-03、P1-10-01/02、P2-09-01），并把
  P0-05-03、P2-08-01 从 accepted/deferred 推进为 partial/fixed；明细见
  `RELEASE_CANDIDATE_REPORT.md`。
- 状态口径：`fixed` = 代码+测试已落地并验证；`partial` = 主项已修、残余另注；
  `accepted` = 明确接受残余风险并记录；`deferred` = 暂缓（含原因）；
  `needs-decision` = 变更超出本轮可自行实施范围，等人工确认。
- 证据引用当前工作树中的文件/函数名；审计时的历史 file:line 见 SECURITY_FINDINGS.md。

## 总览

| 级别 | 总数 | fixed | partial | accepted | deferred | needs-decision |
|---|---|---|---|---|---|---|
| P0 | 13 | 12 | 1 | 0 | 0 | 0（内嵌子项见下） |
| P1 | 11 | 6 | 0 | 2 | 2 | 1 |
| P2 | 9 | 6 | 0 | 1 | 1 | 1 |
| **合计** | **33** | **24** | **1** | **3** | **3** | **2** |

> 另有 2 个"已修项内的未决子项"：卡片 seal 是否启用（P0-05-02）、H5 客户端 nonce 灰度
> （P0-05-03，服务端 V2 已就绪）——见文末"等待人工确认"。

## P0

| ID | 状态 | 修复/处置 | 证据（当前树） | 验证 |
|---|---|---|---|---|
| P0-01-01 vault key 可缺省、秘密可明文落库 | fixed | `POPOPX_ENV=production` 时 `assert_production_ready` 拒启（含 vault key/admin token/DEBUG/DB 权限等）；开发模式显式告警 | `app/security_checks.py`、`app/config.py`、`main.create_app` | `test_security_hardening.py` 的 production 用例；自检 `app.config` 225 项 |
| P0-01-02 无密钥版本/轮换；迁移无 dry-run/备份 | fixed | `vault2:<keyid>:<blob>`；active+old ring；`vault1:` 兼容读；`--migrate-secrets --migrate-dry-run`；真执行自动 `.pre-vault-migration-*.bak` + `integrity_check`；乐观锁写回；打不开 fail-closed | `app/vault.py`（`SecretBox`、`migrate_secrets`）、`main.py` CLI | 自检 `app.vault` 44 项；CLI dry-run/真迁移 pytest |
| P0-02-01 node WS 无认证、网关允许任意 ws:// | fixed（能力限制另记） | `ws://` 仅 loopback；远程必须 `wss://` + `POPOPX_NODE_ALLOW_REMOTE=1`；生产缺省拒绝；文档写明 wss≠认证 | `app/config.py::_validate_node_endpoint`、`security_checks.py`、`DEPLOYMENT_SECURITY.md` §3 | pytest 三条 node 规则用例 |
| P0-03-01 `forwarded_allow_ips="*"` | fixed | 仅显式配置 `POPOPX_TRUSTED_PROXIES` 才 `proxy_headers=True`；生产拒绝 `*` 与 /0 | `main.py` 的 `proxy_configured/forwarded_allow_ips`、`config.py::_as_trusted_proxies` | 自检 `app.config`；production_findings 用例 |
| P0-03-02 无 Host/Origin 校验 | fixed | `HostOriginMiddleware`：Host 白名单（生产派生）、Origin 同源/`null` 拒绝、三枚安全头 | `app/http_security.py`、`main.create_app` | pytest Host/Origin/headers 5 条 |
| P0-04-01 管理面越权 | fixed（审计无缺陷，补测试） | root/scoped/service 三层判定复核；查询参数令牌残余记录 | `admin_auth.py`、`scoped_acl.py`、`main.py::admin_gate` | 既有 self-test + 本轮 headers/401 用例 |
| P0-05-01 envelope 不绑定 epoch | fixed | `expected_epoch`（增量参数）；epoch 类型/范围校验；presets 已传当前 epoch | `crypto_service.py::open_envelope` | `crypto_service` 76 项 + `crypto_self_test` 11 项 |
| P0-05-02 卡片 seal 无转义/无时间窗/未启用 | fixed（未启用部分 needs-decision） | preimage 转义反斜杠与竖线；`max_age_ms` 双向窗口；文档如实标注未启用 | `crypto_service.py::_seal_field/verify_card_seal` | 自检 seal 字段搬移/新鲜度用例 |
| P0-05-03 H5 链接 ±300s 可重放 | partial | V1 风险不变（300s 窗口 + `compare_digest` + no-referrer + 反代限流）；V2 服务端已就绪、默认关：`popopx_nonce` 进签名 + schema v5 `h5_auth_nonces` 主键原子消费；待 iOS 升级后灰度开开关 | `crypto_service.py::verify_h5_auth`、`main.py::EcoService._consume_h5_nonce`、`docs/security/H5_AUTH_V2.md` | 自检 V2 用例 + pytest 首次 200/重放 401/开关打开拒 V1 |
| P0-05-04 fixture 缺字段静默跳过 | fixed | 缺 `aad`/`preimage` → `EcoError("fixture_incomplete")` | `crypto_service.py::open_fixture` | `crypto_self_test` 用例 |
| P0-06-01 计费一致性 | fixed（审计无缺陷） | 复核 `BEGIN IMMEDIATE`、幂等键 UNIQUE、回放、`CHECK(balance>=0)`、退款钳制 | `billing_service.py` | 自检 `app.billing_service` 271 项 |
| P0-07-01 无生产启动检查 | fixed | 聚合检查（一次列全、绝不回显秘密）+ 检查清单文档 | `app/security_checks.py`、`docs/security/PRODUCTION_SECURITY_CHECKLIST.md` | pytest 聚合错误用例 |
| P0-01-03 vault 迁移乐观锁 0 行更新被计为成功 | fixed | `_compare_and_set` 返回 rowcount；0 行 → `changed_during_migration` 错误（不再静默算轮换成功） | `app/vault.py::migrate_secrets` | pytest `RacingDatabase` 用例 |

## P1

| ID | 状态 | 处置 | 证据 | 验证 |
|---|---|---|---|---|
| P1-07-01 迁移无备份/完整性 | fixed | 预迁移备份（在线 API→integrity ok→0600，失败拒迁移）；`backup_to` 公共路径 | `app/database.py::_backup_before_migration/backup_to` | 自检 `app.database` 129 项；pytest backup 用例 |
| P1-08-01 outbox in_flight 孤儿 | fixed | schema v4 `claimed_at_ms`；10 分钟阈值重排；attempts ≥8 abandoned；NULL 视为过期 | `database.py` v4、`main.py::requeue_stale_outbox/drain_outbox` | pytest 四行状态用例 |
| P1-09-01 请求体无上限 | fixed | `read_bounded`：Content-Length 先判 + 流式累计；JSON 1MiB、webhook 512KiB、插件 8–64KiB；413 `body_too_large` | `app/body_limits.py`、`main.py`、各插件 `MAX_*_BYTES` | 单测 3 条 + 路由 2 条 |
| P1-09-02 无网关层限流 | deferred | 单进程内存限流语义弱；交反代 `limit_req`，清单给出配置+验证 | `PRODUCTION_SECURITY_CHECKLIST.md` §2 | 无法在本仓库无外部反代时验证 |
| P1-01-01 插件无沙箱 | needs-decision | 进程/容器隔离是架构变更；设计稿（broker/IPC/capability/FS/出口/cgroup/回滚）已出，实现未做；P1 完成前生产只装可信插件 | `docs/engineering/PLUGIN_SANDBOX_DESIGN.md`、`THREAT_MODEL.md` T10 | — |
| P1-02-01 商务 webhook 无时间窗 | accepted | 事件 ID 主键 + 单向状态机兜底；无时间窗 | `connectors/commerce_adapter.py::ORDER_STATUSES` | 既有适配器测试 |
| P1-03-01 web3 RPC 无 SSRF 护栏 | fixed（配置层） | 拒绝 metadata 字面量/链路本地；生产拒绝远程明文 http；运行期 DNS 钉 IP 未做（记录） | `config.py::_validate_rpc_endpoint` | 自检 `app.config` |
| P1-03-02 DAV 明文 Basic 凭据 | accepted | `allow_private` 为管理员显式 opt-in；文档限定受信网段 | `DEPLOYMENT_SECURITY.md` §7、checklist §6 | 既有连接器测试 |
| P1-05-01 AI 响应无字节上限 | deferred | httpx 改流式需重做测试替身；端点属管理员信任边界 | `THREAT_MODEL.md` T9/T12 关联 | — |
| P1-10-01 重复 `Host` 头未拒绝 | fixed | `HostOriginMiddleware` 在路由前拒绝多值 Host：400 `host_duplicate`（RFC 7230 §5.4，防 Host 走私形状） | `app/http_security.py` | pytest 重复 Host 400 用例 |
| P1-10-02 web3 插件 JSON POST 必然 `NameError` | fixed | 处理器引用了模块未定义的 `MAX_BODY_BYTES`；改为 `read_bounded(request, MAX_REQUEST_BODY_BYTES)` | `app/plugins/web3_bridge_plugin.py` | pytest 走到校验 + 超限 413 两条 |

## P2

| ID | 状态 | 处置 | 证据 |
|---|---|---|---|
| P2-01-01 新键需同步 .env.example | fixed | 新增 5 键已入 `.env.example`（现 70 个活动键，含 `POPOPX_H5_REQUIRE_NONCE`），自测漂移门复测通过 | `app/config.py` 自检、`.env.example` |
| P2-02-01 无请求 ID/结构化日志 | deferred | 现状是分级日志 + 审计表（刻意最小化）；改造属可观测性工程，未在本轮引入 | — |
| P2-03-01 错误体统一 | accepted | `GatewayError` + 全局 handler 已统一；逐插件边界抽查未发现泄漏 | `main.py` handlers |
| P2-04-01 README/CHANGELOG 计数同步 | fixed | 双语 README 计数/引用全部按实测重写；8 处 stale `file:line` 已重指并逐行打印验证 | `README.md`/`README.cn.md` |
| P2-05-01 缺安全回归文件 | fixed | `gateway/tests/test_security_hardening.py` 扩到 33 项（新增 H5 V2、CSP、重复 Host、web3、乐观锁竞态、日志键名） | 该文件 |
| P2-06-01 依赖区间阻挡安全修复 | needs-decision | cryptography 已升 `>=50,<51`（7 条清零，3.9 实测绿）；剩 8 条（starlette ×5、anyio ×2、python-dotenv ×1）的修复版本全部要求 Python ≥3.10，starlette 1.x 还需新一代 FastAPI；未在 RC 中强推 | `requirements.txt`、pip-audit 输出、RC 报告 §5 |
| P2-07-01 运维文档缺失 | fixed | 迁移/备份恢复/部署安全三份文档 | `docs/operations/` |
| P2-08-01 无 CSP/安全响应头 | fixed | 三枚安全头已加（含拒绝响应）；控制台 CSP 按内联脚本 sha256 放行（无 `unsafe-eval`/外部源），H5 `script-src 'none'`；2026-12-07 headless-Chrome 冒烟零拒绝；`style-src 'unsafe-inline'` 残余记录在案 | `app/http_security.py`、`main.py` 的 `/` 与 `/h5/{id}` |
| P2-09-01 联系请求日志回显正文顶层键名 | fixed | 告警只打印排序后的键名列表，不打印值；`body` 内容不进入日志 | `app/main.py` 的 contact-request 分支 | pytest `test_contact_request_without_an_id_logs_keys_not_values` |

## 等待人工确认（高风险/破坏性变更，未实施）

1. **卡片 seal 是否启用**：需要签名密钥来源与隐私影响评估；本轮只修算法与转义。
2. **H5 一次性 nonce**：需客户端（iOS `PopopxH5Launcher`）联动，属协议破坏性升级。
3. **插件进程/容器隔离**（P1-01-01）：架构变更。
4. **依赖升级矩阵**（P2-06-01）：`cryptography` 45→≥46/49/50、`starlette` 0.49→1.x
   （牵动 FastAPI 代际）、`anyio`→4.14.2、`python-dotenv`→1.2.2；需要在独立分支跑全量
   回归（含 wheel-less 与三种解释器）后再合并。
