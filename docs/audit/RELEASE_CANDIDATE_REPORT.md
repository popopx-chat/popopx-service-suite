# RELEASE CANDIDATE REPORT — POPOPX Service Suite

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`），
> PR #3/#2 已合并。** 本文中的 `PENDING_OWNER_SIGNATURE` 为历史快照；当前一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

> 后续阶段：正式发布审查材料见 `RELEASE_REVIEW_REPORT.md`（2026-12-07，任务书
> §二–§九：CI 补充门禁、8 条 advisory 逐条复核、发布决策记录、预发清单、PR 准备）。
> 本文件保持 RC 阶段验收记录不变。

- 日期：2026-12-07（第二轮：RC 复核与安全收尾；人工批准后执行 RC 流程）
- 基线：`main@e5c5395`（v1.1.0）。第一轮报告见 `FINAL_REMEDIATION_REPORT.md`（历史数字），
  本文件是 RC 分支的唯一状态基准。
- 交付状态：RC 分支 `release/rc-2026-12-07`；变更提交 `63a2ae7`、测试修复提交 `8be8be5`
  （执行记录与远端 CI 结果见 §13）。**未创建 tag、未发布、未部署**。审计、修复、测试全部
  在本地临时数据库与死端口上完成；未接触生产数据库、真实密钥、真实商户或支付接口。
- 最终实测：self-test **3516/40**（3.9.6 与 3.11.18 双解释器）、wheel-less **3307/37**
  （3 个具名 SKIPPED）、pytest **158 passed**、3.9 `py_compile` rc=0、pip-audit 3.9 层
  **8 条 / 3 包**（3.11 层解析结果全部已修复）。

## 1. 审查结果（15 个安全面逐一复核）

复核方式：不采信第一轮报告结论，逐文件重读工作树 diff 与对应测试，必要时重新运行。
本轮在此过程中新发现并修复 3 个缺陷（P0-01-03、P1-10-02、P2-09-01）和 1 个新增校验
项（P1-10-01）。

| # | 安全面 | 复核结论 | 依据 |
|---|---|---|---|
| 1 | vault2 密文格式 | 通过。`vault2:<kid>:<b64url>`，kid 为密钥 SHA-256 前 16 hex；密文与身份分离，无明文泄漏路径 | `app/vault.py` 自检 44 项 |
| 2 | 密钥环（active + old） | 通过。每钥独立 HKDF；`VAULT_KEYS_OLD` 无 active 钥时配置层拒绝；旧钥可解旧密文 | `config.py` 自检、pytest `test_config_refuses_old_vault_keys_without_active_key` |
| 3 | 旧格式兼容读 | 通过。`vault1:` 密文按密钥环逐个尝试；无钥打开为具名错误而非静默明文 | 自检 `app.vault`、迁移 CLI 用例 |
| 4 | 轮换 CLI | 通过（本轮修复一处）。`--migrate-dry-run` 零写入；真执行先备份、`integrity_check`、0600；乐观锁 0 行更新曾计为成功，已改为 `changed_during_migration` 错误 | `vault.py::migrate_secrets`、pytest `RacingDatabase` 用例 |
| 5 | fail-closed 行为 | 通过。打不开的密文、缺失密钥、迁移 `errors>0` 一律非零退出；永不回退明文 | CLI 退出码 0/1/3 语义、自检 |
| 6 | 迁移中断恢复 | 通过。每步完成才写 `PRAGMA user_version=<本步版本>`；v4 步骤不再跳步；任何异常回滚并保留备份 | `database.py::_migrate`、`app.database` 129 项 |
| 7 | 备份/恢复 | 通过。`backup_to`：在线 backup API → `integrity_check`=ok → `O_CREAT\|O_EXCL` 拒绝覆盖 → 0600，失败删半成品 | pytest `test_backup_to_is_verified_owner_only_and_refuses_overwrite` |
| 8 | 请求体上限绕过 | 通过。`read_bounded` 先判 Content-Length 再流式累计（对缺失/谎报长度均生效）；JSON 1 MiB、webhook 512 KiB、插件 8–64 KiB；413 `body_too_large` | 单测 3 条 + 路由/插件用例 |
| 9 | 代理/Host/Origin/URL | 通过。Host 白名单（生产派生）、重复 Host 400 `host_duplicate`、Origin 同源/`null` 拒绝、仅显式 `TRUSTED_PROXIES` 才信任转发头、node `ws://` 仅 loopback、RPC 拒 metadata/链路本地 | `http_security.py`、`config.py` 校验器、pytest 5+3 条 |
| 10 | 生产启动门禁 | 通过。`assert_production_ready` 聚合全部问题一次拒绝，绝不回显秘密值；DB 目录/文件权限位入检 | `security_checks.py`、pytest 聚合用例 |
| 11 | wheel-less 导入顺序 | 通过。密钥解析先于 AEAD 导入；无 wheel 时为具名 `VaultUnavailable`，不崩溃、不跳过静默 | wheel-less 自检 3307/37 实测 |
| 12 | 计费事务/幂等 | 审计未发现缺陷。`BEGIN IMMEDIATE`、幂等键 UNIQUE、余额 `CHECK(balance>=0)`、退款钳制 | 自检 `app.billing_service` 271 项 |
| 13 | Agent WS 边界 | 通过（能力限制如实记录）。`ws://` 仅 127.0.0.1；远程必须 `wss://` + `POPOPX_NODE_ALLOW_REMOTE=1`；wss≠认证，文档写明 | `DEPLOYMENT_SECURITY.md` §3、pytest 3 条 node 规则 |
| 14 | 插件凭据隔离 | 通过（本轮修复两个插件缺陷）。插件秘密经 vault 按 workspace 密封；插件不持有 root 令牌；复读全部插件的请求处理路径，web3 的 JSON POST 必现 `NameError` 已修 | `web3_bridge_plugin.py`、pytest 2 条回归 |
| 15 | 日志秘密泄漏 | 通过（本轮修复）。contact-request 告警曾回显请求体顶层键名；改为排序后的键名列表，绝不打印值 | pytest `test_contact_request_without_an_id_logs_keys_not_values` |

## 2. 剩余 P0 / P1 / P2

口径与 `REMEDIATION_TRACKER.md` 一致（33 条 finding；fixed 24、partial 1、accepted 3、
deferred 3、needs-decision 2）。

**P0（13 条）**：12 条 fixed；1 条 partial——P0-05-03 H5 重放：V1 的 ±300s 窗口残余风险
保留（缓解见 §3），V2 服务端已实现、默认关、向后兼容。无未处理代码缺陷。

**P1（11 条）**：6 fixed；accepted 2 —— P1-02-01 商务 webhook 无时间窗（事件 ID 主键 +
单向状态机兜底）、P1-03-02 DAV 明文 Basic（`allow_private` 管理员显式 opt-in）；deferred 2
—— P1-09-02 网关层限流（交反代 `limit_req`，清单给出配置与验证）、P1-05-01 AI 响应字节
上限（端点属管理员信任边界）；needs-decision 1 —— P1-01-01 插件沙箱（见 §5）。

**P2（9 条）**：6 fixed；accepted 1 —— P2-03-01 错误体统一（复核无泄漏）；deferred 1 ——
P2-02-01 请求 ID/结构化日志；needs-decision 1 —— P2-06-01 依赖矩阵（见 §6）。

## 3. H5 nonce：风险、实现与灰度计划

**残余风险（V1，已记录）**：`uid&ts` HMAC + ±300 s 窗口意味着一条链接在窗口期内可被
重复使用（重放）。缓解：窗口短、`compare_digest`、`Referrer-Policy: no-referrer`、反代
限流；不泄露密钥、不放大权限。**默认部署（V2 未开）下此风险仍在**。

**V2 服务端实现（本轮落地，默认关）**：

- 签名原文追加 `&nonce=<32 位小写 hex>`；无 nonce 的 V1 URL 字节级不变（现有 iOS 无需
  升级即可继续工作）。
- 原子消费：`h5_auth_nonces`（schema **v5**，主键 nonce）在 `BEGIN IMMEDIATE` 内
  插入即消费；重放返回 401 `nonce: replay`；1 小时清理。
- 开关：`POPOPX_H5_REQUIRE_NONCE`（默认 0）。打开后拒绝无 nonce 的 V1 请求。
- 并发重放测试：`test_h5_v2_nonce_is_accepted_once_and_then_refused`（首次 200、重放
  401）、`test_h5_v1_requests_still_verify_until_the_flag_is_on`、
  `test_require_nonce_flag_refuses_a_v1_request`；自检含 V2 预映像用例。
- 协议与迁移文档：`docs/security/H5_AUTH_V2.md`（§6 为客户端升级与退役计划：默认关 →
  iOS 发版带 nonce → 服务器开 flag → 观察期后拒绝 V1）。

## 4. 卡片 seal 决策

**保持禁用。** `docs/security/CARD_SEAL_DECISION.md` 记录：安全目标（卡数据的完整性与
新鲜度，不改变零留存）、密钥来源（商户侧持有，不入库）、生命周期、客户端渲染前验证要求、
隐私影响、失败处理（fail-closed，隐藏卡面）、与 Ed25519 通道身份的关系（seal 为对称
HMAC-SHA256，Ed25519 用于离线可验证签名，二者不互相替代）。

本轮只做算法层加固：preimage 字段转义（反斜杠/竖线）、`max_age_ms` 双向新鲜度窗口、
fixture 缺字段从静默跳过改为 `fixture_incomplete` 错误。**文档与代码都不把未启用的 seal
描述为现有防护。**

## 5. 插件沙箱结论

结论：不实现，只出设计。`docs/engineering/PLUGIN_SANDBOX_DESIGN.md` 共 15 节（当前执行
模型、权限边界、攻击面、独立进程架构、IPC、token 授权、文件访问、出口控制、CPU/内存、
崩溃隔离、升级回滚、兼容性、迁移成本、安全收益、实施阶段）。P1-01-01 维持
needs-decision；在实现之前，生产环境只安装可信插件（`THREAT_MODEL.md` T10）。

## 6. 完整漏洞列表（pip-audit，2026-12-07 复跑）

`pip-audit -r gateway/requirements.txt`（3.9 层解析）：**8 条 / 3 包**。cryptography 已升
`>=50.0,<51.0`（45.0.7 的 7 条全部清零；50.0.2 在 3.9 实测绿）。

| 包 | 版本 | ID | CVE | GHSA | 严重性 | 修复版本 |
|---|---|---|---|---|---|---|
| starlette | 0.49.3 | PYSEC-2026-161 | CVE-2026-48710 | GHSA-86qp-5c8j-p5mr | 6.5 Medium | 1.0.1 |
| starlette | 0.49.3 | PYSEC-2026-249 | CVE-2026-54283 | GHSA-82w8-qh3p-5jfq | 7.5 High | 1.3.1 |
| starlette | 0.49.3 | PYSEC-2026-248 | CVE-2026-54282 | GHSA-jp82-jpqv-5vv3 | 3.7–5.3 Low–Medium | 1.3.0 |
| starlette | 0.49.3 | PYSEC-2026-2281 | CVE-2026-48818 | GHSA-wqp7-x3pw-xc5r | 7.5 High | 1.1.0 |
| starlette | 0.49.3 | PYSEC-2026-2280 | CVE-2026-48817 | GHSA-x746-7m8f-x49c | 5.3 Medium | 1.1.0 |
| anyio | 4.12.1 | PYSEC-2026-4025 | CVE-2026-63374 | GHSA-82r6-8w77-94w6 | 9.3 Critical | 4.14.2 |
| anyio | 4.12.1 | PYSEC-2026-4024 | CVE-2026-64847 | GHSA-5p39-cfhj-2xmp | 6.8 Medium | 4.14.2 |
| python-dotenv | 1.2.1 | PYSEC-2026-2270 | CVE-2026-28684 | GHSA-mf9w-mj56-hr94 | 6.6 Medium | 1.2.2 |

**逐条风险台账（Python 3.9 层，保持未修复——needs-decision，不得解读为已修复）**

| ID | 实际使用路径 | 缓解措施 |
|---|---|---|
| PYSEC-2026-161 (BadHost) | 所有入站路由的 `request.url.path` 解析（Host 头污染向量） | Host 白名单中间件先于路由执行（Host 不在白名单→403）；重复 Host→400 `host_duplicate` |
| PYSEC-2026-249 | starlette 入站 HTTP（经 FastAPI 可达） | 仅暴露清单内路由；反代限流（checklist §2）；无用户可控的路径前缀信任 |
| PYSEC-2026-248 | 同上 | 同上 |
| PYSEC-2026-2281 | 同上 | 同上 |
| PYSEC-2026-2280 | 同上 | 同上 |
| PYSEC-2026-4025 (anyio TLSStream) | 出站 https：httpcore 异步后端经 `anyio.streams.tls.TLSStream`（httpx 的商户/DAV/AI 调用） | 出站主机全部为管理员配置的 ASCII DNS 名（IDNA 编码恒等，无 Unicode 主机名）；httpx 默认 CA 校验；不接受用户提供的出站 URL |
| PYSEC-2026-4024 (anyio 进程池) | 未使用：无 `anyio.to_process` 调用，uvicorn 单进程运行 | 不可达；不适用 |
| PYSEC-2026-2270 (python-dotenv) | 启动时读取管理员 `POPOPX_ENV_FILE`/`.env` | env 文件为管理员资产（0600，检查清单 §7）；进程环境变量优先；不接受上传或请求携带的 env |

说明：

- **影响路径**：starlette 是所有入站 HTTP 的 ASGI 层（经 FastAPI 可达）；anyio 无第一方直接 import
  （`grep 'import anyio' gateway/` 零命中），经 httpx 的 httpcore 异步后端使用其 TLSStream；
  python-dotenv 只用于启动时读取管理员提供的 env 文件。
- **可否升级**：在 **Python 3.9 层不可**——全部修复版本（starlette 1.x、anyio 4.14.2、
  python-dotenv 1.2.2）都要求 Python ≥3.10，starlette 1.x 还需新一代 FastAPI。
  在 **Python 3.11 层已自动满足**：本轮实测解析到 fastapi 0.165.2 / starlette 1.10.0 /
  anyio 4.16.0 / python-dotenv 1.2.4，上述 8 条按版本解析不再命中（这是解析结果，
  不是对 3.9 层的修复，也不是代码层缓解的替代）。
- **兼容风险**：在 3.9 上强行升级会同时更换 FastAPI/Starlette 代际，属架构级变更。
  处置：P2-06-01 needs-decision；建议在独立分支抬高解释器下限（3.10+）后跑全量回归
  （含 wheel-less），合并前不触碰当前绿门禁。

**Python 3.9 退役计划**

1. **阶段 0（当前 RC）**：保留 3.9 tier 与 CI 3.9 leg；8 条 advisory 按上表逐条记录，
   状态保持 needs-decision；不在发布说明中声称已修复。
2. **阶段 1（独立分支）**：把解释器下限抬到 3.10+，升级 starlette 1.x / 新一代 FastAPI /
   anyio 4.14.2 / python-dotenv 1.2.2，CI 矩阵改为 3.10/3.11 + wheel-less，全量回归后合并。
3. **阶段 2（退役）**：发布说明标注 3.9 支持窗口（建议至少保留一个次版本的迁移期）；
   商户完成升级后撤下 3.9 CI leg 与依赖下限。
4. **升级触发条件**：任一 starlette/anyio advisory 在 3.9 层被证实对本仓库可达且可利用，
   立即启动阶段 1，不等常规窗口。

## 7. CSP 状态（实际生效情况）

- **控制台**：单文件自托管 `index.html`（无任何外部脚本/CDN）。CSP `script-src` 按每个
  内联脚本的 sha256 放行（HTMLParser 收集，`mtime_ns`+size 缓存），无 `unsafe-inline`、
  无 `unsafe-eval`；`default-src 'self'`。
- **H5 页面**：`script-src 'none'`（页面本无脚本），所有分支（含 401）都带 CSP 头。
- **验证**：headless Chrome 冒烟——控制台渲染（中文界面）+ H5 401 页均零 CSP 拒绝；
  H5 shell 转义由自检覆盖。
- **残余**：`style-src 'unsafe-inline'`——React/glisse 运行时注入内联样式所必需，已记录
  为后续可用 nonce 收紧的项；不构成脚本执行面。
- **React/Vite 冲突**：无——构建产物不含 eval，也无内联事件处理器。

## 8. 最终测试结果（最终代码，2026-12-07 复跑）

| 门禁 | 命令 | 结果 | rc |
|---|---|---|---|
| 自检（3.9.6 / fastapi 0.128.8 / cryptography 50.0.2） | `../.venv/bin/python -m app.main --self-test` | **3516 checks / 40 groups**，0 SKIPPED | 0 |
| pytest（3.9.6） | `../.venv/bin/python -m pytest -q` | **158 passed**（40 adapter + 118 dedicated；`test_security_hardening.py` 33） | 0 |
| 自检（3.11.18 / fastapi 0.165.2 / starlette 1.10.0） | `/tmp/px311rc/bin/python -m app.main --self-test` | **3516 / 40**，0 SKIPPED | 0 |
| pytest（3.11.18） | `/tmp/px311rc/bin/python -m pytest -q` | **158 passed**，1 warning（新版 starlette 的 `httpx`→`httpx2` 弃用提示，非门禁项） | 0 |
| wheel-less（3.9.6，`venv --without-pip`） | `/tmp/pxwl-check/bin/python -m app.main --self-test` | **3307 / 37**，3 个具名 SKIPPED：`crypto_self_test`(11)、`opaque_invite_self_test`(50)、`http_self_test`(93) | 0 |
| 3.9 语法门 | `/usr/bin/python3 -m py_compile app/*.py app/plugins/*.py app/compute/*.py app/data_lifecycle/*.py tests/test_security_hardening.py` | 全部通过 | 0 |
| pip-audit | `pip-audit -r requirements.txt` | 8 条 / 3 包（见 §6） | — |

- 计数恒等式：`3307 + 11 + 50 + 93 + 31（vault）+ 18（official_channel）+ 4（manifest）+ 2（store）= 3516`；协议层 317 项在两个解释器上同样通过。
- wheeled 两个解释器均无 SKIPPED；wheel-less 的 3 个 SKIPPED 均为环境缺 wheel 的具名
  说明，非测试被禁用。
- 门禁计数未做任何人为调整：`ci.yml` 三道计数钉与 artifact needles 已按实测重钉为
  3516/40、3307/37、158 passed（与 README 双语一致）。

## 9. CI 状态

- 远端 CI 以 `workflow_dispatch`（RC 分支）触发：`ci.yml` 的 push/PR 触发仅限 `main`，
  因此推送 RC 分支不自动触发；用 `gh workflow run ci.yml --ref release/rc-2026-12-07`
  触发（不建 PR、不动 main）。
- **run 1**（`47854124380`，head `63a2ae7`，2026-12-07T15:26:38Z 创建）：self-test 3.9、
  wheel-less 绿；**self-test 3.11 红**——pytest
  `test_offer_tokens_refuse_tampering_wrong_kind_and_expiry` 报 `DID NOT RAISE ValueError`。
  根因：篡改 `token[:-2] + "AA"` 在随机 MAC 恰以 `AA` 结尾时是 no-op——既有潜伏 flake
  （booking 文件自 v1.1.0 未改动，非本轮代码回归）。修复 `8be8be5`：改为翻转 MAC 首字符
  （确定性且必为有效位置），同型修复 `test_action_approval.py` 的回执篡改。
- **run 2**（`47854676377`，head `8be8be5`，15:29:23Z 创建、15:30:23Z 完成）：
  **conclusion=success**，4/4 job 成功。日志实测：3.9 与 3.11 均
  `self-test: 3516 checks passed across 40 groups`、`158 passed`；wheel-less
  `self-test: 3307 checks passed across 37 groups`；CI Gate success（三条计数门禁与
  artifact needles 全部命中）。
- **不在远端 CI 的清单项（如实）**：`py_compile` 与 `pip-audit` 在 `ci.yml` 中无对应
  步骤（grep 零命中）。两项仅本地执行（§8）：3.9 `py_compile` rc=0；pip-audit 8 条 / 3 包
  （§6）。未把本地结果冒充为远端成功；建议后续以独立 PR 增加信息性 job（pip-audit 在
  3.9 层必然命中 §6 的 8 条，不能做成阻断门禁，除非退役 3.9 层）。

## 10. git 工作树（发布准备检查）

- `git status`：**21 个已跟踪文件修改，0 删除**；**21 个新文件**（17 份文档 + 4 个源码/
  测试文件，含本报告）。另有 `1207upprompt.md`（用户第一轮任务书，会话开始前即未跟踪，**不属于**
  本次变更，保持原样）。
- `git diff --stat`：21 files changed, **+1473 / −201**；`git diff --check` 干净（rc=0）。
- 新文件：
  - 源码：`gateway/app/body_limits.py`(70)、`http_security.py`(283)、
    `security_checks.py`(136)、`tests/test_security_hardening.py`(650)。
  - 文档：`docs/audit/`（BASELINE、FINAL_REMEDIATION_REPORT、REMEDIATION_TRACKER、
    SECURITY_FINDINGS、本文件）、`docs/security/`（THREAT_MODEL、
    PRODUCTION_SECURITY_CHECKLIST、CRYPTOGRAPHY_REVIEW、H5_AUTH_V2、
    CARD_SEAL_DECISION）、`docs/engineering/`（CHANGELOG、TEST_STRATEGY、
    PLUGIN_SANDBOX_DESIGN）、`docs/operations/`（DATABASE_MIGRATION、
    BACKUP_AND_RESTORE、DEPLOYMENT_SECURITY）、`docs/privacy/DATA_LIFECYCLE.md`。
- 敏感面扫描：未跟踪文件中 **0** 个 `.env`/数据库/密钥/备份/构建产物；diff 内 **0** 处
  私钥或令牌形状（`BEGIN … PRIVATE KEY`、`sk-…`、`ghp_…`、`AKIA…` 正则普查 rc=1）。
  `.env` 仍由 `.gitignore:12` 排除。
- 人工批准后：在 RC 分支 `release/rc-2026-12-07` 提交 2 次并推送（`63a2ae7`、`8be8be5`）；
  **未创建 tag、未发布、未部署**（执行记录见 §13）。

## 11. 阻塞项

1. **四项人工决定**（均已给出建议与依据，不阻断 RC 本身，阻断对应能力）：卡片 seal 是否
   启用；H5 nonce 灰度（需 iOS 联动）；插件沙箱实现；依赖矩阵/解释器下限（3.10+）。
2. **远端 CI 首证**：必须在人工批准并推送后产生；本地门禁已按 CI 等价条件通过。
3. **活体集成未验证**（本轮无生产访问权限，属预期）：真实 Stripe/Shopify/Woo 回调、
   真实 relay/node 卡片渲染、`docker build`、目标主机安装器与 `PRODUCTION_SECURITY_CHECKLIST`
   实跑。
4. **H5 端到端**：V2 需要 iOS `PopopxH5Launcher` 发版后才可灰度；当前默认关闭，存量
   V1 不受影响。

## 12. 回滚计划

**当前（未提交）**：无部署动作；直接放弃或保留工作树即可，生产不受影响。

**若批准并部署后需要回滚**：

1. **代码**：`git revert <release-commit>` 或重新部署 `v1.1.0`(`e5c5395`)。
2. **数据库**：schema v5 为纯增量（`h5_auth_nonces` 的 `CREATE … IF NOT EXISTS`，无数据
   搬迁）。注意：旧代码遇到 `user_version > SCHEMA_VERSION` 会**拒绝打开**（
   `database.py::_ensure_bootstrapped` 的显式 RuntimeError），所以代码回滚必须同时恢复
   升级时自动生成的 `.pre-migration-v4-*.bak`（流程见 `DATABASE_MIGRATION.md` §4）。
3. **Vault**：若已执行 `--migrate-secrets`，库内为 `vault2:` 密文，基线代码（仅认
   `vault1:`）打不开——回滚须恢复 `.pre-vault-migration-*.bak`，或在回滚期间保留新
   vault 模块；轮换场景保持旧钥在 `VAULT_KEYS_OLD` 环内。
4. **验证**（回滚后必须全部满足）：`PRAGMA integrity_check`=ok、`PRAGMA user_version`
   符合预期、`/healthz` 200、`--self-test` 的 `app.database` 组通过、抽一条联系人/卡片/
   账单核对。
5. **配置**：新增 6 键全部可选且默认安全（`POPOPX_ENV`、`TRUSTED_PROXIES`、
   `ALLOWED_HOSTS`、`NODE_ALLOW_REMOTE`、`VAULT_KEYS_OLD`、`POPOPX_H5_REQUIRE_NONCE`），
   回滚无需配置迁移。

## 13. RC 执行记录（人工批准后）

| 项 | 值 |
|---|---|
| RC 分支 | `release/rc-2026-12-07` |
| 变更提交 | `63a2ae758b944e53b52bc6bcaefd05d6faa3ab20`（42 files, +5150/−201；2026-12-07T23:26:12+08:00） |
| 测试修复提交 | `8be8be58fb0f59a025216f98c9048ff0654bc6e1`（2026-12-07T23:29:13+08:00） |
| 推送时间 | 首次推送锚点 = run 1 创建 2026-12-07T15:26:38Z；修复推送 = repo `pushed_at` 15:29:18Z（run 2 创建 15:29:23Z） |
| CI run 1 | `47854124380`（head 63a2ae7）：3.9 绿、wheel-less 绿、3.11 红（既有 flake）、CI Gate 红 → 根因修复后重跑 |
| CI run 2 | `47854676377`（head 8be8be5）：**success**，4/4 job 绿（详见 §9） |
| 远端 job 状态 | self-test (Python 3.9) success；self-test (Python 3.11) success；wheel-less success；CI Gate success |
| 人工决定保持 | 卡片 seal 禁用；H5 V2 默认关（300 s 兼容策略保留）；插件沙箱仅设计；3.9 依赖层保留并逐条记录 8 条 advisory（§6）；3.11 层使用已验证修复版本 |
| 远端 CI 未覆盖项 | `py_compile`、`pip-audit`（`ci.yml` 无对应步骤；本地执行，见 §8/§9/§6） |
| 未执行 | 正式 tag、GitHub Release、生产部署、生产数据库迁移、生产密钥修改、真实支付 |
| RC 验收 | **通过**（依据：run 2 全绿；head `8be8be5`） |

## 判定

**A — 可进入 RC（发布候选），附条件。**

证据：15 个安全面逐项复核通过（本轮新发现的 3 个缺陷已修复并有回归测试）；P0 无未处理
缺陷（唯一 partial 为 H5 V1 窗口，V2 已就绪且向后兼容）；双解释器 self-test 3516/40、
pytest 158、wheel-less 3307/37、3.9 语法门与 pip-audit 均按实测通过；工作树无秘密/
产物/删除；回滚路径明确且已验证备份机制。

条件（不影响 RC 定性，但须人工确认）：

1. 默认保持：seal 禁用、H5 nonce 关闭、沙箱不实现、3.9 依赖层维持（8 条 advisory 的
   修复全部要求 Python ≥3.10，属 P2-06-01 needs-decision）。
2. 推送后以 CI run 作为首个远端证据；若计数门禁与本地不一致，以修复为准，不调门禁。
3. 生产部署前执行 `PRODUCTION_SECURITY_CHECKLIST.md` 并完成活体集成验证。

**RC 验收（人工批准流程）：通过** —— 远端 run `47854676377`（head `8be8be5`）4/4 job
成功，计数门禁实测 3516/40（3.9 + 3.11）、3307/37（wheel-less）、158 passed；run 1 的
唯一失败为既有 flake，已按根因修复并重跑通过。`py_compile` 与 `pip-audit` 为本地门禁
（远端 CI 未定义对应步骤），如实记录于 §9。

---

## 2026-12-08 补充注记（不改动上文原始记录）

- Python 3.9 的定位由决策文件 D1 正式化：CPython 3.11 = 唯一生产支持层；3.9 = CI
  兼容层（`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`，
  `STATUS: PENDING_OWNER_SIGNATURE`）。
- CVE-2026-63374 专项核验与第一方路径加固见
  `docs/audit/RELEASE_REVIEW_REPORT.md` §2.5；该 CVE 未被标记为已修复或已接受。
- 上文 "pytest 158" 为当时实测值；补充轮新增 8 条出站 IDNA 回归测试后门禁为 166
  （提交 `a1bab0f`）。
