# 正式发布审查报告（Release Review）— POPOPX Service Suite

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`），
> PR #3/#2 已合并。** 本文中的 `PENDING_OWNER_SIGNATURE` 为历史快照；当前一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

日期：2026-12-07 · 阶段：正式发布审查（任务书 §二–§九）· 分支：`release/rc-2026-12-07`
补充轮：2026-12-08（AnyIO CVE 专项 / CI 门禁 RC 重应用 / Python 3.9 支持政策）

状态图例：

- **[CI]** 已由远端 GitHub Actions 验证（附 run ID / URL）
- **[LOCAL]** 仅本地验证（机器、解释器、命令已记录，未在 CI 复现）
- **[REVIEW]** 已完成代码/证据复核
- **[DECISION]** 等待人工决策
- **[STAGING]** 等待预发验证（本轮只准备方案与证据清单）

本报告与 `RELEASE_CANDIDATE_REPORT.md` 的关系：后者是 RC 阶段的验收记录（冻结于
`1490524`），本报告是进入正式发布审查后的补充核验与决策材料。本报告不改变任何已批准的
安全默认值，不启用任何功能，不构成发布授权。本轮未连接、未修改任何生产环境。

---

## 0. 结论摘要

1. RC 技术验收保持通过：`47855138723`（`1490524`）4/4 job 全部 success。补充轮代码
   tip `a1bab0f`（node WS ASCII 强制 + IDNA 回归测试 + 计数门禁 166）由 run
   `47867705552` 复验 4/4 job 全部 success。[CI]
2. CI 门禁补充已作为**独立 PR #1** 提交（`ci/advisory-gates`，新增 `py_compile`
   3.9/3.11 与 `dependency-audit` 3.9/3.11，只拦"新增 advisory"）。其首跑
   `47857975876`（8/8）**基于 main 代码**（`main@e5c5395`），只证明门禁在 main 上
   可用，**不是 RC 代码上的审计验证**。2026-12-08 修复两处缺陷（`faea6cd`：基线
   注释按目标解释器生成、advisory-clean 层允许空 packages），PR #1 复跑
   `47866979131` 8/8 绿（仍 main 基线）。RC 代码上的重新应用在分支
   `ci/advisory-gates-on-rc`（基于 RC 代码 tip `a1bab0f`）run `47867892147`：8/8 job
   success；基线按 RC 依赖闭包重生成：3.9 = 8 条既有 / 0 新增，3.11 = 0 条 / 0 新增。
   两个 PR 均**未合并**，现有强制门禁策略未变。[CI]
3. 8 条 Python 3.9 advisory 已逐条复核。**AnyIO CVE-2026-63374（anyio < 4.14.2，
   即 3.9 层的 4.12.1）本轮不再按"低风险、建议接受"处理**：专项实测（§2.5）证明
   脆弱原语真实存在，且 node WebSocket 链路在修复前会把原始 Unicode 主机名交给
   ssl；httpx 第一方路径在 egress 前完成 IDNA-2008（实测 SNI=A-label），connectors
   代码强制 ASCII。本轮以 config 层拒收非 ASCII node 主机 + 8 条回归测试关闭可达
   路径（`a1bab0f`，pytest 158→166）。**CVE 的风险接受与 Python 3.9 支持政策合并为
   D1，待人工裁定**；3.11 生产层 anyio 4.16.0 已修复。其余 7 条保持原逐条结论。[REVIEW]
4. 四项发布决策（3.9 风险接受、H5 nonce 灰度、卡片 seal、插件沙箱）全部保持
   "待人工决策"，本报告只给建议值。[DECISION]
5. 预发验证清单（备份恢复演练、商户回调、relay/node 卡片、docker build、主机配置、
   监控/回滚）已就绪，未执行。[STAGING]
6. 阻塞项：人工决策 D1–D4、两项 PR 的人工评审、预发验证执行。无技术性阻塞。

---

## 1. 代码与 CI 核验（任务二）

### 1.1 分支、提交与工作树

| 检查项 | 实测值 | 证据类别 |
|---|---|---|
| 分支 | `release/rc-2026-12-07` | [REVIEW] |
| 代码 HEAD（本报告落库前实测） | `a1bab0f`（`security: refuse non-ASCII node WebSocket hosts and pin the IDNA-2008 egress`） | [REVIEW] |
| 远端 SHA | 推送后 `git ls-remote` 与本地一致（代码 tip `a1bab0f`；其 CI run 见 §1.2 末行） | [REVIEW] |
| 提交关系 | `a1bab0f`（CVE 专项 guard + 8 条回归测试）→ `9fc7e7e`（本报告初版）→ `1490524`（docs/CI 证据）→ `8be8be5`（确定性 tamper 修复）→ `63a2ae7`（安全加固）→ 父提交 `e5c5395`（v1.1.0） | [REVIEW] |
| 工作树 | 干净，仅 `?? 1207upprompt.md`（任务书，按指示不提交） | [REVIEW] |

### 1.2 远端 CI（RC 运行与补充轮复验）

| run | 触发 | SHA | 结果 | 说明 |
|---|---|---|---|---|
| [47854124380](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47854124380) | workflow_dispatch | `63a2ae7` | 失败 | 3.11 pytest `test_offer_tokens_refuse_tampering_wrong_kind_and_expiry` DID NOT RAISE；根因：`token[:-2] + "AA"` 在 MAC 恰以 `AA` 结尾时为空操作（既有 flake，booking 文件自 v1.1.0 未改，非回归）；修复为翻转 MAC 首字符的确定性篡改（`8be8be5`，booking + action_approval 同型修复） |
| [47854676377](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47854676377) | workflow_dispatch | `8be8be5` | 成功 4/4 | 代码 tip 全绿 |
| [47855138723](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47855138723) | workflow_dispatch | `1490524` | 成功 4/4 | 最终 RC tip；job：`wheel-less compatibility (stdlib only)` ✓、`self-test (Python 3.9)` ✓、`self-test (Python 3.11)` ✓、`CI Gate` ✓ |
| [47867705552](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47867705552) | pull_request（PR #2 head） | `a1bab0f` | 成功 4/4 | 补充轮代码 tip：node WS ASCII 强制 + 8 条 IDNA 回归测试 + pytest 门禁 166；job 同左 |

补充轮说明：`a1bab0f` 是 PR #2 的 head；`pull_request` 事件构建的 merge 树以
`main@e5c5395` 为祖先，与 `a1bab0f` 的树相同。计数断言已随补充测试移到
`3516/40`、`166 passed`、`3307/37`（§1.3）。[CI]

关键日志证据（run `47854676377` 日志正文，非 job 名）：3.9 与 3.11 均打印
`self-test: 3516 checks passed across 40 groups` 与 `158 passed`；wheel-less 打印
`self-test: 3307 checks passed across 37 groups`。run `47855138723` 的 `CI Gate`
再次核对了三份 artifact 中的同一批计数字符串。

### 1.3 门禁字符串与套件一致性

`ci.yml` 的断言：`self-test: 3516 checks passed across 40 groups`（两个解释器，
且不得出现 `group(s) skipped`）、`^166 passed`（pytest）、wheel-less
`3307 checks passed across 37 groups` + `3 group(s) skipped on this interpreter:`
并点名 `app.crypto_service.crypto_self_test`、`app.opaque_invite_codec.opaque_invite_self_test`、
`app.main.http_self_test`。与本地套件计数一致。[CI]

补充轮把 pytest 门禁从 158 移到 166：新增 8 条出站 IDNA 回归测试
（`gateway/tests/test_outbound_idna.py` 6 条 + `test_security_hardening.py` 2 条），
两解释器本地实测均 `166 passed`，CI run `47867705552` 断言同一字符串。self-test
计数（3516/40、wheel-less 3307/37）未变。

### 1.4 wheel-less 覆盖边界（任务二.6）

本轮按组差分实测（wheeled 3516 vs wheel-less 3307，Δ209）：

| 类别 | 组 | 差数 | 原因（本树实测） |
|---|---|---|---|
| 整组 SKIPPED | `app.crypto_service.crypto_self_test` | 11 | `cryptography` 缺失（`_self_test_extra` 跳过） |
| 整组 SKIPPED | `app.opaque_invite_codec.opaque_invite_self_test` | 50 | 同上 |
| 整组 SKIPPED | `app.main.http_self_test` | 93 | `fastapi`/`httpx`/`cryptography` 缺失 |
| 组内降级 | `app.vault` | 44→13（Δ31） | `gateway/app/vault.py:552` `crypto_ready = importlib.util.find_spec("cryptography") is not None` |
| 组内降级 | `marketplace.manifest` | 34→30（Δ4） | `gateway/marketplace/manifest.py:365` `find_spec("cryptography")` |
| 组内降级 | `marketplace.store` | 52→50（Δ2） | `gateway/marketplace/store.py:584` 同上 |
| 组内降级 | `presets.official_channel` | 45→27（Δ18） | `gateway/presets/official_channel/__init__.py:501–516`：`make_channel_identity()/make_epoch_key()` 抛 `CryptoUnavailable` 时提前 return，只跑 2 条降级检查 |

恒等式：`3307 + 11 + 50 + 93 + 31 + 18 + 4 + 2 = 3516`。[LOCAL]（按组数字为本机差分；
CI 只断言总数与 3 个点名组，覆盖边界本身没有门禁守护——这是本节的记录目的。）

### 1.5 CI 门禁补充 PR 的运行证据（main 基线，不是 RC 验证）

独立 PR [#1](https://github.com/popopx-chat/popopx-service-suite/pull/1)
（分支 `ci/advisory-gates`，基于 `main@e5c5395`）：

- 首跑 run [47857975876](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47857975876)
  （commit `c928fae`）：8/8 job success —— 既有 4 job（self-test ×2、wheel-less、
  CI Gate）+ 新增 `py_compile (3.9)`、`py_compile (3.11)`、`dependency audit (3.9)`、
  `dependency audit (3.11)`。日志正文：两个 py_compile leg 各打印 `compiling 61
  Python files`；两个 audit leg 分别 `accepted advisories still present: 15` /
  `7`，`NEW advisories: 0`（Linux 侧 3.9 解析到 cryptography 45.0.7）。
- **该结果只证明补充门禁在 main 代码上可用，不能描述为 RC 代码上的审计验证**：
  分支的依赖闭包与计数门禁仍是 main 状态（3460/125/3271），与本报告的 RC 状态
  （3516/166/3307、cryptography 50、anyio 4.12/4.16）不同。
- 2026-12-08 修复两处缺陷（`faea6cd`）：`--write` 增加必填 `--tier-label`，基线
  注释按目标解释器生成（此前硬编码 "Python 3.9"，正是 3.11 基线注释写错的根因）；
  `load_baseline` 接受空 `packages` 映射（advisory-clean 层的合法状态，此前会被
  当作坏基线拒绝）。PR #1 复跑 run
  [47866979131](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47866979131)
  8/8 绿（仍 main 基线）。

### 1.6 RC 代码上的重应用（2026-12-08）

- 分支 `ci/advisory-gates-on-rc`，基于 RC 代码 tip `a1bab0f`：cherry-pick `c928fae`
  （两个新 job，`ci.yml` 的 RC 计数门禁 3516/166/3307 保持不变）与 `faea6cd`
  （checker 修复），新增 commit `724cb06` 按 RC 依赖闭包重生成两侧基线。
- 远端 run [47867892147](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47867892147)
  （workflow_dispatch，`724cb06`）：**8/8 job success**。关键日志：audit 3.9
  `accepted advisories still present: 8`、3.11 `0`，两侧 `NEW advisories: 0`；
  py_compile 各 `compiling 66 Python files`；self-test（3.9/3.11）与 wheel-less
  按 RC 计数门禁通过，pytest `166 passed`。
- 这是"CI 补充变更在 RC 代码上重新验证"的唯一远端证据；§1.5 的 main 基线运行
  不可替代它。该分支未开 PR、未合并。

---

## 2. Python 3.9 依赖风险审查（任务三）

### 2.1 方法与锁定版本

三个独立仪器：`pip-audit 2.9.0` 审计按 `gateway/requirements.txt` 解析出的运行闭包；
OSV API 取别名与修复区间；GitHub GHSA API 取权威严重性。Python 3.9 层实测锁定
（2026-12-07）：fastapi 0.128.8 / starlette 0.49.3 / anyio 4.12.1 / python-dotenv
1.2.1 / uvicorn 0.39.0 / httpx 0.28.1 / h11 0.16.0 / cryptography 50.0.2。[LOCAL]

Python 3.11 层（RC 已修复层）：fastapi 0.165.2 / starlette 1.10.0 / anyio 4.16.0 /
python-dotenv 1.2.4 / cryptography 50.0.2，pip-audit 0 命中。[LOCAL]

**明确声明：以上 3.11 结果证明的是 3.11 层解析到的版本不受这些 advisory 影响，
不构成 3.9 层"已修复"。** 8 条的修复版本均无法安装到 CPython 3.9，因此 3.9 层
无法通过升级消除；这是"3.9 保留"决策的代价，已记录在案。

### 2.2 清单（8 条）

| # | ID（别名） | 包 | 严重性（GHSA） | 受影响 → 修复 | 3.9 层锁定 |
|---|---|---|---|---|---|
| 1 | PYSEC-2026-161（CVE-2026-48710 / GHSA-86qp-5c8j-p5mr / X41-2026-002，BadHost） | starlette | Medium 6.5（AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N） | <1.0.1 → 1.0.1 | 0.49.3 |
| 2 | PYSEC-2026-249（CVE-2026-54283 / GHSA-82w8-qh3p-5jfq） | starlette | High 7.5（AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H） | <1.3.1 → 1.3.1 | 0.49.3 |
| 3 | PYSEC-2026-248（CVE-2026-54282 / GHSA-jp82-jpqv-5vv3） | starlette | Low 3.7（AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N；PYSEC 侧 CVSS 向量为 5.3） | <1.3.0 → 1.3.0 | 0.49.3 |
| 4 | PYSEC-2026-2281（CVE-2026-48818 / GHSA-wqp7-x3pw-xc5r） | starlette | High 7.5（AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N） | <1.1.0 → 1.1.0 | 0.49.3 |
| 5 | PYSEC-2026-2280（CVE-2026-48817 / GHSA-x746-7m8f-x49c） | starlette | Medium 5.3（AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N） | <1.1.0 → 1.1.0 | 0.49.3 |
| 6 | PYSEC-2026-4025（CVE-2026-63374 / GHSA-82r6-8w77-94w6） | anyio | Critical（CVSS 4.0 AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N） | <4.14.2 → 4.14.2 | 4.12.1 |
| 7 | PYSEC-2026-4024（CVE-2026-64847 / GHSA-5p39-cfhj-2xmp） | anyio | Medium（CVSS 4.0 AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H） | <4.14.2 → 4.14.2 | 4.12.1 |
| 8 | PYSEC-2026-2270（CVE-2026-28684 / GHSA-mf9w-mj56-hr94） | python-dotenv | Medium 6.6（AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H） | <1.2.2 → 1.2.2 | 1.2.1 |

### 2.3 逐条复核

本树实测的"零命中"普查（`app/`（含 plugins）、`connectors/`、`presets/`、
`marketplace/`，排除测试文件）：`request.form`/`Form(` = 0、`url.hostname`/
`url.netloc` = 0、`StaticFiles` = 0、`HTTPEndpoint` = 0、`to_process` = 0、
`import dotenv` = 0、`set_key`/`unset_key` = 0。零命中不是唯一判据，下面每条都给出
功能面与替代路径的核对。

**#1 BadHost（starlette，request.url.path 被 Host 污染）**
- 功能面/调用路径：管理面审计与路径判定读取 `request.url.path`
  （`gateway/app/main.py:3878/3893/3900/3911`），`http_security.py:266` 读取
  `request.url.scheme`。BadHost 的利用面是"被重建 URL 的 path"。
- 间接可达性：可达，但被前置拦截。`HostOriginMiddleware`
  （`gateway/app/http_security.py:198–276`）在路由前用**原始 Host 头**比对：
  重复 Host 一律 400（`host_duplicate`）；`POPOPX_ALLOWED_HOSTS` 配置后始终强制，
  未配置时仅 production 强制、且白名单由 `public_base_url` + 回环推导，比较为
  **精确主机名**（`_matches`，无通配符）。生产下非白名单 Host 在进入任何路由前
  即被 400 `host_not_allowed` 拒绝，污染后的 URL 不会被下游读到。
- 缓解及有效性：有效（中间件先于路由，且不依赖被污染的值）；默认回环绑定进一步
  缩小暴露面。残余条件：运维若把白名单配得过宽（多个别名主机），仍只放行精确名，
  不会放行注入路径形态的 Host。
- 剩余风险：低。**建议：接受。** 责任人/复审：项目所有者（待确认）/ 建议 2027-01-06。

**#2 request.form() 上限对 urlencoded 失效（starlette）**
- 功能面/调用路径：网关没有任何 `Form(...)` 端点声明，也没有 `request.form()`
  调用（全树 0 命中），因此不存在进入该解析器的路径。
- 间接可达性：无。此外所有读取请求体的入口走 `gateway/app/body_limits.py::read_bounded`
  （JSON 面 1 MiB、webhook 面 512 KiB，先看 Content-Length、流式累计超限即中止，
  `gateway/app/body_limits.py:1–40`；调用点含 `main.py` 与 7 个插件文件），
  即使未来引入表单解析，解析前也有全局上限。
- 剩余风险：低（框架内潜在，产品内无面）。**建议：接受**；把"新增 Form 端点时先
  评估该 advisory"写入评审准则。

**#3 request.url 权威段被路径重排污染（starlette）**
- 功能面/调用路径：全树无任何 `request.url.hostname` / `.netloc` 读取（0 命中）；
  读取的只有 `.path` 与 `.scheme`。该 advisory 的杀伤面是"信任 url.hostname 的代码"，
  本产品不存在这样的代码。
- 间接可达性：无第一方路径。残余：若未来代码改为信任 `url.hostname`，需重新评估。
- 剩余风险：低。**建议：接受**。

**#4 StaticFiles UNC 路径 SSRF/NTLM 泄露（starlette，仅 Windows）**
- 功能面/调用路径：本产品不挂载 `StaticFiles`（0 命中）；部署目标为 Linux（安装器
  `install_ubuntu22.sh`）与 macOS（`install_macos.sh`），CI 均为 ubuntu-24.04。
- 间接可达性：无（功能未使用 + 平台不适用）。
- 剩余风险：无（当前发布形态）。**建议：接受**。

**#5 HTTPEndpoint getattr 分派（starlette）**
- 功能面/调用路径：全树无 `HTTPEndpoint` 子类、无 starlette `Route(...)` 直注册
  （0 命中）；HTTP 面全部经 FastAPI `APIRoute`，方法集显式声明。
- 间接可达性：无。
- 剩余风险：无（当前发布形态）。**建议：接受**。

**#6 anyio TLSStream IDNA 2003 主机名编码 → TLS 证书欺骗**（唯一有第一方调用路径）
- 功能面/调用路径：异步 httpx 经 httpcore 的 anyio 后端使用
  `anyio.streams.tls.TLSStream.wrap`。本树第一方异步出站调用点：
  `gateway/app/plugins/ai_agent_plugin.py:1298`（目标 = 运营方配置的
  `endpoint`/`base_url`，`POPOPX_AI_API_KEY` 授权；插件默认开启但未配置即不出站）、
  `gateway/app/plugins/web3_bridge_plugin.py:2991`（RPC 端点由运营方配置；
  `web3_bridge` 默认关闭，`config.py:760`）。
- 间接可达性：存在，但触发链要求同时满足：①运营方在插件配置里填入了**非 ASCII/IDN
  主机名**；②攻击者能劫持该出站连接；③攻击者持有该域名的 IDNA-2003 编码形式证书。
  连接器出站面（payment/commerce/docs 等）使用精确主机白名单、主机名为运营方配置的
  ASCII 域名；攻击者无法从外部请求注入主机名。
- 缓解及有效性：缓解=出站主机由运营方配置、白名单式校验、web3 默认关闭；有效性=
  阻断"外部可控主机名"这一前提，但**不消除** MITM + IDN 组合。2026-12-08 专项实测
  （§2.5）修订了此前的"残余风险低、建议接受"结论：脆弱原语在 3.9 层真实可触发，
  node WebSocket 链路曾可达，现已修复；**该 CVE 不由本轮接受**，与 3.9 支持政策
  合并为 D1，待人工签字。
- 运营侧约束：节点与插件出站主机名必须为 ASCII/A-label；node WS 与 connectors
  已由代码强制（`config.py:458`、`connectors.normalize_endpoint_url`），httpx
  路径由回归测试钉住 A-label seam（§2.5）。
- 责任人/复审：项目所有者（待确认）/ 复审日期随 D1。

**#7 anyio 进程池 stderr 未排空（anyio）**
- 功能面/调用路径：全树无 `anyio.to_process`（0 命中）；同步端点走线程池
  （`to_thread`），不启动进程池。
- 间接可达性：无。
- 剩余风险：无（当前调用形态）。**建议：接受**。

**#8 python-dotenv set_key/unset_key 符号链接跟随（python-dotenv）**
- 功能面/调用路径：**本树第一方不 import python-dotenv**（0 命中）；`config.py`
  自实现 `parse_dotenv` 子集（`gateway/app/config.py:13–14,77`）并在启动时解析；
  从不调用 `set_key`/`unset_key`。python-dotenv 仅作为 `uvicorn[standard]` 的传递
  依赖存在。
- 间接可达性：无第一方路径；攻击前提本身是"本地攻击者 + 可写 .env 目录 + 符号
  链接"，其收益（任意文件覆盖）需要先具备本地写权限。
- 剩余风险：无（当前调用形态）。**建议：接受**。

### 2.4 决策建议（供人工裁定，不是决定）

- **接受 7 条现状 + 单独裁定 CVE-2026-63374**，随 3.9 退役整体消除；复审日期建议
  **2027-01-06**（或与退役阶段 1 排期绑定，取较早者）。触发提前退役的条件沿用 RC
  报告 §6：任一 advisory 被证实可经外部请求实际利用，或出现 3.9 无法规避的新高危。
- **CVE-2026-63374 不随本报告被"接受"**：本轮已关闭第一方可达路径并加回归测试
  （§2.5），但 3.9 层 anyio 4.12.1 的脆弱原语仍在；风险接受需要责任人显式签字，
  且与 Python 3.9 支持政策（§4.1）绑定。
- 风险接受责任人：**项目所有者（待人工确认）**。本报告不代替责任人签字。
- 不将任何一条标记为"已修复"；`pip-audit` 基线文件（PR #1 与 RC 重应用分支）记录
  的是"已接受的既有状态"，不是修复证明。

### 2.5 AnyIO CVE-2026-63374 专项核验（2026-12-08 补充轮）

任务要求"不能证明风险不可达，不得标为低风险或接受"，且"不要只通过静态 grep 得出
结论"。本节用真实 TLS 服务器 + 为 `xn--fa-hia.de` 签发的测试证书 + 屏蔽 DNS 的方式，
在两条解释器层实测整条调用链（探针脚本 `probe_anyio_fixed.py` / `probe_sni.py` /
`probe_websockets.py` / `probe_plugins.py`，均在本机运行，不连接外部网络）。

版本实测：3.9.6 / anyio 4.12.1 / httpx 0.28.1 / httpcore 1.0.9 / idna 3.20 /
websockets 15.0.1；3.11.18 / anyio 4.16.0 / httpx 0.29.0。

**五个必答问题与实测答案**

1. **原始 Unicode hostname 是否会传入 AnyIO TLSStream？**
   取决于调用方。直接调用 anyio 4.12.1 时：`wrap_bio` 实收 `server_hostname='faß.de'`
   （str 原样，`anyio/streams/tls.py:152-154`），服务器观测 SNI=`fass.de`（CPython
   ssl 的 IDNA-2003 编码），verify-ca 握手因证书名不符失败。**第一方 httpx 出站路径
   不会**（见第 2 条）；**node WebSocket 链路在修复前会**：`websockets` 把
   `wsuri.host` 原样作为 `server_hostname`（legacy `client.py:528`、asyncio
   `client.py:393`），实测 Unicode 主机 → SNI=`fass.de`、verify-ca 名不符；A-label
   主机 → SNI=`xn--fa-hia.de`、证书校验通过。
2. **httpx/httpcore 是否已在进入 AnyIO 前执行 IDNA 2008 转换？**
   是。httpx `_urlparse.encode_host`（`httpx/_urlparse.py:348,390`）调用 `idna` 包
   （IDNA 2008）产出 A-label：`faß.de → xn--fa-hia.de`；httpcore 将
   `origin.host` 的 ASCII 字节解码后作为 `server_hostname`
   （`httpcore/_async/connection.py:151-152`），经
   `TLSStream.wrap(hostname=...)`（`httpcore/_backends/anyio.py:70`）进入 ssl。
   实测 `GET https://faß.de/`：两版本层均 HTTP 200，`wrap_bio server_hostname`
   = `'xn--fa-hia.de'`，服务器观测 SNI=`xn--fa-hia.de`；对照 `https://fass.de/`
   被证书校验拒绝。
3. **AnyIO 实际使用的 server_hostname 是什么？**
   httpx 路径上是 A-label：3.9 侧 ssl 收到 str `'xn--fa-hia.de'`；3.11 侧 anyio
   4.16.0 自己先编码为 bytes `b'xn--fa-hia.de'`（两版本层 SNI 相同）。直接以
   Unicode 调用 anyio 4.12.1 时是原样 `'faß.de'`，随后被 ssl 按 IDNA-2003 处理。
4. **非 ASCII 域名能否通过当前插件配置和出站目标校验？**
   插件配置层接受：`normalize_chat_endpoint("https://faß.de/v1")` →
   `https://faß.de/v1/chat/completions`；`configured_rpc_urls` 原样保留 Unicode。
   出站校验因路径而异：connectors 拒绝（`url_host`，实测）；
   httpx 路径在 egress 规范化为 A-label（安全）；node WS 在修复前无任何 ASCII
   校验（`_validate_node_endpoint` 仅检查 loopback/明文/远端开关）。
5. **ASCII 主机名要求是代码强制还是运维文档？**
   修复前仅 connectors 为代码强制；插件出站依赖"httpx 恰好做 IDNA-2008"这一库
   属性，不是本仓库的校验；node WS 无强制。修复后（`a1bab0f`）：node WS 主机在
   config 加载时拒绝非 ASCII（`gateway/app/config.py:458`，错误信息给出 A-label
   建议），connectors 保持原拒绝，httpx 路径由回归测试钉住 seam 值。

**脆弱原语与库行为对照（实测）**

| 场景 | 3.9 层（anyio 4.12.1） | 3.11 层（anyio 4.16.0） |
|---|---|---|
| `"faß.de".encode("idna")`（ssl 用的 2003 codec） | `b"fass.de"` | `b"fass.de"` |
| `idna.encode("faß.de")`（httpx 用的 2008 包） | `b"xn--fa-hia.de"` | `b"xn--fa-hia.de"` |
| 直接 anyio + Unicode host | wrap_bio arg `'faß.de'`，SNI `fass.de`，verify 失败 | wrap_bio arg `b'xn--fa-hia.de'`，SNI A-label，verify 通过 |
| httpx 真实路径 `https://faß.de/` | HTTP 200，SNI `xn--fa-hia.de` | HTTP 200，SNI `xn--fa-hia.de` |
| websockets `wss://faß.de/` | SNI `fass.de`，verify 名不符（修复前可达） | 同名原样透传（lib 行为未变；现由 config 拒绝） |

**路线评估（3.9 保留前提下）**

- 出站 hostname ASCII 强制：已用于 node WS（config，fail-closed）与 connectors
  （`normalize_endpoint_url`），是本次关闭可达路径的主要手段。
- 经 IDNA-2008 规范化：httpx 路径已具备（`idna` 包为 httpx 硬依赖），本轮用回归
  测试固定"进入 ssl 的 hostname 恒为 A-label"这一属性，防止库升级把原始字符串
  重新透传给 ssl。推荐作为允许 IDN 路径的标准方案（验收判据=seam 捕获值）。
- 不建议：全链路一律拒绝 IDN（会破坏 httpx 早已正确的 IDN 支持）；升级 anyio 到
  4.14.2+（要求 Python ≥3.10，等于删除 3.9 支持，属 D1 范围，本轮不做）。

**本轮落地（`a1bab0f`）**

- `gateway/app/config.py:458`：`POPOPX_NODE_WS_URL` 主机非 ASCII 时抛
  `ConfigError`，并给出 A-label 写法；附正控制测试（A-label 主机加载成功）。
- `gateway/tests/test_outbound_idna.py`（6 条）：stdlib/IDNA-2008 编码对照、
  httpx URL `raw_host`、httpx TLS seam（A-label + ASCII 对照）、ai_agent chat
  端点 seam、web3 RPC seam、connectors 拒绝/接受。
- `gateway/tests/test_security_hardening.py`（+2 条）：node WS 非 ASCII 拒绝、
  A-label 接受。
- 两解释器本地 `166 passed` [LOCAL]；CI run `47867705552` 断言 `166 passed` [CI]。

**结论**：CVE-2026-63374 的脆弱原语在 3.9 层实测存在；第一方 httpx 路径不可达
（A-label 预编码，实测 SNI），connectors 不可达（ASCII 强制），唯一可达的
node WebSocket 路径已关闭。3.11 生产层 anyio 4.16.0 已修复。**因此本轮没有把该
CVE 标为"低风险"或"已接受"**；其风险接受与 Python 3.9 支持政策合并为 D1，待人工
裁定。

---

## 3. CI 门禁补充（任务四）

### 3.1 交付物（独立 PR #1，未合并）

- 分支 `ci/advisory-gates`（基于 `main@e5c5395`），commits `c928fae`（门禁与基线）
  + `faea6cd`（2026-12-08 修复，见 §3.1 末条），PR：
  https://github.com/popopx-chat/popopx-service-suite/pull/1
- 新 job（**不进入 `CI Gate` 的 needs，不改变现有强制门禁**）：
  - `py_compile (Python 3.9/3.11)`：`python -m compileall -q gateway`，先要求
    `.py` 文件数 ≥50（main 树实测 61；RC 树 66）以防"零文件绿灯"。
  - `dependency audit (Python 3.9/3.11)`：把 `gateway/requirements.txt` 装入独立
    venv，`pip-audit==2.9.0` 装在另一个工具 venv，审计目标 site-packages；
    `scripts/ci/advisory_check.py` 与 `scripts/ci/advisory-baseline-<py>.json`
    对比，分类"既有（过）/新增（拦）/已修复（报告，提示收敛基线）"。
    匹配用"包名 + 任意标识符（id 或别名）"，防止 PYSEC→GHSA 主 ID 迁移误报新增；
    tooling（pip/setuptools/wheel）按名排除（随 runner 镜像漂移，非产品依赖）；
    报告结构缺失（无 dependencies 列表）按"审计损坏"报错，绝不当作零漏洞。
- 基线来源（实测）：`main@e5c5395` 上 3.9 = 15 条/4 包（cryptography 45.0.7 ×7 +
  starlette ×5 + anyio ×2 + python-dotenv ×1）、3.11 = 7 条/1 包（cryptography ×7）。
  Linux 侧 cp39 经 abi3 前向兼容同样解析到 45.0.7（PR CI 实测 15/7 全部命中既有），
  44.0.3 兜底解析的 advisory 集是 45.0.7 的子集（OSV 实测），基线两种解析都覆盖。
- 2026-12-08 修复（`faea6cd`）：`--write` 必填 `--tier-label`，基线 note 按目标
  解释器生成（修正 `advisory-baseline-3.11.json` 中误写 "Python 3.9" 的描述，根因
  是写死文案）；`load_baseline` 允许空 `packages` 映射，使 advisory-clean 层
  （3.11）可以记录为"0 条"而不是被当成坏基线。PR #1 复跑 run `47866979131`
  8/8 绿（main 基线）。

### 3.2 本地控制（提交前）

- 新 advisory 控制：伪造 `PYSEC-2099-9999` → checker rc=1（NEW 1，拦截）。[LOCAL]
- 别名漂移控制：PYSEC→GHSA 主 ID 切换 → rc=0（仍计既有 15）。[LOCAL]
- 损坏审计控制：`{"dependencies": null}` → rc=2（拒绝放行）。[LOCAL]
- RC 后状态模拟（cryptography 50.0.2）：3.9 → 8 既有/7 已修复/0 新增；3.11 →
  0 既有/7 已修复/0 新增，均 rc=0。[LOCAL]
- 空基线控制（`faea6cd` 后）：advisory-clean 的 3.11 审计对空 packages 基线
  判 0/0/0 rc=0；反向把 3.9 审计（8 条）对该空基线测出 `8 NEW`、rc=1，证明
  "空集放行"不是空操作。[LOCAL]
- `--write` 无 `--tier-label` → rc=2 报错；带 `--tier-label 3.9/3.11` 生成的
  note 分别写明对应解释器。[LOCAL]

### 3.3 未决

- 是否在观察期后把这两个 job 设为必需（required check）：**待人工决策**。本轮按
  "不改变现有发布门禁策略"的指令，只新增、不改动。
- 基线收敛节奏：每次修复性升级在同一 commit 内 `--write` 收紧基线（PR 描述已写明）。

### 3.4 RC 代码上的重应用与基线（2026-12-08）

- 分支 `ci/advisory-gates-on-rc`：`a1bab0f` → `7bc5f8c`（`c928fae` cherry-pick）
  → `d191513`（`faea6cd` cherry-pick）→ `724cb06`（RC 基线）。cherry-pick 未改动
  `ci.yml` 中的 RC 计数门禁（3516/166/3307）。
- 基线（按 RC 依赖闭包实测生成，`--write --tier-label`）：
  - `advisory-baseline-3.9.json`：3 包 8 条（starlette 0.49.3 ×5、anyio 4.12.1 ×2、
    python-dotenv 1.2.1 ×1），3.9.6 venv；
  - `advisory-baseline-3.11.json`：空映射（0 条），3.11.18 venv。
- 远端 run `47867892147` 8/8 绿：audit 3.9 = `8 既有/0 新增`、3.11 = `0/0`；
  job 列表与日志见 §1.6。**这是 RC 代码上重新验证的远端证据**；PR #1 的 8/8
  （run 47857975876 / 47866979131）是 main 基线，不替代它。
- 边界说明：基线在本地 venv 生成，远端 CI 在 Linux 上独立解析、下载、审计；
  本地结果不冒充远端成功。

---

## 4. 发布决策记录（任务五）

| # | 决策项 | 当前状态（本轮未改变） | 建议（待人工批准） | 责任人/日期 |
|---|---|---|---|---|
| D1 | Python 3.9 支持政策 + 依赖风险（含 CVE-2026-63374 接受） | 3.9 层保留，8 条 advisory 记录在案；CVE-2026-63374 **未接受**，第一方可达路径已关闭（§2.5）。决策文件已拟制：`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`，`STATUS: PENDING_OWNER_SIGNATURE` | 按 §4.1：3.11 = 唯一生产支持层；3.9 = CI 兼容层（保留，不删除），设退役触发条件；其余 7 条按原建议，CVE 单独签字；复审 2027-01-06 | 项目所有者（待签署）/ 复审日待批准 |
| D2 | H5 nonce 灰度 | 服务端校验存在但**默认关闭**（`POPOPX_H5_REQUIRE_NONCE=false`，`gateway/app/config.py:816`）；`validate_h5_nonce` 要求 16 字节随机数的 32 位小写 hex（`crypto_service.py:873–884`）；回放窗口 `H5_MAX_SKEW_SECONDS=300`（`crypto_service.py:104`） | 灰度顺序：预发开启 → 观察 V2 客户端全部通过 → 生产开启；回滚=关闭该环境变量（即时、服务端生效，无客户端发版依赖） | 待人工排期 |
| D3 | 卡片 seal 继续禁用 | 仅有 HMAC 帮助函数与自测（`crypto_service.py:1020–1068`、自测 1659–1685），**没有任何路由/插件引用**（实测 0 调用点）；"禁用"=无启用面 | 继续禁用；重新评估条件=客户端可验证的 seal 格式定稿 + 密钥分发方案 + 迁移/回滚设计三者齐备 | 待人工排期 |
| D4 | 插件进程/容器沙箱 | 仅设计文档 `docs/engineering/PLUGIN_SANDBOX_DESIGN.md`（状态：设计稿，未实现）；插件仍为同进程模块 | 正式发布后单独立项；第一里程碑=进程级隔离原型（目标主机无容器运行时的约束见该文档） | 待人工排期 |

以上四项均"未自行启用/未改变默认值"；本报告不产生任何默认行为变化。

### 4.1 Python 3.9 支持政策分析（任务 §3）

**三个层次（按现有仓库证据区分）**

| 层 | 定义 | 现有证据 |
|---|---|---|
| 正式生产支持 | 安装器与容器实际运行的解释器 | `gateway/requirements.txt:4` "Target interpreter: CPython 3.11"；`install_ubuntu22.sh:28` `PYTHON_VERSION="3.11"`（deadsnakes 安装 3.11，:429 注释说明）; `install_macos.sh:58` 同值、:240–250 明确把 Apple `/usr/bin/python3`（3.9）排除；`start_macos.sh:117–129` 候选仅 3.11；`gateway/Dockerfile:22` `FROM python:3.11-slim`；README §"3.11 is the suite's target interpreter" |
| CI 兼容性测试 | 矩阵里的旧解释器腿，证明代码仍可运行 | `ci.yml` self-test 矩阵 `["3.9","3.11"]`；wheel-less 腿固定 3.11；3.9 腿承担旧 stdlib/wheel 兼容回归 |
| 历史兼容层 | 代码保持 3.9 可运行的语法与依赖范围（无安装承诺） | 依赖范围保留 cp39-abi3 轮子（cryptography 50）；本轮为 3.9 路径补 node WS ASCII 强制与 IDNA 回归测试 |

**一致性结论**：安装面（Ubuntu/macOS/Docker）事实上已只承诺 3.11；CI 仍测 3.9；
`requirements.txt` 的范围刻意保留 3.9 可解析。三者并不矛盾，但"3.9 是否属于支持面"
没有成文定义——这正是 D1 要裁定的问题。另需注意：CPython 3.9 上游已于 2025-10
结束安全维护，3.9 层拿不到新的 CPython 安全修复，这是比 8 条 wheel advisory 更
长期的风险。

**建议（待人工批准，不自行执行）**

1. **正式支持层 = 3.11**：与安装器/Docker 现状对齐并写入发布文档；生产事故响应只
   覆盖 3.11。
2. **3.9 = CI 兼容层**：保留 CI 3.9 腿（不删支持），用于尽早发现语法/依赖范围回归；
   不承诺生产使用，不在 3.9 上出具安全修复。
3. **退役触发**（任一发生即启动退役评审）：3.9 专属 advisory 被证实可实际利用；
   或任一依赖的修复版本要求 Python ≥3.10（anyio 4.14.2+ 已满足）；或 CPython 3.9
   结束维护超过一个发布周期。
4. **CVE-2026-63374**：3.9 层按"已关闭第一方可达路径 + 保留记录"处理，但不被本
   报告接受；3.11 层已修复，可作为生产承诺的一部分。

---

## 5. 预发环境准备（任务六，只准备方案，未执行）

说明：以下全部为 [STAGING]，本轮未连接或修改任何生产环境，未使用任何生产密钥。

### 5.1 检查单核对

- 基准文档：`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`（146 行，9 节：
  启动硬性条件 / 网络与代理 / 主机与文件系统 / 秘密与令牌 / 数据面与迁移 /
  业务与协议边界 / 上线后 10 分钟只读验证 / 备份与恢复 / 变更管理）。
- 本轮 RC 新增需补入部署说明的项：`POPOPX_ALLOWED_HOSTS`（精确主机名列表，
  生产未配置时按 `public_base_url`+回环推导并强制）、`POPOPX_H5_REQUIRE_NONCE`
  （默认 false）、请求体上限（JSON 1 MiB / webhook 512 KiB，无配置项）、
  `POPOPX_NODE_WS_URL` 主机必须为 ASCII/A-label（非 ASCII 在 config 加载即拒绝，
  见 §2.5）。

### 5.2 数据库备份/恢复演练（预发执行）

1. 停写窗口或热备：`sqlite3 "$DB" ".backup '/backup/pre-rc-$(date +%s).db'"`；
   记录 `PRAGMA integrity_check` 与 `PRAGMA journal_mode`（应为 wal）。
2. 恢复演练：把备份复制到隔离目录，`sqlite3 副本 "PRAGMA integrity_check;"` 必须
   输出 `ok`；以 `POPOPX_DB_PATH=副本` 在沙盒启动网关，跑健康检查与管理面只读
   端点；确认 schema 版本（v5，含 H5 nonce 表）迁移在副本上可重复执行。
3. 证据清单：备份文件大小/校验和、integrity_check 输出、副本启动日志、健康检查
   响应体、回滚到备份的耗时。

### 5.3 商户回调验证（预发执行，测试模式凭据）

- Stripe：test-mode webhook secret，发送带 `Stripe-Signature` 的测试事件；断言签名
  窗口（300 s）外拒绝、重放命中 `payment_events` 主键幂等、退款签名与 clawback
  上限钳制（root 令牌）。
- Shopify/Woo：dev store 的 base64 HMAC 报文与去重；错误签名必须 4xx 且不落库。
- 证据清单：请求/响应状态、DB 中事件表的行数与唯一性、拒绝路径的审计行。

### 5.4 relay / node 卡片验证（预发执行）

- 环境：预发节点（popopx-chat node，ws://127.0.0.1:5225）+ 测试 relay。
- 用例：服务卡片投递、卡片按钮回调（含 booking 的 `pxbk1` 回执链）、官方频道
  订阅广播、零保留断言（卡片/回执 token 不落盘，扫描用对照行证明扫描有效）。
- 证据清单：节点日志、网关 callbacks 表行、落盘扫描（含对照组）、ephemeral 投递
  计数。

### 5.5 Docker build 验证（预发执行）

- `docker build -f gateway/Dockerfile gateway` 与 `docker compose build`（按
  `docker-compose.yml`）；断言镜像内 `python -m app.main --self-test` 按镜像已装
  依赖层打印期望计数（wheeled 层为 `3516/40`），非 root 运行；镜像**故意不带**
  HEALTHCHECK（Dockerfile 注释：就绪取决于外部 node），健康探针由 compose/编排的
  `/healthz` 承担，验证该探针按预期工作。
- 证据清单：镜像 ID/大小、构建日志尾部、容器内 self-test 输出、healthcheck 结果。

### 5.6 目标主机配置检查（预发执行）

- `POPOPX_ALLOWED_HOSTS` 精确主机名清单与 `public_base_url` 一致；TLS 终结位
  （反代或直连）与 Host/Origin 语义一致；默认回环绑定（除非显式 `--lan`）；防火墙
  仅暴露 443（或反代端口）；DB 文件权限仅服务账号可读写；`.env` 权限 0600、
  无多余备份副本泄放。

### 5.7 监控、告警与回滚方案（预发执行）

- 监控：健康端点、错误率、`data_lifecycle_audit` 增长、outbox 积压、磁盘/内存。
- 告警：沿用 alert_ops 插件的 HMAC 告警（预发配置测试接收端），验证告警去重与
  重放缓存。
- 回滚：代码=重新部署上一发布 tag（v1.1.0 镜像/目录）；数据=恢复 5.2 的备份；
  配置=所有新开关默认关（H5 nonce off、seal 无启用面），回滚无需改客户端。

---

## 6. PR 准备（任务七）

### 6.1 RC PR（`release/rc-2026-12-07` → `main`，合并需人工批准）

状态：PR [#2](https://github.com/popopx-chat/popopx-service-suite/pull/2) 已发起
（unmerged）。提交 `9fc7e7e` 后的 pull_request run `47859269328` 4/4 绿；补充轮
代码 tip `a1bab0f` 的 pull_request run `47867705552` 4/4 绿；报告补充 commit
`ccf56cf` 的 pull_request run `47869021604` 4/4 绿（同 SHA 的 workflow_dispatch
重复 run `47869022602` 已取消，不用于取证）。**不合并。**

- **变更摘要**：RC 安全加固（vault2 密钥层级、请求体上限、Host/Origin 校验与
  安全响应头、CSP、schema v5 H5 nonce 服务端校验默认关、依赖修复层 cryptography
  50、确定性 tamper 测试修复、审计/变更日志/RC 报告/本报告）；补充轮新增 node WS
  ASCII 强制与 8 条出站 IDNA 回归测试（§2.5）。
- **CI 结果（真实链接）**：run 47855138723（RC tip 1490524，4/4）；run 47867705552
  （代码 tip a1bab0f，4/4）；9fc7e7e 时的 47859269328（4/4）；报告 tip ccf56cf 的
  47869021604（4/4）。后续文档 commit 的运行随 PR 描述回填。
- **测试结果**：3.9.6 与 3.11.18 `3516/40`、wheel-less `3307/37`（3 组点名 SKIPPED）、
  pytest `166 passed`；均为 CI 复现的计数门禁，非本地拷贝。
- **已接受风险**：3.9 层 7 条 advisory（本报告 §2，CVE-2026-63374 除外）、H5 nonce
  默认关闭、seal 禁用、沙箱未实现、`docker build` 与商户/relay 实链路未验证（§5）。
- **未解决风险**：CVE-2026-63374 未接受（D1，第一方可达路径已关闭，§2.5）；
  Python 3.9 支持政策待裁定（§4.1）；预发验证未执行；两项 PR 待人工评审。
- **预发验证要求**：§5.2–5.7 全部通过并留证，方可进入生产发布决策。
- **回滚方案**：代码回滚到 v1.1.0；数据恢复备份；配置回滚无需客户端变更；
  schema v5 为增量迁移（非破坏性），回滚代码后旧代码可继续读旧表。

### 6.2 CI 补充 PR #1（独立，未合并）

见 §3.1；PR #1 现有 commits `c928fae` + `faea6cd`，描述需同步"修复说明 + 复跑
`47866979131`（main 基线）"。RC 代码上的重应用是分支 `ci/advisory-gates-on-rc`
（run `47867892147`，8/8），未开 PR、未合并。回滚 = revert 对应 commit（门禁与
基线各自独立，互不依赖）。

---

## 7. 状态分类表（任务九）

| 事项 | 状态 |
|---|---|
| 分支/HEAD/远端 SHA/提交关系/工作树核验 | [REVIEW] 完成 |
| RC CI run、job 状态、计数字符串 | [CI] 已验证（run 47854124380 / 47854676377 / 47855138723 / 47867705552） |
| `3516/40`、`3307/37`、`166 passed` 与 ci.yml 断言一致 | [CI] 已验证（47867705552） |
| wheel-less 3 组 SKIPPED 原因与 55 条组内降级、Δ209 恒等式 | [LOCAL]（CI 只断言总数与点名组） |
| 8 条 advisory 的 ID/严重性/修复区间/锁定版本 | [REVIEW]（OSV + GHSA + pip-audit 实测） |
| 8 条 advisory 的调用路径与缓解评估 | [REVIEW] 完成（#6 按 §2.5 修订） |
| CVE-2026-63374 专项调用链实测（5 问）与可达路径关闭 | [REVIEW]+[LOCAL] 探针实测；[CI] 回归测试与 guard（47867705552） |
| 3.9 风险接受与责任人/复审日期（含 CVE 单独签字） | [DECISION] 待人工 |
| Python 3.9 支持政策三层定义与建议 | [DECISION] 待人工（§4.1） |
| CI 补充 PR 的设计、基线、控制与运行（main 基线） | [CI] 已验证（PR #1 / run 47857975876、47866979131）；合并待人工 |
| CI 补充在 RC 代码上的重应用与基线 | [CI] 已验证（`ci/advisory-gates-on-rc` / run 47867892147，8/8）；未开 PR |
| 新 job 是否设为 required | [DECISION] 待人工 |
| D1 3.9 支持政策 + 依赖风险（含 CVE-2026-63374） | [DECISION] 待人工 |
| D2 H5 nonce 灰度 | [DECISION] 待人工 |
| D3 卡片 seal 禁用 | [DECISION] 待人工 |
| D4 插件沙箱排期 | [DECISION] 待人工 |
| 预发检查单/备份演练/商户回调/relay 卡片/docker build/主机配置/监控回滚 | [STAGING] 方案就绪，未执行 |
| RC PR #2 | 已发起，未合并（报告补充 `ccf56cf` run 47869021604 4/4；其后文档 commit 的 run 见 PR 描述） |

---

## 8. 阻塞项与下一步

1. **人工决策 D1–D4**（§4；D1 现含 CVE-2026-63374 风险接受与 Python 3.9 支持
   政策，见 §2.5/§4.1；正式决策文件 `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`
   处于 `PENDING_OWNER_SIGNATURE`）——本报告不代替决策。
2. **两项 PR 的人工评审**：RC PR #2 与 CI 补充 PR #1；均未合并。RC 重应用分支
   `ci/advisory-gates-on-rc` 是否转为 PR 亦待人工决定。
3. **预发验证执行**（§5）——需授权与预发环境；本轮零生产接触。
4. 本轮文档 commit 推送后：对该 tip 触发 workflow_dispatch CI 并核对 4/4 绿；
   随后把新 run 链接回填 PR #2 描述（不合并）。

严格禁止事项状态：未合并任何 PR、未创建 tag、未发布 Release、未部署生产、未迁移
生产库、未改生产密钥、未启用 seal、未默认启用 H5 nonce、未强制客户端升级、未删除
3.9 支持、未把 advisory 标记为已修复（CVE-2026-63374 未被接受）、未以重试代替修复。

## 附录 A：证据锚点

- RC CI（supplement 前 tip `1490524`）：https://github.com/popopx-chat/popopx-service-suite/actions/runs/47855138723
- RC 前序失败 run（预存在 tamper flake）：https://github.com/popopx-chat/popopx-service-suite/actions/runs/47854124380
- RC 代码 tip `a1bab0f` CI（CVE 专项 guard + 8 条回归测试，4/4 绿）：
  https://github.com/popopx-chat/popopx-service-suite/actions/runs/47867705552
- RC PR #2：https://github.com/popopx-chat/popopx-service-suite/pull/2 ·
  报告补充 tip `ccf56cf` 的 CI：https://github.com/popopx-chat/popopx-service-suite/actions/runs/47869021604
- CI 补充 PR #1（main 基线）：https://github.com/popopx-chat/popopx-service-suite/pull/1 ·
  run https://github.com/popopx-chat/popopx-service-suite/actions/runs/47857975876 ·
  修复后复跑 https://github.com/popopx-chat/popopx-service-suite/actions/runs/47866979131
- CI 补充在 RC 代码上的重应用（分支 `ci/advisory-gates-on-rc`，非 PR）：
  https://github.com/popopx-chat/popopx-service-suite/actions/runs/47867892147
- 计数证据（run 47854676377 日志正文）：`3516 checks passed across 40 groups`（3.9/3.11）、
  `3307 checks passed across 37 groups`（wheel-less）；当前计数 `166 passed`
  （40 adapter + 126 dedicated，run 47867705552 日志）。
- 依赖审计原始报告：pip-audit 2.9.0 JSON（main 3.9：27 条含 tooling，过滤后 15；
  main 3.11：7；RC 3.9：8；RC 3.11：0）。注意：`47857975876` 为 main 代码上的结果，
  RC 代码上的审计验证仅以 `47867892147` 为准（日志 `accepted advisories still present: 8/0`、
  `compiling 66 Python files`）。
- CVE-2026-63374 本机探针脚本：`/tmp/idna_probe/`（`probe_anyio_fixed.py`、
  `probe_sni.py`、`probe_websockets.py`、`probe_plugins.py`），结论见 §2.5。
