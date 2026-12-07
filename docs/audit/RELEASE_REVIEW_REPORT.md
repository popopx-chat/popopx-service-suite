# 正式发布审查报告（Release Review）— POPOPX Service Suite

日期：2026-12-07 · 阶段：正式发布审查（任务书 §二–§九）· 分支：`release/rc-2026-12-07`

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

1. RC 技术验收保持通过：`47855138723`（`1490524`）4/4 job 全部 success。[CI]
2. CI 门禁补充已作为**独立 PR #1** 提交：新增 `py_compile`（3.9/3.11）与
   `dependency-audit`（3.9/3.11，对比基线、只拦新增 advisory）两类 job，PR 的 CI
   首跑即 8/8 job 全绿（run `47857975876`），两个新门禁按设计给出
   3.9 = 15 条既有/0 新增、3.11 = 7 条既有/0 新增的分类结果。**未合并**，
   现有强制门禁策略未被改动。[CI]
3. 8 条 Python 3.9 advisory 已逐条复核：7 条在第一方代码中无调用路径（含两处此前
   记录之外的实测更正：网关自实现 dotenv 解析、从不 import python-dotenv；请求体
   在解析前有 1 MiB / 512 KiB 上限）；唯一存在第一方调用路径的是 anyio TLSStream
   （出站异步 HTTPS），触发条件要求攻击者同时控制 IDN 主机名并劫持连接，残余风险低。
   建议"接受 + 定期复审 + 随 3.9 退役消除"，责任人/复审日期待人工确认。[REVIEW]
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
| HEAD | `149052495493e0abe8e1ca4293ff412779a21512`（`1490524`） | [REVIEW] |
| 远端 SHA | `git ls-remote` = `1490524…21512`，与 HEAD 一致 | [REVIEW] |
| 提交关系 | `1490524`（docs/CI 证据）→ `8be8be5`（确定性 tamper 修复）→ `63a2ae7`（安全加固）→ 父提交 `e5c5395`（v1.1.0） | [REVIEW] |
| 工作树 | 干净，仅 `?? 1207upprompt.md`（任务书，按指示不提交） | [REVIEW] |

### 1.2 远端 CI（RC 三次运行）

| run | 触发 | SHA | 结果 | 说明 |
|---|---|---|---|---|
| [47854124380](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47854124380) | workflow_dispatch | `63a2ae7` | 失败 | 3.11 pytest `test_offer_tokens_refuse_tampering_wrong_kind_and_expiry` DID NOT RAISE；根因：`token[:-2] + "AA"` 在 MAC 恰以 `AA` 结尾时为空操作（既有 flake，booking 文件自 v1.1.0 未改，非回归）；修复为翻转 MAC 首字符的确定性篡改（`8be8be5`，booking + action_approval 同型修复） |
| [47854676377](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47854676377) | workflow_dispatch | `8be8be5` | 成功 4/4 | 代码 tip 全绿 |
| [47855138723](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47855138723) | workflow_dispatch | `1490524` | 成功 4/4 | 最终 RC tip；job：`wheel-less compatibility (stdlib only)` ✓、`self-test (Python 3.9)` ✓、`self-test (Python 3.11)` ✓、`CI Gate` ✓ |

关键日志证据（run `47854676377` 日志正文，非 job 名）：3.9 与 3.11 均打印
`self-test: 3516 checks passed across 40 groups` 与 `158 passed`；wheel-less 打印
`self-test: 3307 checks passed across 37 groups`。run `47855138723` 的 `CI Gate`
再次核对了三份 artifact 中的同一批计数字符串。

### 1.3 门禁字符串与套件一致性

`ci.yml` 的断言：`self-test: 3516 checks passed across 40 groups`（两个解释器，
且不得出现 `group(s) skipped`）、`^158 passed`（pytest）、wheel-less
`3307 checks passed across 37 groups` + `3 group(s) skipped on this interpreter:`
并点名 `app.crypto_service.crypto_self_test`、`app.opaque_invite_codec.opaque_invite_self_test`、
`app.main.http_self_test`。与本地套件计数一致。[CI]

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

### 1.5 CI 门禁补充 PR 的运行证据

独立 PR [#1](https://github.com/popopx-chat/popopx-service-suite/pull/1)
（分支 `ci/advisory-gates`，commit `c928fae`）的首跑 run
[47857975876](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47857975876)：
8/8 job success —— 既有 4 job（self-test ×2、wheel-less、CI Gate）+ 新增
`py_compile (3.9)`、`py_compile (3.11)`、`dependency audit (3.9)`、`dependency audit (3.11)`。
关键日志正文：两个 py_compile leg 各打印 `compiling 61 Python files with Python
3.9.25 / 3.11.18`；两个 audit leg 分别打印 `accepted advisories still present: 15` /
`7`，`fixed: 0`，`NEW advisories: 0`（Linux 侧 3.9 解析到 cryptography 45.0.7，
与基线逐条吻合）。[CI]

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
  `web3_bridge` 默认关闭，`config.py:745`）。
- 间接可达性：存在，但触发链要求同时满足：①运营方在插件配置里填入了**非 ASCII/IDN
  主机名**；②攻击者能劫持该出站连接；③攻击者持有该域名的 IDNA-2003 编码形式证书。
  连接器出站面（payment/commerce/docs 等）使用精确主机白名单、主机名为运营方配置的
  ASCII 域名；攻击者无法从外部请求注入主机名。
- 缓解及有效性：缓解=出站主机由运营方配置、白名单式校验、web3 默认关闭；有效性=
  阻断"外部可控主机名"这一前提，但**不消除** MITM + IDN 组合。残余风险：低（前提
  门槛高），但这是 8 条中唯一需要跟踪升级优先级的一条。
- **建议：接受，但列为 3.9 退役阶段 1 的首要升级动因**；运营侧约束：插件出站主机名
  必须为 ASCII 域名（写入部署检查单）。
- 责任人/复审：项目所有者（待确认）/ 建议 2027-01-06。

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

- **接受 8 条现状**，随 3.9 退役整体消除；复审日期建议 **2027-01-06**（或与退役
  阶段 1 排期绑定，取较早者）。触发提前退役的条件沿用 RC 报告 §6：任一 advisory
  被证实可经外部请求实际利用，或出现 3.9 无法规避的新高危。
- 风险接受责任人：**项目所有者（待人工确认）**。本报告不代替责任人签字。
- 不将任何一条标记为"已修复"；`pip-audit` 基线文件（PR #1）记录的是"已接受的
  既有状态"，不是修复证明。

---

## 3. CI 门禁补充（任务四）

### 3.1 交付物（独立 PR #1，未合并）

- 分支 `ci/advisory-gates`（基于 `main@e5c5395`），单 commit `c928fae`，
  PR：https://github.com/popopx-chat/popopx-service-suite/pull/1
- 新 job（**不进入 `CI Gate` 的 needs，不改变现有强制门禁**）：
  - `py_compile (Python 3.9/3.11)`：`python -m compileall -q gateway`，先要求
    `.py` 文件数 ≥50（实测 61）以防"零文件绿灯"。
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

### 3.2 本地控制（提交前）

- 新 advisory 控制：伪造 `PYSEC-2099-9999` → checker rc=1（NEW 1，拦截）。[LOCAL]
- 别名漂移控制：PYSEC→GHSA 主 ID 切换 → rc=0（仍计既有 15）。[LOCAL]
- 损坏审计控制：`{"dependencies": null}` → rc=2（拒绝放行）。[LOCAL]
- RC 后状态模拟（cryptography 50.0.2）：3.9 → 8 既有/7 已修复/0 新增；3.11 →
  0 既有/7 已修复/0 新增，均 rc=0。[LOCAL]

### 3.3 未决

- 是否在观察期后把这两个 job 设为必需（required check）：**待人工决策**。本轮按
  "不改变现有发布门禁策略"的指令，只新增、不改动。
- 基线收敛节奏：每次修复性升级在同一 commit 内 `--write` 收紧基线（PR 描述已写明）。

---

## 4. 发布决策记录（任务五）

| # | 决策项 | 当前状态（本轮未改变） | 建议（待人工批准） | 责任人/日期 |
|---|---|---|---|---|
| D1 | Python 3.9 依赖风险接受/退役 | 3.9 层保留，8 条 advisory 记录在案 | 接受现状；复审 2027-01-06；退役计划按 RC 报告 §6 三阶段；触发条件=任一可实际利用 | 项目所有者（待确认）/ 复审日待批准 |
| D2 | H5 nonce 灰度 | 服务端校验存在但**默认关闭**（`POPOPX_H5_REQUIRE_NONCE=false`，`gateway/app/config.py:801`）；`validate_h5_nonce` 要求 16 字节随机数的 32 位小写 hex（`crypto_service.py:873–884`）；回放窗口 `H5_MAX_SKEW_SECONDS=300`（`crypto_service.py:104`） | 灰度顺序：预发开启 → 观察 V2 客户端全部通过 → 生产开启；回滚=关闭该环境变量（即时、服务端生效，无客户端发版依赖） | 待人工排期 |
| D3 | 卡片 seal 继续禁用 | 仅有 HMAC 帮助函数与自测（`crypto_service.py:1020–1068`、自测 1659–1685），**没有任何路由/插件引用**（实测 0 调用点）；"禁用"=无启用面 | 继续禁用；重新评估条件=客户端可验证的 seal 格式定稿 + 密钥分发方案 + 迁移/回滚设计三者齐备 | 待人工排期 |
| D4 | 插件进程/容器沙箱 | 仅设计文档 `docs/engineering/PLUGIN_SANDBOX_DESIGN.md`（状态：设计稿，未实现）；插件仍为同进程模块 | 正式发布后单独立项；第一里程碑=进程级隔离原型（目标主机无容器运行时的约束见该文档） | 待人工排期 |

以上四项均"未自行启用/未改变默认值"；本报告不产生任何默认行为变化。

---

## 5. 预发环境准备（任务六，只准备方案，未执行）

说明：以下全部为 [STAGING]，本轮未连接或修改任何生产环境，未使用任何生产密钥。

### 5.1 检查单核对

- 基准文档：`docs/security/PRODUCTION_SECURITY_CHECKLIST.md`（146 行，9 节：
  启动硬性条件 / 网络与代理 / 主机与文件系统 / 秘密与令牌 / 数据面与迁移 /
  业务与协议边界 / 上线后 10 分钟只读验证 / 备份与恢复 / 变更管理）。
- 本轮 RC 新增需补入部署说明的项：`POPOPX_ALLOWED_HOSTS`（精确主机名列表，
  生产未配置时按 `public_base_url`+回环推导并强制）、`POPOPX_H5_REQUIRE_NONCE`
  （默认 false）、请求体上限（JSON 1 MiB / webhook 512 KiB，无配置项）。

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

状态：本报告提交并通过该 tip 的 workflow_dispatch CI 后发起；**不合并**。
PR 描述采用以下正文（摘要）：

- **变更摘要**：RC 安全加固（vault2 密钥层级、请求体上限、Host/Origin 校验与
  安全响应头、CSP、schema v5 H5 nonce 服务端校验默认关、依赖修复层 cryptography
  50、确定性 tamper 测试修复、审计/变更日志/RC 报告/本报告）。
- **CI 结果（真实链接）**：run 47855138723（RC tip 1490524，4/4）；RC PR 发起后的
  pull_request run 与本报告 commit 的 workflow_dispatch run 将补充在此。
- **测试结果**：3.9.6 与 3.11.18 `3516/40`、wheel-less `3307/37`（3 组点名 SKIPPED）、
  pytest `158 passed`；均为 CI 复现的计数门禁，非本地拷贝。
- **已接受风险**：3.9 层 8 条 advisory（本报告 §2）；H5 nonce 默认关闭；seal 禁用；
  沙箱未实现；`docker build` 与商户/relay 实链路未验证（预发清单 §5）。
- **未解决风险**：anyio TLSStream（§2.3 #6）为唯一有第一方调用路径项；
  预发验证未执行；两项 PR 待人工评审。
- **预发验证要求**：§5.2–5.7 全部通过并留证，方可进入生产发布决策。
- **回滚方案**：代码回滚到 v1.1.0；数据恢复备份；配置回滚无需客户端变更；
  schema v5 为增量迁移（非破坏性），回滚代码后旧代码可继续读旧表。

### 6.2 CI 补充 PR #1（独立，未合并）

见 §3.1；描述已包含变更摘要、基线来源、本地控制证据、不改门禁声明与回滚
（revert 单 commit 即可）。

---

## 7. 状态分类表（任务九）

| 事项 | 状态 |
|---|---|
| 分支/HEAD/远端 SHA/提交关系/工作树核验 | [REVIEW] 完成 |
| RC 三次 CI run、job 状态、计数字符串 | [CI] 已验证（run 47854124380 / 47854676377 / 47855138723） |
| `3516/40`、`3307/37`、`158 passed` 与 ci.yml 断言一致 | [CI] 已验证 |
| wheel-less 3 组 SKIPPED 原因与 55 条组内降级、Δ209 恒等式 | [LOCAL]（CI 只断言总数与点名组） |
| 8 条 advisory 的 ID/严重性/修复区间/锁定版本 | [REVIEW]（OSV + GHSA + pip-audit 实测） |
| 8 条 advisory 的调用路径与缓解评估 | [REVIEW] 完成 |
| 3.9 风险接受与责任人/复审日期 | [DECISION] 待人工 |
| CI 补充 PR 的设计、基线、控制与运行 | [CI] 已验证（PR #1 / run 47857975876）；合并待人工 |
| 新 job 是否设为 required | [DECISION] 待人工 |
| D1 3.9 接受/退役 | [DECISION] 待人工 |
| D2 H5 nonce 灰度 | [DECISION] 待人工 |
| D3 卡片 seal 禁用 | [DECISION] 待人工 |
| D4 插件沙箱排期 | [DECISION] 待人工 |
| 预发检查单/备份演练/商户回调/relay 卡片/docker build/主机配置/监控回滚 | [STAGING] 方案就绪，未执行 |
| RC PR 发起 | 待本报告 tip 的 CI 转绿后发起（不合并） |

---

## 8. 阻塞项与下一步

1. **人工决策 D1–D4**（§4）——本报告不代替决策。
2. **两项 PR 的人工评审**：RC PR 与 CI 补充 PR #1；均未合并。
3. **预发验证执行**（§5）——需授权与预发环境；本轮零生产接触。
4. 本报告提交后：对 tip 触发 workflow_dispatch CI 并核对 4/4 绿；随后发起 RC PR
   并把两个 run 链接回填到 PR 描述。

严格禁止事项状态：未创建 tag、未发布 Release、未部署生产、未迁移生产库、未改生产
密钥、未启用 seal、未默认启用 H5 nonce、未强制客户端升级、未删除 3.9 支持、未把
advisory 标记为已修复、未做无关大规模重构。

## 附录 A：证据锚点

- RC CI：https://github.com/popopx-chat/popopx-service-suite/actions/runs/47855138723
- RC 前序失败 run：https://github.com/popopx-chat/popopx-service-suite/actions/runs/47854124380
- CI 补充 PR：https://github.com/popopx-chat/popopx-service-suite/pull/1 ·
  run https://github.com/popopx-chat/popopx-service-suite/actions/runs/47857975876
- 计数证据（run 47854676377 日志正文）：`3516 checks passed across 40 groups`（3.9/3.11）、
  `158 passed`、`3307 checks passed across 37 groups`（wheel-less）。
- 依赖审计原始报告：pip-audit 2.9.0 JSON（main 3.9：27 条含 tooling，过滤后 15；
  main 3.11：7；RC 3.9：8；RC 3.11：0）。
