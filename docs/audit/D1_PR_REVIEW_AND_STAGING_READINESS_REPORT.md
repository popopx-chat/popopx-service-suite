# D1 签署、PR 审查、CI Required Checks 与预发准备 — 最终审计报告

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`），
> PR #3/#2 已合并。** 本文的 `PENDING_OWNER_SIGNATURE` 与阻塞结论为签署前历史快照；
> 当前发布门禁见 `docs/audit/V1.2.0_RELEASE_GATE_INVENTORY.md`，签署一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

- 报告日期：2026-12-08
- 仓库：`popopx-chat/popopx-service-suite`
- RC 分支：`release/rc-2026-12-07` @ `898720e`（7 个提交，基于 `main@e5c5395`）
- 治理分支：`governance/d1-required-checks-staging-gate`（基于 RC tip；初始 tip `4afc88f`，本报告随其后 docs 提交推送）
- 本报告不构成合并、发布或预发授权。

## 8.1 执行摘要

**本轮完成**

- D1 决策草案与全文一致性更新（`d75e90f`）：`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`（`STATUS: PENDING_OWNER_SIGNATURE`），同步 README 双语、RC 报告、安全清单、`requirements*.txt` 注记。
- PR #2 逐文件 AI 审查（15 个重点问题 + F1/F2/F3 findings），发布为 COMMENT_ONLY：[comment](https://github.com/popopx-chat/popopx-service-suite/pull/2#issuecomment-7489613356)。
- PR #1 历史主线基线审查与定位，发布评论：[comment](https://github.com/popopx-chat/popopx-service-suite/pull/1#issuecomment-7489646627)。
- 复核 `ci/advisory-gates-on-rc` @ `724cb06`（基于 `a1bab0f`，缺 2 个 RC docs 提交），确认由治理分支取代，无需独立新 PR。
- CI Gate 加固并落盘（`a734e19`/`a436d56`/`c49002b`/`4afc88f`）：compile-gate、per-tier dependency-audit、fail-closed gate + artifact 内容/计数断言。
- main 分支保护配置 8 个真实 required contexts，并以真实 run 验证（run 47872229691 8/8）与失败阻断探针（run 47872693981 红）。
- 本地/RC 全矩阵复跑：self-test 3516/40 ×2、wheel-less 3307/37 + 3 named SKIPPED、pytest 166 ×2、py_compile 66 文件 ×2、pip-audit 3.9 = 8 accepted/0 NEW、3.11 = 0/0、IDNA 专项 6 passed ×2、secret scan 0 命中、`git diff --check` rc=0。
- 预发申请、Go/No-Go、回滚计划与最终报告成文（本轮未执行预发）。
- F1 文档缺陷修正：`docs/security/PRODUCTION_SECURITY_CHECKLIST.md:39` 不再把 `POPOPX_GATEWAY_HOST=127.0.0.1` 称作默认值。

**未完成（需人工）**

- D1 真实签署（不得由 Qoder 代签）。
- PR #2 的人工 review 与最终 APPROVE（D1 签署前不得 APPROVE）。
- 预发环境/测试凭据/窗口/负责人确认，以及预发执行授权。
- F2（`crypto_service.py` docstring 措辞，Info）未改代码，记录在案。

**阻塞项**

1. D1 `PENDING_OWNER_SIGNATURE`。
2. PR #2 因缺少 4 个新 required contexts 呈 `BLOCKED`（工作流排序问题，F3；非代码红）。
3. 预发未获任何授权。

**当前是否允许合并：否。** **当前是否允许预发：否。** **当前是否允许正式发布：否。**
本轮未合并任何 PR、未打 tag、未创建 Release、未部署、未执行预发、未触碰生产数据/密钥。

## 8.2 D1 决策

| 项目 | 内容 |
|---|---|
| Python 3.11 | 唯一正式生产支持版本；官方安装器/Dockerfile/生产依赖均以 3.11 为准；新生产环境不得部署 3.9。 |
| Python 3.9 | 仅 CI 兼容性回归层；3.9 矩阵保留（本任务不得删除）；3.9 通过不代表生产安全支持。 |
| CVE-2026-63374 | 受影响 AnyIO < 4.14.2（修复版要求 Python ≥3.10）。3.11 生产层实测 anyio 4.16.0，不在受影响范围；3.9 兼容层保留 anyio 4.12.1，残余风险保留。第一方可达路径已加固（node WS 配置拒绝非 ASCII、connectors 仅 ASCII、httpx 预编码 A-label），但不等于依赖已修复。**未标记为已修复，也未标记为已接受。** |
| 责任人 | 项目所有者 |
| 签署状态 | `PENDING_OWNER_SIGNATURE` |
| 复审日期 | 2027-01-06（建议值，随签署生效） |
| 提前复审触发条件 | 新第一方非 ASCII→AnyIO TLS 路径；websockets/httpx/httpcore/AnyIO 版本变化；3.9 advisory 被证实可利用；3.11 生产依赖新 advisory；3.9 矩阵变化；新增插件/RPC/Webhook/node 出站路径；上游影响评估变化（详见 D1 §3.7）。 |

## 8.3 PR Review

### PR #2（RC → main）

| 项目 | 值 |
|---|---|
| base SHA | `e5c5395`（v1.1.0） |
| head SHA | `898720e` |
| 文件范围 | 46 文件，+6018/−203（`e5c5395..898720e`） |
| review 结论 | **COMMENT_ONLY**（AI 逐文件审查；15 个重点问题全部作答；F1 Low 已在治理分支修正、F2 Info、F3 Note） |
| 阻塞问题 | D1 未签署（不得 APPROVE）；4 个新 required contexts 不在本 PR workflow（mergeStateStatus `BLOCKED`）；预发未执行 |
| review comment | https://github.com/popopx-chat/popopx-service-suite/pull/2#issuecomment-7489613356 |
| CI run | 最新 PR run [47869536117](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47869536117)（4/4 成功，head `898720e`） |
| 是否允许合并 | **否**（D1、人工批准、required checks 排序均未闭环） |

### PR #1（`ci/advisory-gates` → main，历史主线基线）

| 项目 | 值 |
|---|---|
| base SHA | `e5c5395` |
| head SHA | `faea6cd` |
| 文件范围 | 4 文件：`.github/workflows/ci.yml`、`scripts/ci/advisory_check.py`、两档 baseline JSON |
| review 结论 | **COMMENT_ONLY** — 历史 main 基线，不代表 RC 验证 |
| 阻塞问题 | 与治理链重复且更旧；合并会绕过 RC 治理链 |
| review comment | https://github.com/popopx-chat/popopx-service-suite/pull/1#issuecomment-7489646627 |
| CI run | [47866979131](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47866979131)（8/8 成功） |
| 是否允许合并 | **否**；建议保留为历史证据，或由 owner 在治理链落地后关闭 |

### RC CI 治理 PR（PR #3，新建，仅供审查）

| 项目 | 值 |
|---|---|
| base SHA | `release/rc-2026-12-07` @ `898720e` |
| head SHA | `governance/d1-required-checks-staging-gate`（初始 `4afc88f`；最终 tip 见 §10 输出） |
| 文件范围 | CI workflow、`scripts/ci/*`（checker + 两档 baseline）、D1 文档、README/RC 报告/安全清单一致性更新、本报告与预发文档 |
| review 结论 | 待人工审查（本分支内容即本报告所述变更；不是 APPROVE） |
| 阻塞问题 | D1 签署前不得合并；合并权限属项目负责人 |
| PR URL | https://github.com/popopx-chat/popopx-service-suite/pull/3 |
| CI run | `pull_request` 触发仅限 main，本 PR（base 为 RC）不触发 CI；CI 证据以 `workflow_dispatch` run 47872229691 及最终 docs-tip run 为准 |
| 是否允许合并 | **否**（明确禁止自动合并/由 Qoder 合并） |

### `ci/advisory-gates-on-rc` 复核

- tip `724cb06`（未移动）；base/分支点 `a1bab0f`，3 个提交；**缺** RC 后续 `ccf56cf`、`898720e`。
- 其 run 47867892147（8/8，3.9 = 8 accepted/0 NEW）只覆盖中间代码基线，不是最终 RC tip 证据。
- 治理分支在最终 RC tip 上重放了同等 CI 内容，并附 D1/预发文档，**取代该分支**；不建议再开独立 PR。该分支保留为历史证据；删除属 owner 权限。

## 8.4 CI Required Checks

| 项目 | 值 |
|---|---|
| workflow 文件 SHA | `.github/workflows/ci.yml` blob `0a4684e5fce68be96284dd54b1b781d351776feb`（@ `4afc88f`） |
| job 列表 | `self-test`（matrix 3.9/3.11）、`wheel-less`、`compile-gate`（matrix 3.9/3.11）、`dependency-audit`（matrix 3.9/3.11）、`ci-gate` |
| check-run 实际名称 | `self-test (Python 3.9)`、`self-test (Python 3.11)`、`wheel-less compatibility (stdlib only)`、`py_compile (Python 3.9)`、`py_compile (Python 3.11)`、`dependency audit (Python 3.9)`、`dependency audit (Python 3.11)`、`CI Gate` |
| required contexts | 同上 8 个，逐字匹配；`strict=false`、`enforce_admins=false`、无新增 review/限制 |
| branch protection 快照 | 变更前：main 未保护（404）+ rulesets `[]`；变更后回读与 PUT 体一致（`/tmp/protection_main_2026-12-08.json`） |
| workflow run ID | [47872229691](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47872229691)（`workflow_dispatch`，head `4afc88f`，8/8 success） |
| check-run ID | `self-test 3.9` 146814492481；`self-test 3.11` 146814494067；`wheel-less` 146814492742；`py_compile 3.9` 146814492505；`py_compile 3.11` 146814492539；`audit 3.9` 146814492911；`audit 3.11` 146814492447；`CI Gate` 146815044689 |
| 失败阻断验证 | 探针 run [47872693981](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47872693981)（head `4670780`，已删分支）：self-test ×2 红（146816124649/146816124956）→ `CI Gate` 红（146816624574），日志 `mandatory jobs are not all success: {'self-test': 'failure'}`。另 CI Gate 对 needs 集合漂移、非 success 结果、缺 artifact、artifact 内容/计数不符均 fail closed。 |
| 未完成项 | PR #2 的 head 尚未包含产生 4 个新 context 的 workflow（F3）；待治理链合入 RC/main 后由 PR 自然满足。 |

详细记录：`docs/audit/CI_REQUIRED_CHECKS_VERIFICATION.md`。状态：**CONFIGURED_AND_VERIFIED**（非 `PENDING_GITHUB_ADMIN_ACTION`）。

## 8.5 安全验证

| 项目 | 结果 |
|---|---|
| AnyIO IDNA 测试 | `tests/test_outbound_idna.py` 6 条（编码差异、httpx raw_host、TLS seam + ASCII 正控制、ai_agent、web3、connectors）；+ `test_security_hardening.py` 2 条 node 配置项；本地 3.9/3.11 各 6 passed，全量 pytest 166 passed ×2 |
| node WebSocket hostname 拒绝 | `_validate_node_endpoint` 在配置加载阶段拒绝非 ASCII（`config.py:458`），A-label 正控制通过；唯一 `websockets.connect` 仅用已校验的 `config.node.ws_url` |
| httpx TLS seam | 拦截 `anyio.connect_tcp` + `TLSStream.wrap` 断言 `xn--fa-hia.de`；ASCII 对照；httpx 在进入 AnyIO 前完成 IDNA-2008 预编码 |
| connector hostname | `request_pinned` → `normalize_endpoint_url` 非 ASCII 拒绝；无重定向/代理；固定 IP 仍以原 host 做 SNI/证书校验 |
| Python 3.9 advisory | 8 条既有（anyio 4.12.1 ×2、python-dotenv 1.2.1、starlette 0.49.3 ×5），0 NEW；仅历史兼容层，不构成生产证明 |
| Python 3.11 advisory | 0 条 |
| py_compile | 66 文件 ×2 档（CI 3.9.25 / 3.11.18；本地 3.9.6 / 3.11.18） |
| secret scan | 0 命中（`sk-`/`ghp_`/`AKIA`/PRIVATE KEY 形状）；`git diff --check` rc=0 |
| 其他安全回归 | Host/Origin 中间件最外层且 4xx 仍带安全头；body limit 流式兜底（JSON 1 MiB / webhook 512 KiB）；H5 nonce 一次性消费；vault 未知 key/解密失败 fail closed；console CSP 哈希策略经 headless Chrome 正/负控制实测（正样本 55,931 字符渲染，坏哈希根为空）。 |

## 8.6 预发准备

| 项目 | 状态 |
|---|---|
| 数据库 | 计划已写入 `STAGING_EXECUTION_REQUEST.md` §B（`.backup` + integrity_check + 恢复演练 + schema v5）；未在目标环境执行 |
| 商户 webhook | 计划仅用测试 sandbox，覆盖签名/重放/幂等/refund clamp/重复事件；未执行，未使用任何真实凭据 |
| H5 nonce | 当前 `POPOPX_H5_REQUIRE_NONCE=0`；保持默认；启用属单独审批；未灰度 |
| card seal | 仍 disabled（`docs/security/CARD_SEAL_DECISION.md`）；本轮不得启用 |
| relay/node | 检查项含 loopback、WS URL 校验、非 ASCII 拒绝、TLS、重连、脱敏；未在真实 node 上执行 |
| Docker | `gateway/Dockerfile` python:3.11-slim、非 root、无 HEALTHCHECK（设计选择）；构建/扫描/SIGTERM 检查待执行；不推送生产 registry |
| 监控 | 健康/5xx/webhook 失败/TLS/node 断连/vault 解密失败等指标与阈值待填写 |
| 回滚 | 代码回滚到上一镜像/commit；数据库用已验证备份恢复；负责人与触发阈值待填写 |
| 授权状态 | **PENDING**（授权字段全部待填写；Go/No-Go 当前 **NO-GO**） |

**本轮没有执行预发**：未部署、未重启、未迁移、未使用任何测试或生产商户凭据。

## 8.7 最终状态

**`BLOCKED_PENDING_D1_SIGNATURE`**

理由：D1 尚无项目所有者真实签署；预发环境/凭据/窗口/负责人未确认，预发未获授权；PR #2 人工 review 与合并批准待 D1 签署后完成。即使未来全部条件满足，仍须单独的预发执行授权。

## 附：证据索引

- D1：`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`（`PENDING_OWNER_SIGNATURE`）
- PR #2 审查：https://github.com/popopx-chat/popopx-service-suite/pull/2#issuecomment-7489613356
- PR #1 审查：https://github.com/popopx-chat/popopx-service-suite/pull/1#issuecomment-7489646627
- 治理 PR：https://github.com/popopx-chat/popopx-service-suite/pull/3
- Required checks 记录：`docs/audit/CI_REQUIRED_CHECKS_VERIFICATION.md`
- 预发申请 / Go-No-Go：`docs/audit/STAGING_EXECUTION_REQUEST.md`、`docs/audit/STAGING_GO_NO_GO.md`
- 关键 run：47872229691（8/8）、47872693981（阻断探针）、47869536117（PR #2 4/4）、47866979131（PR #1 8/8）、47867892147（on-rc 8/8）
