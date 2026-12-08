# 自动化执行基线（2026-12-08 轮次）

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`）。**
> 本文中的 `PENDING_OWNER_SIGNATURE` 与“未签署”表述均为签署前历史快照；当前一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

- 读取时间（UTC）：2026-12-07T17:55:44Z
- 读取时本地 HEAD：`3664dd3`（`governance/d1-required-checks-staging-gate`）
- 仓库：`popopx-chat/popopx-service-suite`（远端 `https://github.com/popopx-chat/popopx-service-suite.git`）
- 本文件为 docs-only 追加，不改变任何代码、配置、保护规则或环境。

## 1. 分支实时 SHA

| 分支 | SHA |
|---|---|
| `main` | `e5c53954ff169f6768e635763bab4030eb32a2d0` |
| `release/rc-2026-12-07` | `898720ed275ef273d58181501b1791e85128271b` |
| `governance/d1-required-checks-staging-gate` | `3664dd3bdb80ded95d3fb9ab8cffb5d651a620ee` |

## 2. PR 实时状态

| PR | 状态 | base ← head | head SHA | mergeStateStatus | reviewDecision | mergedAt |
|---|---|---|---|---|---|---|
| #3 | OPEN | `release/rc-2026-12-07` ← `governance/...` | `3664dd3` | `BLOCKED` | `REVIEW_REQUIRED` | null |
| #2 | OPEN | `main` ← `release/rc-2026-12-07` | `898720e` | `BLOCKED` | `REVIEW_REQUIRED` | null |
| #1 | CLOSED | `main` ← `ci/advisory-gates` | `faea6cd` | `BLOCKED` | `REVIEW_REQUIRED` | null |

## 3. D1 签署状态

- 文件：`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`（治理分支）
- `STATUS: PENDING_OWNER_SIGNATURE`；实际签署人、签署日期均为“待填写”。
- 无签署提交；本轮未代签、未改状态。
- CVE-2026-63374 准确表述：第一方已识别路径加固，但 Python 3.9 CI 兼容层仍保留受影响 AnyIO 依赖；未修复、未接受。

## 4. required contexts 与 check-runs

required contexts（main 与 RC 逐字相同，app_id 均为 15368）：

1. `self-test (Python 3.9)`
2. `self-test (Python 3.11)`
3. `wheel-less compatibility (stdlib only)`
4. `py_compile (Python 3.9)`
5. `py_compile (Python 3.11)`
6. `dependency audit (Python 3.9)`
7. `dependency audit (Python 3.11)`
8. `CI Gate`

PR #3 head `3664dd3`：8 个 check-runs 全部 `success`，app_id 15368；真实 `pull_request` run [47881044934](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47881044934)，event=`pull_request`。
PR #2 head `898720e`：仅有 4 个 check-runs（self-test ×2、wheel-less、CI Gate）成功；缺 py_compile ×2、dependency audit ×2。

## 5. 分支保护（实时回读）

`main` 与 `release/rc-2026-12-07` 均为：

- `required_status_checks.strict=true`，8 个 contexts（app_id 15368）
- `enforce_admins.enabled=true`
- `required_pull_request_reviews.required_approving_review_count=1`，`dismiss_stale_reviews=true`
- `required_conversation_resolution.enabled=true`
- `allow_force_pushes.enabled=false`；`allow_deletions.enabled=false`
- rulesets：`[]`

## 6. 审查者与 review 状态

- 仓库协作者：仅 `popopx-chat`（即 PR 作者）；无 invitations。
- PR #3 reviews：`popopx-chat` 的 2 条 `COMMENTED`（`a4a44b1`、`3664dd3`）；无 APPROVE。
- PR #2 reviews：`popopx-chat` 的 1 条 `COMMENTED`（`898720e`）；无 APPROVE。
- PR #3 review threads：0 个，全部已解决；`reviewDecision=REVIEW_REQUIRED`。
- GitHub 禁止作者批准自己的 PR；非作者 APPROVE 当前不可得。

## 7. 预发/生产配置与 Release

- GitHub Environments：`[]`。
- repo Actions secrets：无；variables：无。
- 部署 workflow：仅 `.github/workflows/ci.yml`；无 staging/production 部署 workflow。
- 预发申请文档字段仍为“待填写”；无预发主机、secrets、测试商户、relay/node 测试对象、备份/回滚目标。
- 现有 Release：`v1.1.0`（Latest，2026-12-05T00:34:31Z）；tag `v1.1.0` 指向 `e5c5395`。本轮未创建新 tag/Release。

## 8. 工作区

- 仅 `1207upprompt.md` 未跟踪；无其他未提交修改。

## 9. 本轮已执行与未执行

已执行：只读状态核验、基线文档整理、PR #3 docs-only 提交与真实 PR CI 复核。

未执行：合并 PR #3/#2、创建 tag/Release、预发部署、生产部署、修改保护规则、任何管理员旁路。

## 10. 阶段判定

- D1 未签署 → 最早门禁为 **`BLOCKED_PENDING_D1_SIGNATURE`**；PR #3/#2 不得合并。
- 非作者 APPROVE 缺失 → 同一路径上的第二道门禁（`BLOCKED_PENDING_NON_AUTHOR_APPROVAL`）。
- 预发环境与 secrets 不存在 → **`BLOCKED_STAGING_PREREQUISITES`**，不得创建虚假 Environment 或部署。
- 生产 Environment/凭据/部署 workflow 均不存在 → 不得创建 Release 或生产部署。
- 本轮任务书所述生产/预发授权不构成对 D1、非作者 Review、CI 与环境安全门禁的豁免；未用其绕过任何门禁。
