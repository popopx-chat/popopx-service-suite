# 发布链路阻塞与交接报告

- 读取时间（UTC）：2026-12-07T18:14:03Z
- 仓库：`popopx-chat/popopx-service-suite`
- 审计分支：`audit/readiness-2026-12-08`
- 本文件所在提交的父提交：`da56a84c6ef15849f41116344c36c92ca7d6fe69`；本提交 SHA 见分支 tip 与最终对话报告。
- 本轮性质：只读核验 + docs-only 追加；不改变 PR #3 head、不触发 CI、不合并、不发布、不部署。

> **2026-12-08 更新：2026-12-07 的阻塞已部分解除。**
> D1 已由所有者签署（`5aa8308`，`SIGNED_BY_OWNER`）；`rwadep`（非作者，Write）已批准
> PR #3@`5aa8308` 与 PR #2@`aeb4fda`；PR #3 合并为 `aeb4fda`，PR #2 合并为 `be15e0a`；
> `main` push run `47952717528` 8/8。R1–R9 已完成；当前剩余阻塞为 R10 预发、R11 Release、
> R12 生产。以下 §1–§10 保留 2026-12-07 历史快照。签署一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

## 1. 历史基线（2026-12-07）

| 对象 | 实时值 |
|---|---|
| `main` | `e5c53954ff169f6768e635763bab4030eb32a2d0` |
| `release/rc-2026-12-07` | `898720ed275ef273d58181501b1791e85128271b` |
| `governance/d1-required-checks-staging-gate`（PR #3 head） | `5a06914f0dbe63f805d87eb254d4d26c7e9f5380` |
| `audit/readiness-2026-12-08`（本文件所在分支） | 提交前 `da56a84`；本提交后见 tip |
| PR #3 | OPEN，base `release/rc-2026-12-07` ← head `5a06914`，`mergeStateStatus=BLOCKED`，`reviewDecision=REVIEW_REQUIRED`，`mergedAt=null` |
| PR #2 | OPEN，base `main` ← head `898720e`，`mergeStateStatus=BLOCKED`，`reviewDecision=REVIEW_REQUIRED`，`mergedAt=null` |

## 2. PR #3 CI 证据

| 项目 | 值 |
|---|---|
| 运行 | [47884806521](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47884806521) |
| 事件 | `pull_request` |
| head | `5a06914f0dbe63f805d87eb254d4d26c7e9f5380` |
| 结论 | `success` |
| check-runs | 8/8 `success`，app_id 15368 |

8 个 contexts：`self-test (Python 3.9)`、`self-test (Python 3.11)`、`wheel-less compatibility (stdlib only)`、`py_compile (Python 3.9)`、`py_compile (Python 3.11)`、`dependency audit (Python 3.9)`、`dependency audit (Python 3.11)`、`CI Gate`。

该证据在本轮读取时有效；PR #3 head 未移动、未重跑。

## 3. D1 状态

- 文件：`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`（治理分支）
- `STATUS: PENDING_OWNER_SIGNATURE`
- 实际签署人、签署日期：待填写
- 风险责任人：项目所有者
- 建议复审日期：2027-01-06
- 本轮未签署、未改状态、未创建签署提交
- 正式表述：**第一方已识别路径加固，但 Python 3.9 CI 兼容层仍保留受影响 AnyIO 依赖。**
- 不将 CVE-2026-63374 描述为已修复或已接受

## 4. 非作者审查状态

- 协作者：仅 `popopx-chat`（`admin`，且为 PR #3/#2 作者）；无 invitations。
- PR #3 reviews：2 条作者 `COMMENTED`（`a4a44b1`、`3664dd3`），无 `APPROVE`。
- PR #2 reviews：1 条作者 `COMMENTED`（`898720e`），无 `APPROVE`。
- 作者 `COMMENTED` 不构成 GitHub 正式批准；作者不能批准自己的 PR。
- 所需审查者：真实、独立、非作者、具 **Write** 权限的 GitHub 账号（最小必要权限，不需要 Admin/Maintain）。

## 5. PR #2 的 4/8 缺口分析

| 项目 | 值 |
|---|---|
| PR #2 head | `898720e` |
| 已产生 contexts（4） | `CI Gate`、`self-test (Python 3.9)`、`self-test (Python 3.11)`、`wheel-less compatibility (stdlib only)` |
| 缺失 contexts（4） | `py_compile (Python 3.9)`、`py_compile (Python 3.11)`、`dependency audit (Python 3.9)`、`dependency audit (Python 3.11)` |
| 结构原因 | `898720e` 的 `.github/workflows/ci.yml` 仅有 `self-test`、`wheel-less`、`ci-gate` 三组 job；治理分支 `5a06914` 才新增 `compile-gate` 与 `dependency-audit`，并把 `pull_request.branches` 扩展到 `release/**` |
| 结论 | 4/8 是旧 head 工作流造成，不是当前工作流缺陷 |
| 正确修复路径 | 合并 PR #3 → RC 前进 → PR #2 head 自动跟随新 RC → 真实 `pull_request` 触发 8-job 工作流 → 8/8 → 非作者 APPROVE → 合并 PR #2 |
| 本轮动作 | 不更新 PR #2、不触发无意义 CI、不删除/降级任何 required context |

## 6. 预发与生产阻塞摘要

- 预发：Environment `total_count=0`；repo secrets/variables 均为空；无部署 workflow；无主机/集群/入口、无预发 DB/备份目标、无测试商户 sandbox、无 relay/node 测试对象、无监控/回滚责任人。详见 `STAGING_INFRASTRUCTURE_ONBOARDING.md`。
- 生产：无生产 Environment/secrets/variables/部署 workflow/主机/registry/digest 流程；仅本地镜像 `popopx-service-suite-gateway:1`；运行手册不等于已部署能力。详见 `PRODUCTION_INFRASTRUCTURE_ONBOARDING.md`。
- 既有 Release：`v1.1.0`（Latest，2026-12-05T00:34:31Z），tag 指向 `e5c5395`；本轮未创建新 tag/Release。

## 7. 保护规则（实时回读）

`main` 与 `release/rc-2026-12-07` 一致：

- `required_status_checks.strict=true`，8 个 contexts，app_id 15368
- `enforce_admins.enabled=true`
- `required_approving_review_count=1`，`dismiss_stale_reviews=true`
- `required_conversation_resolution.enabled=true`
- `allow_force_pushes.enabled=false`，`allow_deletions.enabled=false`
- rulesets：`[]`

本轮未修改任何保护规则。

## 8. 本轮文件与操作

新增（本提交，均位于审计分支）：

1. `docs/audit/D1_OWNER_SIGNATURE_REQUEST.md`
2. `docs/audit/INDEPENDENT_REVIEWER_INVITATION_GUIDE.md`
3. `docs/audit/STAGING_INFRASTRUCTURE_ONBOARDING.md`
4. `docs/audit/PRODUCTION_INFRASTRUCTURE_ONBOARDING.md`
5. `docs/audit/RELEASE_CHAIN_RESUME_PROCEDURE.md`
6. `docs/audit/RELEASE_CHAIN_BLOCKER_HANDOFF_REPORT.md`

已执行：只读状态核验、六份 docs-only 文档、审计分支提交与推送。

未执行：合并 PR、创建 tag/Release、预发/生产部署、修改保护、修改 D1、伪造 review、创建 Environment/secrets、触发 CI（审计分支 push 不在 `push.branches=[main]` 内，不触发）。

## 9. 责任分工

| 阻塞项 | 负责角色 | 可执行动作 |
|---|---|---|
| D1 签署 | 项目所有者（唯一签署人） | 填写真实签署人/日期/残余风险确认并提交 |
| 非作者 APPROVE | 所有者邀请 + 独立审查者 | 授予 Write、审查、正式 `APPROVE` |
| 预发接入 | 所有者 / 运维 / 后端 | 按 `STAGING_INFRASTRUCTURE_ONBOARDING.md` 提供真实环境与证据 |
| 生产接入 | 所有者 / 运维 / 安全 | 按 `PRODUCTION_INFRASTRUCTURE_ONBOARDING.md` 提供真实环境与证据 |
| PR 合并/发布/部署 | 所有者（授权后由 Qoder 按规程执行） | 仅在门禁全部满足后按 `RELEASE_CHAIN_RESUME_PROCEDURE.md` 执行 |

## 10. 续跑起点（2026-12-08 更新）

- R1–R9 已完成（D1 签署、PR #3/#2 真实 `pull_request` 8/8、非作者批准、正常合并、合并后验证）。
- 当前最早未满足门禁：**R10 预发（`BLOCKED_STAGING_PREREQUISITES`）**。
- 其后依次为：R11 Release（`BLOCKED_RELEASE_GATES`）→ R12 生产（`BLOCKED_PRODUCTION_PREREQUISITES`）。
- 本轮不重跑 PR #3/#2 已成功的 8/8；若后续 head 变化，才需在新 head 重新验证。

## 11. 最终状态（2026-12-08 更新）

发布链路**仍未完成**，不得声称已发布。

已解除：

- D1：`SIGNED_BY_OWNER` @ `5aa8308`。
- 非作者审查：`rwadep` 已批准 PR #3@`5aa8308` 与 PR #2@`aeb4fda`。
- PR #3/#2 合并：`aeb4fda` / `be15e0a`，合并后 `main` CI 8/8。

仍阻塞（并列）：

- **`BLOCKED_STAGING_PREREQUISITES`**（R10，最早）
- **`BLOCKED_RELEASE_GATES`**（R11）
- **`BLOCKED_PRODUCTION_PREREQUISITES`**（R12）
