# 发布执行基线（2026-12-08 轮次）

- 读取时间（UTC）：2026-12-07T18:23:44Z
- 仓库：`popopx-chat/popopx-service-suite`
- 本文件位于 `audit/readiness-2026-12-08`，为 docs-only 追加；不移动 PR #3 head，不触发 CI。
- 本轮任务书声称 D1 已由用户确认签署；仓库实际文件与提交证据不支持该声明（见 §3）。
- 当前允许推进的阶段：阶段 0 已完成；2026-12-08 更新后 R1–R9 已完成，R10 预发仍阻塞。

> **2026-12-08 更新（本文件 §1–§8 为 2026-12-07 历史快照）**
> - 本地审计分支已 rebase 到 `main@be15e0a`；远端 `origin/audit/readiness-2026-12-08` 已同步到本分支 tip（`be87d8c` 起）。
> - D1 已签署：`SIGNED_BY_OWNER`，签署人 `POPOPX`，日期 `2026-12-08`，签署提交 `5aa8308`。
> - `rwadep`（非作者，Write）已批准 PR #3@`5aa8308` 与 PR #2@`aeb4fda`。
> - PR #3 合并为 `aeb4fda`（CI run `47947322129` 8/8）；PR #2 合并为 `be15e0a`（CI run `47951627514` 8/8）；`main` push run `47952717528` 8/8。
> - 无 open PR；PR #1 已关闭未合并；治理分支已删除；两个 CI 分支已归档为 annotated tag 后删除。
> - 预发/生产仍未就绪：Environments `total_count=0`、secrets/variables 为空、仅 `.github/workflows/ci.yml`。
> - 本轮未创建新 tag/Release，未部署预发/生产。
> - 签署一致性记录：`docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

## 1. 分支实时 SHA

| 分支 | SHA |
|---|---|
| `main` | `e5c53954ff169f6768e635763bab4030eb32a2d0` |
| `release/rc-2026-12-07` | `898720ed275ef273d58181501b1791e85128271b` |
| `governance/d1-required-checks-staging-gate`（PR #3 head） | `5a06914f0dbe63f805d87eb254d4d26c7e9f5380` |
| `audit/readiness-2026-12-08` | 本文件所在提交的父提交为 `e6796ed3d3af1f2dac0d6add6986468f21144783`；本提交 SHA 见分支 tip |

工作区：仅未跟踪 `1207upprompt.md`；无未提交修改。

## 2. PR 实时状态

| PR | 状态 | base ← head | head SHA | mergeable | mergeStateStatus | reviewDecision | mergedAt |
|---|---|---|---|---|---|---|---|
| #3 | OPEN | `release/rc-2026-12-07` ← `governance/...` | `5a06914` | `MERGEABLE` | `BLOCKED` | `REVIEW_REQUIRED` | null |
| #2 | OPEN | `main` ← `release/rc-2026-12-07` | `898720e` | `MERGEABLE` | `BLOCKED` | `REVIEW_REQUIRED` | null |
| #1 | CLOSED | `main` ← `ci/advisory-gates` | `faea6cd` | `MERGEABLE` | `BLOCKED` | `REVIEW_REQUIRED` | null |

PR #3 reviews：`popopx-chat` 两条 `COMMENTED`（`a4a44b1`、`3664dd3`），无 `APPROVE`；review threads 总数 0。
PR #2 reviews：`popopx-chat` 一条 `COMMENTED`（`898720e`），无 `APPROVE`。

## 3. D1 核验结果

| 项目 | 实测 |
|---|---|
| 文件 | `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md` |
| 文档状态 | `STATUS: PENDING_OWNER_SIGNATURE` |
| 实际签署人 | 待填写 |
| 签署日期 | 待填写 |
| 残余风险确认 | 空白 |
| 签署提交 | 未发现；该文件仅有一条历史提交 `d75e90f`（作者 `popopx-chat <vidglobaldep@gmail.com>`，2026-12-08 00:51:43 +0800） |
| 全远端分支搜索 | 仅 `origin/audit/readiness-2026-12-08` 与 `origin/governance/d1-required-checks-staging-gate` 含有该文件，状态均为 `PENDING_OWNER_SIGNATURE` |
| 本地工作区 | 无 D1 修改；仅有未跟踪 `1207upprompt.md` |

结论：**`BLOCKED_PENDING_D1_VERIFICATION`**。

任务书中的“D1 已签署”是待核验声明，不是仓库证据。按任务书 §2.2/§四，不得据此把文件标为已签署，也不得进入依赖 D1 的合并门禁。

## 4. 审查者与权限

| 项目 | 实测 |
|---|---|
| 协作者 | 仅 `popopx-chat`，`role_name=admin`，权限含 admin/maintain/push/triage/pull |
| 待接受邀请 | `[]` |
| Teams | `[]` |
| 非作者 Write 审查者 | 不存在 |
| PR #3 正式 APPROVE | 无 |
| PR #2 正式 APPROVE | 无 |

结论：**`BLOCKED_PENDING_NON_AUTHOR_APPROVAL`**。

作者 `COMMENTED` 不构成 GitHub 正式批准；作者不能批准自己的 PR。

## 5. required contexts 与保护规则

`main` 与 `release/rc-2026-12-07` 实时回读一致：

| # | Context | app_id |
|---|---|---|
| 1 | `self-test (Python 3.9)` | 15368 |
| 2 | `self-test (Python 3.11)` | 15368 |
| 3 | `wheel-less compatibility (stdlib only)` | 15368 |
| 4 | `py_compile (Python 3.9)` | 15368 |
| 5 | `py_compile (Python 3.11)` | 15368 |
| 6 | `dependency audit (Python 3.9)` | 15368 |
| 7 | `dependency audit (Python 3.11)` | 15368 |
| 8 | `CI Gate` | 15368 |

保护配置：

- `required_status_checks.strict=true`
- `enforce_admins.enabled=true`
- `required_approving_review_count=1`
- `dismiss_stale_reviews=true`
- `required_conversation_resolution.enabled=true`
- `allow_force_pushes.enabled=false`
- `allow_deletions.enabled=false`
- rulesets：`[]`

本轮未修改保护规则。

## 6. CI 证据

PR #3 head `5a06914`：

- Run [47884806521](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47884806521)
- `event=pull_request`，`conclusion=success`，head 与实时 head 相同
- check-runs 8/8 `success`，app_id 15368
- 该证据在本次读取时仍有效；本轮未重跑

PR #2 head `898720e`：

- 仅 4 个 check-runs：`CI Gate`、`self-test (Python 3.9)`、`self-test (Python 3.11)`、`wheel-less compatibility (stdlib only)`
- 缺：`py_compile (Python 3.9)`、`py_compile (Python 3.11)`、`dependency audit (Python 3.9)`、`dependency audit (Python 3.11)`
- 原因：`898720e` 的旧工作流只有 3 组 job；治理分支 `5a06914` 才新增 `compile-gate` 与 `dependency-audit`
- 结论：**`BLOCKED_PR2_CI`**；不通过删除 contexts 或拼接 dispatch 运行来“补齐”

## 7. 预发与生产基础设施

| 项目 | 实测 |
|---|---|
| GitHub Environments | `total_count=0`，`[]` |
| repository secrets | `[]` |
| repository variables | `[]` |
| 部署 workflow | 仅 `.github/workflows/ci.yml`（测试/审计，无部署） |
| 预发主机/集群/区域/入口 | 未提供 |
| 预发数据库/备份/恢复演练 | 仅运行手册，无目标环境 |
| 测试商户 sandbox、relay/node 测试对象 | 未提供 |
| 监控/日志/告警/责任人 | 未提供 |
| 生产 registry/digest/签名流程 | 未提供；仅有本地镜像构建 |
| 生产数据库/备份/恢复/回滚 | 仅运行手册 |
| 生产发布审批记录 | 任务书声明已授权；仓库无 Environment/部署记录可核验 |

结论：**`BLOCKED_STAGING_PREREQUISITES`**、**`BLOCKED_PRODUCTION_PREREQUISITES`**。

## 8. Release 现状

- 现有 Release：`v1.1.0`（Latest，2026-12-05T00:34:31Z），tag 对象 `2b38c10`，peeled commit `e5c5395`。
- 本轮未创建新 tag/Release。
- 无 release workflow；只有既有 `v1.1.0`。

## 9. 当前状态机（2026-12-08 更新）

| 阶段 | 状态 |
|---|---|
| 阶段 0 基线 | 已完成（本文件；§1–§8 为 2026-12-07 快照） |
| D1 | 已完成：`SIGNED_BY_OWNER` @ `5aa8308`（签署人 `POPOPX`，日期 `2026-12-08`，残余风险 `YES`） |
| PR #3 CI | 已完成：run `47947322129`，真实 `pull_request` 8/8 |
| PR #3 review | 已完成：`rwadep` `APPROVED` @ `5aa8308` |
| PR #3 merge | 已完成：`aeb4fda` |
| PR #2 CI | 已完成：run `47951627514`，真实 `pull_request` 8/8 |
| PR #2 review/merge | 已完成：`rwadep` `APPROVED` @ `aeb4fda`；合并 `be15e0a` |
| 合并后验证 | 已完成：`main` push run `47952717528` 8/8 |
| 预发 | **`BLOCKED_STAGING_PREREQUISITES`**（R10 未开始） |
| Release | **`BLOCKED_RELEASE_GATES`**（R11 未开始） |
| 生产 | **`BLOCKED_PRODUCTION_PREREQUISITES`**（R12 未开始） |

## 10. 2026-12-07 本轮未执行（历史）

- 未合并 PR #3/#2，未创建 tag/Release，未部署预发/生产。
- 未修改保护规则、未删除 contexts、未启用管理员旁路。
- 未修改 D1、未代签、未把任务书声明当作签署证据。
- 未创建 Environment/secrets，未把本地环境当作预发。
- 未触发 CI（审计分支 docs-only 推送不在 `push.branches=[main]` 内）。

2026-12-08 更新：PR #3/#2 已在真实 `pull_request` 8/8 与非作者批准后正常合并；仍无 tag/Release/预发/生产部署。

## 11. 解除阻塞所需的最小输入

已完成：

1. 项目所有者已把签署人、日期、残余风险确认写入 D1 并提交（`5aa8308`）；PR #3 新 head 已跑出真实 `pull_request` 8/8。
2. 非作者 Write 审查者 `rwadep` 已在 `5aa8308`（PR #3）与 `aeb4fda`（PR #2）提交 `APPROVE`；两 PR 已合并。

仍需要：

3. 所有者提供真实预发/生产资源、凭据来源、备份恢复、回滚、监控与审批证据；不得用占位符或本地环境代替。
4. 上述门禁全部满足后，按 `RELEASE_CHAIN_RESUME_PROCEDURE.md` 从 R10 续跑。
