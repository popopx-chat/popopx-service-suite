# 独立审查者邀请与 APPROVE 指南

- 读取时间（UTC）：2026-12-07T18:14:03Z
- 仓库：`popopx-chat/popopx-service-suite`
- 审计分支：`audit/readiness-2026-12-08`（父提交 `da56a84`）
- 基线：PR #3 head `5a06914f0dbe63f805d87eb254d4d26c7e9f5380`（目标分支 `release/rc-2026-12-07`）
- 本文件不邀请任何人、不创建账号、不伪造 review、不移动 PR #3 head。

> **2026-12-08 更新：审查已完成。**
> `rwadep`（非作者，Write）已在 PR #3 head `5aa8308` 与 PR #2 head `aeb4fda` 提交正式
> `APPROVE`；PR #3 已合并为 `aeb4fda`，PR #2 已合并为 `be15e0a`。以下 §1/§3 的审查前状态
> 为历史快照，无需再邀请审查者。

## 1. 审查状态（2026-12-08 更新）

| 项目 | 实测 |
|---|---|
| 仓库可见性 | public |
| 协作者 | `popopx-chat`（`admin`，作者）+ `rwadep`（`write`，非作者） |
| 待接受邀请 | 0（历史请求轮次；`rwadep` 已接受） |
| PR #3 reviews | `rwadep` `APPROVED`（`5aa8308`）；作者 `COMMENTED` 为历史记录 |
| PR #3 reviewDecision | `APPROVED` |
| PR #3 状态 | `MERGED`（`aeb4fda`） |
| PR #3 未解决 threads | 0 |
| PR #3 required contexts | 8/8 `success`（run `47947322129`，app_id 15368） |
| PR #2 reviews | `rwadep` `APPROVED`（`aeb4fda`）；作者 `COMMENTED` 为历史记录 |
| PR #2 状态 | `MERGED`（`be15e0a`） |

作者 `COMMENTED` 不构成正式 `APPROVE`；GitHub 禁止作者批准自己的 PR。`rwadep` 的批准是独立账号在对应 head 上的正式审查。

## 2. GitHub 规则（官方依据）

依据 [About protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)：

> “You can require approving reviews from people with write permissions in the repository or from a designated code owner.”

> “If you enable required reviews, collaborators can only push changes to a protected branch via a pull request that is approved by the required number of reviewers with write permissions.”

结论：

- 计入 required approval 的必须是具有 **Write**（或以上）权限的真实 GitHub 用户。
- 最小必要权限是 **Write**；不需要 Admin 或 Maintain。
- public 仓库允许任何人评论，但 Read/Triage 的评论不满足 required approval。
- 审查者必须独立于 PR 作者；机器人、AI 代理、作者本人均不能替代。
- 当前保护要求 `required_approving_review_count=1`、`dismiss_stale_reviews=true`。

## 3. 所有者已完成的最小操作（历史步骤）

1. 邀请一个真实、独立、非作者的 GitHub 账号成为 collaborator，授予 **Write** 角色（不要授予 Admin/Maintain）。
2. 该账号接受邀请。
3. 审查者在 D1 签署提交之后，针对 PR #3 的**当前 head**（届时以实时 SHA 为准；当前为 `5a06914`）阅读 PR 描述、变更、D1 与 CI 证据。
4. 审查者在 PR #3 上提交正式 `APPROVE`（不是 `COMMENT`）。
5. 回读确认 `reviewDecision=APPROVED`；若期间有新提交，stale review 会被 dismiss，必须在新 head 上重新 `APPROVE`。
6. PR #3 合并、PR #2 更新到最新 RC head 并跑出真实 `pull_request` 8/8 后，由同一非作者审查者对 PR #2 的最终 head 提交 `APPROVE`。

> 时序提示：D1 签署本身会产生新提交并移动 PR #3 head，因此建议先完成 D1 签署，再在新 head 上做正式审查，避免重复。

## 4. head 变化与 stale review

- `dismiss_stale_reviews=true`：任何新提交都会使旧 `APPROVE` 失效。
- `strict=true`：head 必须与目标分支最新状态保持可合并。
- 不得用 force push、删除保护、管理员旁路或改 required contexts 来规避重新审查。
- 审查者变更或权限降级后，原 `APPROVE` 不再满足要求。

## 5. Qoder 不会执行的操作

- 不创建 GitHub 账号，不邀请任何人，不代填 review。
- 不把作者 `COMMENTED` 当作 `APPROVE`。
- 不授予 Admin/Maintain，不修改分支保护，不启用管理员旁路。
- 不通过 `workflow_dispatch` 运行替代 `pull_request` CI 证据。

## 6. 只读核验命令与预期

```bash
# 协作者与角色（应出现非作者；最少需要 push/write，不需要 admin）
gh api repos/popopx-chat/popopx-service-suite/collaborators --jq '.[] | {login, permissions}'

# PR #3 实时状态（reviewDecision 应为 APPROVED；mergeStateStatus 不应因审查缺失而 BLOCKED）
gh pr view 3 --repo popopx-chat/popopx-service-suite \
  --json headRefOid,reviewDecision,mergeStateStatus,reviews

# 正式 review 记录（应出现非作者 state=APPROVED）
gh api repos/popopx-chat/popopx-service-suite/pulls/3/reviews \
  --jq '.[] | {user:.user.login, state, commit_id}'
```

验收标准：

- 至少 1 条来自非作者、Write 权限账号的 `APPROVED`，且 `commit_id` 等于 PR #3 当前 head。
- `reviewDecision=APPROVED`。
- 8 个 required contexts 在该 head 上全部 `success`。
- 0 个未解决 review threads。

## 7. 完成后移交（已完成）

非作者 `APPROVE` 已达成：PR #3 在 `5aa8308` 获 `rwadep` 批准并合并为 `aeb4fda`；PR #2 在 `aeb4fda` 获 `rwadep` 批准并合并为 `be15e0a`。两 PR 的批准分别针对各自 head，未复用 PR #3 的批准。

## 8. 状态

**`SATISFIED`**

审查门禁已完成；当前剩余阻塞为预发/生产基础设施，不是审查者。
