# 独立审查者就绪评估

- 读取时间（UTC）：2026-12-07T18:04:30Z
- 仓库：`popopx-chat/popopx-service-suite`
- 基线 HEAD：`5a06914f0dbe63f805d87eb254d4d26c7e9f5380`（`governance/d1-required-checks-staging-gate`，PR #3 最终 head）
- 本文件位于独立审计分支 `audit/readiness-2026-12-08`，不改变 PR #3 head。
- 结论：**`SATISFIED`**（2026-12-08 更新；以下 §1–§4 为 2026-12-07 历史快照）

> **2026-12-08 更新：审查门禁已满足。**
> `rwadep`（非作者，Write）已批准 PR #3@`5aa8308` 与 PR #2@`aeb4fda`；两 PR 均已合并
> （`aeb4fda`、`be15e0a`）。审查不再是发布链路的阻塞项。

## 1. 协作者（2026-12-08 更新）

| 账号 | 角色 | 权限 | 是否 PR 作者 |
|---|---|---|---|
| `popopx-chat` | `admin` | admin / maintain / push / triage / pull | 是（PR #1/#2/#3 作者） |
| `rwadep` | `write` | push / pull（最小必要权限） | 否 |

- 仓库为 **public**。
- 仓库 invitations：`[]`（无待接受邀请）；`rwadep` 已接受并完成审查。

## 2. 当前 review 状态（2026-12-08 更新）

| PR | reviews | reviewDecision | 状态 | 未解决 threads |
|---|---|---|---|---|
| #3 | `rwadep` `APPROVED`（`5aa8308`）；作者 `COMMENTED` 为历史记录 | `APPROVED` | `MERGED`（`aeb4fda`） | 0 |
| #2 | `rwadep` `APPROVED`（`aeb4fda`）；作者 `COMMENTED` 为历史记录 | `APPROVED` | `MERGED`（`be15e0a`） | 0 |

作者 COMMENT 不构成 GitHub 正式 APPROVE；GitHub 禁止作者批准自己的 PR。`rwadep` 的批准是独立账号在对应 head 上的正式审查。

## 3. 权限规则（GitHub 官方文档）

依据 [About protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)：

> “You can require approving reviews from people with write permissions in the repository or from a designated code owner.”
>
> “If you enable required reviews, collaborators can only push changes to a protected branch via a pull request that is approved by the required number of reviewers with write permissions.”

结论：

- required approval 必须是具有 **Write**（或以上）权限的审查者；Read/Triage 的复核意见不计入 required approval。
- 最小必要权限是 **Write**；不需要 Admin 或 Maintain。
- 审查者必须是独立于 PR 作者的真实 GitHub 用户；机器人、AI 代理、作者本人均不能替代。
- 仓库是 public，任何用户可查看与评论；但只有 Write/Admin 的 APPROVE 能满足当前 1 名 required approval。

## 4. 所有者已完成的最小操作（历史步骤）

1. 邀请一个真实、独立、非作者的 GitHub 账号成为 collaborator，授予 **Write** 角色（最小必要权限；不要授予 Admin）。
2. 该账号在 PR #3 当前 head `5a06914` 上提交正式 `APPROVE`（当前 8/8 check-runs、0 未解决 threads、strict/8 contexts/enforce_admins 已满足）。
3. PR #3 合并、PR #2 更新到最新 RC head 并取得真实 `pull_request` 8/8 后，再由该账号对 PR #2 的最终 head 提交 `APPROVE`。
4. 若该账号被加入后 PR #3 head 发生变化，stale review 会被 dismiss，需在新 head 上重新 APPROVE。

本轮未创建账号、未邀请任何人、未伪造 review、未扩大权限。

## 5. 状态

**`SATISFIED`**

审查门禁已完成：`rwadep` 分别在 `5aa8308`（PR #3）和 `aeb4fda`（PR #2）提交正式 `APPROVE`，两 PR 已合并。当前剩余阻塞为预发/生产基础设施，不是 D1 或审查。
