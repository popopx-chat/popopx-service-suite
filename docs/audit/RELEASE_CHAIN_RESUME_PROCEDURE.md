# 发布链路续跑规程

- 读取时间（UTC）：2026-12-07T18:14:03Z
- 仓库：`popopx-chat/popopx-service-suite`
- 审计分支：`audit/readiness-2026-12-08`（父提交 `da56a84`）
- 目的：在所有者补齐 D1/审查者/环境后，从**第一个未满足门禁**继续，不重做已完成阶段，不绕过任何门禁。
- 当前状态：**`BLOCKED_PENDING_D1_SIGNATURE`**（并行：非作者审查、预发、生产均未就绪）

## 1. 不可变前提

1. 每次续跑先重新测量实时状态（远端 SHA、PR head、review、check-runs、保护规则、Environment/secrets 存在性）；不得只信历史记录或摘要。
2. 任何 head 变化都会使旧 CI 与旧 review 失效；必须在新 head 上重新满足。
3. `workflow_dispatch` 运行不能替代 `pull_request` CI 证据。
4. 作者 `COMMENTED` 不能替代正式 `APPROVE`；不得自我批准。
5. 不得修改/删除 required contexts、不得关闭保护、不得管理员旁路、不得 force push。
6. 不得创建假 Environment/假 secrets，不得把本地环境当作预发/生产。
7. 不输出任何 secret 值；只报告存在性与名称。
8. 本规程不授权本轮执行合并、Release、部署；每一步的写操作仍需当时授权。

## 2. 阶段与门禁

| 阶段 | 前置条件 | 动作 | 通过证据 | 停止条件 |
|---|---|---|---|---|
| R0 基线回读 | 无 | 只读测量所有 SHA/PR/保护/环境 | 实时读数记录 | 任一读数与预期不符时先归因，不继续 |
| R1 D1 签署 | R0 | 所有者按 `D1_OWNER_SIGNATURE_REQUEST.md` 填写并提交 | D1 实时文件签署人/日期/残余风险确认齐全；状态不再 `PENDING_OWNER_SIGNATURE` | 未签署 → `BLOCKED_PENDING_D1_SIGNATURE` |
| R2 PR #3 CI | R1 | 新 head 上真实 `pull_request` 运行 8 个 required contexts | 8/8 `success`，app_id 15368，`event=pull_request`，head 与实时 head 相同 | 任一缺失/失败 → 修复后在新 head 重跑；不得用 dispatch 替代 |
| R3 非作者 APPROVE | R2 | 非作者、Write 权限审查者对 PR #3 当前 head 提交 `APPROVE` | review `state=APPROVED`、`commit_id=当前 head`、`reviewDecision=APPROVED` | 无审查者/无 APPROVE → `BLOCKED_PENDING_NON_AUTHOR_APPROVAL` |
| R4 合并资格 | R3 | 回读保护与合并状态 | `strict=true`、8 contexts 满足、1 approval、0 未解决 threads、无保护旁路 | 任一不满足 → 停在 `BLOCKED`，不得合并 |
| R5 合并 PR #3 | R4 | 通过 GitHub 正常合并（允许的合并方式，非管理员旁路） | PR #3 `mergedAt` 非空；RC 前进到新 SHA；记录合并 commit | 合并失败 → 归因；不得强制推送 |
| R6 PR #2 同步 | R5 | PR #2 head 为 RC 分支，自动跟随新 RC；确认 PR #2 head 已更新 | PR #2 `headRefOid` = 新 RC SHA | 未更新 → 检查分支关系；不得手动伪造 head |
| R7 PR #2 CI | R6 | 新 head 上的真实 `pull_request` 运行 8 个 contexts | 8/8 `success`，app_id 15368，event=`pull_request` | 仍为 4/8 → 先核对 head 工作流是否包含 `compile-gate`/`dependency-audit`（见 §4） |
| R8 PR #2 APPROVE | R7 + D1 仍有效 | 同一非作者审查者对 PR #2 最终 head 提交 `APPROVE` | `APPROVED`、commit=最终 head | 无 → `BLOCKED_PENDING_NON_AUTHOR_APPROVAL` |
| R9 合并 PR #2 | R8 | 正常合并到 `main` | PR #2 `mergedAt` 非空；main 前进；记录 SHA | 不得跳过审查/CI |
| R10 预发 | R9 + 预发清单全部通过 | 按所有者批准的流程部署指定 SHA，执行验收与回滚演练 | 部署记录、健康检查、测试回调、备份恢复、回滚演练证据 | 任一缺失 → `BLOCKED_STAGING_PREREQUISITES` |
| R11 Release | R10 + 所有者授权 | 创建版本 tag/Release（按所有者确定的版本与方式） | tag/Release 指向已合并 SHA，发布说明与审批记录齐全 | 未授权/未验收 → 不创建 |
| R12 生产 | R11 + 生产清单全部通过 + 生产授权 | 按生产流程部署固定 digest，执行健康检查与回滚准备 | 部署、监控、回调、回滚就绪证据 | 任一缺失 → `BLOCKED_PRODUCTION_PREREQUISITES` |

## 3. 只读测量命令

```bash
# 远端分支实时 SHA（完整 40 位）
git ls-remote origin \
  refs/heads/main \
  refs/heads/release/rc-2026-12-07 \
  refs/heads/governance/d1-required-checks-staging-gate

# PR 实时状态
gh pr view 3 --repo popopx-chat/popopx-service-suite \
  --json number,state,headRefOid,baseRefName,reviewDecision,mergeStateStatus,mergedAt,reviews
gh pr view 2 --repo popopx-chat/popopx-service-suite \
  --json number,state,headRefOid,baseRefName,reviewDecision,mergeStateStatus,mergedAt,reviews

# check-runs：按完整 commit SHA 查询，不用短 SHA
gh api repos/popopx-chat/popopx-service-suite/commits/<FULL_SHA>/check-runs \
  --jq '{total:.total_count, runs:[.check_runs[]|{name,conclusion,app:.app.id}]}'

# 运行记录：gh run list --commit 需要完整 40 位 SHA；短 SHA 会返回空列表
gh run list --repo popopx-chat/popopx-service-suite \
  --commit <FULL_SHA> --json databaseId,event,conclusion,headSha

# 保护规则
gh api repos/popopx-chat/popopx-service-suite/branches/main/protection
gh api repos/popopx-chat/popopx-service-suite/branches/release/rc-2026-12-07/protection

# 环境/密钥存在性（不输出值）
gh api repos/popopx-chat/popopx-service-suite/environments | jq '{total_count}'
gh secret list --repo popopx-chat/popopx-service-suite --json name
gh variable list --repo popopx-chat/popopx-service-suite --json name
```

判据提示：

- `gh api .../environments | jq 'length'` 得到的是对象键数（`total_count`+`environments`），会误报为 2；必须用 `.total_count`。
- check-runs 必须核对 `app.id=15368` 与名称逐字匹配 8 个 required contexts。
- 只有 `event=pull_request` 且 head 与实时 head 相同的运行才算 PR CI 证据。

## 4. PR #2 4/8 的已知结构与续跑含义

- 当前 PR #2 head `898720e` 的 `.github/workflows/ci.yml` 只有 `self-test`、`wheel-less`、`ci-gate` 三组 job，因此只产生 4 个 check-runs。
- 治理分支 `5a06914` 新增 `compile-gate`（`py_compile (Python 3.9/3.11)`）与 `dependency-audit`（`dependency audit (Python 3.9/3.11)`），并扩展 `pull_request.branches` 到 `release/**`。
- 因此 PR #2 的 4/8 是**旧 head 工作流**造成，不是当前工作流缺陷，也不是应通过删除 required contexts 来“修复”的问题。
- 正确路径：合并 PR #3 → RC 前进 → PR #2 head 自动更新并触发真实 `pull_request` CI → 8/8 → 非作者 APPROVE → 合并 PR #2。
- 本轮不更新 PR #2、不触发无意义 CI、不删除任何 required context。

## 5. 续跑起点

从 **R1（D1 签署）** 开始。R0 已完成（本文件读取时间点的基线见 `RELEASE_CHAIN_BLOCKER_HANDOFF_REPORT.md`）。R2–R12 均未开始。

## 6. 本轮禁止事项

- 不合并 PR #3/#2，不创建 tag/Release，不部署预发/生产。
- 不修改保护规则、不删除 contexts、不启用管理员旁路。
- 不代签 D1、不伪造 review、不把作者 COMMENT 当 APPROVE。
- 不把 `workflow_dispatch` 当 PR CI，不重跑 PR #3 已成功的 8/8（除非 head 变化）。
- 不创建假 Environment/secrets，不把本地/runner 当预发。
