# CI Required Checks 配置与验证记录

- 记录日期：2026-12-08（本机日期；GitHub Actions 时间戳为 UTC 2026-12-07）
- 操作者：Qoder（GitHub 账号 `popopx-chat`，仓库管理员权限）
- 仓库：`popopx-chat/popopx-service-suite`
- 目标分支：`main`（基线 `e5c5395`，v1.1.0）
- 结论状态：**CONFIGURED_AND_VERIFIED**（非 `PENDING_GITHUB_ADMIN_ACTION`）

## 1. 变更前快照

在修改前实测（2026-12-08）：

| 项目 | 实测结果 |
|---|---|
| `GET /repos/popopx-chat/popopx-service-suite/branches/main/protection` | `404 Branch not protected` |
| `GET /repos/popopx-chat/popopx-service-suite/rulesets` | `[]` |

即 main 原本无分支保护、无 required checks，因此本次配置不涉及“移除已有 checks”。

## 2. 真实 check-run 名称测量

在配置前，先以治理分支 `governance/d1-required-checks-staging-gate` @ `4afc88f` 真实运行 workflow（`workflow_dispatch`，run [47872229691](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47872229691)，8/8 成功），用 check-runs API 采集名称，不使用推测名：

| check-run ID | 名称（context） | 状态 | 开始（UTC） | 完成（UTC） |
|---|---|---|---|---|
| 146814492481 | `self-test (Python 3.9)` | success | 16:54:42 | 16:55:25 |
| 146814494067 | `self-test (Python 3.11)` | success | 16:54:42 | 16:55:14 |
| 146814492742 | `wheel-less compatibility (stdlib only)` | success | 16:54:42 | 16:55:02 |
| 146814492505 | `py_compile (Python 3.9)` | success | 16:54:42 | 16:55:02 |
| 146814492539 | `py_compile (Python 3.11)` | success | 16:54:42 | 16:54:51 |
| 146814492911 | `dependency audit (Python 3.9)` | success | 16:54:42 | 16:55:16 |
| 146814492447 | `dependency audit (Python 3.11)` | success | 16:54:42 | 16:55:11 |
| 146815044689 | `CI Gate` | success | 16:55:28 | 16:55:34 |

运行头信息：event=`workflow_dispatch`，headSha=`4afc88fdfed9798b5b3821db088227c1c23d3495`。

## 3. 已应用的配置

`PUT /repos/popopx-chat/popopx-service-suite/branches/main/protection`（HTTP 200），请求体同时保存在 `/tmp/protection_main_2026-12-08.json`：

```json
{
  "required_status_checks": {
    "strict": false,
    "contexts": [
      "self-test (Python 3.9)",
      "self-test (Python 3.11)",
      "wheel-less compatibility (stdlib only)",
      "py_compile (Python 3.9)",
      "py_compile (Python 3.11)",
      "dependency audit (Python 3.9)",
      "dependency audit (Python 3.11)",
      "CI Gate"
    ]
  },
  "enforce_admins": false,
  "required_pull_request_reviews": null,
  "restrictions": null
}
```

说明：

- 8 个 context 与第 2 节实测名称逐字一致（含空格、括号、大小写）；GitHub 的 required status check 按名称精确匹配。
- `strict=false`：不强制分支在合并前 rebase 到最新 main（本任务不执行合并，保持最小约束）。
- `enforce_admins=false`：管理员保留紧急旁路；不新增 review 要求或推送限制（未改变既有权限模型）。
- 该 PUT 幂等；回读与请求体一致。

## 4. CI Gate fail-closed 内容（workflow 侧）

治理分支 `.github/workflows/ci.yml` 中 `ci-gate` 任务：

- `needs: [self-test, wheel-less, compile-gate, dependency-audit]`，`if: always()`；
- 第一步用 `toJSON(needs)` 断言：`set(needs) == {"self-test","wheel-less","compile-gate","dependency-audit"}` 且每个 `result == "success"`，否则 `sys.exit(...)`（failure/cancelled/skipped 均非 success → 红）；
- 随后下载 `selftest-* / compile-* / audit-*` artifact，并断言内容：
  - `selftest-3.9.txt` 含 `self-test: 3516 checks passed across 40 groups`；
  - `selftest-3.11.txt` 同上；
  - `selftest-wheelless.txt` 含 `3307 checks across 37 groups`；
  - `compile-<py>.txt` 匹配 `compiled N files with ...` 且 N ≥ 50；
  - `audit-<py>.json` 为合法 JSON 且 `dependencies` 非空；
- 上传步骤 `if-no-files-found: error`，缺 artifact 即红。

## 5. 失败阻断验证（临时探针）

- 临时分支 `ci/probe-required-checks` @ `4670780816c349db2e7fb6655f649a3a194266d6`：仅把 self-test 期望计数由 3516 改为 3515。
- 运行 run [47872693981](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47872693981)（`workflow_dispatch`）→ 结论 **failure**：
  - `self-test (Python 3.9)` = failure（check-run 146816124649），`self-test (Python 3.11)` = failure（146816124956）；
  - 其余 5 个 job success；
  - `CI Gate` = failure（check-run 146816624574），日志原文：`mandatory jobs are not all success: {'self-test': 'failure'}`，退出码 1（2026-12-07T16:57:43Z）。
- 该探针证明：必需 job 失败会阻断 gate；gate 失败会阻断 required check。
- 探针分支已在远端与本地删除，证据保留在本文件与 GitHub run 记录中。

## 6. required checks 在 PR 上的效果

- PR #2（head `898720e`）的 workflow 仍是 4 job（不含 `py_compile` / `dependency audit` 的 4 个 context），配置后其 `mergeStateStatus` 由 `CLEAN/MERGEABLE` 变为 **`BLOCKED`**（缺 4 个 required contexts）。属预期排序问题，已在 PR #2 审查记录中列为 F3（Note），不是代码缺陷。
- 该现象同时证明 required checks 对 PR 生效。

## 7. 权限与状态

- 配置操作以仓库管理员权限执行成功（PUT 200、回读一致），因此不适用 `PENDING_GITHUB_ADMIN_ACTION`。
- 最终状态：**CONFIGURED_AND_VERIFIED**。
- 未做任何合并实验；未合并任何 PR。

## 8. 2026-12-08 严格保护升级（本文件第 3 节为历史快照）

第 3 节记录的 `strict=false` / `enforce_admins=false` / 无 review 是 2026-12-08 早先配置，仅作历史证据。同日按新任务书要求升级并逐项回读：

| 设置 | main 回读 | `release/rc-2026-12-07` 回读 |
|---|---|---|
| `required_status_checks.strict` | `true` | `true` |
| contexts（app_id 15368） | 8 个（名称同 §2） | 8 个（名称同 §2） |
| `enforce_admins.enabled` | `true` | `true` |
| `required_pull_request_reviews.required_approving_review_count` | `1` | `1` |
| `dismiss_stale_reviews` | `true` | `true` |
| `required_conversation_resolution.enabled` | `true` | `true` |
| `allow_force_pushes.enabled` / `allow_deletions.enabled` | `false` / `false` | `false` / `false` |
| rulesets | `[]`（无冲突） | `[]` |

请求体：`/tmp/strict_protection_2026-12-08.json`；变更前快照：`/tmp/before_main_protection_2026-12-08.json`、`/tmp/before_rc_protection_2026-12-08.json`（后者为 404 未保护）；变更后回读：`/tmp/after_main_protection_2026-12-08.json`、`/tmp/after_rc_protection_2026-12-08.json`。

效果与限制：

- PR #1/#2/#3 的 `mergeStateStatus` 均变为 `BLOCKED`，`reviewDecision=REVIEW_REQUIRED`。
- 仓库唯一协作者是作者账号 `popopx-chat`；GitHub 不允许作者批准自己的 PR，因此 1 名非作者审批在当前协作配置下无法满足。这是本轮无法自动合并 PR #3/#2 的直接原因之一（另一原因是 D1 未签署）。
- `enforce_admins=true` 约束受保护分支的推送/合并；仓库所有者仍可修改保护规则本身，这是 GitHub 平台限制，未声称可完全禁止紧急旁路。本轮未使用任何旁路。
- 未删除任何 required context，未临时关闭保护。

## 9. 2026-12-08 后续：`pull_request` 触发扩展（M1）

- `.github/workflows/ci.yml` 的 `pull_request.branches` 由 `[main]` 扩展为 `[main, "release/**"]`（提交 `52e4719`），使 base 为 RC 的 PR 也产生真实 `pull_request` CI；`push` 仍仅 `main`，无重复触发。
- 实测：PR #3 head `52e4719` run [47880185796](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47880185796)，event=`pull_request`，8/8 success。
- 历史 `workflow_dispatch` 8/8（run 47874431823/47877100810）仅作记录，不作为 PR CI 替代。
