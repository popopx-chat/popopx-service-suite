# 旧 PR 与辅助分支处置记录

- 日期：2026-12-08
- 依据：任务书 §7；实测 GitHub 状态

## 1. PR #1（`ci/advisory-gates` → main）

| 项目 | 实测值 |
|---|---|
| 状态 | OPEN |
| base | `main` @ `e5c5395` |
| head | `ci/advisory-gates` @ `faea6cd` |
| 提交 | `c928fae`（compile gate + per-tier audit）、`faea6cd`（checker `--tier-label`/空包修复） |
| 文件 | `.github/workflows/ci.yml`、`scripts/ci/advisory_check.py`、两份 baseline |
| CI | run [47866979131](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47866979131)，`pull_request`，8/8 success（**main 代码基线**，3460/125/3271） |
| 当前合并状态 | `BLOCKED` / `REVIEW_REQUIRED`（严格保护生效后） |

结论：内容已被治理分支覆盖且被其超集取代——治理分支 `a734e19`/`a436d56`/`c49002b` 在 RC 代码基线上重放同一 checker 与基线，`4afc88f` 进一步把新 job 接入 fail-closed 的 `CI Gate`。PR #1 的 8/8 只证明门禁在 main 基线上工作，不构成 RC 验证。

处置建议：

1. **不合并**（合并会绕过 RC 治理链，且会丢失 D1/强制门禁）。
2. 由仓库所有者决定：保留为历史证据，或在治理链合入后关闭并注明被 PR #3 取代。
3. 本轮未关闭、未删除、未修改 PR #1 的 head。

## 2. 分支 `ci/advisory-gates-on-rc` @ `724cb06`

| 项目 | 实测值 |
|---|---|
| 分支点 | `a1bab0f`（RC 中间提交） |
| 提交 | `7bc5f8c`、`d191513`、`724cb06`（3 个） |
| 缺失的 RC 提交 | `ccf56cf`、`898720e`（最终 RC tip） |
| CI | run [47867892147](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47867892147)，8/8，3.9 = 8 accepted/0 NEW |
| 是否 PR | 否 |

结论：只覆盖 RC 中间代码基线，不是最终 RC tip 的证据；治理分支在 `898720e` 上重放并扩展了同等内容，已取代它。

处置建议：

- 不再需要为其开独立 PR（任务书 §3 的判断保持）。
- 保留为审计证据（其 run 是 RC 代码上最早的 8-job 验证）。
- 删除分支属仓库所有者决定；在明确确认前不删除。本轮未删除。

## 3. 未执行的操作

- 未合并 PR #1。
- 未关闭 PR #1。
- 未删除任何分支。
- 未改写任何历史。

## 4. 2026-12-08 后续处置（本轮）

- PR #1 已**关闭**（未合并、未删除分支、未改写历史）。关闭评论记录了覆盖关系：checker 与治理分支字节相同，baseline 已按 RC 依赖重建（cryptography 50.x；3.11 基线为空是 RC 实测结果），PR #1 的 8/8 仅证明旧 main 基线。
- 关闭实测：`state=CLOSED`、`mergedAt=null`、head 仍为 `faea6cd`。
- `ci/advisory-gates-on-rc@724cb06` 未删除，保留为 RC 代码上最早的 8-job 审计证据；未为其开 PR。
- PR #2 未关闭、未合并；仍等待 D1 与非作者 APPROVE。
