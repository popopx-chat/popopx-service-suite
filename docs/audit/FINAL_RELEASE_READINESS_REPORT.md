# 最终发布就绪审查报告

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`），
> PR #3/#2 已合并。** 本报告的 `BLOCKED_PENDING_D1_SIGNATURE` 是签署前历史结论；
> 当前发布门禁见 `docs/audit/V1.2.0_RELEASE_GATE_INVENTORY.md`，签署一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

- 日期：2026-12-08
- 仓库：`popopx-chat/popopx-service-suite`
- 本轮范围：PR #3 治理审查、严格分支保护、RC 合并、PR #2 真实 PR CI、正式审查、获批预发执行前置核验
- 最终状态：**`BLOCKED_PENDING_D1_SIGNATURE`**

## 1. D1 最终签署状态

`PENDING_OWNER_SIGNATURE`。文件 `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`（治理分支；RC tip `898720e` 尚无此文件）中签署人、签署日期、风险接受范围、复审确认均为“待填写”。未出现任何签署提交。本轮未代签、未改状态。

## 2. PR #3 正式审查与合并结果

- 审查记录：`docs/audit/PR3_FORMAL_GOVERNANCE_REVIEW.md`
- base `898720e`；审查代码 head `e0dd36d`；M1 修复 `52e4719`；docs 尾部提交后前移（最终 tip 见 §4）
- 结论：**COMMENT_ONLY**（无 Critical/High 代码缺陷）；合并门禁 **BLOCKED**
- 阻断：D1 未签署；无非作者审查者可 APPROVE。M1 已关闭：`52e4719` 起 `pull_request` 覆盖 `release/**`，真实 PR run 47880185796 为 8/8
- **未合并 PR #3**；RC tip 仍为 `898720e`。

## 3. PR #2 最终 head、真实 PR CI 与 review

- 记录：`docs/audit/PR2_FINAL_FORMAL_REVIEW.md`
- head 仍为 `898720e`（治理变更未进入，因为 PR #3 未合并且 RC 受严格保护，不能直接推送）
- 真实 `pull_request` run：47869536117（4/4 success）；仅有 4 个 required contexts，缺 `py_compile` ×2 与 `dependency audit` ×2
- **未取得** 8/8 的最终 PR CI（任务书 §6.1 要求未满足）
- review 结论：**BLOCKED**（流程门禁，不是代码否决）；**未合并**。

## 4. main 与 RC 最新 SHA

| 分支 | SHA | 变化 |
|---|---|---|
| `main` | `e5c5395` | 未变 |
| `release/rc-2026-12-07` | `898720e` | 未变（PR #3 未合并） |
| `governance/d1-required-checks-staging-gate` | 最后含内容变更的 tip `52e4719`（真实 pull_request 8/8，run 47880185796）；本报告及后续 `AUTOMATION_EXECUTION_BASELINE.md` 均为 docs-only | `52e4719` 为 ci.yml 一行（M1 修复）；其余为 docs/审查记录 |

PR #3 真实 PR CI：head `52e4719` run [47880185796](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47880185796)，event=`pull_request`，8/8 success（M1 修复后实测）。历史 dispatch 证据：`e0dd36d` run 47874431823、`651cf47` run 47877100810，均 8/8，不作为 PR CI 替代。GitHub 正式 review（作者 COMMENT，不构成 APPROVE）：PR #3 review 6226105423；PR #2 review 6226106650。

## 5. 管理员旁路策略实际状态（回读，不是意图）

main 与 `release/rc-2026-12-07` 均为：

- `required_status_checks.strict=true`；8 个 contexts，app_id 15368，逐字匹配
- `enforce_admins.enabled=true`
- `required_pull_request_reviews.required_approving_review_count=1`；`dismiss_stale_reviews=true`
- `required_conversation_resolution.enabled=true`
- `allow_force_pushes=false`；`allow_deletions=false`
- rulesets：`[]`（无冲突）

平台限制（如实记录）：仓库所有者仍可修改保护规则本身；`enforce_admins` 只约束分支推送/合并。未声称可完全禁止紧急旁路；本轮未使用旁路。

直接后果：唯一协作者即作者账号，GitHub 禁止自批，1 名非作者审批无法满足 → 三个 PR 全部 `BLOCKED` / `REVIEW_REQUIRED`。

## 6. 8 个 required contexts 实际状态

| context | PR #2 head `898720e` | PR #3 真实 PR head `52e4719`（run 47880185796） | 治理 head `e0dd36d`（dispatch） |
|---|---|---|---|
| `self-test (Python 3.9)` | success | success | success（146822222725） |
| `self-test (Python 3.11)` | success | success | success（146822222943） |
| `wheel-less compatibility (stdlib only)` | success | success | success（146822223159） |
| `py_compile (Python 3.9)` | **缺失** | success | success（146822224526） |
| `py_compile (Python 3.11)` | **缺失** | success | success（146822222585） |
| `dependency audit (Python 3.9)` | **缺失** | success | success（146822223102） |
| `dependency audit (Python 3.11)` | **缺失** | success | success（146822222782） |
| `CI Gate` | success | success | success（146822745819） |

PR #3 的 8/8 来自**真实 `pull_request`** run 47880185796（head `52e4719`），M1 已关闭。治理 head `e0dd36d` 的 8/8 来自 `workflow_dispatch` run 47874431823，只是历史记录；PR #2 仍必须在其**自身最终 head** 上取得真实 `pull_request` 8/8，不得用以上任何 run 代替。分支保护已把这 8 个 context 设为真实必需检查。

## 7. PR #1 与辅助分支处置

- 记录：`docs/audit/LEGACY_PR_AND_BRANCH_CLEANUP.md`
- PR #1：已 **CLOSED**（2026-12-08，未合并，`mergedAt=null`）；历史 main 基线（run 47866979131 8/8 只证明 main 基线），已被治理链取代。关闭评论记录了覆盖关系；分支 `ci/advisory-gates` 保留为审计证据。
- `ci/advisory-gates-on-rc` @ `724cb06`：基于 `a1bab0f`，缺 `ccf56cf`/`898720e`；保留为审计证据，删除属 owner 决定。
- 本轮未关闭 PR、未删除分支。

## 8. 预发部署与验证结果

**未执行。** 用户已批准预发，但 §8.1 的 12 项前置条件无法核实：

| 前置条件 | 状态 |
|---|---|
| 预发环境标识/主机/集群 | **缺**（文档为“待填写”） |
| 部署负责人/执行窗口 | **缺** |
| 预发与生产配置隔离的实例 | **缺**（无目标环境） |
| 预发 secrets 来源与权限 | **缺** |
| 数据库备份与恢复演练 | **未做**（无预发数据库） |
| 回滚版本与步骤 | 计划存在；无目标镜像/主机，无法落实 |
| 健康检查/监控/告警/审计端点 | **缺** |
| 测试商户凭据 | **未提供** |
| relay/node 测试对象 | **未提供** |
| Docker build/运行环境 | 未在预发执行 |
| 执行前后数据一致性检查 | 未执行 |

按任务书要求，未猜测、未创建生产级配置、未把本地环境冒充预发、未改为生产部署。预发侧状态同时为 **`BLOCKED_STAGING_PREREQUISITES`**；因 D1 也是预发 GO 条件之一，最终状态取更早的门禁 `BLOCKED_PENDING_D1_SIGNATURE`。

## 9. 数据库备份、恢复与回滚证据

本轮无预发数据库，未执行 `.backup`、`PRAGMA integrity_check` 或恢复演练；没有可引用的备份文件、大小、校验值。生产数据库零接触。

## 10. 未解决安全风险

1. **CVE-2026-63374**：Python 3.9 CI 兼容层保留 anyio 4.12.1；第一方 node WS 非 ASCII 拒绝与 connectors ASCII 约束只加固第一方可达路径，不等于依赖已修复。
2. Python 3.9 兼容层无生产支持承诺，8 条 advisory 保留为基线状态（非风险接受签署）。
3. H5 nonce 默认关闭；未灰度。
4. card seal 仍 disabled。
5. 插件进程/容器沙箱未实现（仅设计文档）。
6. 商户回调、relay/node 实链路未验证；`docker build` 未在预发验证。
7. 治理/CI：L1（baseline“accepted”术语）、L2（advisory 匹配不含版本）、I1（actions 未按 SHA 固定）；M1（RC 目标 PR 无 pull_request CI）已由 `52e4719` + run 47880185796 关闭。
8. 非作者审查者缺失，严格保护下的合并路径尚不可执行。

## 11. CVE-2026-63374 准确状态

**第一方已识别路径加固，但 Python 3.9 CI 兼容层仍保留受影响 AnyIO 依赖。** 未修复、未接受、未关闭。3.11 生产层 anyio 4.16.0 不在受影响范围。风险接受需项目所有者单独签署，复审建议 2027-01-06。

## 12. 是否具备申请正式 Release 的条件

**否。**

- D1 未签署；非作者 APPROVE 不可得；PR #3 未合并（其真实 PR CI 已 8/8）；PR #2 未取得 8/8 真实 PR CI；预发未执行且前置条件缺失。
- 不创建 tag、不创建 GitHub Release、不部署生产。
- 下一步仅能是：项目所有者签署 D1 → 获得非作者审查者并 APPROVE → 合并 PR #3 → 更新 PR #2 并取得真实 8/8 PR CI → 正式批准合并 → 补齐预发 12 项前置后执行预发。任何生产发布仍须独立批准。

## 附：最终状态

**`BLOCKED_PENDING_D1_SIGNATURE`**
