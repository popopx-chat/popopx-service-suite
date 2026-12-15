# PR #3 正式治理审查记录

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`），
> PR #3 后续已由 `rwadep` 批准并合并为 `aeb4fda`。** 本文的
> `PENDING_OWNER_SIGNATURE` / `BLOCKED` 表述为历史审查快照；当前一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

- 审查日期：2026-12-08
- 审查者：Qoder（自动化代理），GitHub 账号 `popopx-chat`（即 PR 作者；**不是**非作者人工审查者，不构成 GitHub APPROVE）
- PR：https://github.com/popopx-chat/popopx-service-suite/pull/3
- base：`release/rc-2026-12-07` @ `898720e`
- head（审查内容）：`governance/d1-required-checks-staging-gate` @ `e0dd36d`；其后唯一代码变更 `52e4719`（ci.yml 一行，M1 修复），再接 docs-only 提交（`a4a44b1`、`651cf47`、本报告提交及后续自动化基线文档）
- **真实 PR CI**：`52e4719` run [47880185796](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47880185796)，event=`pull_request`，8/8 success（M1 已解决）
- 历史 dispatch 证据：`651cf47` run 47877100810、`a4a44b1` run 47876716253、`e0dd36d` run 47874431823，均 8/8（不作为 PR CI 替代，仅历史记录）
- GitHub review（作者 COMMENT，不是 APPROVE）：https://github.com/popopx-chat/popopx-service-suite/pull/3#pullrequestreview-6226105423
- 审查性质：逐文件代码/治理审查，不是项目所有者批准，不替代 D1 签署，不构成合并授权

## 1. 文件清单（截至审查代码 head `e0dd36d`，16 文件 / +1139 / −8；其后 `52e4719` 仅改 ci.yml 一行）

| 文件 | 变更 | 审查结论 |
|---|---|---|
| `.github/workflows/ci.yml` | +141 → +142（`52e4719` 追加 `release/**`） | 通过；M1 已修复并实测真实 PR CI |
| `scripts/ci/advisory_check.py` | +194 | 通过；L1/L2 术语与匹配粒度提示 |
| `scripts/ci/advisory-baseline-3.9.json` | +103 | 与 3.9 实测一致（3 包 / 8 条） |
| `scripts/ci/advisory-baseline-3.11.json` | +6 | 空基线正确（0/0） |
| `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md` | +170 | 内容准确；**未签署**（B1） |
| `docs/audit/CI_REQUIRED_CHECKS_VERIFICATION.md` | +102 | 历史配置记录准确；本轮已追加严格保护回读（见 §6） |
| `docs/audit/STAGING_EXECUTION_REQUEST.md` | +181 | 预发/生产边界清晰，授权字段未代填 |
| `docs/audit/STAGING_GO_NO_GO.md` | +50 | 当前 NO-GO，理由与实测一致 |
| `docs/audit/D1_PR_REVIEW_AND_STAGING_READINESS_REPORT.md` | +158 | 上一轮报告；状态 `BLOCKED_PENDING_D1_SIGNATURE` 仍成立 |
| `docs/security/PRODUCTION_SECURITY_CHECKLIST.md` | +6/−1 | F1 修正正确（默认值不再写成 127.0.0.1） |
| `README.md` / `README.cn.md` | +5/+4 | 3.11 唯一生产、3.9 CI 兼容表述一致 |
| `gateway/requirements.txt` | +7/−1 | 解释器政策注记一致；pytest 166 计数更新 |
| `gateway/requirements-dev.txt` | +3 | 3.9 CI-only 说明正确 |
| `docs/audit/RELEASE_CANDIDATE_REPORT.md` | +12 | 补充注记不改写原始记录 |
| `docs/audit/RELEASE_REVIEW_REPORT.md` | +5/−1 | D1 状态同步准确 |

## 2. 任务书 §5.1 十五项核对

| # | 检查项 | 结果 | 证据 |
|---|---|---|---|
| 1 | CI Gate needs 完整严格 | 通过 | `ci.yml:128` `needs: [self-test, wheel-less, compile-gate, dependency-audit]`；`ci.yml:142` 同时校验 needs 集合与每个 result |
| 2 | `always()` 使用正确且不吞失败 | 通过 | `ci.yml:129` gate 在任一 job 失败时仍运行，先判 result；failure/skipped/cancelled 均非 `success` → 退出非 0 |
| 3 | baseline 与解释器一致 | 通过 | 3.9：anyio 4.12.1 / python-dotenv 1.2.1 / starlette 0.49.3，8 条；3.11：空；本地 checker 复跑 8/0 与 0/0 |
| 4 | `--write` 强制 tier label | 通过 | `advisory_check.py:129`；无 `--tier-label` 即 `fail()` |
| 5 | 空 packages 正确处理 | 通过 | `advisory_check.py:89-93` 接受空 map；3.11 空基线经 checker rc=0 |
| 6 | 3.9/3.11 审计独立 | 通过 | 两个 matrix job、两份 audit artifact、CI Gate 分别校验 `audit-3.9.json` / `audit-3.11.json` |
| 7 | CVE-2026-63374 描述准确 | 通过 | D1 §3.2/§3.3/§3.4；D1:107 表述与任务书强制表述语义一致（AnyIO 于 :95 明示；"受影响依赖"未升级/未修复/未接受） |
| 8 | D1 状态与真实签署一致 | 通过（状态为未签署） | `STATUS: PENDING_OWNER_SIGNATURE`，签署人/日期均"待填写"；无签署提交 |
| 9 | README/requirements/Dockerfile/CI/报告政策一致 | 通过 | README.md:79；requirements 头部；`gateway/Dockerfile:22` `python:3.11-slim`；CI 保留 3.9 matrix |
| 10 | required checks 对应真实 job 名 | 通过 | 8 个 context 与 run 47874431823 的 check-run 名称逐字一致，app_id 15368 |
| 11 | workflow 触发覆盖 PR 的 pull_request | 通过（main + release/**） | `ci.yml:6-7` `pull_request: branches: [main, "release/**"]`；PR #2（base=main）与此后 RC 目标 PR 均会触发；PR #3 run 47880185796 已实测 |
| 12 | 未把 workflow_dispatch 冒充 PR CI | 通过 | PR #2 证据仍为真实 pull_request run 47869536117；本轮未用 dispatch 替代 PR #2 证据 |
| 13 | 管理员旁路/strict/review 如实披露 | 通过 | 本轮已把 main/RC 升为 strict + enforce_admins + 1 review，并回读；历史报告保留原快照，新增回读记录（§6） |
| 14 | staging 与生产边界分离 | 通过 | 申请文件明确"不得触碰生产"、seal 否、nonce/schema 单独审批；未执行 |
| 15 | 无密钥/凭据泄露 | 通过 | `git diff 898720e..e0dd36d` 形状扫描（sk-/ghp_/AKIA/PRIVATE KEY）0 命中；`git diff --check` rc=0 |

## 3. 发现（findings）

| ID | 严重性 | 位置 | 描述 | 影响 | 建议 | 阻塞 |
|---|---|---|---|---|---|---|
| B1 | Blocker（流程） | `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md:5` | D1 仍为 `PENDING_OWNER_SIGNATURE`，无真实签署人/日期 | 按任务书 §3/§5.3，禁止合并 PR #3 及任何依赖 D1 的动作 | 由项目所有者本人签署（Python 3.9 政策 + CVE 残余风险两项） | 是 |
| B2 | Blocker（平台/流程） | 仓库 collaborators | 唯一协作者即作者 `popopx-chat`；GitHub 不允许作者批准自己的 PR。RC 已要求 1 名非作者审批，故本账号无法满足 | Qoder 无法自动合并；非作者审批不可伪造 | 由仓库所有者添加独立审查者并完成 APPROVE；或明确改变策略（不属本轮授权） | 是 |
| M1 | Medium（治理） | `.github/workflows/ci.yml:6-7` | 原 `pull_request` 仅匹配 `main`，PR #3（base=RC）没有 pull_request CI | 已修复：`52e4719` 扩展为 `[main, "release/**"]`；run 47880185796 为真实 pull_request 8/8 | 保持该触发；后续新增 release 分支同样覆盖 | 否（已关闭） |
| L1 | Low（文档/术语） | `advisory_check.py:198-207`、两份 baseline 的 `note` | 代码/基线称既有条目为 "accepted advisory state"；D1 明确 CVE 未做风险接受 | 术语可能被误读为"风险已接受" | 后续把输出/注释改为 "baseline-matched / recorded"；D1 文本已足以消歧，本轮不改 | 否 |
| L2 | Low（匹配粒度） | `advisory_check.py:159-183` | 匹配按 advisory id/alias，不校验版本；同一 advisory 换版本（含降级）仍算既有 | 基线语义内可接受，但版本漂移不会被此门禁发现 | 在后续变更中增加版本记录/变更提示（非阻断） | 否 |
| I1 | Info | `.github/workflows/ci.yml` 的 `uses:` | 官方 actions 以 major tag 固定（如 `@v4`），非 commit SHA | 供应链加固可提升，但属既有模式 | 后续统一 pin 到 SHA | 否 |
| I2 | Info | `ci.yml:129-160` | `always()` + needs 严格集合 + artifact 计数/JSON 校验均已实测（探针 run 47872693981 红） | 无 | 保持 | 否 |

无 Critical / High 代码缺陷。

## 4. 分支保护（本轮实测，2026-12-08）

- main 与 `release/rc-2026-12-07` 均已配置并回读：
  - `required_status_checks.strict=true`，8 个 contexts（app_id 15368）；
  - `enforce_admins.enabled=true`；
  - `required_pull_request_reviews.required_approving_review_count=1`，`dismiss_stale_reviews=true`；
  - `required_conversation_resolution.enabled=true`；
  - `allow_force_pushes=false`、`allow_deletions=false`；
  - 无 rulesets（`[]`），无冲突。
- 平台限制：仓库所有者仍可通过 API 修改保护规则本身；`enforce_admins=true` 只约束受保护分支的推送/合并，不能阻止所有者改规则。未发现组织级 ruleset 可补强；如实记录。
- 配置后 PR #3 为 `BLOCKED` / `REVIEW_REQUIRED`（另因 B1、B2）。

## 5. 测试与 CI 证据

- **真实 pull_request CI（M1 修复后）**：head `52e4719` run [47880185796](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47880185796)，8/8 success；job：self-test 3.9 / 3.11、wheel-less、py_compile 3.9 / 3.11、audit 3.9 / 3.11、CI Gate。
- 历史 dispatch CI（同 head `e0dd36d`）：run [47874431823](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47874431823)，8/8 success；check-run ID：self-test 3.9 `146822222725`、3.11 `146822222943`、wheel-less `146822223159`、py_compile 3.9 `146822224526`、3.11 `146822222585`、audit 3.9 `146822223102`、3.11 `146822222782`、CI Gate `146822745819`。
- 本地本轮复核：pytest 166 passed（3.9.6 与 3.11.18）；self-test 3516/40 ×2；wheel-less 3307/37 + 3 组点名 SKIPPED；checker 3.9 = 8 accepted/0 NEW、3.11 = 0/0（rc=0）；py_compile 66 文件 ×2。
- 失败阻断：探针 run 47872693981（`4670780`，分支已删除）self-test ×2 红 + CI Gate 红，日志 `mandatory jobs are not all success: {'self-test': 'failure'}`。
- **注意**：历史 dispatch run 不得用于 PR #2 的 PR CI 证据；PR #3 的合并证据使用真实 pull_request run 47880185796。PR #2 仍需其自身 head 上的 pull_request 8/8。

## 6. required checks 记录更新

`docs/audit/CI_REQUIRED_CHECKS_VERIFICATION.md` 原记录（strict=false、enforce_admins=false）是上一轮历史快照；本轮已在该文件追加 "2026-12-08 严格保护升级" 回读，避免以旧配置冒充当前状态。

## 7. D1 状态

`PENDING_OWNER_SIGNATURE`。无签署人、日期或批准范围；风险接受不成立。CVE-2026-63374 的准确表述为：**第一方已识别路径加固，但 Python 3.9 CI 兼容层仍保留受影响 AnyIO 依赖；未修复、未接受。**

## 8. 审查结论

**COMMENT_ONLY**（代码/文档层面无 Critical/High，无 REQUEST_CHANGES 级缺陷）。

**合并门禁：BLOCKED**：

1. B1 — D1 未签署；
2. B2 — 无非作者审查者可提交 APPROVE（作者账号不能自批，required review 无法满足）。

M1 已通过 `52e4719` 关闭：PR #3 现有真实 pull_request 8/8（run 47880185796）。

本记录不构成 APPROVE，不构成合并或发布授权。
