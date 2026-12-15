# D1 所有者签署请求

- 读取时间（UTC）：2026-12-07T18:14:03Z
- 仓库：`popopx-chat/popopx-service-suite`
- 审计分支：`audit/readiness-2026-12-08`（父提交 `da56a84`）
- 基线：`governance/d1-required-checks-staging-gate @ 5a06914f0dbe63f805d87eb254d4d26c7e9f5380`（PR #3 head）
- 本文件不修改 D1、不代签、不移动 PR #3 head、不触发 CI。

> **2026-12-08 更新：本请求已完成。**
> D1 已由所有者签署：`STATUS: SIGNED_BY_OWNER`，签署人 `POPOPX`，日期 `2026-12-08`，
> CVE-2026-63374 残余风险确认 `YES`；签署提交 `5aa8308`。PR #3 已合并为 `aeb4fda`，
> PR #2 已合并为 `be15e0a`。以下 §1/§6 保留签署前历史值，当前状态以本更新为准。
> 签署一致性独立记录：`docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

## 1. 签署前状态（历史快照）

| 项目 | 历史实测 |
|---|---|
| D1 文件 | `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`（治理分支） |
| 文档状态 | `STATUS: PENDING_OWNER_SIGNATURE`（历史值；现为 `SIGNED_BY_OWNER`） |
| 实际签署人 | 待填写（历史值；现为 `POPOPX`） |
| 签署日期 | 待填写（历史值；现为 `2026-12-08`） |
| 风险责任人 | 项目所有者 |
| 建议复审日期 | 2027-01-06（随签署生效） |
| 当前门禁位置 | 历史：发布链路最早门禁；现已完成，PR #3/#2 已合并 |

D1 已签署；PR #3 与 PR #2 已合并。后续预发/生产/Release 仍受各自前置条件约束。

## 2. 待所有者确认的决策事实

| 项目 | 事实 |
|---|---|
| 正式生产解释器 | CPython 3.11 |
| Python 3.9 定位 | 仅 CI 兼容性层，不支持生产 |
| 3.9 依赖现状 | AnyIO 4.12.1 仍保留；上游修复 4.14.2 要求 Python ≥ 3.10，3.9 无法升级到修复版 |
| 3.11 依赖现状 | AnyIO 4.16.0（生产侧） |
| 第一方加固范围 | node WebSocket 非 ASCII/A-label 主机名拒绝属于**路径加固**，不等同于依赖修复 |
| 3.9 已知 advisory | 8 条保留，按 `scripts/ci/advisory-baseline-3.9.json` 监控；仅对“新增”advisory 失败 |
| 3.9 矩阵去留 | 本轮不删除；删除 3.9 矩阵属于 D1 提前复审触发条件之一 |

## 3. CVE-2026-63374 正式表述（不得改写）

> 第一方已识别路径加固，但 Python 3.9 CI 兼容层仍保留受影响 AnyIO 依赖。

禁止表述（与 D1 §3.5 一致）：

- “CVE 已修复” / “CVE 已完全关闭” / “CVE 无风险”；
- 签署完成前的“CVE 已被风险接受”；
- “所有 AnyIO TLS 调用路径均安全”；
- “Python 3.9 的 AnyIO 版本已修复”。

## 4. 所有者签署操作（已完成，历史步骤）

1. 阅读 `DECISION_D1_PYTHON39_AND_ANYIO_CVE.md` §2–§3，确认上述事实与限制。
2. 在 §3.8 表格填写：实际签署人、签署日期、当前状态（由所有者确认后更新）；在签署确认区填写姓名、日期、对 CVE-2026-63374 残余风险的单独确认（是/否）。
3. 将签署结果提交到 `governance/d1-required-checks-staging-gate`。该提交会移动 PR #3 head，导致：
   - `dismiss_stale_reviews=true` 使既有 review 失效；
   - 新 head 必须在真实 `pull_request` 事件上重新跑满 8 个 required contexts；
   - 非作者 APPROVE 必须针对新 head 重新提交。
4. 提交后通知 Qoder 或按 `RELEASE_CHAIN_RESUME_PROCEDURE.md` 续跑。

以上已于 2026-12-08 完成：签署提交 `5aa8308`，PR #3 新 head 的真实 `pull_request` 8/8（run `47947322129`），`rwadep` 在 `5aa8308` 提交 `APPROVE`，PR #3 合并为 `aeb4fda`。

不得由 Qoder、AI 代理、机器人或任何非所有者代填；不得先行把状态改为已签署。

## 5. 签署后的自动核验（已完成）

- 回读 D1 实时文件：签署人 `POPOPX`、日期 `2026-12-08`、残余风险确认 `YES`，状态 `SIGNED_BY_OWNER`，已随 PR #3/#2 进入 `main`。
- 回读 PR #3 新 head 的 `pull_request` CI：8 个 required contexts 全部 `success`，app_id 15368；run `47947322129`。
- 回读非作者 Write 权限审查者在新 head 上的正式 `APPROVE`：`rwadep` 在 `5aa8308` 提交 `APPROVED`。
- 三项同时满足后，才进入 PR #3 合并步骤；PR #3 已合并为 `aeb4fda`，PR #2 已合并为 `be15e0a`。

## 6. 签署记录（以所有者签署的 D1 文件为准）

| 字段 | 内容 |
|---|---|
| 决策编号 | D1 |
| 实际签署人（姓名） | `POPOPX`（D1 §3.8） |
| 签署日期 | `2026-12-08` |
| 确认已阅读 §2–§3 | 是（D1 签署确认区） |
| 对 CVE-2026-63374 残余风险单独确认 | `YES` |
| 正式生产解释器 | CPython 3.11 |
| Python 3.9 定位 | CI 兼容性层，不支持生产 |
| 当前状态 | `SIGNED_BY_OWNER`（签署提交 `5aa8308`） |

## 7. 责任边界

- D1 是所有者风险决策，Qoder 只准备事实与请求，不签署、不代替所有者承担风险。
- 本文件记录签署前请求轮次；D1 的修改与签署由所有者在 `5aa8308` 完成，Qoder 未代签。
