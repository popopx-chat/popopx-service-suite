# 预发 Go / No-Go 评估

- 评估日期：2026-12-08
- 评估对象：`release/rc-2026-12-07` 治理链（RC `898720e` + 治理文档分支 `governance/d1-required-checks-staging-gate`）
- 当前决定：**NO-GO**
- 说明：即使未来全部条件满足，仍须项目负责人单独的预发执行授权；本文件不是授权。

> **2026-12-08 更新：D1 与 PR 审查/合并条件已满足；整体仍为 NO-GO。**
> D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`）；`rwadep` 已批准 PR #2，
> PR #2 已合并为 `be15e0a`。下表第 1、2、4 项保留历史评估：第 1、2 项目前已满足，
> 第 4 项中“PR #2 BLOCKED”的附注已过时；当前仍未满足的是第 7–10 项
> （预发环境/测试凭据、备份恢复、监控回滚、执行窗口）。
> 因此整体仍为 **NO-GO**，本文件不构成预发授权。D1 一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

## 1. 逐条件评估（任务书 §5.4）

| # | 条件 | 当前状态 | 证据 / 缺口 |
|---|---|---|---|
| 1 | D1 已由项目所有者签署 | **未满足** | `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md` 为 `STATUS: PENDING_OWNER_SIGNATURE`，无真实签署。 |
| 2 | PR #2 已完成人工 review | **部分满足** | AI 逐文件审查已完成并发布 COMMENT_ONLY（[comment](https://github.com/popopx-chat/popopx-service-suite/pull/2#issuecomment-7489613356)）；D1 签署前不得 APPROVE，人工签署待完成。 |
| 3 | CI required checks 已配置并验证 | **满足** | main 已配置 8 个真实 context；验证 run [47872229691](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47872229691) 8/8；失败阻断探针 [47872693981](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47872693981) 红并阻断 gate。详见 `docs/audit/CI_REQUIRED_CHECKS_VERIFICATION.md`。 |
| 4 | RC 所有必需 CI 通过 | **满足（附注）** | RC tip `898720e` 的 PR run [47869536117](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47869536117) 4/4；含 8-context 的治理 tip `4afc88f` run 47872229691 8/8。注意 PR #2 因缺 4 个新 context 现为 BLOCKED（排序问题，非代码红）。 |
| 5 | 新增 AnyIO 测试通过 | **满足** | 8 个 IDNA/WS hostname 测试；pytest 166 两档绿；CI 双档复跑一致。 |
| 6 | Python 3.11 依赖审计无未解释 advisory | **满足** | 3.11 pip-audit 0 条；3.9 档 8 条均为已记录基线（CI 兼容层，非生产）。 |
| 7 | 预发环境和测试凭据已确认 | **未满足** | 目标主机、域名、relay/node、测试商户凭据均未填写、未确认。 |
| 8 | 数据库备份和恢复计划已确认 | **未满足** | 计划已写入预发申请 §B/§5；尚未在目标环境做备份与恢复演练。 |
| 9 | 监控与回滚负责人已确认 | **未满足** | 负责人字段全部待填写；阈值待定。 |
| 10 | 预发执行窗口已批准 | **未满足** | 窗口待填写，未获批准。 |

## 2. 当前决定

**NO-GO。** 原因：条件 1、7、8、9、10 未满足；条件 2 仅完成 AI 审查部分。
在 D1 未签署前，不满足发起预发申请的最低门槛。

## 3. 转为 GO 的前置动作（由项目负责人/运维完成）

1. 项目所有者签署 D1（真实姓名、日期；`STATUS` 改为已签署版本，并保留原始待签记录作为历史）。
2. 完成人工 PR review；D1 签署后方可给出 APPROVE 结论。
3. 填写预发申请中的环境、主机、窗口、人员、测试凭据字段。
4. 在预发目标环境完成备份 + `integrity_check` + 恢复演练并留证。
5. 确认监控看板与回滚负责人、触发阈值。
6. 批准预发窗口；随后单独出具预发执行授权。

## 4. 明确禁止（本轮及未获授权前）

- 不执行预发部署、不重启任何服务、不迁移任何数据库。
- 不启用 H5 nonce 默认值、不启用 card seal。
- 不触碰生产数据库/密钥/配置，不使用真实商户凭据或真实资金。
- 不合并 PR、不打 tag、不创建 Release、不部署生产。

## 5. 签署

| 角色 | 姓名 | 日期 | 决定 |
|---|---|---|---|
| 项目负责人 | 待填写 | 待填写 | 待填写 |
| 运维/预发执行负责人 | 待填写 | 待填写 | 待填写 |
| 安全审查人 | 待填写 | 待填写 | 待填写 |
