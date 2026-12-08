# PR #2 最终正式审查记录

> **2026-12-08 状态补注：D1 已由项目所有者签署（`SIGNED_BY_OWNER` @ `5aa8308`），
> PR #2 后续已由 `rwadep` 在 `aeb4fda` 批准并合并为 `be15e0a`。** 本文的
> `PENDING_OWNER_SIGNATURE` / `BLOCKED` 表述为历史审查快照；当前一致性记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

- 审查日期：2026-12-08
- 审查者：Qoder（自动化代理），GitHub 账号 `popopx-chat`（PR 作者；不构成非作者 APPROVE）
- PR：https://github.com/popopx-chat/popopx-service-suite/pull/2
- base：`main` @ `e5c5395`（v1.1.0）
- head（实测未变）：`release/rc-2026-12-07` @ `898720e`
- 状态：`BLOCKED` / `REVIEW_REQUIRED`
- GitHub review（作者 COMMENT，不是 APPROVE）：https://github.com/popopx-chat/popopx-service-suite/pull/2#pullrequestreview-6226106650

## 1. 结论先行

**本轮无法完成“更新 PR #2 到含治理门禁的最新 RC head”与“取得真实 8-context pull_request CI”两步。**

原因链：

1. 将治理变更带入 RC 的唯一路径是合并 PR #3；PR #3 被 D1 未签署（B1）与非作者审批不可得（B2）阻断，本轮禁止合并。
2. RC 分支已启用 `enforce_admins=true` + required review + required checks，不能绕过 PR 直接推送 RC。
3. 因此 PR #2 的 head 仍是 `898720e`，不包含 `a734e19..e0dd36d` 的治理提交。

## 2. 当前 head 的真实 CI（不得充当最终证据）

- run [47869536117](https://github.com/popopx-chat/popopx-service-suite/actions/runs/47869536117)，event=`pull_request`，head `898720e`，结论 4/4 success。
- 该 head 上存在的 check-runs（app 15368）仅 4 个：
  - `self-test (Python 3.9)` success
  - `self-test (Python 3.11)` success
  - `wheel-less compatibility (stdlib only)` success
  - `CI Gate` success
- 缺失 4 个 required contexts：`py_compile (Python 3.9)`、`py_compile (Python 3.11)`、`dependency audit (Python 3.9)`、`dependency audit (Python 3.11)`。
- 因此按 strict 保护 + 8 contexts，PR #2 不满足合并条件；**旧 4/4 不能代表 8/8**。

## 3. 代码与治理内容审查

PR #2 head `898720e` 的代码内容（安全加固、node WS hostname 校验、IDNA 回归、body limits、Host/Origin、vault、nonce、CSP 等）已在 [PR #2 review comment](https://github.com/popopx-chat/popopx-service-suite/pull/2#issuecomment-7489613356) 中逐项审查，15 个重点问题全部作答。本轮复核以下事实：

| 项目 | 结果 |
|---|---|
| node WS 非 ASCII 拒绝 | `config.py:458` 配置加载即拒绝；A-label 正控制通过 |
| httpx TLS seam | `test_outbound_idna.py:97` 在真实 seam 断言 A-label；ASCII 对照 |
| connectors hostname | `request_pinned` / `normalize_endpoint_url` 拒绝非 ASCII |
| body limit | 1 MiB JSON / 512 KiB webhook，流式兜底 |
| Host/Origin | 最外层中间件，4xx 亦带安全头 |
| vault fail-closed | 未知 key/解密失败 → `VaultError` |
| H5 nonce | 默认关（`POPOPX_H5_REQUIRE_NONCE=0`） |
| card seal | 仍 disabled |
| 支付回调 | 签名窗口、主键幂等、clamp；未做真实商户联调 |

遗留 findings（相对当前 head）：

| ID | 严重性 | 位置 | 状态 |
|---|---|---|---|
| F1 | Low | `docs/security/PRODUCTION_SECURITY_CHECKLIST.md:39` | 在 `898720e` 仍称 `127.0.0.1` 为默认值；修复提交 `48fa2c1` 只在治理分支，未进入 PR #2 head。合并治理链后自动解决 |
| F2 | Info | `gateway/app/crypto_service.py:1212-1218` | `expected_epoch` docstring 措辞易误导；未改代码，记录在案 |
| F3 | Note | PR #2 workflow | 4-job workflow 缺 4 个新 context；本轮严格保护后表现为 `BLOCKED` |

无 Critical / High 代码缺陷。

## 4. 治理与策略一致性

- README/requirements/D1 的 Python 政策在治理分支已一致；PR #2 head 尚未包含 D1 文档，故其文档仍缺 D1 链接与 3.9 政策注记（随 PR #3 合并进入 RC）。
- D1 仍未签署；CVE-2026-63374 未修复、未接受；不得在 PR #2 描述或合并说明中出现相反表述。
- 预发未执行；无生产授权。

## 5. 正式 review 与合并门禁

- GitHub 正式 review：本轮尝试由作者账号提交时受 GitHub 自审限制（记录见 `FINAL_RELEASE_READINESS_REPORT.md`）；无法产生非作者 APPROVE。
- 合并门禁逐项：

| 条件 | 状态 |
|---|---|
| D1 真实签署 | 未满足（`PENDING_OWNER_SIGNATURE`） |
| 8 个 required contexts 全部 success（最终 head） | 未满足（head 未更新；现只有 4/8） |
| 分支保护满足 | 已配置，但要求非作者 review，本账号不可满足 |
| 正式 APPROVE（非作者） | 未满足（无第二账号） |
| 无未解决对话 | 满足（0 review threads） |
| 无安全阻断项 | 代码层无 Critical/High；流程阻断存在 |

## 6. 审查结论

**BLOCKED**（流程门禁不满足，非代码否决）。

- 不构成 APPROVE。
- 不执行合并。
- 待 D1 签署、获得非作者审查者、PR #3 合入 RC 后，重新更新 PR #2 head 并取得真实 8/8 `pull_request` CI，再行正式批准。
