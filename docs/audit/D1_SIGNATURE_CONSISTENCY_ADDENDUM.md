# D1 签署一致性补充声明与独立记录

- 记录日期：2026-12-08
- 仓库：`popopx-chat/popopx-service-suite`
- 审计基线：`main @ 2fa329771939143e2c4d7e8c019351fe464d31b1`
- 关联决策：D1（Python 3.9 支持边界与 CVE-2026-63374 残余风险处置）
- 主文档：`docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`
- 当前状态：`SIGNED_BY_OWNER`
- 签署人：`POPOPX`
- 签署日期：`2026-12-08`
- CVE-2026-63374 残余风险确认：`YES`（D1 §3.8；风险接受自 `2026-12-08` 起生效，范围见 §3）
- 签署提交：`5aa8308b7d4e1ae8cfba331d835cc8a31a76140d`
- 进入 `main` 的路径：PR #3 先合并入 RC 为 `aeb4fda`，PR #2 再合并入 `main` 为 `be15e0a`；记录编写时 `main` 为 `2fa3297`，随后本记录经 PR #6 合并入 `main`（`545983e`）
- 记录状态：`CONSISTENCY_RECORDED`

## 1. 目的与范围

本记录独立保存 D1 签署后的一致性修复结果。它只处理“签署前导语”与“已签署事实”之间的
文字冲突，不重新裁定 D1 的 Python 3.9 政策、CVE-2026-63374 风险分类或任何技术事实。

本记录不是签署、不构成新的风险接受、不是发布授权，也不改变 D1 主文档 §2–§3 的任何限制；
风险接受以 D1 §3.8 的签署为准。

## 2. 不一致点

D1 主文档在签署前版本中写有：

> 在项目所有者完成签署前，任何“已接受风险”的表述都不成立；本文档未填写任何真实签署人、
> 签名或日期。

该句在签署前是准确的；但在项目所有者完成签署后，它继续留在导语中会与 §3.8 的已签署表
冲突。主文档正文的旧句本身未删除或改写，以保留历史文本；签署后的当前状态由主文档顶部的
「签署一致性补充声明」和本记录共同界定。

## 3. 权威事实

| 项目 | 内容 | 证据 |
|---|---|---|
| 文档状态 | `SIGNED_BY_OWNER` | D1 主文档顶部状态行与 §3.8 当前状态 |
| 实际签署人 | `POPOPX` | D1 主文档 §3.8 签署确认区 |
| 签署日期 | `2026-12-08` | D1 主文档 §3.8 签署确认区 |
| 残余风险确认 | `YES` | D1 主文档 §3.8 对 CVE-2026-63374 的单独确认 |
| 签署提交 | `5aa8308b7d4e1ae8cfba331d835cc8a31a76140d` | `git show --stat --oneline 5aa8308 -- docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md` |
| 进入 `main` 的路径 | PR #3 合并入 RC `aeb4fda` → PR #2 合并入 `main` `be15e0a` | GitHub PR 合并记录 |
| 生产解释器政策 | CPython 3.11 唯一正式生产支持 | D1 主文档 §2.1 |
| Python 3.9 定位 | CI 兼容性层，不支持生产 | D1 主文档 §2.2 |
| Python 3.9 CI 层 AnyIO | `4.12.1`（< 4.14.2），依赖本身未修复；修复版 `4.14.2` 要求 Python ≥3.10 | D1 主文档 §3.1/§3.3/§3.4；`advisory-baseline-3.9.json` |
| Python 3.11 生产层 AnyIO | `4.16.0`（> 4.14.2），不在受影响范围 | D1 主文档 §3.1/§3.4 |
| CVE-2026-63374 风险接受 | 所有者已在 §3.8 单独确认 `YES`；风险接受自 `2026-12-08` 起生效，仅覆盖 3.9 CI 兼容层的已记录残余风险；不表示 CVE 已修复 | D1 主文档 §3.4/§3.8 |

### 3.1 接受边界（2026-12-08 厘清）

- **Python 3.9 CI 兼容层**：AnyIO 实测 `4.12.1`，仍低于修复版 `4.14.2`，依赖本身
  未修复；所有者签署确认的是该层已记录的残余风险（D1 §3.8，`YES`），风险接受自
  `2026-12-08` 起生效。第一方路径加固与 3.9 CI 通过均不改变依赖仍受影响的事实。
- **Python 3.11 生产层**：AnyIO 实测 `4.16.0`，已超出受影响范围，不承载此 CVE；
  D1 的生产解释器政策不变。
- **边界关系**：3.9 层的风险接受不延伸到生产层，也不把 3.9 层升级为受安全支持的
  运行时；D1 §2.2 与 §3.5 的限制继续有效。

## 4. 处理决定

1. D1 主文档导语中的旧句仅作为签署前历史文本保留；其关于当前签署状态的表述自
   `2026-12-08` 签署完成时起废止。
2. 不修改 D1 主文档 §3.8 的签署人、日期、残余风险确认和签署确认区；不重写签署提交。
3. 所有当前状态引用以 `SIGNED_BY_OWNER` 为准，不得继续把旧句解释为“D1 未签署”。
4. 本记录不把 CVE-2026-63374 改为“已修复”或“无风险”。所有者已在 D1 §3.8 对
   Python 3.9 CI 兼容层的残余风险单独确认（`YES`），风险接受自 `2026-12-08` 起生效；
   该接受不适用于 Python 3.11 生产层，也不代表 AnyIO 依赖在 3.9 层已修复。D1 §3.5
   对“已修复/无风险/所有路径安全”等表述的禁止继续有效。
5. 历史审计报告中的 `PENDING_OWNER_SIGNATURE` 保留为历史快照；相关文件应以顶部状态补注
   指向本记录，而不是重写历史结论。

## 5. 相关文档引用

已补充或已确认的当前状态引用：

- `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`：顶部「签署一致性补充声明」。
- `docs/audit/D1_OWNER_SIGNATURE_REQUEST.md`：签署请求完成状态。
- `docs/audit/RELEASE_EXECUTION_BASELINE.md`：2026-12-08 D1 状态更新。
- `docs/audit/RELEASE_CHAIN_BLOCKER_HANDOFF_REPORT.md`：2026-12-08 阻塞解除更新。
- `docs/audit/STAGING_GO_NO_GO.md`：D1 条件已满足的当前状态补注。

保留为历史快照并已加顶部状态补注的文档：

- `docs/audit/AUTOMATION_EXECUTION_BASELINE.md`
- `docs/audit/D1_PR_REVIEW_AND_STAGING_READINESS_REPORT.md`
- `docs/audit/FINAL_RELEASE_READINESS_REPORT.md`
- `docs/audit/PR2_FINAL_FORMAL_REVIEW.md`
- `docs/audit/PR3_FORMAL_GOVERNANCE_REVIEW.md`
- `docs/audit/RELEASE_REVIEW_REPORT.md`
- `docs/audit/RELEASE_CANDIDATE_REPORT.md`

## 6. 验证

- D1 主文档的签署提交为 `5aa8308`（`docs(d1): record owner signature and residual-risk
  confirmation`）；本审计分支只新增顶部补充声明，不改变 §3.8 签署表。
- 本记录编写时的审计基线为 `main @ 2fa329771939143e2c4d7e8c019351fe464d31b1`，包含
  PR #3/#2 的合并结果；该记录随后经 PR #6 合并入 `main`（`545983e`）。
- 本地复核命令：

```bash
git show --stat --oneline 5aa8308 -- docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md
rg -n 'SIGNED_BY_OWNER|签署一致性补充声明|D1_SIGNATURE_CONSISTENCY_ADDENDUM' docs/audit
```

## 7. 边界

- 本记录不创建 tag、不创建 GitHub Release、不部署预发或生产。
- 本记录不修改任何代码、CI 配置、分支保护或环境配置。
- 本记录不输出、不读取、不推断任何凭据或生产数据。
- D1 的复审日期仍为 `2027-01-06`；提前复审触发条件仍以 D1 主文档 §3.7 为准。

## 8. 当前状态

**`CONSISTENCY_RECORDED`**

D1 签署事实有效；v1.2.0 的发布门禁仍为 **`BLOCKED_STAGING_PREREQUISITES`**，Release 与
生产部署未获授权、未执行。
