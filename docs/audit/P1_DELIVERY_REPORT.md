<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# P1 交付报告 — Agent 身份、拉取租约、SSRF 与签名批准

- 日期：2026-12-11
- 基线：`main@37b79e2`（工作树另含 P0 文档与本轮全部改动；**未提交、未推送、未打 tag、未建 Release**）
- 范围：`UPGRADE_MASTER_PLAN.md` §3（P1）与身份/授权文档义务
- 验证环境：`.venv` = Python 3.9.6（fastapi 0.128.8）；`/tmp/wheeled-311` = Python 3.11.18
  （fastapi 0.167.0）；两个 wheel-less venv（3.9.6 / 3.11.18）；macOS arm64

---

## 1. 交付内容

| 能力 | 落地位置 | 门禁证据 |
|---|---|---|
| `pxag_` 代理身份：绑定 `agent_id`/组织/能力，六项闭集作用域，按路由精确匹配，Root 铸造/吊销 | `gateway/security/agent_identity.py`、`app/main.py` 中间件 + 4 条凭据路由 | 自检 27 项；`tests/test_agent_identity.py` 12 项 |
| NAT 拉取/租约：`transport:"pull"` 的任务停 `queued`，`lease` 发 `pls_…`，`ack` 需持有租约；惰性回收 | `app/pap/scheduler.py`、`pap_leases`（v8） | `tests/test_pap_pull.py` 6 项 |
| PAP 出站 SSRF：投递时重新解析并钉 IP，拒 metadata/link-local/私有地址与重定向 | `app/pap/transport.py`（复用 `connectors.request_pinned`） | `tests/test_pap_ssrf.py` 6 项 |
| 签名计算批准 `pxca1.`：域分隔 MAC、绑定 task/capability/workspace/node/org、单次消费、拒绝旧布尔 | `app/compute/approvals.py`、`app/compute/authorizer.py` | `tests/test_compute.py` 23 项；自检 26 项 |
| vault 弱密钥：短单元重复（周期 ≤16）在生产拒绝启动、开发警告；旧钥豁免 | `app/vault.py`、`app/config.py`、`app/security_checks.py` | 3 项新 pytest 用例 |
| 信任边界文档：四层凭据、网关持钥事实、PAP 非 E2E、载荷允许字段与反例 | `docs/IDENTITY_AND_AUTHORIZATION.md` | 人工审阅 + 与源码逐条对账 |
| 协议文档双语言：12 路由表、凭据 §6.3、拉取 §7.5、错误码、SSRF §10 | `docs/PAP-PROTOCOL-V1.md` / `.zh-CN.md` | 与实现逐项对账 |
| 控制台：PAP 面板（拉取/凭据）与 runtime 面板（先铸造再分配） | `console/src/panels/{pap,runtime}.tsx`；产物 `gateway/app/static/index.html` | 重建后**字节一致**（§3） |
| 配置：`POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS`（默认 0）、`POPOPX_COMPUTE_APPROVAL_KEY`（空则回退 root token） | `.env.example`（72 键） | config 自检强制文档化 |

## 2. 实测门禁（本机复现）

| 项目 | 结果 |
|---|---|
| 自检 3.9.6（全轮子） | `3780 checks passed across 46 groups`，exit 0 |
| 自检 3.11.18（全轮子） | `3780 / 46`，exit 0 |
| wheel-less 3.9.6 | `3501 / 43`，3 个具名 SKIPPED（crypto / opaque / http），exit 0 |
| wheel-less 3.11.18 | `3501 / 43`，同上，exit 0 |
| pytest 3.9.6 | `266 passed in 9.64s` |
| pytest 3.11.18 | `266 passed, 1 warning in 7.93s`（既有 Starlette httpx 弃用警告） |
| 路由 | 113 声明式 / 9 公开 / 183 总数（插件 70） |
| 自检增量 | `app.pap` 66、`app.compute.registry` 29、`authorizer` 31、`approvals` 26、`security.agent_identity` 27、`http_self_test` 123 |
| README 双胞胎 | 21 / 21 个 `##` 标题；计数 3780/46、3501/43、113/183、266 全部同源更新 |
| CI 门禁文件 | `.github/workflows/ci.yml` 已钉 `3780/46`、`3501/43`、`266 passed` |

复现命令：

```bash
cd gateway
../.venv/bin/python -m app.main --self-test          # 3780 / 46
/tmp/wheeled-311/bin/python -m app.main --self-test  # 3780 / 46
/tmp/wheelless-probe/bin/python -m app.main --self-test   # 3501 / 43（3 SKIPPED）
/tmp/wheelless-311/bin/python -m app.main --self-test     # 3501 / 43（3 SKIPPED）
../.venv/bin/python -m pytest tests -q               # 266 passed
```

## 3. 控制台产物认证

`console/index.html` 是 Vite 入口（13,795 B），`gateway/app/static/index.html` 是交付产物
（1,374,190 B）。在 TSX 改动落地后重新执行 `npm run build`（vite 8.4.1，53 modules），
产物 SHA-256 与构建前一致：

```
0cb943092826a6be9cad8b47076a25a3327242246e729604e9a92cda1019ed5a
```

Python 自检的 console drift 检查读取该产物的 `var API`/`var LINKS`/`call("…")` 表并通过，
证明产物与路由表同步。

## 4. 与计划（§3）的具名偏差

| 计划 | 实际 | 影响 |
|---|---|---|
| 新表 `agent_identities` | 扩列 `pap_agents` | 无：一张表描述一个代理 |
| 凭据路由 `/api/v1/admin/agent-credentials` | `/api/v1/pap/agent-credentials*`，root-only | 无：`pxag_` 未映射即 403 |
| `expires_at_ms` | 无到期列，仅 `active`/`revoked` | **缺口**：凭据只能吊销，见 §5 |
| `agent_grants` 委派 | 表已建、无读写路径 | **缺口**：不可宣传为已生效 |
| `net_guard.py` 抽取 | 直接复用 `connectors.request_pinned` | 无：同一实现，少一次搬动 |
| 租约/确认分两个作用域 | 共用 `pap:lease` | 无：同一客户端语义 |
| `app.pap.transport` 独立自检组 | 并入 `app.pap`（66 项） | 计数差异，覆盖不差 |
| `agent_identity` 自检 ≥60 | 27 自检 + 12 pytest | 覆盖到位、项数少于设想 |
| 批准 MAC 用 HKDF(vault) | `SHA-256(域前缀 + (env key 或 root token))` | 未用 vault；密钥来源单一且不落库 |

## 5. 遗留缺口（如实声明）

1. **`pxag_` 无到期时间**：只有吊销；长期未用的凭据不会自动失效。
2. **组织无管理路由**：`organizations` 只在注册时校验；创建/暂停需受控 DB 操作。
3. **`agent_grants` 未接线**：占位表，不能用于委派。
4. **PAP 载荷无内容扫描**："禁止聊天正文/私钥"是协议义务与发送方责任，Hub 按原样可见并存储载荷。
5. **多实例未支持**：调度器与租约仍是单实例语义（`BEGIN IMMEDIATE` 行级）；多实例需外部协调。

## 6. 未验证事项（不包装为生产联调）

- 未对真实 SMP relay、真实 Mac Node、真实多组织部署发起联调；SSRF 测试是注入式，
  没有在真实 DNS 上做 rebinding 攻击演练。
- 未做浏览器点击级的控制台回归（只有构建产物哈希 + Python 侧 drift 检查）。
- 未跑 `docker build`；未跑远端 CI（本轮按要求未 push，`8/8` 门禁需授权推送后才能取得新证据）。
- Stripe/Shopify/Woo/Slack/Discord/CardDAV/CalDAV 的真实外部投递仍为未验证（与本轮无关，
  但延续既有未验证清单）。

## 7. 变更文件（工作树，未提交）

- 修改：`.env.example`、`.github/workflows/ci.yml`、`README.md`、`README.cn.md`、
  `console/index.html`、`console/src/panels/{pap,runtime}.tsx`、
  `docs/PAP-PROTOCOL-V1{,.zh-CN}.md`、`gateway/app/{compute/authorizer,config,database,main,vault,security_checks}.py`、
  `gateway/app/pap/scheduler.py`、`gateway/app/static/index.html`、
  `gateway/tests/{test_compute,test_security_hardening}.py`
- 新增：`gateway/security/agent_identity.py`、`gateway/app/pap/transport.py`、
  `gateway/app/compute/approvals.py`、`gateway/tests/{test_agent_identity,test_pap_pull,test_pap_ssrf}.py`、
  `docs/IDENTITY_AND_AUTHORIZATION.md`、`docs/audit/P1_DELIVERY_REPORT.md`
- P0 文档（本轮前已存在、仍未跟踪）：`docs/SECURITY_AUDIT.md`、`docs/UPGRADE_MASTER_PLAN.md`
  （已更新 P1 状态与实测偏差）
- 用户文件：`1207upprompt.md` 未跟踪、未触碰

## 8. 下一步

P2（不可变双录 POPX-CP 账本，schema v9）与本轮无冲突；开工前建议先由你决定：
是否提交本轮工作树、是否推送触发 CI `8/8`、以及 `pxag_` 到期列是否补进 P2 前的增量。
本报告不包含任何 push / tag / Release / 部署动作。
