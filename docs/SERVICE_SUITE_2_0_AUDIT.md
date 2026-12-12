# SERVICE SUITE 2.0 — 现状审计与交付边界（S0）

- 基线：`main @ 688d820`（Phase 2.5 合并后），本地红线文件 `1207upprompt.md` 未触碰，`v1.1.0` Tag `2b38c10` 未动。
- 交付分支：`feat/service-suite-2-0`（自 `688d820` 切出）。
- 日期：2026-12-12。
- 本文只写**实测**数字与**可复跑**命令；未跑过的外部端一律标注 `NOT VERIFIED`。

## 1. 基线实测（交付前，干净工作树）

| 指标 | 数值 |
|---|---|
| 自检（带 wheel，3.9.6 / 3.11.18） | 3,951 checks / 53 groups |
| 自检（无 wheel，两档） | 3,669 checks / 50 groups，3 项具名 SKIPPED |
| pytest | 293 passed |
| 路由 | 161 declared / 231 total served / 29 public |
| `.env.example` | 77 keys |
| schema | v10 |
| 控制台 | 单文件 `console/dist/index.html`，1,427,310 B |

## 2. 架构分层与落点

Service Suite 2.0 是**网关内的平行能力层**，不引入中心账户、不新增必经中转：

```
gateway/suite/           独立 Python 包（无外部依赖，仅复用 app.Database/SuiteError）
  identity.py            服务身份/客户端/会话（S2）
  registry.py            服务包注册表 + 目录（S3）
  subscriptions.py       订阅引擎（S4）
  entitlements.py        权益引擎（S5）
  metering.py            计量/预留/结算/对账（S6）
  channel.py             分层密钥通道（S7）
  adapters.py            外部生态适配器（S1/S9）
  credentials.py         签名服务凭证（S8）
  errors.py              SuiteError(HTTP 状态 + 稳定错误码)
```

- 接线：`gateway/app/main.py` 构造 `Suite*` 服务并注册 68 条 `/api/v1/suite/*` 路由（其中 8 条声明为公开门）；`Gateway.__init__` 中与既有 `PlatformLedger`、`Database` 共享同一 SQLite 连接池与事务。
- 数据：schema v11 新增 21 张 `suite_*` 表 + 账本 `kind` 词汇扩宽（见 §4）；金额全部为整数最小单位，`amount_minor` 永不为浮点。
- 控制台：`console/src/panels/suite.tsx`（8 视图）+ `index.html` 68 条 API 表项，经 7 道漂移门校验。
- 不变量（由测试固定）：订阅状态 ≠ 权益 ≠ 余额 ≠ 本地执行授权；webhook 只改订阅状态，权益由订阅**引擎**同步生成；计量不信任调用方金额；通道只在库中存指纹。

## 3. 关键语义（交付物行为）

- **四档信任等级**：`official` / `self_hosted` / `community` / `third_party`；六类主体：service、client、operator、session、credential、adapter。
- **注册表生命周期**：`draft → pending_review → approved → published`，以及 `suspended/deprecated/retired`；`published` 与健康状态分离；回滚 = 重发布历史版本快照。
- **订阅**：8 种套餐、7 种状态；webhook HMAC-SHA256 验签（裸 hex 或 `sha256=<hex>`）→ 写订阅事件 → 幂等（`event_id` 重复返回 `created: False`）→ 订阅引擎同步权益；未配置密钥时 503 而非放行。
- **权益**：12 个必填字段（含 `source` 与 `signature`）、4 种来源（`subscription` / `operator_grant` / `offline_credential` / `delegation`）；HTTP 验签门**只做线缆校验**（不查库），吊销态由引擎级 `verify(entitlement_id=...)` 以 409 `entitlement_inactive` 拒绝。
- **计量**：`UsageEvent` 唯一键 + 幂等；价格表按 meter 定价；预留（reserve）→ 捕获（capture，≤预留）/释放（release）/退款（refund），结算按整数 bps 平台费；对账产出链校验结果。
- **通道**：`master → identity → session → epoch` 三层 HKDF-SHA256；轮换产生新 epoch，旧 epoch `retired` 仍可派生（解密历史），吊销 epoch 立即拒绝；关闭会话可级联吊销；库中仅存 `sha256(key)` 指纹，无 `*_key` 列。
- **凭证**：`SignedServiceCredential` 绑定调用方/服务/能力/受众/有效期/额度/id + Ed25519 签名；`audience_mismatch`/`signature_invalid`/`credential_revoked` 均 401 且扁平 `{"error": code}`。
- **适配器**：默认全 `disabled`（health `unknown`）；启用按产品隔离；失败退避 3000→60000ms 封顶；≥3 次失败 `disconnected`，成功一次自愈；`revoked` 为终态（启用返回 409 `adapter_revoked`）。

## 4. Schema 迁移（v10 → v11）

- v11 条件重建 `ledger_transactions`：仅当旧表 SQL 缺 `'usage_reserve'` 时重建，CHECK 词汇自 8 类扩至 12 类；append-only 触发器随重建恢复；复制后 `foreign_key_check` 再 COMMIT；账本哈希只覆盖列值，重建后 `verify_chain()` 原样通过。
- 迁移前自动备份 `<db>.pre-migration-v10-<UTC>.bak`（`integrity_check ok` + 0600）。
- 历史表（v6–v11）已补入 `docs/operations/DATABASE_MIGRATION.md`。
- 迁移与还原均有测试：v10 手工库原地升级（保留既有行与哈希）、`sqlite3 backup` 还原到第二个 `Gateway` 后计数与链校验一致（`gateway/tests/test_suite_e2e.py`）。

## 5. 跨端兼容证据（S7）

`swift official_tools/suite_channel_oracle.swift` 在本机 Swift 6.4.2 / CryptoKit 上重算
RFC 5869 Case 1 与三层派生指纹，与 Python 端逐字节一致（4/4 PASS）：

```
rfc5869.case1             PASS（与 RFC 5869 附录 A.1 全文一致）
channel.identity_fp       597bba543b97bcfcb85126e355953205c5df38133cadf666ce65146fecf5f118
channel.session_fp        44c37033292719936e47001d4c45864260eb331dc864468edf2db154463aa2ac
channel.epoch_fp          92ea2413412fad563a17649a1415ef90c8f5108a2a74c3ed53fe0105654c3558
PASS suite_channel_oracle 4/4 (CryptoKit == Python pinned vectors)
```

意义：密钥**派生层**可与 CryptoKit 互操作；iOS 现有信封（ECO/频道）代码未改动，字节级线缆格式保持。
不覆盖：真实 iOS 客户端构建、Bot Studio、Mac Node 的实际接入（见 §7）。

## 6. 门禁与计数（交付后，本机实测）

| 项 | 数值 |
|---|---|
| 自检（带 wheel，两档解释器） | **4,270 checks / 61 groups** |
| 自检（无 wheel，两档） | **3,988 checks / 58 groups**，3 项具名 SKIPPED |
| pytest | **310 passed**（+8 parametrized 自检模块 +9 套件 E2E） |
| 路由 | **229 declared / 299 total / 37 public**（suite 68 条） |
| `.env.example` | **82 keys** |
| 控制台 | `console/dist/index.html` **1,487,455 B** |
| 控制台漂移门 | 7/7 PASS（296 API entries · 284 call keys） |

CI 计数钉已在同一提交内改到上述数字；CryptoKit oracle 不进入 CI（macOS 专属），以文档命令复跑。

## 7. 成熟度矩阵（对照 brief S0–S12）

| 阶段 | 状态 | 说明 |
|---|---|---|
| S0 审计 | **DONE** | 本文 |
| S1 外部适配器 | **DONE（本地）** | 默认关、按产品隔离、退避/终态语义有测试；真实 Bot Studio/Mac Node 端点 `NOT VERIFIED` |
| S2 身份 2.0 | **DONE** | 四档信任、六类主体、rotate/revoke/migrate/audit；HTTP 全路径 E2E |
| S3 注册表 | **DONE** | 生命周期/分类/搜索/回滚/下架，published 与 health 分离 |
| S4 订阅 | **DONE** | 签名→状态→权益顺序有 E2E 反例（未签名/错密钥/重放） |
| S5 权益 | **DONE** | 四来源、吊销/过期/跨服务拒绝；订阅≠权益≠余额由测试固定 |
| S6 计量计费 | **DONE** | 幂等、预留生命周期、整数结算、对账链校验 |
| S7 安全通道 | **PARTIAL** | 派生层 CryptoKit 交叉验证 PASS；信封协议未改；真实 iOS 端接入 `NOT VERIFIED` |
| S8 PAP 凭证 | **PARTIAL** | 签名凭证签发/验签/吊销完整；PAP 调度器与 suite 凭证的自动绑定未接线（PAP 现有 Ed25519 信封独立） |
| S9 三适配器 | **PARTIAL** | 适配器框架与隔离语义 DONE；bot-studio/mac-node 仅本机 JSON 端到端，跨进程 `NOT VERIFIED` |
| S10 第三方 provider | **PARTIAL** | 注册表信任档位与公开目录支撑第三方上架；真实第三方入驻/托管 `NOT VERIFIED` |
| S11 隐私与审计 | **PARTIAL** | 数据分级文档、审计事件表、零密钥落盘；审计导出为普通 JSON，未实现签名导出 |
| S12 操作中心 | **DONE（本地）** | 8 视图 + 68 表项 + 7 道漂移门；浏览器点击验证 `NOT VERIFIED`（与本仓既往口径一致） |

BLOCKED：无。

## 8. 明确非声明（non-claims）

- 不宣称端到端零知识：通道保护的是**静态存储**与密钥不落库；运行时主钥泄漏或端点被控不在防护范围。
- 不宣称成为生态中心：无账户系统、无强制中转；适配器全关时，身份/目录/订阅/权益/商城/账本/通道全部本地可用（E2E 以无节点启动验证）。
- 不宣称真实跨端 E2E：本仓库内没有 iOS/Bot Studio/Mac Node 的真实进程接入，相关项一律 `NOT VERIFIED`。
