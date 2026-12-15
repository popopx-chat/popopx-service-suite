# D1 决策：Python 3.9 支持边界与 CVE-2026-63374 残余风险处置

- 决策编号：D1
- 文档状态：**已由项目所有者签署**
- `STATUS: SIGNED_BY_OWNER`
- 拟制日期：2026-12-08
- 适用仓库：`popopx-chat/popopx-service-suite`
- 适用代码基线：`release/rc-2026-12-07 @ 898720e`（本文档不改变任何代码行为）
- 关联材料：`docs/audit/RELEASE_REVIEW_REPORT.md` §2.3/§2.5/§4.1；
  `docs/audit/RELEASE_CANDIDATE_REPORT.md`
- 签署一致性记录：`docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`

> **签署一致性补充声明（2026-12-08）**
>
> 本文档导语中的旧句——“在项目所有者完成签署前，任何‘已接受风险’的表述都不成立；
> 本文档未填写任何真实签署人、签名或日期。”——记录的是签署前状态。项目所有者已于
> 2026-12-08 在 §3.8 完成签署（`STATUS: SIGNED_BY_OWNER`，签署提交 `5aa8308`）。
> 该旧句仅作为签署前历史文本保留，其关于本文档当前状态的表述自签署完成时起废止；
> 原始签署表、签署确认与历史正文均未改写。完整记录见
> `docs/audit/D1_SIGNATURE_CONSISTENCY_ADDENDUM.md`。

本文档是发布治理决策记录，不是发布授权。以上补充声明仅用于消除签署前后的状态歧义，
不构成新的风险接受，也不改变 §2–§3 的支持政策与限制。

## 1. 决策范围

D1 同时裁定两件相互绑定的事项：

1. Python 3.9 在本项目中的支持边界（生产 / CI / 历史兼容）；
2. CVE-2026-63374 在 Python 3.9 兼容层中的残余风险如何记录与处置。

两者绑定的原因：该 CVE 的修复版本 AnyIO 4.14.2 要求 Python ≥3.10，只要 3.9 兼容
层保留，受影响依赖就会保留在 CI 矩阵中（见 §3）。

## 2. Python 版本支持政策

### 2.1 正式生产支持

- 唯一正式生产支持版本：**CPython 3.11**。
- 官方安装脚本、Dockerfile、生产依赖与部署文档均以 Python 3.11 为准
  （`gateway/requirements.txt` 头部注记；`install_ubuntu22.sh`、`install_macos.sh`、
  `start_macos.sh`；`gateway/Dockerfile`）。
- 新生产环境不得部署 Python 3.9。
- Python 3.9 不再享有生产兼容承诺，也不承诺未来的安全修复。

### 2.2 CI 兼容性层

- Python 3.9 仅用于 CI 兼容性回归测试；`ci.yml` 的 3.9 矩阵保留，直至项目所有者
  另行决定删除。
- 3.9 CI 通过只表示当前测试覆盖的代码在该解释器下可运行，**不表示该运行时受到
  安全支持**。
- 3.9 依赖安装成功不表示 3.9 可用于生产。
- 3.9 的依赖审计结果（`scripts/ci/advisory-baseline-3.9.json`）只作为历史兼容层
  风险监控，不构成生产安全证明。

### 2.3 依赖政策

- Python 3.11 的生产依赖必须使用已修复版本（`gateway/requirements.txt` 的修复层
  cryptography 50 即为该政策的执行）。
- Python 3.9 兼容层不得为了维持安装成功而擅自扩大依赖版本范围。
- 任何 3.9-only advisory 必须保留在审计记录中，不得从基线中删除来"清洁"门禁。
- 3.9 的 advisory 基线是"已记录的既有状态"，不是修复证明。
- 若某依赖的修复版本要求 Python ≥3.10，必须记录为 3.9 兼容层的限制（AnyIO
  4.14.2 即属此类）。

## 3. CVE-2026-63374 残余风险记录

### 3.1 基本信息

| 项目 | 值 | 证据 |
|---|---|---|
| CVE | `CVE-2026-63374` | GHSA/OSV/PYSEC 记录 |
| GHSA | `GHSA-82r6-8w77-94w6` | 同上 |
| 受影响版本 | AnyIO `< 4.14.2` | 同上 |
| 修复版本 | AnyIO `4.14.2`（要求 Python ≥3.10） | 同上 |
| 3.9 兼容层实测版本 | anyio `4.12.1`（Python 3.9.6 依赖闭包） | 本地实测 + `advisory-baseline-3.9.json` |
| 3.11 生产层实测版本 | anyio `4.16.0`（Python 3.11.18 依赖闭包） | 本地实测，pip-audit 0 条 |
| 3.9 层同族记录 | 另有 anyio `4.12.1` 的进程池 advisory（PYSEC-2026-4024），第一方无 `to_process` 调用 | 报告 §2.3 #7 |

### 3.2 风险性质

CPython `ssl` 对 str 形式的 `server_hostname` 使用 IDNA-2003 编码（`faß.de` →
`fass.de`）；`idna` 包使用 IDNA-2008（`faß.de` → `xn--fa-hia.de`）。两者是不同的
证书名称。AnyIO 4.14.2 之前把调用方传入的主机名原样交给 ssl，攻击者可利用该差异
让为 2003 编码名签发的证书通过校验（TLS 证书欺骗，CVSS4 AV:N/AC:L/AT:N/PR:N/UI:N/
VC:H/VI:H/VA:N）。

### 3.3 已完成的运行时核验（真实 TLS 探针，非静态 grep）

1. Python ssl 的 IDNA-2003 与 `idna` 包的 IDNA-2008 对 `faß.de` 产生不同结果
   （`b"fass.de"` vs `b"xn--fa-hia.de"`），3.9 与 3.11 两解释器一致。
2. httpx/httpcore 在进入 AnyIO 之前把 Unicode 域名转换为 IDNA-2008 A-label；
   实测 `GET https://faß.de/` 两版本层均 HTTP 200，TLS server_hostname 与服务器
   观测 SNI 均为 `xn--fa-hia.de`，对照 `https://fass.de/` 被证书校验拒绝。
3. node WebSocket 路径（websockets 15.0.1 把 host 原样交给 TLS）在修复前可能把
   原始 Unicode hostname 交给 ssl；实测 SNI=`fass.de`、verify 名不符。
4. 已在 node endpoint 配置校验阶段拒绝非 ASCII hostname
   （`gateway/app/config.py` 的 `_validate_node_endpoint()`，提交 `a1bab0f`）。
5. 已新增回归测试覆盖：IDNA 编码差异（stdlib vs idna 包）、httpx URL raw hostname、
   httpx TLS seam（含 ASCII 正控制）、AI Agent 插件入口、Web3 插件入口、
   connector hostname 校验、node WebSocket Unicode hostname 拒绝、A-label 接受
   （`gateway/tests/test_outbound_idna.py` 6 条 + `gateway/tests/test_security_hardening.py`
   2 条；计入 pytest 166 passed 门禁）。
6. 上述修复只证明**被审查的第一方路径**受到约束，不能证明 AnyIO 依赖本身已修复。
7. Python 3.9 兼容层仍包含受影响 AnyIO 版本（实测 4.12.1 < 4.14.2），因此必须保留
   残余风险；Python 3.11 生产层实测 4.16.0，已超出受影响范围。

证据锚点：`docs/audit/RELEASE_REVIEW_REPORT.md` §2.5；探针脚本
`/tmp/idna_probe/`（临时目录，结论与命令已固化在报告中）；远端 CI run
`47867705552`（代码 tip `a1bab0f`，166 passed）；RC 重应用审计 run `47867892147`
（3.9 = 8 条既有 / 0 新增，3.11 = 0 条 / 0 新增）。

### 3.4 处置决定

**CVE-2026-63374 的处置分类为：**

> 第一方已识别路径已加固；Python 3.9 CI 兼容层仍保留受影响依赖；不接受为已修复，
> 不作为 Python 3.11 生产层的已知未修复依赖；保留历史兼容层残余风险记录。

具体含义：

- Python 3.11 生产层：anyio 4.16.0 > 4.14.2，不在受影响范围；该层不承载此 CVE。
- Python 3.9 CI 兼容层：保留 anyio 4.12.1 与既有审计记录；第一方可达路径
  （node WS、connectors、httpx 路径）已按 §3.3 约束，但这不改变依赖仍受影响的
  事实。
- 该 CVE 的风险接受（若有）必须由项目所有者在本文件 §3.8 单独签署；在此之前，
  任何"已接受"表述无效。

### 3.5 不得使用的表述

以下表述不得出现在任何文档、PR 描述或发布说明中：

- "CVE 已修复" / "CVE 已完全关闭" / "CVE 无风险"；
- "CVE 已被风险接受"（在签署完成前）；
- "所有 AnyIO TLS 调用路径均安全"；
- "Python 3.9 的 AnyIO 版本已修复"。

### 3.6 责任与复审

- 风险责任人：**项目所有者**。
- 具体签署人：popopx（由签署人本人确认）。
- 签署日期：2026-12-08
- 复审日期：**2027-01-06**（建议值，随签署生效）。
- 复审方式：复核 §3.3 证据是否仍成立、3.9 层 advisory 是否变化、是否出现新的
  第一方出站路径；结论写入本文件的新增附录，不覆盖本次记录。

### 3.7 提前复审触发条件

任一条件发生即提前复审：

1. 发现第一方新路径可将非 ASCII hostname 传入 AnyIO TLS；
2. websockets / httpx / httpcore / AnyIO 版本变化导致 IDNA 行为改变；
3. 3.9 兼容层 advisory 被证实可经项目可达路径实际利用；
4. Python 3.11 生产依赖出现新 advisory；
5. 3.9 依赖安装或测试矩阵变化（含删除 3.9 矩阵的提议）；
6. 新增插件、RPC、Webhook 或 node 出站连接路径；
7. 上游发布新的安全修复或该 CVE 的影响评估发生变化。

### 3.8 签署

| 项目 | 内容 |
|---|---|
| 决策编号 | D1 |
| 正式生产 Python | CPython 3.11 |
| Python 3.9 定位 | CI 兼容性层，不支持生产 |
| CVE-2026-63374 | 保留残余风险，不标记为修复 |
| 风险责任人 | 项目所有者 |
| 实际签署人 | POPOPX |
| 签署日期 | 2026-12-08 |
| 复审日期 | 2027-01-06 |
| 当前状态 | `SIGNED_BY_OWNER` |

签署确认（由签署人填写）：

- 我确认已阅读本文件 §2–§3 的事实与限制，并确认上述支持政策：
  POPOPX（姓名）
- 日期：2026-12-08
- 对 CVE-2026-63374 的残余风险单独确认（是/否）：YES

**本表已由上述签署人填写；D1 风险接受自签署日期起生效。原始待签版本见 Git 历史提交 `d75e90f`。**
