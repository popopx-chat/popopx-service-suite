<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# PAP v1 — POPOPX 代理协议（中文版）

状态：规范性规范，版本 `1.0`。由 service-suite 网关维护，与 `bot-studio`、
`mac-node`、`client` 三仓逐字共享。English version:
[`PAP-PROTOCOL-V1.md`](PAP-PROTOCOL-V1.md)。

PAP 把一条带签名的任务从一个 POPOPX 产品送达另一个产品注册的能力端点。
service-suite 网关是中枢：校验签名、登记 nonce、按能力路由、投递信封，并记录
目标端签名的结果。接收方不信任网络路径；发送方也不信任中枢对自己的记忆——每一步
都只凭信封本身重新证明。

## 1. 目标与非目标

本协议只为四条保证而存在，每条在 `gateway/tests/test_pap.py` 里各有独立测试：

1. **真实性**——只有当 Ed25519 签名能对 `source_product` 名下已注册的公钥验过，
   信封才会被派发。
2. **重放拦截**——一个 nonce 对每个来源 agent 只被接受一次；从线路上截获的签名
   信封不可能作为新指令被重新投递。
3. **跨产品路由**——派发只写能力名，不写主机；中枢在注册了该能力的 agent 之间
   选择。
4. **有界寿命**——信封会过期；超过 `expires_at` 的任务翻为 `timed_out`，迟到的
   回调不能让它完成。

非目标：PAP 不是传输加密方案（载荷在中枢处是明文 JSON），不是发现协议（注册是
管理员对中枢的动作，不是八卦协议），也不是带服务端推送的工作队列——中枢把每次
派发作为一条出站 HTTP POST 投递。

## 2. 产品与能力

`source_product` 是四值封闭词表：

| 取值            | 含义                     |
|-----------------|--------------------------|
| `bot-studio`    | 消息机器人执行           |
| `service-suite` | 加密配置与存储           |
| `mac-node`      | 本地大模型推理与设备作业 |
| `client`        | 终端客户端               |

**能力**是点分小写名：`<产品>.<域>.<动作>`，例如 `mac-node.llm.inference`。
语法（正则）：`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){1,7}$` —— 2 至 8 段。
`pap.callback` 保留给结果回调，作为派发目标一律拒绝
（`target_capability_reserved`）。

## 3. 信封

信封是一个恰好含下列九个顶层键的 JSON 对象。多余或缺失的键按名拒绝——接收方
不认识的字段可能携带签名保护、但接收方会丢弃的意图，拒绝比默默丢弃更安全。

| 字段                | 类型   | 约束 |
|---------------------|--------|------|
| `pap_version`       | string | 必须恰为 `"1.0"` |
| `task_id`           | string | `^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$`（8–128 字符） |
| `source_product`    | string | 见 §2 |
| `target_capability` | string | §2 的能力语法 |
| `payload`           | object | JSON 对象；见 §3.2 |
| `issued_at`         | 整数   | 毫秒时间戳 |
| `expires_at`        | 整数   | 毫秒时间戳；`issued_at < expires_at ≤ issued_at + 900000` |
| `nonce`             | string | `^[A-Za-z0-9_-]{16,64}$` |
| `signature`         | string | base64url 无填充；64 原始字节 |

时间戳必须是整数；JSON 浮点或布尔按 `envelope_field_invalid` 拒绝，而不是截断。

### 3.1 标识符语法

- `task_id` 以字母数字开头，8–128 字符，取自 `A-Za-z0-9._:-`。一个任务终生只有
  一个 id，由发送方铸造。
- `nonce` 为 16–64 字符，取自 `A-Za-z0-9_-`，是重放句柄（见 §7.3）。
- `agent_id`（仅注册用）匹配 `^[a-z0-9][a-z0-9._-]{0,63}$`。

### 3.2 载荷规则

- 必须是 JSON 对象；键必须是字符串。
- 只允许 JSON 值：null、布尔、整数、字符串、数组、对象。浮点一律拒绝
  （`payload_float_refused`）：本协议没有浮点字面量，两种实现就不可能对它的
  编码产生分歧。
- 嵌套深度 ≤ 12（`payload_too_deep`）。
- 规范化载荷 ≤ 65536 字节（`payload_too_large`）。HTTP 层另有一道闸：请求体
  超过 1 MiB 返回 `413 body_too_large`。

## 4. 规范化形式与签名

双方的字节必须一致，否则签名无法跨实现验证。规范化 JSON 定义为：

1. 对象键按 Unicode 码点排序（Python：`sort_keys=True`）。
2. 分隔符为 `,` 与 `:`，无空格（Python：`separators=(",", ":")`）。
3. 不做 ASCII 转义——UTF-8 字节，非 ASCII 字符按原样输出
   （Python：`ensure_ascii=False`）。

**签名前像**为 ASCII 域前缀 `popopx.pap.v1\n`（字节）拼接去掉 `signature` 键
之后的信封规范化 JSON。签名为 Ed25519 对前像的签名（PureEdDSA，无预哈希）。

公钥与签名一律 base64url **无 `=` 填充**：公钥 32 原始字节，签名 64。注册表只
存公钥及其指纹——绝不存任何其他钥材料。签名辅助函数拒绝已携带 `signature` 字段
的信封（`envelope_signature_present`），以及不是 32 字节的私钥种子
（`private_key_invalid`）。

### 4.1 公布的测试向量

下列每个字段都是规范性的。任何实现对前像的任何一个字节有分歧，都无法复现签名。

- 私钥种子：`000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- 公钥：`A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg`
- 信封（未签名形式，已按规范化 JSON 排序）：

```json
{"expires_at":1793000300000,"issued_at":1793000000000,"nonce":"vector_nonce_00000001","pap_version":"1.0","payload":{"max_tokens":64,"model":"popopx-small","prompt":"hello"},"source_product":"bot-studio","target_capability":"mac-node.llm.inference","task_id":"pap_vector_0001"}
```

- 签名前像：`b"popopx.pap.v1\n"` + 上一行；前像的 SHA-256：
  `3a02c0c3f2c19b89ff2ed820ba244631808b7e36441a8ed19d690a92ad39033c`
- 签名：
  `oaCvcRH_qEcvBVaXUDZzs1QyjPReHa5eNRC_ke16p4cE8xBZHsektCGfCQ87YasUGmqr_rFNRbR8-4wcNtmLCA`

该向量对任意 `now_ms_value ∈ [1792999700000, 1793000300000)` 有效（issued_at
减去 5 分钟时钟容差起，至 expires_at 前一刻止）。

## 5. 时间窗

由接收方以单一钟值 `now_ms` 判定：

| 规则 | 拒绝码 |
|------|--------|
| `expires_at - issued_at ≤ 900000`（15 分钟） | `envelope_lifetime_invalid` |
| `issued_at ≤ now_ms + 300000`（5 分钟容差） | `envelope_issued_in_future` |
| `now_ms < expires_at` | `envelope_expired`（409） |

之后读取已存任务时，接收方比较的是任务的 `expires_at_ms`，而非回调信封自己的
时间窗。

## 6. HTTP 面

五条路由都位于 `/api/v1/pap/` 之下，要求网关管理员凭证（`X-Admin-Token`），
缺失即 401。请求与响应均为 JSON。

| 方法 | 路径 | 用途 |
|------|------|------|
| POST | `/api/v1/pap/register` | 注册一个 agent 或为其打心跳 |
| GET  | `/api/v1/pap/agents` | 能力视图：agent、健康、熔断、路由 |
| POST | `/api/v1/pap/dispatch` | 接受一个签名信封并投递 |
| GET  | `/api/v1/pap/tasks/{task_id}` | 单个任务的状态（读取可能翻为 `timed_out`） |
| POST | `/api/v1/pap/callback` | 记录目标 agent 的签名裁决 |

错误共用一个形状：`{"ok": false, "error": "<code>", "detail": "<text>"}`，
`detail` 只点名字段或规则——绝不回显载荷取值。

### 6.1 注册

请求体字段全部必填，多余字段按 `register_field_unknown` 拒绝：

| 字段           | 约束 |
|----------------|------|
| `agent_id`     | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `product`      | 见 §2 |
| `public_key`   | base64url 32 字节 Ed25519 点（有 crypto wheel 时还会校验其可解析） |
| `capabilities` | 1–32 个能力名的数组（重复项合并） |
| `endpoint`     | 见下，≤ 512 字符 |

成功返回：`{"ok": true, "agent": {…}, "heartbeat_at_ms": <now>}`。

对已存在的 `agent_id` 再次注册**即心跳**：能力与端点被替换、失败计数清零，而
`agent_id`/`product`/`public_key` 不可变——在已有 id 下改产品或改钥返回
`409 agent_identity_conflict`；轮换请注册新 id。

`endpoint` 规则：绝对 `https` URL；`http` 仅接受回环或私有网络主机（公网端点
必须 `https`）；不得携带凭证（`user:pass@`）、片段或空白字符。

健康是派生值，从不落库：

| 心跳年龄      | 健康度     |
|---------------|------------|
| ≤ 90 000 ms   | `healthy`  |
| ≤ 300 000 ms  | `degraded` |
| 其他          | `down`     |

连续 **3 次投递失败**后熔断打开（`circuit: "open"`，退出路由）；一次成功投递或
一次新注册都会合上它。`dispatchable` = `healthy` **且** 熔断闭合。

### 6.2 能力视图

`GET /api/v1/pap/agents` 返回：

```json
{"ok": true,
 "products": ["bot-studio","service-suite","mac-node","client"],
 "agents": [{ "agent_id": "mac-node-1", "product": "mac-node",
              "capabilities": ["mac-node.llm.inference"],
              "endpoint_host": "…", "public_key_fingerprint": "sha256:<32 hex>",
              "health": "healthy", "circuit": "closed",
              "consecutive_failures": 0, "dispatchable": true,
              "active_tasks": 0, "last_heartbeat_ms": 1793000000000 }],
 "capabilities": [{ "capability": "mac-node.llm.inference",
                    "agents": ["mac-node-1"], "dispatchable_agents": ["mac-node-1"],
                    "dispatchable": true }]}
```

指纹为 `sha256:` + 公钥原始字节 SHA-256 的前 32 个十六进制字符——一个稳定标签，
绝不泄露公钥本身。

## 7. 派发语义

`POST /api/v1/pap/dispatch` 的请求体就是完整的签名信封。

### 7.1 判定顺序

1. 校验信封（形状、语法、载荷、§5 时间窗）。
2. 拒绝以 `pap.callback` 为派发目标。
3. **解析签名者**：在 `source_product` 名下已注册的 agent 中，至少一把公钥必须
   验过签名。该产品根本没有注册任何 agent → `401 source_not_registered`；有注册
   公钥但无一验过 → `401 signature_invalid`——并且**不写任何行**：被篡改的派发
   不会在任务表、nonce 表或 agent 表留下痕迹。
4. 路由到一个有能力的 agent（§7.2），并在同一事务里登记
   `(source_agent_id, nonce)` 与任务行。
5. 同步投递（§7.3）；HTTP 响应反映投递后的状态。

### 7.2 路由与回退

候选者为声明了 `target_capability` 且 `dispatchable` 的 agent，排序依次为：
连续失败最少、负载（`active_tasks`）最小、心跳最新、`agent_id` 升序保证确定性。
每次派发最多尝试 3 个不同 agent；每次失败把该 agent 的连续失败计数加一，并尝试
下一候选——单个 agent 的故障不会让派发失败。每次尝试是向该 agent 端点发一条
`POST`：

- 请求体：**完整签名信封**的规范化 JSON（不改写）；
- 请求头：`Content-Type: application/json`、`User-Agent: popopx-pap/1.0`、
  `X-Popopx-Pap-Version: 1.0`、`X-Popopx-Pap-Task: <task_id>`；
- 任何 2xx 应答即接受该任务；网络故障或非 2xx 记为失败。

一旦某个 agent 接受，任务即为 `dispatched`。若所有尝试过的 agent 都失败，任务
为 `delivery_failed`，错误体为 `{"code":"delivery_failed","attempts":[…]}`，
逐条列出每次尝试的 `agent_id`、`host`、`outcome`（`network_error` 或
`http_<status>`）。

`delivery_failed` 是唯一可以靠再次派发重试投递的状态：发一个**新信封**（新
`nonce`，`issued_at`/`expires_at` 后移），`task_id` 与请求核心不变；存量任务
换上新的信封时间窗并重新投递。每任务累计投递尝试上限为 8——超过后
`409 task_attempts_exhausted`。

### 7.3 幂等、重放与冲突

请求核心为 `{"source_product", "target_capability", "payload"}` 的规范化
SHA-256（`request_sha256`）。nonce 台账以 `(source_agent_id, nonce)` 为键；
过期超过 24 小时的行被清扫。

| 情形 | 结果 |
|------|------|
| 相同 `task_id`、相同来源 agent、相同请求核心 | 幂等：返回既有任务并带 `"idempotent": true`；不二次投递（`delivery_failed` 除外，见 §7.2） |
| 相同 `task_id`、来源 agent 或请求核心不同 | `409 task_id_conflict` |
| 相同 `(source_agent_id, nonce)`、信封字节完全相同 | 幂等重放：同一任务体，`"idempotent": true` |
| 相同 `(source_agent_id, nonce)`、信封字节不同 | `409 replayed_nonce` |

检查顺序先任务级、后 nonce 级——所以在同一 `task_id` 下既复用 nonce 又改内容，
报 `task_id_conflict`；而同一 nonce 用在另一个 `task_id` 上，报
`replayed_nonce`。换新 nonce、请求核心不变的再次派发是幂等，不是重放：nonce
台账拦截截获的字节，`task_id`+`request_sha256` 拦截重复的意图。

### 7.4 生命周期

`queued`（任务行刚建立，仅存在于派发调用内部）→ `dispatched` →
`succeeded` | `failed`，或在任意读取任务时发现 `now_ms ≥ expires_at_ms` 而
惰性翻为 `timed_out`；`delivery_failed` 是这条主线旁的可重试失败态。过期翻态
发生在读取时——没有后台清扫器，状态从存储的时间戳推导，而不是靠定时器。

`GET /api/v1/pap/tasks/{task_id}` 返回：

```json
{"ok": true, "idempotent": false,
 "task": {"task_id":"…","status":"dispatched","source_product":"bot-studio",
          "source_agent_id":"bot-1","target_capability":"mac-node.llm.inference",
          "target_agent_id":"mac-node-1","attempts":1,
          "request_sha256":"…","issued_at_ms":0,"expires_at_ms":0,
          "dispatched_at_ms":0,"completed_at_ms":null,
          "result":null,"error":null}}
```

视图绝不包含信封或载荷字节；载荷只去了需要它的那个 agent，而不是任务表的每个
读者。

## 8. 回调

目标 agent 用第二个签名信封上报一次裁决：

- `target_capability` 必须恰为 `pap.callback`（否则
  `callback_capability_invalid`）；
- `task_id` 必须指向已存在的任务（`404 task_not_found`）；
- `source_product` 必须等于该任务目标 agent 的注册产品
  （`401 source_product_mismatch`）；
- 签名必须对**该 agent 的**注册公钥验过（`401 signature_invalid`）；
- `payload` 为 `{"status": "succeeded"|"failed", "result"?: object,
  "error"?: {"code": "1..64 字符", "detail"?: "≤1024 字符"}}`；未知键拒绝；
  `failed` 裁决必须携带 `error`。

完成是一次性的。载荷相同（规范化 SHA-256 相同）的重复裁决返回存量任务并带
`"idempotent": true, "duplicate": true`；完成之后的**不同**裁决是
`409 task_state_conflict`。过期之后到达的裁决让任务保持 `timed_out`，并回答
`409 task_expired`。

## 9. 错误参考

每条具名规则一个拒绝码；HTTP 状态给出类别。

| 状态 | 代码 |
|------|------|
| 400 | 信封形状/语法/载荷：`envelope_not_object`、`envelope_field_missing`、`envelope_field_unknown`、`pap_version_unsupported`、`task_id_invalid`、`source_product_unknown`、`target_capability_invalid`、`target_capability_reserved`、`payload_not_object`、`payload_value_invalid`、`payload_float_refused`、`payload_key_invalid`、`payload_too_deep`、`payload_too_large`、`envelope_field_invalid`、`envelope_lifetime_invalid`、`envelope_issued_in_future`、`nonce_invalid`、`signature_invalid`¹、`public_key_invalid`、`callback_payload_invalid`、`callback_status_invalid`、`callback_capability_invalid`、`register_not_object`、`register_field_unknown`、`register_field_missing`、`agent_id_invalid`、`capabilities_invalid`、`capability_invalid`、`endpoint_invalid` |
| 401/403 | `signature_invalid`（有注册公钥但无一验过）、`source_not_registered`（该产品没有任何 agent）、`source_product_mismatch`（回调）、缺失管理员凭证 |
| 404 | `unknown_capability`、`task_not_found` |
| 409 | `envelope_expired`、`replayed_nonce`、`task_id_conflict`、`task_state_conflict`、`task_expired`、`task_attempts_exhausted`、`agent_identity_conflict`、`task_agent_unknown` |
| 413 | `body_too_large`（JSON 请求体 > 1 MiB） |
| 503 | `no_healthy_agent`、`pap_crypto_unavailable`（验证主机缺 crypto wheel） |

¹ 签名**编码/长度**畸形是 400；编码合法但验不过是 401。

## 10. 安全考量

- **签名证明了什么**：签名时刻持有某个已注册 agent 的私钥。仅此而已。TLS 保护
  线路；PAP 防的是产品之间被攻陷或撒谎的中继。
- **重放窗口**：信封在 `expires_at` 之后（自我签发起 ≤ 15 分钟）失效；截获的
  信封按原字节重放只是一个幂等空操作。持钥方用新 nonce 重签，按定义就是一条
  新指令。
- **无保密性**：中枢看到明文载荷；机密请放引用（id、密封块），不要放进 PAP
  载荷。
- **端点纪律**：只向已注册的 `https` 端点投递（http 仅限回环/私有网络），不跟随
  重定向，URL 不带凭证。注册受管理员闸保护；能注册端点的人已经拿到了管理员
  凭证。
- **最少数据**：任务视图与可复现哈希让运维在不读载荷内容的前提下审计路由；错误
  detail 点名规则，不回显取值。

## 11. 版本化

`pap_version` 精确匹配（`"1.0"`）。不兼容变更以 `"1.x"` 发布新文档修订，并配
接收方闸门；新增能力属于 `payload`，不属于新信封字段——九键集合按设计封闭
（§3）。保留能力 `pap.callback` 让结果上报永远不落进派发命名空间。

## 12. 参考实现索引

| 主题 | 源码 |
|------|------|
| 信封、规范化 JSON、签名 | `gateway/app/pap/envelope.py` |
| 注册表、路由、重放台账、回调 | `gateway/app/pap/scheduler.py` |
| 路由与错误处理器 | `gateway/app/main.py`（`/api/v1/pap/…`） |
| 表（`pap_agents`、`pap_tasks`、`pap_replays`） | `gateway/app/database.py`（schema v7） |
| 一致性测试 | `gateway/tests/test_pap.py` |
| 自检项（含 §4.1 向量） | `gateway/app/pap/__init__.py` |
