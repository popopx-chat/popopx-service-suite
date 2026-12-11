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
管理员对中枢的动作，不是八卦协议），也不是通用工作队列：默认投递是对目标 agent
的一条出站 HTTP POST；拉取通道（§7.5）只为目标 agent 停放任务，别人领不走。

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

路由位于 `/api/v1/pap/` 之下，接受网关管理员凭证（`X-Admin-Token`）；agent
路由另接受带 scope 的 `pxag_` 凭据（§6.3），且只在这些路由上。两者都没有即
401。请求与响应均为 JSON。

| 方法 | 路径 | 用途 | 凭证 |
|------|------|------|------|
| POST | `/api/v1/pap/register` | 注册一个 agent 或为其打心跳 | 管理员；`pap:register` 仅限自刷新 |
| GET  | `/api/v1/pap/agents` | 能力视图：agent、健康、熔断、路由 | 管理员 |
| POST | `/api/v1/pap/dispatch` | 接受一个签名信封并投递 | 管理员；`pap:dispatch` |
| GET  | `/api/v1/pap/tasks/{task_id}` | 单个任务的状态（读取可能翻为 `timed_out`） | 管理员；`pap:status` |
| POST | `/api/v1/pap/callback` | 记录目标 agent 的签名裁决 | 管理员；`pap:callback` |
| POST | `/api/v1/pap/heartbeat` | 为已存在的 agent 打一次裸心跳 | 管理员；`pap:heartbeat` |
| POST | `/api/v1/pap/lease` | 拉取通道：按租约领走一个停放任务 | 管理员；`pap:lease` |
| POST | `/api/v1/pap/tasks/{task_id}/ack` | 拉取通道：上报该租约任务的裁决 | 管理员；`pap:lease` |
| GET  | `/api/v1/pap/agent-credentials` | 列示凭据（仅前缀） | 仅 root |
| POST | `/api/v1/pap/agent-credentials` | 铸发一条凭据（明文只出现一次） | 仅 root |
| POST | `/api/v1/pap/agent-credentials/{credential_id}/revoke` | 撤销 | 仅 root |
| GET  | `/api/v1/pap/agent-credentials/audit` | 凭据审计 | 仅 root |

错误共用一个形状：`{"ok": false, "error": "<code>", "detail": "<text>"}`，
`detail` 只点名字段或规则——绝不回显载荷取值。

### 6.1 注册

上表前五个字段必填，多余字段按 `register_field_unknown` 拒绝：

| 字段           | 约束 |
|----------------|------|
| `agent_id`     | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `product`      | 见 §2 |
| `public_key`   | base64url 32 字节 Ed25519 点（有 crypto wheel 时还会校验其可解析） |
| `capabilities` | 1–32 个能力名的数组（重复项合并） |
| `endpoint`     | 见下，≤ 512 字符 |
| `transport`    | 可选；`"push"`（默认）或 `"pull"`（§7.5） |
| `org_id`       | 可选；必须是 active 组织（`org_unknown`/`org_suspended`） |
| `display_name` | 可选；≤ 128 字符 |

成功返回：`{"ok": true, "agent": {…}, "heartbeat_at_ms": <now>}`。

对已存在的 `agent_id` 再次注册**即心跳**：能力与端点被替换、失败计数清零，而
`agent_id`/`product`/`public_key` 不可变——在已有 id 下改产品或改钥返回
`409 agent_identity_conflict`；轮换请注册新 id。用 `pxag_` 凭据认证的调用者
只能刷新**自己**的记录（否则 `agent_credential_mismatch`），不能新建 agent，
也不能扩大自己的能力清单。被禁用的 agent（`status: "disabled"`）心跳与领租约
都回答 `409 agent_disabled`。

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

### 6.3 Agent 凭据（`pxag_`）

凭据由根令牌为一个已注册的 `agent_id` 铸发，scope 必须是封闭词表的非空显式
子集：

| scope | 路由类别 |
|-------|----------|
| `pap:register` | `POST /register`（仅自身事实） |
| `pap:heartbeat` | `POST /heartbeat` |
| `pap:dispatch` | `POST /dispatch` |
| `pap:callback` | `POST /callback` |
| `pap:status` | `GET /tasks/{task_id}` |
| `pap:lease` | `POST /lease` 与 `POST /tasks/{task_id}/ack` |

规则：

- 只存 SHA-256 哈希与 8 字符展示前缀；明文令牌只在铸发响应里出现一次。
- 每条路由只认自己的 scope，任一 scope 不隐含另一个；`pxag_` 凭据永远到不了
  `/api/v1/admin/*` 与凭据管理路由。
- 未知、已撤销或 scope 不足的出示是具名 401/403（`unauthorized` 带 `detail`，
  或 `insufficient_scope`）并落一条不含令牌材料的审计行。`last_used_ms` 最多
  每分钟刷新一次。
- 撤销立即生效且幂等。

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

`queued`（任务行刚建立：push agent 在派发调用内部瞬时经过，pull agent 在此
停放）→ `dispatched` 或 `leased` → `succeeded` | `failed`，或在任意读取任务时
发现 `now_ms ≥ expires_at_ms` 而惰性翻为 `timed_out`；`delivery_failed` 是这条
主线旁的可重试失败态，被回收的拉取租约则把任务送回 `queued`。过期翻态发生在
读取时——没有后台清扫器，状态从存储的时间戳推导，而不是靠定时器。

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

### 7.5 拉取通道

注册为 `transport: "pull"` 的 agent **永不**被拨号：派发只把任务以 `queued`
记下、`target_agent_id` 指向它，不做任何出站调用。agent 通过两条路由取活：

- `POST /api/v1/pap/lease`（body 为 `{}` 或 `{"agent_id": …}`）返回一个任务——
  路由到该 agent 已声明能力的最老停放任务——形如
  `{"ok": true, "lease": {"lease_id": "pls_…", "task_id", "capability",
  "envelope": {…}, "expires_at_ms"}}`；没有可领任务时为 `{"ok": true,
  "lease": null}`。一次调用只发一个任务，所以并发的 N 个 agent 不会看到同一个
  任务。租约在 `min(now + 60000, task.expires_at_ms)` 到期；领取本身是活着的
  证据，会清零该 agent 的连续失败计数。
- `POST /api/v1/pap/tasks/{task_id}/ack`（body 为 `{lease_id, status, result?,
  error?}`）上报裁决。`status` 为 `"succeeded"` 或 `"failed"`；`failed` 必须
  带 `error`。租约 id 就是占有证明：缺 id 是 `ack_lease_required`，拿别人的
  租约是 `403 lease_foreign`，陈旧 id 是 `409 lease_superseded`，租约或任务
  过期后的回执是 `409 lease_expired`/`409 task_expired`，且任务只会停在
  `timed_out`，绝不会 `succeeded`。

回执由 `pxag_` 凭据加租约 id 认证，而不是第二个 Ed25519 信封：签名信封仍是
意图单元，租约把裁决绑定到中枢唯一交付过该任务的 agent。存下的裁决与结果视图
和回调路径（§8）同一形状，消费方不必按通道分支。

过期是惰性回收：下一次领取或读取把超过 `expires_at_ms` 的租约标为 `expired`，
任务回 `queued` 且 `attempts + 1`，下一次领取换新租约 id。信封已过
`expires_at_ms` 的任务不再被领取，而是在那次读取时翻为 `timed_out`。与 push
路径一样，没有清扫器。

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
| 400 | 信封形状/语法/载荷：`envelope_not_object`、`envelope_field_missing`、`envelope_field_unknown`、`pap_version_unsupported`、`task_id_invalid`、`source_product_unknown`、`target_capability_invalid`、`target_capability_reserved`、`payload_not_object`、`payload_value_invalid`、`payload_float_refused`、`payload_key_invalid`、`payload_too_deep`、`payload_too_large`、`envelope_field_invalid`、`envelope_lifetime_invalid`、`envelope_issued_in_future`、`nonce_invalid`、`signature_invalid`¹、`public_key_invalid`、`callback_payload_invalid`、`callback_status_invalid`、`callback_capability_invalid`、`register_not_object`、`register_field_unknown`、`register_field_missing`、`agent_id_invalid`、`capabilities_invalid`、`capability_invalid`、`endpoint_invalid`、`transport_invalid`、`org_id_invalid`、`org_unknown`、`ack_not_object`、`ack_field_unknown`、`ack_lease_required` |
| 401/403 | `signature_invalid`（有注册公钥但无一验过）、`source_not_registered`（该产品没有任何 agent）、`source_product_mismatch`（回调）、`agent_credential_mismatch`（`pxag_` 调用者替别的 agent 行事）、`lease_foreign`（租约属于别的 agent）、缺失/不足凭证 |
| 404 | `unknown_capability`、`task_not_found`、`agent_not_found` |
| 409 | `envelope_expired`、`replayed_nonce`、`task_id_conflict`、`task_state_conflict`、`task_expired`、`task_attempts_exhausted`、`agent_identity_conflict`、`agent_disabled`、`org_suspended`、`task_agent_unknown`、`lease_invalid`、`lease_superseded`、`lease_expired` |
| 413 | `body_too_large`（JSON 请求体 > 1 MiB） |
| 500 | `lease_corrupt`（存下的信封已不是 JSON——坏行，不是客户端错误） |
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
- **端点纪律**：只向已注册的 `https` 端点投递（http 仅限回环/私有网络），URL
  不带凭证。每次投递都重新解析一次主机；任一答案是元数据 link-local 就整段拒绝，
  私有答案默认拒绝（除非运维设置 `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS=1`），然后
  按校验过的 IP 拨号、保留原主机名做 `Host`/SNI（没有第二次解析，也就没有
  rebinding）。3xx 是 `redirect_refused`，绝不跟随。失败以稳定代码
  （`ssrf_blocked`、`resolve_failed`、`redirect_refused`、`connect_error` 等）
  记进任务的 attempt 列表。注册受管理员闸保护；能注册端点的人已经拿到了管理员
  凭证——传输层检查防的是**已注册**端点谎报它今天解析到哪里。
- **凭据面**：一条 `pxag_` 令牌 = 一个 agent + 一份封闭 scope，静态只存哈希，
  一次写即可撤销；它永远到不了管理与凭据管理路由，每次失效出示都留审计而不留
  令牌材料。拉取回执由该凭据加租约 id 认证；签名信封仍是意图单元。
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
| 注册表、路由、重放台账、回调、租约 | `gateway/app/pap/scheduler.py` |
| 定址、免重定向的投递 | `gateway/app/pap/transport.py` |
| agent 凭据、scope、审计 | `gateway/security/agent_identity.py` |
| 路由与错误处理器 | `gateway/app/main.py`（`/api/v1/pap/…`） |
| 表（`pap_agents`、`pap_tasks`、`pap_replays`、`pap_leases`、`agent_credentials`、`agent_credential_audit`、`organizations`、`agent_grants`） | `gateway/app/database.py`（schema v8） |
| 一致性测试 | `gateway/tests/test_pap.py`、`test_pap_pull.py`、`test_pap_ssrf.py`、`test_agent_identity.py` |
| 自检项（含 §4.1 向量与凭据组） | `gateway/app/pap/__init__.py`、`gateway/security/agent_identity.py` |
