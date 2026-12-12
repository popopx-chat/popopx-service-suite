# EXAMPLES AND REJECT CODES — connectors, MCP, gift card / booking / quote

- 适用版本：`main` @ `ff79fc09` + 本分支（2026-12-12）。
- 本文三类内容：① 可直接复制的端到端示例（`workflow_webhook`、CardDAV、CalDAV、
  MCP 匿名买家）；② 礼品卡 / 预约 / 报价的拒绝码速查；③ 按症状排查的故障表。
- 示例中的 `BASE`、`TOKEN`、secret 全部是占位符；`TOKEN` 是操作员的
  `X-Admin-Token`，不要放进脚本历史或 URL。

## 0. 前置开关

四个连接器默认关闭（`.env.example`），关闭时路由 404：

```bash
POPOPX_PLUGIN_WORKFLOW_WEBHOOK=1
POPOPX_PLUGIN_CARDDAV_CONNECTOR=1
POPOPX_PLUGIN_CALDAV_CONNECTOR=1
```

改 env → 重启。MCP 与 store/quote 属于店铺面，不需要插件开关，但店铺必须已建
profile 且 `status=open`（见 `docs/FEDERATED_STORE_COMMERCE.md`）。

---

## 1. `workflow_webhook`：出站（gateway → Node-RED / Activepieces）

### 1.1 建订阅（secret 只显示一次）

```bash
BASE=https://gateway.example.com
TOKEN=...   # 操作员 token

curl -sS -X POST "$BASE/api/v1/plugins/workflow/subscriptions" \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"label":"node-red","url":"https://flows.example.com/ppx/workflow",
       "scopes":["message.received","card.callback","approval.pending","approval.decided"]}'
# 201 → {"ok":true,"subscription":{...},"secret":"<一次性签名密钥>","notice":"..."}
```

- 订阅作用域是闭集：`message.received`、`card.callback`、`approval.pending`、
  `approval.decided`、`workflow.test`。默认前四个。
- 目标 URL 必须是 https；metadata 地址永远拒绝；私有/loopback 需要
  `"allow_private":true`。
- 轮换密钥：`PATCH …/subscriptions/{id}` body `{"rotate_secret":true}`（同样只显示
  一次）；停用：`DELETE …/subscriptions/{id}`。
- 自测投递：`POST …/subscriptions/{id}/test`（发一个 `workflow.test` 事件）。
- 失败退避：2^n 秒封顶，8 次后熔断 15 分钟；成功后闭合。列表
  `GET …/deliveries` 只有元数据。

### 1.2 线上实际发送的字节

Headers：

```text
X-PPX-Timestamp: 1765500000
X-PPX-Signature: sha256=<hex>
X-PPX-Event: workflow
X-PPX-Delivery: wfs_...
Content-Type: application/json
User-Agent: POPOPX-Workflow/1.0
```

签名原文是 **`<timestamp> + "." + <原始 body 字节>`**，HMAC-SHA256，hex。
Receiver 必须：校验时间差 ≤ 300 s；用**原始字节**重算；用常量时间比较。
Body（紧凑 JSON，键序固定）：

```json
{"id":"evt_...","type":"message.received","service_id":"svc-...",
 "created_at_ms":1765500000000,"data":{"contact_id":7,"event_key":"...","..." : "..."}}
```

`id` 对同一订阅是幂等的：重投不会变成两条事件。

### 1.3 Node-RED 示例

Node-RED 的 HTTP In 节点默认把 JSON 解析成对象，**解析后的对象不再是签名覆盖的
字节**。要严格等价，先在 `settings.js` 的 `httpNodeMiddleware` 里保留原始字节
（该中间件必须运行在 body parser 之前；若你的版本运行在之后，下面的验证会以
500 失败关闭，而不是误收）：

```javascript
// settings.js
httpNodeMiddleware: function (req, res, next) {
    if (req.readableEnded || req.complete) { return next(); } // 取不到原始字节：让验证端拒绝
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
        req.rawBody = Buffer.concat(chunks);
        try {
            req.body = req.rawBody.length ? JSON.parse(req.rawBody.toString('utf8')) : {};
            req._body = true; // 流已被消费，阻止后面的 body-parser 再读
        } catch (e) { /* 交给路由报错；rawBody 仍在 */ }
        next();
    });
}
```

HTTP In 节点（`POST /ppx/workflow`）→ Function 节点：

```javascript
const crypto = require('crypto');
const raw = msg.req.rawBody;
const ts = String(msg.req.get('x-ppx-timestamp') || '');
const presented = String(msg.req.get('x-ppx-signature') || '').replace(/^sha256=/, '');
const secret = env.get('PPX_WORKFLOW_SECRET');

function refuse(status, error) {
    msg.statusCode = status;
    msg.headers = { 'content-type': 'application/json' };
    msg.payload = { ok: false, error: error };
    node.send([null, msg]);
    node.status({ fill: 'red', shape: 'ring', text: error });
}

if (!raw || !secret) { return refuse(500, 'raw_body_or_secret_missing'); }
if (!/^\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) {
    return refuse(401, 'timestamp_out_of_window');
}
const expected = crypto.createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(ts + '.'), raw])).digest('hex');
const a = Buffer.from(presented, 'hex');
const b = Buffer.from(expected, 'hex');
if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return refuse(401, 'signature_mismatch');
}
// 通过：msg.payload 已是解析后的对象；按 msg.payload.type / data 路由
node.status({ fill: 'green', shape: 'dot', text: msg.payload.type });
return msg;
```

Function 节点两个输出：`[0]` 正常事件，`[1]` 拒绝响应（接 HTTP Response 节点）。
用 `POST /subscriptions/{id}/test` 做端到端验证；日志里应看到一次 2xx。

> 不要退化成正则或 `JSON.stringify(JSON.parse(body))` 再验签：前者不覆盖字节，
> 后者只在重序列化逐字节相同时成立。抓不到原始字节就换一个能抓的接法（上面的
> 中间件、或一个独立验证代理），而不是放宽校验。

### 1.4 Activepieces 示例

Activepieces 的 Webhook trigger 交给你的是**已解析对象**。严格做法是自定义
piece（能读原始 body）或前置一个验证代理；下面的 Code step 版本对**本发送端**
的紧凑、插入序、无浮点 JSON 重序列化后验签——它认证的是解析后的语义值，
不是原始字节。两者在本发送端的输出上一致，但这是一个必须写明的假设：

```typescript
// Activepieces Code step (Node)
import { createHmac, timingSafeEqual } from 'crypto';

const secret = process.env.PPX_WORKFLOW_SECRET!;
const body = inputs.body;                       // trigger 的解析对象
const headers = inputs.headers;                 // 小写键
const ts = String(headers['x-ppx-timestamp'] || '');
const sig = String(headers['x-ppx-signature'] || '').replace(/^sha256=/, '');

if (!/^\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) {
  throw new Error('timestamp_out_of_window');
}
const raw = Buffer.from(JSON.stringify(body), 'utf8');   // 见上方假设
const expected = createHmac('sha256', secret)
  .update(Buffer.concat([Buffer.from(ts + '.'), raw])).digest('hex');
const a = Buffer.from(sig, 'hex');
const b = Buffer.from(expected, 'hex');
if (a.length !== b.length || !timingSafeEqual(a, b)) throw new Error('signature_mismatch');

return { type: body.type, eventId: body.id, data: body.data };
```

若你的合规要求是"只认证原始字节"，请把 Code step 换成自定义 piece（在 trigger
里保留 raw body）或在前置代理完成验签后再转发。

---

## 2. `workflow_webhook`：入站（Node-RED / Activepieces → gateway）

### 2.1 令牌（scope 闭集，只显示一次）

```bash
curl -sS -X POST "$BASE/api/v1/plugins/workflow/tokens" \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"label":"node-red-approvals","scopes":["message.send","approval.request"],
       "expires_in_seconds":2592000}'
# 201 → {"token":"<一次性>","record":{...},"notice":"Send it as X-PPX-Workflow-Token ..."}
```

`expires_in_seconds` 取 `0`（永不过期）或 60..31536000。吊销：
`DELETE …/tokens/{token_id}`。

### 2.2 发一条文本（可离线）

```bash
curl -sS -X POST "$BASE/api/v1/workflows/trigger" \
  -H "X-PPX-Workflow-Token: <token>" -H 'Content-Type: application/json' \
  -d '{"contact_id":7,"kind":"text","text":"订单 #1024 已发货","request_id":"flow-1024-ship"}'
```

- 节点在线且 frame 被接受：`200`，`delivery_mode:"popopx_node"`，
  `status:"delivered"`。
- 节点离线：`202`，`status:"queued_local"`、`delivery_mode:"standalone_gateway"`、
  `queued:true`——写本地 outbox，连上后投递。只有"既没发也没排队"才是 `502`。
- `request_id`（1–128 字符 `A-Za-z0-9._:-`）是幂等键：同 token + 同 id 重试返回
  缓存响应并带 `idempotent_replay:true`。

### 2.3 发一次需要人工确认的动作

```bash
curl -sS -X POST "$BASE/api/v1/workflows/trigger" \
  -H "X-PPX-Workflow-Token: <token>" -H 'Content-Type: application/json' \
  -d '{"contact_id":7,"kind":"approval",
       "approval":{"title":"退款 ¥128","summary":"订单 #1024 全额退款",
                   "expires_in_seconds":3600,
                   "action":{"method":"POST","url":"https://erp.example.com/refund",
                             "body":{"order":"1024"}}}}'
```

- 只要带 `action`（无论在顶层还是 `approval.action`），一律转成安全卡片，**不论
  `kind` 写什么**；网关永远不执行该 action。批准后它只把决定作为
  `approval.decided` 事件发给订阅者，由 mcp/流程侧继续。
- TTL 60..604800 秒；`summary` 必填；`action` ≤16 KiB。
- 响应：`202 pending_approval`（离线）或 `200 pending_approval`（已送达卡片）。

---

## 3. CardDAV（通讯录，只读、按关键词）

```bash
# 配置（password 由 vault 密封；响应只回 password_set）
curl -sS -X PUT "$BASE/api/v1/plugins/carddav/config" \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"url":"https://dav.example.com/addressbooks/alice/",
       "username":"alice","password":"app-password",
       "field_allowlist":["FN","ORG","TITLE","TEL","EMAIL","CATEGORIES"]}'

curl -sS -X POST "$BASE/api/v1/plugins/carddav/probe" -H "X-Admin-Token: $TOKEN"
# → {"ok":true,"status":207,"dav":true,"latency_ms":...}

curl -sS -X POST "$BASE/api/v1/plugins/carddav/query" \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"term":"张三","limit":5}'
# → {"ok":true,"results":[...],"returned":N,"scanned":M,"cap":5,"charged":1}
```

- `term` 必填（≤80 字符）；**从不列整本通讯录**，最多 5 条。
- 允许字段闭集：`FN,N,NICKNAME,ORG,TITLE,ROLE,TEL,EMAIL,URL,IMPP,CATEGORIES`；
  `NOTE,ADR,BDAY,ANNIVERSARY,PHOTO,...` 在解析时被剥离，home/private 类型的
  电话/邮箱不因字段名被允许而泄露。
- 每次查询计一次 `carddav_query`；失败自动退款。审计：`GET …/carddav/audit`。

## 4. CalDAV（日历，只回忙闲）

```bash
curl -sS -X PUT "$BASE/api/v1/plugins/caldav/config" \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"url":"https://dav.example.com/calendars/alice/","username":"alice",
       "password":"app-password"}'

curl -sS -X POST "$BASE/api/v1/plugins/caldav/freebusy" \
  -H "X-Admin-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"start":"2026-12-20","end":"2026-12-27","slot_minutes":30}'
# → {"ok":true,"plugin":"caldav_connector","start":"...Z","end":"...Z",
#    "busy":[{"start":"...Z","end":"...Z","label":"忙碌"}, ...],
#    "free":[{"start":"...Z","end":"...Z","label":"可预约"}, ...],
#    "busy_count":N,"free_count":N,"truncated":false,
#    "events_kept":N,"events_skipped":{"...":N},"charged":1}
```

- 窗口 ≤31 天；`slot_minutes` 15..240（默认 30）。
- `SUMMARY,DESCRIPTION,LOCATION,ATTENDEE,ORGANIZER` 等在解析时丢弃；响应只有
  `busy` 区间与 `free` 可预约槽（各带 `label`），外加计数与 `truncated`。
- 每次查询计一次 `caldav_query`；失败退款。审计：`GET …/caldav/audit`。

---

## 5. MCP：5 个匿名买家工具的最小可运行客户端

端点 `POST /api/v1/store/mcp`，JSON-RPC 2.0，无需 token。工具：
`store.catalog.list`、`store.quote.create`、`store.order.create`、
`store.order.get`、`store.order.delivery`。协议细节与错误分层见
[`docs/MCP_DEVELOPER_GUIDE.md`](MCP_DEVELOPER_GUIDE.md)。

协议错误在顶层 `error`（HTTP 仍是 200）；**工具拒绝**是
`result.isError:true` + `content[0].text` 里的 `{"error":code,"detail":...}`。
客户端必须按 `isError` 分支，而不是看 HTTP 状态码。

以下脚本只用标准库（Python 3.9+），保存为 `mcp_buyer.py`；它假设店铺已 open、
目录里有 `copy-1` 这个 SKU、且订单已由商户侧完成支付/履约（第 4 步不是 MCP
工具）：

```python
#!/usr/bin/env python3
"""Minimal anonymous-buyer MCP client for a POPOPX self-hosted store."""
import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
SKU = sys.argv[2] if len(sys.argv) > 2 else "copy-1"
UID = sys.argv[3] if len(sys.argv) > 3 else "agent-alpha-0001"

_id = 0

def rpc(method, params=None):
    global _id
    _id += 1
    payload = {"jsonrpc": "2.0", "id": _id, "method": method}
    if params is not None:
        payload["params"] = params
    request = urllib.request.Request(
        BASE.rstrip("/") + "/api/v1/store/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        body = json.loads(response.read().decode("utf-8"))
    if "error" in body:
        raise RuntimeError("protocol error %s: %s" % (body["error"].get("code"), body["error"].get("message")))
    return body["result"]

def tool(name, arguments=None):
    result = rpc("tools/call", {"name": name, "arguments": arguments or {}})
    if result.get("isError"):
        detail = json.loads(result["content"][0]["text"])
        raise RuntimeError("tool %s refused: %s (%s)" % (name, detail.get("error"), detail.get("detail")))
    text = result.get("content", [{}])[0].get("text", "{}")
    return json.loads(text)

print("server:", rpc("initialize"))
print("tools:", [t["name"] for t in rpc("tools/list")["tools"]])

catalog = tool("store.catalog.list")
print("store:", catalog["store"]["name"], "products:", [p["sku"] for p in catalog["products"]])

quote = tool("store.quote.create", {"sku": SKU, "quantity": 1, "pairwise_uid": UID})
print("quote:", quote["quote_id"], "expires_at_ms:", quote["expires_at_ms"])
# 严格客户端在此用 quote["public_key"]（Ed25519）验证 signature_b64 over
# base64 解码后的 payload_b64 原始字节；不要重新序列化。

order = tool("store.order.create", {
    "payload_b64": quote["payload_b64"],
    "signature_b64": quote["signature_b64"],
    "approval_token": quote["approval_token"],
})
order_id = order["order"]["order_id"]
print("order:", order_id, "created:", order["created"], "status:", order["order"]["status"])

# 商户侧支付/履约后：
print("get:", tool("store.order.get", {"order_id": order_id, "pairwise_uid": UID})["status"])
delivery = tool("store.order.delivery", {"order_id": order_id, "pairwise_uid": UID})
print("delivery sha256:", delivery["delivery_sha256"])

# 第二次领取会得到 already_delivered（isError），这是预期行为。
```

- 支付回调/管理员支付不是 MCP 工具：商户用
  `POST /api/v1/store/admin/orders/{order_id}/pay`（admin token）记录结算。
- 交付只可领取一次；`sha256(canonical_json(delivery)) == delivery_sha256` 可自证。
- 每个 `tools/call` 写一行 `store_mcp_audit(tool, pairwise_uid, ok, error_code, created_at_ms)`，
  不记录参数、SKU、价格或载荷。

---

## 6. 拒绝码速查（礼品卡 / 预约 / 报价）

所有错误体形状一致：`{"ok":false,"error":"<code>","detail":"..."}`；MCP 侧把同一
`{error,detail}` 放进 `result.content[0].text` 并置 `isError:true`。

### 6.1 礼品卡（store 面：claim / get / pay-gift-card）

| code | HTTP | 含义 / 处理 |
|---|---|---|
| `invalid_claim_secret` | 400 | claim secret 形状不对（长度/字符集）；检查扫码内容 |
| `claim_secret_invalid` | 409 | secret 与卡不匹配；不要重试，换卡/换码 |
| `gift_card_unknown` | 404 | 卡号不存在；核对卡 id |
| `gift_card_signature_invalid` | 409 | 卡签名不验；卡被改写或跨店伪造 |
| `gift_card_not_claimable` | 409 | 卡状态不可领取（未激活/已领/已退） |
| `gift_card_expired` | 409 | 过期；不可恢复 |
| `gift_card_store_mismatch` | 409 | 卡不属于本店；到发卡店使用 |
| `gift_card_not_holder` | 403 | 调用者不是持卡人（pairwise_uid 不符） |
| `gift_card_revoked` | 409 | 已撤销 |
| `gift_card_depleted` | 409 | 余额为 0 |
| `gift_card_not_claimed` | 409 | 尚未领取，先 claim |
| `gift_card_insufficient` | 409 | 余额不足以支付；可换支付方式 |
| `gift_card_order_reused` | 409 | 该卡已支付过此订单（幂等保护） |
| `gift_card_redeem_required` | 409 | 该卡需先兑换（redeem）才能用于本单 |
| `gift_card_amount_mismatch` | 409 | 支付金额与报价/订单不一致 |
| `gift_card_balance_overflow` | 409 | 充值后余额超上限 |
| `gift_card_balance_outstanding` | 409 | 仍有未结余额（如退款前） |
| `no_gift_card_balance` | 409 | 订单没有可用礼品卡余额 |
| `invalid_amount` | 400 | 金额不是正整数（分） |

### 6.2 预约（store 面：slots / orders / check-in / reschedule）

| code | HTTP | 含义 / 处理 |
|---|---|---|
| `invalid_schedule` | 400 | 周窗口/时长/缓冲/容量形状错误（HH:MM、5–1440 分等） |
| `product_not_found` | 404 | SKU 不存在 |
| `not_a_booking_product` | 409 | 商品不是 `booking` 类型；换接口 |
| `schedule_missing` | 409 | 商品没有排期；先 PUT schedule |
| `invalid_slot` | 400 | 起点不在排期上 |
| `slot_unavailable` | 409 | 被占/超容量；让用户换时段 |
| `hold_expired` | 409 | 占位超时；重新选时段下单 |
| `invalid_checkin_token` | 400 | 签到 token 形状错 |
| `checkin_token_unknown` | 404 | token 不存在 |
| `checkin_token_consumed` | 409 | 已签到；幂等视为成功 |
| `checkin_token_expired` | 409 | 签到窗口已过 |
| `invalid_pairwise_uid` | 400 | uid 形状错（8–128 `[A-Za-z0-9_-]`） |
| `not_a_booking_order` | 409 | 订单不是预约单 |
| `slot_missing` | 409 | 订单没有已确认时段 |
| `slot_unchanged` | 409 | 改约到同一时段；无需操作 |

### 6.3 报价 / 下单（store 面：quote → order）

| code | HTTP | 含义 / 处理 |
|---|---|---|
| `store_not_configured` | 404 | 店铺没有 profile；先建店 |
| `store_not_open` | 409 | 店铺 `draft|closed`；不能下单 |
| `product_not_found` | 404 | SKU 不存在或已归档 |
| `invalid_quantity` | 400 | 数量不是 1..100 的整数 |
| `slot_required` | 400 | 预约类 SKU 必须带时段 |
| `invalid_slot` | 400 | 时段不在排期 |
| `insufficient_stock` | 409 | 库存不足；不要重试同量 |
| `payment_method_unsupported` | 400 | 店铺未开通该支付方式 |
| `invalid_amount` | 400 | 金额与商品/数量不符 |
| `invalid_quote_envelope` | 400 | 报价信封形状错（不是本店的签名信封） |
| `invalid_signature` | 400 | 报价/回调签名不验；**不要**继续下单 |
| `invalid_quote_payload` | 400 | payload 不是 JSON 或 schema 不符 |
| `approval_required` | 400 | 缺 `approval_token`；回 quote 响应取 |
| `quote_not_found` | 404 | quote_id 不存在（可能属于另一店） |
| `quote_expired` | 409 | 报价过期；重新 quote（价格可能已变） |
| `quote_payload_mismatch` | 400 | 下单 payload 与签名内容不一致；拒绝 |
| `quote_consumed` | 409 | 报价已兑换；`created:false` 时会返回同一订单 |
| `invalid_approval` | 400 | approval_token 与报价不匹配 |

### 6.4 MCP 额外 code

| code | HTTP* | 含义 |
|---|---|---|
| `tool_unknown` | 200* | `tools/call` 的 `name` 不是 5 个工具之一 |
| `delivery_not_ready` | 200* | 尚未履约；稍后再领 |
| `already_delivered` | 200* | 已领取；一次性语义 |
| `order_not_found` | 200* | 订单不存在或不属于该 pairwise_uid |
| `invalid_pairwise_uid` | 200* | uid 形状错 |

\* MCP 的工具拒绝一律 `HTTP 200` + `result.isError:true`；上表 HTTP 列是 REST
 同码的状态，不要拿它判断 MCP 结果。

### 6.5 Business 面（客户自助：预约 / 报价 / 工作流）

| code | HTTP | 含义 / 处理 |
|---|---|---|
| `invalid_slot_window` | 400 | 发布时段窗口非法 |
| `invalid_capacity` | 400 | 容量不是 1..100 |
| `invalid_slots` / `too_many_slots` | 400 | 时段列表为空 / 超过 200 |
| `slot_not_found` | 404 | 时段不存在 |
| `slot_not_available` | 403 | 时段属于另一商户 |
| `slot_full` | 409 | 时段已满 |
| `item_not_available` | 400/409 | 商品不可售（创建时 400，确认时 409） |
| `workflow_not_yours` | 403 | 工作流不属于当前会话 |
| `workflow_not_reschedulable` | 409 | 状态不允许改约 |
| `workflow_not_cancellable` | 409 | 状态不允许取消 |
| `workflow_not_decidable` | 409 | 当前状态不可裁决 |
| `workflow_already_decided` | 409 | 已裁决；幂等视为成功 |
| `workflow_expired` | 409 | 审批过期 |
| `invalid_expiry` | 400 | `expires_at_ms` 不在未来 |
| `connection_revoked` | 403 | 客户已断开连接（disconnect 后） |
| `insufficient_consent` | 403 | 缺少该 scope 的授权 |

---

## 7. 按症状排查

| 症状 | 最可能原因 | 动作 |
|---|---|---|
| 订阅创建 400 `url_scheme` / `ssrf_blocked` | 目标是 http、metadata 或私有地址 | 用 https 公网；本机接收器显式 `allow_private:true`（仍拒 metadata/链路本地） |
| 投递一直 `http_401` | receiver 验签用了**解析后**的 body 或算错原文 | 用原始字节 + `timestamp + "." + body`；核对 secret 是否轮换过 |
| 投递 `http_5xx` 后停止 | 8 次失败熔断 15 分钟 | 修好 receiver，等熔断闭合或用 test 路由验证 |
| trigger 401 `token_unknown|token_revoked|token_expired` | 令牌错/吊销/过期 | 重新 mint；注意 token 只在创建时显示一次 |
| trigger 403 `scope_forbidden` | token 没有对应 scope | mint 时加 `message.send` / `approval.request` |
| trigger 404 `disabled` / 402 `credit_fused` / 503 `node_unreachable` | 插件关闭 / 余额用尽 / 节点不可达（`reason` 字段区分） | 启用插件、充值或恢复节点；503 `plugin_unavailable` 是部署故障 |
| trigger 502 | 既没送达也没排队 | 看 `outbox`/节点状态；这是唯一真失败 |
| trigger 重试产生重复消息 | 没带 `request_id` | 带稳定 `request_id`，同 token+id 幂等 |
| CardDAV 409 `not_configured` | 没 PUT config | 先配置 + probe |
| CardDAV 结果为空但服务器有联系人 | term 不在白名单字段里 / home 类型被剥离 | 换关键词；不要指望 NOTE/ADR |
| CalDAV 400 `window_too_large` | 窗口 >31 天 | 拆窗 |
| quote 400 `invalid_signature` | 报价被改写/不是本店签发 | 重新 quote；核对 `public_key` 与店铺 identity |
| order 409 `quote_expired` | 报价 TTL 到了 | 重新 quote，接受价格可能变化 |
| MCP 返回 HTTP 200 但流程失败 | 没有检查 `result.isError` | 按 `isError` 分支，读 `content[0].text` |
| MCP `already_delivered` | 交付已领取 | 一次性设计；不要重试 |
| 店铺下单 409 `store_not_open` | 店铺没开 | `PUT /api/v1/store/admin/profile` 带 `{"status":"open"}`（admin） |
