# Business suite guide — free onboarding, chat commerce and the sandbox

<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->

`gateway/business/` is the commercial layer of the service suite: a merchant opens a
store in a chat conversation without a website, the customer connects with a
per-merchant pairwise identity (never a phone number or email), and every commercial
object a client sees is a signed `popopx.business.card.v1` card. Physical goods,
local services, digital entitlements and AI compute are settled through four
different paths — the suite refuses to mix the digital ones with external checkouts.

## Quickstart — 30 seconds (out of the box)

No `.env`, no configuration file, no merchant account. Any one of these:

```bash
# 1. The browser wizard (nothing to type after this line)
./install.sh                                          # checkout → wizard at http://127.0.0.1:8787/setup
#    or, without a checkout:
curl -fsSL https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/main/install.sh | bash

# 2. Docker (the image carries the whole suite; secrets land on the named volume)
docker compose up -d
docker compose logs gateway | grep 'setup code'       # the wizard's one-time code, shown once

# 3. From a checkout, release-1.x zero-config bootstrap
POPOPX_ZERO_CONFIG=on ./scripts/quickstart.sh         # http://127.0.0.1:8080/

# 4. From anywhere, no checkout — production pins the script AND the tarball to
#    the same immutable commit/tag (README.md carries the current pin and its
#    SHA-256; do not execute the moving main branch)
PIN=<commit-or-tag>
curl -fsSL "https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/$PIN/scripts/quickstart.sh" -o /tmp/popopx-quickstart.sh
POPOPX_QUICKSTART_TARBALL="https://github.com/popopx-chat/popopx-service-suite/archive/$PIN.tar.gz" bash /tmp/popopx-quickstart.sh
```

Path 1 is the zero-terminal path: `install.sh` builds the venv, installs the wheels and
starts the gateway in **Setup Mode**. The wizard's three steps (setup code → access mode →
optional integrations) write the complete `.env` atomically (`0600`) and the same process
hot-switches into the full gateway — the admin token is generated and handed to the
browser once, and the wizard drops you into the console already signed in. Setup Mode is
also the default for any other unconfigured boot (`POPOPX_ZERO_CONFIG=auto`): until the
wizard finishes, every path except `/setup`, `/api/v1/setup/*` and the health probes
answers `503 setup_required`. The full lifecycle — the one-time code, the permanent
`403 setup_already_completed` lock, the three access modes — is in the root README's
"Browser setup wizard" section.

Path 4 (and path 3 with the explicit flag) is the release-1.x zero-config bootstrap
(`gateway/app/bootstrap.py`): it mints a 32-byte admin token, the vault master key, the
merchant signing seed and the SQLite database under `POPOPX_DATA_DIR` (`~/.popopx` by
default, directory `0700`, files `0600`), migrates the schema to v16 and prints the admin
token **once** in the terminal. Re-running reuses the same files and stays quiet. A
configured deployment (strong token + public base URL in `.env`) always boots exactly as
before, wizard feature or not.

Then open `http://127.0.0.1:8080/#business` (the wizard opens the console for you):

1. **Step 1** — name the store and pick one of eight industry templates.
2. **Step 2** — the template seeds a first catalog, welcome message, FAQ and (for
   appointment industries) bookable slots; edit anything.
3. **Step 3** — finish: the gateway registers the merchant as a self-hosted active
   Service Suite service, signs the identity card and returns the connect URI
   `popopx://service/<service_id>?fp=<fingerprint>&channel=<token>&gateway=<url-encoded-gateway>`
   plus an inline SVG QR. Scan it from POPOPX Chat, or press **sandbox** in the console to walk the
   whole flow without a second device.

Useful switches: `--port`, `--host 0.0.0.0` (LAN/iPhone), `--data-dir`;
`POPOPX_ZERO_CONFIG=off` requires explicit configuration, `POPOPX_ENV=production`
disables zero-config entirely (a production deployment must supply its token and
vault key itself). The business engine never writes or edits `.env`; the setup wizard's
apply step is the one writer, and it writes atomically with `0600`.

### 30 秒开箱即用（中文摘要）

不需要 `.env`，不需要手写任何配置。首选 `./install.sh`（或
`curl -fsSL …/main/install.sh | bash`）：它建好 venv、装好依赖并启动 **Setup Mode**，
浏览器打开 `http://127.0.0.1:8787/setup` 走三步——一次性初始化码 → 接入方式（公网域名 /
Cloudflare 隧道 / 局域网）→ 可选 BTCPay 与节点集成——向导原子写入完整 `.env`（0600），
同一进程热切换到完整网关，生成的管理员令牌只交到浏览器一次并直接进入控制台。任何未配置的
启动（默认 `POPOPX_ZERO_CONFIG=auto`）都走这条路：向导完成之前，除 `/setup`、
`/api/v1/setup/*` 与健康探针外一律 `503 setup_required`。

也可以继续用 1.x 的零配置引导：`docker compose up -d`、`POPOPX_ZERO_CONFIG=on
./scripts/quickstart.sh` 或按不可变钉运行 `curl … | bash`。首次启动自动生成管理员令牌、
保险库主密钥、商户签名种子与 v16 SQLite 数据库（`~/.popopx` 或 `POPOPX_DATA_DIR`，目录
0700、文件 0600），并且只在这一条日志里打印一次管理员令牌。打开
`http://127.0.0.1:8080/#business`，三步免费开店：选行业模板 → 自动播种商品/预约时段/
欢迎语 → 完成并签发企业身份卡片与
`popopx://service/<id>?fp=<指纹>&channel=<令牌>&gateway=<URL 编码的网关基址>` 连接二维码；
也可以直接点「一键沙盒」体验下单、预约、报价、售后与 AI 客服。

## The eight industry templates

`POST /api/v1/admin/business/merchants` with `{"display_name", "industry"}` creates a
draft and (default `apply_template: true`) seeds the template. The eight keys are
`ecommerce`, `retail`, `service`, `consulting`, `ai_agent`, `saas`, `creator`,
`automation`. Each template ships a welcome message, FAQ entries and 2–3 real items
with proper fulfillment types; appointment-shaped templates also publish free slots.
`POST …/merchants/{id}/templates` re-applies a template to an existing merchant.

`POST …/merchants/{id}/complete` is the publish step: it is idempotent, ensures the
merchant exists in the Service Suite identity registry as an active self-hosted
service (required for entitlement settlement), signs the `merchant_profile` card and
mints the first connection token (stored as SHA-256 plus a short prefix; the token
itself is shown once). The returned URI appends `&gateway=` with the percent-encoded
gateway base: `POPOPX_BUSINESS_GATEWAY_URL` when set, otherwise the trimmed
`POPOPX_PUBLIC_BASE_URL` (`off`/`none` switches the parameter off). A caller may
override it per request with `{"gateway": "https://…"}` or suppress it with
`{"gateway": ""}`; a non-http(s) value is refused (400 `invalid_gateway_url`) before
any token is minted.

## Connecting a customer

The merchant shows the QR (or the URI) to the customer. The customer client:

1. Parses `popopx://service/<service_id>?fp=<fingerprint>&channel=<token>&gateway=<url-encoded-gateway>`,
   pins `fingerprint` as the verifying key for that service and uses `gateway` (when
   present) as the HTTPS origin for the redeem call and later requests.
2. Redeems the token with `POST /api/v1/business/connect/redeem`:
   `{"token": "bct_…", "client_nonce": "<client-generated, kept locally>"}`.
3. Receives `pairwise_connection_id` (`pw_` + 48 hex), a session token, the granted
   consent scopes and the signed merchant card.

The pairwise id is **derived, not stored as a mapping**:
`HMAC(pairwise_key, merchant_id | client_nonce)`. The same client with the same nonce
reconnects to the same relationship; two merchants see two unrelated ids; the gateway
holds no table that could join them across merchants.

Customer routes carry the headers `X-Business-Pairwise` and `X-Business-Session`
(an optional `X-Business-Merchant` disambiguates a channel token shared by several
services). Consent scopes are `profile:read`, `catalog:read`, `order:write`,
`workflow:write`, `after_sales:write`. `POST /api/v1/business/mine` is the unified
"my services" view (connections, scopes, entitlements, subscriptions, orders,
workflows, tickets, AI tasks).

`POST /api/v1/business/connect/disconnect` is the customer's own "disconnect and
revoke": it takes the same two headers, an optional JSON body
(`{"reason": "user_initiated"}`, or none at all), and revokes the pairwise consent
— storing the reason and `revoked_at_ms` on the consent row — the session tokens
and the customer's entitlements in one step. The old session token is rejected by
every customer door (`/mine`, cart, orders, …) on its next request. A retry after
a successful disconnect is deliberately **idempotent**: it answers `200` with the
original `revoked_at`, so a client whose network died mid-request can finish
cleanly. Every state-changing call appends one hash-chained
`business_customer_disconnected` event to `biz_audit` (the detail carries
`prev_hash`/`entry_hash`; see the protocol doc).

Admin routes (`/api/v1/admin/business/*`, 32 of them) require the admin token
(`X-Admin-Token`); customer routes (26) require the pairwise/session pair, except
`POST /api/v1/business/erp/inbound/{merchant_id}`, which authenticates the merchant's
ERP with HMAC (below).

## Video channel, H5 player and dual-frame pushes

A merchant can publish a video channel on top of the same pairwise connection:

- `POST /api/v1/admin/business/videos` creates an item for a merchant (`title`,
  `description`, `cover_url`, `duration_ms`, an external opaque `media_ref` such as
  `xftp://…`, optional `required_item_id` and `listing_state`); the gateway never stores
  raw media bytes — it seals the reference and serves it only through a signed player
  context or card field. `GET /api/v1/admin/business/videos` lists items and
  `POST …/videos/{video_id}` edits or publishes them. Cover URLs are validated as
  http(s); titles, durations and payable-item links are validated (`required_item_id`
  must name a `digital_entitlement` catalog item).
- `GET /api/v1/business/catalog` merges listed videos into `videos` and signed
  `video_content` cards; `GET /api/v1/business/mine` returns `video_channels` with the
  merchant's videos, cards and catalog. A free video is unlocked immediately; a paid
  video stays `locked: true` with no sealed reference or player URL until the customer
  owns a matching `suite_entitlements` capability (`catalog.<item_id>` or a declared
  `metadata.capability_id`).
- `GET /api/v1/business/videos/{video_id}` opens one video for a bound customer
  (`403 video_locked` until entitled, `404 video_not_found` for hidden drafts) and
  returns `media_access_ref`, `player_url` and a short-lived `vht1.` player ticket.
  `GET /h5/video/{video_id}?ticket=…` serves a script-free H5 shell under the suite's
  strict `H5_CSP` (`script-src 'none'`, `frame-ancestors 'none'`); tickets are
  HMAC-signed, video-scoped, expire after five minutes and refuse tamper, scope
  mismatch and expiry with named errors. The raw `xftp://` reference is never rendered
  in the page or exposed to locked clients.
- Broadcast campaigns and event pushes are **dual-frame**: the first text frame is the
  human summary, the second is the canonical signed `popopx.business.card.v1` card.
  `POST /api/v1/admin/broadcast` accepts optional `merchant_id` + `card_type`
  (`video`/`video_content` or `product`/`catalog_item`) + `subject_id` (`video_id` or
  `item_id`); the card is built and signature-verified at enqueue time, must belong to
  the named merchant and listed catalog/video (`403 card_belongs_to_another_merchant`,
  `409 video_not_listed`/`item_not_listed`), and rides the same 1–600/min smoothly
  paced delivery loop. Both `broadcast_deliveries` and the idempotent `notify_events`
  rows record the card frame outcome; `app.broadcast` self-test (22 checks) and
  `business.video_channel` (31 checks) pin the contract.

## The embedded chat node: pushes, broadcasts and auto-replies

Everything a customer sees inside POPOPX Chat leaves through the **chat node** — the
open-source `popopx-chat-cli` WebSocket server on `127.0.0.1:5225`. The gateway never
vendors the node's bytes: `install.sh` (and `install_ubuntu22.sh --with-node`) downloads
the official release binary for this OS/CPU from the `popopx-chat` releases, verifies the
asset's SHA-256 against the release metadata and only then installs
`./bin/popopx-chat-cli` (the observed digest lands in `./bin/popopx-chat-cli.provenance`).
A digest mismatch deletes the download and aborts; a network failure degrades with a
warning rather than failing the install. The node's identity and database live in
`./data/cli-node` (`0700`) and survive reinstalls.

Switches and behaviour:

- `POPOPX_INSTALL_CLI_NODE` — default `true`. `false` skips the node entirely; the
  gateway then boots with `node_connected=false` and pushes queue in the outbox.
- `POPOPX_CLI_NODE_BIN` — point at a self-built node binary instead of downloading.
- `POPOPX_CLI_NODE_PORT` (default `5225`), `POPOPX_CLI_NODE_DISPLAY_NAME` — the display
  name defaults to `POPOPX_SERVICE_NAME` from `.env`; the first run mints the identity
  with that name, which is what makes the gateway's first dial succeed with no manual
  onboarding.
- On a systemd host the same integration is two units: `popopx-node.service`
  (`127.0.0.1:5225`) and the gateway unit gaining `Wants=`/`After=` on it, so the node is
  up before the gateway's first dial. Docker installs leave the node out (the container
  image does not carry it) — pass `--with-node` on a native install instead.

**Server-initiated pushes.** Order state changes (created, paid, fulfilled), payment
confirmations, booking reminders (a 60 s loop over due reminders) and redemptions flow
through the notify hub into the follower's chat window. Each push is two frames: one
plain-text sentence, then the signed business card as a second text frame (the card
body is machine-readable JSON; a card larger than the node's frame limit is skipped and
recorded as such). Every attempt is one row in `notify_events` with status `sent`,
`queued` (node down; delivered on reconnect) or `failed`, plus `skipped` for events
whose follower never bound a chat contact. `GET /api/v1/admin/notify/events` lists the
recent rows; the pairwise id stays out of the console table — it is the customer's
pseudonymous identity. The one-shot delivery is idempotent per
`kind:subject_id:state`, so a repeated ERP callback cannot double-send.

**Broadcast with smooth pacing.** `POST /api/v1/admin/broadcast` creates a campaign
(`title`, `body`, optional `rate_per_minute` 1–600, default 30) addressed to the
contacts you pass; a 2 s worker releases messages so that the total sent after `t`
minutes never exceeds `1 + floor(t_elapsed_minutes × rate)`, and
`pause`/`resume`/`cancel` act on a running campaign. The pacing anchor is persisted, so
a gateway restart neither forgets nor bursts the remaining allowance. `GET
/api/v1/admin/broadcast/{campaign_id}` shows per-campaign delivery counters
(`queued`/`sent`/`failed`/`skipped`), and each contact delivery is its own row
(`broadcast_deliveries`). A node that is down releases nothing — the campaign holds its
place instead of burning rows into `failed` — and a mid-batch drop hands the frame to
the durable outbox (recorded as sent with `queued_to_outbox`).

**Keyword auto-reply.** Inbound messages are matched against an editable rule table
(`auto_reply_rules`, seeded with 商城/商品/店铺/买东西 → store, 预约 → booking,
订单/我的订单 → orders and 帮助/help/菜单 → a welcome text). `GET`/`POST
/api/v1/admin/auto-reply` read and replace the table and toggle
`gateway.auto_reply_enabled` (on by default). When the sender is a bound follower and
the rule names a business target, the reply is the follower's own signed cards — catalog
items, open slots or recent orders, encoded as canonical `popopx.business.card.v1` JSON
frames; a sender with no redeemed connection gets the connection-guidance sentence
(`UNBOUND_GUIDANCE_TEXT`) instead of another merchant's data. Replies are uncharged —
the menu itself is not metered. The console's 「通知与广播 · 自动回复」 panel drives
campaigns, the notify log and the rule editor, and includes the connect-card push below.

**Connect card into a chat.** `POST /api/v1/admin/business/connect-card` mints a normal
connection token for one follower (`merchant_id`, `contact_id`), binds it to that chat
contact *before* the frame leaves, and pushes the connect URI as plain text — the token
is never echoed in the response, matching the wizard's shown-once rule. Redeeming the
URI on the phone activates order pushes and business keyword replies for that
conversation.

**Live status and degradation.** The node link is visible in three places: the wizard's
step 3 probe row (`probes.local_node`, re-checkable), the console panel 「设置 → 网关与
隐私」 (connected / not connected, the node URL, a refresh button and the enable
guidance) and `GET /api/v1/diagnostics` (`bridge.connected`). When the node is down the
gateway keeps working: inbound callbacks still land, pushes queue in `notify_events`,
broadcast pacing holds, and everything replays when the bridge reconnects (the bridge
retries on a supervisor loop with capped backoff). Auto-replies simply do not fire until
the node is back — nothing is lost and nothing blocks the API.

## Commerce

- `GET /api/v1/business/catalog` returns one signed `catalog_item` card per listed
  item.
- `POST /api/v1/business/cart` replaces the cart for one pairwise connection; carts
  are per merchant, never global.
- `POST /api/v1/business/orders` creates a `pending_confirmation` order;
  `POST …/orders/confirm` confirms it. Confirmation is where the split happens:
  physical stock is decremented once, `digital_entitlement` lines are issued through
  `suite.entitlements`, and `ai_compute` lines are recorded through `suite.metering`
  (POPX-CP). No line ever produces an external checkout link.
- The order state machine is closed:
  `draft → pending_confirmation → confirmed → processing → fulfilled → completed`,
  plus `cancelled`, `refund_requested`, `refunded`. Illegal transitions are `409`,
  not ignored.
- After-sales: `POST /api/v1/business/after-sales` opens a ticket (refund, return,
  complaint); the customer follows it with `GET …/after-sales/progress`; the merchant
  approves/updates through the admin routes and the refund path restores stock and
  revokes granted entitlements.
- Bookings and quotes: `GET /api/v1/business/bookings/slots`,
  `POST /api/v1/business/bookings` (atomic capacity check), reschedule/cancel;
  `POST /api/v1/business/quotes` asks for a quote, `POST …/quotes/decide` approves or
  declines it, and an approved quote converts into an order through the engine hook.
- File submissions: `POST /api/v1/business/files` attaches an encrypted XFTP object
  to an order or workflow — the suite stores only the SHA-256 digest and metadata.
  Every state change appends to the business audit stream.

## AI support and human-gated tasks

`POST /api/v1/business/ai/support` answers from the merchant's knowledge base
(`POST …/merchants/{id}/kb`). The reply names the document it used, so a grounded
answer is distinguishable from the fallback. Routing follows the merchant's mode:

| Mode | Behaviour |
| --- | --- |
| `bot_first` | Answer; escalate only on a miss. |
| `hybrid` | Answer and propose a human task on a miss. |
| `human_only` | Never auto-answer; every message becomes a task proposal. |

A task is human-gated by construction: it exists in `proposed` until an operator
approves it (`POST /api/v1/admin/business/ai/tasks/{id}/approve`), only then is it
dispatched to an adapter (`bot_studio` or `mac_node`), and completion records the
adapter's result. Adapters ship **disabled** and must be enabled through the Service
Suite adapter supervisor before a dispatch can succeed.

## ERP bridge (signed both ways)

`POST /api/v1/admin/business/merchants/{id}/erp` configures a webhook URL and returns
the per-merchant HMAC secret **once**; the database keeps only the key id
(`sha256(secret)[:16]`). Outbound events go through a transactional outbox with
exponential backoff and a dead-letter terminus:

`order.created`, `order.confirmed`, `order.fulfilled`, `order.cancelled`,
`booking.confirmed`, `booking.rescheduled`, `booking.cancelled`,
`after_sales.opened`, `after_sales.resolved`.

Each delivery is canonical JSON with headers `X-Popopx-Event-Id`,
`X-Popopx-Event-Type`, `X-Popopx-Key-Id` and `X-Popopx-Signature:
sha256=<hex HMAC-SHA256 over the raw body>`. A down ERP never blocks a customer
action; `POST …/erp/flush` and `GET …/deliveries` expose the outbox.

Inbound (`stock.changed`, `shipment.updated`, `service.fulfilled`,
`refund.completed`) is verified **before parsing**: HMAC over the raw body, `event_id`
deduplicated per merchant, only then does the event touch orders or stock. A forged
signature is `401 erp_signature_invalid`; signature cards produced by the bridge are
ordinary signed business cards.

## Interactive sandbox

`GET /api/v1/admin/business/sandbox/{merchant_id}/start` mints a channel token,
redeems it with a random nonce and returns the pairwise id; each later
`POST …/sandbox/{id}/step` names that pairwise id, so the simulator walks the same
consent checks as a real customer. Steps: `connect`, `catalog`, `order`, `booking`,
`quote`, `after_sales`, `ai`, `reset` (`reset` is the one-click disconnect and
cascades sessions and entitlements). The sandbox is stateless on the server — no
sandbox-only code path exists.

## Privacy and compliance invariants

- **No global customer graph.** Customer bodies are scanned recursively for
  `phone`, `email`, `real_name`, `national_id`, `user_id` and ten more keys
  (`business/privacy.py`); a hit is `400 global_identity_forbidden`, not a silent
  strip. `delivery_address` is accepted only as an opaque, vault-sealed blob on a
  physical order and is never indexed or searched.
- **Digital settlement only through the suite.** `digital_entitlement` and
  `ai_compute` never carry an external payment URL in a card, and the catalog write
  path rejects one before storage.
- **Pairwise identity.** All customer state is keyed by `(merchant_id,
  pairwise_connection_id)`; cross-merchant joins do not exist in the schema.
- **One-shot secrets.** Connection tokens, ERP secrets and admin tokens are stored as
  digests/prefixes and printed once at creation.

## Zero-IP-Retention privacy mode and Cloudflare Tunnel

`POPOPX_PRIVACY_NO_IP_LOG` (default `true`, exposed as the pre-checked
「零 IP 留存隐私模式（推荐）」 checkbox in `/setup` and the 设置 → 网关与隐私 console
panel) erases the visitor's source address at the outermost ASGI layer, before
`admin_gate`, the body limits, the router, rate limiters, audit writes or any
exception record can observe it: `scope["client"]` becomes `("0.0.0.0", 0)` and
`X-Forwarded-For` / `X-Real-IP` / `CF-Connecting-IP` / `True-Client-IP` /
`Forwarded` / `X-Client-IP` and the other source-address headers are stripped from
the scope. Protocol headers stay intact, so Host validation and the H5 HMAC keep
working, and the pre-redaction loopback fact is preserved for the catalog's
"local writes only" rule. `POPOPX_PRIVACY_NO_IP_LOG=0` restores the historical
IP-based behavior byte for byte; the posture is reported in
`/api/v1/diagnostics` (`config.privacy_no_ip_log`) and the console diagnostics
table.

Combined with a **Cloudflare Tunnel** the deployment is invisible in both
directions — no inbound port and no public address on the host, public hostname
and TLS held by Cloudflare, zero visitor IPs retained by the gateway, and no
`popopx-chat-cli` deployment needed; the full storefront / booking / article-H5
surface keeps working. Trials use the credential-free quick tunnel
(`cloudflared tunnel --url http://127.0.0.1:8787`; Windows:
`cloudflared.exe tunnel --url http://127.0.0.1:8787`) and paste the printed
`https://<random>.trycloudflare.com` hostname into the wizard. Production binds
a fixed hostname in Cloudflare Zero Trust (Networks → Tunnels → Create a tunnel
→ Cloudflared, then a Public Hostname `HTTP 127.0.0.1:8787`) and keeps the
privacy switch on. Both the wizard and the console panel render this guide
bilingually with one-click copy buttons and the built-in status line: 当前服务仅
监听 `127.0.0.1:8787` 本地回环，所有外部流量均经 Cloudflare 加密出站隧道进入，且网关已
自动剥离访问者 IP 头——无需部署 `popopx-chat-cli`，即可兼顾完整商城 / 预约 / 文章 H5 与
双向 IP 隐身。

## Verification

- Self-test groups: `app.bootstrap`, `business.signing`, `business.cards`,
  `business.consents`, `business.merchants`, `business.commerce`, `business.workflows`,
  `business.ai_services`, `business.service_management`, `business.erp_bridge`,
  `business.engine` — 256 of the suite's 4,704 checks (wheeled), the same on the
  wheel-less tier.
- End-to-end (`gateway/tests/test_business_e2e.py`): zero-config cold start in a
  throwaway `POPOPX_DATA_DIR` → wizard with an industry template → connection URI →
  sandbox order/after-sales/AI → a full customer order loop with mixed
  physical+digital settlement → signed ERP outbound + inbound + dedupe → compliance
  negatives (external payment link, forged ERP signature, foreign order confirmation).
- Console: the business panel's `check:tables` gate requires every server route to be
  declared in the built `index.html`.
- Zero-IP privacy (`gateway/tests/test_privacy_no_ip.py`): a real HTTP stack hands
  the handler `0.0.0.0:0` and no source-IP headers while protocol headers survive;
  websocket scopes are redacted; the disabled mode is byte-for-byte legacy; the
  real gateway mounts the layer outermost, reports the switch in diagnostics, and
  keeps loopback-only catalog writes working with the address erased.

Protocol details: [`BUSINESS_CARD_PROTOCOL.md`](BUSINESS_CARD_PROTOCOL.md).
