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

No `.env`, no configuration file, no merchant account. Any one of these three:

```bash
# 1. Docker (the image carries the whole suite; secrets land on the named volume)
docker compose up -d
docker compose logs gateway | grep 'admin token'      # shown exactly once

# 2. From a checkout
./scripts/quickstart.sh                               # http://127.0.0.1:8080/

# 3. From anywhere, no checkout — production pins the script AND the tarball to
#    the same immutable commit/tag (README.md carries the current pin and its
#    SHA-256; do not execute the moving main branch)
PIN=<commit-or-tag>
curl -fsSL "https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/$PIN/scripts/quickstart.sh" -o /tmp/popopx-quickstart.sh
POPOPX_QUICKSTART_TARBALL="https://github.com/popopx-chat/popopx-service-suite/archive/$PIN.tar.gz" bash /tmp/popopx-quickstart.sh
```

The first boot is the zero-config bootstrap (`gateway/app/bootstrap.py`): it mints a
32-byte admin token, the vault master key, the merchant signing seed and the SQLite
database under `POPOPX_DATA_DIR` (`~/.popopx` by default, directory `0700`, files
`0600`), migrates the schema to v13 and prints the admin token **once** in the
terminal. Re-running reuses the same files and stays quiet.

Then open `http://127.0.0.1:8080/#business`:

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
vault key itself). The engine never writes or edits `.env`.

### 30 秒开箱即用（中文摘要）

不需要 `.env`，不需要手写任何配置。`docker compose up -d`、`./scripts/quickstart.sh`
或 `curl … | bash` 三选一即可。首次启动自动生成管理员令牌、保险库主密钥、商户签名
种子与 v13 SQLite 数据库（`~/.popopx` 或 `POPOPX_DATA_DIR`，目录 0700、文件 0600），
并且只在这一条日志里打印一次管理员令牌。打开 `http://127.0.0.1:8080/#business`，
三步免费开店：选行业模板 → 自动播种商品/预约时段/欢迎语 → 完成并签发企业身份卡片与
`popopx://service/<id>?fp=<指纹>&channel=<令牌>&gateway=<URL 编码的网关基址>` 连接二维码；也可以直接点「一键沙盒」
体验下单、预约、报价、售后与 AI 客服。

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

Admin routes (`/api/v1/admin/business/*`, 28 of them) require the admin token
(`X-Admin-Token`); customer routes (25) require the pairwise/session pair, except
`POST /api/v1/business/erp/inbound/{merchant_id}`, which authenticates the merchant's
ERP with HMAC (below).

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

## Verification

- Self-test groups: `app.bootstrap`, `business.signing`, `business.cards`,
  `business.consents`, `business.merchants`, `business.commerce`, `business.workflows`,
  `business.ai_services`, `business.service_management`, `business.erp_bridge`,
  `business.engine` — 256 of the suite's 4,605 checks (wheeled), the same on the
  wheel-less tier.
- End-to-end (`gateway/tests/test_business_e2e.py`): zero-config cold start in a
  throwaway `POPOPX_DATA_DIR` → wizard with an industry template → connection URI →
  sandbox order/after-sales/AI → a full customer order loop with mixed
  physical+digital settlement → signed ERP outbound + inbound + dedupe → compliance
  negatives (external payment link, forged ERP signature, foreign order confirmation).
- Console: the business panel's `check:tables` gate requires every server route to be
  declared in the built `index.html`.

Protocol details: [`BUSINESS_CARD_PROTOCOL.md`](BUSINESS_CARD_PROTOCOL.md).
