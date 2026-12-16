<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# Self-hosted store node and the no-registration federation

Status: Phase 2.5 delivery (2026-12-12). Normative for the `commerce/` engines
and the 48 routes described below; the surrounding gateway rules (tokens, error
envelope, body limits) are unchanged. Phase 2.5 adds the booking protocol
(slot holds, reschedule, policy cancel, one-time check-in) and the bearer
gift-card protocol (single-merchant store credit) on top of the Phase 2 store.

## 1. The model

One merchant is one independently deployed `popopx-service-suite` instance: its
own SQLite file, its own Ed25519 merchant identity, its own vault-sealed payment
configuration. Two merchants share nothing except **self-signed manifests** —
there is no central marketplace database, no tenant column, and no consumer
account anywhere.

A buyer is an opaque `pairwise_uid` (8–128 characters of `[A-Za-z0-9_-]`) that
the *caller* chooses. It appears on quotes and orders, is checked against the
row it was quoted for, and is never registered. The schema contains no `users`
table and the gateway exposes no email/phone/password route; this is a product
constraint, not an omission. The only persistent identities in a node are:

| Identity | Where | Purpose |
| --- | --- | --- |
| merchant key pair | `store_identity` (singleton) | signs manifests, quote snapshots and is re-read on every order submission |
| root admin token | environment | operator console and admin routes |
| `pairwise_uid` | caller-supplied string | anonymous buyer correlation *on this node only* |
| edge filler (operator-owned node) | existing gateway tables | transport to `popopx-chat`/`popopx-agent` |

## 2. Signed artifacts

All signed bytes are canonical JSON (`sort_keys`, compact separators, UTF-8) —
`commerce.ed25519.canonical_json`. Signatures are RFC 8032 Ed25519 over those
exact bytes; verifiers never re-serialize.

- **Identity**: the first profile write mints `store_identity` (id=1). The
  private half is sealed through the vault (`vault2:` when a key is configured)
  and only opened to sign. `store_id` is derived from the public key —
  `store_<first 24 hex of sha256(public_key)>` — so a different key cannot claim
  a listed id, and `key_id` is `ed25519:<first 16 hex>`.
- **Manifest** (`popopx.store.manifest.v1`, `GET /api/v1/store/manifest`):
  `schema`, `store_id`, `key_id`, `service_id`, `name`, `description`,
  `logo_url`, `public_base_url`, `currency` (ISO-4217), `payment_methods`,
  `fulfillment_methods`, `products[]` (sku/name/price_minor/currency/kind/
  in_stock), `product_count`, `generated_at_ms`. It carries no orders and no
  buyer data.
- **Quote snapshot**: the same mechanism signs the immutable offer payload;
  order submission compares the presented bytes to the stored payload
  byte-for-byte before verifying the signature.

## 3. Routes

Public (no credential — see the rationale comment above `PUBLIC_ROUTE_KEYS`):

| Route | Meaning |
| --- | --- |
| `GET /api/v1/store/catalog` | profile + active products |
| `GET /api/v1/store/identity` | public key, key_id, derived store_id |
| `GET /api/v1/store/manifest` | signed manifest envelope |
| `POST /api/v1/store/quote` | signed quote + `pxst1.` approval token |
| `POST /api/v1/store/orders` | verify signed quote → reserve → order |
| `GET /api/v1/store/orders/{order_id}` | buyer view (requires matching `pairwise_uid`) |
| `GET /api/v1/store/orders/{order_id}/delivery` | one-shot collection |
| `POST /api/v1/store/orders/{order_id}/address` | sealed physical address |
| `GET /api/v1/store/catalog/{product_id}/slots` | booking availability (free slots + remaining seats) |
| `POST /api/v1/store/orders/{order_id}/reschedule` | move a booking to another slot (atomic) |
| `POST /api/v1/store/orders/{order_id}/cancel` | buyer cancel inside the policy window |
| `POST /api/v1/store/orders/{order_id}/pay-gift-card` | settle from a claimed card's balance |
| `POST /api/v1/store/gift-cards/claim` | bind a gifted card to the receiver's uid |
| `GET /api/v1/store/gift-cards/{card_id}` | card status for its current holder |
| `GET /api/v1/store/notifications` | one-shot anonymous notifications (keyed by `pairwise_uid`) |
| `POST /api/v1/store/payment/callback` | provider HMAC webhook |
| `POST /api/v1/store/payment/crypto-gateway/callback` | self-hosted crypto gateway webhook (API key + timestamp + HMAC-SHA256) |
| `GET /checkout/{order_id}` | script-free suite-hosted crypto checkout page (`H5_CSP`) |
| `POST /api/v1/store/mcp` | JSON-RPC 2.0 tool surface |
| `GET/POST /api/v1/directory/stores` | list / ingest signed summaries |
| `GET /api/v1/directory/stores/{store_id}` | one listed store |

Admin (`admin_required`; root or scoped `pxa_…` with `core:store` /
`core:ledger`): profile `GET/PUT`; products `GET/POST`, `GET/PUT/{product_id}`,
`POST …/{product_id}/stock`, `GET/PUT …/{product_id}/schedule`; orders `GET`,
`GET/{order_id}`, `GET …/events`, `POST …/pay`, `…/fulfill`, `…/refund`,
`…/cancel`, `…/address/reveal`; `POST …/checkin` (consume a one-time check-in
credential); `GET …/gift-cards` (issuance ledger, issuer view); payment config
`GET/PUT`; `GET …/summary`; the self-hosted crypto gateway pair `GET
…/payment/gateway/status`, `POST …/payment/gateway/test` and `POST
…/payment/gateway/rotate` (all root/scoped admin).
Ledger: `GET /api/v1/ledger/summary`, `…/transactions`,
`…/transactions/{txn_id}/entries`, `…/wallets`; `POST …/wallets`, `…/grants`
(root-only).

`pxs_…` service tokens are not mapped to the store segment; presenting one
answers `unmapped_route`, which is the documented behaviour (not a gap being
hidden).

## 4. Quote → approval → order

1. `POST /api/v1/store/quote` with `{sku?, product_id?, quantity?, pairwise_uid}`
   resolves the product, snapshots `unit_price_minor`, `total_minor`, currency,
   payment and fulfillment method, signs the payload and stores it with an
   expiry (`POPOPX_STORE_QUOTE_TTL_SECONDS`, default 900, range 30–86400). The
   reply carries `quote_id`, `payload_b64`, `signature_b64`, `public_key`,
   `approval_token` (`pxst1.<b64url(payload)>.<b64url(HMAC)>`) and
   `expires_at_ms`.
2. The buyer (or its agent) submits the three artifacts to
   `POST /api/v1/store/orders`. The order path, in one transaction:
   verifies the merchant signature against `store_identity`; decodes the
   payload and compares it byte-for-byte with the stored row; checks the
   approval token binds quote_id/sku/quantity/pairwise_uid/terms; expires the
   quote (`status='expired'`) in its own pre-flight transaction if past due;
   conditionally reserves stock (`on_hand - reserved >= quantity`); inserts the
   order and three events `quoted → pending_approval → authorized`.
3. Resubmitting the same quote returns `{"created": false, "order": …}` with
   the original order — the quote is consumed exactly once.
4. With `POPOPX_COMMERCIAL_BILLING=1` the same transaction also reserves the
   caller's quota wallet (see `docs/BILLING_AND_LEDGER.md`); a missing wallet
   is `402 quota_wallet_missing`, insufficient funds `402 quota_exhausted`, and
   neither leaves an order behind.

The approval key is `POPOPX_STORE_APPROVAL_KEY`; empty derives a stable key
from `POPOPX_ADMIN_TOKEN`, so `pxst1.` tokens survive restarts and multiple
workers.

## 5. Inventory invariants

- Reservations and releases are single conditional `UPDATE`s; `rowcount != 1`
  is `409 inventory_inconsistent`.
- Every change appends to `store_inventory_movements`
  (`reserve`/`stock`/`capture`/`release`) with before/after counters.
- Fulfilment decrements `on_hand`; a refund of a fulfilled order restocks; a
  refund of a paid/unfulfilled order releases the reservation.

## 6. Zero-PII fulfilment

- **Digital**: `POST …/fulfill` seals the delivery object through the vault and
  stores `delivery_sha256` of its canonical bytes. The buyer collects it once
  (`GET …/delivery`): the seal is wiped in the same transaction that marks
  `delivered`, a second pull is `409 already_delivered`, and the caller can
  recompute `sha256(canonical_json(delivery))` against the reply.
- **Physical**: `POST …/address` seals a ≤4 KiB address object (never echoed);
  `fulfill` refuses (`409 address_missing`) until it exists; the merchant
  reveals exactly once via `POST …/address/reveal` (second call
  `409 address_unavailable`, sealing wiped). The public order view only exposes
  `address_received` / `address_revealed` booleans.
- The public order view never includes `delivery_sealed` or `address_sealed`.

## 7. Payment

Providers: `sandbox` (unsigned local simulation), `btcpay`, `webhook`
(`X-Popopx-Signature: t=<ms>,v1=<hex>`, HMAC-SHA256 over
`t.body` within a 300-second window; body read under the 512 KiB webhook
limit) and `direct_address` (point-to-point static wallet/Lightning address
with optional `direct_network` / `direct_instructions`, no endpoint or
secret). The callback also accepts BTCPay's native `BTCPay-Sig:
sha256=<hex>` header. Quotes/orders carry the direct-address instructions and
a merchant quick-confirm uses `payment_ref` `direct:<order_id>`; settlement
is `POST …/pay` with the provider's reference: same ref → idempotent,
different ref on a settled order → `409 already_paid`, non-authorized status →
`409 invalid_state`. Sandbox events and direct-address confirmations are
merchant-recorded, not a provider callback or bank settlement.

BTCPay provisioning (`POST /api/v1/store/admin/payment/btcpay/auto-provision`)
accepts only read-only extended public keys (`xpub` / `ypub` / `zpub` / `tpub` /
`vpub`); private keys, WIF and mnemonics are refused before any network call.
With `POPOPX_BTCPAY_PROVISION_ADMIN_KEY` configured, five Greenfield calls create
an isolated user, a store, the BTC-CHAIN watch-only wallet, a store-scoped
least-privilege API key (`cancreateinvoice` + `canviewinvoices` +
`canviewstoresettings` + `canmodifystoresettings`) and an `InvoiceSettled`
webhook (`specificEvents`);
the API key is vault-sealed and neither it nor the webhook secret is echoed.
`GET`/`PUT /api/v1/store/admin/payment/btcpay/wallet` and `GET
/api/v1/store/admin/payment/btcpay/invoices` proxy the saved store key to show
the masked pubkey, the first three derived addresses, hot-swap the wallet and
list the latest 20 sanitized invoices with relative checkout links.

### Self-hosted crypto gateway (`selfhosted_crypto`)

The white-label provider keeps one independent upstream instance per merchant on a
loopback or isolated intranet address. `gateway_base_url` accepts only `http`/`https`
URLs whose host is loopback, a private/link-local address, `localhost`,
`host.docker.internal`, a `.local`/`.internal`/`.lan`/`.intranet`/`.home.arpa` name or a
single-label intranet host; public addresses, userinfo, paths, queries, fragments and
whitespace are refused with `invalid_gateway_base_url`, and a trailing slash is stripped.
The API key and webhook verification key are sealed through the Vault (`vault2:`) and
never echoed — `payment_config` returns `has_*` flags and masked previews, and a later
save that leaves the key fields blank preserves the existing ciphertext. Rotation is a
separate admin call (`POST …/payment/gateway/rotate`) that requires fresh credentials;
historical paid orders keep their channels and invoices.

Enabled assets come from `USDT-TRC20`, `USDT-POLYGON`, `BTC`, `LTC`, `USDT-ERC20`,
`ETH`, `TRX` (`enabled_assets_json`); an unsupported or empty entry is
`invalid_enabled_assets`. A quote for an enabled method returns
`payment_channels: []` plus `payment_assets`; submitting the order asks the upstream node
for one invoice per asset (`POST /api/v1/<coin>/payment_request` with the exact fiat
amount and callback URL) and stores a `store_crypto_channels` row: coin, network,
receiving address, exact `amount_crypto`, `payment_uri` (`tron:`, `ethereum:`,
`bitcoin:`, `litecoin:`), expiry and a suite-hosted `/checkout/{order_id}` page served
script-free under `H5_CSP` containing no upstream origin, key or brand. The order view
exposes `payment_channels` and `checkout_url`; admin status reports per-coin neutral
states — 节点就绪 / 区块同步中 / 节点离线 — with the last checked timestamp and recent
invoices, and `test` returns connectivity, per-coin states and an invoice-capability
probe. All upstream failures collapse into sanitized codes
(`gateway_unavailable`, `gateway_auth_failed`, `gateway_request_failed`,
`asset_unavailable`) and never echo an upstream error body. A cold-wallet sweep policy
(destination and threshold) is stored locally and reported as `manual_node_setup`, since
the upstream contract has no autopayout write.

The public callback accepts `X-Shkeeper-Api-Key`, `X-Shkeeper-Timestamp` and
`X-Shkeeper-Signature` (or the neutral `X-Gateway-*` aliases). It compares the API key in
constant time against the Vault-decrypted credential, enforces a 300-second timestamp
window, checks `HMAC-SHA256("<timestamp>." + raw body)` in constant time, and validates
the coin, fiat currency, `paid` flag and paid amount against the stored channel.
Duplicate callbacks answer `202` with `ignored: true` and never re-fulfil or re-notify;
an already-paid order whose second coin channel reports paid is marked paid without a
second settlement. Every decision appends only a sanitized reason code to
`store_crypto_webhook_audit` (`bad_api_key`, `stale_timestamp`, `bad_signature`,
`asset_mismatch`, `currency_mismatch`, `amount_mismatch`, `unpaid`, `unknown_invoice`,
`ignored_unconfirmed`, `accepted`, `duplicate`) — never a key, signature, raw body or
upstream traceback.

## 8. Booking

A product of kind `booking` owns exactly one schedule
(`GET/PUT /api/v1/store/admin/products/{product_id}/schedule`): `weekly[]` of
`{weekday (0=Mon .. 6=Sun, UTC), start, end}`, `duration_minutes` (5–1440),
`buffer_minutes` (0–1440), `capacity` (seats per slot, 1–1000) and
`cancel_cutoff_minutes` (0–10080). Windows are validated at write time: end
after start, no overlap on the same weekday, no window shorter than one slot.

Slots are derived, never stored. `GET /api/v1/store/catalog/{product_id}/slots`
takes `from_ms`, `days` (default 14) and `limit`, and returns each window-day's
start times with `remaining`. Remaining capacity = schedule `capacity` −
`SUM(quantity)` of `held` + `confirmed` holds on that slot.

The **hold** is the atomic reservation. A booking quote carries `start_at_ms`;
the engine validates the slot against the schedule (`invalid_slot`), checks
capacity under `BEGIN IMMEDIATE` (`slot_unavailable`), and writes a
`store_booking_holds` row `held` expiring after
`POPOPX_STORE_BOOKING_HOLD_SECONDS` (default 600, range 30–86400). The signed
quote binds product, slot, start, end and amount. Order submission confirms
the hold in the order transaction (`hold_expired` if the clock passed).
Expired holds are recycled lazily on the next slot read or write — the capacity
check and the insert are one transaction, so two buyers can never both win the
last seat.

Reschedule (`POST …/orders/{order_id}/reschedule` with `pairwise_uid`,
`start_at_ms`) is all-or-nothing: the old hold is released and the target
confirmed in one transaction, so a refused target leaves the original
appointment intact. The reply is a signed `popopx.store.reschedule.v1` receipt
under the same merchant identity; a `booking_rescheduled` notification and a
fresh check-in credential are issued, and the previous credential is deleted.

Cancel (`POST …/orders/{order_id}/cancel`) is authorized by the order's own
`pairwise_uid`. Inside `cancel_cutoff_minutes` of the start it is refused
`cancel_window_closed`; otherwise the seat is released, the order is refunded
(ledger `refund` when billing is on; card balance restored when it was paid by
gift card) and the standard order events are recorded.

**Check-in** keeps the flow zero-PII: a paid booking order gets a one-time
credential, pushed to the buyer as a `booking_checkin` notification (the
database stores only the token's SHA-256). The merchant consumes it with
`POST /api/v1/store/admin/checkin {token}` and the order moves to `fulfilled`.
A replay is `checkin_token_consumed`; after a reschedule the deleted token is
`checkin_token_unknown`; past its TTL it is `checkin_token_expired`. There is
no phone number, email or address anywhere in this path — notifications are
pulled by the anonymous uid and delivered exactly once (payload wiped on read).

## 9. Gift cards

A `gift_card` product carries `metadata.gift_denominations` (1–20 positive
integers; the product price is the default denomination) and fulfils as a
**bearer, single-merchant store-credit instrument**.

- **Issuance** happens on order fulfilment: the merchant signs a card record
  (`popopx.store.giftcard.v1`: schema, card_id, store_id, initial_minor,
  currency, issued_at_ms, expires_at_ms — the mutable balance is deliberately
  *not* signed), inserts `store_gift_cards` (`issued`) and mints a claim secret
  `pxgc1.<card_id>.<token>` whose SHA-256 alone is stored. The plaintext
  secret leaves the node exactly once, inside the order's sealed one-shot
  delivery; the buyer can forward it to anyone.
- **Claim** (`POST /api/v1/store/gift-cards/claim` with `claim_secret` +
  `pairwise_uid`) verifies the stored signature, binds `holder_uid`, moves the
  card to `claimed` and burns the claim secret — a second claim is
  `claim_secret_invalid`, for the giver too. The card's signature lets a
  holder verify authenticity against the store identity offline.
- **Spending** (`POST …/orders/{order_id}/pay-gift-card`, explicit `card_id`
  or auto-selected when the holder owns exactly one active card) requires
  balance ≥ total (`gift_card_insufficient`) and the holder match
  (`gift_card_not_holder`). The order records `payment_ref = giftcard:<id>`;
  the card moves `claimed → partially_redeemed → depleted`, and every
  movement lands in `store_gift_card_movements`. At all times the card balance
  mirrors the ledger wallet `giftcard:<card_id>`
  (`gift_card_issue` / `gift_card_redeem` / `gift_card_refund` transactions).
  Card rows are written regardless of `POPOPX_COMMERCIAL_BILLING`; the wallet
  exists from issuance.
- **Restore**: cancelling or refunding a card-paid order puts the amount back
  (`gift_card_refund`; status recomputed — `claimed` when whole again), never
  above the issued amount (`gift_card_balance_overflow`).
- **Boundaries**: the card is valid only at the issuing `store_id`
  (`gift_card_store_mismatch` — store credit does not travel), is only
  spendable by the uid that claimed it (`gift_card_not_holder`), has no
  cash-out path, expires (`POPOPX_STORE_GIFT_CARD_TTL_DAYS`, default 365,
  range 1–3650) and cannot be revoked while balance remains
  (`gift_card_balance_outstanding`). The instrument stays a prepaid store
  credit inside one merchant's closed loop: not currency, not e-money, not
  marketable across stores.

## 10. Federation directory

`POST /api/v1/directory/stores` validates an envelope
(`manifest_b64`, `signature_b64`, `public_key`, `key_id`), then the schema and
every field, then the signature — nothing is stored that does not verify.
Rules: `store_id` must match `store_<24 hex>`; `key_id` must equal the hash of
the presented key; the manifest's own `key_id` must match the envelope; a
second, different key for a listed `store_id` is `409 key_pinned`; ingesting
the node's own `store_id` is `409 self_ingest_refused`; same-key re-ingest is a
refresh (UPSERT). The directory stores only the manifest summary and its
signature; it is not a proxy and holds no product or order data.

## 11. MCP surface

`POST /api/v1/store/mcp` is JSON-RPC 2.0 over five tools; tool failures are
`isError` results and every call lands in `store_mcp_audit` (tool, pairwise uid,
ok, error code — never SKUs/prices/payloads). See
`docs/MCP_DEVELOPER_GUIDE.md` for schemas and a worked session.

## 12. Storage (v8 → v10)

v9 added seventeen tables: `store_identity`, `store_profile`, `store_products`,
`store_inventory`, `store_inventory_movements`, `store_quotes`, `store_orders`,
`store_order_events`, `store_refunds`, `store_payment_config`,
`store_mcp_audit`, `directory_stores`, `ledger_wallets`,
`ledger_transactions`, `ledger_entries`, `ledger_pricing_snapshots`,
`ledger_refund_records`.

v10 adds six: `store_booking_schedules`, `store_booking_holds`,
`store_gift_cards`, `store_gift_card_movements`, `store_notifications`,
`store_checkin_tokens`. It also widens four CHECK vocabularies —
`store_products.kind` (+`booking`, `gift_card`), `store_quotes.fulfillment`
and `store_orders.fulfillment` (+same), `ledger_transactions.kind`
(+`gift_card_issue`, `gift_card_redeem`, `gift_card_refund`). SQLite cannot
alter a CHECK in place, so the migration rebuilds those four tables
(`_v10` name → row-for-row copy → `DROP` → `RENAME`, recreating indexes and
the ledger append-only triggers) with `PRAGMA foreign_keys=OFF`, and
`PRAGMA foreign_key_check` re-verifies every copied row before COMMIT. Ledger
hashes cover column values only, so the chain survives the rebuild untouched.
Existing rows are preserved; `PRAGMA user_version=10`.

Later versions: v11–v14 add the suite, business, consent/revoked-reason and embedded-node
objects; v15 rebuilds `store_payment_config` for `direct_address` + BTCPay columns; v16
adds the video channel; **v17** adds `store_crypto_channels` (unique `external_id` and
`(order_id, asset)`) and `store_crypto_webhook_audit` (sanitized reason codes only), and
widens the `store_payment_config` provider CHECK to `selfhosted_crypto` with
`gateway_base_url`, `gateway_api_key_sealed`, `gateway_webhook_secret_sealed`,
`enabled_assets_json`, `gateway_status_json`, `gateway_checked_at_ms` and
`gateway_sweep_json`. **v18** adds `gateway_wallets_json` (per-coin merchant receiving
wallet addresses) and `gateway_payout_secret_sealed` (Vault-sealed payout credential)
through guarded additive `ALTER TABLE` statements (no table rebuild); the v17→v18
migration is idempotent and keeps legacy rows.

## 13. Refusal table

| Code | HTTP | When |
| --- | --- | --- |
| `invalid_signature` | 400 / 401 | manifest, quote or callback bytes do not verify |
| `invalid_manifest_envelope` | 400 | directory envelope malformed |
| `invalid_manifest` | 400 | schema/field rules fail |
| `key_pinned` | 409 | different key for a listed store_id |
| `self_ingest_refused` | 409 | ingesting the node's own store_id |
| `quote_not_found` / `quote_expired` / `quote_consumed` | 404 / 409 | quote lifecycle |
| `quote_payload_mismatch` | 400 | presented payload ≠ stored snapshot |
| `invalid_approval` | 400 | `pxst1.` token wrong/foreign |
| `insufficient_stock` | 409 | conditional reserve failed |
| `quota_wallet_missing` / `quota_exhausted` | 402 | billing on, wallet absent/exhausted |
| `invalid_state` | 409 | pay/fulfill/refund/cancel on the wrong status |
| `already_paid` | 409 | different payment_ref on a settled order |
| `delivery_not_ready` / `already_delivered` | 409 | collection lifecycle |
| `address_missing` / `address_unavailable` | 409 / 409 | physical lifecycle |
| `order_not_found` | 404 | order exists but for another `pairwise_uid` |
| `store_not_configured` / `store_identity_missing` | 404 / 409 | profile not written yet |

Phase 2.5 additions:

| Code | HTTP | When |
| --- | --- | --- |
| `not_a_booking_product` | 409 | schedule or slot call on a non-booking product |
| `invalid_schedule` / `schedule_missing` | 400 / 409 | weekly-window rules fail / no schedule written yet |
| `slot_required` / `invalid_slot` | 400 | booking quote without a slot / slot not on the schedule |
| `slot_unavailable` / `hold_expired` | 409 | capacity exhausted / hold clock passed |
| `not_a_booking_order` / `slot_missing` / `slot_unchanged` | 409 | reschedule/cancel shape errors |
| `cancel_window_closed` | 409 | buyer cancel inside the cutoff window |
| `invalid_checkin_token` / `checkin_token_unknown` / `checkin_token_consumed` / `checkin_token_expired` | 400 / 404 / 409 / 409 | check-in credential lifecycle |
| `token_required` / `pairwise_uid_required` / `invalid_pairwise_uid` | 400 | check-in token or anonymous uid missing/malformed |
| `invalid_claim_secret` / `claim_secret_invalid` | 400 / 409 | malformed / wrong-one-time claim secret |
| `gift_card_unknown` / `gift_card_store_mismatch` / `gift_card_not_holder` | 404 / 409 / 403 | lookup, cross-store, wrong holder |
| `gift_card_signature_invalid` / `gift_card_not_claimable` / `gift_card_expired` / `gift_card_revoked` / `gift_card_not_claimed` | 409 | card state refusals |
| `gift_card_insufficient` / `gift_card_depleted` / `gift_card_balance_overflow` / `gift_card_redeem_required` / `gift_card_amount_mismatch` / `gift_card_order_reused` / `gift_card_balance_outstanding` | 409 | balance and restore invariants |
| `invalid_amount` | 400 | non-integer or out-of-range minor amount |

Self-hosted crypto gateway additions:

| Code | HTTP | When |
| --- | --- | --- |
| `invalid_gateway_base_url` | 400 | base URL not a safe loopback/intranet HTTP(S) origin |
| `weak_gateway_api_key` / `weak_gateway_webhook_secret` | 400 | credential below minimum length |
| `invalid_enabled_assets` / `invalid_sweep_threshold` | 400 | unsupported asset or bad sweep threshold |
| `credentials_required` / `gateway_not_configured` | 400 / 409 | rotation without fresh credentials / gateway not set up |
| `gateway_unavailable` / `gateway_auth_failed` / `gateway_request_failed` / `asset_unavailable` | 502 / 502 / 502 / 409 | sanitized upstream failures |
| `invalid_api_key` / `invalid_timestamp` / `invalid_signature` | 401 | callback authentication failures |
| `unknown_invoice` | 404 | callback matches no active channel |
| `asset_mismatch` / `currency_mismatch` / `amount_mismatch` | 400 | callback claims disagree with the channel |
| `payment_not_complete` | 409 | callback reports unpaid |
| `invalid_wallet_address` | 400 | wallet address malformed for the selected coin |
| `payout_credentials_missing` | 409 | payout requested before the payout credential is sealed |

## 14. Threat notes

- **Pairwise anonymity**: the node can correlate purchases under one
  `pairwise_uid`, and nothing else; a caller choosing a fresh uid per purchase
  is indistinguishable from a new buyer. Cross-node correlation is impossible
  by construction (no shared ids, no central registry).
- **Quote replay**: a quote is consumable once; the stored payload comparison
  blocks a buyer from swapping sku/amount while keeping a valid signature.
- **Cross-node replay**: a quote signed by store A never verifies at store B
  (different key), and directory entries pin keys so a listed id cannot be
  hijacked later.
- **At rest**: merchant private key, delivery payloads and physical addresses
  are vault-sealed; webhook secrets are sealed and never returned by the read
  route.
- **Directory poisoning**: entries are self-signed; the directory only stores
  what verifies and only under the first key seen for an id.
- **Slot double-booking**: the capacity read and the hold insert share one
  `BEGIN IMMEDIATE` transaction; a lost race gets `slot_unavailable`, never a
  second confirmed seat. Cancelled/expired holds never leak capacity — they
  are recycled before every read and write.
- **Gift-card forgery**: the claim secret exists in plaintext exactly once
  (inside the sealed delivery); the DB holds only its SHA-256, and a tampered
  card record fails the Ed25519 check (`gift_card_signature_invalid`). Store
  credit is pinned to the issuing `store_id` and to the claiming uid; there is
  no cross-store redemption and no fiat conversion path.

## 15. Measurement

- `gateway/tests/test_federated_store.py` — 15 pytest cases over real HTTP with
  two independent Gateways (`node A` billing off, `node B` billing on) and two
  SQLite files: manifest sign/verify both ways, tamper/self-ingest/key-pinning
  refusals, database isolation, anonymous quote comparison, cross-node quote
  rejection, atomic reservation, ledger reserve→capture, one-shot delivery,
  tampered amount, expired-quote persistence, refund (restock + ledger reversal
  + idempotent retry), cancel→release, MCP tool session with a zero-plaintext
  audit, sealed address reveal-once, and the admin/public auth boundary.
- `gateway/tests/test_booking_gift_cards.py` — 7 pytest cases over real HTTP
  with two independent Gateways and two SQLite files: E2E 1 the capacity-1
  race (exactly one of two buyers wins) and lazy hold recycling + resale; E2E 2
  atomic reschedule (occupied target leaves the old slot intact), policy
  cancel (`cancel_window_closed` then refund, seat restored, ledger `refund`,
  wallet and chain balanced); E2E 3 gift-card claim (secret hash-only, replay
  refused) and partial redemption (balance exactly 8000, quota reserve
  released, `giftcard:<id>` wallet mirrored); E2E 4 cancel restores the card,
  a tampered card record and a foreign-store card are refused; plus the
  one-shot anonymous check-in credential and the admin/public auth boundary.
- Self-test groups on both interpreter tiers: `commerce.ed25519` (15 with the
  `cryptography` wheel / 12 without), `commerce.storefront` 30, `commerce.btcpay` 15,
  `commerce.trading` 41, `commerce.booking` 27, `commerce.giftcards` 18,
  `commerce.directory` 6, `commerce.mcp` 12 and `commerce.shkeeper_adapter` 22.
- `gateway/tests/test_shkeeper_gateway.py` (8 cases, 2026-12-16) covers config
  validation/sealing/masking/rotation, the v16→v17 and v17→v18 migrations, multi-coin
  quote/order `payment_channels` over an injected transport with the CSP checkout shell,
  the webhook rejection matrix and idempotent settlement with sanitized audit rows,
  per-coin wallet validation and automatic payout, installer credential bootstrap and
  one-click enable, admin auth boundaries, and zero upstream-brand leakage in the built
  console and API. `gateway/tests/test_payment_engine.py` (2 cases) exercises the bundled
  stdlib engine over real loopback HTTP and the `scripts/payment_engine_local.sh`
  provisioning/start/stop flow with `0600` credentials that never appear in output;
  `gateway/tests/test_setup_wizard.py` grows to 14 cases with installer-exported
  `POPOPX_CRYPTO_*` values persisted verbatim into `.env`.
- Self-test additions: `commerce.shkeeper_adapter` 22 on both tiers plus one dynamic
  config check (`app.config` 260→261) pinning the `POPOPX_CRYPTO_ENGINE_PORT=5005`
  default. The full suite counts live in `README.md` and are re-measured by CI; at the
  2026-12-16 batch:
  **4850 checks / 83 groups wheeled, 4568 / 80 wheel-less (3 named SKIPPED), pytest
  420 passed**, 316 declared routes (386 total, 71 public), schema v18.
- Not measured here: live provider settlement against a real merchant account or a live
  upstream payment node, and browser-clicked console flows for the store panel (covered
  by the console typecheck, build, drift gate and white-label scan, not by a browser
  session in this delivery). The bundled loopback engine is exercised by real local
  HTTP tests with a JSON state file, not against a live on-chain node or real wallet.
