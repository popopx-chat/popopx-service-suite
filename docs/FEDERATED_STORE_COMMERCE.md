<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# Self-hosted store node and the no-registration federation

Status: Phase 2 delivery (2026-12-12). Normative for the `commerce/` engines and
the 37 routes described below; the surrounding gateway rules (tokens, error
envelope, body limits) are unchanged.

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
| `POST /api/v1/store/payment/callback` | provider HMAC webhook |
| `POST /api/v1/store/mcp` | JSON-RPC 2.0 tool surface |
| `GET/POST /api/v1/directory/stores` | list / ingest signed summaries |
| `GET /api/v1/directory/stores/{store_id}` | one listed store |

Admin (`admin_required`; root or scoped `pxa_…` with `core:store` /
`core:ledger`): profile `GET/PUT`; products `GET/POST`, `GET/PUT/{product_id}`,
`POST …/{product_id}/stock`; orders `GET`, `GET/{order_id}`,
`GET …/events`, `POST …/pay`, `…/fulfill`, `…/refund`, `…/cancel`,
`…/address/reveal`; payment config `GET/PUT`; `GET …/summary`.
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

Providers: `sandbox` (unsigned local simulation), `btcpay` and `webhook`
(`X-Popopx-Signature: t=<ms>,v1=<hex>`, HMAC-SHA256 over
`t.body` within a 300-second window; body read under the 512 KiB webhook
limit). Settlement is `POST …/pay` with the provider's `payment_ref`:
same ref → idempotent, different ref on a settled order → `409 already_paid`,
non-authorized status → `409 invalid_state`. Sandbox events are simulations;
nothing in this path performs or claims a fiat bank settlement.

## 8. Federation directory

`POST /api/v1/directory/stores` validates an envelope
(`manifest_b64`, `signature_b64`, `public_key`, `key_id`), then the schema and
every field, then the signature — nothing is stored that does not verify.
Rules: `store_id` must match `store_<24 hex>`; `key_id` must equal the hash of
the presented key; the manifest's own `key_id` must match the envelope; a
second, different key for a listed `store_id` is `409 key_pinned`; ingesting
the node's own `store_id` is `409 self_ingest_refused`; same-key re-ingest is a
refresh (UPSERT). The directory stores only the manifest summary and its
signature; it is not a proxy and holds no product or order data.

## 9. MCP surface

`POST /api/v1/store/mcp` is JSON-RPC 2.0 over five tools; tool failures are
`isError` results and every call lands in `store_mcp_audit` (tool, pairwise uid,
ok, error code — never SKUs/prices/payloads). See
`docs/MCP_DEVELOPER_GUIDE.md` for schemas and a worked session.

## 10. Storage (v8 → v9)

Seventeen additive tables: `store_identity`, `store_profile`, `store_products`,
`store_inventory`, `store_inventory_movements`, `store_quotes`, `store_orders`,
`store_order_events`, `store_refunds`, `store_payment_config`,
`store_mcp_audit`, `directory_stores`, `ledger_wallets`,
`ledger_transactions`, `ledger_entries`, `ledger_pricing_snapshots`,
`ledger_refund_records`. Existing rows are untouched; `PRAGMA user_version=9`.

## 11. Refusal table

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

## 12. Threat notes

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

## 13. Measurement

- `gateway/tests/test_federated_store.py` — 13 pytest cases over real HTTP with
  two independent Gateways (`node A` billing off, `node B` billing on) and two
  SQLite files: manifest sign/verify both ways, tamper/self-ingest/key-pinning
  refusals, database isolation, anonymous quote comparison, cross-node quote
  rejection, atomic reservation, ledger reserve→capture, one-shot delivery,
  tampered amount, expired-quote persistence, refund (restock + ledger reversal
  + idempotent retry), cancel→release, MCP tool session with a zero-plaintext
  audit, sealed address reveal-once, and the admin/public auth boundary.
- Self-test groups on both interpreter tiers: `commerce.ed25519` (15 with the
  `cryptography` wheel / 12 without), `commerce.storefront` 24,
  `commerce.trading` 35, `commerce.directory` 6, `commerce.mcp` 12.
- The full suite counts live in `README.md` and are re-measured by CI; at
  delivery: 3903 checks / 51 groups wheeled, 3621 / 48 wheel-less, pytest 284.
- Not measured here: live provider settlement against a real merchant account,
  and browser-clicked console flows for the store panel (covered by the console
  drift gate, not by a browser session in this delivery).
