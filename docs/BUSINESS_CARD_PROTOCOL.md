# Business card protocol — `popopx.business.card.v1`

<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->

A business card is a **signed JSON object**, not an image and not a link. It carries
the merchant identity, the structured fields a client renders and the closed list of
actions the client may take. Everything a client should believe is inside the
signature; every action targets a **relative** gateway path, so a card can never
smuggle a third-party payment page into a chat.

Implementation: `gateway/business/cards.py` and `gateway/business/signing.py`.
Verification in the iOS/desktop client and in tests uses the same canonical JSON
contract as the PAP envelope (`utils.AppSignatures` / `commerce.ed25519`).

## Envelope

```json
{
  "schema": "popopx.business.card.v1",
  "card_id": "bcard_3f9c…",
  "card_type": "catalog_item",
  "merchant": {
    "service_id": "biz.ecommerce.acme-shop",
    "display_name": "Acme Shop",
    "fingerprint": "9f2c…64 hex characters…"
  },
  "fields": { "...": "card-type specific, JSON values only" },
  "actions": [
    {
      "action_id": "add_to_cart",
      "label": "Add to cart",
      "endpoint": "/api/v1/business/cart",
      "payload_schema": {"type": "object", "properties": {}},
      "requires_confirmation": false
    }
  ],
  "issued_at_ms": 1765000000000,
  "signature": "urlsafe-base64 Ed25519 over the canonical body"
}
```

| Field | Contract |
| --- | --- |
| `schema` | Always `popopx.business.card.v1`. A card with any other schema fails verification. |
| `card_id` | `bcard_` + 20 hex characters, unique per issue. |
| `card_type` | One of the eight types below. Unknown types fail verification. |
| `merchant` | Signed identity: service id, display name, and the signer key's fingerprint. A card from another key verifies under that key only. |
| `fields` | Type-specific structured data. JSON scalars, lists and objects only; nesting is capped at 8 levels. |
| `actions` | Closed list the client may offer. `action_id`s must be unique within a card. |
| `issued_at_ms` | Milliseconds since the Unix epoch at signing time. |
| `signature` | Ed25519 over the canonical JSON of the card **without** the `signature` key. |

### Canonical JSON

Signatures cover exactly:

```python
json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

with `body = {k: v for k, v in card.items() if k != "signature"}`. A different
serialisation (spaces after separators, escaped non-ASCII, reordered keys) is a
different message, not a formatting difference.

### Keys and fingerprints

- Public key: 32-byte Ed25519, encoded as **unpadded urlsafe base64** (43
  characters). Published with every card, and as the `public_key` of the merchant's
  Service Suite identity service.
- Fingerprint: `sha256(public_key_bytes).hex()` — 64 lowercase hex characters.
  Published in `merchant.fingerprint`.
- The gateway signs with one Ed25519 seed (`POPOPX_BUSINESS_SIGNING_KEY`, or the
  `signing.key` file minted by zero-config bootstrap, or a value derived from the
  admin token on a hand-configured deployment). A card names its merchant inside the
  signed body, so rotation means re-publishing cards, not re-identifying merchants.

## Verification

A client MUST:

1. Check `schema == "popopx.business.card.v1"` and `card_type` is one of the eight.
2. Rebuild the canonical body without `signature`.
3. Verify the Ed25519 signature with the merchant public key it trusts for that
   `service_id` (pinned at connect time via `fp=` in the connection URI).
4. Compare `merchant.fingerprint` with `sha256(public_key_bytes).hex()`.
5. Refuse the card if any step fails — never render fields first and verify later.

`verify_card(card, public_key_b64)` in `business/cards.py` is the reference
implementation; the self-test pins tampered fields, a foreign key, and a missing
schema as refusals.

## The eight card types

| `card_type` | Emitted for | Representative fields |
| --- | --- | --- |
| `merchant_profile` | Identity/card after onboarding, `GET /api/v1/business/merchant` | display name, industry, routing mode, availability, welcome message |
| `catalog_item` | One listed item in catalog responses | item id, title, description, fulfillment type, price (minor units), currency, inventory, SKU, availability |
| `order_summary` | Every order state change | order id, state, lines (item, quantity, line total), total, currency, entitlement/usage references |
| `booking_slot` | Slot listings and booking receipts | slot id, starts/ends at, capacity/booked, state, receipt signature |
| `quote_approval` | Quote and approval workflows | workflow id, amount, currency, note, decision state, expiry |
| `ai_task_progress` | AI support tasks | task id, state (`proposed`…`completed`/`failed`/`cancelled`), progress, result summary |
| `after_sales_ticket` | Ticket state changes | ticket id, kind, state, order reference, resolution |
| `video_content` | Video channel listings, catalog feed entries and player cards | video id, title, description, cover URL, duration, entitlement requirement, `locked`, sealed media reference, relative `/h5/video/<id>?ticket=…` player URL |

Fields are additive: a client must ignore unknown keys inside `fields` and continue
to verify the whole body. Removing or renaming a key is a new card, not an edit.

## Actions

- `endpoint` MUST start with `/api/v1/business/`. An absolute URL, another host, or
  any other prefix is refused at card build time (`action_endpoint_must_be_relative`).
- The client executes an action by calling its gateway with the same headers it used
  for the conversation (`X-Business-Pairwise`, `X-Business-Session`), not by
  navigating a browser.
- `requires_confirmation: true` means the client must show an explicit confirm step;
  the gateway enforces consent scopes regardless of what the client shows.
- `payload_schema` is an informational JSON Schema for the action body. The gateway
  validates the body itself; the schema is not the gate.

## The digital-goods rule

`fulfillment_type` is one of `physical_goods`, `local_service`,
`digital_entitlement`, `ai_compute`. The last two are settled **inside** the suite:

- `digital_entitlement` lines are issued through `suite.entitlements` at order
  confirmation; `ai_compute` lines are recorded through `suite.metering` (POPX-CP).
- A `catalog_item` card for either type may not carry an external payment key at any
  depth: `payment_url`, `checkout_url`, `buy_url`, `external_payment_url`,
  `stripe_url`. The builder refuses with `external_payment_link_forbidden`
  (`400`), and the catalog write route runs the same guard before storing an item, so
  a forbidden link never reaches a client.
- Physical and local-service items may carry merchant shipping/booking data, but they
  still cannot wrap an external checkout in a card action.

## Delivery

Cards travel over the existing E2EE chat channel as structured messages; the suite
never asks the chat network to render an unfurl of a payment page. Pairwise customer
identity (`pairwise_connection_id`), consent scopes and session headers are described
in [`BUSINESS_SUITE_GUIDE.md`](BUSINESS_SUITE_GUIDE.md); the card itself carries no
customer identifier beyond what the merchant already sees in the conversation.

## Disconnecting a customer

`POST /api/v1/business/connect/disconnect` closes the loop on the card protocol: the
client that holds the session token can revoke its own connection without the
merchant's help.

- **Authentication** is the session pair itself: `X-Business-Pairwise` and
  `X-Business-Session`, exactly as for `/api/v1/business/mine`. The handler resolves
  the presented token's stored row and acts on **that row's pairwise id only**; a
  token issued for another connection is a `403 business_session_scope_mismatch`
  before anything is revoked, a missing header pair is a `401
  business_session_required`, and a token that was never issued is a `401
  business_session_invalid`.
- **Body** is optional JSON: `{"reason": "user_initiated"}` records why; `{}` or no
  body at all is valid (the reason is stored as `''`). A non-string `reason` is a
  `400 invalid_disconnect_reason`.
- **Effect** (one step): every active `biz_customer_consents` row of the pair becomes
  `revoked` with `revoked_at_ms` and `revoked_reason` on the row; the pair's session
  tokens are revoked; referenced Service Suite entitlements are revoked. The old
  session token is refused by every customer door (`/mine`, cart, orders, bookings,
  after-sales, …) on its next request. The merchant's channel token (`bct_…`) is
  **not** touched — the QR keeps working for new customers and new connections.
- **Audit**: a state-changing call appends one `business_customer_disconnected`
  event to `biz_audit`. Consent events and disconnect events are hash-chained: each
  row's `detail_json` carries `prev_hash` (the SHA-256 of the preceding row's
  canonical stored form, or 64 zeros for the first link) and `entry_hash`
  (`sha256(prev_hash | canonical core)`). `business.consents.verify_audit_chain(db)`
  re-walks the table and raises on the first broken link; the SQLite triggers keep
  the table append-only.
- **Idempotent replay**: a retry against an already-revoked connection answers
  `200` with the original receipt — `{"ok": true, "status": "revoked",
  "pairwise_connection_id": "pw_…", "revoked_at": "…Z", …}` — and writes no second
  event, so a client whose request timed out can retry safely.

## Compatibility gates

- `business.cards` self-test: all eight types sign and verify, tamper/foreign
  key/schema refusals, relative-endpoint and duplicate-action refusals, the digital
  external-payment guard.
- `business.signing` self-test: hex/base64/bytes seed equivalence, signature
  tamper/truncation refusals, domain-separated HMAC derivation for pairwise ids and
  ERP keys.
- `business.video_channel` self-test: video creation validation, sealed media
  references, paid-video entitlement gating, H5 player tickets (expiry, scope and
  tamper refusals) and the catalog/mine feed merges.
- `gateway/tests/test_business_e2e.py`: every card served to a customer is verified
  with `verify_card` before the test proceeds, and every action endpoint is asserted
  to start with `/api/v1/business/`.
