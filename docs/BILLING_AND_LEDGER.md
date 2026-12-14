<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# Billing and the platform ledger — what this is, and what it is not

Status: Phase 2 delivery (2026-12-12). Describes `app.billing_service.PlatformLedger`
and its six `/api/v1/ledger/*` routes, and the store orders that move through it.
Phase 2.5 adds the three `gift_card_*` kinds and the `giftcard:<card_id>`
wallet namespace described below.

## 0. The one-paragraph honesty statement

The ledger is **internal quota bookkeeping in integer minor units**. It records
what this instance believes about a caller's quota wallet; it does not move
money, does not integrate with a bank, does not hold card data, and no external
settlement happens on this path. The `sandbox` payment provider is an unsigned
local simulation. `direct_address` is a merchant-recorded point-to-point
confirmation with no provider callback. When a real provider (`btcpay`/`webhook`)
delivers a signed callback, this gateway still books only quota units against it — the fiat leg
happens in the provider's own system, outside this repository. Nothing in the
code, the console, or the docs should ever be read as "the ledger settled fiat".

## 1. Two modes, one switch

`POPOPX_COMMERCIAL_BILLING` (default `0`):

- **`0` — voucher-compatible mode.** Orders settle against the configured
  payment adapter and the ledger records **zero** rows. This is the default
  because an operator upgrading an existing voucher-mode deployment must not
  suddenly require quota wallets to sell anything. The store summary reports
  `billing_mode: "voucher-compatible"`.
- **`1` — quota ledger mode.** An order additionally reserves the caller's
  quota wallet at order submission, captures at payment, releases on cancel
  and refunds on refund. The store summary reports `billing_mode:
  "quota-ledger"`.

The switch is read at call time; flipping it does not rewrite existing rows.

## 2. Wallets

`ledger_wallets(wallet_id, owner, currency, available_minor, reserved_minor,
created_at_ms, updated_at_ms)`. Wallet ids match `[A-Za-z0-9:_-]{3,128}`; the
store derives the buyer's wallet as `quota:<pairwise_uid>`.

- `available_minor` — spendable now.
- `reserved_minor` — held by orders that have not settled.
- `ensure_wallet` is create-or-return: reusing an id under a different
  owner/currency is `wallet_conflict` (never silently rebound).

Wallet creation and grants are operator actions (`POST /api/v1/ledger/wallets`,
`POST /api/v1/ledger/grants`, **root-only**). Nothing a buyer does creates a
wallet: a store order with billing on and no wallet is refused
`402 quota_wallet_missing` — loudly, not by auto-provisioning.

## 3. Double-entry invariants

Eight transaction kinds, every one a balanced two-entry transaction:

| kind | debit | credit |
| --- | --- | --- |
| `grant` | `platform:issuance` | `wallet:<id>` |
| `reserve` | `wallet:<id>:available` | `wallet:<id>:held` |
| `capture` | `wallet:<id>:held` | `platform:revenue` |
| `release` | `wallet:<id>:held` | `wallet:<id>:available` |
| `refund` | `platform:revenue` | `wallet:<id>` |
| `gift_card_issue` | `platform:issuance` | `giftcard:<card_id>` |
| `gift_card_redeem` | `giftcard:<card_id>` | `platform:revenue` |
| `gift_card_refund` | `platform:revenue` | `giftcard:<card_id>` |

The `giftcard:<card_id>` wallet is the ledger-side mirror of a bearer gift
card's balance; the card row in `store_gift_cards` and its movement log are
written in the same transaction as these ledger entries. The namespace is an
opaque string like any wallet id — nothing about it is spendable across
stores. `gift_card_refund` requires the same order's `gift_card_redeem` to
already exist, and redemption itself is a conditional decrement that cannot
take a card below zero (`insufficient_card_balance`). Card rows are written
even with `POPOPX_COMMERCIAL_BILLING=0`, so a card's balance is consistent in
both billing modes.

Guarantees, each enforced by code and asserted by tests:

- **Sum(debit) == sum(credit)** over all entries — `summary().balanced`.
- **Append-only**: `UPDATE`/`DELETE` on `ledger_transactions` and
  `ledger_entries` are blocked by SQLite triggers, not by convention.
- **Hash chain**: every transaction stores `prev_hash` and `entry_hash =
  sha256(prev_hash + "|" + canonical(core))` with a `"0"*64` genesis; a
  `verify_chain()` recomputation walks the whole chain. `summary().chain_valid`
  is that walk.
- **Idempotency**: every transaction has an `idempotency_key`
  (`grant:<caller key>`, `reserve|capture|release|refund:<order_id>`,
  `gift_card_issue:<card_id>`, `gift_card_redeem:<order_id>`,
  `gift_card_refund:<order_id>`). A retry with the same key and same
  (wallet, kind, amount) returns `{"created": false, "transaction": …}` — the
  first booking, not a second. The same key with different facts is
  `idempotency_conflict`.
- **Ordering**: `capture` requires the order's `reserve`; `refund` requires the
  `capture`; `release` refuses after capture (`already_captured` — refund
  instead) and `capture` refuses after release (`already_released`). Retrying
  cannot invent a state.
- **Conditional balance updates**: reserve/capture/release decrement with
  `WHERE available_minor >= ?` / `WHERE reserved_minor >= ?`; `rowcount != 1`
  is `insufficient_funds` / `insufficient_reserved`.

Prices are snapshotted per order in `ledger_pricing_snapshots` at reserve time,
so a later product price change cannot rewrite what an order was charged.

## 4. Store order ↔ ledger mapping

| Order step | Ledger call | Wallet movement |
| --- | --- | --- |
| `POST /api/v1/store/orders` (billing on) | `reserve` | available −= total; reserved += total |
| `POST …/admin/orders/{id}/pay` | `capture` | reserved −= total; revenue += total |
| `POST …/cancel` (authorized only) | `release` | reserved −= total; available += total |
| `POST …/refund` | `refund` | revenue −= total; available += total |
| card fulfilment (any billing mode) | `gift_card_issue` | `giftcard:<id>` += denomination |
| `POST …/pay-gift-card` | `gift_card_redeem` | `giftcard:<id>` −= total; revenue += total |
| cancel/refund of a card-paid order | `gift_card_refund` | revenue −= total; `giftcard:<id>` += total |

Failure mapping for the store surface: unknown wallet →
`402 quota_wallet_missing`; conditional reserve failure → `402
quota_exhausted`; any other ledger refusal → `409 ledger_<code>`. All of these
are transactional with the order insert: a refused order leaves neither a row
nor a reservation.

## 5. Read surface

All six routes are admin-tier (`admin_required`; a scoped `pxa_…` token needs
`core:ledger`; a `pxs_…` service token is refused `insufficient_scope`/
`unmapped_route` because the six-scope map does not cover the store/ledger
segments):

- `GET /api/v1/ledger/summary` — transactions count, wallets count,
  `debits_minor`, `credits_minor`, `balanced`, `chain_valid`.
- `GET /api/v1/ledger/transactions?limit&offset` — newest first
  (`ORDER BY rowid DESC`).
- `GET /api/v1/ledger/transactions/{txn_id}/entries` — the two entries.
- `GET /api/v1/ledger/wallets?limit`.
- `POST /api/v1/ledger/wallets` — `{wallet_id, owner, currency}` (root-only).
- `POST /api/v1/ledger/grants` — `{wallet_id, amount_minor, idempotency_key,
  source?}` (root-only; writes a `grant` with the caller's key).

`GET /api/v1/billing/*` (voucher-era routes) is untouched and still works in
both modes.

## 6. What this ledger is not

- Not a bank, PSP, or settlement network. No routing numbers, no card PANs, no
  IBANs, no payout rails.
- Not a source of truth for fiat balances. `platform:issuance` and
  `platform:revenue` are bookkeeping accounts, not bank accounts.
- Not a replacement for provider reconciliation: the provider's own signed
  events remain the authority for whether a *payment* happened; the ledger
  records what this instance granted and consumed.
- Gift-card balances are **prepaid store credit inside one merchant's closed
  loop**, not stored value, e-money or a bearer negotiable instrument outside
  this instance: valid only at the issuing `store_id`, spendable only by the
  claiming uid, with no cash-out and no cross-store redemption path.
- `balanced == true` and `chain_valid == true` prove internal consistency of
  the rows, not external solvency or correctness of the amounts granted.

## 7. Measurement

`PlatformLedger` self-test lives inside `app.billing_service` (wheeled tier) and
the store coupling is asserted end-to-end in
`gateway/tests/test_federated_store.py`: on the billing-on node the order books
`reserve` then `capture`, a refund books `refund` and restores the wallet to
`(5000, 0)` with `balanced`/`chain_valid` true, a second refund is idempotent;
on the billing-off node the same flow books zero transactions and reports
`voucher-compatible`. The default-off behaviour is therefore a test, not a
comment. `gateway/tests/test_booking_gift_cards.py` adds the gift-card leg:
issue → redeem → restore keeps `giftcard:<card_id>` equal to the card row's
balance at every step, the card-paid order's quota reserve is released, and
`summary()` stays `balanced` / `chain_valid` after the refund.
