# CHANGELOG

Delivery changes for `popopx-service-suite`, newest first. Earlier deliveries are in the git
history and the READMEs.

## 2026-12-04 — Admin console rebuilt on Glisse (Liquid Glass); official domain unified

### Changed

- **Console is now a React + TypeScript + Vite app** (`console/`): the admin-console source
  lives in its own frontend tree (Vite 8, React 19, TypeScript, `glisse` 1.0.2) and builds to
  the single self-hosted `gateway/app/static/index.html` — 1,335,990 bytes, all JavaScript and
  CSS inlined, zero external references and no tracking/CDN markers. FastAPI keeps serving the
  same URL, the start commands and port configuration are unchanged, and the H5 article pages
  are untouched.
- **All 23 console views rebuilt** on glisse components (`Glass`, `Button`, `Switch`,
  `SegmentedControl`): overview with zero-knowledge channel epochs and connection health, the
  menu/card editor with the three card templates and the scan-to-login SSO policy, the
  nine-plugin manager with fuse states, `pxs_` scoped-token management, plus workflows, DAV,
  Slack/Discord, runtime and diagnostics. Every hash route was smoke-tested in headless Chrome
  against a live gateway with zero uncaught exceptions.
- **Post-build contract gate** (`console/scripts/check-tables.mjs`): fails when a `call("key")`
  has no `API` entry, an `API` entry is never cited, or a `LINKS` entry is never opened — the
  same contract `main.py::console_drift_checks` parses from the shipped file (165 API entries,
  154 distinct call keys).
- **Official domain unified on `popopx.chat`**: the README twins, both installers, the invite
  codec docstring and the Swift oracle no longer reference the retired relay domain, and
  fixture/vector relay hosts use `example.invalid` only. The opaque invite vectors were
  regenerated against those example hosts (same fixed nonces and format key), and the
  CryptoKit oracle agrees on both vectors.

### Verified

- Self-test: 3,460 checks across 40 groups, exit 0. pytest: 125 passed. Console drift gate:
  PASS. Repo-wide census for the retired domain: 0 occurrences.

## 2026-11-30 — Commercial connectors: payments, commerce orders, docs/sheets sync

### Added

- **Payment gateway adapter** (`gateway/connectors/payment_adapter.py`):
  - `payment_checkout` confirmation card: amount, currency, POPX-CP credits or subscription plan,
    expiry, and the merchant checkout link.
  - Public inbound `POST /api/v1/connectors/payment/webhook` accepting either `Stripe-Signature`
    or `X-Popopx-Signature` (HMAC-SHA256 over the exact body) with a 300-second replay window;
    `payment_events` is keyed by `event_id` for idempotency, and a session is credited only once.
  - Successful payments grant POPX-CP credits or activate the subscription automatically; the
    admin-signed refund route `POST /api/v1/admin/connectors/payment/refund` (root-only + HMAC)
    supports full or partial refunds with a receipt and claws back granted credits within the
    remaining balance, never below zero.
- **Commerce adapter** (`gateway/connectors/commerce_adapter.py`):
  - SKU registration/sync and product cards; orders start in `pending_payment`.
  - An order only advances on a user-side `pxaa1.` receipt confirmed through the high-risk action
    gate; the receipt is bound to the order via `expect_task_id` and cannot be reused across
    orders.
  - One-way state machine `pending_payment → paid → fulfilled → refunded`; illegal transitions
    answer `order_status_transition` (409).
  - Shopify (`X-Shopify-Hmac-Sha256`) and WooCommerce (`X-WC-Webhook-Signature`) webhooks are
    verified as base64 HMAC over the exact body and deduplicated by delivery id.
- **Docs/sheets sync adapter** (`gateway/connectors/docs_adapter.py`):
  - HMAC-signed outbound pushes of anonymous booking receipts, form submissions and metering
    summaries (`X-Popopx-Timestamp` / `X-Popopx-Signature`).
  - Mandatory `strip_pii` before every push: forbidden key names normalised, key-suffix rules,
    and shape scrubbing for 13–19-digit card numbers and 18-character ID numbers.
  - Target hosts must exactly match the admin-configured `allowed_connector_domains`; anything
    unregistered is refused (`docs_host_not_allowed`). Outbound requests follow no redirects, use
    no proxy, and resolve DNS before connecting.
  - Inbound pulls refresh the service account's dynamic menu (at most 3 groups, 5 subitems each,
    80-character titles); shape violations are refused as `docs_menu_invalid` / `docs_push_rejected`.
- **Console**: new "Commercial connectors" panel (19 API entries plus a navigation view).
- **Data and configuration**: 10 new tables (`payment_sessions`, `payment_events`,
  `payment_refunds`, `payment_subscriptions`, `commerce_skus`, `commerce_orders`,
  `commerce_order_events`, `commerce_events`, `docs_receivers`, `docs_sync_log`); 3 new
  environment keys (`POPOPX_CONNECTOR_ALLOWED_DOMAINS`, `POPOPX_PAYMENT_WEBHOOK_SECRET`,
  `POPOPX_COMMERCE_WEBHOOK_SECRET`; 64 active keys in `.env.example`).
- **Routes**: 19 added (98 declared routes + 70 plugin routes = 168 total); the public set stays
  at 9, of which the 2 new webhooks were explicitly added to `PUBLIC_ROUTE_KEYS`.

### Security and privacy (the delivery red lines)

- **No card numbers stored**: payment tables have no card-number or cardholder fields; document
  pushes carry no sensitive content.
- **No PII stored**: the sync log records only receiver, direction, entry count, status and time —
  never the content itself.
- **Verifiable messages**: every inbound/outbound callback carries an HMAC signature and a
  timestamp window; duplicate notifications are idempotent.
- **Receipts cannot be reused**: order confirmation receipts are bound to the task id
  (`presets.action_approval` gained `expect_task_id`; self-test 42 → 44).
- **Domain allowlist**: docs sync matches exact registered hosts only; config parsing rejects
  schemes, ports, paths, wildcards and trailing dots.

### Fixed

- The console-header citation in `README.en.md` (`index.html:667–669`) had moved with the
  connector panel; corrected to `691–693` (`cdd5f0a`).

### Tests and CI

- Self-test: **3460 checks / 40 groups** on both 3.9.6 and 3.11.18, rc=0, no SKIPPED; the
  wheel-less 3.9.6 tier measures **3271 / 37** with the same three named SKIPPED groups
  (`crypto_self_test` 6, `opaque_invite_self_test` 50, `http_self_test` 93), identity
  `3271 + 6 + 50 + 93 + 16 + 18 + 4 + 2 = 3460`.
- New self-test groups: `connectors.payment_adapter` (35), `connectors.commerce_adapter` (31),
  `connectors.docs_adapter` (32); plus `billing_service` +11, `app.config` +8,
  `presets.action_approval` +2.
- pytest: **125 passed** (40 adapter + 85 dedicated; this batch adds payment 6, commerce 4,
  docs 6).
- CI: the three count gates (3460/40, 3271/37, 125 passed) were re-pinned in the same commit;
  all four runs `46352029021`, `46352792781`, `46353717722`, `46354034973` are green
  (4 jobs, every step success).

### Documentation

- `README.md` / `README.en.md` gained matching Chinese and English
  "Commercial connectors" sections (19 `## ` headings each).
- Non-technical stakeholder briefs: `docs/connector-brief.md` and
  `docs/connector-brief.en.md`.

### Commits

| Commit | Content |
|---|---|
| `95b3d60` | feat(connectors): the three adapters, routes, tables, console panel, tests and count re-pins |
| `cdd5f0a` | docs(readme): re-locate the English README console citation |
| `897e5df` | docs: add the Chinese stakeholder brief |
| `4003bf3` | docs: add the English stakeholder brief |

### Not yet verified (stated honestly)

- End-to-end delivery against real Stripe / Shopify / WooCommerce merchant accounts.
- Card rendering on a real relay / node.
- Manually clicking through the console panels in a browser.
- A `docker build` deployment build.
