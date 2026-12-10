# CHANGELOG

Delivery changes for `popopx-service-suite`, newest first. Earlier deliveries are in the git
history and the READMEs.

## v1.2.0 — 2026-12-08

Release preparation for the security-hardening and governance round that landed on `main`
between `v1.1.0` (`e5c5395`) and `2fa3297`. The version is aligned at **1.2.0** in four files
(`gateway/app/__init__.py:12`, `gateway/app/main.py:3828`, `console/package.json:4`, and the
two root entries of `console/package-lock.json`), but **no tag or GitHub Release exists for
this version**: the release chain is still blocked at R10 staging prerequisites. This entry is
the release-to-be record, not a tag announcement.

- **Release CI**: PR #5 (`release/v1.2.0` → `main`) is 8/8 at `d77a8aa` (run `47960654303`);
  the merge commit `2fa3297` passed the post-merge main push CI 8/8 (run `47965745718`).
- **Local verification**: self-test **3622 / 43** on Python 3.9.6 and 3.11.18; pytest **194
  passed**; `git diff --check` clean. The wheel-less tier is **3381 / 40** with the three
  named SKIPPED groups (re-measured 2026-12-09; the 2026-12-08 figures were 3516/40,
  166 and 3307/37 before the runtime-config delivery below).
- **Production interpreter**: CPython 3.11 only (D1). Python 3.9 remains a CI compatibility
  tier; AnyIO 4.12.1 keeps CVE-2026-63374 as a recorded, unaccepted residual risk.
- **No default security switch was turned on**: H5 nonce remains off, card seal remains
  disabled, and the plugin sandbox remains design-only.

### PAP v1 cross-product scheduler (2026-12-10)

Signed cross-product dispatch behind a new protocol hub; no tag, Release or deployment
accompanies this entry.

- **Spec (`docs/PAP-PROTOCOL-V1.md` + `docs/PAP-PROTOCOL-V1.zh-CN.md`)**: the nine-key v1
  envelope (`pap_version`, `task_id`, `source_product`, `target_capability`, `payload`,
  `issued_at`, `expires_at`, `nonce`, `signature`); canonical JSON with sorted keys, `,`/`:`
  separators and UTF-8; Ed25519 over `b"popopx.pap.v1\n"` + the unsigned canonical envelope;
  base64url without padding; integer-only payloads ≤64 KiB and depth ≤12; 15-minute maximum
  lifetime and 5-minute future skew. Includes a published byte-exact test vector.
- **Scheduler (`gateway/app/pap/`)**: registry with immutable `product`/`public_key`
  (re-registering an id is the heartbeat), capability routing across up to 3 candidates,
  delivery of the complete signed envelope unmodified (`X-Popopx-Pap-Version` /
  `X-Popopx-Pap-Task`), replay ledger keyed `(source_agent_id, nonce)` with byte-identical
  idempotency and `409 replayed_nonce`, `task_id`+request-core idempotency and
  `409 task_id_conflict`, `delivery_failed` retry with a fresh envelope (≤8 attempts), derived
  health (90 s / 300 s), a 3-failure circuit closed by a success or a heartbeat, lazily
  computed `timed_out`, and signed once-only callbacks (identical duplicate idempotent,
  different verdict `409 task_state_conflict`, late verdict `409 task_expired`).
- **API and storage**: five admin-gated routes (`POST register`, `GET agents`,
  `POST dispatch`, `GET tasks/{task_id}`, `POST callback`) mapping `PapError` to
  `{"ok": false, "error": …, "detail": …}`; three additive tables (`pap_agents`, `pap_tasks`,
  `pap_replays`) under schema v7 (`PRAGMA user_version` 6 → 7).
- **Console**: 开放生态 → 「PAP 调度」 panel (register/heartbeat form, capability tables,
  dispatch and callback envelope textareas); all five routes declared in the console API
  table, so the drift gate covers them (API 172 entries, 161 call keys, `check:tables` PASS).
- **Counts and gates**: self-test 3622→**3695** / 43→**44** groups (`app.pap` 66 checks with
  the wheel, 58 without; `http_self_test` 93→100), wheel-less 3381→**3439** / 40→**41** with
  the same 3 named SKIPPED groups, pytest 194→**227** (`test_pap.py`, 33 cases), routes
  170→**175** (105 declared, all gated). Re-measured on 3.9.6 and 3.11.18 (both 3695/44);
  ci.yml pins and both READMEs updated in the same change.

### Encrypted runtime config + node pools (2026-12-09)

Operator-editable payment/commerce/booking/alert settings and the SMP/XFTP relay pool move
into an encrypted runtime-config vault behind a root-only admin API, with a build-time preset
fallback for the public-key relay addresses. No tag, Release or deployment accompanies this
entry.

- **Storage (`gateway/app/runtime_config.py` + schema v6)**: a separate `rc1:` envelope
  (AES-256-GCM, key-id-prefixed, HKDF domain-separated from the field vault, AAD bound to
  `scope|name`) seals `runtime_config` rows; `runtime_config_audit` records actor/action/name
  and never a value. Clearing a field deletes its row. The admin token, vault key, DB path,
  public base URL and proxy/host trust stay in the `0600` env file and are refused by name.
- **Precedence (`gateway/app/node_pool.py`)**: per protocol, an explicit `0600`
  `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` value wins, then the encrypted vault row, then the
  compiled preset. Explicit empty means "the gateway does not manage this protocol"; an
  invalid explicit value fails the boot instead of silently falling through; a stored but
  unopenable vault row fails closed and never falls back to the preset.
- **Node hot switch (`agent_bridge`)**: `cmd_get/set_smp_servers` and
  `cmd_get/set_xftp_servers` run a probe → set → read-back-compare state machine over the
  node's ws seam; the applied/pending/failed/unsupported_* state is reported honestly, and
  `NodeCommandError` messages are redacted so no node URI reaches a log or the console.
- **Console (运维 → 加密配置)**: a write-only panel saves secrets and pools through
  `PUT /api/v1/admin/runtime-config` (root-only); the status view returns field names,
  per-field source (`env`/`vault`/`preset`), node/host counts and masked `sha256:` key
  fingerprints — never a secret, URI, host or auth token.
- **Build preset (`scripts/build/inject_node_pool_preset.py`)**: renders the XOR+base64
  preset blob from `--smp/--xftp` values (obfuscation, not secrecy); the public default is
  the `example.invalid` placeholder, so the open-source build carries no real relay address.
- **Staging preflight (`--require-node-pool`)**: reads the vault read-only, honors the same
  three-layer precedence, fails on placeholder/invalid pools and passes when any layer
  supplies a usable one; findings never quote a node URI.
- **Counts and gates**: self-test 3516→**3622** / 40→**43** groups, wheel-less 3307→**3381** /
  37→**40**, pytest 166→**194** (node pool 14, runtime config 11, +3 parametrized module
  suites); ci.yml pins, both READMEs and the audit gate tables updated in the same change.

### Security hardening (2026-12-07)

Audit plus remediation of the gateway's P0 security surface, on top of `e5c5395`. The
engineering record (files, tests, decisions) is `docs/engineering/CHANGELOG.md`, the status
table is `docs/audit/REMEDIATION_TRACKER.md`, and the 16-section report is
`docs/audit/FINAL_REMEDIATION_REPORT.md`. This work is included in the `v1.2.0` preparation;
the release entry does not assert that a tag or deployment exists.

- **Production refuses to start unsafe**: `POPOPX_ENV=production` aggregates every fatal
  finding into one `ConfigError` — missing vault key, admin token under 24 chars, DEBUG
  logging, `*`//0 proxy trust, remote node without `wss` + opt-in, non-https public origin,
  group/world-writable DB dir/file — plus warnings that never echo a secret value.
- **Vault key versioning and rotation**: ciphertext is now `vault2:<key id>:<blob>` with an
  active + old key ring; `vault1:` stays readable; `--migrate-secrets --migrate-dry-run`
  reports before writing, the real run takes an integrity-verified `0600` backup first, and a
  row no configured key opens is never overwritten.
- **Proxy and browser boundaries**: uvicorn trusts `X-Forwarded-*` only for explicitly
  configured proxies; a Host allowlist and same-origin `Origin` check (with `Origin: null`
  refused) close DNS-rebinding/CSRF shapes, and every response — refusals included — carries
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- **Crypto correctness**: envelopes bind an expected epoch (`1..2**31-1`); the card-seal
  preimage escapes its separators and gains an optional freshness window; the cross-language
  fixture tool refuses incomplete fixtures instead of silently skipping the comparison.
- **Bounded input and crash recovery**: JSON bodies are capped at 1 MiB and webhooks at
  512 KiB (plugins 8–64 KiB) with `413 body_too_large` before parsing; schema v4 records
  outbox claim timestamps, so a crash-orphaned `in_flight` row requeues after 10 minutes and
  an exhausted sender is abandoned instead of retried forever.
- **Tests and gates**: round 1 raised self-test 3460→3490 checks / 40 groups, wheel-less
  3271→3281 / 37 and pytest 125→148; the RC review round landed at self-test **3516** / 40,
  wheel-less **3307** / 37 and pytest **166**, including the 8 node-WS/IDNA regressions from
  `a1bab0f`. CI pins and both READMEs updated in the same change; `.env.example` grows to
  70 active keys.

### RC review round (2026-12-07)

- **H5 V2 one-time nonce**: an optional `popopx_nonce` (32 lowercase hex) is appended to the
  HMAC preimage and consumed atomically in the schema-v5 `h5_auth_nonces` table (primary key +
  `BEGIN IMMEDIATE`; a second use answers `nonce: replay`). Default is **off**
  (`POPOPX_H5_REQUIRE_NONCE=0`), and V1 URLs stay byte-identical, so existing iOS clients are
  unaffected. Server-side only; client upgrade and retirement plan in
  `docs/security/H5_AUTH_V2.md`.
- **CSP**: the console is served with a hash-based `script-src` (two inline-script sha256
  digests, no `unsafe-eval`, no external origin); the H5 page is `script-src 'none'`. Verified
  in headless Chrome: both render with zero CSP refusals.
- **Duplicate Host refused**: a request carrying more than one `Host` header answers 400
  `host_duplicate` (RFC 7230 §5.4) in `HostOriginMiddleware`.
- **Fixes found by the per-file re-review**: `web3_bridge_plugin` raised `NameError` on every
  POST (`MAX_BODY_BYTES` → `read_bounded(..., MAX_REQUEST_BODY_BYTES)`); a contact-request log
  line echoed top-level key names (now the sorted key list only, never values); vault
  `migrate_secrets` counted a lost optimistic-lock race as success (rowcount 0 now fails as
  `changed_during_migration`).
- **Dependencies**: `cryptography` 45.0.7 → `>=50.0,<51.0` (clears all seven advisories;
  cp39-abi3 wheels kept; self-test 3516/40 and pytest 166 on 3.9.6 with 50.0.2).
  starlette/anyio/python-dotenv fixes require Python ≥3.10 and were not forced on the 3.9 CI
  tier (per-advisory table in the RC report).
- **Docs**: `docs/security/H5_AUTH_V2.md`, `docs/security/CARD_SEAL_DECISION.md` (seal stays
  disabled), `docs/engineering/PLUGIN_SANDBOX_DESIGN.md` (design only, no container code), and
  `docs/audit/RELEASE_CANDIDATE_REPORT.md`.

## v1.1.0 — 2026-12-05

Tagged at `0708e9d`. Everything between `v1.0.0` (`f727323`, 2026-11-21) and that commit: **27 commits,
116 files, +73,794 / −4,069**. Two threads run through the range — the admin console became a real
frontend on Apple's Liquid Glass, and the credential surface stopped being one super-admin token. The
dated sections below carry the console (`2026-12-04`) and the connectors (`2026-11-30`) in full; this one
is the release summary and records the security work, which had no section of its own.

### Liquid Glass admin console — `0708e9d`

- `console/` is a React 19 + TypeScript + Vite tree built on `glisse` 1.0.2, and it compiles to the single
  self-hosted file FastAPI serves: `gateway/app/static/index.html`, **1,335,990 bytes**, every byte of
  JavaScript and CSS inlined, no external reference, no CDN, no tracking marker. The serving URL, the
  start commands and the port configuration are unchanged.
- **23 panel modules** (`console/src/panels/`): overview, menu/card editor, the **9-plugin** manager
  (`ai_agent`, `alert_ops`, `privacy_sso`, `polls`, `web3_bridge`, `workflow_webhook`,
  `carddav_connector`, `caldav_connector`, `slack_discord`), `pxs_` token management, catalog review,
  connectors, workflows, DAV, runtime and diagnostics.
- The build is gated against the shipped bytes: `node console/scripts/check-tables.mjs` answers
  **API 165 entries · LINKS 2 · call keys 154 · link keys 2 → PASS**, and
  `main.py::console_drift_checks` parses that same contract out of the built file rather than the source.

### Security and compliance — `c9193cb`, `31739db`, `a6c1632`, `95b3d60`

- **A third credential tier** (`gateway/security/scoped_acl.py`): a `pxs_…` token belongs to exactly one
  catalog service and carries an explicit subset of six scopes — `catalog:read`, `catalog:write`,
  `plugin:invoke`, `channel:publish`, `booking:manage`, `metering:read`. No scope implies another, and a
  `catalog:write` naming a different `service_id` is refused as `foreign_service`.
- **Nothing reversible is stored**: `service_tokens` holds only the SHA-256 hex digest plus a
  16-character prefix, and a revoked token is refused by the next request (`reason=revoked`) instead of at
  the next cache expiry.
- **The audit row is anonymous by construction**: `service_token_audit` is eight columns — id, `token_id`,
  `service_id`, `target`, `action`, `outcome`, `reason`, `created_at_ms` — no path, query, header, body or
  IP, and the table is capped at 5,000 rows so an audit trail cannot fill the disk.
- **Plugin traffic is an allowlist**: a token reaches only the plugins it was granted; anything else
  answers `plugin_not_allowed`, and an unregistered prefix answers `unknown_plugin`.
- **The catalog has a review gate, not a self-publish path** (`gateway/marketplace/store.py`): seven
  statuses behind a closed transition table. An owner's only verb is `submit`
  (`draft|rejected → pending_review`) on `/lifecycle`; `approve`, `reject`, `publish` and `suspend` are
  root-token-only on `/api/catalog/services/{id}/review`, `reject` and `suspend` require a reason, and
  every write route is loopback-bound.
- **High-risk actions need a one-shot receipt** (`gateway/presets/action_approval.py`): a `pxaa1.…`
  receipt is HMAC-SHA256 over the canonical task, bound to the `expect_task_id` of the task it answers,
  matched against the stored nonce, and consumed when presented — a replay or a receipt carried across
  orders is refused. The gate is in-process and publishes no HTTP route of its own.
- **Allocation is default-deny** (`gateway/app/compute/authorizer.py`): policy, capability and the user's
  approval must each pass, every refusal carries a named reason and is audited, and approval is matched as
  a JSON shape rather than a truthy value — `{"approved": "yes"}` is a refusal.
- **Retention is enforceable** (`gateway/app/data_lifecycle/`): erase runs on a `task`, `workspace` or
  `expired` scope, and the ZDR presets keep `zero_retention` with inbound scrubbing before the INSERT.
- **Invite links hide their structure**: service and channel invites are HKDF + ChaCha20-Poly1305 sealed
  into `https://popopx.chat/i/v1/<code>`, the gateway mints the link from its own configuration and ignores
  a caller-supplied `uri`, and the log-safe form is ten characters plus an ellipsis.
- **Payment and sync boundaries**: no card-number column exists in the payment schema; inbound webhooks are
  HMAC-verified inside a five-minute window and idempotent by event id; docs pushes strip PII before every
  send and accept only exact hosts from the admin allowlist.
- **Licensing and provenance**: all 65 Python and shell files carry `SPDX-License-Identifier:
  AGPL-3.0-only`; the 37 TypeScript sources under `console/` have no per-file header and are covered by the
  root `LICENSE`. The retired relay domain measures **0** occurrences repo-wide, and fixture or vector
  relay hosts are `example.invalid` only.

### Also in this range

| Commit | Delivery |
|---|---|
| `0aa7e57` | READMEs made section-parallel, install claims corrected |
| `12a5de7`, `ce5f558`, `95f15e9`, `76c2ca0` | macOS production LaunchDaemon installer, node auto-download with SHA-256, deploy exclusions |
| `a6e34bb`, `d2e5367` | runnable channel-rotate example, deterministic throttle-key check |
| `f0eee63` | Node-RED / Activepieces webhook bridge, privacy-preserving CardDAV/CalDAV connectors |
| `79217c4` | inbound triggers queued while the node is offline |
| `a6c1632` | opaque encrypted invite links and QR codes |
| `d68f2d5` | portal features: vault at rest, `pxa_` operator tokens, alert HMAC replay cache |
| `31739db` | ZDR data lifecycle engine and Compute authorization registry |
| `0936491`, `e011bac`, `ec696a4` | GitHub Actions CI — 3.9 + 3.11 + wheel-less tiers, runners pinned to `ubuntu-24.04` |
| `81dabc2`, `63d3345` | inbound work dispatched off the reader task, count re-pins |
| `52389f5` | official presets: Utility Service Account, Zero-Knowledge Channel |
| `dcac229` | open service catalog, anonymous usage metering, booking concierge |
| `c9193cb` | scoped tokens, plugin ACL, catalog review, action approval gate |
| `95b3d60`, `cdd5f0a` | commercial connectors (payments, commerce, docs/sheets) and a citation fix |
| `897e5df`, `4003bf3`, `e8b0eb2` | stakeholder briefs (zh + en) and this changelog |
| `08ae8a9` | English README as default, Chinese moved to `README.cn.md` |
| `0708e9d` | admin console rebuilt on Glisse |

### Verified for this release

- `python -m app.main --self-test` → **3460 checks across 40 groups**, exit 0, no SKIPPED.
- `python -m pytest -q` → **125 passed**.
- `node console/scripts/check-tables.mjs` → **PASS** (165 / 2 / 154 / 2).
- Census: `gateway/app/database.py` declares **59** tables; `.env.example` has **64** active keys;
  `gateway/app/static/index.html` is **1,335,990** bytes.
- CI: `47369839379` at `0708e9d` is green — all four jobs, every step, including the wheel-less tier
  (pinned at **3271 checks / 37 groups** with the three named SKIPPED groups) and the fixed-name `CI Gate`.

### Not verified by this release

- A `docker build` of `gateway/Dockerfile` — the image has never been built here.
- Card rendering against a live `popopx-chat` node or relay.
- Webhook delivery against real Stripe / Shopify / WooCommerce accounts.
- The console clicked through by hand in a browser (the 23 routes are smoke-tested headless, not audited
  visually).
- The macOS installer's `KeepAlive` behaviour under `kill -9` and its `--uninstall` path on a real
  launchd host.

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
