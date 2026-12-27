# CHANGELOG

Delivery changes for `popopx-service-suite`, newest first. Earlier deliveries are in the git
history and the READMEs.

## v1.2.1 — 2026-12-27

Release entry for everything between `v1.2.0` (`894d387`, annotated tag object `da51b11e`) and
the `v1.2.1` release tree. The version is aligned at **1.2.1** in four files / five places
(`gateway/app/__init__.py`, `gateway/app/main.py`, `console/package.json`, and the two root
entries of `console/package-lock.json`). **Released 2026-12-27**: annotated tag `v1.2.1` and a
GitHub Release (not draft, not pre-release) carrying the update tarball,
`release-manifest.json`, its detached Ed25519 signature and `SHA256SUMS`, produced by
`.github/workflows/release.yml` from the published Release event. Publishing is not a staging
acceptance: the R10 staging prerequisites (Environment, host/TLS, isolated database, backup
drill, merchant sandbox, relay, monitoring, execution window — owner-supplied inputs,
`docs/audit/R10_STAGING_MANUAL_INPUT_CHECKLIST.md`) remain
`BLOCKED_STAGING_PREREQUISITES`.

- **Release notes**: [`docs/RELEASE_NOTES_v1.2.1.md`](docs/RELEASE_NOTES_v1.2.1.md)
  compares `v1.2.0` (`894d387`: schema v13, 4624/75, wheel-less 4342/72, pytest 344 across
  26 files, routes 287/357/64) with the release tree (schema v18, 4850/83, wheel-less
  4568/80, pytest 420 across 33 files, routes 316/386/71), states the upgrade boundary
  (verified hot backup before v13 → v18, no database downgrade; v1.1.0 schema 3 still
  auto-migrates through v18 in 15 steps) and the pinned-install policy (production runs the
  `v1.2.1` tag pin plus SHA-256
  `8501b0f5fc275706b94e5796c67b010c1262d974ab278414cbaae90d5e8bf9ca`; `main` is
  developer-only), and carries the explicit not-verified list (Docker image build, live
  BTCPay/on-chain crypto settlement and wallets, real Stripe/Shopify/WooCommerce,
  real-device card rendering, cross-product PAP roundtrip, launchd/systemd update restarts,
  installer node download, live Node-RED/Activepieces/DAV stacks, browser UI pass).
- **Release signing**: no new key ceremony; the production Ed25519 key from 2026-12-13
  (fingerprint `6db88636d56283bcbe159665f77e3b098d530a413280887c014c2d54b34ac436`) verifies
  the manifest, and the private half remains only the `POPOPX_RELEASE_SIGNING_KEY`
  repository secret.
- **Release chain**: `release/rc-2026-12-07` (`c8d4885`) was merged into `main` through
  reviewed PR #33 (normal merge commit `ec71c2e`, tree identical to `c8d4885`); every
  delivery since `v1.2.0` merged through the reviewed 8-check gate with a real non-author
  approval.
- **Final measured tree** (release tree, 2026-12-27): self-test **4850 checks / 83 groups**
  on 3.9.6 and 3.11.18; wheel-less **4568 / 80** on both tiers with the same three named
  SKIPPED groups (`app.crypto_service.crypto_self_test`,
  `app.opaque_invite_codec.opaque_invite_self_test`, `app.main.http_self_test`); pytest
  **420 passed across 33 files**; `--print-routes` declares **316** routes, **71** public,
  **386** total (316 + 70 plugin); schema **v18**; `.env.example` **110** keys; check-tables
  PASS `API 378 · LINKS 5 · call keys 334 · link keys 5`; console static 1,704,723 B
  (sha256 `182bf0f3d79a86c9b05d483e7908bd7de7d7228c807826adca9ae55a492f06d2`).
- **Production interpreter**: CPython 3.11 only (D1); Python 3.9 remains a CI compatibility
  tier whose audited baseline records AnyIO 4.12.1 advisories (CVE-2026-63374,
  CVE-2026-64847; fixed in 4.14.2).
- **No default security switch was turned on**: H5 nonce remains off, card seal remains
  disabled, and the plugin sandbox remains design-only.
- **One-click bundled payment engine and commercial receiving settings.** The bundled
  loopback-only payment engine (`deploy/payment-engine/engine.py`, stdlib
  `ThreadingHTTPServer`, plus a Python 3.11 slim `Dockerfile`) is now provisioned and
  started automatically by `install.sh`, `scripts/quickstart.sh`, `install_ubuntu22.sh`
  and `install_macos.sh`. Ubuntu's default docker mode installs `docker.io`,
  `containerd`, `runc` and `docker-compose-plugin` from the archive unless `--skip-apt`,
  builds `crypto-engine` and runs it under the `payments` Compose profile on an isolated
  bridge publishing only `127.0.0.1:${POPOPX_CRYPTO_ENGINE_PORT:-5005}:8080`; native
  mode adds `popopx-payment-engine.service` (`ENGINE_BIND=127.0.0.1`); macOS adds a
  `com.popopx.payment-engine` LaunchDaemon under `_popopx-pay` (UID 452) with a wrapper
  refusing non-loopback binds. `scripts/payment_engine_local.sh` generates high-entropy
  API, callback and payout secrets in Python into a `0600` file (never printed), exports
  the seven `POPOPX_CRYPTO_*` settings to the gateway, and the setup wizard persists
  installer-exported values verbatim into `.env`; gateway boot idempotently seals them
  into `store_payment_config` so a fresh console opens with 「安全收款通道已就绪」 and
  needs no manual endpoint or key entry. Schema v17 → v18 adds
  `gateway_wallets_json` and `gateway_payout_secret_sealed` via guarded additive
  `ALTER TABLE`. The adapter gains per-coin wallet validation, automatic wallet payout
  after paid settlement, `POST /api/v1/store/admin/payment/gateway/enable` (one-click
  enable from installer credentials) and `POST .../gateway/payout` (immediate transfer
  of settled balance), with `sweep_capability` reported as `auto_wallet_payout`. The
  `#store` console receiving panel is rebuilt for merchants: a top
  「安全收款通道已就绪」 badge with 「一键启用收款服务」 when not initialized, per-coin
  checkboxes for USDT-TRC20 / USDT-POLYGON / BTC / LTC with the merchant's own wallet
  address (一键粘贴, format-friendly validation, save-and-take-effect), the plain-language
  note 「顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预」, developer fields
  folded under 「高级接入设置（一般无需修改）」, and a 「收款到账与自动转入」 card with
  「立即转入我的钱包」 and a 「更新安全凭据」 dialog; zero upstream-brand leakage remains
  in the built static console and public API responses. Routes 384 → 386 (declared
  314 → 316; public 71 unchanged). Counts: self-test **4850 / 83** wheeled and
  **4568 / 80** wheel-less (3 named SKIPPED groups; `app.config` 260→261 pins the
  numeric default), pytest **420 passed** across 33 files (`test_shkeeper_gateway.py`
  5→8, new `test_payment_engine.py` 2, `test_setup_wizard.py` 13→14), schema v18,
  `.env.example` 110 keys. Caveats: upstream on-chain settlement is exercised only over
  injected transport and the bundled engine over real local HTTP with a JSON state file
  — no live upstream node or real wallet was used; the console was verified by typecheck,
  build, drift gate and white-label scan, not a browser UI pass.

- **Self-hosted crypto payment gateway (`selfhosted_crypto`, white-label).** Adds a
  self-hosted on-chain payment adapter for merchants running an independent upstream
  instance on a loopback or isolated intranet address. `store_payment_config` widens its
  provider CHECK to `selfhosted_crypto` (a legacy `shkeeper` alias normalizes to it and is
  never echoed) and gains `gateway_base_url`, `gateway_api_key_sealed`,
  `gateway_webhook_secret_sealed`, `enabled_assets_json`, `gateway_status_json`,
  `gateway_checked_at_ms` and `gateway_sweep_json`. Base URLs are validated to safe
  loopback/private/link-local/intranet HTTP(S) origins (`invalid_gateway_base_url` refuses
  public hosts, userinfo, paths, queries, fragments and other schemes); the API key and
  webhook secret are Vault-sealed, returned only as `has_*` flags/masks, preserved when a
  later save leaves them blank, and rotated through a dedicated admin call with fresh
  credentials. Enabled assets are `USDT-TRC20`, `USDT-POLYGON`, `BTC`, `LTC`,
  `USDT-ERC20`, `ETH` and `TRX`. A quote for an enabled method announces
  `payment_channels: []`/`payment_assets`; order creation asks the upstream node for one
  invoice per asset and stores a `store_crypto_channels` row (address, exact crypto amount,
  `tron:`/`ethereum:`/`bitcoin:`/`litecoin:` payment URI, expiry, external id
  `<order_id>:<asset>`); the order view exposes `payment_channels` and a suite-hosted
  `GET /checkout/{order_id}` page served script-free under `H5_CSP` — no upstream URL,
  key, error body or brand ever reaches the buyer or API response. The new callback
  `POST /api/v1/store/payment/crypto-gateway/callback` checks the API key in constant
  time against the Vault-decrypted credential, enforces a 300 s timestamp window and
  `HMAC-SHA256("<timestamp>." + raw body)` (neutral `X-Gateway-*` header aliases accepted),
  validates coin/fiat/`paid`/amount claims, answers `202` for acknowledged events, settles
  exactly once across duplicate callbacks, marks a second paid coin channel without a
  second settlement, and records only sanitized reason codes in
  `store_crypto_webhook_audit`. Admin routes `GET
  /api/v1/store/admin/payment/gateway/status`, `POST …/gateway/test` and `POST
  …/gateway/rotate` report per-coin neutral states 节点就绪 / 区块同步中 / 节点离线, recent
  invoices and a test-invoice capability probe; upstream failures collapse into
  `gateway_unavailable` / `gateway_auth_failed` / `gateway_request_failed` /
  `asset_unavailable`; the cold-wallet sweep policy is stored locally and reported as
  `manual_node_setup`. The `#store` console gains a folded four-step configuration wizard
  (isolated node + rules; masked API/webhook keys with one-click callback URL copy; sweep
  destination/threshold and asset toggles; one-click 测试连接), a per-coin status badge
  dashboard, recent invoice stream and key-rotation dialog, with zero upstream-brand
  leakage in the built static console. Schema v16 → v17 adds the two tables and columns
  through an idempotent migration. Routes 379 → 384 (declared 309 → 314; public 69 → 71).
  Counts: self-test **4849 / 83** wheeled and **4567 / 80** wheel-less (3 named SKIPPED
  groups; new stdlib group `commerce.shkeeper_adapter` 22), pytest **414 passed** (new
  `test_shkeeper_gateway.py` 5 cases; self-test gate 82→83).
- **Video channel, signed H5 player and dual-frame broadcast/notify cards.** A merchant can
  publish video content on top of a pairwise connection: `POST
  /api/v1/admin/business/videos`, `GET /api/v1/admin/business/videos` and `POST
  /api/v1/admin/business/videos/{video_id}` create, list and edit/publish items (title,
  description, `cover_url`, duration, an opaque media reference such as `xftp://…`,
  optional `required_item_id` naming a `digital_entitlement` item). Raw media bytes are
  never stored: the reference is sealed (`vault1:`/`vault2:` when the vault is enabled,
  else a keyed `vref_` HMAC handle) and only exposed to entitled customers. Listed
  videos merge into `GET /api/v1/business/catalog` and `/api/v1/business/mine` as signed
  `video_content` cards (the eighth `popopx.business.card.v1` type); free items are
  unlocked immediately, paid items stay `locked: true` without a media reference or
  player URL until the customer holds the matching `suite_entitlements` capability.
  `GET /api/v1/business/videos/{video_id}` returns `media_access_ref`, a relative
  `player_url` and a five-minute `vht1.` ticket; `GET /h5/video/{video_id}?ticket=…`
  serves a script-free H5 shell under the strict `H5_CSP` (`script-src 'none'`,
  `frame-ancestors 'none'`) and refuses tampered, wrong-video and expired tickets with
  named errors. Broadcast campaigns and event pushes are dual-frame: the first text
  frame is the summary, the second is the canonical signed card. `POST
  /api/v1/admin/broadcast` accepts optional `merchant_id`, `card_type`
  (`video`/`video_content` or `product`/`catalog_item`) and `subject_id`; the card is
  built and signature-verified at enqueue time (`403 card_belongs_to_another_merchant`,
  `409 video_not_listed`/`item_not_listed`, `404 video_not_found`/`item_not_found`),
  then delivered through the same 1–600/min smooth pacing with per-delivery and
  idempotent `notify_events` card outcome records. The console gains a video channel
  panel with create/edit/publish and H5 player links, plus broadcast second-frame card
  selectors. Schema v15 → v16 adds `biz_video_items` and
  `broadcast_campaigns.merchant_id`/`card_json` through guarded additive migration.
  Routes 374 → 379 (declared 304 → 309; public 67 → 69). The node bridge now passes
  `proxy=None` for loopback node WebSocket URLs when the installed `websockets` supports
  the option (15+ enables environment/system proxy discovery and a macOS system proxy
  that does not exempt `127.0.0.1` otherwise hijacks the handshake), while remote URLs
  keep the default. Counts: self-test **4827 / 82** wheeled and **4545 / 79** wheel-less
  (3 named SKIPPED groups; protocol layer +4, `app.broadcast` 15→22, `business.cards`
  25→28, `business.engine` 31→33, new `business.video_channel` 31, `app.agent_bridge`
  148→151), pytest **408 passed** (new `test_video_mall_e2e.py` 7 cases;
  `test_node_autodeploy.py` 5→6; self-test gate 81→82).
- **Store payments: `direct_address`, one-click BTCPay auto-provision and the embedded
  Store & Watch-Only Wallet manager.** The store gains a fourth provider,
  `direct_address`: the merchant saves a wallet/Lightning address, an optional
  network/coin label (`BTC-CHAIN` / `LIGHTNING` / `CUSTOM`) and optional static
  instructions (≤ 500 characters, control characters stripped), with no `endpoint_url` or
  `webhook_secret`; the config echoes read-only fields without secrets. Quotes, orders,
  buyer notifications and bound chat pushes carry the address, network and instructions,
  and the merchant's existing pay action accepts a transfer reference or the quick-confirm
  `direct:<order_id>`, settling to `paid` and pushing `order_paid` through the notify hub.
  `POST /api/v1/store/admin/payment/btcpay/auto-provision` validates a read-only
  `xpub`/`ypub`/`zpub`/`tpub`/`vpub` locally — `xprv`/`zprv`/WIF/hex/mnemonic material is
  refused as `private_key_refused` before any network call — requires a reachable
  `public_base_url`, then runs five Greenfield calls against `POPOPX_BTCPAY_PUBLIC_URL`:
  create the user, create the store, bind and enable the BTC-CHAIN watch-only wallet, mint
  a store-scoped least-privilege API key (`btcpay.store.cancreateinvoice` +
  `canviewinvoices` + `canviewstoresettings` + `canmodifystoresettings`, each suffixed with
  `:<store_id>`) and register an `InvoiceSettled` webhook (`specificEvents`) back to this
  gateway; the API key is vault-sealed,
  the webhook secret is never echoed, `btcpay` is added to `payment_methods`, and an unset
  `POPOPX_BTCPAY_PROVISION_ADMIN_KEY` answers `503 btcpay_provision_not_configured` with a
  clear message while manual and direct-address modes keep working. Three admin proxies
  use the saved store key: `GET`/`PUT /api/v1/store/admin/payment/btcpay/wallet` returns
  masked pubkey state, the first three derived addresses and hot-swaps the wallet, and
  `GET /api/v1/store/admin/payment/btcpay/invoices` returns the latest 20 invoices with
  sanitized fields and relative checkout links; neither API key nor webhook secret is ever
  returned. The payment callback also accepts BTCPay's native `BTCPay-Sig: sha256=<hex>`
  alongside the legacy `X-Popopx-Signature`. The `#store` console gains Chinese payment
  method toggles (zero-server `direct_address` recommended), a dynamic provider form, the
  BTCPay one-click card with an advanced manual fold, the 「我的 Store 与收款钱包（非托管
  只读）」 card with three-address verification, wallet replacement dialog, refreshable
  invoice table, and direct-address order instructions with quick-confirm. Schema v14 → v15
  rebuilds the `store_payment_config` singleton to widen the provider CHECK and add the
  direct/btcpay-binding columns, copying existing rows dynamically with
  `foreign_key_check` before COMMIT. Routes 370 → 374 (declared 300 → 304; public
  unchanged at 67). New keys: `POPOPX_BTCPAY_PUBLIC_URL`,
  `POPOPX_BTCPAY_PROVISION_ADMIN_KEY` (`.env.example` 101 → 103 keys). Counts: self-test
  **4777 / 81** wheeled and **4495 / 78** wheel-less (3 named SKIPPED groups: storefront
  +6, trading +6, new `commerce.btcpay` 15), pytest **399 passed** (new
  `test_store_payments.py` 13 cases).
- **Merchant workbench for `#store`: first-screen status, safe money input, row-level order
  actions and buyer progress notices.** The console's store panel is rebuilt around merchant
  practice: profile/products/orders load in parallel behind a top strip that answers
  open/closed and chat funnelling (one-click 「设为营业中」, copyable trigger phrases, jump to
  the connect-card sender; the guidance states a customer must redeem the connect card
  before keyword replies or chat progress can reach them). Product prices are typed in yuan
  and converted to integer minor units by digit-shift — `5.00` becomes 500, never a
  truncated 5 — with illegal input refused; products gain `status` (active/archived) row
  toggles and `description`, digital products default to sufficient stock, and every save
  echoes the full body so a toggle cannot wipe `metadata`. Orders filter to the five
  reachable states and act per row: detail, pay, fulfil through a form (license/tracking/
  note assembled to JSON, gift cards issue with the one-time `claim_secret` highlighted in
  a copyable dialog), refund, cancel and the one-shot address reveal all behind second
  confirmations. Trading now writes buyer progress rows (`order_paid` / `order_fulfilled` /
  `order_refunded` / `order_cancelled`) to `store_notifications` in the same transaction
  and, when the order's `pairwise_uid` is bound to a chat contact, pushes the same progress
  line through the notify hub; neither carries delivery material and idempotent replays
  push nothing. The buyer drill, directory and ledger fold into a default-collapsed
  developer-tools section. Routes unchanged (370 / 300 / 67). Counts: self-test
  **4750 / 80** wheeled and **4468 / 77** wheel-less (3 named SKIPPED groups), pytest
  **385 passed** (new E2E D walks queue ordering, replay silence, and chat push only for a
  bound contact).
- **Embedded chat node auto-hosting: server-initiated pushes, broadcast and CLI auto-replies.**
  `install.sh` (and `install_ubuntu22.sh --with-node`) now fetch the official open-source
  `popopx-chat` release binary for the host's OS/CPU, verify its SHA-256 against the release
  metadata (a mismatch deletes the download and aborts; a network failure degrades with a
  warning instead), install `./bin/popopx-chat-cli` with its provenance digest, and launch it
  on `127.0.0.1:5225` with identity and database under `./data/cli-node` (`0700`). The
  first-run profile is minted from `POPOPX_SERVICE_NAME` (`--user-display-name`), so the
  gateway's first dial succeeds with no manual onboarding and `node_connected` turns true;
  `POPOPX_INSTALL_CLI_NODE=false` opts out, `POPOPX_CLI_NODE_BIN` points at a self-built
  binary. On systemd hosts the integration is two units — `popopx-node.service` plus the
  gateway unit gaining `Wants=`/`After=` on it (native installs default on, Docker off).
  With the node up, the full loop works: order/payment/booking-redemption events push a
  text sentence plus the signed `popopx.business.card.v1` object as a second frame into the
  follower's chat (idempotent per event key; `notify_events` records `sent`/`queued`/
  `failed`/`skipped`, and queued frames replay from the outbox on reconnect); broadcast
  campaigns pace sends with a persisted anchor (1–600/min, pause/resume/cancel, per-contact
  delivery rows) so a restart neither forgets nor bursts; keyword auto-reply rules
  (seed: 商城/预约/订单/帮助) answer bound followers with their own signed cards and
  everyone else with the connection-guidance sentence, editable via
  `GET`/`POST /api/v1/admin/auto-reply` and the console's new 「通知与广播 · 自动回复」
  panel (campaigns, notify log, rule editor, connect-card push). The wizard's step 3 and the
  console's 设置 → 网关与隐私 panel show live node status with a re-check and the
  degradation guidance (`/api/v1/diagnostics` carries `bridge.connected`). Schema v13 → v14
  (six tables: `biz_connect_contacts`, `biz_contact_bindings`, `notify_events`,
  `broadcast_campaigns`, `broadcast_deliveries`, `auto_reply_rules`). Routes 360 → 370
  (declared 290 → 300; public unchanged at 67). No new `.env` template keys (101 unchanged;
  the node/install switches are installer-side). Counts: self-test **4750 / 80** wheeled and
  **4468 / 77** wheel-less (3 named SKIPPED groups), pytest **383 passed**.
- **Zero-IP-Retention privacy mode (`POPOPX_PRIVACY_NO_IP_LOG`, default on) + embedded
  Cloudflare Tunnel guide.** An outermost ASGI layer overwrites `scope["client"]` with
  `("0.0.0.0", 0)` and strips every source-IP request header for HTTP and WebSocket
  scopes before `admin_gate`, the router, rate limiters, audit writes or exception
  records can observe them; protocol headers (Host, X-Forwarded-Proto/-Host, Cookie)
  stay intact, and the pre-redaction loopback fact feeds the catalog's local-writes
  rule (the `0.0.0.0` placeholder would otherwise break it). `POPOPX_PRIVACY_NO_IP_LOG=0`
  keeps the legacy IP behavior byte for byte. The wizard's step 2 gains the pre-checked
  「零 IP 留存隐私模式（推荐）」 switch plus a bilingual, one-click-copy Cloudflare
  Tunnel walkthrough (quick-tunnel commands, Zero Trust named-tunnel steps, Public
  Hostname `HTTP 127.0.0.1:8787`), mirrored in the console's 设置 → 网关与隐私 panel;
  the diagnostics config reports the posture. New key: `POPOPX_PRIVACY_NO_IP_LOG`
  (`.env.example` 100 → 101 keys). Counts: self-test **4704 / 77** wheeled and
  **4422 / 74** wheel-less, pytest **375 passed**.
- **Browser setup wizard (`/setup`): zero terminal configuration.** An unconfigured boot
  (default `POPOPX_ZERO_CONFIG=auto` with a missing/weak admin token or public base URL)
  now enters Setup Mode instead of erroring out or silently minting: the gateway serves the
  wizard page, `/api/v1/setup/status`, `/api/v1/setup/apply` and the health probes, and
  answers `503 setup_required` everywhere else until the wizard finishes. The one-time setup
  code prints once and lives `0600` in `.setup-state.json`; a direct-loopback browser may
  skip it, proxied requests never may. The three wizard steps (security → access mode →
  optional BTCPay/node) validate and write the complete atomic `0600` `.env` (all 100
  template keys), probe it through the real `load_config`, generate/hand over the admin
  token once, and hot-switch the same process into the full gateway; a second apply is
  permanently `403 setup_already_completed`. Access modes: `public_domain` (https origin →
  production env behind nginx), `tunnel` (Cloudflare named token or quick tunnel) and
  `lan` (detected LAN address, `0.0.0.0` bind). New keys:
  `POPOPX_CLOUDFLARED_TOKEN`, `POPOPX_CLOUDFLARED_MODE`, `POPOPX_BTCPAY_STORE_URL`,
  `POPOPX_BTCPAY_STORE_ID`, `POPOPX_BTCPAY_API_KEY` (`.env.example` 95 → 100 keys). New
  root `install.sh` (checkout or `curl | bash`) goes from zero to the wizard in one
  command. A configured deployment (strong token + production base URL) keeps its exact
  old behavior; `POPOPX_ZERO_CONFIG=on` keeps the release-1.x silent bootstrap. Routes
  357 → 360 (declared 287 → 290, public 64 → 67). Counts: self-test **4686 / 76** wheeled
  and **4404 / 73** wheel-less, pytest **359 passed**.
- **Connect URIs carry `&gateway=` by default.** `popopx://service/<service_id>` connect
  URIs now append `&gateway=<percent-encoded origin>`: `POPOPX_BUSINESS_GATEWAY_URL` when
  set (trailing slashes trimmed), otherwise the trimmed `POPOPX_PUBLIC_BASE_URL`;
  `off`/`none` switches the parameter off, and `POST …/merchants/{id}/complete` may override
  it per call with `{"gateway": "https://…"}` or `{"gateway": ""}`. A non-http(s) value is
  refused with 400 `invalid_gateway_url` before any channel token is minted. New key:
  `POPOPX_BUSINESS_GATEWAY_URL` (`.env.example` 94 → 95 keys). Counts: self-test
  **4639 / 75** wheeled and **4357 / 72** wheel-less, pytest **345 passed**.

## v1.2.0 — 2026-12-13

Release entry for everything between `v1.1.0` (`e5c5395`, annotated tag object `2b38c10`) and
the `v1.2.0` release tree. The version is aligned at **1.2.0** in four files / five places
(`gateway/app/__init__.py`, `gateway/app/main.py`, `console/package.json`, and the two root
entries of `console/package-lock.json`). **Released 2026-12-13**: annotated tag `v1.2.0` and a
GitHub Release (not draft, not pre-release) carrying the update tarball,
`release-manifest.json`, its detached Ed25519 signature and `SHA256SUMS`, produced by
`.github/workflows/release.yml` from the published Release event. Publishing is not a staging
acceptance: the R10 staging prerequisites (Environment, host/TLS, isolated database, backup
drill, merchant sandbox, relay, monitoring, execution window — owner-supplied inputs,
`docs/audit/R10_STAGING_MANUAL_INPUT_CHECKLIST.md`) remain
`BLOCKED_STAGING_PREREQUISITES`.

- **Release notes**: [`docs/RELEASE_NOTES_v1.2.0.md`](docs/RELEASE_NOTES_v1.2.0.md)
  compares `v1.1.0` (`e5c5395`: schema v3, 3460/40, wheel-less 3271/37, pytest 125) with the
  release tree (schema v13, 4624/75, 4342/72, pytest 344), states the upgrade boundary
  (verified hot backup before v3 → v13, no database downgrade) and the pinned-install policy
  (production runs the `v1.2.0` tag pin plus SHA-256; `main` is developer-only), and carries
  the explicit not-verified list (Docker image build, real Stripe/Shopify/WooCommerce,
  real-device card rendering, cross-product PAP roundtrip, launchd/systemd update restarts,
  `--with-node` real download, live Node-RED/Activepieces/DAV stacks).
- **Release signing key ceremony (2026-12-13)**: the built-in verifying key was replaced with
  the production Ed25519 key (fingerprint
  `6db88636d56283bcbe159665f77e3b098d530a413280887c014c2d54b34ac436`); the private half is
  stored only as the `POPOPX_RELEASE_SIGNING_KEY` repository secret and never entered the
  tree. A local sign → verify roundtrip against the embedded key passed before publication.
- **Release chain since the RC**: PR #5 (`release/v1.2.0`, head `d77a8aa`, run `47960654303`
  8/8 → merge `2fa3297`) certified the security-hardening round; every later delivery below
  merged through the same 8-check gate with a real non-author approval (PRs #9–#20).
- **Final measured tree** (release tree, 2026-12-13; counts unchanged since 2026-12-12):
  self-test **4624 checks / 75 groups** on 3.9.6 and 3.11.18; wheel-less **4342 / 72** on
  both tiers with the same three named SKIPPED groups (identity
  `4342 + 11 + 50 + 123 + 31 + 32 + 18 + 4 + 2 + 8 + 3 = 4624`); pytest **344 passed across
  26 files**; `--print-routes` declares **287** routes, **64** public, **357** total
  (287 + 70 plugin); schema **v13**; `.env.example` **94** keys; check-tables PASS
  `API 352 · LINKS 2 · call keys 316 · link keys 2`; console static 1,553,348 B.
- **Production interpreter**: CPython 3.11 only (D1). Python 3.9 remains a CI compatibility
  tier; AnyIO 4.12.1 keeps CVE-2026-63374 as a recorded, unaccepted residual risk.
- **No default security switch was turned on**: H5 nonce remains off, card seal remains
  disabled, and the plugin sandbox remains design-only.

### Release readiness: health probes, ops docs, community governance (2026-12-12)

Two public probes split the two questions a restart-vs-drain decision needs, and the release
documentation and community files were brought up to the tree's actual state. No tag, Release
or deployment accompanied that round; the tag was cut later, on 2026-12-13.

- **`GET /health/live`** answers `200 {"status":"live","version":"1.2.0"}` whenever the process
  and event loop respond; a monkeypatched `sqlite3.OperationalError` from the real query path
  does not fail it, because restarting a database problem only loops.
- **`GET /health/ready`** runs `SELECT 1` and reads `PRAGMA user_version`; a raising database
  answers `503 database_unavailable`, a schema other than this code's `SCHEMA_VERSION` answers
  `503 schema_mismatch` with both versions, and only a matching pair answers
  `200 {"status":"ready","schema_version":13}`. Fail-closed on every exception.
- **Wiring**: `docker-compose.yml` now restarts on `/health/live` (readiness is for load
  balancers, not the container restart gate); both probes are in `PUBLIC_ROUTE_KEYS` and the
  console drift gate gained an explicit `CONSOLE_MACHINE_ONLY` exemption instead of inventing
  operator buttons for machine endpoints. Seven pytest cases (`test_health_probes.py`) cover
  the exact bodies, the security headers, both failure modes and the public/gating inventory.
- **`docs/PRODUCTION_CHECKLIST.md`**: the ten `POPOPX_ENV=production` refusal conditions in
  one table with a read-only preflight command; probe semantics; H5 V2 nonce enable/rollback
  steps (default off), Card Seal "not enabled, no switch", plugin default-on/off table; vault
  key rotation dry-run → apply with exit codes 0/1/3; verified-backup restore runbook;
  `popopx-suite update status|check|apply|update|daemon` quick reference; single-instance
  boundary.
- **`docs/ECOSYSTEM_BOUNDARIES.md`**: one boundary table plus a selection table for Service
  Suite / Bot Studio / Mac Node / POPOPX Embedded (PECS) / clients; the loopback-only node
  relationship and the "builtin identity ≠ bundled code" clarification; six common
  misunderstandings, including the release status of 1.2.0 (then untagged; released
  2026-12-13) and the unsigned cards.
- **`docs/EXAMPLES_AND_REJECT_CODES.md`**: workflow outbound/inbound HMAC examples with a
  raw-byte-capturing Node-RED middleware and an Activepieces code step (including the
  re-serialization caveat), CardDAV/CalDAV probes, a runnable stdlib-only MCP anonymous-buyer
  client for the five store tools, and reject-code tables (gift card, booking, quote, MCP,
  business) whose code/status pairs were diffed against the actual `StoreError`/`BusinessError`
  raises.
- **`docs/operations/DATABASE_MIGRATION.md`** caught up from schema 11 to 13, with the v12
  additive `biz_*` bookmark and the v13 guarded `revoked_reason` column added to the table and
  to the verification commands.
- **Community governance**: root `SECURITY.md` (private GitHub advisories, response targets,
  in/out of scope, and an explicit "what we do not claim" crypto baseline);
  `.github/ISSUE_TEMPLATE/bug_report.yml` and `protocol_compat.yml` with secret-redaction and
  private-security confirmations; `config.yml` disables blank issues and routes security to
  the advisory channel; both READMEs now name the product in the trademark boundary and point
  security reports at `SECURITY.md`.
- **Counts and gates**: routes 285→**287** declared, 355→**357** total, 62→**64** public; pytest
  337→**344** (health probes 7, 26 files); ci.yml re-pinned to `^344 passed`; self-test counts
  unchanged (4624/75 wheeled, 4342/72 wheel-less) because no `check()` was added.

### Customer self-service disconnect (2026-12-12)

PR #18 (`d0a6d7a1` → `ff79fc09`): the customer can close the relationship without the merchant.

- `POST /api/v1/business/connect/disconnect` resolves the presented pairwise/session pair,
  accepts an already-revoked token so a retry can read its receipt, refuses a forged token with
  `401 business_session_invalid` and another pair's id with `403 business_session_scope_mismatch`
  before any mutation, and acts only on the token row's own pair.
- One step revokes every active consent of that pair with `revoked_at_ms` plus the new v13
  `revoked_reason` (optional `{"reason": …}` body, empty body valid), cascades session tokens
  and referenced entitlements, and leaves the merchant channel token untouched. A replay
  answers the original `200` receipt with no second event.
- Consent and disconnect audit rows are hash-chained in `detail_json`
  (`entry_hash = sha256(prev_hash | canonical core)`, genesis 64 zeros);
  `business.consents.verify_audit_chain(db)` re-walks and raises at the first break.
- Schema v13 is one guarded `ADD COLUMN` with a constant default (no rebuild). Counts:
  self-test **4624/75**, wheel-less **4342/72**, pytest **337** (business E2E 6), routes
  **285/355/62**; PR run `48937456773` and post-merge push run `48939518784` both 8/8.

### Business commerce and workflow suite (2026-12-12)

PR #17 (`0662dc7` → `6698b1c`): a merchant-facing suite on top of the store node.

- `gateway/business/` gains thirteen modules: pairwise `pw_` merchant/customer identity,
  signed merchant cards (`popopx.business.card.v1`), catalog/cart/orders/after-sales, booking
  and quote passthroughs, an AI support seam, ERP inbound with the merchant's HMAC key, and
  digital settlement through the Service Suite ledger.
- Zero-config first boot mints the merchant identity/signing seed; `scripts/quickstart.sh`
  walks the flow. Schema v12 adds the `biz_*` tables additively (foreign-key check bookmarked).
- Counts at merge: self-test **4605/75**, wheel-less **4323/72**, pytest **335**, routes
  **284 / 354 / 61**; a `docker build` of the image was not run.

### Signed auto-update (2026-12-12)

PR #16 (`942119f` → `cf0a2f8`): `popopx-suite update` is a signed transaction, not `git pull`.

- Manifest `popopx.release.manifest.v1`; Ed25519 signature verified over the raw bytes
  **before** JSON parsing; at merge time the built-in public key was an explicit ceremony
  placeholder (replaced by the production key in the 2026-12-13 ceremony above), so the
  channel fails closed until a real key is in place.
- Fetch → verify → gate (`schema_too_old`) → streamed size + SHA-256 → SQLite hot backup
  (`integrity_check`, 0600, `O_EXCL`) → atomic `releases/<ver>` + `current` switch (or legacy
  rename switch) → argv restart → `/healthz` version probe → automatic rollback with per-step
  `rollback_failed`. Hash-chained JSONL audit; pid-checked single-node lock; no downgrade.
- CLI `status|check|apply|update|daemon`; `status` works offline. `release.yml` builds and
  uploads assets but never creates a GitHub Release. Counts: **4345/64**, wheel-less
  **4063/61**, pytest **320**. Unverified: a live release event and launchd/systemd restarts.

### Service Suite 2.0 (2026-12-12)

PR #15 (`589e8e5` → `376b4dd`): independent service identity, entitlements and metering.

- Service identity/keys/sessions, a package registry with review/publish/rollback, public
  directory and plans, subscriptions with a payment webhook, signed entitlements
  (issue/verify/delegate/consume/revoke), meter prices/usage/reservations, settlement and
  reconciliation, encrypted channel open/rotate/revoke/close, and the adapter supervisor with
  signed service credentials.
- Twenty-one `suite_*` tables land additively under schema v11. Counts: **4270/61**,
  wheel-less **3988/58**, pytest **310**, routes **229/299/37**.

### Booking and gift cards (2026-12-12)

PR #14 (`6df7cc5` → `688d820`): slot booking and bearer gift cards on the store node.

- Weekly schedules, generated slots with capacity/buffer, holds with expiry recycling,
  confirm/cancel/reschedule, one-time check-in credentials; bearer gift cards mint, claim,
  redeem for orders, refund/revoke with balance invariants and one-time payment idempotency.
- Schema v10 widens four CHECK vocabularies via the table-rebuild procedure. Counts:
  **3951/53**, wheel-less **3669/50**, pytest **293**.

### Independent store node (2026-12-12)

PR #13 (`e2a3d20` → `5caa4f8`): a self-hosted store without a central account system.

- `gateway/commerce/`: storefront identity, Ed25519-signed quotes and orders (verified before
  parse), federation directory paths, the five anonymous-buyer MCP tools, and the immutable
  `PlatformLedger` (reserve → capture → refund in `BEGIN IMMEDIATE` transactions with
  idempotency keys and price snapshots).
- Schema v9 adds seventeen tables; the batch added 37 declared routes (150 total, 220 with
  plugins). Commercial billing defaults to the voucher-compatible mode and only deducts when
  explicitly enabled. Counts: **3903/51**, wheel-less **3621/48**, pytest **284**.

### P1 agent identity and vault hardening (2026-12-11)

PR #11 (`c691b74` → `f4cc4a4`) plus the docs-only citation fix PR #12 (`7a42671` → `ebc05ad`).

- `pxag_` agent credentials with six closed scopes and route-exact matching (hash + prefix
  only, no plaintext); pull transport leases (`pls_…`, ack requires the lease); SSRF-pinned PAP
  delivery (metadata/link-local always refused, private only with an explicit opt-in);
  one-shot `pxca1.` compute approvals consumed in the allocation transaction; periodic
  weak-vault-key refusal in production.
- Known gaps stay labelled: no credential expiry (revoke-only), no organization routes,
  `agent_grants` unwired, single-instance scheduler. Counts: **3780/46**, wheel-less
  **3501/43**, pytest **266**.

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

Tagged at `e5c5395` (annotated tag object `2b38c10`); the console rebuild is `0708e9d`, one
`chore(release)` commit before the tag. Everything between `v1.0.0` (`f727323`, 2026-11-21) and
the console rebuild: **27 commits, 116 files, +73,794 / −4,069** (`f727323..0708e9d`); the tag
adds the release commit itself. Two threads run through the range — the admin console became a real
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
