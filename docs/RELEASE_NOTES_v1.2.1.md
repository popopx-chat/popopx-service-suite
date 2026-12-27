# RELEASE NOTES — v1.2.1 (2026-12-27)

**Status: released 2026-12-27.** Annotated tag `v1.2.1` plus a GitHub Release (not draft, not
pre-release) carrying `popopx-service-suite-1.2.1.tar.gz`, `release-manifest.json`, its
detached Ed25519 signature and `SHA256SUMS`. The version string is aligned at `1.2.1` in four
files / five places (`gateway/app/__init__.py`, `gateway/app/main.py`, `console/package.json`
and the two root entries of `console/package-lock.json`). The release was published on
explicit owner authorization; **R10 staging admission remains
`BLOCKED_STAGING_PREREQUISITES`** (`docs/audit/R10_STAGING_MANUAL_INPUT_CHECKLIST.md`) — a
published Release is not a staging acceptance and not a production deployment.

中文：`v1.2.1` 已于 2026-12-27 打 annotated Tag 并发布 GitHub Release（非 Draft、非
Pre-release），资产含更新归档、`release-manifest.json`、其 Ed25519 分离签名与
`SHA256SUMS`。R10 staging 前置项（Environment、主机/TLS、隔离 DB、备份演练、商户沙箱、
relay、监控、执行窗口）仍未完成，状态 `BLOCKED_STAGING_PREREQUISITES`——发布不等于预发或
生产验收。

- Release tree: the commit peeled from annotated tag `v1.2.1` (the tag object and peeled
  commit are shown on the GitHub Release page).
- Signing: no new key ceremony; the production Ed25519 key from 2026-12-13 remains in use.
  Built-in verifying key fingerprint `sha256(public)` =
  `6db88636d56283bcbe159665f77e3b098d530a413280887c014c2d54b34ac436`. The private half
  exists only as the `POPOPX_RELEASE_SIGNING_KEY` repository secret.
- Previous release: `v1.2.0`, annotated tag object `da51b11e`, peeled commit `894d387`,
  published 2026-12-13T00:39:04Z.

## What changed since v1.2.0

| Area | v1.2.0 (`894d387`, 2026-12-13) | v1.2.1 (2026-12-27) |
|---|---|---|
| SQLite schema | **v13** | **v18** (five automatic, guarded migration steps v14–v18; see the upgrade boundary below) |
| Self-test | 4624 checks / 75 groups | **4850 / 83** wheeled; **4568 / 80** wheel-less with 3 named SKIPPED groups |
| pytest | 344 passed across 26 test files | **420 passed** across 33 test files |
| Routes | **287 declared / 357 total / 64 public** | **316 declared / 386 total / 71 public** |
| Setup and onboarding | `scripts/quickstart.sh`, silent first-boot key minting, 3-step storefront wizard, eight industry templates, console sandbox | browser setup wizard `/setup` and root `install.sh` (no silent minting by default; one-time setup code, direct-loopback exemption, atomic `0600` `.env`, same-process hot switch); connect URIs carry `&gateway=` by default; one-command paths auto-provision the bundled loopback payment engine |
| Privacy | — | zero-IP-retention privacy mode (`POPOPX_PRIVACY_NO_IP_LOG`, default on; outermost ASGI redaction for HTTP and WebSocket, `=0` keeps byte-identical legacy behavior) plus a bilingual Cloudflare Tunnel guide |
| Embedded chat node | — | automatic hosting of the official open-source `popopx-chat` node on loopback `127.0.0.1:5225` (SHA2-256 verified download, provenance digest, systemd dual units), server pushes/broadcast/notify cards and keyword auto-replies; schema v14 |
| Store and payments | self-hosted store node, booking, gift cards, marketplace + MCP buyer tools, PlatformLedger | merchant `#store` workbench (status strip, safe yuan input, row-level order actions, buyer progress notices); `direct_address`, one-click BTCPay auto-provision and Store/Watch-Only wallet manager; video channel, signed H5 player and dual-frame broadcast cards; white-label self-hosted crypto gateway (`selfhosted_crypto`, Vault-sealed keys, per-order coin channels, HMAC callbacks, neutral statuses); bundled loopback payment engine (`127.0.0.1:5005`) with per-coin receiving wallets, automatic wallet payout and one-click commercial receiving console; schema v15–v18 |
| Ops and governance | `/health/live` + `/health/ready` probes, `PRODUCTION_CHECKLIST`, `DATABASE_MIGRATION` v13, `SECURITY.md`, issue forms, `ECOSYSTEM_BOUNDARIES` | docs aligned to schema v18 and `v1.2.1`; unchanged reviewed 8-check governance gate and signed update pipeline |

## Upgrade boundary: v1.2.0 (schema 13) → schema 18

- Migration is automatic on the first boot of the new code, step by step (v14, v15, v16, v17,
  v18), with one automatic `<db>.pre-migration-v13-<UTC>.bak` taken before migration starts
  (`Database._ensure_bootstrapped()`; `docs/operations/DATABASE_MIGRATION.md` §2).
- `v1.1.0` (schema 3) remains upgradeable on the same path: 15 automatic steps (v4…v18), with
  an automatic `<db>.pre-migration-v3-<UTC>.bak` in that case.
- **Operators must take their own verified hot backup before swapping in the new tree**, while
  the old version is still running (writes quiesced if possible): `integrity_check` = ok, mode
  0600, stored off the database volume. The automatic `.bak` is a second line of defense, not
  the upgrade plan. Confirm the disk can hold one more full copy.
- **Database downgrade is not supported.** Migrations are forward-only; running v1.2.0 or
  v1.1.0 code against a v18 database is unsupported. The only way back is restoring the
  pre-upgrade backup (stop the service, move aside `-wal`/`-shm`, restore, `chmod 600`,
  `integrity_check`).
- Acceptance after upgrade: `PRAGMA user_version` = 18, `PRAGMA integrity_check` = ok,
  `/health/ready` answers `200 {"status":"ready","version":"1.2.1","schema_version":18}` and
  `/health/live` answers `200 {"status":"live","version":"1.2.1"}`. `node_connected:false` on
  `/healthz` only means there is no local node at `127.0.0.1:5225`; it is an expected
  degradation, not an upgrade failure.

## Install and pinning policy

- Production installs execute immutable bytes. `README.md` / `README.cn.md` pin
  `scripts/quickstart.sh` to the annotated `v1.2.1` tag, verify its SHA-256
  (`8501b0f5fc275706b94e5796c67b010c1262d974ab278414cbaae90d5e8bf9ca`), and pin
  `POPOPX_QUICKSTART_TARBALL` to the archive of the same tag so the script cannot fall back
  to the moving branch. Re-derive the digest from the tagged file for every future pin; never
  copy this one forward.
- `v1.2.0` (2026-12-13, tag object `da51b11e`, peeled `894d387`) is the previous Release; its
  own quickstart pin digest
  (`a49494deff9d33b8b127bc6bb9e80286379d527acfc4dac8da74b2cbe9cb4f43`) applies only to that
  tag, and that release predates the browser setup wizard. `v1.1.0` **predates
  `scripts/quickstart.sh`** (the script arrived with the 1.2.0 tree); installs that must
  match that older Release use its own `install_macos.sh` / `install_ubuntu22.sh` /
  `docker-compose.yml`.
- The pinned `v1.2.1` quickstart starts the gateway with the default
  `POPOPX_ZERO_CONFIG=auto`, so an unconfigured boot opens the browser wizard and provisions
  the bundled loopback payment engine at the same time. Zero-config is a bootstrap path
  only: run production with `POPOPX_ENV=production` **and** `POPOPX_ZERO_CONFIG=off`,
  supplying `POPOPX_ADMIN_TOKEN` and `POPOPX_VAULT_KEY` yourself. Production refuses
  `ZERO_CONFIG=on` (`ZeroConfigError`).
- The one-command paths (`install.sh`, `scripts/quickstart.sh`, `install_ubuntu22.sh`,
  `install_macos.sh`) provision the bundled loopback-only payment engine on `127.0.0.1:5005`
  (`POPOPX_CRYPTO_ENGINE_PORT` / `--crypto-engine-port` overrides): high-entropy API,
  callback and payout credentials are generated into a `0600` file (never printed), exported
  to the gateway and Vault-sealed into `store_payment_config` on boot.
- `--with-node` downloads the node binary from `popopx-chat/popopx-chat` GitHub Releases and
  verifies its SHA2-256 (macOS: release `.digest` field or the body's `SHA2-256(...)=` line;
  Ubuntu: `sha256sum`, falling back to `shasum -a 256` / `openssl`), recording tag, asset,
  digest, size and source in `.provenance`. Pin with `--node-version TAG` (the default
  `latest` is a moving target); `POPOPX_INSTALL_CLI_NODE=false` opts out and
  `POPOPX_CLI_NODE_BIN` points at a self-built binary. The node control API stays on
  loopback `127.0.0.1:5225`.

## Not verified (honest list)

Everything below is implemented and covered by self-tests or unit tests where noted, but has
not been exercised against the real external dependency. Do not present these as delivered in
the release announcement until evidence exists.

| Item | State | Pointer |
|---|---|---|
| Docker image build (`gateway/Dockerfile`, bundled payment-engine `Dockerfile`, `docker-compose.yml` payments profile) | **never built or executed in this environment** | CHANGELOG bundled-payment-engine entry; README dev section |
| Real Stripe / Shopify / WooCommerce connectors | adapters default off; only sandbox/HMAC unit paths exercised; no live merchant account, webhook or settlement witnessed | README connector sections; `docs/EXAMPLES_AND_REJECT_CODES.md` |
| Live on-chain crypto gateway and bundled payment engine | upstream on-chain settlement is exercised only over injected transport and the bundled engine only over real local HTTP with a JSON state file; no live upstream node, real wallet, real chain order or payout transfer witnessed | CHANGELOG bundled-payment-engine and crypto-gateway entries |
| Live BTCPay auto-provision | five-call contract and failure paths covered offline; no live BTCPay instance, user, store, wallet webhook or settlement witnessed | CHANGELOG store-payments entry; `gateway/tests/test_store_payments.py` |
| Real-device signed-card rendering | card seal disabled; existing iOS clients neither verify nor display `cards.sig_hex` | `docs/PRODUCTION_CHECKLIST.md` §3.2; `docs/security/CARD_SEAL_DECISION.md` |
| Cross-product PAP roundtrip (Suite ↔ Bot Studio / Mac Node) | Suite-side protocol + loopback tests only; no real register → dispatch → callback across products | `docs/PAP-PROTOCOL-V1.md`; ecosystem status tables |
| Signed auto-update: live release event and service restarts | the `v1.2.0` and `v1.2.1` publications exercise the live `release: published` pipeline; a `popopx-suite update` restart through launchd/systemd is still not witnessed | CHANGELOG signed-update entry |
| Installer node download path | SHA2-256 verification and wrapper/unit paths covered by tests; the actual download and start through the installer against `popopx-chat` Releases was not verified end-to-end in this environment | CHANGELOG embedded-node entry; README macOS production section |
| launchd `KeepAlive` after `kill -9`; `--uninstall` leftovers | not measured on real launchd | README macOS production section |
| Live Node-RED / Activepieces / CardDAV / CalDAV servers | payload shapes and HMAC verified offline; no live stack witnessed | README connector sections |
| Browser UI pass for the console changes | verified by typecheck, build, drift gate and white-label scan, not a browser UI pass | CHANGELOG bundled-payment-engine and crypto-gateway entries |

## Release record (2026-12-27)

1. Version confirmed at `1.2.1` in all five literal sites; the finalization commit adds no
   `check()` and changes no count pin.
2. This document, `CHANGELOG.md`, the README twins, `SECURITY.md`,
   `docs/PRODUCTION_CHECKLIST.md`, `docs/ECOSYSTEM_BOUNDARIES.md` and
   `docs/operations/DATABASE_MIGRATION.md` were finalized in one commit and merged through
   the reviewed 8-check gate.
3. Annotated tag `v1.2.1` was created on the release merge commit and pushed.
4. `gh release create v1.2.1` published the Release (not draft, not pre-release). The
   `release: published` event runs `.github/workflows/release.yml`, which builds the update
   tarball, writes and signs `release-manifest.json`, verifies the signature against the
   built-in key, writes `SHA256SUMS` and uploads all four assets. The workflow never creates
   a tag or a Release itself.
5. The quickstart digest above was re-derived from `scripts/quickstart.sh` at the tag.
6. No new key ceremony ran; the 2026-12-13 signing key remains in service and the ceremony is
   repeated only when the signing key is rotated.
