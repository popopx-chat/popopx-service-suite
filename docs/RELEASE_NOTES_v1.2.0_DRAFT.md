# RELEASE NOTES — v1.2.0 (DRAFT)

**Status: draft for review. No tag and no GitHub Release exist for 1.2.0.** The version string
is aligned (`1.2.0`, in four files / five places: `gateway/app/__init__.py`, `gateway/app/main.py`,
`console/package.json` and the two root entries of `console/package-lock.json`), but the release
chain is blocked at the R10 staging prerequisites (`docs/audit/V1.2.0_RELEASE_GATE_INVENTORY.md`;
status `BLOCKED_STAGING_PREREQUISITES`). Do not quote this document as an announcement and do not
infer a release from green CI.

草稿：`v1.2.0` 尚未打 Tag、未发 Release；R10 staging 前置项（Environment、主机/TLS、隔离 DB、
备份演练、商户沙箱、relay、监控、执行窗口）仍未完成。本文件不是发布公告。

- Baseline for this draft: `main @ 1f9d3e481d1f27089a2af6ac0f1f512a042d50b6` (2026-12-12).
- Previous release: `v1.1.0`, annotated tag object `2b38c10`, peeled commit `e5c5395`,
  published 2026-12-05T00:34:31Z — still the only GitHub Release.

## What changed since v1.1.0

| Area | v1.1.0 (`e5c5395`, 2026-12-05) | 1.2.0-ready main (`1f9d3e48`, 2026-12-12) |
|---|---|---|
| SQLite schema | **v3** | **v13** (ten automatic, guarded migration steps; see the upgrade boundary below) |
| Self-test | 3460 checks / 40 groups | **4624 / 75** wheeled; **4342 / 72** wheel-less with 3 named SKIPPED groups |
| pytest | 125 passed | **344 passed** across 26 test files |
| Routes | not published at that tag | **287 declared / 357 total / 64 public** |
| Federated commerce | connectors only | self-hosted store node, booking, gift cards, marketplace + MCP buyer tools, PlatformLedger; platform touches neither inventory nor funds |
| Business suite | — | merchants, pairwise `pw_` identity, signed cards (`popopx.business.card.v1`), orders/after-sales, workflows, AI support, ERP HMAC bridge, hash-chained consent audit, customer self-service disconnect |
| Service Suite 2.0 | — | independent service identity, subscriptions, entitlements, metering, adapters, scoped credentials |
| PAP | — | v1 hub: 9-field Ed25519 envelope, registration/dispatch/callback, 24 h replay ledger, pull leases, circuit routing, five admin routes |
| Signed auto-update | — | `popopx-suite update`: signature before parsing, streamed size + SHA-256, SQLite hot backup, atomic switch, health probe, automatic rollback; no downgrade |
| Zero-config onboarding | — | `scripts/quickstart.sh`, first-boot key minting, 3-step storefront wizard, eight industry templates, console sandbox |
| Ops / governance | — | `/health/live` + `/health/ready` probes, `PRODUCTION_CHECKLIST`, `DATABASE_MIGRATION` v13, `SECURITY.md`, issue forms, `ECOSYSTEM_BOUNDARIES` |

## Upgrade boundary: v1.1.0 (schema 3) → schema 13

- Migration is automatic on the first boot of the new code, step by step, with one automatic
  `<db>.pre-migration-v3-<UTC>.bak` taken before migration starts
  (`Database._ensure_bootstrapped()`; `docs/operations/DATABASE_MIGRATION.md` §2).
- **Operators must take their own verified hot backup before swapping in the new tree**, while
  the old version is still running (writes quiesced if possible): `integrity_check` = ok, mode
  0600, stored off the database volume. The automatic `.bak` is a second line of defense, not
  the upgrade plan. Confirm the disk can hold one more full copy.
- **Database downgrade is not supported.** Migrations are forward-only; running v1.1.0 code
  against a v13 database is unsupported. The only way back is restoring the pre-upgrade backup
  (stop the service, move aside `-wal`/`-shm`, restore, `chmod 600`, `integrity_check`).
- Acceptance after upgrade: `PRAGMA user_version` = 13, `PRAGMA integrity_check` = ok,
  `/health/ready` answers `200 {"status":"ready","schema_version":13}`. `node_connected:false`
  on `/healthz` only means there is no local node at `127.0.0.1:5225`; it is an expected
  degradation, not an upgrade failure.

## Install and pinning policy

- Production installs execute immutable bytes. The old `curl | bash` one-liner pointed at
  `main`; the pinned form now in `README.md` / `README.cn.md` downloads
  `scripts/quickstart.sh` from commit `1f9d3e48…`, verifies its SHA-256, and pins
  `POPOPX_QUICKSTART_TARBALL` to the archive of the same commit so the script cannot fall back
  to the moving branch.
- `v1.1.0` **predates `scripts/quickstart.sh`** (the script arrived with the 1.2.0-ready tree).
  Installs that must match the published Release use that tag's own `install_macos.sh` /
  `install_ubuntu22.sh` / `docker-compose.yml`. When `v1.2.0` is actually tagged, re-pin to the
  tag (peeled commit) and re-derive the digest from the tagged file.
- Zero-config is a bootstrap path only: run production with `POPOPX_ENV=production` **and**
  `POPOPX_ZERO_CONFIG=off`, supplying `POPOPX_ADMIN_TOKEN` and `POPOPX_VAULT_KEY` yourself.
  Production refuses `ZERO_CONFIG=on` (`ZeroConfigError`) and treats `auto` as a no-op.
- `--with-node` downloads the node binary from `popopx-chat/popopx-chat` GitHub Releases and
  verifies its SHA2-256 (macOS: release `.digest` field or the body's `SHA2-256(...)=` line;
  Ubuntu: `sha256sum`, falling back to `shasum -a 256` / `openssl`), recording tag, asset,
  digest, size and source in `.provenance`. Pin with `--node-version TAG` (the default `latest`
  is a moving target). The node control API stays on loopback `127.0.0.1:5225`.

## Not verified (honest list)

Everything below is implemented and covered by self-tests or unit tests where noted, but has
not been exercised against the real external dependency. Do not present these as delivered in
the release announcement until evidence exists.

| Item | State | Pointer |
|---|---|---|
| Docker image build (`gateway/Dockerfile`) | **never built in this environment**; `docker compose` path never executed here | CHANGELOG (business-suite entry: "a `docker build` of the image was not run"); README dev section |
| Real Stripe / Shopify / WooCommerce connectors | adapters default off; only sandbox/HMAC unit paths exercised; no live merchant account, webhook or settlement witnessed | README connector sections; `docs/EXAMPLES_AND_REJECT_CODES.md` |
| Real-device signed-card rendering | card seal disabled; existing iOS clients neither verify nor display `cards.sig_hex` | `docs/PRODUCTION_CHECKLIST.md` §3.2; `docs/security/CARD_SEAL_DECISION.md` |
| Cross-product PAP roundtrip (Suite ↔ Bot Studio / Mac Node) | Suite-side protocol + loopback tests only; no real register → dispatch → callback across products | `docs/PAP-PROTOCOL-V1.md`; ecosystem status tables |
| Signed auto-update live event and service restarts | rollback/atomic-switch exercised in tests; a real GitHub release event and launchd/systemd restart through `popopx-suite update` not witnessed | CHANGELOG signed-update entry |
| `--with-node` real download path | SHA2-256 verification and wrapper generation linted; actual binary download/start against `smp1..8.popopx.chat` not verified in this sandbox | README macOS production section |
| launchd `KeepAlive` after `kill -9`; `--uninstall` leftovers | not measured on real launchd | README macOS production section |
| Live Node-RED / Activepieces / CardDAV / CalDAV servers | payload shapes and HMAC verified offline; no live stack witnessed | README connector sections |

## Release-day checklist (only when the owner authorizes a tag)

1. Decide the version: `v1.2.0` if the scope above is accepted, otherwise re-version and update
   `CHANGELOG.md` plus this file (the 1.2.0 ghost-version problem is exactly what the draft
   exists to avoid).
2. Build assets on CI, sign `release-manifest.json`, publish `SHA256SUMS`; the release workflow
   uploads assets to an existing Release — it never creates the tag or the Release itself.
3. Re-pin the quickstart URLs and digest to the tag, and re-derive the SHA-256 from the tagged
   file (never copy this commit-pinned digest forward).
4. Remove the DRAFT banner, date these notes, and keep the not-verified table.
5. Tag + Release is an owner-authorized step; nothing in this draft creates either.
