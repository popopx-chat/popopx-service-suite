# RELEASE NOTES — v1.2.0 (2026-12-13)

**Status: released 2026-12-13.** Annotated tag `v1.2.0` plus a GitHub Release (not draft, not
pre-release) carrying `popopx-service-suite-1.2.0.tar.gz`, `release-manifest.json`, its
detached Ed25519 signature and `SHA256SUMS`. The version string is aligned at `1.2.0` in four
files / five places (`gateway/app/__init__.py`, `gateway/app/main.py`, `console/package.json`
and the two root entries of `console/package-lock.json`). The release was published on
explicit owner authorization; **R10 staging admission remains
`BLOCKED_STAGING_PREREQUISITES`** (`docs/audit/V1.2.0_RELEASE_GATE_INVENTORY.md`) — a
published Release is not a staging acceptance and not a production deployment.

中文：`v1.2.0` 已于 2026-12-13 打 annotated Tag 并发布 GitHub Release（非 Draft、非
Pre-release），资产含更新归档、`release-manifest.json`、其 Ed25519 分离签名与
`SHA256SUMS`。R10 staging 前置项（Environment、主机/TLS、隔离 DB、备份演练、商户沙箱、
relay、监控、执行窗口）仍未完成，状态 `BLOCKED_STAGING_PREREQUISITES`——发布不等于预发或
生产验收。

- Release tree: the commit peeled from annotated tag `v1.2.0` (the tag object and peeled
  commit are shown on the GitHub Release page).
- Signing: Ed25519 key ceremony completed 2026-12-13; built-in verifying key fingerprint
  `sha256(public)` = `6db88636d56283bcbe159665f77e3b098d530a413280887c014c2d54b34ac436`.
  The private half exists only as the `POPOPX_RELEASE_SIGNING_KEY` repository secret.
- Previous release: `v1.1.0`, annotated tag object `2b38c10`, peeled commit `e5c5395`,
  published 2026-12-05T00:34:31Z.

## What changed since v1.1.0

| Area | v1.1.0 (`e5c5395`, 2026-12-05) | v1.2.0 (2026-12-13) |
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

- Production installs execute immutable bytes. `README.md` / `README.cn.md` pin
  `scripts/quickstart.sh` to the annotated `v1.2.0` tag, verify its SHA-256
  (`a49494deff9d33b8b127bc6bb9e80286379d527acfc4dac8da74b2cbe9cb4f43`), and pin
  `POPOPX_QUICKSTART_TARBALL` to the archive of the same tag so the script cannot fall back
  to the moving branch. Re-derive the digest from the tagged file for every future pin; never
  copy this one forward.
- `v1.1.0` **predates `scripts/quickstart.sh`** (the script arrived with the 1.2.0 tree).
  Installs that must match the older Release use that tag's own `install_macos.sh` /
  `install_ubuntu22.sh` / `docker-compose.yml`.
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
| Signed auto-update: live release event and service restarts | the v1.2.0 publication is the first live `release: published` event and exercises asset/manifest/signature production; a `popopx-suite update` restart through launchd/systemd is still not witnessed | CHANGELOG signed-update entry |
| `--with-node` real download path | SHA2-256 verification and wrapper generation linted; actual binary download/start against `smp1..8.popopx.chat` not verified in this sandbox | README macOS production section |
| launchd `KeepAlive` after `kill -9`; `--uninstall` leftovers | not measured on real launchd | README macOS production section |
| Live Node-RED / Activepieces / CardDAV / CalDAV servers | payload shapes and HMAC verified offline; no live stack witnessed | README connector sections |

## Release record (2026-12-13)

1. Version confirmed at `1.2.0` in all five literal sites; the finalization commit adds no
   `check()` and changes no count pin.
2. This document, `CHANGELOG.md`, the README twins and the production checklist were
   finalized in one commit and merged through the reviewed 8-check gate.
3. Annotated tag `v1.2.0` was created on the release merge commit and pushed.
4. `gh release create v1.2.0` published the Release (not draft, not pre-release). The
   `release: published` event runs `.github/workflows/release.yml`, which builds the update
   tarball, writes and signs `release-manifest.json`, verifies the signature against the
   built-in key, writes `SHA256SUMS` and uploads all four assets. The workflow never creates
   a tag or a Release itself.
5. The quickstart digest above was re-derived from `scripts/quickstart.sh` at the tag.
6. Any future release re-derives its own digest from its own tagged file; the key ceremony is
   repeated only when the signing key is rotated.
