# ENGINEERING CHANGELOG — POPOPX Service Suite

Engineering-level record of the 2026-12-07 security/remediation program: what changed, which
files, which tests, and what was deliberately left open. The user-facing release history lives
in the repository-root `CHANGELOG.md`; that file records *what shipped*, this one records *how
the remediation was built and verified*. (Both were requested; the brief prefers updating an
existing document over duplicating one, so the root CHANGELOG carries the release summary and
this file carries the engineering detail.)

## 2026-12-07 — security hardening (uncommitted working tree)

Baseline `main@e5c5395`. No production keys, databases, external accounts or payment calls were
used at any point. All verification below ran locally on temporary databases and dead sockets.

### Measured results

| Gate | Before | After | Where |
|---|---|---|---|
| `python -m app.main --self-test` | 3460 / 40 | **3490 / 40** | `.venv` 3.9.6 + fastapi 0.128.8 |
| wheel-less self-test | 3271 / 37 | **3281 / 37** | `venv --without-pip`, 3.9.6 |
| `pytest -q` | 125 passed | **148 passed** | 40 adapter + 108 dedicated |
| CI count gates | 3460 / 3271 / 125 | **3490 / 3281 / 148** | `.github/workflows/ci.yml` + README twins |

### Added

- `gateway/app/body_limits.py` — stdlib-only bounded body reader; JSON 1 MiB, webhook 512 KiB;
  `BodyTooLarge`/`BodyReadError`.
- `gateway/app/http_security.py` — `HostOriginMiddleware` (Host allowlist, Origin same-origin,
  `Origin: null` refused) + `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY` on every response including refusals.
- `gateway/app/security_checks.py` — aggregated production startup checks; refuses all problems
  at once, never echoes secret values; DB dir/file permission bits.
- `gateway/tests/test_security_hardening.py` — 23 tests (bounded bodies, production findings,
  Host/Origin/headers, 413 on oversized JSON and webhook, backup guarantees, outbox crash
  recovery, vault migration CLI dry-run → real run).
- Documentation set: `docs/security/PRODUCTION_SECURITY_CHECKLIST.md`,
  `CRYPTOGRAPHY_REVIEW.md`, `THREAT_MODEL.md`, `docs/privacy/DATA_LIFECYCLE.md`,
  `docs/operations/DATABASE_MIGRATION.md`, `BACKUP_AND_RESTORE.md`, `DEPLOYMENT_SECURITY.md`,
  `docs/engineering/TEST_STRATEGY.md`, `docs/audit/REMEDIATION_TRACKER.md` (plus this file).

### Changed

- `gateway/app/vault.py` — `vault2:<keyid>:<blob>` (key id = SHA-256 prefix, 16 hex),
  active+old key ring, HKDF per key, legacy `vault1:` read by trying the ring, rotation via
  `migrate_secrets` (dry-run, optimistic-lock write-back, bounded failure list, fail-closed),
  AEAD import ordered after key resolution so a missing wheel is a named `VaultUnavailable`.
- `gateway/app/database.py` — pre-migration backup (online API → integrity_check → 0600 →
  refuse on failure), public `Database.backup_to`, schema v4 (`outbox.claimed_at_ms`),
  per-step `user_version` bookmarks (v3 step no longer jumps to the latest version).
- `gateway/app/main.py` — bounded reads in `json_body` and both webhooks; 413/400 handlers;
  middleware wiring; `assert_production_ready` before `Gateway`; uvicorn proxy trust only when
  configured; outbox stale-claim recovery; CLI `--migrate-dry-run` + automatic backup with
  printed path.
- `gateway/app/crypto_service.py` — card seal field escaping, `verify_card_seal(max_age_ms=…)`,
  `open_envelope(expected_epoch=…)` with epoch type/range checks, `fixture_incomplete` instead
  of silently skipping AAD/preimage comparison.
- Plugins (`alert_ops`, `caldav`, `carddav`, `slack_discord`, `privacy_sso`, `web3_bridge`,
  `workflow_webhook`) — every `await request.body()` replaced by `read_bounded` with a
  per-plugin cap, preserving each plugin's error shape.
- `gateway/app/config.py` — remote node rules (`ws://` loopback only; remote requires `wss://`
  + explicit opt-in), RPC metadata/link-local refusal, production plaintext-http refusal,
  `VAULT_KEYS_OLD` without an active key refused, allowed-hosts/proxy parsing.
- `gateway/presets/official_channel/` and `gateway/tests/test_presets.py` — pass the current
  epoch to `open_envelope`.
- `.env.example` — five new keys (`POPOPX_ENV`, `TRUSTED_PROXIES`, `ALLOWED_HOSTS`,
  `NODE_ALLOW_REMOTE`, `VAULT_KEYS_OLD`); active-key count now 69, READMEs updated.
- `README.md` / `README.cn.md` — counts (3490/3281/148, 69 env keys) and eight stale
  `file:line` citations re-measured and re-pointed (3636→3696, 3760/3946→3803/3974,
  config 422/431-433/118-137/1006→661/678/120-138/1305).
- `.github/workflows/ci.yml` — three count pins and the artifact needles re-pinned to the
  measured values.

### Deliberately not done (needs human decision)

- Enable card-seal writes (key provenance + privacy impact).
- H5 one-time nonce (client protocol change).
- Plugin sandbox isolation (architecture change).
- Dependency upgrade matrix: pip-audit (2026-12-07) reports 15 advisories in 4 packages —
  cryptography 45.0.7 ×7, starlette 0.49.3 ×5, anyio 4.12.1 ×2, python-dotenv 1.2.1 ×1.
  The pinned ranges (`cryptography>=42,<46`, `fastapi>=0.111,<1.0`) block the fix versions
  on purpose; upgrading crosses framework generations and needs a full regression branch.
- Requests-ID / structured logging (P2-02-01) and full CSP (P2-08-01) — deferred with reasons
  in the tracker.

### Verification commands

```bash
cd gateway
../.venv/bin/python -m app.main --self-test      # 3490/40, no SKIPPED
../.venv/bin/python -m pytest -q                  # 148 passed
/usr/bin/python3 -m py_compile app/*.py tests/test_security_hardening.py   # 3.9 syntax gate
```

## 2026-12-07 — RC review round (uncommitted working tree)

Second pass over the same uncommitted tree: per-file re-review of all round-1 changes, then
the fixes and additions it confirmed. Same constraints — no production keys/databases, no
commit, no tag. The decision report is `docs/audit/RELEASE_CANDIDATE_REPORT.md`.

### Measured results

| Gate | Round 1 | Round 2 | Where |
|---|---|---|---|
| `python -m app.main --self-test` | 3490 / 40 | **3516 / 40** | `.venv` 3.9.6 + fastapi 0.128.8, cryptography 50.0.2 |
| wheel-less self-test | 3281 / 37 | **3307 / 37** | `/tmp/pxwl-check` venv, 3.9.6, 3 named SKIPPED |
| `pytest -q` | 148 passed | **158 passed** | 40 adapter + 118 dedicated (`test_security_hardening.py` 33) |
| CI count gates | 3490 / 3281 / 148 | **3516 / 3307 / 158** | `.github/workflows/ci.yml` + README twins |
| pip-audit (runtime) | 15 advisories / 4 packages | **8 / 3 packages** | cryptography cleared by 50.0.2 |

Count identity: `3307 + 11 (crypto_self_test) + 50 (opaque) + 93 (http) + 31 (vault) + 18
(official_channel) + 4 (manifest) + 2 (store) = 3516`; the protocol layer is 317 checks on both
interpreters.

### Fixed after re-review

- `gateway/app/plugins/web3_bridge_plugin.py` — every JSON POST raised `NameError` because the
  handler read `MAX_BODY_BYTES`, a name the module never defines; now
  `read_bounded(request, MAX_REQUEST_BODY_BYTES)`. Two regression tests (reaches validation;
  oversized body still 413).
- `gateway/app/main.py` — the contact-request warning echoed top-level *key names* from the
  request body; now it prints the sorted name list only (`body` values never reach the log).
  Test: `test_contact_request_without_an_id_logs_keys_not_values` (values asserted absent,
  keys present).
- `gateway/app/vault.py` — `migrate_secrets` counted a lost optimistic-lock race as success;
  `_compare_and_set` now returns rowcount and `0` is a `changed_during_migration` error. Test
  with a `RacingDatabase` proxy.

### Added

- H5 V2 one-time nonce (server-side, default off): `crypto_service.validate_h5_nonce` /
  `h5_preimage(..., nonce=)` / `verify_h5_auth(..., nonce=)`; schema **v5** table
  `h5_auth_nonces` with PK-based atomic consumption inside `BEGIN IMMEDIATE`
  (`EcoService._consume_h5_nonce`); `POPOPX_H5_REQUIRE_NONCE` (`.env.example` 70 active keys).
  V1 URLs remain byte-identical when no nonce is supplied. Doc: `docs/security/H5_AUTH_V2.md`.
- CSP: `http_security.H5_CSP` (`script-src 'none'`) and `CONSOLE_CSP_TEMPLATE` (sha256 of each
  inline script, computed by `_InlineScriptDigests`, cache keyed by `mtime_ns`+size); the H5
  and `/` handlers stamp the header on every branch. Headless-Chrome smoke: both render with
  zero CSP refusals. Duplicate `Host` headers now answer 400 `host_duplicate`.
- Docs: `docs/security/CARD_SEAL_DECISION.md` (seal remains disabled; key source, lifecycle,
  privacy, Ed25519 vs HMAC), `docs/engineering/PLUGIN_SANDBOX_DESIGN.md` (15 sections, no
  implementation), `docs/audit/RELEASE_CANDIDATE_REPORT.md`.

### Dependencies

- `gateway/requirements.txt`: `cryptography>=50.0,<51.0` (was `>=42,<46`). Verified on 3.9.6
  with 50.0.2: self-test 3516/40, pytest 158. `pip-audit` now reports **8 advisories in 3
  packages** (starlette ×5, anyio ×2, python-dotenv ×1); each fix version requires Python
  ≥3.10 and, for starlette, a FastAPI generation that also requires ≥3.10 — raising the
  interpreter floor is a separate, human-approved change (advisory table in the RC report).

### Still deliberately not done

- Enabling card-seal writes; H5 client-side nonce rollout (`POPOPX_H5_REQUIRE_NONCE` stays 0);
  plugin sandbox implementation (design only); raising the Python floor to clear the remaining
  8 advisories; request-ID/structured logging.
