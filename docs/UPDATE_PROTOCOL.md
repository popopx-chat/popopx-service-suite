# Signed release updates (`popopx-suite update`)

Self-hosted nodes update from a **signed release manifest**: an Ed25519
signature over the raw bytes of `release-manifest.json`, a SHA-256 digest over
the artifact archive, a database hot backup before anything changes, an atomic
tree switch, and a `/healthz` probe that rolls everything back when the new
version does not answer. Nothing in this pipeline is a `git pull`.

- Code: `gateway/updater/` (`manifest`, `audit`, `manager`, `__main__`)
- CLI: `python -m updater …` or the wrapper `scripts/popopx-suite`
- Signing side (official, private key): `official_tools/sign_release_manifest.py`
- Release pipeline: `.github/workflows/release.yml`
- Configuration: 9 `POPOPX_UPDATE_*` / `POPOPX_AUTO_UPDATE_MODE` keys in
  `.env.example`

---

## 1. The manifest

`release-manifest.json` (wire format `popopx.release.manifest.v1`):

```json
{
  "format": "popopx.release.manifest.v1",
  "product": "popopx-service-suite",
  "version": "1.3.0",
  "tag": "v1.3.0",
  "commit_sha": "<40 lowercase hex>",
  "min_schema_version": 11,
  "security_patch": false,
  "published_at": "2026-12-12T00:00:00Z",
  "artifacts": [
    {
      "platform": "any",
      "url": "https://github.com/popopx-chat/popopx-service-suite/releases/download/v1.3.0/popopx-service-suite-1.3.0.tar.gz",
      "sha256": "<64 lowercase hex>",
      "size": 1234567
    }
  ]
}
```

Rules the verifier enforces, in this order:

1. the detached signature (`.sig`, base64/hex/raw-64 accepted) verifies
   **before** the bytes reach the JSON parser — unsigned bytes are never parsed;
2. `format` and `product` are exactly the constants above (another product's
   manifest is refused, not ignored);
3. `version` is `MAJOR.MINOR.PATCH` digits and strictly newer than the running
   `gateway/app/__init__.py` literal;
4. `min_schema_version` is not above the database's `PRAGMA user_version`;
5. the artifact list carries a matching `platform` (`linux-amd64`,
   `linux-arm64`, `darwin-amd64`, `darwin-arm64`, or the `any` wildcard), and
   the downloaded bytes match `size` **and** `sha256` as they stream.

The archive is a gzipped tar whose root **is the install tree** (`gateway/`
at the top). Extraction refuses absolute paths, `..`, symlinks/links, more than
20 000 members, more than 512 MiB, and runs a free-space precheck. The staged
tree's `gateway/app/__init__.py` must carry the version the manifest signed
(`artifact_version_mismatch` otherwise).

## 2. Keys and trust

The verifying key is **never taken from the manifest**. It is either:

- the built-in `BUILTIN_OFFICIAL_PUBLIC_KEY` in `gateway/updater/manifest.py`,
  or
- the operator's `POPOPX_UPDATE_PUBLIC_KEY` (self-hosted mirror key).

The built-in key was replaced by the **2026-12-13 key ceremony**; fingerprint
`sha256(public)` =
`6db88636d56283bcbe159665f77e3b098d530a413280887c014c2d54b34ac436`. The
maintainer ran:

```bash
python3 official_tools/sign_release_manifest.py keygen --out release-signing.key
# stored the file's one-line content as the POPOPX_RELEASE_SIGNING_KEY repo secret
# replaced BUILTIN_OFFICIAL_PUBLIC_KEY with the printed public key
```

The private half never entered this tree: the release workflow signs with the
repository secret and verifies the signature against the built-in key before
uploading. A missing secret still yields an unsigned manifest that every node
refuses (`signature_invalid`) — fail-closed by construction.

The pure-Python Ed25519 used here (`gateway/commerce/ed25519.py`) deliberately
does not reject the eight small-order public keys. That is not an opening in
this pipeline: the manifest cannot supply a key, so a small-order key can only
come from the built-in constant or the operator's own configuration — both of
which already outrank the update channel. A mirror that ships a substituted
key is refused because the key it would need to substitute is the one pinned
in code or in the operator's env file.

## 3. The transaction

`UpdateManager.apply()` runs, in order, each step appended to the audit log:

```
apply_started → check_ok → manifest_verified → artifact_verified →
release_staged → backup_created → switched → restart_issued →
health_passed → apply_succeeded
```

1. **Fetch + verify** — manifest and `.sig`; signature first, parse second.
   The same verified byte string continues through the transaction (no second
   fetch, no TOCTOU window).
2. **Policy gates** — newer version, schema floor, and
   `POPOPX_AUTO_UPDATE_MODE` (below).
3. **Download** — streamed with a running SHA-256; oversize cuts off at the
   signed `size`.
4. **Backup** — SQLite online backup API to
   `<db>.pre-update-<version>.bak`, `PRAGMA integrity_check` must return `ok`,
   file mode `0600`, `O_EXCL` (an existing backup is never overwritten).
   No database on the host → `backup_skipped` and the transaction continues.
5. **Switch** — managed layout (`releases/<version>` + `current` symlink):
   stage, `os.rename` the release in, then swap the symlink with a temporary
   name + `os.replace` (atomic). Legacy layout (`<root>/src`, or a checkout
   whose root *is* the live tree): rename the live tree to
   `<name>.old-<version>-<stamp>`, rename the staged tree into place. Staging
   always happens **next to** the install, never inside a tree that is about
   to be renamed.
6. **Restart + probe** — the restart command is argv-style (parsed with
   `shlex.split`, executed without a shell); when unset it is detected from the
   systemd unit or the macOS LaunchDaemon. `/healthz` is probed until
   `POPOPX_UPDATE_HEALTH_TIMEOUT_SECONDS`: HTTP 200 required, and when the
   payload carries `version` it must name the release just installed — a
   process that never restarted (or exited back to the old code) fails the
   gate instead of being trusted.
7. **Rollback** — any failure *after* the switch reverts the tree, restarts,
   restores the database from the backup, restarts again, and probes the old
   version. Every rollback step that itself fails is audited as
   `rollback_failed` with the step name, and the transaction refuses with
   `rollback_failed` instead of pretending. The `.bak` file is **never
   deleted** — it is the operator's evidence.

## 4. Modes

| `POPOPX_AUTO_UPDATE_MODE` | automatic runs (`daemon`, `update`) | manual trigger (CLI `apply`, console click) |
|---|---|---|
| `manual` (default) | never apply; `check` still reports | always allowed |
| `security_only` | apply only `security_patch: true` | always allowed |
| `auto` | apply any newer verified release | always allowed |

`POPOPX_UPDATE_CHECK_INTERVAL_SECONDS` (default 6 h, minimum 300 s) is the
daemon cadence. An empty `POPOPX_UPDATE_MANIFEST_URL` disables the whole
channel: `check`/`apply` answer `update_disabled` and no network call happens.

## 5. CLI

```bash
popopx-suite update status    # version, mode, layout, manifest host, audit tail (offline)
popopx-suite update check     # fetch + verify, report; changes nothing
popopx-suite update apply     # run the transaction now (manual trigger)
popopx-suite update update    # check, then auto-apply per the configured mode
popopx-suite update daemon    # 'update' on a loop (--once for cron)
```

All subcommands accept the same overrides (`--manifest-url`, `--public-key`,
`--install-root`, `--db-path`, `--restart-command`, `--health-url`,
`--health-timeout`, `--audit-log`, `--mode`, `--env`, `--json`). Exit status:
0 success (including “already current” and policy skips), 1 refused/failed
step (the code is printed and, with `--json`, inside the document), 2 usage.

`status` works even when the gateway configuration cannot load — it is the
command an operator reaches for exactly then.

## 6. HTTP doors (console)

All three require the admin token (`X-Admin-Token`):

- `GET  /api/v1/admin/update/status` — same payload as the CLI, no network;
- `POST /api/v1/admin/update/check` — synchronous verify (threadpool);
  `update_disabled` → 503, upstream failures → 502;
- `POST /api/v1/admin/update/apply` — body must be `{"confirm": true}`
  (otherwise 400 `confirmation_required`). Spawns the detached
  `python -m updater apply` child so the request survives the restart, audits
  `apply_dispatched`, and answers 202.

The Operations Center shows this as 「版本与安全更新」 under *Integration /
Privacy & Audit*.

## 7. Audit log

Append-only JSONL next to the database (or `POPOPX_UPDATE_AUDIT_LOG`), mode
`0600`. Each line:

```json
{"seq": 4, "ts": "2026-12-12T00:00:00Z", "event": "backup_created",
 "detail": {"path": "..."}, "prev": "<sha256 hex>", "hash": "<sha256 hex>"}
```

with `hash = sha256(prev_hex + "\n" + canonical_body)` and genesis `prev = ""`.
Any edited, reordered or deleted line breaks the chain; `popopx-suite update
status` reports `audit: BROKEN` and the manager refuses to append
(`audit_log_broken`). This detects tampering, it does not prevent an operator
with disk access from rewriting the whole chain — that limit is stated instead
of papered over.

## 8. Release pipeline

`.github/workflows/release.yml` runs on `release: published` or manual dispatch
for an **existing** tag. It never creates a tag or a release; step 1 proves the
release exists and the tag matches `vMAJOR.MINOR.PATCH`. It then builds
`popopx-service-suite-<version>.tar.gz` from the tagged tree (install-layout
archive, excludes `.git`, `.env`, caches), writes `release-manifest.json`
(platform `any`, `min_schema_version` auto-read from `SCHEMA_VERSION`),
signs it with the `POPOPX_RELEASE_SIGNING_KEY` secret, verifies the signature
against the built-in key the updater ships, writes `SHA256SUMS`, and attaches
everything with `gh release upload --clobber`.

Secret absent → the job does not pretend: it uploads the **unsigned** manifest,
marks `SIGNED=false` in the run summary with a warning, and updating nodes
refuse it (`signature_invalid`) — fail closed is the designed outcome.

## 9. Self-hosted mirrors

A mirror serves the three files (`release-manifest.json`,
`release-manifest.json.sig`, the artifact) over http(s) and sets:

```bash
POPOPX_UPDATE_MANIFEST_URL=https://mirror.example/popopx/release-manifest.json
POPOPX_UPDATE_PUBLIC_KEY=<mirror signing public key, base64 or hex>
```

The `.sig` URL is derived by appending `.sig` to the manifest URL. Redirects
are followed by `urllib` defaults; a mirror that 404s, times out, or serves
bytes that do not verify produces `fetch_failed` / `fetch_http_error` /
`signature_invalid` in the audit log and nothing is installed.

## 10. Honest limits

- **Restart command is trusted as configured.** It is executed argv-style, but
  the operator supplies it; the updater does not sandbox it.
- **Crash window (legacy layouts).** A process death between the two renames
  leaves the old tree under `<name>.old-<version>-<stamp>`; recovery is one
  `mv`. The managed layout has no such window (single `os.replace`).
- **Single-node lock.** `.popopx-update.lock` (pid-checked, stale-lock
  recovery) serialises updates on one host; it is not an orchestrator.
- **No downgrade path.** Only strictly newer versions apply; restoring an old
  release is an operator action on the tree and the `.bak` file.
- **Key ceremony is manual.** Completed 2026-12-13 (fingerprint above); any
  future key rotation is again an offline, owner-run ceremony.
- **The probe trusts the local URL.** `POPOPX_UPDATE_HEALTH_URL` defaults to
  loopback; pointing it at another host makes that host's answer the gate.
