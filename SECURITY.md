# Security Policy

POPOPX Service Suite is self-hosted software that handles merchant ledgers, customer
pairwise identities and sealed secrets. We would rather hear about a problem early
than read about it later.

## Supported versions

| Version | Supported |
|---|---|
| `main` (latest commit) | Yes — fixes land here first |
| `1.2.0` (version literal; **no tag/Release yet**) | Yes, once tagged; until then `main` is the support line |
| Older tags/releases | No — no backports |

Hardening defaults, known residual risks and rollback steps are documented in
[`docs/PRODUCTION_CHECKLIST.md`](docs/PRODUCTION_CHECKLIST.md),
[`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) and
[`docs/security/CRYPTOGRAPHY_REVIEW.md`](docs/security/CRYPTOGRAPHY_REVIEW.md).

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a suspected vulnerability.**

Use GitHub's private vulnerability reporting:

<https://github.com/popopx-chat/popopx-service-suite/security/advisories/new>

(GitHub → *Security* → *Advisories* → *Report a vulnerability*.)

Please include:

- affected commit (`git rev-parse HEAD`) and deployment form (Docker Compose, venv,
  macOS launchd installer, or bare uvicorn);
- the route, plugin or protocol surface involved, and a minimal reproduction;
- expected vs. actual behaviour, and the security impact you believe it has;
- logs with **secrets redacted** — never include `POPOPX_ADMIN_TOKEN`,
  `POPOPX_VAULT_KEY`, `pxs_`/`pxa_`/`pxag_` tokens, pairing secrets, or `.env` contents.

We do not currently publish a PGP key; GitHub advisories keep the report private in
the meantime. See [`SECURITY` guidance in the issue template](.github/ISSUE_TEMPLATE/config.yml)
for the public-issue redirect.

## Response targets

| Stage | Target |
|---|---|
| Acknowledgement | 5 business days |
| Initial triage + severity (CVSS v3.1) | 10 business days |
| Fix or documented mitigation for critical/high | 30 days from triage where feasible |
| Coordinated disclosure | by default 90 days after the report, or on the release containing the fix, whichever is earlier; extended when the fix requires a protocol or client change |
| Credit | in the advisory unless you ask otherwise |

These are targets, not warranties. A report that requires an iOS client or protocol
change will be coordinated across repositories and can take longer.

## Scope

In scope (this repository):

- gateway HTTP/WS surface (`gateway/app/`), admin console page (`/`), store and
  business suites (`gateway/commerce/`, `gateway/business/`), plugins
  (`gateway/app/plugins/`), signed updater (`gateway/updater/`, `scripts/popopx-suite`),
  installers and Compose files.

Out of scope:

- the SimpleX-compatible node itself (separate upstream project; this suite links no
  code from it);
- deployment infrastructure you control (TLS terminator, reverse-proxy configuration,
  host firewall, DNS) — misconfiguration reports are welcome, but the fix is
  operator-side;
- findings that require a compromised host, a malicious admin token holder, or a
  malicious plugin installed by the operator (plugins run in-process by design; see
  threat T10 in the threat model).

Please test only against **your own** deployment. Do not run availability attacks
(flooding, resource exhaustion) against instances you do not own.

## Cryptography verification baseline (what we assert)

The assertions below are executable and re-run by CI (`python -m app.main --self-test`
plus pytest); rationale and residual risks live in
[`docs/security/CRYPTOGRAPHY_REVIEW.md`](docs/security/CRYPTOGRAPHY_REVIEW.md) and
[`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md).

- Vault at rest: ChaCha20-Poly1305 (AEAD) with HKDF-SHA256-derived keys; AAD binds
  `table|column|subject`; ciphertext carries a key id (`vault2:`); unreadable rows fail
  closed — there is no plaintext fallback, and production refuses to start without a
  32-byte key.
- Channel envelopes: the Ed25519 signature is verified **before** the
  ChaCha20-Poly1305 body is decrypted; the signing preimage binds
  `channel_id + epoch + nonce + ciphertext`.
- Store quotes/orders: Ed25519-signed payloads are verified before parsing; canonical
  JSON uses code-point key ordering, raw number literals, and rejects duplicate keys.
- Updater: the manifest signature is verified before parsing; artifact SHA-256 and
  size are checked before the atomic switch.
- Webhooks: HMAC-SHA256 over `timestamp + "." + raw_body` with a ±300 s window, plus
  primary-key idempotency.

Explicitly **not** claimed as protected:

- card seals are not enabled (`docs/security/CARD_SEAL_DECISION.md`); cards are not
  signed and clients do not verify them;
- H5 links default to V1 bearer URLs with a ±300 s replay window; the one-time-nonce V2
  is implemented but off by default (`docs/security/H5_AUTH_V2.md`);
- the node WebSocket API has no authentication; it is loopback-only unless the operator
  opts into `wss://` with `POPOPX_NODE_ALLOW_REMOTE=1`;
- plugins share the gateway process — they are not a security boundary.

## Safe harbour

We will not pursue legal action against good-faith research that stays within this
policy, avoids privacy violations and service disruption, and gives us a reasonable
window to fix the issue before public disclosure.
