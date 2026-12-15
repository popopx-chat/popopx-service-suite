<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# PAP v1 — POPOPX Agent Protocol

Status: normative specification, version `1.0`. Owned by the service-suite gateway
and shared verbatim with `bot-studio`, `mac-node` and `client`. 中文版见
[`PAP-PROTOCOL-V1.zh-CN.md`](PAP-PROTOCOL-V1.zh-CN.md)。

PAP carries one signed task from one POPOPX product to a capability registered by
another. The service-suite gateway is the hub: it verifies the signature, records
the nonce, routes by capability, delivers the envelope, and records the target's
signed result. Receivers never trust the network path; senders never trust the
hub's memory of them — every step is re-proven from the envelope alone.

## 1. Goals and non-goals

The protocol exists for exactly four guarantees, each asserted by its own tests
in `gateway/tests/test_pap.py`:

1. **Authenticity** — an envelope routes only if its Ed25519 signature verifies
   against a key registered for its `source_product`.
2. **Replay interception** — a nonce is accepted once per source agent; a signed
   envelope captured off the wire cannot be re-delivered as a new instruction.
3. **Cross-product routing** — dispatch names a capability, not a host; the hub
   picks among the agents that registered it.
4. **Bounded lifetime** — an envelope expires; a task that outlives
   `expires_at` flips to `timed_out` and a late callback cannot complete it.

Non-goals: PAP is not a transport encryption scheme (payloads are plaintext JSON
at the hub), not a discovery protocol (registration is an admin action against
the hub, not a gossip protocol), and not a general work queue: default delivery
is one outbound HTTP POST; the pull transport (§7.5) parks a task only for the
agent it targets, and nobody else can lease it.

## 2. Products and capabilities

`source_product` is a closed vocabulary of four values:

| value           | meaning                              |
|-----------------|--------------------------------------|
| `bot-studio`    | message bot execution                |
| `service-suite` | encrypted config and storage         |
| `mac-node`      | local LLM inference and device work  |
| `client`        | the end-user terminal                |

A **capability** is a dotted lowercase name:
`<product>.<domain>.<action>`, e.g. `mac-node.llm.inference`. Grammar (regex):
`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){1,7}$` — 2 to 8 segments. The name
`pap.callback` is reserved for result callbacks and is refused as a dispatch
target (`target_capability_reserved`).

## 3. The envelope

An envelope is a JSON object with exactly these nine top-level keys. Unknown or
missing keys are refused by name — a field the receiver does not understand can
carry intent the signature protects but the receiver drops, which is worse than
a refusal.

| field               | type    | constraints |
|---------------------|---------|-------------|
| `pap_version`       | string  | exactly `"1.0"` |
| `task_id`           | string  | `^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$` (8–128 chars) |
| `source_product`    | string  | one of §2 |
| `target_capability` | string  | capability grammar of §2 |
| `payload`           | object  | JSON object; see §3.2 |
| `issued_at`         | integer | epoch milliseconds |
| `expires_at`        | integer | epoch milliseconds; `issued_at < expires_at ≤ issued_at + 900000` |
| `nonce`             | string  | `^[A-Za-z0-9_-]{16,64}$` |
| `signature`         | string  | base64url, no padding; 64 raw bytes |

Timestamps are integers; a JSON float or a boolean is refused
(`envelope_field_invalid`) rather than truncated.

### 3.1 Identifier grammars

- `task_id` starts alphanumeric; 8–128 chars from `A-Za-z0-9._:-`. One task has
  one id for its whole life, minted by the sender.
- `nonce` is 16–64 chars from `A-Za-z0-9_-`. It is the replay handle (see §8.3).
- `agent_id` (registration only) matches `^[a-z0-9][a-z0-9._-]{0,63}$`.

### 3.2 Payload rules

- Must be a JSON object; keys must be strings.
- Only JSON values: null, boolean, integer, string, array, object. Floats are
  refused (`payload_float_refused`): this protocol has no floating-point
  literal, so no two implementations can disagree about its encoding.
- Nesting depth ≤ 12 (`payload_too_deep`).
- Canonical payload ≤ 65536 bytes (`payload_too_large`). The HTTP surface
  separately refuses bodies over 1 MiB (`413 body_too_large`).

## 4. Canonical form and signing

Both sides compute the same bytes, or the signature cannot verify across
implementations. Canonical JSON is defined as:

1. Object keys sorted by Unicode code point (Python: `sort_keys=True`).
2. Separators `,` and `:` — no spaces (Python: `separators=(",", ":")`).
3. No ASCII escaping — UTF-8 bytes with non-ASCII characters literal
   (Python: `ensure_ascii=False`).

The **signing preimage** is the ASCII domain prefix `popopx.pap.v1\n` (as bytes)
concatenated with the canonical JSON of the envelope *without* the `signature`
key. The signature is Ed25519 over that preimage (PureEdDSA, no pre-hash).

Keys and signatures travel as base64url **without `=` padding**: 32 raw bytes
for a public key, 64 for a signature. The registry only ever stores the public
key and its fingerprint — never any other key material. The signing helper
refuses an envelope that already carries a `signature` field
(`envelope_signature_present`) and a private seed that is not 32 bytes
(`private_key_invalid`).

### 4.1 Published test vector

Every field below is normative. Any implementation that disagrees on one byte
of the preimage will fail to reproduce the signature.

- private seed: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- public key: `A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg`
- envelope (unsigned form, sorted as canonical JSON):

```json
{"expires_at":1793000300000,"issued_at":1793000000000,"nonce":"vector_nonce_00000001","pap_version":"1.0","payload":{"max_tokens":64,"model":"popopx-small","prompt":"hello"},"source_product":"bot-studio","target_capability":"mac-node.llm.inference","task_id":"pap_vector_0001"}
```

- signing preimage: `b"popopx.pap.v1\n"` + the line above;
  SHA-256 of the preimage:
  `3a02c0c3f2c19b89ff2ed820ba244631808b7e36441a8ed19d690a92ad39033c`
- signature:
  `oaCvcRH_qEcvBVaXUDZzs1QyjPReHa5eNRC_ke16p4cE8xBZHsektCGfCQ87YasUGmqr_rFNRbR8-4wcNtmLCA`

The vector is valid for any `now_ms_value` in
`[1792999700000, 1793000300000)` (issued_at minus the 5-minute skew through
expires_at exclusive).

## 5. Time windows

Judged at the receiver against one clock value `now_ms`:

| rule | refusal |
|------|---------|
| `expires_at - issued_at ≤ 900000` (15 min) | `envelope_lifetime_invalid` |
| `issued_at ≤ now_ms + 300000` (5 min skew tolerance) | `envelope_issued_in_future` |
| `now_ms < expires_at` | `envelope_expired` (409) |

A receiver evaluating a stored task later compares `now_ms` against the task's
`expires_at_ms`, not against the callback envelope's own window.

## 6. HTTP surface

The routes live under `/api/v1/pap/` and accept the gateway admin credential
(`X-Admin-Token`); the agent routes additionally accept a scoped `pxag_`
credential (§6.3), and only those. Without either they answer 401. Bodies are
JSON.

| method | path | purpose | credential |
|--------|------|---------|------------|
| POST | `/api/v1/pap/register` | register or heartbeat one agent | admin; `pap:register` for self-refresh |
| GET  | `/api/v1/pap/agents` | capability view: agents, health, circuit, routing | admin |
| POST | `/api/v1/pap/dispatch` | accept one signed envelope and deliver it | admin; `pap:dispatch` |
| GET  | `/api/v1/pap/tasks/{task_id}` | one task's state (may flip it to `timed_out`) | admin; `pap:status` |
| POST | `/api/v1/pap/callback` | record the target agent's signed verdict | admin; `pap:callback` |
| POST | `/api/v1/pap/heartbeat` | bare heartbeat of an existing agent | admin; `pap:heartbeat` |
| POST | `/api/v1/pap/lease` | pull transport: take one parked task under a lease | admin; `pap:lease` |
| POST | `/api/v1/pap/tasks/{task_id}/ack` | pull transport: report the leased task's verdict | admin; `pap:lease` |
| GET  | `/api/v1/pap/agent-credentials` | list credentials (prefixes only) | root only |
| POST | `/api/v1/pap/agent-credentials` | mint one credential (plaintext shown once) | root only |
| POST | `/api/v1/pap/agent-credentials/{credential_id}/revoke` | revoke | root only |
| GET  | `/api/v1/pap/agent-credentials/audit` | credential audit trail | root only |

Errors share one shape: `{"ok": false, "error": "<code>", "detail": "<text>"}`,
with `detail` naming the field or rule — never echoing payload values.

### 6.1 Registration

Body fields, all required, unknown fields refused (`register_field_unknown`):

| field          | constraints |
|----------------|-------------|
| `agent_id`     | `^[a-z0-9][a-z0-9._-]{0,63}$` |
| `product`      | one of §2 |
| `public_key`   | base64url 32-byte Ed25519 point (checked to parse when the crypto wheel is present) |
| `capabilities` | array of 1–32 capability names (duplicates collapse) |
| `endpoint`     | see below, ≤ 512 chars |
| `transport`    | optional; `"push"` (default) or `"pull"` (§7.5) |
| `org_id`       | optional; must name an active organisation (`org_unknown`/`org_suspended`) |
| `display_name` | optional; ≤ 128 chars |

Success: `{"ok": true, "agent": {…}, "heartbeat_at_ms": <now>}`.

Registering an existing `agent_id` again **is the heartbeat**: capabilities and
endpoint are replaced, the failure counter resets to 0, and `agent_id`/`product`/
`public_key` are immutable — changing the product or the key under an existing id
is `409 agent_identity_conflict`; rotate by registering a new id. A caller that
authenticated with a `pxag_` credential may only refresh **its own** record
(`agent_credential_mismatch` otherwise), may not create a new agent, and may not
widen its capability list. A disabled agent (`status: "disabled"`) answers
`409 agent_disabled` to heartbeat and lease.

`endpoint` rules: absolute `https` URL; `http` is accepted only for loopback or
private-network hosts (a public endpoint must use `https`); no credentials
(`user:pass@`), no fragment, no whitespace.

Health is derived, never stored:

| heartbeat age | health |
|---------------|--------|
| ≤ 90 000 ms   | `healthy` |
| ≤ 300 000 ms  | `degraded` |
| otherwise     | `down` |

The circuit opens after 3 **consecutive delivery failures** (`circuit: "open"`,
excluded from routing); any successful delivery or a fresh registration closes
it. `dispatchable` = `healthy` **and** circuit closed.

### 6.2 Capability view

`GET /api/v1/pap/agents` returns:

```json
{"ok": true,
 "products": ["bot-studio","service-suite","mac-node","client"],
 "agents": [{ "agent_id": "mac-node-1", "product": "mac-node",
              "capabilities": ["mac-node.llm.inference"],
              "endpoint_host": "…", "public_key_fingerprint": "sha256:<32 hex>",
              "health": "healthy", "circuit": "closed",
              "consecutive_failures": 0, "dispatchable": true,
              "active_tasks": 0, "last_heartbeat_ms": 1793000000000 }],
 "capabilities": [{ "capability": "mac-node.llm.inference",
                    "agents": ["mac-node-1"], "dispatchable_agents": ["mac-node-1"],
                    "dispatchable": true }]}
```

Fingerprints are `sha256:` + the first 32 hex chars of SHA-256 over the raw
public key — a stable label that never reveals the key itself.

### 6.3 Agent credentials (`pxag_`)

A credential is minted by the root token for one registered `agent_id` with an
explicit, non-empty subset of the closed scope vocabulary:

| scope | route class |
|-------|-------------|
| `pap:register` | `POST /register` (own facts only) |
| `pap:heartbeat` | `POST /heartbeat` |
| `pap:dispatch` | `POST /dispatch` |
| `pap:callback` | `POST /callback` |
| `pap:status` | `GET /tasks/{task_id}` |
| `pap:lease` | `POST /lease` and `POST /tasks/{task_id}/ack` |

Rules:

- Only the SHA-256 hash and an 8-character display prefix are stored; the
  plaintext token appears in the mint reply and never again.
- Each route requires exactly its own scope; no scope implies another, and a
  `pxag_` credential never reaches `/api/v1/admin/*` or the credential
  management routes.
- An unknown, revoked or scope-less presentation is a named 401/403
  (`unauthorized` with a `detail`, or `insufficient_scope`) and an audit row that
  carries no token material. `last_used_ms` is refreshed at most once a minute.
- Revocation is immediate and idempotent.

## 7. Dispatch semantics

`POST /api/v1/pap/dispatch` takes the full signed envelope as the body.

### 7.1 Decision order

1. Validate the envelope (shape, grammar, payload, time windows of §5).
2. Refuse `pap.callback` as a dispatch target.
3. **Resolve the signer**: among agents of `source_product`, at least one
   registered key must verify the signature. No agent of that product
   registered at all → `401 source_not_registered`; registered keys but none
   verifies → `401 signature_invalid` — and *no rows are written*: a tampered
   dispatch leaves the task, nonce and agent tables untouched.
4. Route to a capable agent (§7.2) and record `(source_agent_id, nonce)` and the
   task row in one transaction.
5. Deliver synchronously (§7.3); the HTTP response reflects the post-delivery
   state.

### 7.2 Routing and fallback

Candidates are the agents that declared `target_capability` and are
`dispatchable`, ordered by: fewest consecutive failures, then least loaded
(`active_tasks`), then most recent heartbeat, then `agent_id` for determinism.
Up to 3 distinct agents are attempted per dispatch; each failed attempt
increments that agent's consecutive-failure counter, and the next candidate is
tried — one agent's fault does not fail the dispatch. Each attempt is one
`POST` to the agent's endpoint with:

- body: the canonical JSON of the **complete signed envelope** (not rewritten);
- headers: `Content-Type: application/json`, `User-Agent: popopx-pap/1.0`,
  `X-Popopx-Pap-Version: 1.0`, `X-Popopx-Pap-Task: <task_id>`;
- any 2xx answer accepts the task; a network fault or non-2xx is a failure.

A task is `dispatched` once one agent accepts it. If every attempted agent
fails, the task is `delivery_failed` and carries a `{"code":"delivery_failed",
"attempts":[…]}` error listing each attempt's `agent_id`, `host`, `outcome`
(`network_error` or `http_<status>`).

A `delivery_failed` task is the one state where re-dispatching re-attempts
delivery: send a **fresh envelope** (new `nonce`, `issued_at`/`expires_at`
moved) with the same `task_id` and identical request core; the stored task gets
the new envelope window and is delivered again. Total delivery attempts per
task are capped at 8 — beyond that `409 task_attempts_exhausted`.

### 7.3 Idempotency, replay and conflicts

The request core is `{"source_product", "target_capability", "payload"}`
canonicalized and SHA-256'd (`request_sha256`). The nonce ledger is keyed by
`(source_agent_id, nonce)`; rows are purged once their expiry is more than 24 h
past.

| situation | outcome |
|-----------|---------|
| same `task_id`, same source agent, same request core | idempotent: the existing task is returned with `"idempotent": true`; no second delivery (unless the task is `delivery_failed`, §7.2) |
| same `task_id`, different source agent or request core | `409 task_id_conflict` |
| same `(source_agent_id, nonce)`, byte-identical envelope | idempotent replay: same task body, `"idempotent": true` |
| same `(source_agent_id, nonce)`, different envelope bytes | `409 replayed_nonce` |

Check order is task-level first, nonce-level second — so reusing a nonce *and*
changing content under the same `task_id` reports `task_id_conflict`, while the
same nonce on a different `task_id` reports `replayed_nonce`. A retry with a new
nonce but unchanged request core is idempotent, not a replay: the nonce ledger
intercepts captured bytes, `task_id`+`request_sha256` intercepts duplicate
intent.

### 7.4 Lifecycle

`queued` (row created; transient within the dispatch call for a push agent,
parked for a pull agent) → `dispatched` or `leased` → `succeeded` | `failed`,
or lazily `timed_out` once `now_ms ≥ expires_at_ms` on any read of the task;
`delivery_failed` sits beside that path as the retryable failure state, and a
reclaimed pull lease returns the task to `queued`. Reading an expired task is
what flips it — there is no background sweeper, and the flag is derived from
stored timestamps, not a timer.

`GET /api/v1/pap/tasks/{task_id}` returns:

```json
{"ok": true, "idempotent": false,
 "task": {"task_id":"…","status":"dispatched","source_product":"bot-studio",
          "source_agent_id":"bot-1","target_capability":"mac-node.llm.inference",
          "target_agent_id":"mac-node-1","attempts":1,
          "request_sha256":"…","issued_at_ms":0,"expires_at_ms":0,
          "dispatched_at_ms":0,"completed_at_ms":null,
          "result":null,"error":null}}
```

The view never includes the envelope or the payload bytes; the payload went to
the agent that needed it, not to every reader of the task table.

### 7.5 Pull transport

An agent registered with `transport: "pull"` is **never dialled**: dispatch
records the task `queued` with that agent as `target_agent_id` and performs no
outbound call. The agent takes work over two routes:

- `POST /api/v1/pap/lease` (body `{}`, or `{"agent_id": …}`) returns one task —
  the oldest parked task routed to a capability the agent declared — as
  `{"ok": true, "lease": {"lease_id": "pls_…", "task_id", "capability",
  "envelope": {…}, "expires_at_ms"}}`, or `{"ok": true, "lease": null}` when
  nothing is waiting. One call hands out one task, so N agents racing do not see
  the same task. The lease expires at `min(now + 60000, task.expires_at_ms)`;
  taking a lease is evidence of liveness and resets the agent's consecutive
  failure counter.
- `POST /api/v1/pap/tasks/{task_id}/ack` (body `{lease_id, status, result?,
  error?}`) reports the verdict. `status` is `"succeeded"` or `"failed"`; a
  `failed` verdict must carry `error`. The lease id is the proof of possession:
  a missing id is `ack_lease_required`, another agent's lease is `403
  lease_foreign`, a superseded id is `409 lease_superseded`, and an ack after the
  lease or the task expired is `409 lease_expired`/`409 task_expired` and leaves
  the task `timed_out`, never `succeeded`.

An ack is authenticated by the `pxag_` credential and the lease id, not by a
second Ed25519 envelope: the signed envelope remains the unit of intent, and the
lease ties the verdict to the one agent the hub handed the work to. The stored
verdict and result view have the same shape as the callback path (§8), so a
consumer does not branch on transport.

Expiry is reclaimed lazily: the next lease or read marks a lease past its
`expires_at_ms` as `expired`, returns the task to `queued` with `attempts + 1`,
and the next lease is a fresh id. A task whose envelope is already past
`expires_at_ms` is not leased; it flips to `timed_out` on that read. As on the
push path, there is no sweeper.

## 8. Callbacks

A target agent reports one verdict with a second signed envelope:

- `target_capability` must be exactly `pap.callback`
  (`callback_capability_invalid` otherwise);
- `task_id` must name an existing task (`404 task_not_found`);
- `source_product` must equal the registered product of the task's target agent
  (`401 source_product_mismatch`);
- the signature must verify against **that agent's** registered key
  (`401 signature_invalid`);
- `payload` is `{"status": "succeeded"|"failed", "result"?: object,
  "error"?: {"code": "1..64 chars", "detail"?: "≤1024 chars"}}`; unknown keys
  refused; a `failed` verdict must carry `error`.

Completion is once-only. A duplicate verdict with an identical payload
(canonical SHA-256 match) returns the stored task with
`"idempotent": true, "duplicate": true`; a *different* verdict after completion
is `409 task_state_conflict`. A verdict arriving after expiry leaves the task
`timed_out` and answers `409 task_expired`.

## 9. Error reference

Refusals use one code per named rule; the HTTP status tells you the class.

| status | codes |
|--------|-------|
| 400 | envelope shape/grammar/payload: `envelope_not_object`, `envelope_field_missing`, `envelope_field_unknown`, `pap_version_unsupported`, `task_id_invalid`, `source_product_unknown`, `target_capability_invalid`, `target_capability_reserved`, `payload_not_object`, `payload_value_invalid`, `payload_float_refused`, `payload_key_invalid`, `payload_too_deep`, `payload_too_large`, `envelope_field_invalid`, `envelope_lifetime_invalid`, `envelope_issued_in_future`, `nonce_invalid`, `signature_invalid`¹, `public_key_invalid`, `callback_payload_invalid`, `callback_status_invalid`, `callback_capability_invalid`, `register_not_object`, `register_field_unknown`, `register_field_missing`, `agent_id_invalid`, `capabilities_invalid`, `capability_invalid`, `endpoint_invalid`, `transport_invalid`, `org_id_invalid`, `org_unknown`, `ack_not_object`, `ack_field_unknown`, `ack_lease_required` |
| 401/403 | `signature_invalid` (registered keys but none verifies), `source_not_registered` (no agent of that product), `source_product_mismatch` (callback), `agent_credential_mismatch` (a `pxag_` caller acting for another agent), `lease_foreign` (the lease belongs to another agent), missing/insufficient credential |
| 404 | `unknown_capability`, `task_not_found`, `agent_not_found` |
| 409 | `envelope_expired`, `replayed_nonce`, `task_id_conflict`, `task_state_conflict`, `task_expired`, `task_attempts_exhausted`, `agent_identity_conflict`, `agent_disabled`, `org_suspended`, `task_agent_unknown`, `lease_invalid`, `lease_superseded`, `lease_expired` |
| 413 | `body_too_large` (JSON body > 1 MiB) |
| 500 | `lease_corrupt` (the stored envelope is no longer JSON — a damaged row, not a client error) |
| 503 | `no_healthy_agent`, `pap_crypto_unavailable` (no crypto wheel on the verifying host) |

¹ malformed signature *encoding/length* is a 400; a well-formed signature that
does not verify is a 401.

## 10. Security considerations

- **What the signature proves**: possession of the private key of a registered
  agent at signing time. Nothing else. TLS protects the wire; PAP protects
  against a compromised or lying relay between the products.
- **Replay window**: an envelope is useless after `expires_at` (≤ 15 min from
  issue) and a captured envelope replayed byte-identically is only an idempotent
  no-op. Fresh re-signing with a new nonce is, by definition, a new instruction
  by the key holder.
- **No confidentiality**: the hub sees payloads in plaintext; put secrets in
  references (ids, sealed blobs), not in PAP payloads.
- **Endpoint discipline**: delivery only to registered `https` endpoints (http
  only on loopback/private networks), no credentials in URLs. Every delivery
  re-resolves the host once, refuses the endpoint if any answer is a
  metadata/link-local address, refuses private answers unless the operator set
  `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS=1`, then dials the validated address with
  the original host for `Host`/SNI (no second lookup, so no rebinding). A 3xx is
  `redirect_refused`, never followed. Failures are recorded as stable codes
  (`ssrf_blocked`, `resolve_failed`, `redirect_refused`, `connect_error`, …)
  inside the task's attempt list. Registration is admin-gated; an attacker who
  can register an endpoint has already won the admin credential — the transport
  checks are defence against a *registered* endpoint that lies about where its
  name resolves today.
- **Credential surface**: a `pxag_` token is one agent, one closed scope list,
  hash-only at rest, revocable in one write; it can never reach admin or
  credential-management routes, and every dead presentation is audited without
  token material. The pull ack is authenticated by that credential plus the
  lease id; the signed envelope stays the unit of intent.
- **Least data**: the task view and the reproducibility hashes let operators
  audit routing without reading payload content; error details name rules, not
  values.

## 11. Versioning

`pap_version` is exact-match (`"1.0"`). Any incompatible change ships as
`"1.x"` with a new document revision and a receiver-side gate; additive
capabilities belong in `payload`, not in new envelope fields — the nine-key set
is closed by design (§3). The reserved `pap.callback` capability keeps result
reporting out of the dispatch namespace forever.

## 12. Reference implementation map

| topic | source |
|-------|--------|
| envelope, canonical JSON, signing | `gateway/app/pap/envelope.py` |
| registry, routing, replay ledger, callbacks, leases | `gateway/app/pap/scheduler.py` |
| pinned, redirect-free delivery | `gateway/app/pap/transport.py` |
| agent credentials, scopes, audit | `gateway/security/agent_identity.py` |
| routes and error handler | `gateway/app/main.py` (`/api/v1/pap/…`) |
| tables (`pap_agents`, `pap_tasks`, `pap_replays`, `pap_leases`, `agent_credentials`, `agent_credential_audit`, `organizations`, `agent_grants`) | `gateway/app/database.py` (schema v8) |
| conformance tests | `gateway/tests/test_pap.py`, `test_pap_pull.py`, `test_pap_ssrf.py`, `test_agent_identity.py` |
| self-test checks (incl. the §4.1 vector and the credential group) | `gateway/app/pap/__init__.py`, `gateway/security/agent_identity.py` |
