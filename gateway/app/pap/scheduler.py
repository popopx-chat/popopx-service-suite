# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The cross-product scheduler: agent registry, capability routing, task state.

What this is
------------
Three products — bot-studio, this service suite and the macOS node — need to
call each other's capabilities without each pair inventing its own transport.
PAP v1 makes the unit a signed envelope (see :mod:`app.pap.envelope`) and this
module is the control plane in front of it:

* **registration** publishes an agent, its product, the closed list of
  capabilities it implements, its delivery mode (``push``/``pull``) and the one
  endpoint that accepts its tasks. Registration doubles as the heartbeat, and
  the dedicated heartbeat route exists for credentials that hold only
  ``pap:heartbeat``;
* **dispatch** verifies the envelope signature against a key registered for the
  claimed ``source_product``, records the nonce, resolves the capability to the
  healthiest agent, and either POSTs the signed envelope (``push``) or parks it
  targeted at the agent for a lease (``pull``). A push delivery that times out
  or answers non-2xx is retried on the next eligible agent in the same
  dispatch; three consecutive failures open that agent's circuit until its next
  heartbeat;
* **lease/acknowledge** is the NAT-friendly half of the queue: a pull agent
  leases the oldest task targeted at it, gets the signed envelope, and reports
  the result with the lease id. A lease has a short TTL; an expired lease
  returns the task to the queue (bounded by ``MAX_TASK_ATTEMPTS``) so a crashed
  agent cannot strand work. The task lifecycle therefore gains ``leased``;
* **callback** accepts the target agent's signed result envelope for one task.
  A task is completed once; a byte-identical callback is an idempotent
  duplicate, a different verdict is a refusal.

Health is derived, never stored: ``last_heartbeat_ms`` is the fact and
``healthy`` / ``degraded`` / ``offline`` are computed against the caller's
clock, the same rule the compute registry follows. The delivery circuit is the
one stored counter (``consecutive_failures``); it is reset by a success or a
fresh registration, so an agent that was partitioned recovers by heartbeating
rather than by an operator clearing state.

Timing and retries
------------------
Every deadline is the envelope's own ``expires_at``: a task cannot outlive the
signature that created it. ``GET .../tasks/{id}`` and a late callback both flip
an unfinished task to ``timed_out`` — lazily, because a scheduler with no
background worker is easier to reason about than one whose state changes while
nobody is looking. Idempotent retry means a *fresh* signed envelope naming the
same ``task_id`` and the same content is answered with the existing task
instead of a second delivery; a ``delivery_failed`` task is the one state where
that retry also re-attempts delivery, bounded by ``MAX_TASK_ATTEMPTS``.

The module is stdlib-only at import. Signature verification lazy-imports
``cryptography`` and raises :class:`~app.pap.envelope.PapCryptoUnavailable`
(an honest 503) when the wheel is absent, so the wheel-less self-test tier can
still prove the registry and routing rules.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .envelope import (
    CALLBACK_CAPABILITY,
    CAPABILITY_RE,
    MAX_PAYLOAD_BYTES,
    PapCryptoUnavailable,
    PapError,
    SOURCE_PRODUCTS,
    canonical_json,
    check_public_key_parses,
    normalize_callback_payload,
    public_key_fingerprint,
    validate_envelope,
    verify_signature,
)

__all__ = [
    "AGENT_ID_RE",
    "AGENT_HEALTHY_WINDOW_MS",
    "AGENT_DEGRADED_WINDOW_MS",
    "CIRCUIT_FAILURE_THRESHOLD",
    "DELIVERY_TIMEOUT_SECONDS",
    "LEASE_TTL_MS",
    "MAX_DELIVERY_ATTEMPTS",
    "MAX_TASK_ATTEMPTS",
    "PapService",
    "health_for",
    "http_fetcher",
    "normalize_capabilities",
    "validate_endpoint",
]

#: Same windows as the compute registry: a link heard from inside 90 s is
#: healthy, 300 s is the grace a restarting agent gets, past that it is offline.
AGENT_HEALTHY_WINDOW_MS = 90_000
AGENT_DEGRADED_WINDOW_MS = 300_000

#: Consecutive delivery failures that open an agent's circuit. Small on purpose:
#: a dead product should stop costing every caller the same timeout.
CIRCUIT_FAILURE_THRESHOLD = 3

#: One dispatch tries at most this many agents, each once (the timeout fallback).
MAX_DELIVERY_ATTEMPTS = 3

#: A task that keeps failing delivery may be retried with new envelopes, but it
#: is not allowed to occupy the scheduler forever.
MAX_TASK_ATTEMPTS = 8

#: The delivery socket timeout. The route runs dispatch in a worker thread, so
#: this bounds a request rather than the gateway's event loop.
DELIVERY_TIMEOUT_SECONDS = 4.0

#: One pull lease's lifetime. Short enough that a crashed agent strands a task
#: for a minute, long enough that a slow task is not re-queued mid-flight. The
#: envelope's own ``expires_at`` still caps it, so a lease never outlives the
#: signature that created the task.
LEASE_TTL_MS = 60_000

#: How long an accepted nonce is remembered past its envelope's expiry. The
#: envelope itself cannot be replayed after ``expires_at``, so this only keeps
#: the "seen this nonce" evidence long enough to explain a late replay.
REPLAY_RETENTION_MS = 24 * 60 * 60 * 1000

AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
ORG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
MAX_CAPABILITIES = 32
MAX_ENDPOINT_CHARS = 512
MAX_DISPLAY_NAME_CHARS = 64
TRANSPORTS = ("push", "pull")


def _now(now_ms_value: Optional[int]) -> int:
    return int(now_ms_value) if now_ms_value is not None else int(time.time() * 1000)


def normalize_capabilities(raw: Any) -> List[str]:
    """Validate the closed capability list an agent publishes.

    Order is preserved (the console shows it as the operator wrote it) and
    duplicates are removed. An invalid name is refused by name; nothing is
    dropped silently, because a dropped capability is a dispatch that later
    answers "unknown_capability" for no visible reason.
    """
    if raw is None or not isinstance(raw, (list, tuple)):
        raise PapError("capabilities_invalid", "capabilities must be a list of names")
    if not raw:
        raise PapError("capabilities_invalid", "an agent must publish at least one capability")
    if len(raw) > MAX_CAPABILITIES:
        raise PapError("capabilities_invalid", "at most %d capabilities per agent" % MAX_CAPABILITIES)
    names: List[str] = []
    for value in raw:
        if not isinstance(value, str) or not CAPABILITY_RE.match(value):
            raise PapError(
                "capability_invalid",
                "capability %r must match %s" % (value, CAPABILITY_RE.pattern),
            )
        if value not in names:
            names.append(value)
    return names


def _is_lan_host(hostname: str) -> bool:
    host = str(hostname or "").strip().lower()
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Link-local is where cloud metadata lives; "private" plus loopback is the
    # operator's own network, which is what a plain-http agent endpoint means.
    return bool(address.is_loopback or (address.is_private and not address.is_link_local))


def validate_endpoint(value: Any) -> str:
    """One HTTPS URL, or HTTP only for loopback/private addresses.

    An agent endpoint is registered by an admin, but the gateway still must not
    become a generic SSRF proxy: the public internet is HTTPS-only, the metadata
    link-local range is refused, and credentials or fragments in the URL are
    refused because they change what the request means. Redirects are not
    followed by :func:`http_fetcher` for the same reason.
    """
    text = str(value or "").strip()
    if not text:
        raise PapError("endpoint_invalid", "an agent endpoint is required")
    if len(text) > MAX_ENDPOINT_CHARS:
        raise PapError("endpoint_invalid", "the endpoint exceeds %d characters" % MAX_ENDPOINT_CHARS)
    if re.search(r"\s", text):
        raise PapError("endpoint_invalid", "the endpoint may not contain whitespace")
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https"):
        raise PapError("endpoint_invalid", "the endpoint scheme must be https (or http on a private network)")
    if parts.username or parts.password:
        raise PapError("endpoint_invalid", "the endpoint may not carry credentials")
    if not parts.hostname:
        raise PapError("endpoint_invalid", "the endpoint has no host")
    if parts.fragment:
        raise PapError("endpoint_invalid", "the endpoint may not carry a fragment")
    if parts.scheme == "http" and not _is_lan_host(parts.hostname):
        raise PapError("endpoint_invalid", "a public endpoint must use https")
    return text


def _endpoint_host(endpoint: str) -> str:
    try:
        return str(urlsplit(str(endpoint)).hostname or "")
    except ValueError:
        return ""


def health_for(last_heartbeat_ms: Optional[int], now_ms_value: int) -> str:
    """``unknown`` / ``healthy`` / ``degraded`` / ``offline``, derived not stored."""
    if last_heartbeat_ms is None:
        return "unknown"
    age = int(now_ms_value) - int(last_heartbeat_ms)
    if age <= AGENT_HEALTHY_WINDOW_MS:
        return "healthy"
    if age <= AGENT_DEGRADED_WINDOW_MS:
        return "degraded"
    return "offline"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is an answer, not an invitation: the registered host was the target."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def http_fetcher(method: str, url: str, headers: Mapping[str, str], body: bytes) -> Tuple[int, bytes]:
    """The default delivery transport: stdlib, no redirects, bounded read."""
    request = urllib.request.Request(
        url,
        data=body if str(method).upper() != "GET" else None,
        headers=dict(headers),
        method=str(method).upper(),
    )
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=DELIVERY_TIMEOUT_SECONDS) as response:
            return int(response.status), response.read(MAX_PAYLOAD_BYTES)
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(MAX_PAYLOAD_BYTES)


class PapService:
    """The PAP v1 registry and scheduler over one database handle."""

    def __init__(
        self,
        db: Any,
        *,
        fetcher: Optional[Any] = None,
        clock: Optional[Any] = None,
    ) -> None:
        self.db = db
        if fetcher is None:
            # Hardened default: pinned DNS, no redirects, private destinations
            # refused. `main.py` passes an explicitly configured fetcher.
            from .transport import pinned_fetcher

            fetcher = pinned_fetcher()
        self.fetcher = fetcher
        self._clock = clock if clock is not None else (lambda: int(time.time() * 1000))

    # ── agents ──────────────────────────────────────────────────────────────

    def register(
        self,
        body: Any,
        *,
        now_ms_value: Optional[int] = None,
        signer_agent_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create or heartbeat one agent. The only admin-side registry write.

        ``signer_agent_id`` is set when the caller authenticated with a ``pxag_``
        credential. Such a caller may only refresh *its own* record, may not
        create an agent (that is the operator's grant), and may not widen its
        own capability list — a self-declared capability is a claim on work the
        operator never routed to it.
        """
        now = self._now(now_ms_value)
        if not isinstance(body, Mapping):
            raise PapError("register_not_object", "the registration body must be a JSON object")
        allowed = {
            "agent_id", "product", "public_key", "capabilities", "endpoint",
            "transport", "org_id", "display_name",
        }
        unknown = sorted(set(body) - allowed)
        if unknown:
            raise PapError("register_field_unknown", "unknown registration field(s): %s" % ", ".join(unknown))
        missing = sorted({"agent_id", "product", "public_key", "capabilities", "endpoint"} - set(body))
        if missing:
            raise PapError("register_field_missing", "missing registration field(s): %s" % ", ".join(missing))

        agent_id = body.get("agent_id")
        if not isinstance(agent_id, str) or not AGENT_ID_RE.match(agent_id):
            raise PapError("agent_id_invalid", "agent_id must match %s" % AGENT_ID_RE.pattern)
        if signer_agent_id is not None and str(agent_id) != str(signer_agent_id):
            raise PapError(
                "agent_credential_mismatch",
                "this credential belongs to %r, not %r" % (signer_agent_id, agent_id),
                status_code=403,
            )
        product = body.get("product")
        if product not in SOURCE_PRODUCTS:
            raise PapError("source_product_unknown", "product must be one of %s" % ", ".join(SOURCE_PRODUCTS))
        public_key = str(body.get("public_key") or "")
        check_public_key_parses(public_key)
        capabilities = normalize_capabilities(body.get("capabilities"))
        endpoint = validate_endpoint(body.get("endpoint"))

        transport = body.get("transport", "push")
        if transport not in TRANSPORTS:
            raise PapError("transport_invalid", "transport must be one of %s" % ", ".join(TRANSPORTS))
        org_id = str(body.get("org_id") or "")
        if org_id and not ORG_ID_RE.match(org_id):
            raise PapError("org_id_invalid", "org_id must match %s" % ORG_ID_RE.pattern)
        display_name = str(body.get("display_name") or "")
        if len(display_name) > MAX_DISPLAY_NAME_CHARS or any(ord(ch) < 32 for ch in display_name):
            raise PapError(
                "display_name_invalid",
                "display_name must be at most %d printable characters" % MAX_DISPLAY_NAME_CHARS,
            )

        with self.db.transaction() as conn:
            if org_id:
                org = conn.execute(
                    "SELECT status FROM organizations WHERE org_id = ?", (org_id,)
                ).fetchone()
                if org is None:
                    raise PapError("org_unknown", "organisation %r does not exist" % org_id)
                if str(org["status"]) != "active":
                    raise PapError("org_suspended", "organisation %r is not active" % org_id, status_code=409)
            row = conn.execute("SELECT * FROM pap_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            if row is not None:
                if signer_agent_id is not None:
                    try:
                        granted = set(json.loads(str(row["capabilities_json"] or "[]")))
                    except ValueError:
                        granted = set()
                    if granted != set(capabilities):
                        raise PapError(
                            "capabilities_locked",
                            "an agent credential cannot change its capability list;"
                            " ask the operator to re-register the agent",
                            status_code=409,
                        )
                if str(row["product"]) != product:
                    raise PapError(
                        "agent_identity_conflict",
                        "agent %r is registered as %s; its product cannot change" % (agent_id, row["product"]),
                        status_code=409,
                    )
                if str(row["public_key"]) != public_key:
                    raise PapError(
                        "agent_identity_conflict",
                        "agent %r already has a different public key; register a new agent id to rotate" % agent_id,
                        status_code=409,
                    )
                keep_transport = transport if "transport" in body else str(row["transport"] or "push")
                keep_org = org_id if "org_id" in body else str(row["org_id"] or "")
                keep_name = display_name if "display_name" in body else str(row["display_name"] or "")
                if keep_org and keep_org != str(row["org_id"] or ""):
                    org = conn.execute(
                        "SELECT status FROM organizations WHERE org_id = ?", (keep_org,)
                    ).fetchone()
                    if org is None or str(org["status"]) != "active":
                        raise PapError("org_unknown", "organisation %r is missing or suspended" % keep_org)
                conn.execute(
                    "UPDATE pap_agents SET capabilities_json = ?, endpoint = ?, transport = ?,"
                    " org_id = ?, display_name = ?, consecutive_failures = 0,"
                    " last_heartbeat_ms = ?, updated_at_ms = ? WHERE agent_id = ?",
                    (json.dumps(capabilities), endpoint, keep_transport, keep_org, keep_name,
                     now, now, agent_id),
                )
            else:
                if signer_agent_id is not None:
                    raise PapError(
                        "agent_not_found",
                        "an agent credential cannot create agent %r; the operator registers it"
                        % agent_id,
                        status_code=404,
                    )
                conn.execute(
                    "INSERT INTO pap_agents (agent_id, product, public_key, capabilities_json, endpoint,"
                    " transport, org_id, display_name, status, consecutive_failures,"
                    " last_heartbeat_ms, registered_at_ms, updated_at_ms)"
                    " VALUES (?,?,?,?,?,?,?,?,'active',0,?,?,?)",
                    (agent_id, product, public_key, json.dumps(capabilities), endpoint,
                     transport, org_id, display_name, now, now, now),
                )
            row = conn.execute("SELECT * FROM pap_agents WHERE agent_id = ?", (agent_id,)).fetchone()

        return {
            "ok": True,
            "agent": self._agent_view(row, now),
            "heartbeat_at_ms": now,
        }

    def heartbeat(self, agent_id: str, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        """Record liveness only. A heartbeat is evidence of recovery, so it
        closes the delivery circuit; it never changes identity or capabilities."""
        now = self._now(now_ms_value)
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM pap_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            if row is None:
                raise PapError("agent_not_found", "no agent %r" % agent_id, status_code=404)
            if str(row["status"]) != "active":
                raise PapError("agent_disabled", "agent %r is disabled" % agent_id, status_code=409)
            conn.execute(
                "UPDATE pap_agents SET last_heartbeat_ms = ?, consecutive_failures = 0,"
                " updated_at_ms = ? WHERE agent_id = ?",
                (now, now, agent_id),
            )
            row = conn.execute("SELECT * FROM pap_agents WHERE agent_id = ?", (agent_id,)).fetchone()
        return {"ok": True, "agent": self._agent_view(row, now), "heartbeat_at_ms": now}

    def capabilities(self, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        """The capability view: every agent, plus one row per capability name."""
        now = self._now(now_ms_value)
        rows = self.db.query("SELECT * FROM pap_agents ORDER BY agent_id")
        agents = [self._agent_view(row, now) for row in rows]
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for agent in agents:
            for capability in agent["capabilities"]:
                grouped.setdefault(capability, []).append(agent)
        summary = [
            {
                "capability": capability,
                "agents": [entry["agent_id"] for entry in entries],
                "dispatchable_agents": [entry["agent_id"] for entry in entries if entry["dispatchable"]],
                "dispatchable": any(entry["dispatchable"] for entry in entries),
            }
            for capability, entries in sorted(grouped.items())
        ]
        return {"ok": True, "products": list(SOURCE_PRODUCTS), "agents": agents, "capabilities": summary}

    # ── dispatch ────────────────────────────────────────────────────────────

    def dispatch(
        self,
        raw_envelope: Any,
        *,
        now_ms_value: Optional[int] = None,
        signer_agent_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify, switch-once-record, route, deliver. Idempotent by task_id.

        ``signer_agent_id`` is set when the caller authenticated with a
        ``pxag_`` credential: the envelope's signing key must belong to that
        agent, not merely to the claimed product.
        """
        now = self._now(now_ms_value)
        envelope = validate_envelope(raw_envelope, now_ms_value=now)
        if envelope["target_capability"] == CALLBACK_CAPABILITY:
            raise PapError("target_capability_reserved", "%s is reserved for callbacks" % CALLBACK_CAPABILITY)

        source = self._resolve_signer(envelope)
        if signer_agent_id is not None and str(source["agent_id"]) != str(signer_agent_id):
            raise PapError(
                "agent_credential_mismatch",
                "this credential belongs to %r, but the envelope was signed by %r"
                % (signer_agent_id, source["agent_id"]),
                status_code=403,
            )
        request_sha = _request_sha256(envelope)
        envelope_sha = _envelope_sha256(envelope)

        existing = self._task_row(envelope["task_id"])
        if existing is not None:
            return self._dispatch_existing(existing, source, envelope, request_sha, envelope_sha, now)

        candidates, known = self._candidates(str(envelope["target_capability"]), now)
        if not known:
            raise PapError(
                "unknown_capability",
                "no registered agent declares %s" % envelope["target_capability"],
                status_code=404,
            )
        if not candidates:
            raise PapError("no_healthy_agent", self._no_agent_detail(envelope["target_capability"], now), status_code=503)

        try:
            with self.db.transaction() as conn:
                self._remember_nonce(conn, source["agent_id"], envelope, envelope_sha, now)
                conn.execute(
                    "INSERT INTO pap_tasks (task_id, source_product, source_agent_id, target_capability,"
                    " target_agent_id, status, request_sha256, envelope_json, result_json, error_json,"
                    " attempts, issued_at_ms, expires_at_ms, dispatched_at_ms, completed_at_ms, updated_at_ms)"
                    " VALUES (?,?,?,?,'','queued',?,?,NULL,NULL,0,?,?,NULL,NULL,?)",
                    (
                        envelope["task_id"],
                        envelope["source_product"],
                        source["agent_id"],
                        envelope["target_capability"],
                        request_sha,
                        _envelope_text(envelope),
                        envelope["issued_at"],
                        envelope["expires_at"],
                        now,
                    ),
                )
        except sqlite3.IntegrityError:
            # Two identical dispatches raced past the existence check. The row
            # that won is the task; this call is the idempotent retry.
            existing = self._task_row(envelope["task_id"])
            if existing is None:
                raise
            return self._dispatch_existing(existing, source, envelope, request_sha, envelope_sha, now)

        self._deliver(str(envelope["task_id"]), envelope, candidates, now)
        return self._task_body(self._task_row(str(envelope["task_id"])), now=now, idempotent=False)

    def _dispatch_existing(
        self,
        existing: Mapping[str, Any],
        source: Mapping[str, Any],
        envelope: Mapping[str, Any],
        request_sha: str,
        envelope_sha: str,
        now: int,
    ) -> Dict[str, Any]:
        if str(existing["source_agent_id"]) != str(source["agent_id"]) or str(existing["request_sha256"]) != request_sha:
            raise PapError(
                "task_id_conflict",
                "task %r already exists with different content" % existing["task_id"],
                status_code=409,
            )

        candidates: List[Mapping[str, Any]] = []
        retry = False
        with self.db.transaction() as conn:
            state = self._remember_nonce(conn, source["agent_id"], envelope, envelope_sha, now)
            if state == "replay":
                return self._task_body(existing, now=now, idempotent=True)
            if str(existing["status"]) == "delivery_failed":
                attempts = int(existing["attempts"])
                if attempts >= MAX_TASK_ATTEMPTS:
                    raise PapError(
                        "task_attempts_exhausted",
                        "task %r spent all %d delivery attempts" % (existing["task_id"], MAX_TASK_ATTEMPTS),
                        status_code=409,
                    )
                candidates, known = self._candidates(str(existing["target_capability"]), now)
                if not known:
                    raise PapError("unknown_capability", "the capability is no longer registered", status_code=404)
                if not candidates:
                    raise PapError(
                        "no_healthy_agent",
                        self._no_agent_detail(str(existing["target_capability"]), now),
                        status_code=503,
                    )
                conn.execute(
                    "UPDATE pap_tasks SET envelope_json = ?, issued_at_ms = ?, expires_at_ms = ?,"
                    " status = 'queued', updated_at_ms = ? WHERE task_id = ?",
                    (_envelope_text(envelope), envelope["issued_at"], envelope["expires_at"], now, existing["task_id"]),
                )
                retry = True
            else:
                return self._task_body(existing, now=now, idempotent=True)

        if retry:
            self._deliver(str(existing["task_id"]), envelope, candidates, now)
            return self._task_body(self._task_row(str(existing["task_id"])), now=now, idempotent=True)
        return self._task_body(self._task_row(str(existing["task_id"])), now=now, idempotent=True)

    def _deliver(
        self,
        task_id: str,
        envelope: Mapping[str, Any],
        candidates: Sequence[Mapping[str, Any]],
        now: int,
    ) -> None:
        """Try eligible agents in order; one timeout does not fail the dispatch."""
        task = self._task_row(task_id)
        base_attempts = int(task["attempts"]) if task is not None else 0
        failures: List[Dict[str, Any]] = []
        made = 0
        for agent in list(candidates)[:MAX_DELIVERY_ATTEMPTS]:
            made += 1
            if str(agent["transport"] or "push") == "pull":
                # A NAT-bound agent pulls. Routing still picks the agent; the
                # envelope stays parked until that agent leases it.
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE pap_tasks SET status = 'queued', target_agent_id = ?,"
                        " dispatched_at_ms = COALESCE(dispatched_at_ms, ?), attempts = ?,"
                        " error_json = NULL, updated_at_ms = ? WHERE task_id = ?",
                        (agent["agent_id"], now, base_attempts + made, now, task_id),
                    )
                return
            failure = self._post(agent, envelope)
            if failure is None:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE pap_agents SET consecutive_failures = 0, updated_at_ms = ? WHERE agent_id = ?",
                        (now, agent["agent_id"]),
                    )
                    conn.execute(
                        "UPDATE pap_tasks SET status = 'dispatched', target_agent_id = ?, dispatched_at_ms = ?,"
                        " attempts = ?, error_json = NULL, updated_at_ms = ? WHERE task_id = ?",
                        (agent["agent_id"], now, base_attempts + made, now, task_id),
                    )
                return
            failures.append(failure)
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE pap_agents SET consecutive_failures = consecutive_failures + 1,"
                    " last_failure_ms = ?, updated_at_ms = ? WHERE agent_id = ?",
                    (now, now, agent["agent_id"]),
                )
        last_agent = str(failures[-1]["agent_id"]) if failures else ""
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE pap_tasks SET status = 'delivery_failed', target_agent_id = ?, attempts = ?,"
                " error_json = ?, updated_at_ms = ? WHERE task_id = ?",
                (
                    last_agent,
                    base_attempts + made,
                    json.dumps({"code": "delivery_failed", "attempts": failures}, separators=(",", ":")),
                    now,
                    task_id,
                ),
            )

    def _post(self, agent: Mapping[str, Any], envelope: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        endpoint = str(agent["endpoint"])
        body = canonical_json(dict(envelope))
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "popopx-pap/1.0",
            "X-Popopx-Pap-Version": "1.0",
            "X-Popopx-Pap-Task": str(envelope["task_id"]),
        }
        try:
            status_code, _response = self.fetcher("POST", endpoint, headers, body)
        except Exception as exc:  # noqa: BLE001 — a network fault is a delivery outcome
            return {
                "agent_id": str(agent["agent_id"]),
                "host": _endpoint_host(endpoint),
                "outcome": "network_error",
                # The hardened transport carries a stable code (`ssrf_blocked`,
                # `redirect_refused`, `timeout`); a bare exception name would
                # put class names into the audit trail instead.
                "error": str(getattr(exc, "code", "") or type(exc).__name__),
            }
        if 200 <= int(status_code) < 300:
            return None
        return {
            "agent_id": str(agent["agent_id"]),
            "host": _endpoint_host(endpoint),
            "outcome": "http_%d" % int(status_code),
        }

    # ── pull queue ──────────────────────────────────────────────────────────

    def _reclaim_leases(self, conn: sqlite3.Connection, now: int) -> None:
        """Expire leases past their TTL and put their tasks back on the queue.

        This runs inside the caller's write transaction, on every lease, ack
        and task read. There is no background thread: a lease left by a crashed
        agent is reclaimed by the next thing that looks, and the task's attempt
        counter is what bounds how long a crash loop can keep requeueing.
        """
        leases = conn.execute(
            "SELECT * FROM pap_leases WHERE status = 'active' AND expires_at_ms <= ?",
            (now,),
        ).fetchall()
        for lease in leases:
            conn.execute(
                "UPDATE pap_leases SET status = 'expired'"
                " WHERE task_id = ? AND lease_id = ? AND status = 'active'",
                (lease["task_id"], lease["lease_id"]),
            )
            task = conn.execute(
                "SELECT * FROM pap_tasks WHERE task_id = ?", (lease["task_id"],)
            ).fetchone()
            if task is None or str(task["status"]) != "leased":
                continue
            if str(task["target_agent_id"]) != str(lease["agent_id"]):
                continue
            attempts = int(task["attempts"]) + 1
            conn.execute(
                "UPDATE pap_agents SET consecutive_failures = consecutive_failures + 1,"
                " last_failure_ms = ?, updated_at_ms = ? WHERE agent_id = ?",
                (now, now, lease["agent_id"]),
            )
            if now >= int(task["expires_at_ms"]):
                conn.execute(
                    "UPDATE pap_tasks SET status = 'timed_out', attempts = ?, completed_at_ms = ?,"
                    " updated_at_ms = ? WHERE task_id = ?",
                    (attempts, now, now, task["task_id"]),
                )
            elif attempts >= MAX_TASK_ATTEMPTS:
                conn.execute(
                    "UPDATE pap_tasks SET status = 'delivery_failed', attempts = ?,"
                    " error_json = ?, updated_at_ms = ? WHERE task_id = ?",
                    (
                        attempts,
                        json.dumps(
                            {"code": "lease_expired", "attempts": attempts},
                            separators=(",", ":"),
                        ),
                        now,
                        task["task_id"],
                    ),
                )
            else:
                conn.execute(
                    "UPDATE pap_tasks SET status = 'queued', attempts = ?, updated_at_ms = ?"
                    " WHERE task_id = ?",
                    (attempts, now, task["task_id"]),
                )

    def lease(self, agent_id: str, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        """Take the oldest queued task targeted at this agent, or answer none.

        A pull agent registers once and polls; nothing dials it, so it can live
        behind NAT. The lease is bounded by both the TTL and the envelope's own
        expiry, and the acknowledgement must carry the lease id that was issued.
        """
        now = self._now(now_ms_value)
        agent = self._agent_row(str(agent_id))
        if agent is None:
            raise PapError("agent_not_found", "no agent %r" % agent_id, status_code=404)
        if str(agent["status"]) != "active":
            raise PapError("agent_disabled", "agent %r is disabled" % agent_id, status_code=409)

        with self.db.transaction() as conn:
            self._reclaim_leases(conn, now)
            task = conn.execute(
                "SELECT * FROM pap_tasks WHERE target_agent_id = ? AND status = 'queued'"
                " AND expires_at_ms > ? ORDER BY issued_at_ms, task_id LIMIT 1",
                (str(agent_id), now),
            ).fetchone()
            if task is None:
                return {"ok": True, "lease": None}
            lease_id = "pls_" + secrets.token_urlsafe(12)
            expires = min(now + LEASE_TTL_MS, int(task["expires_at_ms"]))
            existing = conn.execute(
                "SELECT task_id FROM pap_leases WHERE task_id = ?", (task["task_id"],)
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO pap_leases (task_id, lease_id, agent_id, status,"
                    " leased_at_ms, expires_at_ms) VALUES (?,?,?,'active',?,?)",
                    (task["task_id"], lease_id, str(agent_id), now, expires),
                )
            else:
                conn.execute(
                    "UPDATE pap_leases SET lease_id = ?, agent_id = ?, status = 'active',"
                    " leased_at_ms = ?, expires_at_ms = ? WHERE task_id = ?",
                    (lease_id, str(agent_id), now, expires, task["task_id"]),
                )
            conn.execute(
                "UPDATE pap_tasks SET status = 'leased', target_agent_id = ?,"
                " dispatched_at_ms = COALESCE(dispatched_at_ms, ?), updated_at_ms = ?"
                " WHERE task_id = ? AND status = 'queued'",
                (str(agent_id), now, now, task["task_id"]),
            )
            conn.execute(
                "UPDATE pap_agents SET consecutive_failures = 0, updated_at_ms = ? WHERE agent_id = ?",
                (now, str(agent_id)),
            )
            task = conn.execute(
                "SELECT * FROM pap_tasks WHERE task_id = ?", (task["task_id"],)
            ).fetchone()

        try:
            envelope = json.loads(str(task["envelope_json"]))
        except ValueError:
            raise PapError("lease_corrupt", "the stored envelope is not JSON", status_code=500) from None
        return {
            "ok": True,
            "lease": {
                "lease_id": lease_id,
                "agent_id": str(agent_id),
                "task_id": str(task["task_id"]),
                "capability": str(task["target_capability"]),
                "attempts": int(task["attempts"]),
                "expires_at_ms": int(expires),
                "envelope": envelope,
            },
        }

    def acknowledge(
        self,
        agent_id: str,
        task_id: str,
        body: Any,
        *,
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Complete a leased task with ``{lease_id, status, result|error}``.

        The lease id is the proof of possession: an ack from another agent, or
        for a lease that was superseded or expired, completes nothing.
        """
        now = self._now(now_ms_value)
        if not isinstance(body, Mapping):
            raise PapError("ack_not_object", "the acknowledgement body must be a JSON object")
        allowed = {"lease_id", "status", "result", "error"}
        unknown = sorted(set(body) - allowed)
        if unknown:
            raise PapError("ack_field_unknown", "unknown acknowledgement field(s): %s" % ", ".join(unknown))
        lease_id = str(body.get("lease_id") or "")
        if not lease_id:
            raise PapError("ack_lease_required", "lease_id is required")
        payload = normalize_callback_payload(
            {key: value for key, value in dict(body).items() if key != "lease_id"}
        )
        payload_sha = _payload_sha256(payload)

        expired = ""
        with self.db.transaction() as conn:
            self._reclaim_leases(conn, now)
            task = conn.execute("SELECT * FROM pap_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if task is None:
                raise PapError("task_not_found", "no task %r" % task_id, status_code=404)
            duplicate = self._completion_verdict(task, payload_sha)
            if duplicate is not None:
                return self._task_body(task, now=now, idempotent=True, duplicate=duplicate)

            lease = conn.execute(
                "SELECT * FROM pap_leases WHERE task_id = ?", (task_id,)
            ).fetchone()
            if lease is None or str(lease["status"]) != "active":
                raise PapError("lease_invalid", "this task has no active lease", status_code=409)
            if str(lease["agent_id"]) != str(agent_id):
                raise PapError(
                    "lease_foreign",
                    "the lease belongs to %r" % lease["agent_id"],
                    status_code=403,
                )
            if str(lease["lease_id"]) != lease_id:
                raise PapError(
                    "lease_superseded",
                    "the lease id does not match the active lease",
                    status_code=409,
                )
            if now >= int(lease["expires_at_ms"]):
                conn.execute(
                    "UPDATE pap_leases SET status = 'expired' WHERE task_id = ? AND lease_id = ?",
                    (task_id, lease_id),
                )
                expired = "lease_expired"
            elif now >= int(task["expires_at_ms"]):
                conn.execute(
                    "UPDATE pap_leases SET status = 'expired' WHERE task_id = ? AND lease_id = ?",
                    (task_id, lease_id),
                )
                conn.execute(
                    "UPDATE pap_tasks SET status = 'timed_out', completed_at_ms = ?, updated_at_ms = ?"
                    " WHERE task_id = ?",
                    (now, now, task_id),
                )
                expired = "task_expired"
            else:
                conn.execute(
                    "UPDATE pap_tasks SET status = ?, result_json = ?, completed_at_ms = ?,"
                    " error_json = NULL, updated_at_ms = ? WHERE task_id = ?",
                    (payload["status"], canonical_json(payload).decode("utf-8"), now, now, task_id),
                )
                conn.execute(
                    "UPDATE pap_leases SET status = 'acked' WHERE task_id = ? AND lease_id = ?",
                    (task_id, lease_id),
                )
                conn.execute(
                    "UPDATE pap_agents SET consecutive_failures = 0, updated_at_ms = ? WHERE agent_id = ?",
                    (now, str(agent_id)),
                )
                task = conn.execute(
                    "SELECT * FROM pap_tasks WHERE task_id = ?", (task_id,)
                ).fetchone()

        if expired:
            raise PapError(expired, "the lease or task expired before this acknowledgement", status_code=409)
        return self._task_body(task, now=now, idempotent=False)

    # ── tasks and callbacks ─────────────────────────────────────────────────

    def task(self, task_id: str, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        """One task's state. Reading may flip an expired task to ``timed_out``."""
        now = self._now(now_ms_value)
        row = self._task_row(task_id)
        if row is None:
            raise PapError("task_not_found", "no task %r" % task_id, status_code=404)
        row = self._expire_if_due(row, now)
        return self._task_body(row, now=now, idempotent=False)

    def callback(
        self,
        raw_envelope: Any,
        *,
        now_ms_value: Optional[int] = None,
        agent_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record one signed result. Completion is once; an identical retry is not a conflict."""
        now = self._now(now_ms_value)
        envelope = validate_envelope(raw_envelope, now_ms_value=now)
        if envelope["target_capability"] != CALLBACK_CAPABILITY:
            raise PapError(
                "callback_capability_invalid",
                "a result callback targets %s" % CALLBACK_CAPABILITY,
            )

        task = self._task_row(str(envelope["task_id"]))
        if task is None:
            raise PapError("task_not_found", "no task %r" % envelope["task_id"], status_code=404)
        agent = self._agent_row(str(task["target_agent_id"]))
        if agent is None:
            raise PapError("task_agent_unknown", "the task's target agent is not registered", status_code=409)
        if agent_id is not None and str(agent["agent_id"]) != str(agent_id):
            raise PapError(
                "agent_credential_mismatch",
                "this credential belongs to %r, but the task's target is %r"
                % (agent_id, agent["agent_id"]),
                status_code=403,
            )
        if str(envelope["source_product"]) != str(agent["product"]):
            raise PapError("source_product_mismatch", "this task belongs to a %s agent" % agent["product"], status_code=401)
        if not verify_signature(envelope, agent["public_key"]):
            raise PapError("signature_invalid", "the callback signature does not verify", status_code=401)

        payload = normalize_callback_payload(envelope["payload"])
        payload_sha = _payload_sha256(payload)
        envelope_sha = _envelope_sha256(envelope)

        task = self._expire_if_due(task, now)
        duplicate = self._completion_verdict(task, payload_sha)
        if duplicate is not None:
            return self._task_body(task, now=now, idempotent=True, duplicate=duplicate)

        expired = False
        with self.db.transaction() as conn:
            current = conn.execute("SELECT * FROM pap_tasks WHERE task_id = ?", (task["task_id"],)).fetchone()
            if current is None:
                raise PapError("task_not_found", "no task %r" % task["task_id"], status_code=404)
            duplicate = self._completion_verdict(current, payload_sha)
            if duplicate is not None:
                return self._task_body(current, now=now, idempotent=True, duplicate=duplicate)
            if now >= int(current["expires_at_ms"]):
                conn.execute(
                    "UPDATE pap_tasks SET status = 'timed_out', completed_at_ms = ?, updated_at_ms = ?"
                    " WHERE task_id = ?",
                    (now, now, current["task_id"]),
                )
                expired = True
            else:
                self._remember_nonce(conn, str(agent["agent_id"]), envelope, envelope_sha, now)
                conn.execute(
                    "UPDATE pap_tasks SET status = ?, result_json = ?, completed_at_ms = ?,"
                    " error_json = NULL, updated_at_ms = ? WHERE task_id = ?",
                    (payload["status"], canonical_json(payload).decode("utf-8"), now, now, current["task_id"]),
                )
                conn.execute(
                    "UPDATE pap_leases SET status = 'acked' WHERE task_id = ? AND status = 'active'",
                    (current["task_id"],),
                )
        if expired:
            raise PapError("task_expired", "task %r expired at %d" % (task["task_id"], task["expires_at_ms"]), status_code=409)
        return self._task_body(self._task_row(str(task["task_id"])), now=now, idempotent=False)

    @staticmethod
    def _completion_verdict(task: Mapping[str, Any], payload_sha: str) -> Optional[bool]:
        """``None`` = still open; ``True`` = identical completion; raises on conflict."""
        status = str(task["status"])
        if status not in ("succeeded", "failed"):
            return None
        stored = ""
        if task["result_json"]:
            try:
                stored = _payload_sha256(json.loads(str(task["result_json"])))
            except (TypeError, ValueError):
                stored = ""
        if stored == payload_sha:
            return True
        raise PapError(
            "task_state_conflict",
            "task %r already completed with a different result" % task["task_id"],
            status_code=409,
        )

    # ── helpers ─────────────────────────────────────────────────────────────

    def _now(self, now_ms_value: Optional[int]) -> int:
        return int(now_ms_value) if now_ms_value is not None else int(self._clock())

    def _agent_row(self, agent_id: str) -> Optional[Mapping[str, Any]]:
        return self.db.query_one("SELECT * FROM pap_agents WHERE agent_id = ?", (agent_id,))

    def _task_row(self, task_id: str) -> Optional[Mapping[str, Any]]:
        return self.db.query_one("SELECT * FROM pap_tasks WHERE task_id = ?", (task_id,))

    def _resolve_signer(self, envelope: Mapping[str, Any]) -> Mapping[str, Any]:
        """The registered key that actually signed this envelope.

        Several agents may serve one product (two bot-studio instances), so the
        envelope names the product and the scheduler asks each active key. The
        first verifying key identifies the signer; no key verifying is a 401.
        """
        rows = self.db.query(
            "SELECT * FROM pap_agents WHERE product = ? ORDER BY agent_id",
            (envelope["source_product"],),
        )
        if not rows:
            raise PapError(
                "source_not_registered",
                "no agent of %s is registered" % envelope["source_product"],
                status_code=401,
            )
        for row in rows:
            try:
                if verify_signature(envelope, row["public_key"]):
                    return row
            except PapCryptoUnavailable:
                raise
        raise PapError("signature_invalid", "no key registered for %s signed this envelope" % envelope["source_product"], status_code=401)

    def _candidates(self, capability: str, now: int) -> Tuple[List[Mapping[str, Any]], bool]:
        """Dispatchable agents for one capability, healthiest and least loaded first."""
        rows = self.db.query(
            "SELECT a.*,"
            " (SELECT COUNT(*) FROM pap_tasks t WHERE t.target_agent_id = a.agent_id"
            "  AND t.status IN ('queued','leased','dispatched')) AS active_tasks"
            " FROM pap_agents a WHERE a.status = 'active' ORDER BY a.agent_id"
        )
        known = False
        eligible: List[Mapping[str, Any]] = []
        for row in rows:
            try:
                capabilities = json.loads(str(row["capabilities_json"] or "[]"))
            except ValueError:
                capabilities = []
            if capability not in capabilities:
                continue
            known = True
            if health_for(row["last_heartbeat_ms"], now) != "healthy":
                continue
            if int(row["consecutive_failures"]) >= CIRCUIT_FAILURE_THRESHOLD:
                continue
            eligible.append(row)
        eligible.sort(
            key=lambda row: (
                int(row["consecutive_failures"]),
                int(row["active_tasks"]),
                -int(row["last_heartbeat_ms"] or 0),
                str(row["agent_id"]),
            )
        )
        return eligible, known

    def _no_agent_detail(self, capability: str, now: int) -> str:
        rows = self.db.query("SELECT * FROM pap_agents ORDER BY agent_id")
        reasons: List[str] = []
        for row in rows:
            try:
                capabilities = json.loads(str(row["capabilities_json"] or "[]"))
            except ValueError:
                continue
            if capability not in capabilities:
                continue
            if int(row["consecutive_failures"]) >= CIRCUIT_FAILURE_THRESHOLD:
                reasons.append("%s=circuit_open" % row["agent_id"])
            else:
                reasons.append("%s=%s" % (row["agent_id"], health_for(row["last_heartbeat_ms"], now)))
        detail = "capability %s has no dispatchable agent" % capability
        if reasons:
            detail += " (%s)" % ", ".join(reasons[:8])
        return detail

    def _remember_nonce(
        self,
        conn: sqlite3.Connection,
        agent_id: str,
        envelope: Mapping[str, Any],
        envelope_sha: str,
        now: int,
    ) -> str:
        """Record one accepted nonce; return ``new`` or ``replay`` for identical bytes."""
        conn.execute(
            "DELETE FROM pap_replays WHERE expires_at_ms < ?",
            (now - REPLAY_RETENTION_MS,),
        )
        try:
            conn.execute(
                "INSERT INTO pap_replays (source_agent_id, nonce, task_id, envelope_sha256, seen_at_ms, expires_at_ms)"
                " VALUES (?,?,?,?,?,?)",
                (agent_id, envelope["nonce"], envelope["task_id"], envelope_sha, now, int(envelope["expires_at"])),
            )
            return "new"
        except sqlite3.IntegrityError:
            row = conn.execute(
                "SELECT * FROM pap_replays WHERE source_agent_id = ? AND nonce = ?",
                (agent_id, envelope["nonce"]),
            ).fetchone()
            if (
                row is not None
                and str(row["envelope_sha256"]) == envelope_sha
                and str(row["task_id"]) == str(envelope["task_id"])
            ):
                return "replay"
            raise PapError(
                "replayed_nonce",
                "nonce %r was already used on a different envelope" % envelope["nonce"],
                status_code=409,
            ) from None

    def _expire_if_due(self, row: Mapping[str, Any], now: int) -> Mapping[str, Any]:
        status = str(row["status"])
        if status not in ("queued", "dispatched", "leased"):
            return row
        if status != "leased" and now < int(row["expires_at_ms"]):
            return row
        with self.db.transaction() as conn:
            self._reclaim_leases(conn, now)
            conn.execute(
                "UPDATE pap_tasks SET status = 'timed_out', completed_at_ms = ?, updated_at_ms = ?"
                " WHERE task_id = ? AND status IN ('queued','dispatched','leased')"
                " AND expires_at_ms <= ?",
                (now, now, row["task_id"], now),
            )
        refreshed = self._task_row(str(row["task_id"]))
        return refreshed if refreshed is not None else row

    def _agent_view(self, row: Mapping[str, Any], now: int) -> Dict[str, Any]:
        capabilities = json.loads(str(row["capabilities_json"] or "[]"))
        failures = int(row["consecutive_failures"])
        health = health_for(row["last_heartbeat_ms"], now)
        active = int(
            self.db.scalar(
                "SELECT COUNT(*) FROM pap_tasks WHERE target_agent_id = ?"
                " AND status IN ('queued','leased','dispatched')",
                (row["agent_id"],),
                default=0,
            )
            or 0
        )
        return {
            "agent_id": str(row["agent_id"]),
            "product": str(row["product"]),
            "capabilities": capabilities,
            "endpoint": str(row["endpoint"]),
            "transport": str(row["transport"] or "push"),
            "org_id": str(row["org_id"] or ""),
            "display_name": str(row["display_name"] or ""),
            "status": str(row["status"] or "active"),
            "endpoint_host": _endpoint_host(str(row["endpoint"])),
            "public_key_fingerprint": public_key_fingerprint(row["public_key"]),
            "health": health,
            "circuit": "open" if failures >= CIRCUIT_FAILURE_THRESHOLD else "closed",
            "consecutive_failures": failures,
            "dispatchable": health == "healthy" and failures < CIRCUIT_FAILURE_THRESHOLD,
            "active_tasks": active,
            "last_heartbeat_ms": row["last_heartbeat_ms"],
            "last_failure_ms": row["last_failure_ms"],
            "registered_at_ms": row["registered_at_ms"],
            "updated_at_ms": row["updated_at_ms"],
        }

    def _task_body(
        self,
        row: Optional[Mapping[str, Any]],
        *,
        now: int,
        idempotent: bool,
        duplicate: Optional[bool] = None,
    ) -> Dict[str, Any]:
        if row is None:
            raise PapError("task_not_found", "the task disappeared", status_code=404)
        result = None
        if row["result_json"]:
            try:
                result = json.loads(str(row["result_json"]))
            except ValueError:
                result = None
        error = None
        if row["error_json"]:
            try:
                error = json.loads(str(row["error_json"]))
            except ValueError:
                error = None
        lease_row = self.db.query_one(
            "SELECT lease_id, agent_id, expires_at_ms FROM pap_leases"
            " WHERE task_id = ? AND status = 'active'",
            (row["task_id"],),
        )
        task = {
            "task_id": str(row["task_id"]),
            "status": str(row["status"]),
            "source_product": str(row["source_product"]),
            "source_agent_id": str(row["source_agent_id"]),
            "target_capability": str(row["target_capability"]),
            "target_agent_id": str(row["target_agent_id"]),
            "attempts": int(row["attempts"]),
            "request_sha256": str(row["request_sha256"]),
            "issued_at_ms": int(row["issued_at_ms"]),
            "expires_at_ms": int(row["expires_at_ms"]),
            "dispatched_at_ms": row["dispatched_at_ms"],
            "completed_at_ms": row["completed_at_ms"],
            "result": result,
            "error": error,
            "lease": None if lease_row is None else {
                "lease_id": str(lease_row["lease_id"]),
                "agent_id": str(lease_row["agent_id"]),
                "expires_at_ms": int(lease_row["expires_at_ms"]),
            },
        }
        body: Dict[str, Any] = {"ok": True, "idempotent": bool(idempotent), "task": task}
        if duplicate is not None:
            body["duplicate"] = bool(duplicate)
        return body


def _request_sha256(envelope: Mapping[str, Any]) -> str:
    import hashlib

    core = {
        "source_product": envelope["source_product"],
        "target_capability": envelope["target_capability"],
        "payload": envelope["payload"],
    }
    return hashlib.sha256(canonical_json(core)).hexdigest()


def _envelope_sha256(envelope: Mapping[str, Any]) -> str:
    import hashlib

    return hashlib.sha256(canonical_json(dict(envelope))).hexdigest()


def _payload_sha256(payload: Mapping[str, Any]) -> str:
    import hashlib

    return hashlib.sha256(canonical_json(dict(payload))).hexdigest()


def _envelope_text(envelope: Mapping[str, Any]) -> str:
    return canonical_json(dict(envelope)).decode("utf-8")
