# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Agent identity: the ``pxag_`` credential tier for PAP participants.

The suite already has three operator-facing tiers — the root token, scoped
``pxa_`` admin tokens and per-service ``pxs_`` accounts. This module adds the
fourth, and it is deliberately the narrowest: a ``pxag_…`` token belongs to one
registered PAP agent and carries an explicit subset of the closed ``pap:*``
vocabulary.

    pap:register   pap:heartbeat   pap:dispatch
    pap:callback   pap:status      pap:lease

Properties that matter:

* **Only a hash is stored.** The plaintext token is returned by the mint call
  and never again; a copy of ``gateway.db`` cannot be replayed.
* **The agent is the subject.** The token names an ``agent_id``; the middleware
  attaches that identity to the request, and the handlers refuse a body that
  tries to act for a different agent. Registering a *new* agent is an operator
  action (root/pxa) — an agent credential can only rotate facts about itself.
* **No scope implies another.** ``pap:status`` cannot lease, ``pap:lease``
  cannot dispatch, and an agent credential never reaches admin routes.
* **Refusals are visible.** Mint, revoke and every dead-token presentation land
  in ``agent_credential_audit``; the token itself never does.

The module is pure stdlib so the wheel-less self-test tier can import it.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple

__all__ = [
    "AUDIT_RETENTION",
    "ROUTE_SCOPES",
    "SCOPES",
    "STATE_ATTR",
    "TOKEN_PREFIX",
    "authorize_route",
    "credential_from_request",
    "grant_from_request",
    "has_scope",
    "list_audit",
    "list_credentials",
    "mint",
    "normalize_scopes",
    "record_audit",
    "resolve_presented",
    "revoke",
    "route_scope",
    "self_test",
    "token_hash",
]

#: The plaintext prefix that marks an agent credential.
TOKEN_PREFIX = "pxag_"

#: ``request.state`` attribute the auth middleware writes the resolved grant to.
STATE_ATTR = "popopx_agent"

#: The closed scope vocabulary. ``pap:lease`` covers both directions of the pull
#: queue (lease and acknowledge) because a client that can take work is the same
#: client that reports it done.
SCOPES = (
    "pap:register",
    "pap:heartbeat",
    "pap:dispatch",
    "pap:callback",
    "pap:status",
    "pap:lease",
)

#: Keep the audit table useful without letting it grow without bound.
AUDIT_RETENTION = 5000

#: A credential's last-use timestamp is refreshed at most this often.
LAST_USED_RESOLUTION_MS = 60_000

#: Agent routes and the one scope each requires. ``{task_id}`` is matched as a
#: path segment. Unmapped PAP routes are admin-only, not "allow by default".
ROUTE_SCOPES: Tuple[Tuple[str, str, str], ...] = (
    ("POST", "/api/v1/pap/register", "pap:register"),
    ("POST", "/api/v1/pap/heartbeat", "pap:heartbeat"),
    ("POST", "/api/v1/pap/dispatch", "pap:dispatch"),
    ("POST", "/api/v1/pap/callback", "pap:callback"),
    ("POST", "/api/v1/pap/lease", "pap:lease"),
    ("POST", "/api/v1/pap/tasks/{task_id}/ack", "pap:lease"),
    ("GET", "/api/v1/pap/tasks/{task_id}", "pap:status"),
)

def token_hash(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def _now_ms() -> int:
    return int(time.time() * 1000)


def normalize_scopes(raw: Any) -> List[str]:
    """Validate the closed scope list. Unknown or duplicate names are refused."""
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ValueError("scopes must be a non-empty list")
    scopes: List[str] = []
    for value in raw:
        scope = str(value or "").strip()
        if scope not in SCOPES:
            raise ValueError("unknown scope %r; allowed: %s" % (value, ", ".join(SCOPES)))
        if scope in scopes:
            raise ValueError("duplicate scope %r" % scope)
        scopes.append(scope)
    return scopes


def _credential_view(row: Mapping[str, Any]) -> Dict[str, Any]:
    try:
        scopes = json.loads(str(row["scopes_json"] or "[]"))
    except ValueError:
        scopes = []
    return {
        "credential_id": str(row["credential_id"]),
        "agent_id": str(row["agent_id"]),
        "org_id": str(row["org_id"] or ""),
        "label": str(row["label"] or ""),
        "token_prefix": str(row["token_prefix"]),
        "scopes": scopes,
        "status": str(row["status"]),
        "created_at_ms": int(row["created_at_ms"]),
        "last_used_ms": row["last_used_ms"],
        "revoked_at_ms": row["revoked_at_ms"],
    }


def record_audit(
    db: Any,
    *,
    credential_id: str,
    agent_id: str,
    action: str,
    actor: str = "",
    detail: Optional[Mapping[str, Any]] = None,
    now_ms: Optional[int] = None,
) -> None:
    """One credential-lifecycle row. Never carries token material or payloads."""
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    db.execute(
        "INSERT INTO agent_credential_audit"
        " (ts_ms, credential_id, agent_id, action, actor, detail_json)"
        " VALUES (?,?,?,?,?,?)",
        (
            timestamp,
            str(credential_id or ""),
            str(agent_id or ""),
            str(action or ""),
            str(actor or ""),
            json.dumps(dict(detail or {}), sort_keys=True, separators=(",", ":")),
        ),
    )
    db.execute(
        "DELETE FROM agent_credential_audit WHERE id NOT IN"
        " (SELECT id FROM agent_credential_audit ORDER BY id DESC LIMIT ?)",
        (AUDIT_RETENTION,),
    )


def mint(
    db: Any,
    *,
    agent_id: str,
    scopes: Any,
    label: str = "",
    org_id: str = "",
    actor: str = "",
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Mint one ``pxag_`` token for an already-registered agent."""
    agent = db.query_one("SELECT * FROM pap_agents WHERE agent_id = ?", (str(agent_id or ""),))
    if agent is None:
        raise ValueError("agent %r is not registered" % agent_id)
    names = normalize_scopes(scopes)
    if org_id and str(org_id) != str(agent["org_id"] or ""):
        raise ValueError("the credential's org_id must match the agent's org")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    credential_id = "agc_" + secrets.token_urlsafe(12)
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    row_values = (
        credential_id,
        str(agent_id),
        str(org_id or agent["org_id"] or ""),
        token_hash(token),
        token[:16],
        str(label or "")[:96],
        json.dumps(names, separators=(",", ":")),
        timestamp,
    )
    db.execute(
        "INSERT INTO agent_credentials (credential_id, agent_id, org_id, token_hash,"
        " token_prefix, label, scopes_json, status, created_at_ms)"
        " VALUES (?,?,?,?,?,?,?,'active',?)",
        row_values,
    )
    row = db.query_one("SELECT * FROM agent_credentials WHERE credential_id = ?", (credential_id,))
    record_audit(
        db,
        credential_id=credential_id,
        agent_id=str(agent_id),
        action="minted",
        actor=actor,
        detail={"scopes": names, "label": str(label or "")[:96]},
        now_ms=timestamp,
    )
    return {"token": token, "credential": _credential_view(row)}


def list_credentials(db: Any, agent_id: str = "") -> List[Dict[str, Any]]:
    if agent_id:
        rows = db.query(
            "SELECT * FROM agent_credentials WHERE agent_id = ? ORDER BY created_at_ms DESC",
            (str(agent_id),),
        )
    else:
        rows = db.query("SELECT * FROM agent_credentials ORDER BY created_at_ms DESC")
    return [_credential_view(row) for row in rows]


def revoke(
    db: Any,
    credential_id: str,
    *,
    actor: str = "",
    now_ms: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """Revoke one credential. Revoking twice is the same state, audited once."""
    row = db.query_one(
        "SELECT * FROM agent_credentials WHERE credential_id = ?", (str(credential_id or ""),)
    )
    if row is None:
        return None
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    if str(row["status"]) != "revoked":
        db.execute(
            "UPDATE agent_credentials SET status = 'revoked', revoked_at_ms = ?"
            " WHERE credential_id = ? AND status = 'active'",
            (timestamp, row["credential_id"]),
        )
        record_audit(
            db,
            credential_id=str(row["credential_id"]),
            agent_id=str(row["agent_id"]),
            action="revoked",
            actor=actor,
            now_ms=timestamp,
        )
    updated = db.query_one(
        "SELECT * FROM agent_credentials WHERE credential_id = ?", (row["credential_id"],)
    )
    return _credential_view(updated) if updated is not None else None


def list_audit(db: Any, limit: int = 100) -> List[Dict[str, Any]]:
    rows = db.query(
        "SELECT * FROM agent_credential_audit ORDER BY id DESC LIMIT ?",
        (max(1, min(int(limit), AUDIT_RETENTION)),),
    )
    return [
        {
            "ts_ms": int(row["ts_ms"]),
            "credential_id": str(row["credential_id"]),
            "agent_id": str(row["agent_id"]),
            "action": str(row["action"]),
            "actor": str(row["actor"] or ""),
            "detail": _json_or_empty(row["detail_json"]),
        }
        for row in rows
    ]


def _json_or_empty(raw: Any) -> Dict[str, Any]:
    try:
        value = json.loads(str(raw or "{}"))
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def resolve_presented(
    db: Any,
    presented: str,
    *,
    path: str = "",
    now_ms: Optional[int] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Resolve a ``pxag_`` credential into an agent grant, or a rejection.

    ``(None, None)`` is an unknown token (no audit row, so guessing cannot fill
    the table). ``(None, {"reason": …})`` is a known revoked credential.
    """
    token = str(presented or "").strip()
    if not token or not token.startswith(TOKEN_PREFIX):
        return None, None
    row = db.query_one("SELECT * FROM agent_credentials WHERE token_hash = ?", (token_hash(token),))
    if row is None:
        return None, None
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    credential_id = str(row["credential_id"])
    agent_id = str(row["agent_id"])
    if str(row["status"]) != "active":
        record_audit(
            db,
            credential_id=credential_id,
            agent_id=agent_id,
            action="auth",
            detail={"path": str(path or "")[:128], "reason": "revoked"},
            now_ms=timestamp,
        )
        return None, {"credential_id": credential_id, "reason": "revoked"}
    last_used = row["last_used_ms"]
    if last_used is None or timestamp - int(last_used) >= LAST_USED_RESOLUTION_MS:
        db.execute(
            "UPDATE agent_credentials SET last_used_ms = ? WHERE credential_id = ?",
            (timestamp, credential_id),
        )
    grant = _credential_view(row)
    grant["last_used_ms"] = timestamp
    return grant, None


def grant_from_request(request: Any) -> Optional[Dict[str, Any]]:
    state = getattr(request, "state", None)
    grant = getattr(state, STATE_ATTR, None) if state is not None else None
    return grant if isinstance(grant, dict) else None


def credential_from_request(request: Any) -> Optional[str]:
    grant = grant_from_request(request)
    return str(grant.get("credential_id") or "") if grant else None


def has_scope(grant: Optional[Mapping[str, Any]], scope: str) -> bool:
    return bool(grant) and scope in (grant.get("scopes") or [])


def route_scope(method: str, path: str) -> Optional[str]:
    """The scope one agent route requires, or ``None`` when it is admin-only."""
    verb = str(method or "").upper()
    text = str(path or "")
    for expected_verb, pattern, scope in ROUTE_SCOPES:
        if verb != expected_verb:
            continue
        if "{task_id}/ack" in pattern:
            prefix = pattern[: -len("{task_id}/ack")]
            rest = text[len(prefix):] if text.startswith(prefix) else ""
            if rest.endswith("/ack") and rest.count("/") == 1 and len(rest) > 4:
                return scope
        elif pattern.endswith("{task_id}"):
            prefix = pattern[: -len("{task_id}")]
            rest = text[len(prefix):] if text.startswith(prefix) else ""
            if rest and "/" not in rest:
                return scope
        elif text == pattern:
            return scope
    return None


def authorize_route(grant: Mapping[str, Any], method: str, path: str) -> Dict[str, Any]:
    """The middleware verdict for one agent request."""
    scope = route_scope(method, path)
    if scope is None:
        if str(path or "").startswith("/api/v1/pap/"):
            return {"allowed": False, "scope": "", "reason": "admin_only_route"}
        return {"allowed": False, "scope": "", "reason": "not_an_agent_route"}
    if not has_scope(grant, scope):
        return {"allowed": False, "scope": scope, "reason": "missing_scope:%s" % scope}
    return {"allowed": True, "scope": scope, "reason": "allowed"}


def self_test() -> List[str]:
    """Mint/resolve/authorize/revoke, with a control for each refusal."""
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("agent_identity self_test failed: %s" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-agent-identity-") as tmp:
        db = Database(Path(tmp) / "identity.db")
        try:
            now = 1_700_000_000_000
            db.execute(
                "INSERT INTO pap_agents (agent_id, product, public_key, capabilities_json,"
                " endpoint, transport, org_id, display_name, status, consecutive_failures,"
                " last_heartbeat_ms, registered_at_ms, updated_at_ms)"
                " VALUES ('mac-1','mac-node','key','[\"mac-node.llm.inference\"]',"
                " 'https://mac.example/pap','pull','org-a','Mac One','active',0,?,?,?)",
                (now, now, now),
            )
            minted = mint(
                db,
                agent_id="mac-1",
                scopes=["pap:lease", "pap:status"],
                label="node client",
                actor="root",
                now_ms=now,
            )
            token = minted["token"]
            view = minted["credential"]
            check("a_minted_token_carries_the_pxag_prefix", token.startswith("pxag_"))
            check("the_plaintext_token_is_returned_exactly_once",
                  "token" in minted and len(token) >= 40)
            stored = db.query_one(
                "SELECT token_hash, token_prefix, label FROM agent_credentials WHERE credential_id = ?",
                (view["credential_id"],),
            )
            check("the_store_holds_a_hash_not_the_token",
                  stored is not None and token not in json.dumps(dict(stored))
                  and stored["token_hash"] == token_hash(token))
            check("the_credential_view_never_carries_the_token", "token" not in view)
            check("the_credential_names_its_agent_and_org",
                  view["agent_id"] == "mac-1" and view["org_id"] == "org-a")
            check("the_scopes_round_trip_in_order",
                  view["scopes"] == ["pap:lease", "pap:status"])

            grant, rejected = resolve_presented(db, token, now_ms=now + 1)
            check("a_live_token_resolves_to_its_agent",
                  grant is not None and rejected is None
                  and grant["agent_id"] == "mac-1")
            unknown, unknown_rejected = resolve_presented(db, "pxag_not_a_token", now_ms=now + 1)
            check("an_unknown_token_resolves_to_nothing_and_is_not_audited",
                  unknown is None and unknown_rejected is None
                  and db.scalar("SELECT COUNT(*) FROM agent_credential_audit WHERE action='auth'") == 0)

            verdict = authorize_route(grant or {}, "POST", "/api/v1/pap/lease")
            check("a_lease_scope_authorizes_the_lease_route", verdict["allowed"] is True)
            verdict = authorize_route(grant or {}, "POST", "/api/v1/pap/dispatch")
            check("a_lease_scope_does_not_authorize_dispatch",
                  verdict["allowed"] is False and verdict["reason"] == "missing_scope:pap:dispatch")
            verdict = authorize_route(grant or {}, "GET", "/api/v1/pap/tasks/task_1")
            check("the_status_scope_authorizes_one_task_read", verdict["allowed"] is True)
            verdict = authorize_route(grant or {}, "POST", "/api/v1/pap/tasks/task_1/ack")
            check("the_ack_route_needs_the_lease_scope", verdict["allowed"] is True)
            verdict = authorize_route(grant or {}, "GET", "/api/v1/pap/agent-credentials")
            check("an_agent_credential_never_reaches_the_admin_surface",
                  verdict["allowed"] is False and verdict["reason"] == "admin_only_route")
            verdict = authorize_route({"scopes": ["pap:dispatch"]}, "POST", "/api/v1/pap/register")
            check("scopes_are_not_inherited", verdict["allowed"] is False)

            second = mint(
                db, agent_id="mac-1", scopes=["pap:register"], actor="root", now_ms=now + 2
            )
            check("a_second_credential_is_a_distinct_token",
                  second["token"] != token
                  and second["credential"]["credential_id"] != view["credential_id"])
            listed = list_credentials(db, "mac-1")
            check("the_list_shows_both_credentials_without_tokens",
                  len(listed) == 2 and all("token" not in row for row in listed))
            check("the_agent_filter_excludes_other_agents", list_credentials(db, "nope") == [])

            revoked = revoke(db, view["credential_id"], actor="root", now_ms=now + 3)
            check("revoking_flips_the_status_and_stamps_the_time",
                  revoked is not None and revoked["status"] == "revoked"
                  and revoked["revoked_at_ms"] == now + 3)
            dead, dead_rejected = resolve_presented(db, token, now_ms=now + 4)
            check("a_revoked_token_is_a_named_rejection",
                  dead is None and dead_rejected is not None
                  and dead_rejected["reason"] == "revoked")
            check("the_revoked_presentation_is_audited",
                  db.scalar(
                      "SELECT COUNT(*) FROM agent_credential_audit"
                      " WHERE action='auth' AND credential_id = ?", (view["credential_id"],)
                  ) == 1)
            audit_actions = [row["action"] for row in list_audit(db)]
            check("the_audit_lists_mint_and_revoke_without_token_material",
                  audit_actions.count("minted") == 2 and audit_actions.count("revoked") == 1
                  and token not in json.dumps(list_audit(db)))
            check("revoking_an_unknown_credential_answers_none",
                  revoke(db, "agc_missing", actor="root") is None)

            for bad, name in (
                (["pap:nonesuch"], "unknown_scope"),
                ([], "empty_scope_list"),
                ("pap:status", "non_list_scopes"),
            ):
                try:
                    normalize_scopes(bad)
                except ValueError:
                    check("scope_validation_refuses_%s" % name, True)
                else:
                    check("scope_validation_refuses_%s" % name, False)
            try:
                mint(db, agent_id="ghost", scopes=["pap:status"], actor="root")
            except ValueError as exc:
                check("minting_for_an_unregistered_agent_is_refused", "not registered" in str(exc))
            else:
                check("minting_for_an_unregistered_agent_is_refused", False)
            try:
                mint(db, agent_id="mac-1", scopes=["pap:status"], org_id="org-b", actor="root")
            except ValueError as exc:
                check("a_credential_cannot_claim_another_org", "org" in str(exc))
            else:
                check("a_credential_cannot_claim_another_org", False)
        finally:
            db.close()

    return checks
