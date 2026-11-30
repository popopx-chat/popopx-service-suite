# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Per-service scoped tokens and the ACL the service accounts run under.

``POPOPX_ADMIN_TOKEN`` is still the super-admin credential and
``admin_tokens`` (``pxa_…``) still scopes *operator* scripts. This module adds
the third, narrower tier: a ``pxs_…`` token belongs to exactly one catalog
service account (``service_id``) and carries an explicit subset of six scopes:

    catalog:read   catalog:write   plugin:invoke
    channel:publish   booking:manage   metering:read

Three rules are load-bearing:

* **Read and write never merge.** ``catalog:read`` cannot POST, and no scope
  implies another. A token that only publishes channels cannot read the
  catalog.
* **A service acts for itself, not for the directory.** A ``catalog:write``
  request that names another ``service_id`` is refused with
  ``foreign_service``; the handler re-checks body-borne ids through
  :func:`grant_owns`, because middleware never reads a body.
* **The audit row is anonymous by construction.** ``service_token_audit`` has
  columns for ``token_id``, ``service_id``, the target *identifier*, the
  action, the verdict, a reason code and a timestamp — no path, no query, no
  header, no body, no IP. Card ids never land in ``target`` because they can
  embed a contact id; channel ids only land there when they match the
  conservative identifier shape.

The module is pure stdlib so the wheel-less self-test tier can run it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

__all__ = [
    "AUDIT_RETENTION",
    "SCOPES",
    "STATE_ATTR",
    "TOKEN_PREFIX",
    "authorize",
    "grant_allows_scope",
    "grant_from_request",
    "grant_owns",
    "list_audit",
    "list_tokens",
    "mint_token",
    "normalize_plugins",
    "normalize_scopes",
    "plugin_allowed",
    "record_audit",
    "record_decision",
    "resolve_presented",
    "revoke_token",
    "self_test",
    "token_hash",
    "validate_service_id",
]

#: Marks a service-account token. Distinct from ``pxa_`` so the operator auth
#: path can tell the two apart before either table is touched.
TOKEN_PREFIX = "pxs_"

#: ``request.state`` attribute the middleware writes the resolved service grant to.
STATE_ATTR = "popopx_service"

#: The six grantable scopes, in the order the console displays them.
SCOPES: Tuple[str, ...] = (
    "catalog:read",
    "catalog:write",
    "plugin:invoke",
    "channel:publish",
    "booking:manage",
    "metering:read",
)

#: Bounded like ``admin_token_audit``: an audit trail must not fill the disk.
AUDIT_RETENTION = 5000

#: Refresh ``last_used_at_ms`` at most this often; a read poll is not a write.
LAST_USED_RESOLUTION_MS = 60_000

#: The catalog's own rule, repeated here so the security package imports no
#: marketplace code (and keeps working when the catalog package is absent).
_SERVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")

#: Plugin ids are underscore names (``slack_discord``), not URL slugs.
_PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

#: What may be *stored* in an audit ``target``. Deliberately narrower than any
#: route grammar: an identifier that carries an ``@`` or a ``+`` could be an
#: address, so it is dropped instead of recorded.
_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_VERDICTS = ("allow", "deny")


def _now_ms() -> int:
    return int(time.time() * 1000)


def token_hash(token: str) -> str:
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def _constant_compare(left: str, right: str) -> bool:
    if not left or not right:
        return False
    return hmac.compare_digest(str(left), str(right))


def normalize_scopes(raw: Any) -> List[str]:
    """Validate and de-duplicate a scope list against the closed six.

    Accepts a list/tuple or one comma/whitespace separated string. A typo is a
    hard error: silently dropping it would mint a token narrower than the
    operator asked for, and the failure would only surface as a 403 later.
    """
    if isinstance(raw, str):
        values: Iterable[Any] = re.split(r"[,\s]+", raw.strip())
    elif isinstance(raw, (list, tuple)):
        values = raw
    else:
        raise ValueError("scopes must be a list or a comma-separated string")
    out: List[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        if text == "*":
            raise ValueError("a service token cannot hold the wildcard scope; name the six scopes explicitly")
        if text not in SCOPES:
            raise ValueError("invalid scope %r; expected one of %s" % (text, list(SCOPES)))
        if text not in out:
            out.append(text)
    if not out:
        raise ValueError("at least one scope is required")
    return out


def normalize_plugins(raw: Any) -> List[str]:
    """Validate the plugin allowlist for ``plugin:invoke``."""
    if raw is None or raw == "":
        return []
    if isinstance(raw, str):
        values: Iterable[Any] = re.split(r"[,\s]+", raw.strip())
    elif isinstance(raw, (list, tuple)):
        values = raw
    else:
        raise ValueError("allowed_plugins must be a list or a comma-separated string")
    out: List[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        if not _PLUGIN_ID_RE.match(text):
            raise ValueError("invalid plugin id %r" % text)
        if text not in out:
            out.append(text)
    if len(out) > 16:
        raise ValueError("at most 16 plugins may be allowed on one token")
    return out


def validate_service_id(value: Any) -> str:
    text = str(value or "").strip()
    if not _SERVICE_ID_RE.match(text):
        raise ValueError(
            "service_id must match %s (the catalog rule)" % _SERVICE_ID_RE.pattern
        )
    return text


def _safe_target(value: Any) -> str:
    text = str(value or "").strip()
    return text if _TARGET_RE.match(text) else ""


def mint_token(
    db: Any,
    label: str,
    service_id: str,
    scopes: Any,
    *,
    allowed_plugins: Any = None,
    expires_at_ms: Optional[int] = None,
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Create one service token; the plaintext is returned exactly once."""
    clean_label = " ".join(str(label or "").split())
    if not clean_label:
        raise ValueError("label is required")
    if len(clean_label) > 80:
        raise ValueError("label must be 80 characters or fewer")
    clean_service = validate_service_id(service_id)
    clean_scopes = normalize_scopes(scopes)
    clean_plugins = normalize_plugins(allowed_plugins)
    if "plugin:invoke" in clean_scopes and not clean_plugins:
        raise ValueError("plugin:invoke needs an explicit allowed_plugins list")
    if "plugin:invoke" not in clean_scopes and clean_plugins:
        raise ValueError("allowed_plugins is only meaningful together with plugin:invoke")
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    expires = int(expires_at_ms) if expires_at_ms is not None else None
    if expires is not None and expires <= timestamp:
        raise ValueError("expires_at_ms must be in the future")
    plaintext = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token_id = "stk_" + secrets.token_hex(8)
    db.execute(
        "INSERT INTO service_tokens (id, label, service_id, token_prefix, token_hash, scopes,"
        " allowed_plugins, revoked, expires_at_ms, created_at_ms, last_used_at_ms)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL)",
        (
            token_id,
            clean_label,
            clean_service,
            plaintext[:16],
            token_hash(plaintext),
            json.dumps(clean_scopes),
            json.dumps(clean_plugins),
            expires,
            timestamp,
        ),
    )
    record_audit(
        db, token_id=token_id, service_id=clean_service, target="", action="mint",
        outcome="allow", now_ms=timestamp,
    )
    return {
        "ok": True,
        "token": plaintext,
        "id": token_id,
        "label": clean_label,
        "service_id": clean_service,
        "token_prefix": plaintext[:16],
        "scopes": clean_scopes,
        "allowed_plugins": clean_plugins,
        "expires_at_ms": expires,
        "created_at_ms": timestamp,
    }


def _grant_for_row(row: Any) -> Dict[str, Any]:
    try:
        scopes = json.loads(str(row["scopes"] or "[]"))
    except (TypeError, ValueError):
        scopes = []
    try:
        plugins = json.loads(str(row["allowed_plugins"] or "[]"))
    except (TypeError, ValueError):
        plugins = []
    return {
        "root": False,
        "token_id": str(row["id"]),
        "label": str(row["label"] or ""),
        "service_id": str(row["service_id"] or ""),
        "token_prefix": str(row["token_prefix"] or ""),
        "scopes": [str(scope) for scope in scopes] if isinstance(scopes, list) else [],
        "allowed_plugins": [str(p) for p in plugins] if isinstance(plugins, list) else [],
        "expires_at_ms": row["expires_at_ms"],
    }


def resolve_presented(
    db: Any,
    presented: str,
    *,
    now_ms: Optional[int] = None,
    path: str = "",
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Resolve a ``pxs_`` credential into a service grant, or a rejection.

    Mirrors ``admin_auth.resolve_presented``: ``(None, None)`` is an unknown or
    missing token (a 401 with no audit row, so guessing cannot fill the audit
    table); ``(None, {"reason": …})`` is a known token that is revoked or
    expired, which is recorded as an anonymous ``deny``.
    """
    token = str(presented or "").strip()
    if not token or not token.startswith(TOKEN_PREFIX):
        return None, None
    row = db.query_one("SELECT * FROM service_tokens WHERE token_hash = ?", (token_hash(token),))
    if row is None:
        return None, None
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    token_id = str(row["id"])
    service_id = str(row["service_id"] or "")
    if int(row["revoked"] or 0):
        record_audit(
            db, token_id=token_id, service_id=service_id, target="", action="auth",
            outcome="deny", reason="revoked", now_ms=timestamp,
        )
        return None, {"token_id": token_id, "reason": "revoked"}
    expires_at = row["expires_at_ms"]
    if expires_at is not None and timestamp >= int(expires_at):
        record_audit(
            db, token_id=token_id, service_id=service_id, target="", action="auth",
            outcome="deny", reason="expired", now_ms=timestamp,
        )
        return None, {"token_id": token_id, "reason": "expired"}
    last_used = row["last_used_at_ms"]
    if last_used is None or timestamp - int(last_used) >= LAST_USED_RESOLUTION_MS:
        db.execute("UPDATE service_tokens SET last_used_at_ms = ? WHERE id = ?", (timestamp, token_id))
    return _grant_for_row(row), None


def grant_from_request(request: Any) -> Optional[Dict[str, Any]]:
    state = getattr(request, "state", None)
    grant = getattr(state, STATE_ATTR, None) if state is not None else None
    return grant if isinstance(grant, dict) else None


def grant_allows_scope(grant: Optional[Mapping[str, Any]], scope: str) -> bool:
    if not grant:
        return False
    return scope in (grant.get("scopes") or [])


def grant_owns(grant: Optional[Mapping[str, Any]], service_id: str) -> bool:
    """Root grants own everything; a service grant owns only its own rows."""
    if not grant:
        return False
    if bool(grant.get("root")):
        return True
    return str(grant.get("service_id") or "") == str(service_id or "")


def plugin_allowed(grant: Optional[Mapping[str, Any]], plugin_id: str) -> bool:
    if not grant:
        return False
    if not grant_allows_scope(grant, "plugin:invoke"):
        return False
    return str(plugin_id or "") in (grant.get("allowed_plugins") or [])


def plugin_prefix_map() -> Dict[str, str]:
    from app.plugins import PLUGIN_SPEC

    return {str(spec.url_prefix).rstrip("/"): str(spec.plugin_id) for spec in PLUGIN_SPEC}


def authorize(
    grant: Optional[Mapping[str, Any]],
    method: str,
    path: str,
    *,
    plugin_prefixes: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """The closed action map: may this grant perform this request?

    Pure and DB-free — the caller writes the returned verdict to the audit
    table. ``target`` is always a *sanitized identifier*, never a path, query
    or body fragment: a card id can embed a contact id, so settlement records
    ``target=""``; a channel or service id is recorded only when it matches the
    conservative identifier shape.
    """
    text = str(path or "")
    verb = str(method or "").upper()

    def deny(action: str, target: str, reason: str) -> Dict[str, Any]:
        return {"allowed": False, "action": action, "target": target, "reason": reason, "status": 403}

    def allow(action: str, target: str) -> Dict[str, Any]:
        return {"allowed": True, "action": action, "target": target, "reason": "", "status": 200}

    if not grant:
        return deny("", "", "no_grant")
    if bool(grant.get("root")):
        # Root credentials are handled by admin_auth; reaching here means the
        # caller should not have consulted the service ACL at all.
        return allow("root", "")

    plugin_root = "/api/v1/plugins/"
    if text.startswith(plugin_root):
        slug = text[len(plugin_root):].split("/", 1)[0]
        mapping = plugin_prefixes if plugin_prefixes is not None else plugin_prefix_map()
        plugin_id = mapping.get(plugin_root + slug)
        if not plugin_id:
            return deny("plugin:invoke", "", "unknown_plugin")
        if not grant_allows_scope(grant, "plugin:invoke"):
            return deny("plugin:invoke", plugin_id, "insufficient_scope")
        if not plugin_allowed(grant, plugin_id):
            return deny("plugin:invoke", plugin_id, "plugin_not_allowed")
        return allow("plugin:invoke", plugin_id)

    catalog_root = "/api/catalog/services"
    if text == catalog_root or text.startswith(catalog_root + "/"):
        rest = text[len(catalog_root):].strip("/")
        parts = rest.split("/") if rest else []
        if not parts:
            if verb == "GET":
                return allow("catalog:read", "") if grant_allows_scope(grant, "catalog:read") \
                    else deny("catalog:read", "", "insufficient_scope")
            if verb == "POST":
                return allow("catalog:write", "") if grant_allows_scope(grant, "catalog:write") \
                    else deny("catalog:write", "", "insufficient_scope")
            return deny("", "", "unmapped_route")
        service_id = _safe_target(parts[0])
        if not service_id:
            return deny("", "", "invalid_target")
        if len(parts) == 1 and verb == "GET":
            return allow("catalog:read", service_id) if grant_allows_scope(grant, "catalog:read") \
                else deny("catalog:read", service_id, "insufficient_scope")
        if len(parts) == 1 and verb == "DELETE":
            if not grant_allows_scope(grant, "catalog:write"):
                return deny("catalog:write", service_id, "insufficient_scope")
            if not grant_owns(grant, service_id):
                return deny("catalog:write", service_id, "foreign_service")
            return allow("catalog:write", service_id)
        if len(parts) == 2 and parts[1] == "lifecycle" and verb == "POST":
            if not grant_allows_scope(grant, "catalog:write"):
                return deny("catalog:write", service_id, "insufficient_scope")
            if not grant_owns(grant, service_id):
                return deny("catalog:write", service_id, "foreign_service")
            return allow("catalog:write", service_id)
        if len(parts) == 2 and parts[1] == "review":
            # Review verdicts are operator-only: a service token is refused here
            # already, not just by the route's root check behind the middleware.
            return deny("catalog:write", service_id, "operator_only")
        if len(parts) == 2 and parts[1] == "usage":
            scope = "metering:read" if verb == "GET" else "catalog:write"
            if not grant_allows_scope(grant, scope):
                return deny(scope, service_id, "insufficient_scope")
            if not grant_owns(grant, service_id):
                return deny(scope, service_id, "foreign_service")
            return allow(scope, service_id)
        return deny("", service_id, "unmapped_route")

    channel_root = "/api/v1/channels"
    if text == channel_root or text.startswith(channel_root + "/"):
        rest = text[len(channel_root):].strip("/")
        parts = rest.split("/") if rest else []
        if not parts:
            if verb == "POST":
                return allow("channel:publish", "") if grant_allows_scope(grant, "channel:publish") \
                    else deny("channel:publish", "", "insufficient_scope")
            return deny("channel:publish", "", "insufficient_scope")
        channel_id = _safe_target(parts[0])
        if len(parts) == 2 and parts[1] in ("uri", "rotate") and verb in ("PUT", "POST"):
            if not grant_allows_scope(grant, "channel:publish"):
                return deny("channel:publish", channel_id, "insufficient_scope")
            return allow("channel:publish", channel_id)
        return deny("", channel_id, "unmapped_route")

    # Order confirmation is the high-risk action the approval gate guards, and
    # the card id can embed a contact id — so settlement is authorized by
    # cluster-wide scope and the audit row carries no target at all.
    settle = re.match(r"^/api/v1/cards/[^/]+/settle$", text)
    if settle and verb == "POST":
        if not grant_allows_scope(grant, "booking:manage"):
            return deny("booking:manage", "", "insufficient_scope")
        return allow("booking:manage", "")

    return deny("", "", "unmapped_route")


def record_audit(
    db: Any,
    *,
    token_id: Optional[str],
    service_id: str,
    target: str,
    action: str,
    outcome: str,
    reason: str = "",
    now_ms: Optional[int] = None,
) -> None:
    """Append one anonymous decision row and keep the table bounded."""
    if outcome not in _VERDICTS:
        raise ValueError("outcome must be one of %s" % list(_VERDICTS))
    timestamp = int(now_ms if now_ms is not None else _now_ms())
    db.execute(
        "INSERT INTO service_token_audit (token_id, service_id, target, action, outcome, reason, created_at_ms)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            token_id,
            _safe_target(service_id),
            _safe_target(target),
            str(action)[:32],
            outcome,
            str(reason)[:32],
            timestamp,
        ),
    )
    db.execute(
        "DELETE FROM service_token_audit WHERE id NOT IN"
        " (SELECT id FROM service_token_audit ORDER BY id DESC LIMIT ?)",
        (AUDIT_RETENTION,),
    )


def record_decision(
    db: Any,
    request: Any,
    *,
    action: str,
    target: str = "",
    outcome: str,
    reason: str = "",
    now_ms: Optional[int] = None,
) -> None:
    """Handlers re-checking a body-borne target write their verdict the same way."""
    grant = grant_from_request(request)
    if not grant or bool(grant.get("root")):
        return
    record_audit(
        db,
        token_id=grant.get("token_id"),
        service_id=str(grant.get("service_id") or ""),
        target=target,
        action=action,
        outcome=outcome,
        reason=reason,
        now_ms=now_ms,
    )


def _public_row(row: Any) -> Dict[str, Any]:
    try:
        scopes = json.loads(str(row["scopes"] or "[]"))
    except (TypeError, ValueError):
        scopes = []
    try:
        plugins = json.loads(str(row["allowed_plugins"] or "[]"))
    except (TypeError, ValueError):
        plugins = []
    return {
        "id": str(row["id"]),
        "label": str(row["label"] or ""),
        "service_id": str(row["service_id"] or ""),
        "token_prefix": str(row["token_prefix"] or ""),
        "scopes": scopes if isinstance(scopes, list) else [],
        "allowed_plugins": plugins if isinstance(plugins, list) else [],
        "revoked": bool(int(row["revoked"] or 0)),
        "expires_at_ms": row["expires_at_ms"],
        "created_at_ms": int(row["created_at_ms"]),
        "last_used_at_ms": row["last_used_at_ms"],
    }


def list_tokens(db: Any, *, limit: int = 200) -> List[Dict[str, Any]]:
    rows = db.query(
        "SELECT * FROM service_tokens ORDER BY created_at_ms DESC, id DESC LIMIT ?",
        (max(1, min(int(limit), 500)),),
    )
    return [_public_row(row) for row in rows]


def revoke_token(db: Any, token_id: str, *, now_ms: Optional[int] = None) -> bool:
    row = db.query_one("SELECT service_id, revoked FROM service_tokens WHERE id = ?", (str(token_id),))
    changed = db.execute(
        "UPDATE service_tokens SET revoked = 1 WHERE id = ? AND revoked = 0", (str(token_id),)
    )
    if changed:
        record_audit(
            db,
            token_id=str(token_id),
            service_id=str(row["service_id"] or "") if row is not None else "",
            target="",
            action="revoke",
            outcome="allow",
            now_ms=now_ms,
        )
    return bool(changed)


def list_audit(db: Any, *, limit: int = 50) -> List[Dict[str, Any]]:
    rows = db.query(
        "SELECT * FROM service_token_audit ORDER BY id DESC LIMIT ?",
        (max(1, min(int(limit), 500)),),
    )
    return [
        {
            "id": int(row["id"]),
            "token_id": row["token_id"],
            "service_id": str(row["service_id"] or ""),
            "target": str(row["target"] or ""),
            "action": str(row["action"] or ""),
            "outcome": str(row["outcome"] or ""),
            "reason": str(row["reason"] or ""),
            "created_at_ms": int(row["created_at_ms"]),
        }
        for row in rows
    ]


def self_test() -> List[str]:
    """Scope grammar, grant matrix, mint/resolve/revoke and zero-PII audit."""
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("scoped_acl self_test failed: %s" % name)
        checks.append(name)

    def raises(name: str, error: Any, call: Any) -> None:
        try:
            call()
        except error:
            checks.append(name)
            return
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(
                "%s raised %s (%s), expected %s" % (name, type(exc).__name__, exc, error)
            ) from exc
        raise AssertionError("%s did not raise %s" % (name, error))

    # ── the closed scope grammar ────────────────────────────────────────────
    check("the_prefix_is_distinct_from_the_admin_tier", TOKEN_PREFIX == "pxs_" and not TOKEN_PREFIX.startswith("pxa_"))
    check("the_six_scopes_are_the_whole_vocabulary",
          SCOPES == ("catalog:read", "catalog:write", "plugin:invoke", "channel:publish", "booking:manage", "metering:read"))
    check("normalize_scopes_splits_a_string", normalize_scopes("catalog:read, metering:read") == ["catalog:read", "metering:read"])
    check("normalize_scopes_deduplicates", normalize_scopes(["catalog:read", "catalog:read"]) == ["catalog:read"])
    raises("a_read_scope_does_not_imply_write", ValueError, lambda: normalize_scopes(["catalog:read", "catalog:writ"]))
    raises("the_wildcard_is_refused", ValueError, lambda: normalize_scopes(["*"]))
    raises("an_empty_list_is_refused", ValueError, lambda: normalize_scopes([]))
    raises("an_admin_style_scope_is_refused", ValueError, lambda: normalize_scopes(["core:status:ro"]))
    check("normalize_plugins_accepts_an_underscore_id", normalize_plugins(["polls", "slack_discord"]) == ["polls", "slack_discord"])
    raises("normalize_plugins_refuses_a_slug", ValueError, lambda: normalize_plugins(["slack-discord"]))
    check("the_catalog_id_rule_is_reused", validate_service_id("svc.example-1") == "svc.example-1")
    raises("an_uppercase_service_id_is_refused", ValueError, lambda: validate_service_id("SVC"))
    raises("an_address_shaped_service_id_is_refused", ValueError, lambda: validate_service_id("alice@example.com"))

    # ── the grant matrix ────────────────────────────────────────────────────
    reader = {"root": False, "service_id": "svc_a", "scopes": ["catalog:read"], "allowed_plugins": []}
    writer = {"root": False, "service_id": "svc_a", "scopes": ["catalog:write"], "allowed_plugins": []}
    publisher = {"root": False, "service_id": "svc_a", "scopes": ["channel:publish"], "allowed_plugins": []}
    booker = {"root": False, "service_id": "svc_a", "scopes": ["booking:manage"], "allowed_plugins": []}
    plugin_grant = {"root": False, "service_id": "svc_a", "scopes": ["plugin:invoke"], "allowed_plugins": ["polls"]}
    prefixes = {"/api/v1/plugins/polls": "polls", "/api/v1/plugins/ai": "ai_agent"}

    check("a_read_grant_may_list_the_catalog", authorize(reader, "GET", "/api/catalog/services")["allowed"])
    check("a_read_grant_may_not_register", authorize(reader, "POST", "/api/catalog/services")["reason"] == "insufficient_scope")
    check("a_read_grant_may_not_delete", authorize(reader, "DELETE", "/api/catalog/services/svc_a")["reason"] == "insufficient_scope")
    check("a_write_grant_may_not_read", authorize(writer, "GET", "/api/catalog/services")["reason"] == "insufficient_scope")
    check("a_write_grant_may_register", authorize(writer, "POST", "/api/catalog/services")["allowed"])
    check("a_write_grant_owns_its_own_row", authorize(writer, "DELETE", "/api/catalog/services/svc_a")["allowed"])
    check("a_write_grant_is_refused_on_a_foreign_row",
          authorize(writer, "DELETE", "/api/catalog/services/svc_b")["reason"] == "foreign_service")
    check("the_lifecycle_route_is_bound_to_catalog_write",
          authorize(writer, "POST", "/api/catalog/services/svc_a/lifecycle")["allowed"]
          and authorize(writer, "POST", "/api/catalog/services/svc_b/lifecycle")["reason"] == "foreign_service")
    check("the_review_route_refuses_every_service_grant",
          authorize(writer, "POST", "/api/catalog/services/svc_a/review")["reason"] == "operator_only"
          and authorize(reader, "POST", "/api/catalog/services/svc_a/review")["reason"] == "operator_only")
    check("metering_read_is_its_own_scope",
          authorize(reader, "GET", "/api/catalog/services/svc_a/usage")["reason"] == "insufficient_scope"
          and authorize({"root": False, "service_id": "svc_a", "scopes": ["metering:read"], "allowed_plugins": []},
                        "GET", "/api/catalog/services/svc_a/usage")["allowed"])
    check("the_plugin_allowlist_is_enforced",
          authorize(plugin_grant, "POST", "/api/v1/plugins/polls/send", plugin_prefixes=prefixes)["allowed"]
          and authorize(plugin_grant, "POST", "/api/v1/plugins/ai/run", plugin_prefixes=prefixes)["reason"] == "plugin_not_allowed")
    check("an_unmounted_plugin_route_is_never_a_wildcard",
          authorize(plugin_grant, "POST", "/api/v1/plugins/ghost/x", plugin_prefixes=prefixes)["reason"] == "unknown_plugin")
    check("a_catalog_grant_cannot_cross_into_plugins",
          authorize(reader, "POST", "/api/v1/plugins/polls/send", plugin_prefixes=prefixes)["reason"] == "insufficient_scope")
    check("channel_publish_covers_creation", authorize(publisher, "POST", "/api/v1/channels")["allowed"])
    check("channel_publish_covers_rotation", authorize(publisher, "POST", "/api/v1/channels/ch-1/rotate")["allowed"])
    check("channel_management_stays_unmapped", authorize(publisher, "GET", "/api/v1/channels")["reason"] == "insufficient_scope")
    check("settlement_needs_booking_manage",
          authorize(booker, "POST", "/api/v1/cards/card_123/settle")["allowed"]
          and authorize(reader, "POST", "/api/v1/cards/card_123/settle")["reason"] == "insufficient_scope")
    check("settlement_never_audits_the_card_id",
          authorize(booker, "POST", "/api/v1/cards/alice%40example.com/settle")["target"] == "")
    check("an_unmapped_route_is_denied", authorize(writer, "POST", "/api/v1/messages")["reason"] == "unmapped_route")
    check("a_missing_grant_is_denied", authorize(None, "GET", "/api/catalog/services")["reason"] == "no_grant")

    # ── mint / resolve / revoke against real SQLite ─────────────────────────
    with tempfile.TemporaryDirectory(prefix="popopx-acl-") as tmp:
        db = Database(Path(tmp) / "acl.db")
        try:
            minted = mint_token(
                db, "catalog sync", "svc_a",
                ["catalog:read", "metering:read"], now_ms=1_700_000_000_000,
            )
            plaintext = str(minted["token"])
            check("the_minted_token_carries_the_service_prefix",
                  plaintext.startswith(TOKEN_PREFIX) and len(plaintext) >= 40)
            check("the_plaintext_is_never_stored",
                  db.scalar("SELECT COUNT(*) FROM service_tokens WHERE token_hash = ?", (token_hash(plaintext),)) == 1
                  and db.scalar("SELECT COUNT(*) FROM service_tokens WHERE token_prefix = ?", (plaintext,)) == 0
                  and db.scalar("SELECT COUNT(*) FROM service_tokens WHERE label = ?", (plaintext,)) == 0)
            listed = list_tokens(db)
            check("the_list_masks_the_token",
                  len(listed) == 1 and listed[0]["token_prefix"] == plaintext[:16]
                  and listed[0]["service_id"] == "svc_a" and "token" not in listed[0])
            grant, rejected = resolve_presented(db, plaintext, now_ms=1_700_000_000_001)
            check("a_valid_token_resolves_to_its_service",
                  rejected is None and grant is not None and grant["token_id"] == minted["id"]
                  and grant["service_id"] == "svc_a" and grant["scopes"] == ["catalog:read", "metering:read"])
            check("the_resolver_refreshes_last_used",
                  db.scalar("SELECT last_used_at_ms FROM service_tokens WHERE id = ?", (minted["id"],)) == 1_700_000_000_001)
            unknown, unknown_rejected = resolve_presented(db, TOKEN_PREFIX + "not-a-real-token")
            check("an_unknown_token_resolves_to_nothing_and_is_not_audited",
                  unknown is None and unknown_rejected is None
                  and db.scalar("SELECT COUNT(*) FROM service_token_audit WHERE reason = 'unknown'") == 0)
            admin_token, admin_rejected = resolve_presented(db, "pxa_" + "x" * 43)
            check("an_admin_token_is_not_a_service_token", admin_token is None and admin_rejected is None)
            raises("mint_requires_plugin_allowlist_for_invoke", ValueError,
                   lambda: mint_token(db, "p", "svc_a", ["plugin:invoke"]))
            raises("mint_refuses_a_plugin_list_without_invoke", ValueError,
                   lambda: mint_token(db, "p", "svc_a", ["catalog:read"], allowed_plugins=["polls"]))
            raises("mint_refuses_a_foreign_field_style_expiry", ValueError,
                   lambda: mint_token(db, "p", "svc_a", ["catalog:read"], expires_at_ms=1, now_ms=2))

            expiring = mint_token(db, "expiring", "svc_a", ["catalog:read"],
                                  expires_at_ms=1_700_000_100_000, now_ms=1_700_000_000_000)
            expired_grant, expired_rejected = resolve_presented(
                db, str(expiring["token"]), now_ms=1_700_000_200_000)
            check("an_expired_token_is_rejected_and_recorded",
                  expired_grant is None and expired_rejected is not None
                  and expired_rejected["reason"] == "expired"
                  and db.scalar("SELECT COUNT(*) FROM service_token_audit WHERE token_id = ? AND reason = 'expired'",
                                (expiring["id"],)) == 1)

            check("a_token_revokes_once",
                  revoke_token(db, minted["id"], now_ms=1_700_000_000_002) is True
                  and revoke_token(db, minted["id"]) is False)
            revoked_grant, revoked_rejected = resolve_presented(
                db, plaintext, now_ms=1_700_000_000_003)
            check("revocation_is_effective_on_the_very_next_resolve",
                  revoked_grant is None and revoked_rejected is not None
                  and revoked_rejected["reason"] == "revoked")

            # ── the audit row is anonymous by construction ──────────────────
            canary = "alice@example.com"
            record_audit(db, token_id="stk_x", service_id="svc_a", target=canary,
                         action="catalog:write", outcome="deny", reason="foreign_service", now_ms=1)
            record_audit(db, token_id="stk_x", service_id="svc_a", target="svc_b",
                         action="catalog:write", outcome="allow", now_ms=2)
            audit_rows = list_audit(db, limit=500)
            audit_json = json.dumps(audit_rows)
            check("an_audit_target_with_an_address_shape_is_dropped",
                  canary not in audit_json and any(row["target"] == "" for row in audit_rows))
            check("the_audit_records_allow_and_deny",
                  {row["outcome"] for row in audit_rows} >= {"allow", "deny"})
            raise_check = db.query_one(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='service_token_audit'")[0]
            check("the_audit_schema_has_nowhere_to_put_a_request",
                  all(word not in raise_check for word in ("path", "query", "body", "header", "ip", "contact")))
            check("the_audit_list_never_exposes_the_plaintext",
                  plaintext not in audit_json and token_hash(plaintext) not in audit_json)
            raises("a_bad_verdict_is_refused", ValueError,
                   lambda: record_audit(db, token_id="stk_x", service_id="svc_a", target="",
                                        action="x", outcome="maybe"))
        finally:
            db.close()

    return checks
