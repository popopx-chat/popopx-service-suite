# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Signed compute approvals: a token, not a boolean.

Before this module the allocation gate accepted
``{"approved": true, "approval_id": "…"}``. It refused truthy strings and
numbers, but any caller who could POST to the gateway could type the same two
fields: the "human approval" was a shape, not evidence. This module replaces it
with a one-shot HMAC token bound to the exact thing being approved.

Token form::

    pxca1.<base64url(canonical payload)>.<base64url(HMAC-SHA256)>

The payload carries ``approval_id``, ``task_id``, ``capability``,
``workspace_id``, ``node_id``, ``org_id``, ``issued_at_ms``, ``expires_at_ms``.
The MAC covers the domain prefix ``b"popopx.compute.approval.v1\\n"`` plus the
canonical payload bytes, so a token cannot be re-used as any other signature
this suite produces. ``compute_approvals`` is the single-use record: the row is
flipped ``pending → consumed`` inside the allocation transaction, and a second
use is refused even when the MAC still verifies.

The key is derived from ``POPOPX_COMPUTE_APPROVAL_KEY`` when set, otherwise
from the root admin token, so multiple workers of one gateway agree and a
restart does not invalidate unconsumed approvals. The key is never printed.

The module is pure stdlib.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence

from app.compute import registry

__all__ = [
    "APPROVAL_PREFIX",
    "APPROVAL_TTL_MAX_SECONDS",
    "APPROVAL_TTL_MIN_SECONDS",
    "ApprovalError",
    "TASK_ID_RE",
    "consume",
    "derive_key",
    "mint",
    "parse_token",
    "self_test",
    "validate_task_id",
]

APPROVAL_PREFIX = "pxca1."
DOMAIN = b"popopx.compute.approval.v1\n"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
ORG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
APPROVAL_TTL_MIN_SECONDS = 30
APPROVAL_TTL_MAX_SECONDS = 900

_PAYLOAD_FIELDS = (
    "approval_id",
    "task_id",
    "capability",
    "workspace_id",
    "node_id",
    "org_id",
    "issued_at_ms",
    "expires_at_ms",
)


class ApprovalError(Exception):
    """A refusal with a stable code and the HTTP status the route should use."""

    def __init__(self, code: str, detail: str = "", status: int = 403) -> None:
        self.code = str(code)
        self.detail = str(detail or code)
        self.status = int(status)
        super().__init__("%s: %s" % (self.code, self.detail))

    def to_body(self) -> Dict[str, Any]:
        return {"ok": False, "error": self.code, "detail": self.detail}


def derive_key(configured: str = "", fallback_secret: str = "") -> bytes:
    """One 32-byte HMAC key, stable across workers and restarts.

    ``configured`` is an operator secret (any length); it is domain-separated
    rather than used raw. The fallback keeps a root-token-only deployment
    working without a second secret to lose.
    """
    material = str(configured or fallback_secret or "popopx-dev-approval")
    return hashlib.sha256(b"popopx.compute.approval.key.v1\n" + material.encode("utf-8")).digest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode((text + "=" * (-len(text) % 4)).encode("ascii"))


def _mac(key: bytes, payload_b64: str) -> bytes:
    return hmac.new(key, DOMAIN + payload_b64.encode("ascii"), hashlib.sha256).digest()


def validate_task_id(value: Any) -> str:
    text = str(value or "")
    if not TASK_ID_RE.match(text):
        raise ApprovalError(
            "task_id_invalid",
            "task_id must match %s" % TASK_ID_RE.pattern,
            status=400,
        )
    return text


def _now_ms(now_ms: Optional[int]) -> int:
    return int(now_ms if now_ms is not None else int(time.time() * 1000))


def mint(
    db: Any,
    body: Any,
    *,
    key: bytes,
    principal: str = "",
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a pending approval row and return its one-shot token."""
    if not isinstance(body, Mapping):
        raise ApprovalError("approval_not_object", "the approval body must be a JSON object", status=400)
    allowed = {"task_id", "capability", "workspace_id", "node_id", "org_id", "ttl_seconds"}
    unknown = sorted(set(body) - allowed)
    if unknown:
        raise ApprovalError("approval_field_unknown", "unknown field(s): %s" % ", ".join(unknown), status=400)
    missing = sorted({"task_id", "capability", "workspace_id"} - set(body))
    if missing:
        raise ApprovalError("approval_field_missing", "missing field(s): %s" % ", ".join(missing), status=400)

    task_id = validate_task_id(body.get("task_id"))
    capability = str(body.get("capability") or "")
    if not registry.REQUESTED_CAPABILITY_RE.match(capability):
        raise ApprovalError(
            "approval_capability_invalid",
            "capability must match %s" % registry.REQUESTED_CAPABILITY_RE.pattern,
            status=400,
        )
    workspace_id = str(body.get("workspace_id") or "")
    if not registry.WORKSPACE_ID_RE.match(workspace_id):
        raise ApprovalError(
            "approval_workspace_invalid",
            "workspace_id must match %s" % registry.WORKSPACE_ID_RE.pattern,
            status=400,
        )
    node_id = str(body.get("node_id") or "")
    if node_id and not registry.NODE_ID_RE.match(node_id):
        raise ApprovalError("approval_node_invalid", "node_id must match %s" % registry.NODE_ID_RE.pattern, status=400)
    org_id = str(body.get("org_id") or "")
    if org_id and not ORG_ID_RE.match(org_id):
        raise ApprovalError("approval_org_invalid", "org_id must match %s" % ORG_ID_RE.pattern, status=400)
    raw_ttl = body.get("ttl_seconds", 300)
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int):
        raise ApprovalError("approval_ttl_invalid", "ttl_seconds must be an integer", status=400)
    ttl = int(raw_ttl)
    if not (APPROVAL_TTL_MIN_SECONDS <= ttl <= APPROVAL_TTL_MAX_SECONDS):
        raise ApprovalError(
            "approval_ttl_invalid",
            "ttl_seconds must be between %d and %d" % (APPROVAL_TTL_MIN_SECONDS, APPROVAL_TTL_MAX_SECONDS),
            status=400,
        )

    timestamp = _now_ms(now_ms)
    approval_id = "cap_" + secrets.token_urlsafe(12)
    payload = {
        "approval_id": approval_id,
        "task_id": task_id,
        "capability": capability,
        "workspace_id": workspace_id,
        "node_id": node_id,
        "org_id": org_id,
        "issued_at_ms": timestamp,
        "expires_at_ms": timestamp + ttl * 1000,
    }
    payload_b64 = _b64e(_canonical(payload))
    token = APPROVAL_PREFIX + payload_b64 + "." + _b64e(_mac(key, payload_b64))
    db.execute(
        "INSERT INTO compute_approvals (approval_id, task_id, capability, workspace_id,"
        " node_id, org_id, status, issued_at_ms, expires_at_ms, created_by)"
        " VALUES (?,?,?,?,?,?,'pending',?,?,?)",
        (
            approval_id,
            task_id,
            capability,
            workspace_id,
            node_id,
            org_id,
            timestamp,
            payload["expires_at_ms"],
            str(principal or "")[:96],
        ),
    )
    result = {"ok": True, "token": token}
    result.update(payload)
    return result


def parse_token(token: Any, *, key: bytes, now_ms: Optional[int] = None) -> Dict[str, Any]:
    """Verify the MAC and shape; return the payload. Raises ``ApprovalError``."""
    text = str(token or "")
    if not text.startswith(APPROVAL_PREFIX):
        raise ApprovalError("approval_token_invalid", "the approval token must start with %s" % APPROVAL_PREFIX)
    body = text[len(APPROVAL_PREFIX):]
    if body.count(".") != 1:
        raise ApprovalError("approval_token_invalid", "the approval token is malformed")
    payload_b64, mac_b64 = body.split(".", 1)
    try:
        supplied = _b64d(mac_b64)
        raw = _b64d(payload_b64)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise ApprovalError("approval_token_invalid", "the approval token is not base64url") from None
    if not hmac.compare_digest(supplied, _mac(key, payload_b64)):
        raise ApprovalError("approval_token_invalid", "the approval token's MAC does not verify")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ApprovalError("approval_token_invalid", "the approval payload is not JSON") from None
    if not isinstance(payload, Mapping) or sorted(payload) != sorted(_PAYLOAD_FIELDS):
        raise ApprovalError("approval_token_invalid", "the approval payload has the wrong fields")
    for name in _PAYLOAD_FIELDS:
        if name in ("issued_at_ms", "expires_at_ms"):
            if isinstance(payload[name], bool) or not isinstance(payload[name], int):
                raise ApprovalError("approval_token_invalid", "%s must be an integer" % name)
        elif not isinstance(payload[name], str):
            raise ApprovalError("approval_token_invalid", "%s must be a string" % name)
    if int(payload["expires_at_ms"]) <= _now_ms(now_ms):
        raise ApprovalError("approval_expired", "the approval expired at %d" % payload["expires_at_ms"])
    return dict(payload)


def consume(
    db: Any,
    token: Any,
    *,
    task_id: str,
    workspace_id: str,
    node_id: str,
    capabilities: Sequence[str],
    key: bytes,
    principal: str = "",
    now_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify every binding, then flip the row to consumed. Exactly once."""
    payload = parse_token(token, key=key, now_ms=now_ms)
    timestamp = _now_ms(now_ms)

    if str(payload["task_id"]) != str(task_id or ""):
        raise ApprovalError("approval_task_mismatch", "this approval names a different task_id")
    if str(payload["workspace_id"]) != str(workspace_id or ""):
        raise ApprovalError("approval_workspace_mismatch", "this approval names a different workspace")
    if payload["node_id"] and str(payload["node_id"]) != str(node_id or ""):
        raise ApprovalError("approval_node_mismatch", "this approval names a different node")
    requested = [str(item) for item in capabilities or ()]
    if not requested:
        raise ApprovalError(
            "approval_capability_unbound",
            "the allocation must request the capability the approval names",
        )
    if str(payload["capability"]) not in requested:
        raise ApprovalError(
            "approval_capability_mismatch",
            "this approval covers %r, which the allocation does not request" % payload["capability"],
        )

    row = db.query_one(
        "SELECT * FROM compute_approvals WHERE approval_id = ?", (payload["approval_id"],)
    )
    if row is None:
        raise ApprovalError("approval_unknown", "no approval row for this token")
    for name in ("task_id", "capability", "workspace_id", "node_id", "org_id"):
        if str(row[name]) != str(payload[name]):
            raise ApprovalError("approval_mismatch", "the stored approval disagrees with its token")
    if int(row["expires_at_ms"]) != int(payload["expires_at_ms"]):
        raise ApprovalError("approval_mismatch", "the stored approval has a different expiry")
    status = str(row["status"])
    if status == "consumed":
        raise ApprovalError("approval_consumed", "this approval was already used", status=409)
    if status != "pending":
        raise ApprovalError("approval_%s" % status, "this approval is %s" % status, status=409)

    changed = db.execute(
        "UPDATE compute_approvals SET status = 'consumed', consumed_at_ms = ?, consumed_by = ?"
        " WHERE approval_id = ? AND status = 'pending'",
        (timestamp, str(principal or "")[:96], payload["approval_id"]),
    )
    if int(changed) != 1:
        raise ApprovalError("approval_consumed", "this approval was consumed by a concurrent request", status=409)
    return payload


def self_test() -> List[str]:
    """Mint, verify, bind, consume once, and every refusal in between."""
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("approvals self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except ApprovalError as exc:
            if exc.code != code:
                raise AssertionError(
                    "approvals self_test: %s raised %s, expected %s" % (name, exc.code, code)
                ) from None
        else:
            raise AssertionError("approvals self_test: %s was accepted" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-approvals-") as tmp:
        db = Database(Path(tmp) / "approvals.db")
        try:
            key = derive_key("operator-secret")
            now = 1_700_000_000_000
            check("the_derived_key_is_32_bytes", len(key) == 32)
            check("the_key_derivation_is_stable",
                  derive_key("operator-secret") == key
                  and derive_key("operator-secret", "root") == key)
            check("a_different_secret_derives_a_different_key",
                  derive_key("other") != key)
            check("the_fallback_is_used_only_when_no_key_is_configured",
                  derive_key("", "root-token") != key)

            minted = mint(
                db,
                {
                    "task_id": "compute_task_0001",
                    "capability": "cpu",
                    "workspace_id": "ws-a",
                    "node_id": "node-a",
                    "ttl_seconds": 120,
                },
                key=key,
                principal="operator-a",
                now_ms=now,
            )
            token = minted["token"]
            check("a_minted_token_carries_the_pxca1_prefix", token.startswith("pxca1."))
            check("the_mint_response_carries_the_terms_but_not_a_second_token",
                  minted["task_id"] == "compute_task_0001"
                  and minted["capability"] == "cpu"
                  and minted["expires_at_ms"] == now + 120_000)
            check("the_row_is_pending",
                  str(db.query_one(
                      "SELECT status FROM compute_approvals WHERE approval_id = ?",
                      (minted["approval_id"],),
                  )["status"]) == "pending")

            parsed = parse_token(token, key=key, now_ms=now + 1)
            check("the_payload_round_trips",
                  parsed["approval_id"] == minted["approval_id"]
                  and parsed["capability"] == "cpu"
                  and parsed["workspace_id"] == "ws-a")

            refuses("a_tampered_payload_is_refused", "approval_token_invalid",
                    lambda: parse_token(token[:-2] + ("AA" if token[-2:] != "AA" else "BB"),
                                        key=key, now_ms=now + 1))
            refuses("a_token_signed_with_another_key_is_refused", "approval_token_invalid",
                    lambda: parse_token(token, key=derive_key("intruder"), now_ms=now + 1))
            refuses("an_expired_token_is_refused", "approval_expired",
                    lambda: parse_token(token, key=key, now_ms=now + 120_001))
            refuses("a_token_that_is_not_a_token_is_refused", "approval_token_invalid",
                    lambda: parse_token("approved", key=key, now_ms=now + 1))

            refuses("a_different_task_is_refused", "approval_task_mismatch",
                    lambda: consume(db, token, task_id="compute_task_0002",
                                    workspace_id="ws-a", node_id="node-a",
                                    capabilities=["cpu"], key=key, now_ms=now + 2))
            refuses("a_different_workspace_is_refused", "approval_workspace_mismatch",
                    lambda: consume(db, token, task_id="compute_task_0001",
                                    workspace_id="ws-b", node_id="node-a",
                                    capabilities=["cpu"], key=key, now_ms=now + 2))
            refuses("a_different_node_is_refused", "approval_node_mismatch",
                    lambda: consume(db, token, task_id="compute_task_0001",
                                    workspace_id="ws-a", node_id="node-b",
                                    capabilities=["cpu"], key=key, now_ms=now + 2))
            refuses("a_capability_the_approval_does_not_name_is_refused",
                    "approval_capability_mismatch",
                    lambda: consume(db, token, task_id="compute_task_0001",
                                    workspace_id="ws-a", node_id="node-a",
                                    capabilities=["gpu"], key=key, now_ms=now + 2))
            refuses("an_allocation_that_requests_nothing_is_refused",
                    "approval_capability_unbound",
                    lambda: consume(db, token, task_id="compute_task_0001",
                                    workspace_id="ws-a", node_id="node-a",
                                    capabilities=[], key=key, now_ms=now + 2))

            consumed = consume(
                db, token,
                task_id="compute_task_0001", workspace_id="ws-a", node_id="node-a",
                capabilities=["cpu"], key=key, principal="operator-a", now_ms=now + 3,
            )
            check("the_bound_terms_consume_the_approval",
                  consumed["approval_id"] == minted["approval_id"])
            stored = db.query_one(
                "SELECT status, consumed_at_ms, consumed_by FROM compute_approvals"
                " WHERE approval_id = ?",
                (minted["approval_id"],),
            )
            check("the_row_records_who_consumed_it_and_when",
                  stored["status"] == "consumed"
                  and int(stored["consumed_at_ms"]) == now + 3
                  and stored["consumed_by"] == "operator-a")
            refuses("a_second_use_is_refused_even_with_a_valid_mac", "approval_consumed",
                    lambda: consume(db, token, task_id="compute_task_0001",
                                    workspace_id="ws-a", node_id="node-a",
                                    capabilities=["cpu"], key=key, now_ms=now + 4))

            free_node = mint(
                db,
                {"task_id": "compute_task_0002", "capability": "gpu", "workspace_id": "ws-a"},
                key=key, now_ms=now,
            )
            check("an_approval_without_a_node_binds_only_task_workspace_capability",
                  parse_token(free_node["token"], key=key, now_ms=now + 1)["node_id"] == "")
            refuses("a_bool_ttl_is_refused", "approval_ttl_invalid",
                    lambda: mint(db, {"task_id": "compute_task_0003", "capability": "cpu",
                                      "workspace_id": "ws-a", "ttl_seconds": True}, key=key, now_ms=now))
            refuses("a_ttl_past_the_cap_is_refused", "approval_ttl_invalid",
                    lambda: mint(db, {"task_id": "compute_task_0003", "capability": "cpu",
                                      "workspace_id": "ws-a", "ttl_seconds": 901}, key=key, now_ms=now))
            refuses("an_unknown_capability_is_refused", "approval_capability_invalid",
                    lambda: mint(db, {"task_id": "compute_task_0003", "capability": "quantum",
                                      "workspace_id": "ws-a"}, key=key, now_ms=now))
            refuses("a_short_task_id_is_refused", "task_id_invalid",
                    lambda: mint(db, {"task_id": "short", "capability": "cpu",
                                      "workspace_id": "ws-a"}, key=key, now_ms=now))
            refuses("unknown_fields_are_refused", "approval_field_unknown",
                    lambda: mint(db, {"task_id": "compute_task_0003", "capability": "cpu",
                                      "workspace_id": "ws-a", "approved": True}, key=key, now_ms=now))
        finally:
            db.close()

    return checks
