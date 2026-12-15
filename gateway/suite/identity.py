# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""ServiceIdentity 2.0 — a first-class identity for a service, not a label.

Six subject kinds are strictly separated, each in its own table and its own
identifier space: a ``pairwise_uid`` (user) can never occupy a service slot, an
operator is not a client, a session is a bearer grant derived from a client,
and an entitlement (owned by the entitlement engine) is a right rather than a
principal. This module owns the first five.

Keys are Ed25519 over ``commerce.ed25519`` (pure Python, so rotation and
revocation are testable on a wheel-less interpreter). Rotation writes a new
``key_version`` row and puts the old key into a bounded ``retiring`` window —
verification during the overlap is deliberate, because writers that signed
just before a rotation must not have their work rejected retroactively. A
revocation, by contrast, is immediate and wins over every window.

A service's lifecycle (``draft``/``active``/``suspended``/``revoked``/``retired``)
is a separate axis from its published package status and from its runtime
health — those live in the registry, and none of them may be inferred from
this one. Every mutation appends to one audit stream keyed by subject kind.
"""

import json
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from app.database import Database, now_ms
from commerce.ed25519 import (
    PublicKeyError,
    b64decode,
    b64encode,
    canonical_json,
    verify,
)
from suite.errors import SuiteError

__all__ = [
    "IdentityService",
    "SUBJECT_KINDS",
    "TRUST_LEVELS",
    "LIFECYCLE_STATES",
]

TRUST_LEVELS = ("official", "self_hosted", "community", "third_party")
LIFECYCLE_STATES = ("draft", "active", "suspended", "revoked", "retired")
SUBJECT_KINDS = ("user", "service", "operator", "client", "session", "entitlement")

_SERVICE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
_SUBJECT_ID = re.compile(r"^[A-Za-z0-9_.:-]{3,128}$")
_CAPABILITY = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
_PROTOCOL = re.compile(r"^\d+\.\d+$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+([-+.][A-Za-z0-9.]+)?$")

_ALLOWED_TRANSITIONS = {
    "draft": ("active", "retired"),
    "active": ("suspended", "revoked", "retired"),
    "suspended": ("active", "revoked", "retired"),
    "revoked": ("retired",),
    "retired": (),
}

_ROTATION_OVERLAP_MAX_MS = 7 * 24 * 3600 * 1000
_SESSION_TTL_MIN_MS = 60 * 1000
_SESSION_TTL_MAX_MS = 30 * 24 * 3600 * 1000


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _text(value: Any, field: str, limit: int = 512) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SuiteError(400, "invalid_%s" % field, "%s must be a non-empty string" % field)
    text = value.strip()
    if len(text) > limit:
        raise SuiteError(400, "invalid_%s" % field, "%s exceeds %d chars" % (field, limit))
    return text


class IdentityService:
    """Service/operator/client/session identities, keys and their audit stream."""

    def __init__(self, db: Database, *, clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.clock = clock

    # ── services ────────────────────────────────────────────────────────────

    def create_service(self, body: Dict[str, Any]) -> Dict[str, Any]:
        service_id = _text(body.get("service_id"), "service_id", 64)
        if not _SERVICE_ID.match(service_id):
            raise SuiteError(
                400, "invalid_service_id",
                "service_id must match [a-z0-9][a-z0-9._-]{2,63}",
            )
        service_name = _text(body.get("service_name"), "service_name", 128)
        issuer_id = _text(body.get("issuer_id", "platform"), "issuer_id", 64)
        operator_id = str(body.get("operator_id") or "").strip()
        if operator_id and not _SUBJECT_ID.match(operator_id):
            raise SuiteError(400, "invalid_operator_id", "operator_id has an invalid shape")
        trust_level = str(body.get("trust_level", "self_hosted")).strip()
        if trust_level not in TRUST_LEVELS:
            raise SuiteError(
                400, "invalid_trust_level",
                "trust_level must be one of %s" % (", ".join(TRUST_LEVELS)),
            )
        service_version = str(body.get("service_version", "1.0.0")).strip() or "1.0.0"
        if not _VERSION.match(service_version):
            raise SuiteError(400, "invalid_service_version", "service_version is not a version")
        endpoint = str(body.get("endpoint") or "").strip()
        if endpoint and not (endpoint.startswith("http://") or endpoint.startswith("https://")):
            raise SuiteError(400, "invalid_endpoint", "endpoint must be http(s) or empty")
        if len(endpoint) > 512:
            raise SuiteError(400, "invalid_endpoint", "endpoint exceeds 512 chars")
        capabilities = self._string_list(
            body.get("capabilities", []), "capabilities", _CAPABILITY, 32
        )
        protocols = self._string_list(
            body.get("protocol_versions", ["1.0"]), "protocol_versions", _PROTOCOL, 16
        )
        public_key = self._public_key(body.get("public_key", ""))
        expires_at = body.get("expires_at_ms")
        if expires_at is not None and (isinstance(expires_at, bool) or not isinstance(expires_at, int)):
            raise SuiteError(400, "invalid_expires_at_ms", "expires_at_ms must be an integer")
        ts = self.clock()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT service_id FROM suite_service_identities WHERE service_id = ?",
                (service_id,),
            ).fetchone()
            if existing is not None:
                raise SuiteError(409, "service_exists", "service %r already exists" % service_id)
            conn.execute(
                "INSERT INTO suite_service_identities (service_id, issuer_id, operator_id,"
                " service_name, service_version, trust_level, lifecycle_state, endpoint,"
                " capabilities_json, protocol_versions_json, public_key, key_version,"
                " issued_at_ms, expires_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, 1, ?, ?, ?)",
                (service_id, issuer_id, operator_id, service_name, service_version,
                 trust_level, endpoint, _json(capabilities), _json(protocols),
                 public_key, ts, expires_at, ts),
            )
            if public_key:
                conn.execute(
                    "INSERT INTO suite_identity_keys (service_id, key_version, public_key,"
                    " status, valid_from_ms, valid_until_ms, reason, created_at_ms)"
                    " VALUES (?, 1, ?, 'active', ?, NULL, '', ?)",
                    (service_id, public_key, ts, ts),
                )
            self._event_in(conn, "service", service_id, "service.created",
                           {"trust_level": trust_level, "key_version": 1 if public_key else 0})
        return self.get_service(service_id)

    def get_service(self, service_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_service_identities WHERE service_id = ?", (service_id,)
        )
        if row is None:
            raise SuiteError(404, "service_unknown", "service %r is not registered" % service_id)
        return self._service_dict(row)

    def list_services(self, *, state: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        if state is not None and state not in LIFECYCLE_STATES:
            raise SuiteError(400, "invalid_state", "unknown lifecycle state %r" % state)
        limit = max(1, min(int(limit), 500))
        if state is None:
            rows = self.db.query(
                "SELECT * FROM suite_service_identities ORDER BY issued_at_ms DESC, service_id"
                " LIMIT ?", (limit,),
            )
        else:
            rows = self.db.query(
                "SELECT * FROM suite_service_identities WHERE lifecycle_state = ?"
                " ORDER BY issued_at_ms DESC, service_id LIMIT ?", (state, limit),
            )
        return [self._service_dict(row) for row in rows]

    def set_state(self, service_id: str, target: str, *, note: str = "") -> Dict[str, Any]:
        if target not in LIFECYCLE_STATES:
            raise SuiteError(400, "invalid_state", "unknown lifecycle state %r" % target)
        current = self.get_service(service_id)
        source = current["lifecycle_state"]
        if target not in _ALLOWED_TRANSITIONS.get(source, ()):
            raise SuiteError(
                409, "invalid_transition",
                "service %r cannot move %s -> %s" % (service_id, source, target),
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_service_identities SET lifecycle_state = ?, updated_at_ms = ?"
                " WHERE service_id = ?",
                (target, ts, service_id),
            )
            if target in ("revoked", "retired"):
                conn.execute(
                    "UPDATE suite_identity_keys SET status = 'revoked', revoked_at_ms = ?,"
                    " reason = ? WHERE service_id = ? AND status IN ('active','retiring')",
                    (ts, "service_%s" % target, service_id),
                )
                conn.execute(
                    "UPDATE suite_sessions SET status = 'revoked', revoked_at_ms = ?"
                    " WHERE service_id = ? AND status = 'active'",
                    (ts, service_id),
                )
            self._event_in(conn, "service", service_id, "service.%s" % target,
                           {"from": source, "note": note})
        return self.get_service(service_id)

    def suspend(self, service_id: str, note: str = "") -> Dict[str, Any]:
        return self.set_state(service_id, "suspended", note=note)

    def activate(self, service_id: str, note: str = "") -> Dict[str, Any]:
        return self.set_state(service_id, "active", note=note)

    def revoke(self, service_id: str, note: str = "") -> Dict[str, Any]:
        return self.set_state(service_id, "revoked", note=note)

    def retire(self, service_id: str, note: str = "") -> Dict[str, Any]:
        return self.set_state(service_id, "retired", note=note)

    # ── keys ────────────────────────────────────────────────────────────────

    def rotate_key(self, service_id: str, new_public_key: Any, *,
                   overlap_ms: int = 3600 * 1000, note: str = "") -> Dict[str, Any]:
        """Add key_version N+1; the old key keeps verifying inside the overlap."""
        self.get_service(service_id)
        public_key = self._public_key(new_public_key)
        if not public_key:
            raise SuiteError(400, "invalid_public_key", "a rotation needs a public key")
        overlap = int(overlap_ms)
        if overlap < 0 or overlap > _ROTATION_OVERLAP_MAX_MS:
            raise SuiteError(
                400, "invalid_overlap",
                "overlap_ms must be within 0..%d" % _ROTATION_OVERLAP_MAX_MS,
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT key_version, public_key FROM suite_identity_keys"
                " WHERE service_id = ? ORDER BY key_version DESC LIMIT 1",
                (service_id,),
            ).fetchone()
            next_version = int(row[0]) + 1 if row is not None else 1
            current = conn.execute(
                "SELECT public_key FROM suite_identity_keys WHERE service_id = ?"
                " AND status IN ('active','retiring') ORDER BY key_version DESC LIMIT 1",
                (service_id,),
            ).fetchone()
            if current is not None and current[0] == public_key:
                raise SuiteError(409, "key_unchanged", "the new public key equals the current one")
            conn.execute(
                "UPDATE suite_identity_keys SET status = 'retiring', valid_until_ms = ?"
                " WHERE service_id = ? AND status = 'active'",
                (ts + overlap, service_id),
            )
            conn.execute(
                "INSERT INTO suite_identity_keys (service_id, key_version, public_key,"
                " status, valid_from_ms, valid_until_ms, reason, created_at_ms)"
                " VALUES (?, ?, ?, 'active', ?, NULL, ?, ?)",
                (service_id, next_version, public_key, ts, note, ts),
            )
            conn.execute(
                "UPDATE suite_service_identities SET public_key = ?, key_version = ?,"
                " updated_at_ms = ? WHERE service_id = ?",
                (public_key, next_version, ts, service_id),
            )
            self._event_in(conn, "service", service_id, "key.rotated", {
                "key_version": next_version,
                "overlap_ms": overlap,
                "previous_key_version": next_version - 1,
            })
        return self.get_service(service_id)

    def revoke_key(self, service_id: str, key_version: int, *, reason: str = "") -> Dict[str, Any]:
        self.get_service(service_id)
        if isinstance(key_version, bool) or not isinstance(key_version, int):
            raise SuiteError(400, "invalid_key_version", "key_version must be an integer")
        ts = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT status FROM suite_identity_keys WHERE service_id = ? AND key_version = ?",
                (service_id, key_version),
            ).fetchone()
            if row is None:
                raise SuiteError(404, "key_unknown",
                                 "service %r has no key version %d" % (service_id, key_version))
            if row[0] == "revoked":
                return self._key_row(service_id, key_version)
            conn.execute(
                "UPDATE suite_identity_keys SET status = 'revoked', revoked_at_ms = ?,"
                " reason = ? WHERE service_id = ? AND key_version = ?",
                (ts, reason or "operator_revoked", service_id, key_version),
            )
            current = conn.execute(
                "SELECT key_version FROM suite_service_identities WHERE service_id = ?",
                (service_id,),
            ).fetchone()
            if current is not None and int(current[0]) == key_version:
                conn.execute(
                    "UPDATE suite_service_identities SET updated_at_ms = ? WHERE service_id = ?",
                    (ts, service_id),
                )
            self._event_in(conn, "service", service_id, "key.revoked",
                           {"key_version": key_version, "reason": reason})
        return self._key_row(service_id, key_version)

    def keys(self, service_id: str) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM suite_identity_keys WHERE service_id = ? ORDER BY key_version DESC",
            (service_id,),
        )
        return [dict(row) for row in rows]

    def verify_action(self, service_id: str, message: Union[bytes, str, Dict[str, Any]],
                      signature_b64: Any, *, key_version: Optional[int] = None) -> Dict[str, Any]:
        """Verify an Ed25519 signature as the named service, right now.

        Raises 401 ``signature_invalid`` for any cryptographic failure and 409
        ``service_not_active`` / ``key_not_usable`` for a lifecycle refusal;
        the caller learns whether it was the key or the service without the
        detail leaking anything but the fact.
        """
        service = self.get_service(service_id)
        if service["lifecycle_state"] != "active":
            raise SuiteError(409, "service_not_active",
                             "service %r is %s" % (service_id, service["lifecycle_state"]))
        payload = message if isinstance(message, bytes) else (
            canonical_json(message) if isinstance(message, dict)
            else str(message).encode("utf-8")
        )
        if key_version is not None:
            candidates = [self._usable_key(service_id, key_version=key_version)]
        else:
            candidates = self._usable_keys(service_id)
        try:
            signature = b64decode(str(signature_b64 or ""))
        except (PublicKeyError, ValueError):
            raise SuiteError(401, "signature_invalid", "signature is not valid base64") from None
        if len(signature) != 64:
            raise SuiteError(401, "signature_invalid", "signature must be 64 bytes")
        for key in candidates:
            try:
                public = b64decode(key["public_key"])
            except (PublicKeyError, ValueError):
                continue
            if verify(public, payload, signature):
                return {
                    "service_id": service_id,
                    "key_version": int(key["key_version"]),
                    "trust_level": service["trust_level"],
                }
        raise SuiteError(401, "signature_invalid", "signature does not verify")

    # ── operators, clients, sessions ────────────────────────────────────────

    def create_operator(self, operator_id: Any, display_name: Any,
                        public_key: Any = "") -> Dict[str, Any]:
        operator_id = _text(operator_id, "operator_id", 128)
        if not _SUBJECT_ID.match(operator_id):
            raise SuiteError(400, "invalid_operator_id", "operator_id has an invalid shape")
        display_name = _text(display_name, "display_name", 128)
        key = self._public_key(public_key)
        ts = self.clock()
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO suite_operators (operator_id, display_name, public_key,"
                    " status, created_at_ms, updated_at_ms) VALUES (?, ?, ?, 'active', ?, ?)",
                    (operator_id, display_name, key, ts, ts),
                )
                self._event_in(conn, "operator", operator_id, "operator.created",
                               {"display_name": display_name})
        except Exception as exc:  # sqlite3.IntegrityError, but keep the module sqlite-free
            if "UNIQUE" in str(exc):
                raise SuiteError(409, "operator_exists",
                                 "operator %r already exists" % operator_id) from None
            raise
        return self.get_operator(operator_id)

    def get_operator(self, operator_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_operators WHERE operator_id = ?", (operator_id,)
        )
        if row is None:
            raise SuiteError(404, "operator_unknown", "operator %r is not registered" % operator_id)
        return dict(row)

    def create_client(self, client_id: Any, display_name: Any, *,
                      operator_id: str = "", public_key: Any = "") -> Dict[str, Any]:
        client_id = _text(client_id, "client_id", 128)
        if not _SUBJECT_ID.match(client_id):
            raise SuiteError(400, "invalid_client_id", "client_id has an invalid shape")
        display_name = _text(display_name, "display_name", 128)
        if operator_id:
            self.get_operator(operator_id)
        key = self._public_key(public_key)
        ts = self.clock()
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO suite_clients (client_id, operator_id, display_name,"
                    " public_key, status, created_at_ms, updated_at_ms)"
                    " VALUES (?, ?, ?, ?, 'active', ?, ?)",
                    (client_id, operator_id, display_name, key, ts, ts),
                )
                self._event_in(conn, "client", client_id, "client.created",
                               {"display_name": display_name, "operator_id": operator_id})
        except Exception as exc:
            if "UNIQUE" in str(exc):
                raise SuiteError(409, "client_exists",
                                 "client %r already exists" % client_id) from None
            raise
        return self.get_client(client_id)

    def get_client(self, client_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_clients WHERE client_id = ?", (client_id,)
        )
        if row is None:
            raise SuiteError(404, "client_unknown", "client %r is not registered" % client_id)
        return dict(row)

    def open_session(self, client_id: Any, service_id: str,
                     scopes: Optional[List[str]] = None, *,
                     ttl_ms: int = 3600 * 1000) -> Dict[str, Any]:
        client = self.get_client(str(client_id or ""))
        if client["status"] != "active":
            raise SuiteError(409, "client_not_active", "client %r is %s"
                             % (client["client_id"], client["status"]))
        service = self.get_service(service_id)
        if service["lifecycle_state"] != "active":
            raise SuiteError(409, "service_not_active",
                             "service %r is %s" % (service_id, service["lifecycle_state"]))
        ttl = int(ttl_ms)
        if ttl < _SESSION_TTL_MIN_MS or ttl > _SESSION_TTL_MAX_MS:
            raise SuiteError(400, "invalid_ttl",
                             "ttl_ms must be within %d..%d" % (_SESSION_TTL_MIN_MS, _SESSION_TTL_MAX_MS))
        granted = self._string_list(scopes or ["*"], "scopes", _CAPABILITY, 32)
        ts = self.clock()
        session_id = "ss_%s" % secrets.token_hex(12)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_sessions (session_id, client_id, service_id,"
                " granted_scopes_json, issued_at_ms, expires_at_ms, status)"
                " VALUES (?, ?, ?, ?, ?, ?, 'active')",
                (session_id, client["client_id"], service_id, _json(granted), ts, ts + ttl),
            )
            self._event_in(conn, "session", session_id, "session.opened",
                           {"client_id": client["client_id"], "service_id": service_id})
        return self.check_session(session_id)

    def check_session(self, session_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_sessions WHERE session_id = ?", (session_id,)
        )
        if row is None:
            raise SuiteError(404, "session_unknown", "session %r does not exist" % session_id)
        session = dict(row)
        if session["status"] == "active" and int(session["expires_at_ms"]) <= self.clock():
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE suite_sessions SET status = 'expired'"
                    " WHERE session_id = ? AND status = 'active'", (session_id,),
                )
            session["status"] = "expired"
        if session["status"] != "active":
            raise SuiteError(401, "session_inactive", "session %r is %s"
                             % (session_id, session["status"]))
        session["granted_scopes"] = json.loads(session["granted_scopes_json"])
        return session

    def revoke_session(self, session_id: str) -> Dict[str, Any]:
        self.check_session(session_id)  # 404 / 401 says which fact refused
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_sessions SET status = 'revoked', revoked_at_ms = ?"
                " WHERE session_id = ?", (ts, session_id),
            )
            self._event_in(conn, "session", session_id, "session.revoked", {})
        row = self.db.query_one(
            "SELECT * FROM suite_sessions WHERE session_id = ?", (session_id,)
        )
        return dict(row) if row is not None else {}

    # ── subject separation, migration, audit ────────────────────────────────

    def classify_subject(self, subject_id: Any) -> str:
        """``service`` if a registered service owns the id, else ``user``."""
        text = str(subject_id or "").strip()
        if not _SUBJECT_ID.match(text):
            raise SuiteError(400, "invalid_subject_id", "subject_id has an invalid shape")
        row = self.db.query_one(
            "SELECT service_id FROM suite_service_identities WHERE service_id = ?", (text,)
        )
        return "service" if row is not None else "user"

    def import_legacy_manifest(self, manifest: Dict[str, Any], *,
                               trust_level: str = "self_hosted") -> Dict[str, Any]:
        """Register a service from a ``popopx.service.manifest.v1`` row.

        The legacy marketplace manifest called a service a catalogue entry; the
        migration reads its ``name``/``version``/``capabilities`` and creates a
        real identity in ``draft`` so the operator still has to activate it.
        """
        if not isinstance(manifest, dict):
            raise SuiteError(400, "invalid_manifest", "manifest must be an object")
        name = str(manifest.get("name") or "").strip()
        if not name:
            raise SuiteError(400, "invalid_manifest", "manifest has no name")
        slug = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-")
        if len(slug) < 3:
            raise SuiteError(400, "invalid_manifest", "manifest name yields no service id")
        capabilities = []
        for entry in manifest.get("capabilities") or []:
            if isinstance(entry, dict) and entry.get("id"):
                capabilities.append(str(entry["id"]))
            elif isinstance(entry, str):
                capabilities.append(entry)
        created = self.create_service({
            "service_id": slug[:64],
            "service_name": name[:128],
            "service_version": str(manifest.get("version") or "1.0.0"),
            "trust_level": trust_level,
            "capabilities": capabilities,
            "endpoint": str(manifest.get("endpoint") or ""),
            "issuer_id": "platform",
        })
        self._event("service", created["service_id"], "service.imported",
                    {"legacy_manifest": True})
        return created

    def register_builtin(self, service_id: str, service_name: str,
                         capabilities: List[str], *, endpoint: str = "") -> Dict[str, Any]:
        """Idempotent registration of the three ecosystem modules as official."""
        row = self.db.query_one(
            "SELECT * FROM suite_service_identities WHERE service_id = ?", (service_id,)
        )
        if row is not None:
            return self._service_dict(row)
        self.create_service({
            "service_id": service_id,
            "service_name": service_name,
            "trust_level": "official",
            "capabilities": capabilities,
            "endpoint": endpoint,
            "issuer_id": "platform",
        })
        return self.set_state(service_id, "active", note="builtin")

    def events(self, *, subject_kind: Optional[str] = None,
               subject_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        if subject_kind is not None and subject_kind not in SUBJECT_KINDS:
            raise SuiteError(400, "invalid_subject_kind", "unknown subject kind %r" % subject_kind)
        clauses: List[str] = []
        params: List[Any] = []
        if subject_kind is not None:
            clauses.append("subject_kind = ?")
            params.append(subject_kind)
        if subject_id is not None:
            clauses.append("subject_id = ?")
            params.append(subject_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        rows = self.db.query(
            "SELECT * FROM suite_identity_events%s ORDER BY created_at_ms DESC, event_id"
            " LIMIT ?" % where, tuple(params),
        )
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(item.pop("detail_json") or "{}")
            result.append(item)
        return result

    # ── internals ───────────────────────────────────────────────────────────

    def _service_dict(self, row: Any) -> Dict[str, Any]:
        item = dict(row)
        item["capabilities"] = json.loads(item.pop("capabilities_json") or "[]")
        item["protocol_versions"] = json.loads(item.pop("protocol_versions_json") or "[]")
        return item

    def _usable_keys(self, service_id: str) -> List[Dict[str, Any]]:
        """Every key that may verify right now, newest first (rotation overlap)."""
        ts = self.clock()
        rows = self.db.query(
            "SELECT * FROM suite_identity_keys WHERE service_id = ? AND status IN ('active','retiring')"
            " ORDER BY key_version DESC", (service_id,),
        )
        keys = [dict(row) for row in rows if self._key_valid(dict(row), ts)]
        if not keys:
            raise SuiteError(409, "key_not_usable", "service %r has no usable key" % service_id)
        return keys

    def _usable_key(self, service_id: str, *, key_version: Optional[int] = None) -> Dict[str, Any]:
        ts = self.clock()
        if key_version is not None:
            if isinstance(key_version, bool) or not isinstance(key_version, int):
                raise SuiteError(400, "invalid_key_version", "key_version must be an integer")
            row = self.db.query_one(
                "SELECT * FROM suite_identity_keys WHERE service_id = ? AND key_version = ?",
                (service_id, key_version),
            )
            if row is None:
                raise SuiteError(404, "key_unknown",
                                 "service %r has no key version %d" % (service_id, key_version))
            key = dict(row)
            if not self._key_valid(key, ts):
                raise SuiteError(409, "key_not_usable",
                                 "key v%d of %r is %s" % (key_version, service_id, key["status"]))
            return key
        rows = self.db.query(
            "SELECT * FROM suite_identity_keys WHERE service_id = ? AND status IN ('active','retiring')"
            " ORDER BY key_version DESC", (service_id,),
        )
        for row in rows:
            key = dict(row)
            if self._key_valid(key, ts):
                return key
        raise SuiteError(409, "key_not_usable", "service %r has no usable key" % service_id)

    @staticmethod
    def _key_valid(key: Dict[str, Any], ts: int) -> bool:
        if int(key["valid_from_ms"]) > ts:
            return False
        until = key["valid_until_ms"]
        if until is not None and int(until) <= ts:
            return False
        if key["status"] == "active":
            return True
        return key["status"] == "retiring"

    def _key_row(self, service_id: str, key_version: int) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_identity_keys WHERE service_id = ? AND key_version = ?",
            (service_id, key_version),
        )
        return dict(row) if row is not None else {}

    def _public_key(self, value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        try:
            raw = b64decode(text)
        except (PublicKeyError, ValueError):
            raise SuiteError(400, "invalid_public_key", "public_key is not valid base64") from None
        if len(raw) != 32:
            raise SuiteError(400, "invalid_public_key", "public_key must be 32 bytes")
        return b64encode(raw)

    def _string_list(self, value: Any, field: str, pattern: Any, limit: int) -> List[str]:
        if value is None:
            return []
        if not isinstance(value, (list, tuple)):
            raise SuiteError(400, "invalid_%s" % field, "%s must be a list" % field)
        if len(value) > limit:
            raise SuiteError(400, "invalid_%s" % field, "%s exceeds %d entries" % (field, limit))
        result: List[str] = []
        for item in value:
            text = str(item or "").strip()
            if not pattern.match(text):
                raise SuiteError(400, "invalid_%s" % field,
                                 "%s entry %r has an invalid shape" % (field, text))
            if text not in result:
                result.append(text)
        return result

    def _event(self, subject_kind: str, subject_id: str, action: str,
               detail: Dict[str, Any]) -> None:
        with self.db.transaction() as conn:
            self._event_in(conn, subject_kind, subject_id, action, detail)

    def _event_in(self, conn: Any, subject_kind: str, subject_id: str, action: str,
                  detail: Dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO suite_identity_events (event_id, subject_kind, subject_id,"
            " action, detail_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
            ("iev_%s" % secrets.token_hex(12), subject_kind, subject_id, action,
             _json(detail), self.clock()),
        )


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Identity 2.0: lifecycle, rotation windows, revocation, subjects, audit."""
    from commerce import ed25519

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("identity self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "identity self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("identity self_test failed: %s did not raise" % name)

    with tempfile.TemporaryDirectory(prefix="popopx-suite-identity-") as tmp:
        db = Database(Path(tmp) / "identity.db")
        clock = [1_800_000_000_000]
        service = IdentityService(db, clock=lambda: clock[0])
        seed_a = bytes(range(32))
        seed_b = bytes(range(32, 64))
        pub_a = ed25519.b64encode(ed25519.public_key(seed_a))
        pub_b = ed25519.b64encode(ed25519.public_key(seed_b))
        try:
            created = service.create_service({
                "service_id": "calendar.example",
                "service_name": "Calendar",
                "trust_level": "community",
                "capabilities": ["calendar.read", "calendar.write"],
                "protocol_versions": ["1.0"],
                "public_key": pub_a,
            })
            check("identity.creates_draft_service", created["lifecycle_state"] == "draft")
            check("identity.stores_canonical_key", created["public_key"] == pub_a)
            refuses("identity.refuses_duplicate_service", "service_exists",
                    lambda: service.create_service({
                        "service_id": "calendar.example", "service_name": "Again"}))
            refuses("identity.refuses_bad_service_id", "invalid_service_id",
                    lambda: service.create_service({
                        "service_id": "Bad Id", "service_name": "Bad"}))
            refuses("identity.refuses_unknown_trust_level", "invalid_trust_level",
                    lambda: service.create_service({
                        "service_id": "x.example", "service_name": "X", "trust_level": "root"}))
            service.activate("calendar.example")
            check("identity.activates_service",
                  service.get_service("calendar.example")["lifecycle_state"] == "active")
            refuses("identity.refuses_invalid_transition", "invalid_transition",
                    lambda: service.activate("calendar.example"))
            refuses("identity.unknown_service_is_404", "service_unknown",
                    lambda: service.get_service("missing.example"))

            message = {"action": "write", "slot": 1}
            signature = ed25519.b64encode(ed25519.sign(seed_a, ed25519.canonical_json(message)))
            verified = service.verify_action("calendar.example", message, signature)
            check("identity.v1_verifies", verified["key_version"] == 1)
            refuses("identity.tampered_message_refused", "signature_invalid",
                    lambda: service.verify_action("calendar.example",
                                                  {"action": "write", "slot": 2}, signature))
            foreign = ed25519.b64encode(ed25519.sign(seed_b, ed25519.canonical_json(message)))
            refuses("identity.foreign_signature_refused", "signature_invalid",
                    lambda: service.verify_action("calendar.example", message, foreign))
            refuses("identity.rotation_to_same_key_refused", "key_unchanged",
                    lambda: service.rotate_key("calendar.example", pub_a))

            service.rotate_key("calendar.example", pub_b, overlap_ms=60_000)
            keys = service.keys("calendar.example")
            check("identity.rotation_retires_v1",
                  [(k["key_version"], k["status"]) for k in keys]
                  == [(2, "active"), (1, "retiring")])
            during = service.verify_action("calendar.example", message, signature)
            check("identity.old_key_verifies_in_overlap", during["key_version"] == 1)
            signature_b = ed25519.b64encode(ed25519.sign(seed_b, ed25519.canonical_json(message)))
            current = service.verify_action("calendar.example", message, signature_b)
            check("identity.new_key_verifies", current["key_version"] == 2)

            clock[0] += 60_001
            refuses("identity.old_key_expires_after_overlap", "key_not_usable",
                    lambda: service.verify_action("calendar.example", message, signature,
                                                  key_version=1))
            refuses("identity.unlabelled_old_signature_refused", "signature_invalid",
                    lambda: service.verify_action("calendar.example", message, signature))
            still = service.verify_action("calendar.example", message, signature_b)
            check("identity.new_key_survives_overlap", still["key_version"] == 2)

            service.revoke_key("calendar.example", 2, reason="compromise")
            refuses("identity.key_revocation_is_immediate", "key_not_usable",
                    lambda: service.verify_action("calendar.example", message, signature_b))
            refuses("identity.unknown_key_version_refused", "key_unknown",
                    lambda: service.verify_action("calendar.example", message, signature_b,
                                                  key_version=9))

            service.rotate_key("calendar.example", pub_b, note="post-compromise") if False else None
            # A new version with the same bytes is allowed after an explicit
            # revocation of the old row — the guard is "equals current", and
            # the current active row is now v1(retiring-expired) + v2(revoked).
            rotated = service.rotate_key("calendar.example", pub_b, overlap_ms=0)
            check("identity.rotation_after_revocation", rotated["key_version"] == 3)
            signature_c = ed25519.b64encode(ed25519.sign(seed_b, ed25519.canonical_json(message)))
            check("identity.v3_verifies",
                  service.verify_action("calendar.example", message, signature_c)["key_version"] == 3)

            service.suspend("calendar.example")
            refuses("identity.suspend_blocks_verification", "service_not_active",
                    lambda: service.verify_action("calendar.example", message, signature_c))
            service.activate("calendar.example")
            check("identity.resume_allows_verification",
                  service.verify_action("calendar.example", message, signature_c)["key_version"] == 3)
            service.revoke("calendar.example", note="abuse")
            revoked = service.keys("calendar.example")
            check("identity.service_revocation_revokes_keys",
                  all(k["status"] == "revoked" for k in revoked))
            refuses("identity.revoked_cannot_reactivate", "invalid_transition",
                    lambda: service.activate("calendar.example"))
            service.retire("calendar.example")
            check("identity.retire_after_revoke",
                  service.get_service("calendar.example")["lifecycle_state"] == "retired")

            service.create_operator("op_acme", "Acme Operator")
            refuses("identity.refuses_duplicate_operator", "operator_exists",
                    lambda: service.create_operator("op_acme", "Acme Again"))
            service.create_client("cl_acme_app", "Acme App", operator_id="op_acme")
            refuses("identity.unknown_operator_refused", "operator_unknown",
                    lambda: service.create_client("cl_orphan", "Orphan", operator_id="op_none"))

            service.register_builtin("chat.popopx", "Popopx Chat", ["user.sync"])
            service.activate("chat.popopx") if False else None
            again = service.register_builtin("chat.popopx", "Popopx Chat", ["user.sync"])
            check("identity.builtin_registration_idempotent", again["service_id"] == "chat.popopx")
            check("identity.builtin_is_official_active",
                  again["trust_level"] == "official" and again["lifecycle_state"] == "active")

            session = service.open_session("cl_acme_app", "chat.popopx",
                                           ["user.sync"], ttl_ms=120_000)
            check("identity.session_opens", session["status"] == "active")
            check("identity.session_scopes_preserved", session["granted_scopes"] == ["user.sync"])
            service.revoke_session(session["session_id"])
            refuses("identity.session_revoke_blocks", "session_inactive",
                    lambda: service.check_session(session["session_id"]))
            dying = service.open_session("cl_acme_app", "chat.popopx", ["user.sync"],
                                         ttl_ms=60_000)
            clock[0] += 60_001
            refuses("identity.session_expiry_blocks", "session_inactive",
                    lambda: service.check_session(dying["session_id"]))

            check("identity.classify_subject_service",
                  service.classify_subject("chat.popopx") == "service")
            check("identity.classify_subject_user",
                  service.classify_subject("pw_abc12345") == "user")

            imported = service.import_legacy_manifest({
                "name": "Legacy Tool", "version": "2.0.0",
                "capabilities": [{"id": "legacy.run"}],
            })
            check("identity.legacy_manifest_import",
                  imported["service_id"] == "legacy-tool"
                  and imported["lifecycle_state"] == "draft")

            kinds = {e["subject_kind"] for e in service.events(limit=200)}
            check("identity.audit_covers_subjects",
                  {"service", "operator", "client", "session"} <= kinds)
            rotated_events = service.events(subject_kind="service",
                                            subject_id="calendar.example", limit=200)
            check("identity.audit_records_rotation",
                  any(e["action"] == "key.rotated" for e in rotated_events))
        finally:
            db.close()

    return checks
