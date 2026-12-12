# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Entitlement Engine 2.0 — rights, not balances, and not identities.

The four sources of an entitlement are kept distinguishable in one column:

- ``subscription``     — derived by the subscription engine in the same
  transaction as the payment-state change (the webhook never writes here
  directly; it calls the engine's sync method);
- ``operator_grant``   — issued by an operator for a subject;
- ``offline_credential`` — a previously signed wire object imported back into
  the store after signature and window verification;
- ``delegation``       — a child right derived from an active parent, carrying
  its chain so revocation can cascade.

Every row carries a detached Ed25519 signature over its canonical body, so a
stored row can be verified without trusting the database's other columns and
an exported wire object can be checked offline against the published issuer
key. The signature binds the quota numbers too: editing ``quota_total`` in SQL
makes :meth:`EntitlementEngine.verify` fail, which is exactly what the store's
self-test exercises.

An entitlement is a right to *invoke under a capability*; it is never a
balance (that is the ledger), never an identity (that is the identity module),
and it never pre-authorizes execution on someone else's machine — the Mac Node
and the chat client keep their own local approval flows.
"""

import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional, Union

from app.database import Database, now_ms
from commerce.ed25519 import b64decode, b64encode, canonical_json, sign, verify
from suite.errors import SuiteError

__all__ = ["EntitlementEngine", "ENTITLEMENT_SOURCES", "PREIMAGE"]

ENTITLEMENT_SOURCES = ("subscription", "operator_grant", "offline_credential", "delegation")
_STATUSES = ("active", "suspended", "revoked", "expired", "superseded")
PREIMAGE = b"popopx.suite.entitlement.v1\n"
_SCHEMA = "popopx.suite.entitlement.v1"
_SUBJECT = re.compile(r"^[A-Za-z0-9_.:-]{3,128}$")
_CAPABILITY = re.compile(r"^[a-z0-9*][a-z0-9.*:_-]{0,63}$")
_DAY_MS = 86_400_000
_MAX_DELEGATION_DEPTH = 3


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class EntitlementEngine:
    """Issue, verify, consume, delegate and revoke rights."""

    def __init__(self, db: Database, *, identity: Any = None,
                 signing_seed: bytes, clock: Callable[[], int] = now_ms) -> None:
        if not isinstance(signing_seed, (bytes, bytearray)) or len(signing_seed) != 32:
            raise SuiteError(400, "invalid_signing_key",
                             "entitlement signing seed must be 32 bytes")
        self.db = db
        self.identity = identity
        self.signing_seed = bytes(signing_seed)
        self.clock = clock
        self.public_key = b64encode(self._public_bytes())

    # ── issuance ────────────────────────────────────────────────────────────

    def issue(self, body: Dict[str, Any]) -> Dict[str, Any]:
        subject_id = self._subject(body.get("subject_id"))
        service_id = str(body.get("service_id") or "").strip()
        if not _SUBJECT.match(service_id):
            raise SuiteError(400, "invalid_service_id", "service_id has an invalid shape")
        if self.identity is not None and service_id != "platform":
            service = self.identity.get_service(service_id)
            if service["lifecycle_state"] != "active":
                raise SuiteError(409, "service_not_active",
                                 "service %r is %s"
                                 % (service_id, service["lifecycle_state"]))
        capability_id = str(body.get("capability_id") or "").strip()
        if not _CAPABILITY.match(capability_id):
            raise SuiteError(400, "invalid_capability", "capability_id has an invalid shape")
        scope = str(body.get("scope") or "*").strip()
        if not scope or len(scope) > 64:
            raise SuiteError(400, "invalid_scope", "scope must be 1..64 chars")
        quota_total = body.get("quota_total", 0)
        if isinstance(quota_total, bool) or not isinstance(quota_total, int) or quota_total < 0:
            raise SuiteError(400, "invalid_quota", "quota_total must be an integer >= 0")
        expires_at = body.get("expires_at_ms")
        if expires_at is not None and (isinstance(expires_at, bool)
                                       or not isinstance(expires_at, int)):
            raise SuiteError(400, "invalid_expires_at_ms", "expires_at_ms must be an integer")
        source = str(body.get("source") or "operator_grant")
        if source not in ENTITLEMENT_SOURCES:
            raise SuiteError(400, "invalid_source", "unknown entitlement source %r" % source)
        if source in ("subscription", "delegation"):
            raise SuiteError(400, "invalid_source",
                             "%s entitlements are issued by their engines, not here" % source)
        ts = self.clock()
        row = {
            "entitlement_id": "ent_%s" % secrets.token_hex(12),
            "subject_id": subject_id,
            "issuer_id": str(body.get("issuer_id") or "platform").strip()[:64] or "platform",
            "service_id": service_id,
            "capability_id": capability_id,
            "scope": scope,
            "quota_total": quota_total,
            "valid_from_ms": int(body.get("valid_from_ms") or ts),
            "expires_at_ms": expires_at,
            "source": source,
            "source_ref": str(body.get("source_ref") or "")[:128],
        }
        signature = self._sign(row)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_entitlements (entitlement_id, subject_id, issuer_id,"
                " service_id, capability_id, scope, quota_total, quota_used, valid_from_ms,"
                " expires_at_ms, status, source, source_ref, delegation_json, signature,"
                " created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', ?, ?, '{}', ?, ?, ?)",
                (row["entitlement_id"], row["subject_id"], row["issuer_id"],
                 row["service_id"], row["capability_id"], row["scope"],
                 row["quota_total"], row["valid_from_ms"], row["expires_at_ms"],
                 row["source"], row["source_ref"], signature, ts, ts),
            )
            self._event_in(conn, row["entitlement_id"], "entitlement.issued",
                           {"source": source, "service_id": service_id})
        return self.get(row["entitlement_id"])

    def get(self, entitlement_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_entitlements WHERE entitlement_id = ?", (entitlement_id,)
        )
        if row is None:
            raise SuiteError(404, "entitlement_unknown",
                             "entitlement %r does not exist" % entitlement_id)
        return self._dict(row)

    def list_entitlements(self, *, subject_id: Optional[str] = None,
                          service_id: Optional[str] = None,
                          status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        if status is not None and status not in _STATUSES:
            raise SuiteError(400, "invalid_status", "unknown status %r" % status)
        clauses: List[str] = []
        params: List[Any] = []
        for column, value in (("subject_id", subject_id), ("service_id", service_id),
                              ("status", status)):
            if value is not None:
                clauses.append("%s = ?" % column)
                params.append(value)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM suite_entitlements%s ORDER BY created_at_ms DESC, entitlement_id"
            " LIMIT ?" % where, tuple(params),
        )
        return [self._dict(row) for row in rows]

    # ── verification ────────────────────────────────────────────────────────

    def verify(self, *, entitlement_id: Optional[str] = None,
               wire: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """DB verification when ``entitlement_id`` is given, wire verification otherwise.

        The DB path re-derives the signature from the stored body, so a row
        edited in SQL is detected even though the edit "looks" consistent. The
        wire path needs no database at all — it is the offline story.
        """
        if entitlement_id is not None:
            row = self.get(entitlement_id)
            ts = self.clock()
            if row["status"] == "active" and row["expires_at_ms"] is not None \
                    and int(row["expires_at_ms"]) <= ts:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE suite_entitlements SET status = 'expired', updated_at_ms = ?"
                        " WHERE entitlement_id = ? AND status = 'active'",
                        (ts, entitlement_id),
                    )
                row["status"] = "expired"
            if row["status"] != "active":
                raise SuiteError(409, "entitlement_inactive",
                                 "entitlement %r is %s" % (entitlement_id, row["status"]))
            body = self._body(row)
            expected = self._sign(body)
            if not self._equal(expected, row["signature"]):
                raise SuiteError(409, "entitlement_tampered",
                                 "stored body does not match its signature")
            self._window(body, ts)
            return {"ok": True, "verified": "database", "entitlement": row,
                    "subject_kind": self._subject_kind(row["subject_id"])}
        if not isinstance(wire, dict):
            raise SuiteError(400, "invalid_entitlement", "wire must be an object")
        body = self._validate_wire(wire)
        ts = self.clock()
        self._window(body, ts)
        return {"ok": True, "verified": "signature", "entitlement": body,
                "subject_kind": self._subject_kind(body["subject_id"])}

    def export_wire(self, entitlement_id: str) -> Dict[str, Any]:
        row = self.get(entitlement_id)
        body = self._body(row)
        body["signature"] = row["signature"]
        return body

    def sign_wire(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Sign a well-formed body without storing it (used by export paths/tests)."""
        unsigned = dict(body)
        unsigned.pop("signature", None)
        unsigned.setdefault("schema", _SCHEMA)
        self._validate_fields(dict(unsigned, signature=""))
        signed = dict(unsigned)
        signed["signature"] = self._sign(unsigned)
        return signed

    def import_wire(self, wire: Dict[str, Any]) -> Dict[str, Any]:
        """Verify a self-signed wire object offline, then store it as a row."""
        body = self._validate_wire(wire)
        self._window(body, self.clock())
        if body["source"] != "offline_credential":
            raise SuiteError(400, "invalid_source",
                             "imported wires must carry source=offline_credential")
        existing = self.db.query_one(
            "SELECT entitlement_id FROM suite_entitlements WHERE entitlement_id = ?",
            (body["entitlement_id"],),
        )
        if existing is not None:
            raise SuiteError(409, "entitlement_exists",
                             "entitlement %r already exists" % body["entitlement_id"])
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_entitlements (entitlement_id, subject_id, issuer_id,"
                " service_id, capability_id, scope, quota_total, quota_used, valid_from_ms,"
                " expires_at_ms, status, source, source_ref, delegation_json, signature,"
                " created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', 'offline_credential',"
                " ?, '{}', ?, ?, ?)",
                (body["entitlement_id"], body["subject_id"], body["issuer_id"],
                 body["service_id"], body["capability_id"], body["scope"],
                 body["quota_total"], body["valid_from_ms"], body["expires_at_ms"],
                 body["source_ref"], body["signature"], ts, ts),
            )
            self._event_in(conn, body["entitlement_id"], "entitlement.imported", {})
        return self.get(body["entitlement_id"])

    # ── consumption ─────────────────────────────────────────────────────────

    def consume(self, entitlement_id: str, quantity: int = 1) -> Dict[str, Any]:
        with self.db.transaction() as conn:
            return self.consume_in(conn, entitlement_id, quantity, now=self.clock())

    def consume_in(self, conn: Any, entitlement_id: str, quantity: int, *,
                   now: Optional[int] = None) -> Dict[str, Any]:
        """Consume inside the caller's transaction (the metering engine's seam)."""
        if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity <= 0:
            raise SuiteError(400, "invalid_quantity", "quantity must be a positive integer")
        ts = self.clock() if now is None else int(now)
        row = conn.execute(
            "SELECT * FROM suite_entitlements WHERE entitlement_id = ?", (entitlement_id,)
        ).fetchone()
        if row is None:
            raise SuiteError(404, "entitlement_unknown",
                             "entitlement %r does not exist" % entitlement_id)
        record = dict(row)
        if record["status"] == "active" and record["expires_at_ms"] is not None \
                and int(record["expires_at_ms"]) <= ts:
            conn.execute(
                "UPDATE suite_entitlements SET status = 'expired', updated_at_ms = ?"
                " WHERE entitlement_id = ? AND status = 'active'", (ts, entitlement_id),
            )
            record["status"] = "expired"
        if record["status"] != "active":
            raise SuiteError(409, "entitlement_inactive",
                             "entitlement %r is %s" % (entitlement_id, record["status"]))
        if int(record["valid_from_ms"]) > ts:
            raise SuiteError(409, "entitlement_not_yet_valid",
                             "entitlement %r is not valid yet" % entitlement_id)
        total = int(record["quota_total"])
        used = int(record["quota_used"])
        if total > 0 and used + quantity > total:
            raise SuiteError(
                409, "quota_exceeded",
                "entitlement %r allows %d, %d already used, %d requested"
                % (entitlement_id, total, used, quantity),
            )
        conn.execute(
            "UPDATE suite_entitlements SET quota_used = quota_used + ?, updated_at_ms = ?"
            " WHERE entitlement_id = ? AND status = 'active'", (quantity, ts, entitlement_id),
        )
        record["quota_used"] = used + quantity
        return record

    # ── state changes ───────────────────────────────────────────────────────

    def revoke(self, entitlement_id: str, reason: str = "") -> Dict[str, Any]:
        ts = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT status FROM suite_entitlements WHERE entitlement_id = ?",
                (entitlement_id,),
            ).fetchone()
            if row is None:
                raise SuiteError(404, "entitlement_unknown",
                                 "entitlement %r does not exist" % entitlement_id)
            if row[0] == "revoked":
                return self.get(entitlement_id)
            conn.execute(
                "UPDATE suite_entitlements SET status = 'revoked', updated_at_ms = ?"
                " WHERE entitlement_id = ?", (ts, entitlement_id),
            )
            self._event_in(conn, entitlement_id, "entitlement.revoked", {"reason": reason})
            self._cascade_revoke_in(conn, entitlement_id, ts)
        return self.get(entitlement_id)

    def suspend(self, entitlement_id: str, reason: str = "") -> Dict[str, Any]:
        ts = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT status FROM suite_entitlements WHERE entitlement_id = ?",
                (entitlement_id,),
            ).fetchone()
            if row is None:
                raise SuiteError(404, "entitlement_unknown",
                                 "entitlement %r does not exist" % entitlement_id)
            if row[0] != "active":
                raise SuiteError(409, "entitlement_inactive",
                                 "entitlement %r is %s" % (entitlement_id, row[0]))
            conn.execute(
                "UPDATE suite_entitlements SET status = 'suspended', updated_at_ms = ?"
                " WHERE entitlement_id = ?", (ts, entitlement_id),
            )
            self._event_in(conn, entitlement_id, "entitlement.suspended", {"reason": reason})
        return self.get(entitlement_id)

    # ── delegation ──────────────────────────────────────────────────────────

    def delegate(self, parent_id: str, to_service_id: str, *,
                 capability_id: Optional[str] = None, scope: Optional[str] = None,
                 quota_total: Optional[int] = None,
                 expires_at_ms: Optional[int] = None) -> Dict[str, Any]:
        if self.identity is not None:
            target = self.identity.get_service(to_service_id)
            if target["lifecycle_state"] != "active":
                raise SuiteError(409, "service_not_active",
                                 "service %r is %s" % (to_service_id,
                                                       target["lifecycle_state"]))
        ts = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM suite_entitlements WHERE entitlement_id = ?", (parent_id,)
            ).fetchone()
            if row is None:
                raise SuiteError(404, "entitlement_unknown",
                                 "entitlement %r does not exist" % parent_id)
            parent = dict(row)
            if parent["status"] != "active":
                raise SuiteError(409, "entitlement_inactive",
                                 "parent %r is %s" % (parent_id, parent["status"]))
            if parent["expires_at_ms"] is not None \
                    and int(parent["expires_at_ms"]) <= ts:
                raise SuiteError(409, "entitlement_inactive", "parent %r has expired" % parent_id)
            chain = list(json.loads(parent["delegation_json"] or "{}").get("chain") or [])
            chain.append(parent_id)
            if len(chain) > _MAX_DELEGATION_DEPTH:
                raise SuiteError(409, "delegation_depth",
                                 "delegation chain would exceed %d" % _MAX_DELEGATION_DEPTH)
            parent_total = int(parent["quota_total"])
            parent_used = int(parent["quota_used"])
            remaining = 0 if parent_total == 0 else parent_total - parent_used
            child_quota = remaining if quota_total is None else int(quota_total)
            if child_quota < 0:
                raise SuiteError(400, "invalid_quota", "quota_total must be >= 0")
            if parent_total > 0 and child_quota > remaining:
                raise SuiteError(
                    409, "quota_exceeded",
                    "parent has %d remaining, %d requested" % (remaining, child_quota),
                )
            parent_expiry = parent["expires_at_ms"]
            child_expiry = parent_expiry if expires_at_ms is None else int(expires_at_ms)
            if parent_expiry is not None and child_expiry is not None \
                    and child_expiry > int(parent_expiry):
                raise SuiteError(409, "delegation_expiry_exceeds_parent",
                                 "child expiry exceeds parent expiry")
            child = {
                "entitlement_id": "ent_%s" % secrets.token_hex(12),
                "subject_id": parent["subject_id"],
                "issuer_id": parent["issuer_id"],
                "service_id": to_service_id,
                "capability_id": capability_id or parent["capability_id"],
                "scope": scope or parent["scope"],
                "quota_total": child_quota,
                "valid_from_ms": ts,
                "expires_at_ms": child_expiry,
                "source": "delegation",
                "source_ref": parent_id,
            }
            if not _CAPABILITY.match(child["capability_id"]):
                raise SuiteError(400, "invalid_capability",
                                 "capability_id has an invalid shape")
            signature = self._sign(child)
            conn.execute(
                "INSERT INTO suite_entitlements (entitlement_id, subject_id, issuer_id,"
                " service_id, capability_id, scope, quota_total, quota_used, valid_from_ms,"
                " expires_at_ms, status, source, source_ref, delegation_json, signature,"
                " created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', 'delegation', ?, ?, ?, ?, ?)",
                (child["entitlement_id"], child["subject_id"], child["issuer_id"],
                 child["service_id"], child["capability_id"], child["scope"],
                 child["quota_total"], child["valid_from_ms"], child["expires_at_ms"],
                 parent_id, _json({"chain": chain}), signature, ts, ts),
            )
            self._event_in(conn, child["entitlement_id"], "entitlement.delegated",
                           {"parent_id": parent_id, "chain": chain})
        return self.get(child["entitlement_id"])

    def _cascade_revoke_in(self, conn: Any, parent_id: str, ts: int) -> List[str]:
        revoked: List[str] = []
        frontier = [parent_id]
        guard = 0
        while frontier and guard < 64:
            guard += 1
            current = frontier.pop()
            rows = conn.execute(
                "SELECT entitlement_id, delegation_json FROM suite_entitlements"
                " WHERE source = 'delegation' AND status IN ('active','suspended')"
            ).fetchall()
            for row in rows:
                chain = list(json.loads(row[1] or "{}").get("chain") or [])
                if current in chain:
                    conn.execute(
                        "UPDATE suite_entitlements SET status = 'revoked', updated_at_ms = ?"
                        " WHERE entitlement_id = ?", (ts, row[0]),
                    )
                    self._event_in(conn, row[0], "entitlement.revoked",
                                   {"reason": "cascade", "parent_id": current})
                    revoked.append(row[0])
                    frontier.append(row[0])
        return revoked

    # ── subscription integration (sink) ─────────────────────────────────────

    def sync_from_subscription_in(self, conn: Any, subscription: Dict[str, Any],
                                  plan: Dict[str, Any], now: int) -> List[str]:
        """Supersede the previous period's rows and issue this period's, in-txn.

        Called by the subscription engine inside the *same* transaction as the
        payment-state change, which is what makes "webhook -> state ->
        entitlement" one atomic fact instead of a race with a second writer.
        """
        quota = json.loads(plan.get("quota_json") or "{}")
        capabilities = quota.get("capabilities") or [{"capability_id": "*", "quota": 0}]
        issued: List[str] = []
        period_end = int(subscription.get("current_period_end_ms") or 0) or None
        for entry in capabilities:
            capability = str(entry.get("capability_id") or "*")
            if not _CAPABILITY.match(capability):
                raise SuiteError(400, "invalid_capability",
                                 "plan capability %r has an invalid shape" % capability)
            conn.execute(
                "UPDATE suite_entitlements SET status = 'superseded', updated_at_ms = ?"
                " WHERE subject_id = ? AND service_id = ? AND capability_id = ?"
                " AND source = 'subscription' AND status IN ('active','suspended')",
                (now, subscription["subject_id"], subscription["service_id"], capability),
            )
            body = {
                "entitlement_id": "ent_%s" % secrets.token_hex(12),
                "subject_id": subscription["subject_id"],
                "issuer_id": "platform",
                "service_id": subscription["service_id"],
                "capability_id": capability,
                "scope": str(entry.get("scope") or "*"),
                "quota_total": int(entry.get("quota") or 0),
                "valid_from_ms": now,
                "expires_at_ms": period_end,
                "source": "subscription",
                "source_ref": subscription["subscription_id"],
            }
            signature = self._sign(body)
            conn.execute(
                "INSERT INTO suite_entitlements (entitlement_id, subject_id, issuer_id,"
                " service_id, capability_id, scope, quota_total, quota_used, valid_from_ms,"
                " expires_at_ms, status, source, source_ref, delegation_json, signature,"
                " created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'active', 'subscription', ?, '{}', ?, ?, ?)",
                (body["entitlement_id"], body["subject_id"], body["issuer_id"],
                 body["service_id"], body["capability_id"], body["scope"],
                 body["quota_total"], body["valid_from_ms"], body["expires_at_ms"],
                 body["source_ref"], signature, now, now),
            )
            self._event_in(conn, body["entitlement_id"], "entitlement.issued",
                           {"source": "subscription",
                            "subscription_id": subscription["subscription_id"]})
            issued.append(body["entitlement_id"])
        return issued

    def suspend_for_subscription_in(self, conn: Any, subscription_id: str, now: int,
                                    terminal: bool = False) -> int:
        target = "revoked" if terminal else "suspended"
        cursor = conn.execute(
            "UPDATE suite_entitlements SET status = ?, updated_at_ms = ?"
            " WHERE source = 'subscription' AND source_ref = ? AND status = 'active'",
            (target, now, subscription_id),
        )
        return int(cursor.rowcount or 0)

    # ── internals ───────────────────────────────────────────────────────────

    def _body(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "schema": _SCHEMA,
            "entitlement_id": row["entitlement_id"],
            "subject_id": row["subject_id"],
            "issuer_id": row["issuer_id"],
            "service_id": row["service_id"],
            "capability_id": row["capability_id"],
            "scope": row["scope"],
            "quota_total": int(row["quota_total"]),
            "valid_from_ms": int(row["valid_from_ms"]),
            "expires_at_ms": None if row["expires_at_ms"] is None else int(row["expires_at_ms"]),
            "source": row["source"],
            "source_ref": row["source_ref"],
        }

    def _sign(self, body: Dict[str, Any]) -> str:
        unsigned = dict(body)
        unsigned.pop("signature", None)
        unsigned.setdefault("schema", _SCHEMA)
        return b64encode(sign(self.signing_seed, PREIMAGE + canonical_json(unsigned)))

    def _public_bytes(self) -> bytes:
        from commerce.ed25519 import public_key

        return public_key(self.signing_seed)

    @staticmethod
    def _equal(left: str, right: str) -> bool:
        import hmac as _hmac

        return _hmac.compare_digest(str(left), str(right))

    def _window(self, body: Dict[str, Any], ts: int) -> None:
        if int(body["valid_from_ms"]) > ts:
            raise SuiteError(409, "entitlement_not_yet_valid",
                             "entitlement is not valid yet")
        if body["expires_at_ms"] is not None and int(body["expires_at_ms"]) <= ts:
            raise SuiteError(409, "entitlement_expired", "entitlement has expired")

    def _validate_wire(self, wire: Dict[str, Any]) -> Dict[str, Any]:
        self._validate_fields(wire)
        unsigned = dict(wire)
        signature = unsigned.pop("signature")
        try:
            raw = b64decode(signature)
        except Exception:
            raise SuiteError(401, "signature_invalid", "signature is not valid base64") from None
        if len(raw) != 64:
            raise SuiteError(401, "signature_invalid", "signature must be 64 bytes")
        if not verify(self._public_bytes(), PREIMAGE + canonical_json(unsigned), raw):
            raise SuiteError(401, "signature_invalid", "signature does not verify")
        return dict(wire)

    def _validate_fields(self, wire: Dict[str, Any]) -> None:
        if wire.get("schema") != _SCHEMA:
            raise SuiteError(400, "invalid_entitlement",
                             "schema must be %r" % _SCHEMA)
        required = ("entitlement_id", "subject_id", "issuer_id", "service_id",
                    "capability_id", "scope", "quota_total", "valid_from_ms",
                    "expires_at_ms", "source", "source_ref", "signature")
        for field in required:
            if field not in wire:
                raise SuiteError(400, "invalid_entitlement", "missing field %r" % field)
        for field in ("entitlement_id", "subject_id", "issuer_id", "service_id",
                      "capability_id", "scope", "source"):
            if not isinstance(wire[field], str) or not wire[field]:
                raise SuiteError(400, "invalid_entitlement",
                                 "field %r must be a non-empty string" % field)
        if not isinstance(wire["signature"], str):
            raise SuiteError(400, "invalid_entitlement", "signature must be a string")
        if isinstance(wire["quota_total"], bool) or not isinstance(wire["quota_total"], int) \
                or wire["quota_total"] < 0:
            raise SuiteError(400, "invalid_entitlement", "quota_total must be int >= 0")
        for field in ("valid_from_ms",):
            if isinstance(wire[field], bool) or not isinstance(wire[field], int):
                raise SuiteError(400, "invalid_entitlement", "%s must be an integer" % field)
        if wire["expires_at_ms"] is not None \
                and (isinstance(wire["expires_at_ms"], bool)
                     or not isinstance(wire["expires_at_ms"], int)):
            raise SuiteError(400, "invalid_entitlement", "expires_at_ms must be int or null")
        if wire["source"] not in ENTITLEMENT_SOURCES:
            raise SuiteError(400, "invalid_entitlement", "unknown source")

    def _subject(self, value: Any) -> str:
        text = str(value or "").strip()
        if not _SUBJECT.match(text):
            raise SuiteError(400, "invalid_subject_id", "subject_id has an invalid shape")
        return text

    def _subject_kind(self, subject_id: str) -> str:
        if self.identity is not None:
            try:
                return self.identity.classify_subject(subject_id)
            except SuiteError:
                pass
        return "user"

    def _dict(self, row: Any) -> Dict[str, Any]:
        item = dict(row)
        item["delegation"] = json.loads(item.pop("delegation_json") or "{}")
        return item

    def _event_in(self, conn: Any, entitlement_id: str, action: str,
                  detail: Dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO suite_identity_events (event_id, subject_kind, subject_id,"
            " action, detail_json, created_at_ms) VALUES (?, 'entitlement', ?, ?, ?, ?)",
            ("iev_%s" % secrets.token_hex(12), entitlement_id, action, _json(detail),
             self.clock()),
        )


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Entitlements: signature binding, windows, quota, delegation, sync."""
    import tempfile
    from pathlib import Path

    from suite.identity import IdentityService

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("entitlements self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "entitlements self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("entitlements self_test failed: %s did not raise" % name)

    with tempfile.TemporaryDirectory(prefix="popopx-suite-ent-") as tmp:
        db = Database(Path(tmp) / "entitlements.db")
        clock = [1_800_000_000_000]
        seed = bytes(range(32, 64))
        ident = IdentityService(db, clock=lambda: clock[0])
        engine = EntitlementEngine(db, identity=ident, signing_seed=seed,
                                   clock=lambda: clock[0])
        day = _DAY_MS
        try:
            ident.create_service({
                "service_id": "weather.example", "service_name": "Weather",
                "capabilities": ["weather.read"], "trust_level": "community",
            })
            ident.activate("weather.example")
            check("entitlements.issuer_key_shape", len(b64decode(engine.public_key)) == 32)
            refuses("entitlements.bad_signing_seed_refused", "invalid_signing_key",
                    lambda: EntitlementEngine(db, signing_seed=b"short"))

            issued = engine.issue({
                "subject_id": "pw_alice_01", "service_id": "weather.example",
                "capability_id": "weather.read", "quota_total": 2,
                "expires_at_ms": clock[0] + 30 * day,
            })
            check("entitlements.issue_active",
                  issued["status"] == "active" and issued["quota_total"] == 2)
            refuses("entitlements.unknown_service_refused", "service_unknown",
                    lambda: engine.issue({"subject_id": "pw_alice_01",
                                          "service_id": "missing.example",
                                          "capability_id": "x.read"}))
            refuses("entitlements.bad_subject_refused", "invalid_subject_id",
                    lambda: engine.issue({"subject_id": "x", "service_id": "platform",
                                          "capability_id": "x.read"}))
            refuses("entitlements.bad_quota_refused", "invalid_quota",
                    lambda: engine.issue({"subject_id": "pw_alice_01",
                                          "service_id": "platform",
                                          "capability_id": "x.read", "quota_total": True}))
            refuses("entitlements.subscription_source_refused", "invalid_source",
                    lambda: engine.issue({"subject_id": "pw_alice_01",
                                          "service_id": "platform",
                                          "capability_id": "x.read",
                                          "source": "subscription"}))

            verified = engine.verify(entitlement_id=issued["entitlement_id"])
            check("entitlements.verify_db_ok", verified["ok"] and verified["verified"] == "database")
            check("entitlements.subject_kind_user", verified["subject_kind"] == "user")
            wire = engine.export_wire(issued["entitlement_id"])
            offline = engine.verify(wire=dict(wire))
            check("entitlements.verify_wire_ok", offline["verified"] == "signature")
            tampered = dict(wire)
            tampered["quota_total"] = 999
            refuses("entitlements.wire_tamper_refused", "signature_invalid",
                    lambda: engine.verify(wire=tampered))
            expired_wire = engine.sign_wire({
                "entitlement_id": "ent_expired01", "subject_id": "pw_alice_01",
                "issuer_id": "platform", "service_id": "platform",
                "capability_id": "x.read", "scope": "*", "quota_total": 0,
                "valid_from_ms": clock[0] - 2 * day,
                "expires_at_ms": clock[0] - day, "source": "operator_grant",
                "source_ref": "",
            })
            refuses("entitlements.wire_expired_refused", "entitlement_expired",
                    lambda: engine.verify(wire=expired_wire))

            used = engine.consume(issued["entitlement_id"])
            check("entitlements.consume_tracks_quota", used["quota_used"] == 1)
            engine.consume(issued["entitlement_id"])
            refuses("entitlements.quota_exceeded", "quota_exceeded",
                    lambda: engine.consume(issued["entitlement_id"]))
            after = engine.get(issued["entitlement_id"])
            check("entitlements.refusal_does_not_consume", after["quota_used"] == 2)

            unlimited = engine.issue({"subject_id": "pw_bob_001", "service_id": "platform",
                                      "capability_id": "x.read"})
            engine.consume(unlimited["entitlement_id"], 50)
            check("entitlements.unlimited_quota",
                  engine.get(unlimited["entitlement_id"])["quota_used"] == 50)
            refuses("entitlements.consume_unknown", "entitlement_unknown",
                    lambda: engine.consume("ent_missing"))

            engine.revoke(unlimited["entitlement_id"], reason="test")
            refuses("entitlements.revoke_blocks_consume", "entitlement_inactive",
                    lambda: engine.consume(unlimited["entitlement_id"]))
            check("entitlements.revoke_idempotent",
                  engine.revoke(unlimited["entitlement_id"])["status"] == "revoked")

            suspended = engine.issue({"subject_id": "pw_carol_1", "service_id": "platform",
                                      "capability_id": "y.read"})
            engine.suspend(suspended["entitlement_id"])
            refuses("entitlements.suspend_blocks_verify", "entitlement_inactive",
                    lambda: engine.verify(entitlement_id=suspended["entitlement_id"]))

            tamper_row = engine.issue({"subject_id": "pw_dave_01", "service_id": "platform",
                                       "capability_id": "z.read", "quota_total": 5})
            db.connection().execute(
                "UPDATE suite_entitlements SET quota_total = 500 WHERE entitlement_id = ?",
                (tamper_row["entitlement_id"],),
            )
            refuses("entitlements.db_tamper_detected", "entitlement_tampered",
                    lambda: engine.verify(entitlement_id=tamper_row["entitlement_id"]))

            parent = engine.issue({"subject_id": "pw_alice_01", "service_id": "platform",
                                   "capability_id": "chat.relay", "quota_total": 4,
                                   "expires_at_ms": clock[0] + 10 * day})
            child = engine.delegate(parent["entitlement_id"], "weather.example",
                                    quota_total=2)
            check("entitlements.delegation_child_active",
                  child["source"] == "delegation" and child["quota_total"] == 2)
            check("entitlements.delegation_chain_depth",
                  child["delegation"]["chain"] == [parent["entitlement_id"]])
            refuses("entitlements.delegation_quota_over_parent", "quota_exceeded",
                    lambda: engine.delegate(parent["entitlement_id"], "weather.example",
                                            quota_total=99))
            deeper = engine.delegate(child["entitlement_id"], "weather.example",
                                     capability_id="weather.read")
            deeper2 = engine.delegate(deeper["entitlement_id"], "weather.example",
                                      capability_id="weather.read")
            refuses("entitlements.delegation_depth_limit", "delegation_depth",
                    lambda: engine.delegate(deeper2["entitlement_id"], "weather.example",
                                            capability_id="weather.read"))
            engine.revoke(parent["entitlement_id"], reason="cascade-test")
            check("entitlements.cascade_revoke_child",
                  engine.get(child["entitlement_id"])["status"] == "revoked")

            quota_parent = engine.issue({"subject_id": "pw_erin_01", "service_id": "platform",
                                         "capability_id": "q.read", "quota_total": 3})
            engine.consume(quota_parent["entitlement_id"], 2)
            refuses("entitlements.delegation_respects_used", "quota_exceeded",
                    lambda: engine.delegate(quota_parent["entitlement_id"],
                                            "weather.example", quota_total=2))

            sub = {"subscription_id": "sub_alpha01", "subject_id": "pw_erin_01",
                   "service_id": "weather.example",
                   "current_period_end_ms": clock[0] + 30 * day}
            plan = {"plan_id": "pln_alpha", "quota_json": json.dumps({
                "capabilities": [
                    {"capability_id": "weather.read", "scope": "read", "quota": 100},
                    {"capability_id": "weather.forecast", "scope": "read", "quota": 10},
                ]})}
            with db.transaction() as conn:
                first = engine.sync_from_subscription_in(conn, sub, plan, clock[0])
            check("entitlements.subscription_sync_issues", len(first) == 2)
            active = engine.list_entitlements(subject_id="pw_erin_01",
                                              service_id="weather.example", status="active")
            check("entitlements.subscription_entitlements_active", len(active) == 2)
            with db.transaction() as conn:
                second = engine.sync_from_subscription_in(conn, sub, plan, clock[0] + 1)
            active = engine.list_entitlements(subject_id="pw_erin_01",
                                              service_id="weather.example", status="active")
            check("entitlements.subscription_resync_supersedes",
                  len(active) == 2 and set(first) != set(second))
            with db.transaction() as conn:
                count = engine.suspend_for_subscription_in(conn, "sub_alpha01",
                                                           clock[0], terminal=False)
            check("entitlements.subscription_suspend", count == 2)
            refuses("entitlements.suspended_subscription_verify", "entitlement_inactive",
                    lambda: engine.verify(entitlement_id=active[0]["entitlement_id"]))
            with db.transaction() as conn:
                engine.sync_from_subscription_in(conn, sub, plan, clock[0] + 2)
            active = engine.list_entitlements(subject_id="pw_erin_01",
                                              service_id="weather.example", status="active")
            check("entitlements.subscription_reinstate", len(active) == 2)
            with db.transaction() as conn:
                count = engine.suspend_for_subscription_in(conn, "sub_alpha01",
                                                           clock[0], terminal=True)
            revoked = engine.list_entitlements(subject_id="pw_erin_01",
                                               service_id="weather.example", status="revoked")
            check("entitlements.subscription_terminal_revokes",
                  count == 2 and len(revoked) == 2)

            fresh = engine.sign_wire({
                "entitlement_id": "ent_offline1", "subject_id": "pw_frank_1",
                "issuer_id": "platform", "service_id": "platform",
                "capability_id": "o.read", "scope": "*", "quota_total": 1,
                "valid_from_ms": clock[0], "expires_at_ms": clock[0] + day,
                "source": "offline_credential", "source_ref": "backup-2026",
            })
            imported = engine.import_wire(fresh)
            check("entitlements.import_wire_active",
                  imported["status"] == "active"
                  and imported["source"] == "offline_credential")
            refuses("entitlements.import_duplicate_refused", "entitlement_exists",
                    lambda: engine.import_wire(fresh))
            bad_import = dict(fresh, entitlement_id="ent_offline2", quota_total=99)
            refuses("entitlements.import_tamper_refused", "signature_invalid",
                    lambda: engine.import_wire(bad_import))

            expiring = engine.issue({"subject_id": "pw_grace_1", "service_id": "platform",
                                     "capability_id": "g.read",
                                     "expires_at_ms": clock[0] + 1000})
            clock[0] += 1001
            refuses("entitlements.lazy_expiry_blocks", "entitlement_inactive",
                    lambda: engine.consume(expiring["entitlement_id"]))
            # consume_in raises inside the caller's transaction, so its own
            # "mark expired" row is rolled back with the refusal on purpose;
            # the committed marking happens on the verify path.
            refuses("entitlements.expired_verify_refused", "entitlement_inactive",
                    lambda: engine.verify(entitlement_id=expiring["entitlement_id"]))
            check("entitlements.lazy_expiry_marked",
                  engine.get(expiring["entitlement_id"])["status"] == "expired")

            events = ident.events(subject_kind="entitlement", limit=500)
            check("entitlements.audit_stream",
                  any(e["action"] == "entitlement.issued" for e in events)
                  and any(e["action"] == "entitlement.delegated" for e in events))
        finally:
            db.close()

    return checks
