# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Per-merchant consents and the "my services" view.

A consent row is the access decision for one ``(merchant, pairwise id)`` pair:
it names the scopes the customer granted and the entitlement/subscription
references the merchant may exercise. Revoking it is the one-click disconnect:
the pairwise id stops passing :meth:`ConsentService.require` immediately, the
customer's entitlements are revoked through the Service Suite engine (so a
cached card cannot be replayed either), and the decision is appended to the
append-only business audit stream.

There is deliberately no table of customers. The same human talking to two
merchants has two unrelated pairwise ids and two unrelated rows; the gateway
has nothing that joins them.
"""

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.errors import BusinessError
from business.privacy import validate_pairwise_id

__all__ = ["ConsentService", "CONSENT_SCOPES", "GENESIS_HASH", "verify_audit_chain", "self_test"]

CONSENT_SCOPES = (
    "profile:read",
    "catalog:read",
    "order:write",
    "workflow:write",
    "after_sales:write",
)

_STATUSES = ("active", "revoked")

#: ``prev_hash`` of the first event in a chain: 32 zero bytes, hex.
GENESIS_HASH = "0" * 64


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _iso8601(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat().replace(
        "+00:00", "Z")


def _audit_core(ts_ms: int, merchant_id: str, subject_kind: str, subject_id: str,
                action: str, detail: Dict[str, Any]) -> str:
    """The canonical bytes one audit row commits to.

    Both the writer and :func:`verify_audit_chain` go through this function, so
    the chain is re-derivable from the stored columns and this file alone.
    """
    return _json({
        "action": str(action),
        "detail": detail,
        "merchant_id": str(merchant_id),
        "subject_id": str(subject_id),
        "subject_kind": str(subject_kind),
        "ts_ms": int(ts_ms),
    })


def _audit_material(row: Any) -> str:
    """A stored ``biz_audit`` row serialized back to what the next link hashes."""
    try:
        detail = json.loads(row["detail_json"] or "{}")
    except ValueError:
        detail = {}
    if not isinstance(detail, dict):
        detail = {}
    return _audit_core(row["ts_ms"], row["merchant_id"], row["subject_kind"],
                       row["subject_id"], row["action"], detail)


def verify_audit_chain(db: Database) -> int:
    """Re-walk ``biz_audit``; prove every chained link and return how many ran.

    Not every writer of this table chains (commerce, workflows, AI and
    after-sales append plain rows, and the SQLite triggers make all of them
    append-only). A chained row hashes whatever row precedes it, chained or
    not, so tampering with any row that sits directly before a chained link is
    still caught here; the unchanged intermediate rows rely on the triggers.
    Raises ``RuntimeError`` naming the first broken ``audit_id``.
    """
    previous_hash = GENESIS_HASH
    chained = 0
    for row in db.query("SELECT * FROM biz_audit ORDER BY audit_id"):
        detail = json.loads(row["detail_json"] or "{}")
        if not isinstance(detail, dict):
            detail = {}
        stored_prev = detail.get("prev_hash")
        stored_entry = detail.get("entry_hash")
        if stored_prev is not None or stored_entry is not None:
            core_detail = {k: v for k, v in detail.items()
                           if k not in ("prev_hash", "entry_hash")}
            expected = hashlib.sha256(
                (str(stored_prev) + "|" + _audit_core(
                    row["ts_ms"], row["merchant_id"], row["subject_kind"],
                    row["subject_id"], row["action"], core_detail)
                 ).encode("utf-8")).hexdigest()
            if stored_prev != previous_hash:
                raise RuntimeError(
                    "biz_audit chain broken at audit_id %s: prev_hash does not"
                    " match the preceding row" % row["audit_id"])
            if stored_entry != expected:
                raise RuntimeError(
                    "biz_audit chain broken at audit_id %s: entry_hash does not"
                    " commit to the row" % row["audit_id"])
            chained += 1
        previous_hash = hashlib.sha256(
            _audit_material(row).encode("utf-8")).hexdigest()
    return chained


class ConsentService:
    def __init__(self, db: Database, *, entitlements: Any = None,
                 session_revoker: Any = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.entitlements = entitlements
        self.session_revoker = session_revoker
        self.clock = clock

    # ── rows ────────────────────────────────────────────────────────────────

    def grant(self, merchant_id: str, pairwise_connection_id: str, *,
              scopes: Optional[List[str]] = None,
              refs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        requested = list(scopes or CONSENT_SCOPES)
        unknown = sorted(set(requested) - set(CONSENT_SCOPES))
        if unknown:
            raise BusinessError(400, "invalid_consent_scope",
                                "unknown consent scope(s): %s" % ", ".join(unknown))
        ts = self.clock()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM biz_customer_consents WHERE merchant_id = ?"
                " AND pairwise_connection_id = ? AND status = 'active'",
                (merchant_id, pairwise),
            ).fetchone()
            if row is not None:
                merged = sorted(set(json.loads(row["scopes_json"])) | set(requested))
                conn.execute(
                    "UPDATE biz_customer_consents SET scopes_json = ?, refs_json = ?"
                    " WHERE consent_id = ?",
                    (_json(merged), _json(refs or json.loads(row["refs_json"] or "{}")),
                     row["consent_id"]),
                )
                consent_id = row["consent_id"]
            else:
                consent_id = "consent_%s" % secrets.token_hex(10)
                conn.execute(
                    "INSERT INTO biz_customer_consents (consent_id, merchant_id,"
                    " pairwise_connection_id, scopes_json, refs_json, status,"
                    " created_at_ms, revoked_at_ms) VALUES (?, ?, ?, ?, ?, 'active', ?, NULL)",
                    (consent_id, merchant_id, pairwise, _json(sorted(set(requested))),
                     _json(refs or {}), ts),
                )
            self._audit(conn, merchant_id, "consent", consent_id, "granted",
                        {"pairwise_suffix": pairwise[-8:], "scopes": sorted(set(requested))})
        return self.get(consent_id)

    def get(self, consent_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_customer_consents WHERE consent_id = ?", (consent_id,)
        )
        if row is None:
            raise BusinessError(404, "consent_not_found", "no consent %r" % consent_id)
        return self._dict(row)

    def active(self, merchant_id: str, pairwise_connection_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.query_one(
            "SELECT * FROM biz_customer_consents WHERE merchant_id = ?"
            " AND pairwise_connection_id = ? AND status = 'active'",
            (merchant_id, pairwise_connection_id),
        )
        return self._dict(row) if row is not None else None

    def require(self, merchant_id: str, pairwise_connection_id: str,
                scope: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        if scope not in CONSENT_SCOPES:
            raise BusinessError(400, "invalid_consent_scope", "unknown scope %r" % scope)
        row = self.active(merchant_id, pairwise)
        if row is None:
            raise BusinessError(403, "connection_revoked",
                                "this pairwise connection is not active for the merchant")
        if scope not in row["scopes"]:
            raise BusinessError(403, "insufficient_consent",
                                "the customer granted %s, not %s"
                                % (", ".join(row["scopes"]), scope))
        return row

    def revoke(self, pairwise_connection_id: str, *, merchant_id: Optional[str] = None,
               reason: str = "") -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        ts = self.clock()
        if merchant_id:
            rows = self.db.query(
                "SELECT * FROM biz_customer_consents WHERE merchant_id = ?"
                " AND pairwise_connection_id = ? AND status = 'active'",
                (merchant_id, pairwise),
            )
        else:
            rows = self.db.query(
                "SELECT * FROM biz_customer_consents WHERE pairwise_connection_id = ?"
                " AND status = 'active'",
                (pairwise,),
            )
        revoked = 0
        entitlement_ids: List[str] = []
        pairwise_ids: List[str] = []
        with self.db.transaction() as conn:
            for row in rows:
                conn.execute(
                    "UPDATE biz_customer_consents SET status = 'revoked',"
                    " revoked_at_ms = ?, revoked_reason = ? WHERE consent_id = ?",
                    (ts, str(reason)[:200], row["consent_id"]),
                )
                self._audit(conn, row["merchant_id"], "consent", row["consent_id"],
                            "revoked", {"reason": str(reason)[:200]})
                refs = json.loads(row["refs_json"] or "{}")
                entitlement_ids.extend(str(x) for x in refs.get("entitlement_ids", []) if x)
                pairwise_ids.append(str(row["pairwise_connection_id"]))
                revoked += 1
        # Outside the transaction: the entitlement engine opens its own.
        if self.entitlements is not None:
            for entitlement_id in sorted(set(entitlement_ids)):
                try:
                    self.entitlements.revoke(entitlement_id, reason or "consent_revoked")
                except Exception:  # noqa: BLE001 - an already-revoked row is not a failure
                    pass
        tokens_revoked = 0
        if self.session_revoker is not None:
            for pairwise in sorted(set(pairwise_ids)):
                try:
                    tokens_revoked += int(self.session_revoker(pairwise) or 0)
                except Exception:  # noqa: BLE001 - the consent is already revoked
                    pass
        return {"revoked": revoked, "entitlements_revoked": len(set(entitlement_ids)),
                "tokens_revoked": tokens_revoked}

    def disconnect(self, pairwise_connection_id: str, *, reason: str = "") -> Dict[str, Any]:
        """The customer's self-service disconnect, idempotent on replay.

        One call revokes every active consent of the pair — storing the reason
        on the consent row — cascades entitlements and session tokens through
        :meth:`revoke`, and appends one hash-chained
        ``business_customer_disconnected`` event. A retry against an
        already-revoked pair changes nothing and answers with the receipt of
        the original revocation, so the client's retry terminates in a 200
        instead of a second side effect.
        """
        pairwise = validate_pairwise_id(pairwise_connection_id)
        text = str(reason or "")[:200]
        ts = self.clock()
        rows = self.db.query(
            "SELECT * FROM biz_customer_consents WHERE pairwise_connection_id = ?"
            " ORDER BY created_at_ms DESC, rowid DESC",
            (pairwise,),
        )
        active = [row for row in rows if row["status"] == "active"]
        result = self.revoke(pairwise, reason=text) if active else {
            "revoked": 0, "entitlements_revoked": 0, "tokens_revoked": 0}
        tokens_revoked = int(result["tokens_revoked"])
        if not active and self.session_revoker is not None:
            # A consent can be revoked without its token rows (an operator who
            # only cut the sessions); the customer's disconnect still has to
            # make every presented token useless. No consent row changes here.
            try:
                tokens_revoked += int(self.session_revoker(pairwise) or 0)
            except Exception:  # noqa: BLE001 - the revocation already stands
                pass
        receipt_row = self.db.query_one(
            "SELECT * FROM biz_customer_consents WHERE pairwise_connection_id = ?"
            " ORDER BY created_at_ms DESC, rowid DESC LIMIT 1",
            (pairwise,),
        )
        merchant_id = str(receipt_row["merchant_id"]) if receipt_row is not None else ""
        if active or tokens_revoked:
            with self.db.transaction() as conn:
                self._audit(conn, merchant_id, "connection", pairwise,
                            "business_customer_disconnected",
                            {"reason": text,
                             "revoked": int(result["revoked"]),
                             "entitlements_revoked": int(result["entitlements_revoked"]),
                             "tokens_revoked": tokens_revoked})
        revoked_at_ms = (int(receipt_row["revoked_at_ms"])
                         if receipt_row is not None
                         and receipt_row["revoked_at_ms"] is not None else ts)
        service_id = ""
        if merchant_id:
            merchant = self.db.query_one(
                "SELECT service_id FROM biz_merchants WHERE merchant_id = ?",
                (merchant_id,))
            service_id = str(merchant["service_id"]) if merchant is not None else ""
        return {
            "status": "revoked",
            "pairwise_connection_id": pairwise,
            "merchant_id": merchant_id,
            "service_id": service_id,
            "revoked_at_ms": revoked_at_ms,
            "revoked_at": _iso8601(revoked_at_ms),
            "reason": (str(receipt_row["revoked_reason"] or "") if receipt_row is not None
                       else text) or text,
            "revoked": int(result["revoked"]),
            "entitlements_revoked": int(result["entitlements_revoked"]),
            "tokens_revoked": tokens_revoked,
        }

    def mine(self, pairwise_connection_id: str, *,
             subscriptions: Any = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        rows = self.db.query(
            "SELECT c.*, m.display_name, m.service_id, m.industry, m.availability"
            " FROM biz_customer_consents c JOIN biz_merchants m"
            " ON m.merchant_id = c.merchant_id"
            " WHERE c.pairwise_connection_id = ? ORDER BY c.created_at_ms DESC",
            (pairwise,),
        )
        connections = [self._dict(row) for row in rows]
        entitlements: List[Dict[str, Any]] = []
        if self.entitlements is not None:
            try:
                entitlements = self.entitlements.list_entitlements(subject_id=pairwise)
            except Exception:  # noqa: BLE001 - the view must answer with the rest
                entitlements = []
        subscriptions_out: List[Dict[str, Any]] = []
        if subscriptions is not None:
            try:
                subscriptions_out = [
                    s for s in subscriptions.subscriptions(limit=500)
                    if str(s.get("subject_id")) == pairwise
                ]
            except Exception:  # noqa: BLE001
                subscriptions_out = []
        return {
            "pairwise_connection_id": pairwise,
            "connections": connections,
            "entitlements": entitlements,
            "subscriptions": subscriptions_out,
            "scopes": sorted({scope for row in connections for scope in row["scopes"]}),
        }

    # ── helpers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _dict(row: Any) -> Dict[str, Any]:
        return {
            "consent_id": row["consent_id"],
            "merchant_id": row["merchant_id"],
            "display_name": row["display_name"] if "display_name" in row.keys() else "",
            "service_id": row["service_id"] if "service_id" in row.keys() else "",
            "industry": row["industry"] if "industry" in row.keys() else "",
            "pairwise_connection_id": row["pairwise_connection_id"],
            "scopes": json.loads(row["scopes_json"] or "[]"),
            "refs": json.loads(row["refs_json"] or "{}"),
            "status": row["status"],
            "created_at_ms": int(row["created_at_ms"]),
            "revoked_at_ms": int(row["revoked_at_ms"]) if row["revoked_at_ms"] is not None else None,
            "revoked_reason": (row["revoked_reason"]
                               if "revoked_reason" in row.keys() else ""),
        }

    def _audit(self, conn: Any, merchant_id: str, subject_kind: str, subject_id: str,
               action: str, detail: Dict[str, Any]) -> None:
        """Append one hash-chained event to ``biz_audit``.

        The row commits to the stored form of its predecessor and to itself,
        so :func:`verify_audit_chain` can re-derive the chain from the table.
        The caller holds an IMMEDIATE transaction, so reading the last row and
        inserting the next one cannot interleave with another writer.
        """
        ts = self.clock()
        previous = conn.execute(
            "SELECT * FROM biz_audit ORDER BY audit_id DESC LIMIT 1").fetchone()
        prev_hash = (GENESIS_HASH if previous is None else hashlib.sha256(
            _audit_material(previous).encode("utf-8")).hexdigest())
        entry_hash = hashlib.sha256(
            (prev_hash + "|" + _audit_core(ts, merchant_id, subject_kind,
                                           subject_id, action, dict(detail)))
            .encode("utf-8")).hexdigest()
        stored = dict(detail)
        stored["prev_hash"] = prev_hash
        stored["entry_hash"] = entry_hash
        conn.execute(
            "INSERT INTO biz_audit (ts_ms, merchant_id, subject_kind, subject_id,"
            " action, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
            (ts, merchant_id, subject_kind, subject_id, action, _json(stored)),
        )


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path
    from suite.entitlements import EntitlementEngine

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except BusinessError as exc:
            if exc.code != code:
                raise AssertionError("%s raised %s, expected %s" % (name, exc.code, code))
            checks.append(name)
            return
        raise AssertionError(name + " did not raise")

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "consents.db")
        engine = EntitlementEngine(db, signing_seed=b"c" * 32)
        service = ConsentService(db, entitlements=engine)
        now = now_ms()

        def merchant(mid: str, service_id: str) -> None:
            db.execute(
                "INSERT INTO biz_merchants (merchant_id, service_id, display_name,"
                " description, industry, routing_mode, availability, onboarding_state,"
                " certification_status, service_public_key, erp_webhook_url, erp_key_id,"
                " erp_enabled, welcome_message, metadata_json, created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, '', 'service', 'bot_first', 'online', 'ready',"
                " 'self_declared', 'pk', '', '', 0, '', '{}', ?, ?)",
                (mid, service_id, mid, now, now),
            )

        merchant("mch_a", "biz.a")
        merchant("mch_b", "biz.b")
        pairwise_a = "pw_" + "a" * 46
        pairwise_b = "pw_" + "b" * 46

        granted = service.grant("mch_a", pairwise_a, refs={"entitlement_ids": []})
        check("a_grant_returns_the_consent", granted["status"] == "active")
        check("the_closed_scope_set_is_granted_by_default", set(granted["scopes"]) == set(CONSENT_SCOPES))
        check("require_passes_for_a_granted_scope",
              service.require("mch_a", pairwise_a, "catalog:read")["consent_id"] == granted["consent_id"])
        refuses("require_refuses_another_merchants_pair", "connection_revoked",
                lambda: service.require("mch_b", pairwise_a, "catalog:read"))
        refuses("an_unknown_scope_is_refused", "invalid_consent_scope",
                lambda: service.require("mch_a", pairwise_a, "admin:all"))
        refuses("a_malformed_pairwise_id_is_refused", "invalid_pairwise_connection_id",
                lambda: service.grant("mch_a", "short"))
        refuses("an_unknown_consent_scope_is_refused", "invalid_consent_scope",
                lambda: service.grant("mch_a", pairwise_b, scopes=["wallet:drain"]))

        entitlement = engine.issue({
            "subject_id": pairwise_a, "service_id": "biz.a",
            "capability_id": "plan.pro", "quota_total": 5,
            "source": "operator_grant", "expires_at_ms": now + 86_400_000,
        })
        service.grant("mch_a", pairwise_a, refs={"entitlement_ids": [entitlement["entitlement_id"]]})
        check("a_regrant_merges_scopes_and_keeps_the_row",
              service.active("mch_a", pairwise_a)["consent_id"] == granted["consent_id"])
        check("the_entitlement_is_active_before_revocation",
              engine.list_entitlements(subject_id=pairwise_a, status="active"))

        mine = service.mine(pairwise_a)
        check("mine_lists_the_connection", len(mine["connections"]) == 1)
        check("mine_lists_entitlements", len(mine["entitlements"]) == 1)
        check("mine_never_joins_the_second_merchant", mine["connections"][0]["merchant_id"] == "mch_a")

        out = service.revoke(pairwise_a, reason="customer clicked disconnect")
        check("revoke_reports_one_connection", out["revoked"] == 1)
        check("revoke_revokes_the_referenced_entitlement", out["entitlements_revoked"] == 1)
        revoked_row = db.query_one(
            "SELECT * FROM biz_customer_consents WHERE consent_id = ?",
            (granted["consent_id"],))
        check("revoke_stores_the_reason_on_the_consent_row",
              revoked_row["revoked_reason"] == "customer clicked disconnect")
        check("revoke_stores_the_revocation_timestamp",
              revoked_row["revoked_at_ms"] is not None)
        chain_rows = db.query("SELECT detail_json FROM biz_audit ORDER BY audit_id")
        check("every_consent_audit_row_is_hash_chained",
              all(json.loads(row["detail_json"]).get("entry_hash")
                  for row in chain_rows))
        first_link = json.loads(chain_rows[0]["detail_json"])
        check("the_first_chain_link_starts_at_genesis",
              first_link["prev_hash"] == GENESIS_HASH)
        check("the_audit_chain_verifies", verify_audit_chain(db) == 3)
        check("the_entitlement_is_revoked_in_the_engine",
              engine.list_entitlements(subject_id=pairwise_a, status="revoked"))
        refuses("the_revoked_pair_no_longer_passes", "connection_revoked",
                lambda: service.require("mch_a", pairwise_a, "catalog:read"))
        check("revoking_an_unknown_pair_is_reported_as_zero",
              service.revoke("pw_" + "c" * 46)["revoked"] == 0)
        audit = db.query("SELECT action FROM biz_audit ORDER BY audit_id")
        check("grant_and_revoke_are_both_audited",
              [row["action"] for row in audit] == ["granted", "granted", "revoked"])
        try:
            db.execute("UPDATE biz_audit SET action = 'edited'")
        except Exception:
            check("the_business_audit_is_append_only", True)
        else:
            raise AssertionError("biz_audit allowed an UPDATE")

        # ── the customer disconnect receipt and its chained event ───────────
        regranted = service.grant("mch_a", pairwise_a, refs={"entitlement_ids": []})
        receipt = service.disconnect(pairwise_a, reason="user_initiated")
        check("disconnect_reports_the_revoked_connection",
              receipt["status"] == "revoked"
              and receipt["pairwise_connection_id"] == pairwise_a)
        check("disconnect_names_the_merchant_and_service",
              receipt["merchant_id"] == "mch_a" and receipt["service_id"] == "biz.a")
        check("disconnect_carries_an_iso_utc_timestamp",
              receipt["revoked_at"].endswith("Z")
              and receipt["revoked_at_ms"] > 0)
        check("disconnect_revokes_the_consent_row",
              service.active("mch_a", pairwise_a) is None)
        check("disconnect_records_the_reason_on_the_row",
              service.get(regranted["consent_id"])["revoked_reason"] == "user_initiated")
        replay = service.disconnect(pairwise_a, reason="user_initiated")
        check("disconnect_is_idempotent",
              replay["status"] == "revoked"
              and replay["revoked"] == 0
              and replay["revoked_at_ms"] == receipt["revoked_at_ms"])
        events = db.query(
            "SELECT * FROM biz_audit WHERE action = 'business_customer_disconnected'")
        check("disconnect_appends_exactly_one_event", len(events) == 1)
        check("the_disconnect_event_is_hash_chained",
              json.loads(events[0]["detail_json"]).get("entry_hash") not in (None, ""))
        check("the_chain_verifies_after_the_disconnect", verify_audit_chain(db) >= 6)

        # The verifier has to be able to say "no": a forged first link carries
        # a bogus entry_hash and must be refused.
        forged = Database(Path(tmp) / "forged.db")
        with forged.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_audit (ts_ms, merchant_id, subject_kind,"
                " subject_id, action, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
                (1, "m", "connection", "pw_" + "d" * 46,
                 "business_customer_disconnected",
                 _json({"prev_hash": GENESIS_HASH, "entry_hash": "0" * 64})),
            )
        try:
            verify_audit_chain(forged)
        except RuntimeError:
            check("a_forged_chain_row_is_detected", True)
        else:
            raise AssertionError("verify_audit_chain accepted a forged entry_hash")
        forged.close()
        db.close()
    return checks
