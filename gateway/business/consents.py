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

import json
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.errors import BusinessError
from business.privacy import validate_pairwise_id

__all__ = ["ConsentService", "CONSENT_SCOPES", "self_test"]

CONSENT_SCOPES = (
    "profile:read",
    "catalog:read",
    "order:write",
    "workflow:write",
    "after_sales:write",
)

_STATUSES = ("active", "revoked")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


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
                    "UPDATE biz_customer_consents SET status = 'revoked', revoked_at_ms = ?"
                    " WHERE consent_id = ?",
                    (ts, row["consent_id"]),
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
        }

    @staticmethod
    def _audit(conn: Any, merchant_id: str, subject_kind: str, subject_id: str,
               action: str, detail: Dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO biz_audit (ts_ms, merchant_id, subject_kind, subject_id,"
            " action, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
            (now_ms(), merchant_id, subject_kind, subject_id, action,
             _json(detail)),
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
        db.close()
    return checks
