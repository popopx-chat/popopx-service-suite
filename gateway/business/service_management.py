# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""After-sales tickets and the refund state machine.

A ticket is opened by the customer against one of their orders (or against the
merchant when there is no order). The merchant can approve, reject or resolve
it; approving a refund moves the order into ``refund_requested`` in the same
step, and the ERP's ``refund.completed`` event finishes both sides: the order
becomes ``refunded`` and every approved ticket for it is resolved. Each step
produces a signed ``after_sales_ticket`` card, which is also the notification
card an ERP reverse update hands back to the chat.
"""

import json
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.cards import action, build_card
from business.consents import ConsentService
from business.errors import BusinessError
from business.merchants import MerchantService
from business.privacy import validate_pairwise_id
from business.signing import BusinessSigner

__all__ = ["ServiceManagement", "AFTER_SALES_KINDS", "AFTER_SALES_STATES",
           "TICKET_TRANSITIONS", "self_test"]

AFTER_SALES_KINDS = ("refund", "exchange", "repair", "dispute")
AFTER_SALES_STATES = ("open", "approved", "rejected", "resolved", "cancelled")
TICKET_TRANSITIONS = {
    "open": ("approved", "rejected", "cancelled"),
    "approved": ("resolved", "cancelled"),
    "rejected": (),
    "resolved": (),
    "cancelled": (),
}


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _ticket_dict(row: Any) -> Dict[str, Any]:
    return {
        "ticket_id": row["ticket_id"],
        "merchant_id": row["merchant_id"],
        "pairwise_connection_id": row["pairwise_connection_id"],
        "order_id": row["order_id"],
        "kind": row["kind"],
        "state": row["state"],
        "reason": row["reason"],
        "resolution": json.loads(row["resolution_json"] or "{}"),
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


class ServiceManagement:
    def __init__(self, db: Database, *, signer: BusinessSigner,
                 merchants: MerchantService, consents: ConsentService,
                 commerce: Any = None,
                 on_after_sales_event: Optional[Callable[..., Any]] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.signer = signer
        self.merchants = merchants
        self.consents = consents
        self.commerce = commerce
        self.on_after_sales_event = on_after_sales_event
        self.clock = clock

    # ── tickets ─────────────────────────────────────────────────────────────

    def create_ticket(self, pairwise_connection_id: str, *, kind: str,
                      reason: str = "", order_id: str = "",
                      merchant_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "after_sales:write")
        if kind not in AFTER_SALES_KINDS:
            raise BusinessError(400, "invalid_after_sales_kind",
                                "kind must be one of %s" % ", ".join(AFTER_SALES_KINDS))
        text = str(reason or "").strip()
        if not text or len(text) > 1000:
            raise BusinessError(400, "invalid_reason", "reason must be 1-1000 characters")
        if order_id:
            if self.commerce is None:
                raise BusinessError(503, "commerce_unavailable",
                                    "order tickets need the commerce service")
            order = self.commerce.get_order(order_id)
            if order["pairwise_connection_id"] != pairwise:
                raise BusinessError(403, "order_not_yours",
                                    "order %r does not belong to this connection" % order_id)
            if order["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(400, "order_merchant_mismatch",
                                    "the order belongs to another merchant")
            if order["state"] in ("draft", "cancelled", "refunded"):
                raise BusinessError(409, "order_not_eligible",
                                    "order %r is %s" % (order_id, order["state"]))
        ticket_id = "ticket_%s" % secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_after_sales (ticket_id, merchant_id,"
                " pairwise_connection_id, order_id, kind, state, reason,"
                " resolution_json, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?,"
                " 'open', ?, '{}', ?, ?)",
                (ticket_id, merchant["merchant_id"], pairwise, str(order_id),
                 kind, text, ts, ts),
            )
            self._audit(conn, merchant["merchant_id"], "after_sales", ticket_id,
                        "opened", {"kind": kind, "order_id": str(order_id)})
        ticket = self.get_ticket(ticket_id)
        self._hook("after_sales.opened", ticket)
        return ticket

    def get_ticket(self, ticket_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_after_sales WHERE ticket_id = ?", (ticket_id,))
        if row is None:
            raise BusinessError(404, "ticket_not_found", "no ticket %r" % ticket_id)
        return _ticket_dict(row)

    def ticket_for_pairwise(self, ticket_id: str,
                            pairwise_connection_id: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        ticket = self.get_ticket(ticket_id)
        if ticket["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "ticket_not_yours",
                                "ticket %r does not belong to this connection" % ticket_id)
        return ticket

    def list_tickets(self, *, merchant_id: Optional[str] = None,
                     state: Optional[str] = None,
                     limit: int = 100) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if merchant_id:
            clauses.append("merchant_id = ?")
            params.append(merchant_id)
        if state:
            if state not in AFTER_SALES_STATES:
                raise BusinessError(400, "invalid_ticket_state", "unknown state %r" % state)
            clauses.append("state = ?")
            params.append(state)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_after_sales%s ORDER BY created_at_ms DESC, ticket_id"
            " LIMIT ?" % where, tuple(params))
        return [_ticket_dict(row) for row in rows]

    def my_tickets(self, pairwise_connection_id: str, *,
                   limit: int = 100) -> List[Dict[str, Any]]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        rows = self.db.query(
            "SELECT t.* FROM biz_after_sales t JOIN biz_customer_consents c"
            " ON c.merchant_id = t.merchant_id"
            " AND c.pairwise_connection_id = t.pairwise_connection_id"
            " AND c.status = 'active'"
            " WHERE t.pairwise_connection_id = ?"
            " ORDER BY t.created_at_ms DESC, t.ticket_id LIMIT ?",
            (pairwise, max(1, min(int(limit), 500))),
        )
        if not rows:
            self.merchants.merchant_for_pairwise(pairwise)
        return [_ticket_dict(row) for row in rows]

    def update_ticket(self, ticket_id: str, state: str, *,
                      resolution: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ticket = self.get_ticket(ticket_id)
        if state not in AFTER_SALES_STATES:
            raise BusinessError(400, "invalid_ticket_state",
                                "state must be one of %s" % ", ".join(AFTER_SALES_STATES))
        if state not in TICKET_TRANSITIONS.get(ticket["state"], ()):
            raise BusinessError(409, "invalid_ticket_transition",
                                "ticket %r cannot move from %s to %s"
                                % (ticket_id, ticket["state"], state))
        order_update: Optional[Dict[str, Any]] = None
        if (state == "approved" and ticket["kind"] == "refund"
                and ticket["order_id"] and self.commerce is not None):
            try:
                order_update = self.commerce.transition_order(
                    ticket["order_id"], "refund_requested", actor="merchant",
                    detail={"ticket_id": ticket_id})
            except BusinessError as exc:
                raise BusinessError(409, "order_not_refundable",
                                    "the order cannot enter refund_requested: %s"
                                    % exc.detail) from None
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_after_sales SET state = ?, resolution_json = ?,"
                " updated_at_ms = ? WHERE ticket_id = ?",
                (state, _json(resolution or {}), ts, ticket_id),
            )
            self._audit(conn, ticket["merchant_id"], "after_sales", ticket_id,
                        state, {"order_id": ticket["order_id"]})
        updated = self.get_ticket(ticket_id)
        self._hook("after_sales." + state, updated,
                   {"order": order_update} if order_update else {})
        return updated

    def cancel_ticket(self, ticket_id: str, pairwise_connection_id: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        ticket = self.ticket_for_pairwise(ticket_id, pairwise)
        if ticket["state"] not in ("open", "approved"):
            raise BusinessError(409, "ticket_not_cancellable",
                                "ticket %r is %s" % (ticket_id, ticket["state"]))
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_after_sales SET state = 'cancelled', updated_at_ms = ?"
                " WHERE ticket_id = ?", (self.clock(), ticket_id))
            self._audit(conn, ticket["merchant_id"], "after_sales", ticket_id,
                        "cancelled", {"by": "customer"})
        return self.get_ticket(ticket_id)

    # ── refund completion and notifications ─────────────────────────────────

    def complete_refund(self, order_id: str, *,
                        detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """The ERP's ``refund.completed``: order refunded, tickets resolved."""
        if self.commerce is None:
            raise BusinessError(503, "commerce_unavailable",
                                "refund completion needs the commerce service")
        order = self.commerce.get_order(order_id)
        if order["state"] == "refunded":
            refunded = order
        elif order["state"] == "refund_requested":
            refunded = self.commerce.transition_order(
                order_id, "refunded", actor="erp", detail=detail or {})
        else:
            raise BusinessError(409, "order_not_refundable",
                                "order %r is %s" % (order_id, order["state"]))
        resolved: List[Dict[str, Any]] = []
        ts = self.clock()
        rows = self.db.query(
            "SELECT * FROM biz_after_sales WHERE order_id = ? AND kind = 'refund'"
            " AND state = 'approved'", (order_id,))
        for row in rows:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE biz_after_sales SET state = 'resolved', resolution_json = ?,"
                    " updated_at_ms = ? WHERE ticket_id = ?",
                    (_json({"refund_completed": True, "detail": detail or {}}),
                     ts, row["ticket_id"]),
                )
                self._audit(conn, row["merchant_id"], "after_sales",
                            row["ticket_id"], "resolved",
                            {"refund_completed": True})
            ticket = self.get_ticket(row["ticket_id"])
            resolved.append(ticket)
            self._hook("after_sales.resolved", ticket,
                       {"order": refunded, "refund_completed": True})
        merchant = self.merchants.get(order["merchant_id"])
        cards = [self.ticket_card(merchant, ticket) for ticket in resolved]
        return {"order": refunded, "tickets": resolved, "cards": cards}

    def ticket_card(self, merchant: Dict[str, Any],
                    ticket: Dict[str, Any]) -> Dict[str, Any]:
        actions = []
        if ticket["state"] in ("open", "approved"):
            actions.append(action("cancel_ticket", "Cancel request",
                                  "/api/v1/business/after-sales/cancel",
                                  requires_confirmation=True))
        actions.append(action("check_progress", "Check progress",
                              "/api/v1/business/after-sales/progress"))
        return build_card(
            "after_sales_ticket", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields={
                "ticket_id": ticket["ticket_id"],
                "order_id": ticket["order_id"],
                "kind": ticket["kind"],
                "state": ticket["state"],
                "reason": ticket["reason"],
                "resolution": ticket["resolution"],
                "created_at_ms": ticket["created_at_ms"],
                "updated_at_ms": ticket["updated_at_ms"],
            },
            actions=actions,
        )

    def _hook(self, event_type: str, ticket: Dict[str, Any],
              extra: Optional[Dict[str, Any]] = None) -> None:
        if self.on_after_sales_event is None:
            return
        try:
            self.on_after_sales_event(event_type, ticket, extra or {})
        except Exception:  # noqa: BLE001 - the ERP outbox retries on its own
            pass

    @staticmethod
    def _audit(conn: Any, merchant_id: str, subject_kind: str, subject_id: str,
               action_name: str, detail: Dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO biz_audit (ts_ms, merchant_id, subject_kind, subject_id,"
            " action, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
            (now_ms(), merchant_id, subject_kind, subject_id, action_name, _json(detail)),
        )


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path
    from business.cards import verify_card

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

    class StubCommerce:
        def __init__(self) -> None:
            self.orders = {"order_1": {"order_id": "order_1", "state": "fulfilled"},
                           "order_2": {"order_id": "order_2", "state": "pending_confirmation"}}
            self.calls: List[Any] = []

        def get_order(self, order_id: str) -> Dict[str, Any]:
            if order_id not in self.orders:
                raise BusinessError(404, "order_not_found", "no order")
            order = dict(self.orders[order_id])
            order["pairwise_connection_id"] = getattr(self, "pair", "")
            order["merchant_id"] = getattr(self, "merchant_id", "")
            return order

        def transition_order(self, order_id: str, state: str, **kwargs: Any) -> Dict[str, Any]:
            order = self.orders[order_id]
            if order["state"] not in ("confirmed", "processing", "fulfilled",
                                      "completed", "refund_requested"):
                raise BusinessError(409, "invalid_order_transition", "not refundable")
            order["state"] = state
            self.calls.append((order_id, state, kwargs))
            return order

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "aftersales.db")
        signer = BusinessSigner("88" * 32)
        consents = ConsentService(db)
        merchants = MerchantService(db, signer=signer, consents=consents)
        commerce = StubCommerce()
        hooks: List[str] = []
        service = ServiceManagement(
            db, signer=signer, merchants=merchants, consents=consents,
            commerce=commerce,
            on_after_sales_event=lambda name, ticket, extra: hooks.append(name),
        )
        shop = merchants.create(display_name="Repair Shop", industry="service",
                                apply_template=False)
        pair = "pw_" + "a" * 46
        other_pair = "pw_" + "b" * 46
        commerce.pair = pair
        commerce.merchant_id = shop["merchant_id"]
        consents.grant(shop["merchant_id"], pair)
        consents.grant(shop["merchant_id"], other_pair)

        ticket = service.create_ticket(pair, kind="refund", reason="Arrived broken",
                                       order_id="order_1",
                                       merchant_id=shop["merchant_id"])
        check("a_ticket_starts_open", ticket["state"] == "open")
        check("the_ticket_card_verifies",
              verify_card(service.ticket_card(shop, ticket), signer.public_key) is True)
        refuses("another_pair_cannot_open_for_the_order", "order_not_yours",
                lambda: service.create_ticket(other_pair, kind="refund", reason="x",
                                              order_id="order_1",
                                              merchant_id=shop["merchant_id"]))
        refuses("an_unknown_kind_is_refused", "invalid_after_sales_kind",
                lambda: service.create_ticket(pair, kind="exorcism", reason="x",
                                              merchant_id=shop["merchant_id"]))
        refuses("a_reason_is_required", "invalid_reason",
                lambda: service.create_ticket(pair, kind="repair", reason="",
                                              merchant_id=shop["merchant_id"]))

        approved = service.update_ticket(ticket["ticket_id"], "approved")
        check("approving_a_refund_moves_the_order",
              approved["state"] == "approved"
              and commerce.orders["order_1"]["state"] == "refund_requested")
        check("the_order_transition_was_recorded",
              commerce.calls[0][1] == "refund_requested")
        refuses("a_ticket_cannot_go_backwards", "invalid_ticket_transition",
                lambda: service.update_ticket(ticket["ticket_id"], "open"))

        pending = service.create_ticket(pair, kind="refund", reason="Second",
                                        order_id="order_2",
                                        merchant_id=shop["merchant_id"])
        refuses("an_unconfirmable_order_cannot_be_refunded", "order_not_refundable",
                lambda: service.update_ticket(pending["ticket_id"], "approved"))
        check("the_refused_approval_left_the_ticket_open",
              service.get_ticket(pending["ticket_id"])["state"] == "open")

        done = service.complete_refund("order_1", detail={"amount_minor": 100})
        check("the_order_is_refunded", done["order"]["state"] == "refunded")
        check("the_approved_ticket_is_resolved", done["tickets"][0]["state"] == "resolved")
        check("completion_produces_a_notification_card",
              len(done["cards"]) == 1
              and verify_card(done["cards"][0], signer.public_key) is True)
        check("the_resolution_hook_fired", "after_sales.resolved" in hooks)
        check("complete_refund_is_idempotent",
              service.complete_refund("order_1")["order"]["state"] == "refunded")

        cancel_me = service.create_ticket(pair, kind="dispute", reason="Wrong item",
                                          merchant_id=shop["merchant_id"])
        cancelled = service.cancel_ticket(cancel_me["ticket_id"], pair)
        check("a_customer_can_cancel_an_open_ticket", cancelled["state"] == "cancelled")
        refuses("another_pair_cannot_cancel_the_ticket", "ticket_not_yours",
                lambda: service.cancel_ticket(cancel_me["ticket_id"], other_pair))

        mine = service.my_tickets(pair)
        check("my_tickets_lists_the_connections_tickets", len(mine) == 3)
        refuses("a_consentless_pair_has_no_tickets", "connection_revoked",
                lambda: service.my_tickets("pw_" + "c" * 46))

        db.close()
    return checks
