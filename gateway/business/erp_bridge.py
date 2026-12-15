# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""``erp_bridge`` — the merchant's own systems, signed in both directions.

Outbound: a transactional outbox. Hooks from commerce, workflow and
after-sales enqueue a signed envelope; ``flush`` delivers due rows with
exponential backoff and a dead-letter terminus, so a merchant ERP that is
down never blocks a customer action and never silently loses an event.

Inbound: the ERP signs the raw body with its per-merchant HMAC key. The
signature is verified before the body is parsed, ``event_id`` is deduplicated
per merchant, and only then does the event touch orders or stock. A forged
signature is a refusal (401), not a crash.

The HMAC key is derived from the gateway's signing seed with the merchant id
folded in, so it is stable without being stored: the database keeps only the
key id (a digest prefix), and the secret itself is shown to the operator once
at configuration time. Notification cards produced here are ordinary signed
``popopx.business.card.v1`` objects and travel to the customer over the
existing E2EE chat channel.
"""

import hashlib
import hmac
import json
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.errors import BusinessError
from business.signing import BusinessSigner
from commerce.ed25519 import canonical_json

__all__ = [
    "INBOUND_EVENTS",
    "OUTBOUND_EVENTS",
    "ErpBridge",
    "self_test",
]

OUTBOUND_EVENTS = (
    "order.created",
    "order.confirmed",
    "order.fulfilled",
    "order.cancelled",
    "booking.confirmed",
    "booking.rescheduled",
    "booking.cancelled",
    "after_sales.opened",
    "after_sales.resolved",
)
INBOUND_EVENTS = (
    "stock.changed",
    "shipment.updated",
    "service.fulfilled",
    "refund.completed",
)

_MAX_BACKOFF_MS = 3_600_000
_DELIVERY_ID = "whd_"


def _row_dict(row: Any) -> Dict[str, Any]:
    return {
        "delivery_id": row["delivery_id"],
        "merchant_id": row["merchant_id"],
        "direction": row["direction"],
        "event_type": row["event_type"],
        "event_id": row["event_id"],
        "status": row["status"],
        "attempts": int(row["attempts"]),
        "next_attempt_ms": (int(row["next_attempt_ms"])
                            if row["next_attempt_ms"] is not None else None),
        "last_error": row["last_error"],
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


class ErpBridge:
    def __init__(self, db: Database, *, signer: BusinessSigner, merchants: Any,
                 commerce: Any = None, service_management: Any = None,
                 sender: Optional[Callable[..., Any]] = None,
                 clock: Callable[[], int] = now_ms,
                 max_attempts: int = 6,
                 base_backoff_ms: int = 5_000) -> None:
        self.db = db
        self.signer = signer
        self.merchants = merchants
        self.commerce = commerce
        self.service_management = service_management
        self.sender = sender
        self.clock = clock
        self.max_attempts = max(1, int(max_attempts))
        self.base_backoff_ms = max(1, int(base_backoff_ms))

    # ── configuration ───────────────────────────────────────────────────────

    def secret(self, merchant_id: str) -> bytes:
        merchant = self.merchants.get(merchant_id)
        return hmac.new(self.signer.hmac_key(purpose="erp"),
                        merchant["merchant_id"].encode("utf-8"),
                        hashlib.sha256).digest()

    def key_id(self, merchant_id: str) -> str:
        return hashlib.sha256(self.secret(merchant_id)).hexdigest()[:16]

    def configure(self, merchant_id: str, *, webhook_url: str,
                  enabled: bool = True) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        url = str(webhook_url or "").strip()
        if not url.startswith(("https://", "http://")):
            raise BusinessError(400, "invalid_erp_webhook_url",
                                "the ERP webhook URL must be http(s)")
        key = self.key_id(merchant["merchant_id"])
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_merchants SET erp_webhook_url = ?, erp_key_id = ?,"
                " erp_enabled = ?, updated_at_ms = ? WHERE merchant_id = ?",
                (url, key, 1 if enabled else 0, self.clock(),
                 merchant["merchant_id"]),
            )
        return {
            "merchant_id": merchant["merchant_id"],
            "erp_enabled": bool(enabled),
            "erp_webhook_url": url,
            "erp_key_id": key,
            "erp_secret": self.secret(merchant["merchant_id"]).hex(),
        }

    # ── outbound: hook entry points ─────────────────────────────────────────

    def on_order_event(self, event_type: str, order: Dict[str, Any],
                       extra: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        if event_type not in OUTBOUND_EVENTS:
            return None
        payload = {
            "event_id": "",
            "event_type": event_type,
            "order_id": order["order_id"],
            "state": order["state"],
            "pairwise_connection_id": order["pairwise_connection_id"],
            "items": order["items"],
            "total_minor": order["total_minor"],
            "currency": order["currency"],
            "external_order_id": order.get("external_order_id", ""),
            "created_at_ms": order["created_at_ms"],
            "updated_at_ms": order["updated_at_ms"],
            "detail": extra or {},
        }
        return self._enqueue(order["merchant_id"], event_type, payload)

    def on_booking_event(self, event_type: str,
                         workflow: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if event_type not in OUTBOUND_EVENTS:
            return None
        payload = {
            "event_id": "",
            "event_type": event_type,
            "workflow_id": workflow["workflow_id"],
            "kind": workflow["kind"],
            "state": workflow["state"],
            "pairwise_connection_id": workflow["pairwise_connection_id"],
            "subject_id": workflow["subject_id"],
            "detail": workflow["detail"],
            "receipt_signature": workflow.get("receipt_signature", ""),
            "created_at_ms": workflow["created_at_ms"],
            "updated_at_ms": workflow["updated_at_ms"],
        }
        return self._enqueue(workflow["merchant_id"], event_type, payload)

    def on_after_sales_event(self, event_type: str, ticket: Dict[str, Any],
                             extra: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        if event_type not in OUTBOUND_EVENTS:
            return None
        payload = {
            "event_id": "",
            "event_type": event_type,
            "ticket_id": ticket["ticket_id"],
            "order_id": ticket["order_id"],
            "kind": ticket["kind"],
            "state": ticket["state"],
            "pairwise_connection_id": ticket["pairwise_connection_id"],
            "reason": ticket["reason"],
            "resolution": ticket["resolution"],
            "created_at_ms": ticket["created_at_ms"],
            "updated_at_ms": ticket["updated_at_ms"],
            "detail": extra or {},
        }
        return self._enqueue(ticket["merchant_id"], event_type, payload)

    def _enqueue(self, merchant_id: str, event_type: str,
                 payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        merchant = self.merchants.get(merchant_id)
        if not merchant["erp_enabled"] or not merchant["erp_webhook_url"]:
            return None
        event_id = "evt_%s" % secrets.token_hex(10)
        payload = dict(payload)
        payload["event_id"] = event_id
        payload["merchant_id"] = merchant["merchant_id"]
        delivery_id = _DELIVERY_ID + secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_webhook_deliveries (delivery_id, merchant_id,"
                " direction, event_type, event_id, payload_json, signature,"
                " status, attempts, next_attempt_ms, last_error, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, 'outbound', ?, ?, ?, '',"
                " 'pending', 0, ?, '', ?, ?)",
                (delivery_id, merchant["merchant_id"], event_type, event_id,
                 json.dumps(payload, ensure_ascii=False), ts, ts, ts),
            )
        return self.get_delivery(delivery_id)

    # ── outbound: delivery ──────────────────────────────────────────────────

    def get_delivery(self, delivery_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_webhook_deliveries WHERE delivery_id = ?",
            (delivery_id,))
        if row is None:
            raise BusinessError(404, "delivery_not_found",
                                "no delivery %r" % delivery_id)
        return _row_dict(row)

    def list_deliveries(self, *, merchant_id: Optional[str] = None,
                        direction: Optional[str] = None,
                        status: Optional[str] = None,
                        limit: int = 100) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if merchant_id:
            clauses.append("merchant_id = ?")
            params.append(merchant_id)
        if direction:
            clauses.append("direction = ?")
            params.append(direction)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_webhook_deliveries%s"
            " ORDER BY created_at_ms DESC, delivery_id LIMIT ?" % where,
            tuple(params),
        )
        return [_row_dict(row) for row in rows]

    def _send(self, url: str, body: bytes, headers: Dict[str, str]) -> Any:
        if self.sender is not None:
            return self.sender(url, body, headers)
        import httpx

        response = httpx.post(url, content=body, headers=headers, timeout=10.0)
        return response.status_code, response.text

    def flush(self, merchant_id: Optional[str] = None, *,
              limit: int = 50) -> Dict[str, Any]:
        now = self.clock()
        clauses = ["direction = 'outbound'",
                   "status IN ('pending', 'failed')",
                   "(next_attempt_ms IS NULL OR next_attempt_ms <= ?)"]
        params: List[Any] = [now]
        if merchant_id:
            clauses.append("merchant_id = ?")
            params.append(merchant_id)
        params.append(max(1, min(int(limit), 200)))
        rows = self.db.query(
            "SELECT * FROM biz_webhook_deliveries WHERE %s"
            " ORDER BY created_at_ms, delivery_id LIMIT ?" % " AND ".join(clauses),
            tuple(params),
        )
        delivered = 0
        retried = 0
        dead = 0
        for row in rows:
            merchant = self.merchants.get(row["merchant_id"])
            attempts = int(row["attempts"]) + 1
            if not merchant["erp_enabled"] or not merchant["erp_webhook_url"]:
                self._finish(row["delivery_id"], "dead_letter", attempts,
                             "erp disabled", None)
                dead += 1
                continue
            payload = json.loads(row["payload_json"] or "{}")
            body = canonical_json(payload)
            signature = "sha256=" + hmac.new(
                self.secret(row["merchant_id"]), body, hashlib.sha256).hexdigest()
            headers = {
                "Content-Type": "application/json",
                "X-Popopx-Event-Id": row["event_id"],
                "X-Popopx-Event-Type": row["event_type"],
                "X-Popopx-Key-Id": merchant["erp_key_id"],
                "X-Popopx-Signature": signature,
            }
            error = ""
            try:
                result = self._send(merchant["erp_webhook_url"], body, headers)
                status_code = int(result[0])
                text = str(result[1])[:500] if len(result) > 1 else ""
            except Exception as exc:  # noqa: BLE001 - a down ERP is a retry, not a crash
                status_code = 0
                text = "%s: %s" % (type(exc).__name__, exc)
            if 200 <= status_code < 300:
                self._finish(row["delivery_id"], "delivered", attempts, "", None)
                delivered += 1
                continue
            error = ("HTTP %d %s" % (status_code, text)).strip()
            if attempts >= self.max_attempts:
                self._finish(row["delivery_id"], "dead_letter", attempts, error, None)
                dead += 1
            else:
                delay = min(self.base_backoff_ms * (2 ** (attempts - 1)),
                            _MAX_BACKOFF_MS)
                self._finish(row["delivery_id"], "failed", attempts, error,
                             now + delay)
                retried += 1
        return {"delivered": delivered, "retried": retried, "dead_letter": dead}

    def _finish(self, delivery_id: str, status: str, attempts: int,
                error: str, next_attempt_ms: Optional[int]) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_webhook_deliveries SET status = ?, attempts = ?,"
                " last_error = ?, next_attempt_ms = ?, updated_at_ms = ?"
                " WHERE delivery_id = ?",
                (status, attempts, error, next_attempt_ms, self.clock(),
                 delivery_id),
            )

    # ── inbound ─────────────────────────────────────────────────────────────

    def _find_order(self, merchant_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self.commerce is None:
            raise BusinessError(503, "commerce_unavailable",
                                "ERP inbound events need the commerce service")
        order_id = str(payload.get("order_id") or "").strip()
        if order_id:
            return self.commerce.get_order(order_id)
        external = str(payload.get("external_order_id") or "").strip()
        if not external:
            raise BusinessError(400, "missing_order_reference",
                                "payload needs order_id or external_order_id")
        row = self.db.query_one(
            "SELECT order_id FROM biz_orders WHERE merchant_id = ?"
            " AND external_order_id = ?", (merchant_id, external))
        if row is None:
            raise BusinessError(404, "order_not_found",
                                "no order for external_order_id %r" % external)
        return self.commerce.get_order(row["order_id"])

    def handle_inbound(self, merchant_id: str, body: Any, signature: str) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        if not merchant["erp_enabled"]:
            raise BusinessError(409, "erp_disabled", "the ERP bridge is disabled")
        if isinstance(body, bytes):
            raw = body
        elif isinstance(body, str):
            raw = body.encode("utf-8")
        elif isinstance(body, dict):
            raw = canonical_json(body)
        else:
            raise BusinessError(400, "invalid_erp_payload",
                                "the ERP body must be JSON bytes or an object")
        provided = str(signature or "").strip()
        if provided.lower().startswith("sha256="):
            provided = provided[7:]
        expected = hmac.new(self.secret(merchant["merchant_id"]), raw,
                            hashlib.sha256).hexdigest()
        if not provided or not hmac.compare_digest(provided, expected):
            raise BusinessError(401, "erp_signature_invalid",
                                "the ERP signature does not match")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BusinessError(400, "invalid_erp_payload",
                                "the ERP body is not valid JSON") from None
        if not isinstance(payload, dict):
            raise BusinessError(400, "invalid_erp_payload",
                                "the ERP body must be a JSON object")
        event_id = str(payload.get("event_id") or "").strip()
        event_type = str(payload.get("event_type") or "").strip()
        if not event_id or len(event_id) > 128:
            raise BusinessError(400, "invalid_erp_event_id",
                                "event_id must be 1-128 characters")
        if event_type not in INBOUND_EVENTS:
            raise BusinessError(400, "invalid_erp_event",
                                "event_type must be one of %s"
                                % ", ".join(INBOUND_EVENTS))
        existing = self.db.query_one(
            "SELECT * FROM biz_webhook_deliveries WHERE merchant_id = ?"
            " AND direction = 'inbound' AND event_id = ?",
            (merchant["merchant_id"], event_id))
        if existing is not None:
            return {
                "ok": existing["status"] == "received",
                "duplicate": True,
                "event_type": event_type,
                "delivery": _row_dict(existing),
                "applied": {},
                "cards": [],
            }
        delivery_id = _DELIVERY_ID + secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_webhook_deliveries (delivery_id, merchant_id,"
                " direction, event_type, event_id, payload_json, signature,"
                " status, attempts, next_attempt_ms, last_error, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, 'inbound', ?, ?, ?, ?,"
                " 'delivering', 1, NULL, '', ?, ?)",
                (delivery_id, merchant["merchant_id"], event_type, event_id,
                 raw.decode("utf-8"), str(signature or ""), ts, ts),
            )
        try:
            applied, cards = self._apply_inbound(merchant, event_type, payload)
        except BusinessError as exc:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE biz_webhook_deliveries SET status = 'rejected',"
                    " last_error = ?, updated_at_ms = ? WHERE delivery_id = ?",
                    ("%s: %s" % (exc.code, exc.detail), self.clock(),
                     delivery_id),
                )
            raise
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_webhook_deliveries SET status = 'received',"
                " updated_at_ms = ? WHERE delivery_id = ?",
                (self.clock(), delivery_id),
            )
        return {
            "ok": True,
            "duplicate": False,
            "event_type": event_type,
            "delivery": self.get_delivery(delivery_id),
            "applied": applied,
            "cards": cards,
        }

    def _apply_inbound(self, merchant: Dict[str, Any], event_type: str,
                       payload: Dict[str, Any]) -> Any:
        if event_type == "stock.changed":
            return self._apply_stock(merchant, payload), []
        if event_type in ("shipment.updated", "service.fulfilled"):
            order = self._find_order(merchant["merchant_id"], payload)
            if order["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(403, "order_merchant_mismatch",
                                    "the order belongs to another merchant")
            detail = {key: value for key, value in payload.items()
                      if key not in ("event_id", "event_type")}
            if order["state"] in ("confirmed", "processing"):
                order = self.commerce.transition_order(
                    order["order_id"], "fulfilled", actor="erp", detail=detail)
            elif order["state"] not in ("fulfilled", "completed"):
                raise BusinessError(409, "order_not_fulfillable",
                                    "order %r is %s"
                                    % (order["order_id"], order["state"]))
            return {"order_id": order["order_id"], "state": order["state"]}, [
                self.commerce.order_card(order)]
        if event_type == "refund.completed":
            if self.service_management is None:
                raise BusinessError(503, "service_management_unavailable",
                                    "refund completion needs after-sales")
            order = self._find_order(merchant["merchant_id"], payload)
            if order["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(403, "order_merchant_mismatch",
                                    "the order belongs to another merchant")
            detail = {key: value for key, value in payload.items()
                      if key not in ("event_id", "event_type")}
            done = self.service_management.complete_refund(
                order["order_id"], detail=detail)
            return {"order_id": order["order_id"],
                    "state": done["order"]["state"],
                    "tickets": len(done["tickets"])}, done["cards"]
        raise BusinessError(400, "invalid_erp_event",
                            "unhandled event %r" % event_type)

    def _apply_stock(self, merchant: Dict[str, Any],
                     payload: Dict[str, Any]) -> Dict[str, Any]:
        external = str(payload.get("external_item_id") or "").strip()
        item_id = str(payload.get("item_id") or "").strip()
        if not external and not item_id:
            raise BusinessError(400, "missing_item_reference",
                                "stock.changed needs external_item_id or item_id")
        if item_id:
            row = self.db.query_one(
                "SELECT * FROM biz_catalog_items WHERE item_id = ?"
                " AND merchant_id = ?", (item_id, merchant["merchant_id"]))
        else:
            row = self.db.query_one(
                "SELECT * FROM biz_catalog_items WHERE merchant_id = ?"
                " AND external_item_id = ?", (merchant["merchant_id"], external))
        if row is None:
            raise BusinessError(404, "catalog_item_not_found",
                                "no catalog item for %r"
                                % (item_id or external))
        inventory = payload.get("inventory")
        if not isinstance(inventory, int) or isinstance(inventory, bool) or inventory < 0:
            raise BusinessError(400, "invalid_inventory",
                                "inventory must be a non-negative integer")
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_catalog_items SET inventory = ?, updated_at_ms = ?"
                " WHERE item_id = ?",
                (inventory, self.clock(), row["item_id"]),
            )
        return {"item_id": row["item_id"], "external_item_id": row["external_item_id"],
                "inventory": inventory}


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database
    from business.commerce import CommerceService
    from business.consents import ConsentService
    from business.merchants import MerchantService
    from business.service_management import ServiceManagement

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

    class Clock:
        def __init__(self) -> None:
            self.now = 1_800_000_000_000

        def __call__(self) -> int:
            return self.now

        def advance(self, ms: int) -> None:
            self.now += ms

    class Sender:
        def __init__(self) -> None:
            self.calls: List[Any] = []
            self.status = 200

        def __call__(self, url: str, body: bytes, headers: Dict[str, str]) -> Any:
            self.calls.append({"url": url, "body": body, "headers": headers})
            return self.status, "ok"

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "erp.db")
        signer = BusinessSigner("77" * 32)
        clock = Clock()
        sender = Sender()
        consents = ConsentService(db, session_revoker=lambda pairwise: 0,
                                  clock=clock)
        merchants = MerchantService(db, signer=signer, consents=consents,
                                    clock=clock)
        commerce = CommerceService(db, signer=signer, merchants=merchants,
                                   consents=consents, clock=clock)
        sm = ServiceManagement(db, signer=signer, merchants=merchants,
                               consents=consents, commerce=commerce, clock=clock)
        erp = ErpBridge(db, signer=signer, merchants=merchants,
                        commerce=commerce, service_management=sm,
                        sender=sender, clock=clock)
        commerce.on_order_event = erp.on_order_event
        sm.on_after_sales_event = erp.on_after_sales_event

        shop = merchants.create(display_name="ERP Shop", industry="ecommerce",
                                apply_template=False)
        pair = "pw_" + "d" * 46
        consents.grant(shop["merchant_id"], pair)
        item = commerce.create_item(shop["merchant_id"], {
            "external_item_id": "erp-mug", "title": "Mug",
            "fulfillment_type": "physical_goods", "price_minor": 3000,
            "currency": "CNY", "inventory": 4})
        check("no_erp_configured_means_no_outbox_rows",
              erp.on_order_event("order.created", {
                  "order_id": "x", "merchant_id": shop["merchant_id"],
                  "state": "draft", "pairwise_connection_id": pair,
                  "items": [], "total_minor": 0, "currency": "CNY",
                  "created_at_ms": 1, "updated_at_ms": 1}) is None)

        configured = erp.configure(shop["merchant_id"],
                                   webhook_url="https://erp.example/hook")
        check("configure_returns_the_derived_secret_once",
              len(configured["erp_secret"]) == 64
              and configured["erp_key_id"] == erp.key_id(shop["merchant_id"]))
        check("the_secret_is_stable_across_instances",
              ErpBridge(db, signer=signer,
                        merchants=merchants).secret(shop["merchant_id"]).hex()
              == configured["erp_secret"])
        refuses("a_non_http_webhook_is_refused", "invalid_erp_webhook_url",
                lambda: erp.configure(shop["merchant_id"],
                                      webhook_url="ftp://erp.example/hook"))

        cart = commerce.put_cart(pair, [{"item_id": item["item_id"],
                                         "quantity": 1}])
        order = commerce.place_order(pair, cart_id=cart["cart_id"])
        check("placing_an_order_enqueues_exactly_one_outbound",
              len(erp.list_deliveries(direction="outbound")) == 1)
        check("the_envelope_is_pending_with_zero_attempts",
              erp.list_deliveries(direction="outbound")[0]["status"] == "pending")

        result = erp.flush()
        check("a_2xx_delivers_the_envelope", result["delivered"] == 1)
        delivery = erp.list_deliveries(direction="outbound")[0]
        check("delivery_is_recorded_as_delivered",
              delivery["status"] == "delivered" and delivery["attempts"] == 1)
        check("the_sender_received_the_webhook_url",
              sender.calls[0]["url"] == "https://erp.example/hook")
        sent = json.loads(sender.calls[0]["body"])
        expected_sig = "sha256=" + hmac.new(
            bytes.fromhex(configured["erp_secret"]), sender.calls[0]["body"],
            hashlib.sha256).hexdigest()
        check("the_outbound_body_is_hmac_signed",
              sender.calls[0]["headers"]["X-Popopx-Signature"] == expected_sig)
        check("the_envelope_names_the_event_and_order",
              sent["event_type"] == "order.created"
              and sent["order_id"] == order["order_id"])

        commerce.confirm_order(order["order_id"], pair)
        sender.status = 500
        result = erp.flush()
        check("a_5xx_is_retried_not_delivered", result["retried"] == 1)
        confirmed = [d for d in erp.list_deliveries(direction="outbound")
                     if d["event_type"] == "order.confirmed"][0]
        check("a_failed_attempt_records_the_error",
              confirmed["status"] == "failed" and "HTTP 500" in confirmed["last_error"])
        check("backoff_pushes_the_next_attempt_into_the_future",
              confirmed["next_attempt_ms"] == clock.now + erp.base_backoff_ms)
        check("an_unexpired_retry_is_not_selected",
              erp.flush()["delivered"] == 0 and erp.flush()["retried"] == 0)
        clock.advance(erp.base_backoff_ms)
        sender.status = 200
        check("an_expired_retry_succeeds", erp.flush()["delivered"] == 1)

        external = commerce.set_external_order(order["order_id"], "SO-1001")
        check("the_external_reference_is_stored",
              external["external_order_id"] == "SO-1001" and external["erp_synced"])
        body = canonical_json({"event_id": "ship-1", "event_type": "shipment.updated",
                               "external_order_id": "SO-1001",
                               "tracking": "SF123"})
        inbound = erp.handle_inbound(
            shop["merchant_id"], body,
            "sha256=" + hmac.new(bytes.fromhex(configured["erp_secret"]), body,
                                 hashlib.sha256).hexdigest())
        check("a_signed_shipment_event_fulfils_the_order",
              inbound["applied"]["state"] == "fulfilled")
        check("fulfilment_notification_is_a_signed_card",
              inbound["cards"] and inbound["cards"][0]["card_type"] == "order_summary")
        again = erp.handle_inbound(
            shop["merchant_id"], body,
            hmac.new(bytes.fromhex(configured["erp_secret"]), body,
                     hashlib.sha256).hexdigest())
        check("a_duplicate_event_id_is_not_reapplied",
              again["duplicate"] is True and again["cards"] == [])
        refuses("a_forged_inbound_signature_is_401", "erp_signature_invalid",
                lambda: erp.handle_inbound(shop["merchant_id"], body, "sha256=" + "0" * 64))

        stock_body = canonical_json({"event_id": "stock-1",
                                     "event_type": "stock.changed",
                                     "external_item_id": "erp-mug",
                                     "inventory": 9})
        stock = erp.handle_inbound(
            shop["merchant_id"], stock_body,
            hmac.new(bytes.fromhex(configured["erp_secret"]), stock_body,
                     hashlib.sha256).hexdigest())
        check("a_signed_stock_change_updates_the_item",
              stock["applied"]["inventory"] == 9
              and commerce.get_item(item["item_id"])["inventory"] == 9)
        refuses("an_unknown_event_type_is_400", "invalid_erp_event",
                lambda: erp.handle_inbound(
                    shop["merchant_id"],
                    canonical_json({"event_id": "e1", "event_type": "order.deleted"}),
                    hmac.new(bytes.fromhex(configured["erp_secret"]),
                             canonical_json({"event_id": "e1",
                                             "event_type": "order.deleted"}),
                             hashlib.sha256).hexdigest()))

        ticket = sm.create_ticket(pair, kind="refund", reason="damaged",
                                  order_id=order["order_id"])
        sm.update_ticket(ticket["ticket_id"], "approved")
        check("approving_a_refund_moves_the_order",
              commerce.get_order(order["order_id"])["state"] == "refund_requested")
        refund_body = canonical_json({"event_id": "refund-1",
                                      "event_type": "refund.completed",
                                      "external_order_id": "SO-1001"})
        refund = erp.handle_inbound(
            shop["merchant_id"], refund_body,
            hmac.new(bytes.fromhex(configured["erp_secret"]), refund_body,
                     hashlib.sha256).hexdigest())
        check("a_signed_refund_completion_closes_the_ticket",
              refund["applied"]["state"] == "refunded"
              and sm.get_ticket(ticket["ticket_id"])["state"] == "resolved")
        check("the_refund_notification_is_a_card",
              refund["cards"] and refund["cards"][0]["card_type"] == "after_sales_ticket")

        second_cart = commerce.put_cart(pair, [{"item_id": item["item_id"],
                                                "quantity": 1}])
        second = commerce.place_order(pair, cart_id=second_cart["cart_id"])
        erp.max_attempts = 2
        sender.status = 503
        clock.advance(10_000)
        commerce.transition_order(second["order_id"], "cancelled")
        check("the_cancel_hook_enqueued", [d for d in erp.list_deliveries(
            direction="outbound") if d["event_type"] == "order.cancelled"])
        erp.flush()
        clock.advance(erp.base_backoff_ms * 2)
        erp.flush()
        cancelled = [d for d in erp.list_deliveries(direction="outbound")
                     if d["event_type"] == "order.cancelled"][0]
        check("exhausted_retries_become_dead_letters",
              cancelled["status"] == "dead_letter" and cancelled["attempts"] == 2)
        return checks
