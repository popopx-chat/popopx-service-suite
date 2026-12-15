# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Commerce adapter: SKU registry, product cards, and an order state machine.

The order flow is deliberately two consent layers rather than one:

1. **The follower's ``pxaa1.`` receipt.** Creating an order mints an
   ``order.confirm`` approval through :class:`presets.action_approval.ActionApprovalGate`;
   the order is stored with ``approval_state='pending'`` and cannot reach
   ``paid`` until the receipt is presented. The receipt is bound to *this*
   order's task id (``expect_task_id``), so a valid receipt for another order is
   refused before anything is popped.
2. **The payment callback.** After confirmation the order is still
   ``pending_payment``; only a reconciled payment — the payment adapter's
   settlement hook or a signed Shopify/WooCommerce webhook — moves it to
   ``paid``. Fulfilment and refund follow the same one-way machine:

       pending_payment → paid → fulfilled → refunded
                 ↘ cancelled

Shopify and WooCommerce sign the exact body but carry no timestamp. Their
webhooks are therefore deduplicated by delivery id in ``commerce_events``, and
because every transition is one-way a replayed body cannot move an order twice.
No customer fields are read: the parser looks at the order reference and the
topic/status only, so a body full of names, addresses and phone numbers leaves
no trace.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from typing import Any, Callable, Dict, List, Mapping, Optional

from app.connectors import new_id
from app.crypto_service import build_action, build_card
from connectors import (
    AdapterError,
    clean_text,
    headers_lower,
    parse_json_object,
    require_id,
    verify_base64_body,
)
from presets.action_approval import ActionApprovalGate, ApprovalError

STOCK_STATUSES = ("in_stock", "preorder", "out_of_stock", "discontinued")
ORDER_STATUSES = ("pending_payment", "paid", "fulfilled", "refunded", "cancelled")
PURCHASABLE_STOCK = ("in_stock", "preorder")
MAX_PRICE_CENTS = 100_000_000
MAX_QUANTITY = 99
MAX_NAME_CHARS = 120
MAX_EXTERNAL_REF_CHARS = 64

SHOPIFY_TOPICS = {
    "orders/paid": "paid",
    "orders/fulfilled": "fulfilled",
    "orders/cancelled": "cancelled",
    "orders/canceled": "cancelled",
    "refunds/create": "refunded",
}
WOO_STATUSES = {
    "processing": "paid",
    "completed": "fulfilled",
    "cancelled": "cancelled",
    "refunded": "refunded",
}

#: Which source statuses may move an order into each target. One-way by design:
#: a duplicate or out-of-order webhook cannot walk an order backwards.
TRANSITIONS = {
    "paid": ("pending_payment",),
    "fulfilled": ("paid",),
    "refunded": ("paid", "fulfilled"),
    "cancelled": ("pending_payment",),
}


def _now(now_ms_value: Optional[int] = None) -> int:
    return int(now_ms_value) if now_ms_value is not None else int(time.time() * 1000)


def _amount_text(amount_cents: int, currency: str) -> str:
    return "%d.%02d %s" % (amount_cents // 100, amount_cents % 100, currency)


def _sku_dict(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "sku_id": row["sku_id"],
        "name": row["name"],
        "price_cents": int(row["price_cents"]),
        "price": _amount_text(int(row["price_cents"]), str(row["currency"])),
        "currency": row["currency"],
        "stock_status": row["stock_status"],
        "active": bool(row["active"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


def _order_dict(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "order_id": row["order_id"],
        "sku_id": row["sku_id"],
        "quantity": int(row["quantity"]),
        "amount_cents": int(row["amount_cents"]),
        "amount": _amount_text(int(row["amount_cents"]), str(row["currency"])),
        "currency": row["currency"],
        "status": row["status"],
        "approval_state": row["approval_state"],
        "approval_task_id": row["approval_task_id"],
        "payment_session_id": row["payment_session_id"],
        "external_ref": row["external_ref"],
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


def _external_ref(value: Any) -> str:
    text = clean_text(value, MAX_EXTERNAL_REF_CHARS)
    if text and not all(ch.isalnum() or ch in "._:#-" for ch in text):
        raise AdapterError("external_ref_invalid", "external_ref must be an opaque identifier")
    return text


class CommerceAdapter:
    """SKUs and orders for one service account, with signed provider sync."""

    def __init__(
        self,
        db: Any,
        gate: ActionApprovalGate,
        *,
        service_id: str = "",
        webhook_secret: str = "",
        secret_provider: Optional[Callable[[], str]] = None,
        now_fn: Optional[Callable[[], int]] = None,
    ) -> None:
        self.db = db
        self.gate = gate
        self.service_id = clean_text(service_id, 64)
        self._webhook_secret_static = str(webhook_secret or "")
        self._secret_provider = secret_provider
        self.now_fn = now_fn or (lambda: int(time.time() * 1000))

    @property
    def webhook_secret(self) -> str:
        """The effective provider secret: vault-backed when wired, otherwise the
        mount-time value. An unreadable vault row yields "", failing closed."""
        if self._secret_provider is not None:
            return str(self._secret_provider() or "")
        return self._webhook_secret_static

    # ── SKUs ────────────────────────────────────────────────────────────────
    def upsert_sku(self, raw: Mapping[str, Any], *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        if not isinstance(raw, Mapping):
            raise AdapterError("sku_invalid", "pass one SKU object")
        sku_id = require_id(raw.get("sku_id"), "sku_id", code="sku_id_invalid")
        name = clean_text(raw.get("name"), MAX_NAME_CHARS)
        if not name:
            raise AdapterError("sku_name_invalid", "a SKU needs a display name")
        try:
            price = int(raw.get("price_cents"))
        except (TypeError, ValueError):
            raise AdapterError("sku_price_invalid", "price_cents must be an integer") from None
        if isinstance(raw.get("price_cents"), bool) or price < 0 or price > MAX_PRICE_CENTS:
            raise AdapterError("sku_price_invalid", "price_cents must be 0..%d" % MAX_PRICE_CENTS)
        currency = clean_text(raw.get("currency"), 8).upper() or "CNY"
        if len(currency) != 3 or not currency.isalpha():
            raise AdapterError("sku_currency_invalid", "currency must be a three-letter ISO code")
        stock = clean_text(raw.get("stock_status"), 20).lower() or "in_stock"
        if stock not in STOCK_STATUSES:
            raise AdapterError("sku_stock_invalid", "stock_status must be one of %s" % (STOCK_STATUSES,))
        active_value = raw.get("active", True)
        if not isinstance(active_value, bool):
            raise AdapterError("sku_active_invalid", "active must be a boolean")
        now = _now(now_ms_value or self.now_fn())
        self.db.execute(
            "INSERT INTO commerce_skus (sku_id, name, price_cents, currency, stock_status, active, updated_at_ms)"
            " VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(sku_id) DO UPDATE SET name = excluded.name, price_cents = excluded.price_cents,"
            " currency = excluded.currency, stock_status = excluded.stock_status,"
            " active = excluded.active, updated_at_ms = excluded.updated_at_ms",
            (sku_id, name, price, currency, stock, 1 if active_value else 0, now),
        )
        return self.sku(sku_id)

    def sku(self, sku_id: Any) -> Dict[str, Any]:
        key = require_id(sku_id, "sku_id", code="sku_id_invalid")
        row = self.db.query_one("SELECT * FROM commerce_skus WHERE sku_id = ?", (key,))
        if row is None:
            raise AdapterError("sku_unknown", "no SKU %r" % key, http_status=404)
        return _sku_dict(row)

    def list_skus(self, limit: Any = 100, *, include_inactive: bool = False) -> List[Dict[str, Any]]:
        limit_value = max(1, min(int(limit or 100), 500))
        if include_inactive:
            rows = self.db.query("SELECT * FROM commerce_skus ORDER BY updated_at_ms DESC LIMIT ?", (limit_value,))
        else:
            rows = self.db.query(
                "SELECT * FROM commerce_skus WHERE active = 1 ORDER BY updated_at_ms DESC LIMIT ?", (limit_value,)
            )
        return [_sku_dict(row) for row in rows]

    def sku_card(self, sku_id: Any, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        sku = self.sku(sku_id)
        now = _now(now_ms_value or self.now_fn())
        stock_label = {
            "in_stock": "现货", "preorder": "预售", "out_of_stock": "缺货", "discontinued": "已下架",
        }[sku["stock_status"]]
        action = None
        if sku["active"] and sku["stock_status"] in PURCHASABLE_STOCK:
            action = build_action(
                action_id="sku_order",
                title="下单",
                kind="callback",
                payload="commerce.order:%s" % sku["sku_id"],
                style="primary",
            )
        return build_card(
            "sku_" + sku["sku_id"],
            sku["name"],
            style="standard",
            body="价格与库存来自商家商品目录；下单后需要你确认，且必须完成支付才会进入履约。",
            fields=[
                {"k": "商品编号", "v": sku["sku_id"], "mono": True},
                {"k": "价格", "v": sku["price"]},
                {"k": "库存", "v": stock_label},
            ],
            actions=[action] if action is not None else None,
            updated_at_ms=now,
        )

    # ── orders ──────────────────────────────────────────────────────────────
    def create_order(
        self,
        *,
        sku_id: Any,
        quantity: Any = 1,
        contact_id: Optional[int] = None,
        external_ref: Any = "",
        now_ms_value: Optional[int] = None,
        service_id: str = "",
    ) -> Dict[str, Any]:
        sku = self.sku(sku_id)
        if not sku["active"]:
            raise AdapterError("sku_inactive", "this SKU is not on sale", http_status=409)
        if sku["stock_status"] not in PURCHASABLE_STOCK:
            raise AdapterError("sku_unavailable", "stock status is %r" % sku["stock_status"], http_status=409)
        if isinstance(quantity, bool):
            raise AdapterError("quantity_invalid", "quantity must be an integer")
        try:
            count = int(quantity)
        except (TypeError, ValueError):
            raise AdapterError("quantity_invalid", "quantity must be an integer") from None
        if count < 1 or count > MAX_QUANTITY:
            raise AdapterError("quantity_invalid", "quantity must be 1..%d" % MAX_QUANTITY)
        amount = int(sku["price_cents"]) * count
        if amount > MAX_PRICE_CENTS:
            raise AdapterError("order_total_invalid", "order total exceeds the connector limit")
        ref = _external_ref(external_ref)
        owner = clean_text(service_id, 64) or self.service_id
        if not owner:
            raise AdapterError("service_id_invalid", "an order needs the service account that owns it", http_status=500)
        now = _now(now_ms_value or self.now_fn())
        order_id = new_id("ord")
        self.db.execute(
            "INSERT INTO commerce_orders"
            " (order_id, sku_id, quantity, amount_cents, currency, status, external_ref,"
            "  payment_session_id, approval_task_id, approval_state, contact_id, created_at_ms, updated_at_ms)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                order_id, sku["sku_id"], count, amount, sku["currency"], "pending_payment", ref,
                "", "", "pending", int(contact_id) if contact_id is not None else None, now, now,
            ),
        )
        try:
            approval = self.gate.request(
                action="order.confirm",
                service_id=owner,
                title="确认订单 %s" % order_id,
                detail="%s × %d，合计 %s。确认后订单进入待支付，付款回调对账后才履约。"
                % (sku["name"], count, _amount_text(amount, sku["currency"])),
                permissions=["merchant:sku:%s" % sku["sku_id"], "amount:%d:%s" % (amount, sku["currency"])],
                payload=order_id,
                now_ms_value=now,
            )
        except ApprovalError as exc:
            self.db.execute(
                "UPDATE commerce_orders SET status = 'cancelled', updated_at_ms = ? WHERE order_id = ?",
                (now, order_id),
            )
            raise AdapterError("approval_unavailable", "the approval gate refused: %s" % exc.code, http_status=503) from exc
        self.db.execute(
            "UPDATE commerce_orders SET approval_task_id = ?, updated_at_ms = ? WHERE order_id = ?",
            (str(approval["task_id"]), now, order_id),
        )
        return {
            "ok": True,
            "order": self.order(order_id),
            "sku_card": self.sku_card(sku["sku_id"], now_ms_value=now),
            "approval": approval,
            "approval_text": approval["task_text"],
        }

    def order(self, order_id: Any) -> Dict[str, Any]:
        key = require_id(order_id, "order_id", code="order_id_invalid")
        row = self.db.query_one("SELECT * FROM commerce_orders WHERE order_id = ?", (key,))
        if row is None:
            raise AdapterError("order_unknown", "no order %r" % key, http_status=404)
        return _order_dict(row)

    def list_orders(self, limit: Any = 100, status: str = "") -> List[Dict[str, Any]]:
        limit_value = max(1, min(int(limit or 100), 500))
        status_value = clean_text(status, 20)
        if status_value:
            if status_value not in ORDER_STATUSES:
                raise AdapterError("status_invalid", "status must be one of %s" % (ORDER_STATUSES,))
            rows = self.db.query(
                "SELECT * FROM commerce_orders WHERE status = ? ORDER BY updated_at_ms DESC LIMIT ?",
                (status_value, limit_value),
            )
        else:
            rows = self.db.query(
                "SELECT * FROM commerce_orders ORDER BY updated_at_ms DESC LIMIT ?", (limit_value,)
            )
        return [_order_dict(row) for row in rows]

    def order_events(self, order_id: Any) -> List[Dict[str, Any]]:
        key = require_id(order_id, "order_id", code="order_id_invalid")
        rows = self.db.query(
            "SELECT * FROM commerce_order_events WHERE order_id = ? ORDER BY id", (key,)
        )
        return [dict(row) for row in rows]

    def confirm_order(
        self, order_id: Any, receipt: Any, *, now_ms_value: Optional[int] = None
    ) -> Dict[str, Any]:
        order = self.order(order_id)
        if order["status"] != "pending_payment":
            raise AdapterError("order_not_pending", "status is %r" % order["status"], http_status=409)
        if order["approval_state"] != "pending":
            raise AdapterError("order_already_confirmed", "this order already has a verdict", http_status=409)
        if not order["approval_task_id"]:
            raise AdapterError("order_approval_missing", "the order has no approval task", http_status=500)
        now = _now(now_ms_value or self.now_fn())

        def _execute() -> Dict[str, Any]:
            with self.db.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE commerce_orders SET approval_state = 'confirmed', updated_at_ms = ?"
                    " WHERE order_id = ? AND approval_state = 'pending'",
                    (now, order["order_id"]),
                )
                conn.execute(
                    "INSERT INTO commerce_order_events"
                    " (order_id, from_status, to_status, source, note_code, created_at_ms)"
                    " VALUES (?,?,?,?,?,?)",
                    (order["order_id"], "pending_payment", "pending_payment", "approval", "order_confirmed", now),
                )
            return self.order(order["order_id"])

        try:
            released = self.gate.confirm(
                receipt,
                execute=_execute,
                now_ms_value=now,
                expect_task_id=order["approval_task_id"],
            )
        except ApprovalError as exc:
            raise AdapterError("approval_refused", "the confirmation receipt was refused: %s" % exc.code, http_status=403) from exc
        return {
            "ok": True,
            "task_id": released["task_id"],
            "action": released["action"],
            "order": released["result"],
        }

    def deny_order(self, order_id: Any, receipt: Any, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        order = self.order(order_id)
        if order["approval_state"] != "pending" or not order["approval_task_id"]:
            raise AdapterError("order_already_confirmed", "this order has no pending approval", http_status=409)
        now = _now(now_ms_value or self.now_fn())
        try:
            self.gate.deny(receipt, now_ms_value=now, expect_task_id=order["approval_task_id"])
        except ApprovalError as exc:
            raise AdapterError("approval_refused", "the receipt was refused: %s" % exc.code, http_status=403) from exc
        with self.db.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE commerce_orders SET approval_state = 'denied', status = 'cancelled', updated_at_ms = ?"
                " WHERE order_id = ?",
                (now, order["order_id"]),
            )
            conn.execute(
                "INSERT INTO commerce_order_events"
                " (order_id, from_status, to_status, source, note_code, created_at_ms)"
                " VALUES (?,?,?,?,?,?)",
                (order["order_id"], "pending_payment", "cancelled", "approval", "order_denied", now),
            )
        return {"ok": True, "order": self.order(order["order_id"])}

    # ── payment reconciliation ──────────────────────────────────────────────
    def reconcile_payment(
        self,
        order_id: Any,
        *,
        amount_cents: Any,
        currency: Any,
        payment_session_id: Any = "",
        event_id: Any = "",
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        order = self.order(order_id)
        if order["approval_state"] != "confirmed":
            raise AdapterError(
                "order_not_confirmed",
                "the follower has not confirmed this order yet; payment cannot settle it",
                http_status=409,
            )
        try:
            paid_amount = int(amount_cents)
        except (TypeError, ValueError):
            raise AdapterError("payment_mismatch", "amount_cents must be an integer", http_status=409) from None
        paid_currency = clean_text(currency, 8).upper()
        if paid_amount != order["amount_cents"] or (paid_currency and paid_currency != order["currency"]):
            raise AdapterError("payment_mismatch", "the payment does not match the order total", http_status=409)
        if order["status"] == "paid":
            return {"ok": True, "duplicate": True, "order": order}
        if order["status"] != "pending_payment":
            raise AdapterError("order_not_payable", "status is %r" % order["status"], http_status=409)
        event_key = clean_text(event_id, 128)
        if event_key and not all(ch.isalnum() or ch in "._:-" for ch in event_key):
            raise AdapterError("event_id_invalid", "event_id must be an opaque identifier")
        now = _now(now_ms_value or self.now_fn())
        session_id = clean_text(payment_session_id, 96)
        try:
            with self.db.transaction(immediate=True) as conn:
                if event_key:
                    conn.execute(
                        "INSERT INTO commerce_events (event_id, provider, order_ref, status, outcome, received_at_ms)"
                        " VALUES (?,?,?,?,?,?)",
                        (event_key, "payment", order["order_id"], "paid", "applied", now),
                    )
                conn.execute(
                    "UPDATE commerce_orders SET status = 'paid', payment_session_id = ?, updated_at_ms = ?"
                    " WHERE order_id = ? AND status = 'pending_payment'",
                    (session_id, now, order["order_id"]),
                )
                conn.execute(
                    "INSERT INTO commerce_order_events"
                    " (order_id, from_status, to_status, source, note_code, created_at_ms)"
                    " VALUES (?,?,?,?,?,?)",
                    (order["order_id"], "pending_payment", "paid", "payment", "payment_reconciled", now),
                )
        except sqlite3.IntegrityError:
            return {"ok": True, "duplicate": True, "order": self.order(order["order_id"])}
        return {"ok": True, "duplicate": False, "order": self.order(order["order_id"])}

    # ── fulfilment ──────────────────────────────────────────────────────────
    def _move(
        self, order_id: Any, to_status: str, *, source: str, note_code: str, now_ms_value: Optional[int] = None
    ) -> Dict[str, Any]:
        order = self.order(order_id)
        allowed = TRANSITIONS[to_status]
        if order["status"] == to_status:
            return {"ok": True, "duplicate": True, "order": order}
        if order["status"] not in allowed:
            raise AdapterError(
                "order_status_transition",
                "cannot move an order from %r to %r" % (order["status"], to_status),
                http_status=409,
            )
        now = _now(now_ms_value or self.now_fn())
        with self.db.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE commerce_orders SET status = ?, updated_at_ms = ? WHERE order_id = ? AND status = ?",
                (to_status, now, order["order_id"], order["status"]),
            )
            conn.execute(
                "INSERT INTO commerce_order_events"
                " (order_id, from_status, to_status, source, note_code, created_at_ms)"
                " VALUES (?,?,?,?,?,?)",
                (order["order_id"], order["status"], to_status, source, note_code, now),
            )
        return {"ok": True, "duplicate": False, "order": self.order(order["order_id"])}

    def fulfill_order(self, order_id: Any, *, now_ms_value: Optional[int] = None, source: str = "admin") -> Dict[str, Any]:
        return self._move(order_id, "fulfilled", source=source, note_code="fulfilled", now_ms_value=now_ms_value)

    def refund_order(self, order_id: Any, *, now_ms_value: Optional[int] = None, source: str = "admin") -> Dict[str, Any]:
        """Mark the fulfilment refunded; the money half lives in the payment adapter."""

        return self._move(order_id, "refunded", source=source, note_code="refunded", now_ms_value=now_ms_value)

    def cancel_order(self, order_id: Any, *, now_ms_value: Optional[int] = None, source: str = "admin") -> Dict[str, Any]:
        return self._move(order_id, "cancelled", source=source, note_code="cancelled", now_ms_value=now_ms_value)

    # ── Shopify / WooCommerce status sync ───────────────────────────────────
    def handle_provider_webhook(
        self, raw: bytes, headers: Optional[Mapping[str, Any]], *, now_ms_value: Optional[int] = None
    ) -> Dict[str, Any]:
        lowered = headers_lower(headers)
        if lowered.get("x-shopify-hmac-sha256"):
            provider = "shopify"
            verify_base64_body(raw, lowered.get("x-shopify-hmac-sha256"), self.webhook_secret)
            topic = clean_text(lowered.get("x-shopify-topic"), 64).lower()
            delivery = lowered.get("x-shopify-webhook-id") or lowered.get("x-shopify-event-id") or ""
        elif lowered.get("x-wc-webhook-signature"):
            provider = "woocommerce"
            verify_base64_body(raw, lowered.get("x-wc-webhook-signature"), self.webhook_secret)
            topic = clean_text(lowered.get("x-wc-webhook-topic"), 64).lower()
            delivery = lowered.get("x-wc-webhook-delivery-id") or ""
        else:
            raise AdapterError(
                "signature_missing",
                "carry X-Shopify-Hmac-Sha256 or X-WC-Webhook-Signature",
                http_status=401,
            )
        body = parse_json_object(raw, code="webhook_malformed")
        delivery_id = clean_text(delivery, 128) or "sha256:" + hashlib.sha256(raw).hexdigest()
        if not all(ch.isalnum() or ch in "._:-" for ch in delivery_id):
            raise AdapterError("delivery_id_invalid", "delivery id must be an opaque identifier")
        if provider == "shopify":
            target = SHOPIFY_TOPICS.get(topic)
            order_ref = clean_text(body.get("name"), MAX_EXTERNAL_REF_CHARS) or (
                "#%s" % body["id"] if body.get("id") is not None else ""
            )
        else:
            target = WOO_STATUSES.get(clean_text(body.get("status"), 20).lower()) if topic.startswith("order.") else None
            order_ref = clean_text(body.get("number"), MAX_EXTERNAL_REF_CHARS) or (
                str(body["id"]) if body.get("id") is not None else ""
            )
        now = _now(now_ms_value or self.now_fn())
        if not target or not order_ref:
            outcome = "ignored"
            self._record_provider_event(delivery_id, provider, order_ref, target or "", outcome, now)
            return {"ok": True, "applied": False, "outcome": outcome, "provider": provider}
        order = self.db.query_one(
            "SELECT * FROM commerce_orders WHERE external_ref = ? ORDER BY created_at_ms DESC LIMIT 1",
            (order_ref,),
        )
        if order is None:
            self._record_provider_event(delivery_id, provider, order_ref, target, "order_unknown", now)
            return {"ok": True, "applied": False, "outcome": "order_unknown", "provider": provider}
        if target == "paid" and str(order["approval_state"]) != "confirmed":
            self._record_provider_event(delivery_id, provider, order_ref, target, "order_not_confirmed", now)
            return {"ok": True, "applied": False, "outcome": "order_not_confirmed", "provider": provider}
        try:
            if target == "paid":
                current = _order_dict(order)
                if current["status"] == "paid":
                    moved = {"ok": True, "duplicate": True, "order": current}
                elif current["status"] != "pending_payment":
                    raise AdapterError("order_status_transition", "status is %r" % current["status"], http_status=409)
                else:
                    with self.db.transaction(immediate=True) as conn:
                        conn.execute(
                            "UPDATE commerce_orders SET status = 'paid', updated_at_ms = ?"
                            " WHERE order_id = ? AND status = 'pending_payment'",
                            (now, order["order_id"]),
                        )
                        conn.execute(
                            "INSERT INTO commerce_order_events"
                            " (order_id, from_status, to_status, source, note_code, created_at_ms)"
                            " VALUES (?,?,?,?,?,?)",
                            (order["order_id"], "pending_payment", "paid", provider, "provider_paid", now),
                        )
                    moved = {"ok": True, "duplicate": False, "order": self.order(order["order_id"])}
            elif target == "cancelled":
                moved = self._move(order["order_id"], "cancelled", source=provider, note_code="provider_cancelled", now_ms_value=now)
            else:
                moved = self._move(order["order_id"], target, source=provider, note_code="provider_" + target, now_ms_value=now)
        except AdapterError as exc:
            self._record_provider_event(delivery_id, provider, order_ref, target, exc.code, now)
            raise
        outcome = "duplicate" if moved.get("duplicate") else "applied"
        self._record_provider_event(delivery_id, provider, order_ref, target, outcome, now)
        return {
            "ok": True,
            "applied": outcome == "applied",
            "outcome": outcome,
            "provider": provider,
            "order": moved["order"],
        }

    def _record_provider_event(
        self, event_id: str, provider: str, order_ref: str, status: str, outcome: str, now: int
    ) -> None:
        try:
            self.db.execute(
                "INSERT INTO commerce_events (event_id, provider, order_ref, status, outcome, received_at_ms)"
                " VALUES (?,?,?,?,?,?)",
                (event_id, provider, order_ref, status, outcome, now),
            )
        except sqlite3.IntegrityError:
            # The delivery was already recorded; the one-way transition above is
            # the second guard, so a replay cannot apply anything twice.
            pass


# ───────────────────────────────── self-test ────────────────────────────────


def self_test() -> List[str]:
    import base64
    import hashlib
    import hmac
    import json
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError("commerce_adapter self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except AdapterError as exc:
            check(name, exc.code == code)
        else:
            check(name, False)

    def shopify_signature(raw: bytes, secret: str) -> Dict[str, str]:
        return {
            "X-Shopify-Hmac-Sha256": base64.b64encode(hmac.new(secret.encode(), raw, hashlib.sha256).digest()).decode(),
            "X-Shopify-Topic": "orders/paid",
            "X-Shopify-Webhook-Id": "wh_1",
        }

    now = 1_790_000_000_000
    secret = "commerce-self-test-secret-001"
    pii_sentinel = "buyer@example.test 13800001111 1 Infinite Loop 4111111111111111"
    root = Path(tempfile.mkdtemp(prefix="popopx-commerce-selftest-"))
    db = Database(root / "commerce.db")
    gate = ActionApprovalGate(db)
    adapter = CommerceAdapter(db, gate, service_id="svc_a", webhook_secret=secret, now_fn=lambda: now)
    try:
        sku = adapter.upsert_sku(
            {"sku_id": "sku_coffee_1", "name": "手冲咖啡豆 250g", "price_cents": 12800,
             "currency": "cny", "stock_status": "in_stock"},
            now_ms_value=now,
        )
        check("a_sku_round_trips_with_its_price", sku["price"] == "128.00 CNY" and sku["active"] is True)
        card = adapter.sku_card("sku_coffee_1", now_ms_value=now)
        check("a_product_card_carries_price_and_stock", [f["k"] for f in card["fields"]] == ["商品编号", "价格", "库存"])
        check("a_product_card_has_one_order_button",
              len(card["actions"]) == 1 and card["actions"][0]["action"] == "callback"
              and card["actions"][0]["payload"] == "commerce.order:sku_coffee_1")
        refuses("a_sku_without_a_name_is_refused", "sku_name_invalid",
                lambda: adapter.upsert_sku({"sku_id": "sku_x", "price_cents": 1}))
        refuses("a_negative_price_is_refused", "sku_price_invalid",
                lambda: adapter.upsert_sku({"sku_id": "sku_x", "name": "x", "price_cents": -1}))
        refused_sku = adapter.upsert_sku(
            {"sku_id": "sku_sold_out", "name": "缺货商品", "price_cents": 100, "stock_status": "out_of_stock"},
            now_ms_value=now,
        )
        refuses("an_out_of_stock_sku_cannot_be_ordered", "sku_unavailable",
                lambda: adapter.create_order(sku_id=refused_sku["sku_id"], now_ms_value=now))
        refuses("an_unknown_sku_cannot_be_ordered", "sku_unknown",
                lambda: adapter.create_order(sku_id="sku_ghost", now_ms_value=now))

        first = adapter.create_order(
            sku_id="sku_coffee_1", quantity=2, contact_id=7, external_ref="#1001", now_ms_value=now
        )
        order = first["order"]
        check("an_order_starts_pending_payment", order["status"] == "pending_payment" and order["amount"] == "256.00 CNY")
        check("the_order_has_a_pending_approval",
              order["approval_state"] == "pending" and order["approval_task_id"].startswith("task-"))
        check("the_approval_text_is_the_ios_contract",
              first["approval_text"].startswith("::POPOPX_AGENT::v1::")
              and json.loads(first["approval_text"].split("::", 3)[3])["schema"] == "popopx.agent.task.v1")
        refuses("payment_cannot_settle_an_unconfirmed_order", "order_not_confirmed",
                lambda: adapter.reconcile_payment(order["order_id"], amount_cents=25600, currency="CNY", now_ms_value=now))

        second = adapter.create_order(sku_id="sku_coffee_1", quantity=1, external_ref="#1002", now_ms_value=now)
        refuses("a_receipt_for_another_order_is_refused", "approval_refused",
                lambda: adapter.confirm_order(second["order"]["order_id"], first["approval"]["receipt"], now_ms_value=now))
        confirmed = adapter.confirm_order(order["order_id"], first["approval"]["receipt"], now_ms_value=now)
        check("the_confirmation_moves_only_the_approval_state",
              confirmed["order"]["approval_state"] == "confirmed" and confirmed["order"]["status"] == "pending_payment")
        refuses("a_second_confirmation_is_refused", "order_already_confirmed",
                lambda: adapter.confirm_order(order["order_id"], first["approval"]["receipt"], now_ms_value=now))
        refuses("a_wrong_amount_cannot_settle", "payment_mismatch",
                lambda: adapter.reconcile_payment(
                    order["order_id"], amount_cents=1, currency="CNY", event_id="evt_bad", now_ms_value=now))
        paid = adapter.reconcile_payment(
            order["order_id"], amount_cents=25600, currency="CNY",
            payment_session_id="pay_1", event_id="evt_paid_1", now_ms_value=now,
        )
        check("a_reconciled_payment_moves_the_order_to_paid", paid["order"]["status"] == "paid")
        check("the_payment_session_is_remembered", paid["order"]["payment_session_id"] == "pay_1")
        replay = adapter.reconcile_payment(
            order["order_id"], amount_cents=25600, currency="CNY", event_id="evt_paid_1", now_ms_value=now,
        )
        check("a_replayed_payment_is_not_applied_twice", replay["duplicate"] is True)
        fulfilled = adapter.fulfill_order(order["order_id"], now_ms_value=now)
        check("fulfilment_is_one_way", fulfilled["order"]["status"] == "fulfilled")
        refuses("a_fulfilled_order_cannot_be_cancelled", "order_status_transition",
                lambda: adapter.cancel_order(order["order_id"], now_ms_value=now))
        refunded = adapter.refund_order(order["order_id"], now_ms_value=now)
        check("a_fulfilled_order_can_be_refunded", refunded["order"]["status"] == "refunded")
        check("each_transition_wrote_one_event",
              [e["to_status"] for e in adapter.order_events(order["order_id"])]
              == ["pending_payment", "paid", "fulfilled", "refunded"])

        third = adapter.create_order(sku_id="sku_coffee_1", quantity=1, external_ref="#2001", now_ms_value=now)
        adapter.confirm_order(third["order"]["order_id"], third["approval"]["receipt"], now_ms_value=now)
        shopify_body = json.dumps({
            "id": 2001, "name": "#2001", "financial_status": "paid",
            "email": pii_sentinel, "customer": {"name": pii_sentinel},
            "shipping_address": {"address1": pii_sentinel, "phone": pii_sentinel},
        }).encode()
        headers = shopify_signature(shopify_body, secret)
        synced = adapter.handle_provider_webhook(shopify_body, headers, now_ms_value=now)
        check("a_signed_shopify_paid_webhook_settles_the_order",
              synced["applied"] is True and synced["order"]["status"] == "paid")
        duplicate = adapter.handle_provider_webhook(shopify_body, headers, now_ms_value=now)
        check("a_replayed_shopify_delivery_is_not_applied_twice", duplicate["applied"] is False)
        refuses("a_forged_shopify_signature_is_refused", "signature_invalid",
                lambda: adapter.handle_provider_webhook(
                    shopify_body, shopify_signature(shopify_body, "wrong-secret-00000000"), now_ms_value=now))
        refuses("an_unsigned_provider_webhook_is_refused", "signature_missing",
                lambda: adapter.handle_provider_webhook(shopify_body, {}, now_ms_value=now))
        woo_body = json.dumps({"id": 3001, "number": "#3001", "status": "completed",
                               "billing": {"email": pii_sentinel}}).encode()
        woo_headers = {
            "X-WC-Webhook-Signature": base64.b64encode(
                hmac.new(secret.encode(), woo_body, hashlib.sha256).digest()
            ).decode(),
            "X-WC-Webhook-Topic": "order.updated",
            "X-WC-Webhook-Delivery-Id": "delivery_3001",
        }
        fourth = adapter.create_order(sku_id="sku_coffee_1", quantity=1, external_ref="#3001", now_ms_value=now)
        adapter.confirm_order(fourth["order"]["order_id"], fourth["approval"]["receipt"], now_ms_value=now)
        adapter.reconcile_payment(fourth["order"]["order_id"], amount_cents=12800, currency="CNY", now_ms_value=now)
        woo = adapter.handle_provider_webhook(woo_body, woo_headers, now_ms_value=now)
        check("a_signed_woocommerce_completed_event_fulfils", woo["order"]["status"] == "fulfilled")
        unknown_body = json.dumps({"name": "#9999"}).encode()
        unknown = adapter.handle_provider_webhook(unknown_body, shopify_signature(unknown_body, secret), now_ms_value=now)
        check("an_unknown_order_is_acknowledged_not_retried",
              unknown["applied"] is False and unknown["outcome"] == "order_unknown")

        db.connection().execute("PRAGMA wal_checkpoint(FULL)")
        files = sorted(root.glob("commerce.db*"))
        raw_bytes = b"".join(path.read_bytes() for path in files if path.is_file())
        check("no_provider_pii_reaches_the_database", pii_sentinel.encode() not in raw_bytes)
        columns = {str(row[1]).lower() for row in db.query("PRAGMA table_info(commerce_orders)")}
        check("the_order_schema_has_no_customer_columns",
              not columns & {"email", "phone", "address", "name", "card_number", "cvv"})
        db.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('commerce_control', '\"ctl-4455\"', 1)")
        db.connection().execute("PRAGMA wal_checkpoint(FULL)")
        control = b"".join(path.read_bytes() for path in files if path.is_file())
        check("the_database_byte_scan_finds_a_written_control_string", b"ctl-4455" in control)
    finally:
        db.close()

    return checks
