# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Quotes, approvals, orders and fulfilment for the self-hosted store.

The buyer is never registered. A quote names an opaque ``pairwise_uid`` the
caller chose, is signed by the merchant's Ed25519 key, and comes with a
one-shot ``pxst1.`` approval token bound to the same terms. Order submission
echoes the signed bytes back; the engine verifies the signature, requires the
bytes to be *exactly* the stored snapshot, checks the token, consumes the
quote once, and reserves inventory under a write lock. Prices never come from
the request — they come from the signed snapshot that was quoted.

States, in the order they can happen::

    quoted ─▶ pending_approval ─▶ authorized ─▶ paid ─▶ executing ─▶ fulfilled
                 (quote consumed)      │           │          │
                                       ▼           ▼          ▼
                                    cancelled    refunded ◀────┘

``paid → executing`` is written by physical fulfilment housekeeping only when
a caller asks for it; ``fulfilled`` and ``refunded`` are terminal. A refund of
an order that never shipped releases the reservation; a refund of a shipped
order returns the units to stock. Both write a reversal record, and with
``POPOPX_COMMERCIAL_BILLING=1`` both also move the quota ledger.
"""

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from commerce import booking as booking_mod
from commerce import ed25519
from commerce import giftcards as giftcards_mod
from commerce.errors import StoreError
from commerce.shkeeper_adapter import (
    ASSET_CATALOG,
    CRYPTO_CALLBACK_PATH,
    DEFAULT_GATEWAY_ASSETS,
)

__all__ = ["QUOTE_SCHEMA", "APPROVAL_PREFIX", "TradingEngine", "derive_approval_key"]

QUOTE_SCHEMA = "popopx.store.quote.v1"
APPROVAL_SCHEMA = "popopx.store.approval.v1"
APPROVAL_PREFIX = "pxst1."
_APPROVAL_DOMAIN = b"popopx.store.approval.v1\n"
_PAIRWISE = re.compile(r"^[A-Za-z0-9_\-]{8,128}$")
_QUANTITY_MAX = 100
_CALLBACK_TOLERANCE_SECONDS = 300


def derive_approval_key(configured: str = "", fallback_secret: str = "") -> bytes:
    """One 32-byte HMAC key for ``pxst1.`` tokens, stable across restarts."""
    material = str(configured or fallback_secret or "popopx-dev-store-approval")
    return hashlib.sha256(b"popopx.store.approval.key.v1\n" + material.encode("utf-8")).digest()


def _b64(raw: bytes) -> str:
    return ed25519.b64encode(raw)


def _parse_pairs(raw: str) -> List[str]:
    return [part.strip() for part in str(raw or "").split(",") if part.strip()]


class TradingEngine:
    """The quote → order → pay → fulfil → refund state machine."""

    def __init__(self, db: Database, config: Any, storefront: Any,
                 *, ledger: Any = None, gateway: Any = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.config = config
        self.storefront = storefront
        self.ledger = ledger
        self.gateway = gateway
        self.clock = clock
        self.approval_key = derive_approval_key(
            getattr(config, "store_approval_key", ""), getattr(config, "admin_token", "")
        )
        self.quote_ttl_seconds = int(getattr(config, "store_quote_ttl_seconds", 900))
        self.booking = booking_mod.BookingEngine(db, config, ledger=ledger, clock=clock)
        self.giftcards = giftcards_mod.GiftCardEngine(
            db, config, ledger=ledger, signer=storefront.sign,
            verify_key=storefront.public_key_bytes, clock=clock,
        )

    # ── quotes ──────────────────────────────────────────────────────────────

    def create_quote(self, body: Dict[str, Any]) -> Dict[str, Any]:
        pairwise = _pairwise(body.get("pairwise_uid"))
        sku = str(body.get("sku") or "").strip()
        quantity = body.get("quantity", 1)
        if isinstance(quantity, bool) or not isinstance(quantity, int) or not (1 <= quantity <= _QUANTITY_MAX):
            raise StoreError(400, "invalid_quantity", "quantity must be an integer 1..%d" % _QUANTITY_MAX)
        profile = self.storefront.profile()
        identity = self.storefront.identity()
        if profile is None or identity is None:
            raise StoreError(404, "store_not_configured", "the store has no profile yet")
        if profile["status"] != "open":
            raise StoreError(409, "store_not_open", "the store is not open for orders")
        product = self.storefront.product_by_sku(sku)
        if product is None or product["status"] != "active":
            raise StoreError(404, "product_not_found", "no active product for sku %r" % sku)
        kind = str(product["kind"])
        schedule = None
        start_at_ms = None
        end_at_ms = None
        slot_id = ""
        if kind == "booking":
            schedule = self.booking.require_schedule(product["product_id"])
            start_at_ms = body.get("start_at_ms")
            if isinstance(start_at_ms, bool) or not isinstance(start_at_ms, int):
                raise StoreError(400, "slot_required",
                                 "a booking quote needs start_at_ms from the slots listing")
            end_at_ms = self.booking._bounds_for_start(schedule, start_at_ms)
            if end_at_ms is None:
                raise StoreError(400, "invalid_slot",
                                 "no slot starts at %d on this schedule" % start_at_ms)
            slot_id = booking_mod.slot_id_for(
                product["product_id"], start_at_ms, end_at_ms)
            presented = str(body.get("slot_id") or "")
            if presented and presented != slot_id:
                raise StoreError(400, "invalid_slot",
                                 "slot_id does not match start_at_ms")
        elif kind == "gift_card":
            if quantity != 1:
                raise StoreError(400, "invalid_quantity",
                                 "gift cards are bought one per order")
        else:
            if product["available"] < quantity:
                raise StoreError(409, "insufficient_stock",
                                 "%d available, %d requested" % (product["available"], quantity))
        methods = _parse_pairs(profile["payment_methods"])
        payment_method = str(body.get("payment_method") or methods[0]).strip().lower()
        if payment_method not in methods:
            raise StoreError(400, "payment_method_unsupported",
                             "choose one of: %s" % ", ".join(methods))
        direct_instructions = None
        if payment_method == "direct_address":
            direct_instructions = self.storefront.direct_payment_instructions()
            if direct_instructions is None:
                raise StoreError(409, "direct_address_unavailable",
                                 "the store has no direct receiving address configured")
        unit_price = int(product["price_minor"])
        if kind == "gift_card" and body.get("amount_minor") is not None:
            amount = body.get("amount_minor")
            if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
                raise StoreError(400, "invalid_amount",
                                 "amount_minor must be a positive integer")
            denominations = (product["metadata"] or {}).get("gift_denominations")
            if isinstance(denominations, list) and denominations and amount not in denominations:
                raise StoreError(400, "invalid_amount",
                                 "amount_minor must be one of the offered denominations")
            unit_price = amount
        total = unit_price * quantity
        now = self.clock()
        expires_at = now + self.quote_ttl_seconds * 1000
        quote_id = "qte_%s" % secrets.token_hex(10)
        payload = {
            "schema": QUOTE_SCHEMA,
            "quote_id": quote_id,
            "store_id": identity["store_id"],
            "key_id": identity["key_id"],
            "pairwise_uid": pairwise,
            "sku": product["sku"],
            "product_id": product["product_id"],
            "quantity": quantity,
            "unit_price_minor": unit_price,
            "total_minor": total,
            "currency": product["currency"],
            "payment_method": payment_method,
            "fulfillment": product["kind"],
            "issued_at_ms": now,
            "expires_at_ms": expires_at,
        }
        if kind == "booking":
            payload["slot_id"] = slot_id
            payload["start_at_ms"] = start_at_ms
            payload["end_at_ms"] = end_at_ms
        elif kind == "gift_card":
            payload["gift_amount_minor"] = unit_price
        if direct_instructions is not None:
            payload["payment_instructions"] = direct_instructions
        signed = self.storefront.sign(payload)
        approval_token = self._mint_approval({
            "quote_id": quote_id,
            "store_id": identity["store_id"],
            "pairwise_uid": pairwise,
            "total_minor": total,
            "currency": product["currency"],
            "expires_at_ms": expires_at,
        })
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO store_quotes (quote_id, store_id, pairwise_uid, sku, product_id,"
                " quantity, unit_price_minor, total_minor, currency, payment_method,"
                " fulfillment, status, payload_b64, signature_b64, approval_hash,"
                " issued_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
                " 'open', ?, ?, ?, ?, ?)",
                (quote_id, identity["store_id"], pairwise, product["sku"], product["product_id"],
                 quantity, unit_price, total, product["currency"], payment_method,
                 product["kind"], signed["payload_b64"], signed["signature_b64"],
                 _sha256_hex(approval_token), now, expires_at),
            )
            if kind == "booking":
                # The seat is held inside this transaction: a capacity refusal
                # rolls the quote back with it, so no buyer ever holds a quote
                # for a seat somebody else already took.
                self.booking.place_hold(
                    conn, product_id=product["product_id"], schedule=schedule,
                    start_at_ms=start_at_ms, quantity=quantity, quote_id=quote_id,
                )
        result = {
            "quote_id": quote_id,
            "payload_b64": signed["payload_b64"],
            "signature_b64": signed["signature_b64"],
            "public_key": signed["public_key"],
            "approval_token": approval_token,
            "expires_at_ms": expires_at,
            "store": {
                "store_id": identity["store_id"],
                "name": profile["name"],
                "public_base_url": profile["public_base_url"],
            },
        }
        if kind == "booking":
            result["slot"] = {
                "slot_id": slot_id,
                "start_at_ms": start_at_ms,
                "end_at_ms": end_at_ms,
                "hold_seconds": self.booking.hold_seconds,
            }
        elif kind == "gift_card":
            result["gift_amount_minor"] = unit_price
        if direct_instructions is not None:
            result["payment_instructions"] = direct_instructions
        if payment_method == "selfhosted_crypto":
            assets = self.storefront.payment_config().get("gateway_enabled_assets") or list(
                DEFAULT_GATEWAY_ASSETS)
            result["payment_channels"] = []
            result["payment_assets"] = [
                {
                    "asset": asset,
                    "coin": ASSET_CATALOG[asset]["crypto"],
                    "network": ASSET_CATALOG[asset]["network"],
                }
                for asset in assets if asset in ASSET_CATALOG
            ]
        return result

    # ── order submission ────────────────────────────────────────────────────

    def submit_order(self, body: Dict[str, Any]) -> Dict[str, Any]:
        try:
            payload_raw = ed25519.b64decode(str(body.get("payload_b64") or ""))
            signature = ed25519.b64decode(str(body.get("signature_b64") or ""))
        except ed25519.PublicKeyError as exc:
            raise StoreError(400, "invalid_quote_envelope", str(exc)) from None
        if not ed25519.verify(self.storefront.public_key_bytes(), payload_raw, signature):
            raise StoreError(400, "invalid_signature",
                             "the quote payload does not verify against the store key")
        try:
            payload = json.loads(payload_raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise StoreError(400, "invalid_quote_payload", "the payload is not JSON") from None
        if not isinstance(payload, dict) or payload.get("schema") != QUOTE_SCHEMA:
            raise StoreError(400, "invalid_quote_payload", "the payload schema is not %s" % QUOTE_SCHEMA)
        approval_token = str(body.get("approval_token") or "")
        if not approval_token:
            raise StoreError(400, "approval_required", "the quote's approval token is required")
        quote_id = str(payload.get("quote_id") or "")

        # A resubmission of an order that already exists answers the order,
        # whatever happened to the quote afterwards (it may have expired since).
        existing = self.db.query_one(
            "SELECT * FROM store_orders WHERE quote_id = ?", (quote_id,))
        if existing is not None:
            existing_dict = dict(existing)
            if (str(existing_dict["payment_method"]) == "selfhosted_crypto"
                    and str(existing_dict["status"]) == "authorized"):
                self.ensure_gateway_channels(existing_dict)
                refreshed = self.db.query_one(
                    "SELECT * FROM store_orders WHERE order_id = ?",
                    (existing_dict["order_id"],))
                if refreshed is not None:
                    existing_dict = dict(refreshed)
            return {"created": False, "order": self._order_view(existing_dict)}
        # Expiry is marked in its own transaction: the refusal below aborts the
        # order transaction, and a mark written inside it would be rolled back
        # with the order — leaving a quote that reads "open" forever.
        pre = self.db.query_one(
            "SELECT status, expires_at_ms FROM store_quotes WHERE quote_id = ?", (quote_id,))
        if pre is None:
            raise StoreError(404, "quote_not_found", "no quote %r" % quote_id)
        if pre["status"] == "expired" or (
                pre["status"] == "open" and self.clock() > int(pre["expires_at_ms"])):
            with self.db.transaction():
                self.db.execute(
                    "UPDATE store_quotes SET status = 'expired'"
                    " WHERE quote_id = ? AND status = 'open'", (quote_id,))
            raise StoreError(409, "quote_expired", "the quote expired; request a new one")

        created_order: Optional[Dict[str, Any]] = None
        with self.db.transaction() as conn:
            order = conn.execute(
                "SELECT * FROM store_orders WHERE quote_id = ?", (quote_id,)
            ).fetchone()
            if order is not None:
                return {"created": False, "order": self._order_view(dict(order))}
            quote = conn.execute(
                "SELECT * FROM store_quotes WHERE quote_id = ?", (quote_id,)
            ).fetchone()
            if quote is None:
                raise StoreError(404, "quote_not_found", "no quote %r" % quote_id)
            if quote["payload_b64"] != _b64(payload_raw):
                raise StoreError(400, "quote_payload_mismatch",
                                 "the submitted bytes are not the signed snapshot")
            if quote["status"] == "consumed":
                raise StoreError(409, "quote_consumed", "the quote was already redeemed")
            if self.clock() > int(quote["expires_at_ms"]) or quote["status"] == "expired":
                # A race past the pre-flight: refuse without writing, so the
                # abort does not roll back anything; the next call's pre-flight
                # persists the expiry mark.
                raise StoreError(409, "quote_expired", "the quote expired; request a new one")
            if not self._verify_approval(approval_token, quote):
                raise StoreError(400, "invalid_approval",
                                 "the approval token does not match the quote's terms")
            consumed = conn.execute(
                "UPDATE store_quotes SET status = 'consumed'"
                " WHERE quote_id = ? AND status = 'open'", (quote_id,)
            ).rowcount
            if consumed != 1:
                raise StoreError(409, "quote_consumed", "the quote was already redeemed")

            quantity = int(quote["quantity"])
            fulfillment = str(quote["fulfillment"])
            order_id = "ord_%s" % secrets.token_hex(10)
            now = self.clock()
            detail = "inventory reserved"
            inventory = None
            if fulfillment in ("digital", "physical"):
                reserved = conn.execute(
                    "UPDATE store_inventory SET reserved = reserved + ?, updated_at_ms = ?"
                    " WHERE product_id = ? AND on_hand - reserved >= ?",
                    (quantity, now, quote["product_id"], quantity),
                ).rowcount
                if reserved != 1:
                    raise StoreError(409, "insufficient_stock",
                                     "stock ran out while the order was being placed")
                inventory = conn.execute(
                    "SELECT * FROM store_inventory WHERE product_id = ?", (quote["product_id"],)
                ).fetchone()
            elif fulfillment == "booking":
                hold = self.booking.confirm_hold(conn, quote_id, order_id)
                detail = "slot %s confirmed" % hold["slot_id"]
            else:
                detail = "no stock is tracked for a gift card"
            conn.execute(
                "INSERT INTO store_orders (order_id, quote_id, store_id, pairwise_uid, sku,"
                " product_id, quantity, unit_price_minor, total_minor, currency,"
                " payment_method, fulfillment, status, created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?)",
                (order_id, quote_id, quote["store_id"], quote["pairwise_uid"], quote["sku"],
                 quote["product_id"], quantity, int(quote["unit_price_minor"]),
                 int(quote["total_minor"]), quote["currency"], quote["payment_method"],
                 quote["fulfillment"], now, now),
            )
            self._event(conn, order_id, "", "quoted", "quote %s consumed" % quote_id)
            self._event(conn, order_id, "quoted", "pending_approval", "approval verified")
            conn.execute("UPDATE store_orders SET status = 'authorized', updated_at_ms = ?"
                         " WHERE order_id = ?", (now, order_id))
            self._event(conn, order_id, "pending_approval", "authorized", detail)
            if inventory is not None:
                conn.execute(
                    "INSERT INTO store_inventory_movements (product_id, delta, reason, order_id,"
                    " on_hand_after, reserved_after, created_at_ms)"
                    " VALUES (?, ?, 'reserve', ?, ?, ?, ?)",
                    (quote["product_id"], -quantity, order_id, int(inventory["on_hand"]),
                     int(inventory["reserved"]), now),
                )
            if bool(getattr(self.config, "commercial_billing", False)) and self.ledger is not None:
                self._ledger_reserve(order_id, quote)
            created = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)
            ).fetchone()
            assert created is not None
            if str(quote["payment_method"]) == "direct_address":
                instructions = self.storefront.direct_payment_instructions()
                if instructions is None:
                    raise StoreError(409, "direct_address_unavailable",
                                     "the store has no direct receiving address configured")
                self.booking.notify(
                    str(quote["pairwise_uid"]), "order_awaiting_payment", order_id=order_id,
                    payload={"order_id": order_id, "status": "authorized",
                             "sku": str(quote["sku"]),
                             "total_minor": int(quote["total_minor"]),
                             "currency": str(quote["currency"]),
                             "payment_instructions": instructions},
                )
            created_order = dict(created)

        assert created_order is not None
        if str(created_order["payment_method"]) == "selfhosted_crypto":
            self.ensure_gateway_channels(created_order)
            refreshed = self.db.query_one(
                "SELECT * FROM store_orders WHERE order_id = ?",
                (created_order["order_id"],))
            if refreshed is not None:
                created_order = dict(refreshed)
        return {"created": True, "order": self._order_view(created_order)}

    # ── settlement ──────────────────────────────────────────────────────────

    def record_payment(self, order_id: str, *, payment_ref: str, provider: str) -> Dict[str, Any]:
        payment_ref = str(payment_ref or "").strip()
        if not payment_ref or len(payment_ref) > 200:
            raise StoreError(400, "invalid_payment_ref", "payment_ref is required (max 200 chars)")
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            status = str(order["status"])
            if status in ("paid", "executing", "fulfilled", "refunded"):
                if order["payment_ref"] == payment_ref:
                    return {"idempotent": True, "order": self._order_view(dict(order))}
                raise StoreError(409, "already_paid", "order %r already settled" % order_id)
            if status != "authorized":
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only authorized orders settle" % (order_id, status))
            now = self.clock()
            conn.execute(
                "UPDATE store_orders SET status = 'paid', payment_ref = ?, paid_at_ms = ?,"
                " updated_at_ms = ? WHERE order_id = ?",
                (payment_ref, now, now, order_id),
            )
            self._event(conn, order_id, "authorized", "paid", "provider=%s" % provider)
            if bool(getattr(self.config, "commercial_billing", False)) and self.ledger is not None:
                self._ledger_capture(order_id, order)
            self._after_paid(conn, order_id, dict(order))
            # Buyer-side progress row: the merchant's console tells the buyer
            # what moved, and the payload names no delivery secret — the
            # sealed delivery still opens only through pull_delivery.
            self.booking.notify(
                str(order["pairwise_uid"]), "order_paid", order_id=order_id,
                payload={"order_id": order_id, "status": "paid", "sku": str(order["sku"]),
                         "total_minor": int(order["total_minor"]),
                         "currency": str(order["currency"])})
            paid = conn.execute("SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
            return {"idempotent": False, "order": self._order_view(dict(paid))}

    def start_fulfillment(self, order_id: str) -> Dict[str, Any]:
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            if order["status"] == "executing":
                return self._order_view(dict(order))
            if order["status"] != "paid":
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only paid orders execute" % (order_id, order["status"]))
            now = self.clock()
            conn.execute("UPDATE store_orders SET status = 'executing', updated_at_ms = ?"
                         " WHERE order_id = ?", (now, order_id))
            self._event(conn, order_id, "paid", "executing", "")
            refreshed = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
            return self._order_view(dict(refreshed))

    def fulfill(self, order_id: str, delivery: Dict[str, Any]) -> Dict[str, Any]:
        if delivery is not None and not isinstance(delivery, dict):
            raise StoreError(400, "delivery_required", "delivery must be an object")
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            status = str(order["status"])
            if status == "fulfilled":
                return {"idempotent": True, "order": self._order_view(dict(order))}
            if status not in ("paid", "executing"):
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only paid/executing orders fulfil" % (order_id, status))
            fulfillment = str(order["fulfillment"])
            if fulfillment == "booking":
                raise StoreError(409, "checkin_required",
                                 "a booking order completes through the anonymous check-in,"
                                 " not through fulfilment")
            if fulfillment == "physical" and not order["address_sealed"]:
                raise StoreError(409, "address_missing",
                                 "a physical order needs the buyer's delivery address first")
            quantity = int(order["quantity"])
            later = self.clock()
            gift_card_id = ""
            if fulfillment == "gift_card":
                issued = self.giftcards.issue(
                    conn, store_id=order["store_id"], order_id=order_id,
                    amount_minor=int(order["total_minor"]), currency=order["currency"],
                )
                gift_card_id = str(issued["card"].get("card_id") or "")
                delivery = {"gift_card": issued["card"],
                            "claim_secret": issued["claim_secret"]}
                raw = ed25519.canonical_json(delivery)
            else:
                if not delivery:
                    raise StoreError(400, "delivery_required",
                                     "pass a non-empty delivery object")
                raw = ed25519.canonical_json(delivery)
                if len(raw) > 8192:
                    raise StoreError(400, "delivery_too_large",
                                     "the delivery payload exceeds 8 KiB")
                captured = conn.execute(
                    "UPDATE store_inventory SET on_hand = on_hand - ?, reserved = reserved - ?,"
                    " updated_at_ms = ? WHERE product_id = ? AND reserved >= ?",
                    (quantity, quantity, later, order["product_id"], quantity),
                ).rowcount
                if captured != 1:
                    raise StoreError(409, "inventory_inconsistent",
                                     "the reservation for %r is gone" % order["product_id"])
                inventory = conn.execute(
                    "SELECT * FROM store_inventory WHERE product_id = ?", (order["product_id"],)
                ).fetchone()
                conn.execute(
                    "INSERT INTO store_inventory_movements (product_id, delta, reason, order_id,"
                    " on_hand_after, reserved_after, created_at_ms)"
                    " VALUES (?, ?, 'capture', ?, ?, ?, ?)",
                    (order["product_id"], -quantity, order_id, int(inventory["on_hand"]),
                     int(inventory["reserved"]), later),
                )
            sealed = self.storefront.vault.seal(
                _b64(raw), table="store_orders", column="delivery_sealed", subject=order_id
            )
            now = self.clock()
            conn.execute(
                "UPDATE store_orders SET status = 'fulfilled', delivery_sha256 = ?,"
                " delivery_sealed = ?, delivery_state = 'ready', fulfilled_at_ms = ?,"
                " updated_at_ms = ? WHERE order_id = ?",
                (hashlib.sha256(raw).hexdigest(), sealed, now, now, order_id),
            )
            self._event(conn, order_id, status, "fulfilled", "delivery sealed")
            progress = {"order_id": order_id, "status": "fulfilled",
                        "sku": str(order["sku"]), "fulfillment": fulfillment}
            if gift_card_id:
                progress["gift_card_id"] = gift_card_id
            self.booking.notify(str(order["pairwise_uid"]), "order_fulfilled",
                                order_id=order_id, payload=progress)
            fulfilled = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
            # The delivery echoes back to the admin caller only: for a gift
            # card this is the one moment the claim secret is readable, and
            # the merchant has to hand it to the buyer. Pulls stay one-shot
            # and sealed for everyone else.
            return {"idempotent": False, "order": self._order_view(dict(fulfilled)),
                    "delivery": delivery}

    def cancel(self, order_id: str) -> Dict[str, Any]:
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            if order["status"] == "cancelled":
                return {"idempotent": True, "order": self._order_view(dict(order))}
            if order["status"] != "authorized":
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only unpaid orders cancel" % (order_id, order["status"]))
            quantity = int(order["quantity"])
            fulfillment = str(order["fulfillment"])
            now = self.clock()
            detail = "reservation released"
            inventory = None
            if fulfillment in ("digital", "physical"):
                released = conn.execute(
                    "UPDATE store_inventory SET reserved = reserved - ?, updated_at_ms = ?"
                    " WHERE product_id = ? AND reserved >= ?",
                    (quantity, now, order["product_id"], quantity),
                ).rowcount
                if released != 1:
                    raise StoreError(409, "inventory_inconsistent", "the reservation is gone")
                inventory = conn.execute(
                    "SELECT * FROM store_inventory WHERE product_id = ?", (order["product_id"],)
                ).fetchone()
            elif fulfillment == "booking":
                hold = self.booking.release_for_order(conn, order_id)
                detail = "slot %s released" % (hold["slot_id"] if hold else "")
            else:
                detail = "gift card order cancelled before fulfilment"
            conn.execute("UPDATE store_orders SET status = 'cancelled', cancelled_at_ms = ?,"
                         " updated_at_ms = ? WHERE order_id = ?", (now, now, order_id))
            self._event(conn, order_id, "authorized", "cancelled", detail)
            self.booking.notify(
                str(order["pairwise_uid"]), "order_cancelled", order_id=order_id,
                payload={"order_id": order_id, "status": "cancelled",
                         "sku": str(order["sku"])})
            if inventory is not None:
                conn.execute(
                    "INSERT INTO store_inventory_movements (product_id, delta, reason, order_id,"
                    " on_hand_after, reserved_after, created_at_ms)"
                    " VALUES (?, ?, 'release', ?, ?, ?, ?)",
                    (order["product_id"], quantity, order_id, int(inventory["on_hand"]),
                     int(inventory["reserved"]), now),
                )
            if bool(getattr(self.config, "commercial_billing", False)) and self.ledger is not None:
                self._ledger_release(order_id, order)
            cancelled = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
            return {"idempotent": False, "order": self._order_view(dict(cancelled))}

    def refund(self, order_id: str, *, reason: str = "") -> Dict[str, Any]:
        reason = str(reason or "")[:500]
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            existing = conn.execute(
                "SELECT * FROM store_refunds WHERE order_id = ?", (order_id,)).fetchone()
            if existing is not None:
                return {"idempotent": True, "refund": dict(existing),
                        "order": self._order_view(dict(order))}
            status = str(order["status"])
            if status not in ("paid", "executing", "fulfilled"):
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; cancel unpaid orders instead" % (order_id, status))
            return self._refund_locked(conn, order, reason)

    def _refund_locked(self, conn: sqlite3.Connection, order: Dict[str, Any],
                       reason: str) -> Dict[str, Any]:
        """Reverse a settled order inside the caller's transaction, by kind.

        Stock returns only where stock was taken; a booking releases its slot;
        a gift-card-paid order puts the money back on the same card. The
        ``store_refunds`` row names whichever ledger transaction reversed it.
        """
        order_id = str(order["order_id"])
        status = str(order["status"])
        fulfillment = str(order["fulfillment"])
        quantity = int(order["quantity"])
        movement = 0
        movement_reason = ""
        if fulfillment in ("digital", "physical"):
            if status == "fulfilled":
                conn.execute(
                    "UPDATE store_inventory SET on_hand = on_hand + ?, updated_at_ms = ?"
                    " WHERE product_id = ?",
                    (quantity, self.clock(), order["product_id"]))
                movement = quantity
                movement_reason = "stock"
            else:
                released = conn.execute(
                    "UPDATE store_inventory SET reserved = reserved - ?, updated_at_ms = ?"
                    " WHERE product_id = ? AND reserved >= ?",
                    (quantity, self.clock(), order["product_id"], quantity),
                ).rowcount
                if released != 1:
                    raise StoreError(409, "inventory_inconsistent", "the reservation is gone")
                movement = -quantity
                movement_reason = "release"
        elif fulfillment == "booking":
            self.booking.release_for_order(conn, order_id)
            self.booking.revoke_checkin_tokens(conn, order_id)
        now = self.clock()
        payment_ref = str(order["payment_ref"] or "")
        ledger_txn = ""
        if payment_ref.startswith("giftcard:"):
            restored = self.giftcards.restore(
                conn, card_id=payment_ref.split(":", 1)[1], order_id=order_id)
            ledger_txn = restored["ledger_txn_id"]
        elif bool(getattr(self.config, "commercial_billing", False)) and self.ledger is not None:
            ledger_txn = self._ledger_refund(order_id, order, reason)
        refund_id = "rfd_%s" % secrets.token_hex(10)
        conn.execute(
            "INSERT INTO store_refunds (refund_id, order_id, amount_minor, currency,"
            " reason, ledger_txn_id, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (refund_id, order_id, int(order["total_minor"]), order["currency"],
             reason, ledger_txn, now),
        )
        conn.execute(
            "UPDATE store_orders SET status = 'refunded', refunded_at_ms = ?,"
            " updated_at_ms = ? WHERE order_id = ?", (now, now, order_id))
        self._event(conn, order_id, status, "refunded", reason or "refund")
        self.booking.notify(
            str(order["pairwise_uid"]), "order_refunded", order_id=order_id,
            payload={"order_id": order_id, "status": "refunded",
                     "amount_minor": int(order["total_minor"]),
                     "currency": str(order["currency"]), "reason": reason})
        if movement:
            inventory = conn.execute(
                "SELECT * FROM store_inventory WHERE product_id = ?", (order["product_id"],)
            ).fetchone()
            conn.execute(
                "INSERT INTO store_inventory_movements (product_id, delta, reason, order_id,"
                " on_hand_after, reserved_after, created_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (order["product_id"], movement, movement_reason, order_id,
                 int(inventory["on_hand"]), int(inventory["reserved"]), now),
            )
        refund_row = conn.execute(
            "SELECT * FROM store_refunds WHERE refund_id = ?", (refund_id,)).fetchone()
        refreshed = conn.execute(
            "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
        return {"idempotent": False, "refund": dict(refund_row),
                "order": self._order_view(dict(refreshed))}

    # ── booking lifecycle (buyer-side, anonymous) ───────────────────────────

    def reschedule(self, order_id: str, pairwise_uid: str, body: Dict[str, Any]) -> Dict[str, Any]:
        start_at_ms = body.get("start_at_ms")
        if isinstance(start_at_ms, bool) or not isinstance(start_at_ms, int):
            raise StoreError(400, "slot_required", "pass the new slot's start_at_ms")
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            if str(order["pairwise_uid"]) != str(pairwise_uid or ""):
                raise StoreError(404, "order_not_found", "no order %r for this caller" % order_id)
            if str(order["fulfillment"]) != "booking":
                raise StoreError(409, "not_a_booking_order",
                                 "order %r is not a booking" % order_id)
            status = str(order["status"])
            if status not in ("authorized", "paid", "executing"):
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only an active booking can move"
                                 % (order_id, status))
            product_id = str(order["product_id"])
            schedule = self.booking.require_schedule(product_id)
            old = self.booking.active_hold_for(conn, order_id)
            if old is None:
                raise StoreError(409, "slot_missing", "the order has no confirmed slot")
            if int(old["start_at_ms"]) == start_at_ms:
                raise StoreError(409, "slot_unchanged", "the order already owns this slot")
            hold = self.booking.confirm_new_hold(
                conn, product_id=product_id, schedule=schedule, start_at_ms=start_at_ms,
                quantity=int(order["quantity"]), order_id=order_id,
            )
            conn.execute(
                "UPDATE store_booking_holds SET status = 'released', updated_at_ms = ?"
                " WHERE hold_id = ? AND status = 'confirmed'",
                (self.clock(), old["hold_id"]))
            self.booking.revoke_checkin_tokens(conn, order_id)
            now = self.clock()
            conn.execute("UPDATE store_orders SET updated_at_ms = ? WHERE order_id = ?",
                         (now, order_id))
            self._event(conn, order_id, status, status,
                        "rescheduled %s -> %s" % (old["slot_id"], hold["slot_id"]))
            receipt = self.storefront.sign({
                "schema": "popopx.store.reschedule.v1",
                "order_id": order_id,
                "store_id": order["store_id"],
                "product_id": product_id,
                "slot_id": hold["slot_id"],
                "start_at_ms": int(hold["start_at_ms"]),
                "end_at_ms": int(hold["end_at_ms"]),
                "amount_minor": int(order["total_minor"]),
                "currency": order["currency"],
                "issued_at_ms": now,
            })
            payload: Dict[str, Any] = {
                "order_id": order_id,
                "slot_id": hold["slot_id"],
                "start_at_ms": int(hold["start_at_ms"]),
                "end_at_ms": int(hold["end_at_ms"]),
                "previous_slot_id": old["slot_id"],
            }
            if status in ("paid", "executing"):
                payload["checkin_token"] = self.booking.mint_checkin_token(
                    order_id, expires_at_ms=int(hold["end_at_ms"]) + 86_400_000)
            self.booking.notify(str(order["pairwise_uid"]), "booking_rescheduled",
                                order_id=order_id, payload=payload)
            refreshed = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
            return {"order": self._order_view(dict(refreshed)),
                    "slot": {"slot_id": hold["slot_id"],
                             "start_at_ms": int(hold["start_at_ms"]),
                             "end_at_ms": int(hold["end_at_ms"])},
                    "receipt": receipt}

    def cancel_booking(self, order_id: str, pairwise_uid: str) -> Dict[str, Any]:
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            if str(order["pairwise_uid"]) != str(pairwise_uid or ""):
                raise StoreError(404, "order_not_found", "no order %r for this caller" % order_id)
            if str(order["fulfillment"]) != "booking":
                raise StoreError(409, "not_a_booking_order",
                                 "order %r is not a booking" % order_id)
            status = str(order["status"])
            if status in ("cancelled", "refunded"):
                return {"idempotent": True, "order": self._order_view(dict(order))}
            if status == "authorized":
                hold = self.booking.release_for_order(conn, order_id)
                now = self.clock()
                conn.execute(
                    "UPDATE store_orders SET status = 'cancelled', cancelled_at_ms = ?,"
                    " updated_at_ms = ? WHERE order_id = ?", (now, now, order_id))
                self._event(conn, order_id, "authorized", "cancelled",
                            "slot %s released before payment"
                            % (hold["slot_id"] if hold else ""))
                if bool(getattr(self.config, "commercial_billing", False)) and self.ledger is not None:
                    self._ledger_release(order_id, dict(order))
                refreshed = conn.execute(
                    "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
                return {"idempotent": False, "order": self._order_view(dict(refreshed))}
            if status in ("paid", "executing"):
                hold = self.booking.active_hold_for(conn, order_id)
                if hold is None:
                    raise StoreError(409, "slot_missing", "the order has no confirmed slot")
                schedule = self.booking.require_schedule(str(order["product_id"]))
                cutoff_ms = int(hold["start_at_ms"]) \
                    - int(schedule["cancel_cutoff_minutes"]) * 60_000
                if self.clock() > cutoff_ms:
                    raise StoreError(
                        409, "cancel_window_closed",
                        "free cancellation closed %d minute(s) before the appointment"
                        % int(schedule["cancel_cutoff_minutes"]))
                return self._refund_locked(conn, order, "cancelled within the window")
            raise StoreError(409, "invalid_state",
                             "order %r is %s; a completed booking refunds through"
                             " the admin refund path" % (order_id, status))

    def checkin(self, token: str) -> Dict[str, Any]:
        with self.db.transaction() as conn:
            order_id = self.booking.consume_checkin_token(token)
            order = self._order_row(conn, order_id)
            if str(order["fulfillment"]) != "booking":
                raise StoreError(409, "not_a_booking_order",
                                 "order %r is not a booking" % order_id)
            if str(order["status"]) == "fulfilled":
                return {"idempotent": True, "order": self._order_view(dict(order))}
            if str(order["status"]) != "paid":
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only paid bookings check in"
                                 % (order_id, order["status"]))
            now = self.clock()
            conn.execute(
                "UPDATE store_orders SET status = 'fulfilled', fulfilled_at_ms = ?,"
                " updated_at_ms = ? WHERE order_id = ?", (now, now, order_id))
            self._event(conn, order_id, "paid", "fulfilled", "check-in consumed")
            refreshed = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
        return {"idempotent": False, "order": self._order_view(dict(refreshed))}

    # ── gift-card payment (buyer-side) ──────────────────────────────────────

    def pay_with_gift_card(self, order_id: str, pairwise_uid: str,
                           body: Dict[str, Any]) -> Dict[str, Any]:
        card_id = str(body.get("card_id") or "").strip()
        with self.db.transaction() as conn:
            order = self._order_row(conn, order_id)
            if str(order["pairwise_uid"]) != str(pairwise_uid or ""):
                raise StoreError(404, "order_not_found", "no order %r for this caller" % order_id)
            status = str(order["status"])
            payment_ref = str(order["payment_ref"] or "")
            if status in ("paid", "executing", "fulfilled", "refunded"):
                if card_id and payment_ref == "giftcard:%s" % card_id:
                    return {"idempotent": True, "order": self._order_view(dict(order))}
                raise StoreError(409, "already_paid", "order %r already settled" % order_id)
            if status != "authorized":
                raise StoreError(409, "invalid_state",
                                 "order %r is %s; only authorized orders settle"
                                 % (order_id, status))
            total = int(order["total_minor"])
            now = self.clock()
            if not card_id:
                candidates = conn.execute(
                    "SELECT card_id FROM store_gift_cards WHERE holder_uid = ?"
                    " AND store_id = ? AND status IN ('claimed','partially_redeemed')"
                    " AND balance_minor >= ? AND expires_at_ms > ?"
                    " ORDER BY expires_at_ms, issued_at_ms",
                    (pairwise_uid, order["store_id"], total, now),
                ).fetchall()
                if not candidates:
                    raise StoreError(409, "no_gift_card_balance",
                                     "no claimed card of this store covers %d minor units"
                                     % total)
                card_id = str(candidates[0][0])
            card = self.giftcards.redeem(
                conn, card_id=card_id, holder_uid=pairwise_uid,
                store_id=str(order["store_id"]), amount_minor=total, order_id=order_id)
            conn.execute(
                "UPDATE store_orders SET status = 'paid', payment_ref = ?, paid_at_ms = ?,"
                " updated_at_ms = ? WHERE order_id = ?",
                ("giftcard:%s" % card_id, now, now, order_id))
            self._event(conn, order_id, "authorized", "paid",
                        "paid with gift card %s" % card_id)
            if bool(getattr(self.config, "commercial_billing", False)) and self.ledger is not None:
                # The submitted order reserved quota; the card pays instead.
                self._ledger_release(order_id, dict(order))
            self._after_paid(conn, order_id, dict(order))
            self.booking.notify(
                str(order["pairwise_uid"]), "order_paid", order_id=order_id,
                payload={"order_id": order_id, "status": "paid", "sku": str(order["sku"]),
                         "total_minor": int(order["total_minor"]),
                         "currency": str(order["currency"]), "method": "gift_card"})
            paid = conn.execute(
                "SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
            return {"idempotent": False, "order": self._order_view(dict(paid)),
                    "card": card}

    # ── anonymous notifications, schedules, cards ──────────────────────────

    def notifications(self, pairwise_uid: str, limit: int = 50) -> List[Dict[str, Any]]:
        return self.booking.pending_notifications(pairwise_uid, limit)

    def set_booking_schedule(self, product_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.booking.set_schedule(product_id, body)

    def booking_schedule(self, product_id: str) -> Dict[str, Any]:
        schedule = self.booking.schedule(product_id)
        if schedule is None:
            raise StoreError(404, "schedule_missing",
                             "no schedule for product %r" % product_id)
        return schedule

    def booking_slots(self, product_id: str, *, from_ms: Optional[int] = None,
                      days: int = 14, limit: int = 120) -> Dict[str, Any]:
        return self.booking.slots(product_id, from_ms=from_ms, days=days, limit=limit)

    def claim_gift_card(self, claim_secret: Any, pairwise_uid: Any) -> Dict[str, Any]:
        return self.giftcards.claim(claim_secret, pairwise_uid)

    def gift_card(self, card_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,))
        if row is None:
            raise StoreError(404, "gift_card_unknown", "no such gift card")
        return self.giftcards.card_view(row)

    def gift_cards(self, *, status: Optional[str] = None,
                   limit: int = 100) -> List[Dict[str, Any]]:
        return self.giftcards.list_cards(status=status, limit=limit)

    # ── buyer-side reads ────────────────────────────────────────────────────

    def order_public(self, order_id: str, pairwise_uid: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if row is None or row["pairwise_uid"] != str(pairwise_uid or ""):
            raise StoreError(404, "order_not_found", "no order %r for this caller" % order_id)
        return self._order_view(dict(row))

    def pull_delivery(self, order_id: str, pairwise_uid: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if row is None or row["pairwise_uid"] != str(pairwise_uid or ""):
            raise StoreError(404, "order_not_found", "no order %r for this caller" % order_id)
        if row["delivery_state"] == "delivered":
            raise StoreError(409, "already_delivered", "the delivery was already collected")
        if row["status"] != "fulfilled" or row["delivery_state"] != "ready" or not row["delivery_sealed"]:
            raise StoreError(409, "delivery_not_ready", "the delivery is not ready yet")
        try:
            sealed_payload = self.storefront.vault.open(
                row["delivery_sealed"], table="store_orders",
                column="delivery_sealed", subject=order_id,
            )
            raw = ed25519.b64decode(sealed_payload)
            delivery = json.loads(raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 — a broken seal is a 503, not a traceback
            raise StoreError(503, "delivery_unreadable", str(exc)) from None
        with self.db.transaction():
            wiped = self.db.execute(
                "UPDATE store_orders SET delivery_sealed = '', delivery_state = 'delivered',"
                " updated_at_ms = ? WHERE order_id = ? AND delivery_state = 'ready'",
                (self.clock(), order_id),
            )
            if wiped != 1:
                raise StoreError(409, "already_delivered", "the delivery was already collected")
        return {
            "delivery": delivery,
            "delivery_sha256": row["delivery_sha256"],
            "order_id": order_id,
        }

    def submit_address(self, order_id: str, pairwise_uid: str, address: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(address, dict) or not address:
            raise StoreError(400, "address_required", "pass a non-empty address object")
        raw = ed25519.canonical_json(address)
        if len(raw) > 4096:
            raise StoreError(400, "address_too_large", "the address payload exceeds 4 KiB")
        row = self.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if row is None or row["pairwise_uid"] != str(pairwise_uid or ""):
            raise StoreError(404, "order_not_found", "no order %r for this caller" % order_id)
        if row["fulfillment"] != "physical":
            raise StoreError(409, "not_a_physical_order", "this order needs no shipping address")
        if row["status"] not in ("authorized", "paid", "executing"):
            raise StoreError(409, "invalid_state", "order %r is %s" % (order_id, row["status"]))
        sealed = self.storefront.vault.seal(
            _b64(raw), table="store_orders", column="address_sealed", subject=order_id
        )
        with self.db.transaction():
            self.db.execute(
                "UPDATE store_orders SET address_sealed = ?, delivery_state = 'address_pending',"
                " updated_at_ms = ? WHERE order_id = ?", (sealed, self.clock(), order_id))
        return {"ok": True, "order_id": order_id, "address_sealed": True}

    def reveal_address(self, order_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if row is None:
            raise StoreError(404, "order_not_found", "no order %r" % order_id)
        if not row["address_sealed"] or int(row["address_revealed"]) == 1:
            raise StoreError(409, "address_unavailable",
                             "no unrevealed address for this order")
        try:
            raw = ed25519.b64decode(self.storefront.vault.open(
                row["address_sealed"], table="store_orders",
                column="address_sealed", subject=order_id))
            address = json.loads(raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise StoreError(503, "address_unreadable", str(exc)) from None
        with self.db.transaction() as conn:
            wiped = conn.execute(
                "UPDATE store_orders SET address_sealed = '', address_revealed = 1,"
                " updated_at_ms = ? WHERE order_id = ? AND address_revealed = 0",
                (self.clock(), order_id),
            ).rowcount
            if wiped != 1:
                raise StoreError(409, "address_unavailable", "the address was already revealed")
            self._event(conn, order_id, row["status"], row["status"], "address revealed once")
        return {"order_id": order_id, "address": address, "sha256": hashlib.sha256(raw).hexdigest()}

    # ── self-hosted crypto gateway channels ─────────────────────────────────

    def gateway_channels(self, order_id: str) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM store_crypto_channels WHERE order_id = ?"
            " ORDER BY created_at_ms, channel_id", (order_id,))
        return [_channel_view(dict(row)) for row in rows]

    def crypto_invoices(self, limit: int = 20) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 20), 200))
        rows = self.db.query(
            "SELECT c.*, o.status AS order_status FROM store_crypto_channels c"
            " JOIN store_orders o ON o.order_id = c.order_id"
            " ORDER BY c.created_at_ms DESC, c.channel_id DESC LIMIT ?", (limit,))
        return [
            {
                "order_id": row["order_id"],
                "asset": row["asset"],
                "coin": row["crypto"],
                "network": row["network"],
                "amount_crypto": row["amount_crypto"],
                "paid_amount_crypto": row["paid_amount_crypto"],
                "currency": row["currency"],
                "amount_fiat": row["amount_fiat"],
                "status": row["status"],
                "order_status": row["order_status"],
                "created_at_ms": int(row["created_at_ms"]),
                "paid_at_ms": int(row["paid_at_ms"]) if row["paid_at_ms"] else None,
            }
            for row in rows
        ]

    def checkout_view(self, order_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if row is None:
            raise StoreError(404, "order_not_found", "no order %r" % order_id)
        profile = self.storefront.profile() or {}
        channels = list(self._channels_for(_view_row(row)))
        return {
            "order_id": row["order_id"],
            "store_name": str(profile.get("name") or ""),
            "sku": row["sku"],
            "quantity": int(row["quantity"]),
            "total_minor": int(row["total_minor"]),
            "currency": row["currency"],
            "status": row["status"],
            "payment_method": row["payment_method"],
            "payment_channels": channels,
            "checkout_url": "/checkout/%s" % row["order_id"],
            "expires_at_ms": max(
                [int(c["expires_at_ms"]) for c in channels] or [int(row["created_at_ms"])]),
        }

    def ensure_gateway_channels(self, order: Dict[str, Any]) -> List[Dict[str, Any]]:
        order_id = str(order["order_id"])
        existing = self.gateway_channels(order_id)
        if existing:
            return existing
        if self.gateway is None:
            raise StoreError(409, "gateway_not_configured",
                             "the self-hosted crypto gateway adapter is not wired")
        binding = self.storefront.gateway_binding()
        if binding is None or not binding.get("api_key"):
            raise StoreError(409, "gateway_not_configured",
                             "安全收款服务尚未启用，请点击一键启用")
        profile = self.storefront.profile() or {}
        base = str(
            getattr(self.config, "public_base_url", "") or profile.get("public_base_url") or ""
        ).strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise StoreError(409, "public_base_url_missing",
                             "配置公网/内网访问地址后才能接收收款回调")
        callback_url = base + CRYPTO_CALLBACK_PATH
        fiat = str(order["currency"] or "USD").upper()
        amount_fiat = str(
            (Decimal(int(order["total_minor"])) / Decimal(100)).quantize(Decimal("0.01"))
        )
        assets = binding.get("enabled_assets") or self.storefront.payment_config().get(
            "gateway_enabled_assets") or list(DEFAULT_GATEWAY_ASSETS)
        created: List[Dict[str, Any]] = []
        first_error: Optional[StoreError] = None
        for asset in assets:
            if asset not in ASSET_CATALOG:
                continue
            external_id = "%s:%s" % (order_id, asset)
            try:
                invoice = self.gateway.create_invoice(
                    asset, order_id=order_id, external_id=external_id,
                    fiat=fiat, amount=amount_fiat, callback_url=callback_url,
                )
            except StoreError as exc:
                if first_error is None or exc.code == "gateway_auth_failed":
                    first_error = exc
                continue
            created.append(invoice)
        if not created:
            if first_error is not None:
                raise first_error
            raise StoreError(502, "gateway_unavailable", "链上收款网关暂时不可用，请稍后重试")
        now = self.clock()
        inserted = 0
        with self.db.transaction() as conn:
            for invoice in created:
                inserted += conn.execute(
                    "INSERT OR IGNORE INTO store_crypto_channels ("
                    " channel_id, order_id, asset, crypto, network, address,"
                    " payment_uri, amount_crypto, amount_fiat, currency, external_id,"
                    " status, expires_at_ms, created_at_ms)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
                    ("ch_%s" % secrets.token_hex(10), order_id, invoice["asset"],
                     invoice["coin"], invoice["network"], invoice["address"],
                     invoice["payment_uri"], invoice["amount_crypto"],
                     invoice["amount_fiat"], invoice["currency"],
                     invoice["external_id"], int(invoice["expires_at_ms"]), now),
                ).rowcount
        channels = self.gateway_channels(order_id)
        if inserted > 0:
            self.booking.notify(
                str(order["pairwise_uid"]), "order_awaiting_payment", order_id=order_id,
                payload={"order_id": order_id, "status": "authorized",
                         "sku": str(order["sku"]),
                         "total_minor": int(order["total_minor"]),
                         "currency": str(order["currency"]),
                         "checkout_url": "/checkout/%s" % order_id,
                         "payment_channels": channels},
            )
        return channels

    def _channels_for(self, row: Dict[str, Any]) -> List[Dict[str, Any]]:
        if str(row.get("payment_method") or "") != "selfhosted_crypto":
            return []
        return self.gateway_channels(str(row["order_id"]))

    def _audit_gateway(self, reason: str, *, order_id: str = "",
                       external_id: str = "", asset: str = "") -> None:
        try:
            with self.db.transaction():
                self.db.execute(
                    "INSERT INTO store_crypto_webhook_audit"
                    " (ts_ms, order_id, external_id, asset, reason) VALUES (?, ?, ?, ?, ?)",
                    (self.clock(), order_id[:64], external_id[:128], asset[:32], reason[:64]),
                )
        except Exception:
            pass

    def handle_crypto_gateway_callback(
        self,
        raw_body: bytes,
        *,
        api_key_header: str = "",
        timestamp_header: str = "",
        signature_header: str = "",
    ) -> Dict[str, Any]:
        """Verify and idempotently settle a self-hosted crypto gateway event.

        The callback must carry the merchant's API key (constant-time compare),
        a unix-seconds timestamp within five minutes, and HMAC-SHA256 over
        ``"{ts}." + raw_body`` using the sealed webhook verification key. Only
        ``paid: true`` with matching asset, fiat currency and a credited amount
        at least equal to the invoice amount settles; duplicates answer 202
        ignored without re-fulfilling or re-notifying. Audit rows store only a
        sanitized reason code and opaque ids.
        """
        expected_key = self.storefront.gateway_api_key()
        provided_key = str(api_key_header or "")
        if not expected_key or not provided_key or not hmac.compare_digest(
                expected_key.encode("utf-8"), provided_key.encode("utf-8")):
            self._audit_gateway("bad_api_key")
            raise StoreError(401, "invalid_api_key", "callback authentication failed")
        try:
            timestamp = int(str(timestamp_header or "").strip())
        except (TypeError, ValueError):
            self._audit_gateway("stale_timestamp")
            raise StoreError(401, "invalid_timestamp", "callback timestamp is missing or invalid") from None
        now_seconds = int(self.clock()) // 1000
        if abs(now_seconds - timestamp) > _CALLBACK_TOLERANCE_SECONDS:
            self._audit_gateway("stale_timestamp")
            raise StoreError(401, "invalid_timestamp", "callback timestamp is outside the window")
        secret = self.storefront.gateway_webhook_secret()
        provided_sig = str(signature_header or "").strip().lower()
        if not secret or len(provided_sig) != 64:
            self._audit_gateway("bad_signature")
            raise StoreError(401, "invalid_signature", "callback signature does not verify")
        expected_sig = hmac.new(
            secret.encode("utf-8"),
            ("%d." % timestamp).encode("ascii") + raw_body,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            self._audit_gateway("bad_signature")
            raise StoreError(401, "invalid_signature", "callback signature does not verify")
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, ValueError):
            self._audit_gateway("invalid_payload")
            raise StoreError(400, "invalid_json", "the callback body is not JSON") from None
        if not isinstance(body, dict):
            self._audit_gateway("invalid_payload")
            raise StoreError(400, "invalid_json", "the callback body must be an object")
        external_id = str(body.get("external_id") or "").strip()
        if str(body.get("status") or "").lower() == "unconfirmed" and "paid" not in body:
            self._audit_gateway("ignored_unconfirmed", external_id=external_id)
            return {"accepted": True, "ignored": True, "reason": "unconfirmed", "order": None}
        if not external_id:
            self._audit_gateway("invalid_payload")
            raise StoreError(400, "invalid_payload", "external_id is required")
        channel = self.db.query_one(
            "SELECT * FROM store_crypto_channels WHERE external_id = ?", (external_id,))
        if channel is None:
            self._audit_gateway("unknown_invoice", external_id=external_id)
            raise StoreError(404, "unknown_invoice", "callback does not match an active invoice")
        order_id = str(channel["order_id"])
        asset = str(channel["asset"])
        if str(body.get("crypto") or "").strip().upper() != str(channel["crypto"]).strip().upper():
            self._audit_gateway("asset_mismatch", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(400, "asset_mismatch", "callback asset does not match the invoice")
        if str(body.get("fiat") or "").strip().upper() != str(channel["currency"]).strip().upper():
            self._audit_gateway("currency_mismatch", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(400, "currency_mismatch", "callback currency does not match the invoice")
        status_name = str(body.get("status") or "").upper()
        if body.get("paid") is not True or status_name not in ("PAID", "OVERPAID"):
            self._audit_gateway("unpaid", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(409, "payment_not_complete", "payment is not confirmed complete")
        try:
            paid_amount = Decimal(str(body.get("balance_crypto")))
            due_amount = Decimal(str(channel["amount_crypto"]))
        except (InvalidOperation, ValueError, TypeError):
            self._audit_gateway("amount_mismatch", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(400, "amount_mismatch", "paid amount is unreadable") from None
        if paid_amount < due_amount:
            self._audit_gateway("amount_mismatch", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(400, "amount_mismatch",
                             "paid amount is below the invoice amount")
        txid = ""
        transactions = body.get("transactions") if isinstance(body.get("transactions"), list) else []
        for item in transactions:
            if not isinstance(item, dict) or not item.get("txid"):
                continue
            if item.get("trigger") or not txid:
                txid = str(item["txid"])
        payment_ref = ("selfhosted_crypto:%s" % (txid or external_id))[:200]
        order_row = self.db.query_one(
            "SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if order_row is None:
            self._audit_gateway("unknown_invoice", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(404, "order_not_found", "the invoice order no longer exists")
        if str(channel["status"]) == "paid":
            self._audit_gateway("duplicate", order_id=order_id,
                                external_id=external_id, asset=asset)
            return {"accepted": True, "ignored": True, "reason": "duplicate",
                    "order": self._order_view(dict(order_row))}
        order_status = str(order_row["status"])
        if order_status in ("paid", "executing", "fulfilled", "refunded"):
            with self.db.transaction():
                self.db.execute(
                    "UPDATE store_crypto_channels SET status = 'paid',"
                    " paid_amount_crypto = ?, paid_txid = ?, paid_at_ms = ?"
                    " WHERE order_id = ? AND asset = ? AND status = 'pending'",
                    (str(paid_amount), txid, self.clock(), order_id, asset),
                )
            self._audit_gateway("duplicate", order_id=order_id,
                                external_id=external_id, asset=asset)
            return {"accepted": True, "ignored": True, "reason": "duplicate",
                    "order": self._order_view(dict(order_row))}
        if order_status != "authorized":
            self._audit_gateway("invalid_order_state", order_id=order_id,
                                external_id=external_id, asset=asset)
            raise StoreError(409, "invalid_order_state", "order is not awaiting payment")
        try:
            result = self.record_payment(
                order_id, payment_ref=payment_ref, provider="selfhosted_crypto")
        except StoreError as exc:
            if exc.code == "already_paid":
                self._audit_gateway("duplicate", order_id=order_id,
                                    external_id=external_id, asset=asset)
                fresh = self.db.query_one(
                    "SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
                return {"accepted": True, "ignored": True, "reason": "duplicate",
                        "order": self._order_view(dict(fresh)) if fresh else None}
            raise
        with self.db.transaction():
            self.db.execute(
                "UPDATE store_crypto_channels SET status = 'paid',"
                " paid_amount_crypto = ?, paid_txid = ?, paid_at_ms = ?"
                " WHERE order_id = ? AND asset = ? AND status = 'pending'",
                (str(paid_amount), txid, self.clock(), order_id, asset),
            )
        ignored = bool(result.get("idempotent"))
        self._audit_gateway("duplicate" if ignored else "accepted", order_id=order_id,
                            external_id=external_id, asset=asset)
        payout = None
        if not ignored and hasattr(self.gateway, "auto_payout"):
            try:
                payout = self.gateway.auto_payout(order_id, asset, str(paid_amount))
            except StoreError:
                payout = None
        return {"accepted": True, "ignored": ignored,
                "reason": "duplicate" if ignored else "", "order": result["order"],
                "payout": payout}


    def handle_payment_callback(
        self,
        raw_body: bytes,
        signature_header: str,
        *,
        btcpay_signature: str = "",
    ) -> Dict[str, Any]:
        config = self.storefront.payment_config()
        provider = config["provider"]
        btcpay_mode = provider == "btcpay" and bool(str(btcpay_signature or "").strip())
        if provider != "sandbox":
            verified = (
                self.verify_btcpay_signature(raw_body, btcpay_signature)
                if btcpay_mode
                else self.verify_webhook_signature(raw_body, signature_header)
            )
            if not verified:
                raise StoreError(401, "invalid_signature",
                                 "the payment callback signature does not verify")
        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, ValueError):
            raise StoreError(400, "invalid_json", "the callback body is not JSON") from None
        if not isinstance(body, dict):
            raise StoreError(400, "invalid_json", "the callback body must be an object")
        if btcpay_mode:
            event_type = str(body.get("type") or body.get("event") or "")
            if event_type != "InvoiceSettled":
                return {"ignored": True, "event": event_type, "order": None}
            configured_store = str(config.get("btcpay_store_id") or "")
            event_store = str(body.get("storeId") or body.get("store_id") or "")
            if configured_store and event_store and event_store != configured_store:
                raise StoreError(400, "store_mismatch",
                                 "the webhook storeId does not match this store")
            metadata = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
            order_id = str(
                metadata.get("orderId") or metadata.get("order_id")
                or body.get("order_id") or body.get("orderId") or ""
            )
            if not order_id:
                raise StoreError(400, "order_id_required", "order_id is required")
            invoice_id = str(body.get("invoiceId") or body.get("invoice_id") or "")
            payment_ref = (
                "btcpay:%s" % invoice_id if invoice_id
                else "btcpay:%s" % secrets.token_hex(8)
            )
            return self.record_payment(order_id, payment_ref=payment_ref, provider="btcpay")
        if str(body.get("event") or "paid") != "paid":
            raise StoreError(400, "unsupported_event", "only the paid event is consumed")
        order_id = str(body.get("order_id") or "")
        if not order_id:
            raise StoreError(400, "order_id_required", "order_id is required")
        payment_ref = str(body.get("payment_ref") or ("%s:%s" % (provider, secrets.token_hex(8))))
        return self.record_payment(order_id, payment_ref=payment_ref, provider=provider)

    def verify_webhook_signature(self, raw_body: bytes, header: str) -> bool:
        """``X-Popopx-Signature: t=<ms>,v1=<hex>`` — the connector scheme, reused."""
        secret = self.storefront.payment_secret()
        if not secret or not header:
            return False
        parts = {}
        for item in str(header).split(","):
            if "=" in item:
                name, value = item.split("=", 1)
                parts[name.strip()] = value.strip()
        try:
            timestamp = int(parts.get("t", ""))
            provided = parts.get("v1", "")
        except ValueError:
            return False
        if abs(self.clock() - timestamp) > _CALLBACK_TOLERANCE_SECONDS * 1000:
            return False
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, provided)

    def verify_btcpay_signature(self, raw_body: bytes, header: str) -> bool:
        """``BTCPay-Sig: sha256=<hex>`` over the exact raw webhook bytes."""
        secret = self.storefront.payment_secret()
        provided = str(header or "").strip()
        if not secret or not provided:
            return False
        if "=" in provided:
            algorithm, value = provided.split("=", 1)
            if algorithm.strip().lower() != "sha256":
                return False
            provided = value.strip()
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, provided.lower())

    # ── admin reads ─────────────────────────────────────────────────────────

    def order(self, order_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
        if row is None:
            raise StoreError(404, "order_not_found", "no order %r" % order_id)
        return self._order_view(dict(row))

    def orders(self, limit: int = 100, status: str = "") -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 1000))
        if status:
            rows = self.db.query(
                "SELECT * FROM store_orders WHERE status = ? ORDER BY created_at_ms DESC LIMIT ?",
                (status, limit))
        else:
            rows = self.db.query(
                "SELECT * FROM store_orders ORDER BY created_at_ms DESC LIMIT ?", (limit,))
        return [self._order_view(dict(row)) for row in rows]

    def events(self, order_id: str) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM store_order_events WHERE order_id = ? ORDER BY event_id", (order_id,))
        return [dict(row) for row in rows]

    # ── approval tokens ─────────────────────────────────────────────────────

    def _mint_approval(self, terms: Dict[str, Any]) -> str:
        payload = dict(terms, schema=APPROVAL_SCHEMA)
        body = ed25519.canonical_json(payload)
        mac = hmac.new(self.approval_key, _APPROVAL_DOMAIN + body, hashlib.sha256).digest()
        return APPROVAL_PREFIX + _b64(body) + "." + _b64(mac)

    def _verify_approval(self, token: str, quote: sqlite3.Row) -> bool:
        if not token.startswith(APPROVAL_PREFIX):
            return False
        parts = token[len(APPROVAL_PREFIX):].split(".")
        if len(parts) != 2:
            return False
        try:
            body = ed25519.b64decode(parts[0])
            mac = ed25519.b64decode(parts[1])
        except ed25519.PublicKeyError:
            return False
        expected = hmac.new(self.approval_key, _APPROVAL_DOMAIN + body, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, mac):
            return False
        if hashlib.sha256(token.encode("utf-8")).hexdigest() != quote["approval_hash"]:
            return False
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return False
        return (
            payload.get("schema") == APPROVAL_SCHEMA
            and payload.get("quote_id") == quote["quote_id"]
            and payload.get("store_id") == quote["store_id"]
            and payload.get("pairwise_uid") == quote["pairwise_uid"]
            and payload.get("total_minor") == int(quote["total_minor"])
            and payload.get("currency") == quote["currency"]
            and payload.get("expires_at_ms") == int(quote["expires_at_ms"])
        )

    # ── ledger bridges ──────────────────────────────────────────────────────

    def wallet_id_for(self, pairwise_uid: str) -> str:
        return "quota:%s" % pairwise_uid

    def _ledger_reserve(self, order_id: str, quote: sqlite3.Row) -> None:
        from app.billing_service import LedgerError

        wallet_id = self.wallet_id_for(quote["pairwise_uid"])
        try:
            self.ledger.reserve(wallet_id, int(quote["total_minor"]), order_id=order_id,
                                currency=quote["currency"],
                                detail={"sku": quote["sku"], "quantity": int(quote["quantity"])})
        except LedgerError as exc:
            if exc.code == "unknown_wallet":
                raise StoreError(402, "quota_wallet_missing",
                                 "commercial billing is on; grant a quota wallet for this caller first") from None
            if exc.code == "insufficient_funds":
                raise StoreError(402, "quota_exhausted", exc.detail) from None
            raise StoreError(409, "ledger_%s" % exc.code, exc.detail) from None
        self.db.execute(
            "INSERT INTO ledger_pricing_snapshots (snapshot_id, sku, order_id,"
            " unit_price_minor, quantity, total_minor, currency, captured_at_ms)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("ps_%s" % order_id, quote["sku"], order_id, int(quote["unit_price_minor"]),
             int(quote["quantity"]), int(quote["total_minor"]), quote["currency"], self.clock()),
        )

    def _ledger_capture(self, order_id: str, order: sqlite3.Row) -> None:
        from app.billing_service import LedgerError

        try:
            self.ledger.capture(self.wallet_id_for(order["pairwise_uid"]),
                                int(order["total_minor"]), order_id=order_id,
                                currency=order["currency"])
        except LedgerError as exc:
            raise StoreError(409, "ledger_%s" % exc.code, exc.detail) from None

    def _ledger_release(self, order_id: str, order: sqlite3.Row) -> None:
        from app.billing_service import LedgerError

        try:
            self.ledger.release(self.wallet_id_for(order["pairwise_uid"]),
                                int(order["total_minor"]), order_id=order_id,
                                currency=order["currency"])
        except LedgerError as exc:
            raise StoreError(409, "ledger_%s" % exc.code, exc.detail) from None

    def _ledger_refund(self, order_id: str, order: sqlite3.Row, reason: str) -> str:
        from app.billing_service import LedgerError

        try:
            result = self.ledger.refund(self.wallet_id_for(order["pairwise_uid"]),
                                        int(order["total_minor"]), order_id=order_id,
                                        currency=order["currency"], reason=reason)
        except LedgerError as exc:
            raise StoreError(409, "ledger_%s" % exc.code, exc.detail) from None
        return str(result["transaction"]["txn_id"])

    # ── internals ───────────────────────────────────────────────────────────

    def _order_row(self, conn: sqlite3.Connection, order_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM store_orders WHERE order_id = ?", (order_id,)).fetchone()
        if row is None:
            raise StoreError(404, "order_not_found", "no order %r" % order_id)
        return row

    def _event(self, conn: sqlite3.Connection, order_id: str, from_status: str,
               to_status: str, detail: str) -> None:
        conn.execute(
            "INSERT INTO store_order_events (order_id, from_status, to_status, detail,"
            " created_at_ms) VALUES (?, ?, ?, ?, ?)",
            (order_id, from_status, to_status, str(detail or "")[:500], self.clock()),
        )

    def _after_paid(self, conn: sqlite3.Connection, order_id: str,
                    order: Dict[str, Any]) -> None:
        """A paid booking earns its one-time check-in credential, via the outbox.

        The token rides the anonymous notification queue instead of any phone
        or e-mail: the buyer pulls it with the same ``pairwise_uid`` the order
        was placed under, and only its SHA-256 stays in the database.
        """
        if str(order["fulfillment"]) != "booking":
            return
        hold = self.booking.active_hold_for(conn, order_id)
        if hold is None:
            return
        token = self.booking.mint_checkin_token(
            order_id, expires_at_ms=int(hold["end_at_ms"]) + 86_400_000)
        self.booking.notify(
            str(order["pairwise_uid"]), "booking_checkin", order_id=order_id,
            payload={"order_id": order_id, "slot_id": hold["slot_id"],
                     "start_at_ms": int(hold["start_at_ms"]),
                     "end_at_ms": int(hold["end_at_ms"]),
                     "checkin_token": token},
        )

    def _order_view(self, row: Dict[str, Any]) -> Dict[str, Any]:
        instructions = None
        if row["payment_method"] == "direct_address":
            instructions = self.storefront.direct_payment_instructions()
        view_row = _view_row(row)
        channels = self._channels_for(view_row)
        return {
            "order_id": row["order_id"],
            "quote_id": row["quote_id"],
            "store_id": row["store_id"],
            "pairwise_uid": row["pairwise_uid"],
            "sku": row["sku"],
            "product_id": row["product_id"],
            "quantity": int(row["quantity"]),
            "unit_price_minor": int(row["unit_price_minor"]),
            "total_minor": int(row["total_minor"]),
            "currency": row["currency"],
            "payment_method": row["payment_method"],
            "payment_instructions": instructions,
            "payment_channels": channels,
            "checkout_url": ("/checkout/%s" % row["order_id"]
                             if row["payment_method"] == "selfhosted_crypto" else ""),
            "fulfillment": row["fulfillment"],
            "status": row["status"],
            "payment_ref": row["payment_ref"],
            "delivery_sha256": row["delivery_sha256"],
            "delivery_state": row["delivery_state"],
            "address_received": bool(row["address_sealed"]) or int(row["address_revealed"]) == 1,
            "address_revealed": int(row["address_revealed"]) == 1,
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }


def _view_row(row: Any) -> Dict[str, Any]:
    if isinstance(row, dict):
        return row
    return {key: row[key] for key in row.keys()}


def _channel_view(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "asset": row["asset"],
        "coin": row["crypto"],
        "network": row["network"],
        "address": row["address"],
        "amount_crypto": row["amount_crypto"],
        "paid_amount_crypto": row["paid_amount_crypto"],
        "amount_fiat": row["amount_fiat"],
        "currency": row["currency"],
        "payment_uri": row["payment_uri"],
        "expires_at_ms": int(row["expires_at_ms"]),
        "status": row["status"],
        "paid_at_ms": int(row["paid_at_ms"]) if row["paid_at_ms"] else None,
    }


def _pairwise(value: Any) -> str:
    text = str(value or "").strip()
    if not _PAIRWISE.match(text):
        raise StoreError(400, "invalid_pairwise_uid",
                         "pairwise_uid must be 8..128 chars of [A-Za-z0-9_-]")
    return text


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def self_test() -> List[str]:
    """Quote → approve → order → pay → fulfil → deliver → refund, plus refusals."""
    import tempfile
    from pathlib import Path
    from types import SimpleNamespace

    from app.billing_service import PlatformLedger
    from commerce.storefront import Storefront

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("trading self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except StoreError as exc:
            if exc.code != code:
                raise AssertionError(
                    "trading self_test: %s raised %r, expected %r" % (name, exc.code, code)
                ) from None
        else:
            raise AssertionError("trading self_test: %s was accepted" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-trading-") as tmp:
        now = [1_700_000_000_000]
        clock = lambda: now[0]

        def make_node(name: str, billing: bool):
            config = SimpleNamespace(
                store_quote_ttl_seconds=900,
                store_approval_key="",
                admin_token="trading-self-test-admin-token",
                commercial_billing=billing,
            )
            db = Database(Path(tmp) / ("%s.db" % name))
            counter = [0]

            def secrets_for(size: int) -> bytes:
                counter[0] += 1
                return hashlib.sha256(("%s-%d" % (name, counter[0])).encode()).digest()[:size]

            front = Storefront(db, config, secret_factory=secrets_for, clock=clock)
            ledger = PlatformLedger(db, clock=clock)
            engine = TradingEngine(db, config, front, ledger=ledger, clock=clock)
            front.set_profile({
                "name": "Node %s" % name, "currency": "USD",
                "payment_methods": "sandbox,webhook", "status": "open",
                "public_base_url": "https://%s.example.com" % name,
            })
            product = front.upsert_product({
                "sku": "widget-1", "name": "Widget", "price_minor": 1000, "stock": 5})
            return db, front, ledger, engine, product

        db, front, ledger, engine, product = make_node("alpha", billing=False)
        try:
            pairwise = "pw_agent_alpha"
            quote = engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1",
                                         "quantity": 2})
            check("a_quote_is_signed_and_verifiable",
                  ed25519.verify(bytes.fromhex(quote["public_key"]),
                                 ed25519.b64decode(quote["payload_b64"]),
                                 ed25519.b64decode(quote["signature_b64"])))
            payload = json.loads(ed25519.b64decode(quote["payload_b64"]))
            check("the_quote_prices_from_the_store_record",
                  payload["unit_price_minor"] == 1000 and payload["total_minor"] == 2000)
            check("the_quote_names_the_caller_and_never_a_consumer_record",
                  payload["pairwise_uid"] == pairwise
                  and db.scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'users'") == 0)

            refuses("a_short_pairwise_uid_is_refused", "invalid_pairwise_uid",
                    lambda: engine.create_quote({"pairwise_uid": "short", "sku": "widget-1"}))
            refuses("an_unknown_sku_is_refused", "product_not_found",
                    lambda: engine.create_quote({"pairwise_uid": pairwise, "sku": "nope"}))
            refuses("a_quantity_over_stock_is_refused", "insufficient_stock",
                    lambda: engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1",
                                                 "quantity": 99}))
            refuses("an_unlisted_payment_method_is_refused", "payment_method_unsupported",
                    lambda: engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1",
                                                 "payment_method": "btcpay"}))

            # Tampering with the signed amount must fail before any row moves.
            tampered = dict(payload, total_minor=1)
            refuses("a_tampered_amount_breaks_the_signature", "invalid_signature",
                    lambda: engine.submit_order({
                        "payload_b64": ed25519.b64encode(ed25519.canonical_json(tampered)),
                        "signature_b64": quote["signature_b64"],
                        "approval_token": quote["approval_token"],
                    }))
            refuses("a_foreign_approval_token_is_refused", "invalid_approval",
                    lambda: engine.submit_order({
                        "payload_b64": quote["payload_b64"],
                        "signature_b64": quote["signature_b64"],
                        "approval_token": "pxst1.AAAA.BBBB",
                    }))

            order = engine.submit_order({
                "payload_b64": quote["payload_b64"],
                "signature_b64": quote["signature_b64"],
                "approval_token": quote["approval_token"],
            })
            check("a_valid_order_is_created_and_authorized",
                  order["created"] is True and order["order"]["status"] == "authorized")
            order_id = order["order"]["order_id"]
            inventory = db.query_one("SELECT * FROM store_inventory WHERE product_id = ?",
                                     (product["product_id"],))
            check("the_order_reserves_inventory", inventory["reserved"] == 2
                  and inventory["on_hand"] == 5)
            replay = engine.submit_order({
                "payload_b64": quote["payload_b64"],
                "signature_b64": quote["signature_b64"],
                "approval_token": quote["approval_token"],
            })
            check("resubmitting_the_same_quote_returns_the_same_order",
                  replay["created"] is False and replay["order"]["order_id"] == order_id)
            check("the_state_machine_recorded_every_transition",
                  [e["to_status"] for e in engine.events(order_id)]
                  == ["quoted", "pending_approval", "authorized"])

            # A second, expired quote never becomes an order.
            expiring = engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1"})
            db.execute("UPDATE store_quotes SET expires_at_ms = ? WHERE quote_id = ?",
                       (now[0] - 1, expiring["quote_id"]))
            refuses("an_expired_quote_is_refused", "quote_expired",
                    lambda: engine.submit_order({
                        "payload_b64": expiring["payload_b64"],
                        "signature_b64": expiring["signature_b64"],
                        "approval_token": expiring["approval_token"],
                    }))
            check("an_expired_quote_is_marked_expired",
                  db.scalar("SELECT status FROM store_quotes WHERE quote_id = ?",
                            (expiring["quote_id"],)) == "expired")

            paid = engine.record_payment(order_id, payment_ref="sandbox:settled-1",
                                         provider="sandbox")
            check("payment_moves_authorized_to_paid", paid["order"]["status"] == "paid")
            check("a_replayed_payment_is_idempotent",
                  engine.record_payment(order_id, payment_ref="sandbox:settled-1",
                                        provider="sandbox")["idempotent"] is True)
            refuses("a_different_payment_on_a_paid_order_is_refused", "already_paid",
                    lambda: engine.record_payment(order_id, payment_ref="other",
                                                  provider="sandbox"))

            fulfilled = engine.fulfill(order_id, {"license_key": "WGT-1234", "url": "https://dl.example.com/1"})
            check("fulfilment_captures_the_stock", fulfilled["order"]["status"] == "fulfilled"
                  and db.scalar("SELECT on_hand FROM store_inventory WHERE product_id = ?",
                                (product["product_id"],)) == 3)
            refuses("another_caller_cannot_pull_the_delivery", "order_not_found",
                    lambda: engine.pull_delivery(order_id, "pw_someone_else"))
            pulled = engine.pull_delivery(order_id, pairwise)
            check("the_delivery_is_collected_exactly_once",
                  pulled["delivery"]["license_key"] == "WGT-1234")
            refuses("a_second_delivery_pull_is_refused", "already_delivered",
                    lambda: engine.pull_delivery(order_id, pairwise))
            refuses("another_caller_cannot_read_the_order", "order_not_found",
                    lambda: engine.order_public(order_id, "pw_agent_other"))

            refunded = engine.refund(order_id, reason="self-test")
            check("a_refund_is_recorded_and_restocks", refunded["order"]["status"] == "refunded"
                  and db.scalar("SELECT on_hand FROM store_inventory WHERE product_id = ?",
                                (product["product_id"],)) == 5)
            check("a_second_refund_returns_the_first",
                  engine.refund(order_id)["idempotent"] is True
                  and db.scalar("SELECT COUNT(*) FROM store_refunds") == 1)
            check("the_default_billing_mode_writes_no_ledger_rows",
                  db.scalar("SELECT COUNT(*) FROM ledger_transactions") == 0)

            second = engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1"})
            second_order = engine.submit_order({
                "payload_b64": second["payload_b64"],
                "signature_b64": second["signature_b64"],
                "approval_token": second["approval_token"],
            })["order"]["order_id"]
            check("cancel_releases_the_reservation",
                  engine.cancel(second_order)["order"]["status"] == "cancelled"
                  and db.scalar("SELECT reserved FROM store_inventory WHERE product_id = ?",
                                (product["product_id"],)) == 0)
            refuses("a_cancelled_order_cannot_be_paid", "invalid_state",
                    lambda: engine.record_payment(second_order, payment_ref="x", provider="sandbox"))

            front.set_profile({"payment_methods": "sandbox,webhook,direct_address"})
            refuses("a_direct_address_quote_without_a_configured_address_is_refused",
                    "direct_address_unavailable",
                    lambda: engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1",
                                                 "payment_method": "direct_address"}))
            front.set_payment_config({
                "provider": "direct_address",
                "direct_address": "bc1qtradingexample",
                "direct_network": "BTC-CHAIN",
                "direct_instructions": "备注订单号后 6 位",
            })
            direct_quote = engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1",
                                                "payment_method": "direct_address"})
            direct_payload = json.loads(ed25519.b64decode(direct_quote["payload_b64"]))
            check("a_direct_address_quote_binds_the_payment_instructions",
                  direct_quote["payment_instructions"]["address"] == "bc1qtradingexample"
                  and direct_payload["payment_instructions"] == direct_quote["payment_instructions"])
            direct_order = engine.submit_order({
                "payload_b64": direct_quote["payload_b64"],
                "signature_b64": direct_quote["signature_b64"],
                "approval_token": direct_quote["approval_token"],
            })["order"]
            check("a_direct_address_order_shows_the_configured_instructions",
                  direct_order["payment_method"] == "direct_address"
                  and direct_order["payment_instructions"]["address"] == "bc1qtradingexample"
                  and direct_order["payment_instructions"]["network"] == "BTC-CHAIN")
            awaiting = [n for n in engine.notifications(pairwise, 100)
                        if n["kind"] == "order_awaiting_payment"]
            check("a_direct_address_order_leaves_a_buyer_notification_with_the_address",
                  len(awaiting) == 1
                  and awaiting[0]["order_id"] == direct_order["order_id"]
                  and awaiting[0]["payload"]["payment_instructions"]["address"]
                  == "bc1qtradingexample")
            direct_paid = engine.record_payment(
                direct_order["order_id"], payment_ref="tx-0xdirecthash", provider="admin")
            check("a_direct_address_order_settles_on_the_manual_confirmation",
                  direct_paid["order"]["status"] == "paid")
            paid_notes = [n for n in engine.notifications(pairwise, 100)
                          if n["kind"] == "order_paid"
                          and n["order_id"] == direct_order["order_id"]]
            check("the_direct_address_manual_confirmation_notifies_the_buyer",
                  len(paid_notes) == 1 and paid_notes[0]["payload"]["status"] == "paid")
        finally:
            db.close()

        # ── the same flow with commercial billing on ────────────────────────
        db_b, front_b, ledger_b, engine_b, product_b = make_node("beta", billing=True)
        try:
            pairwise_b = "pw_agent_beta"
            wallet = ledger_b.ensure_wallet("quota:%s" % pairwise_b, owner=pairwise_b,
                                            currency="USD")
            ledger_b.grant("quota:%s" % pairwise_b, 5000, idempotency_key="seed")
            refuses("billing_on_refuses_orders_without_a_funded_wallet", "quota_wallet_missing",
                    lambda: engine_b.submit_order(_quote_and_submit(engine_b, "pw_no_wallet")))
            quote_b = engine_b.create_quote({"pairwise_uid": pairwise_b, "sku": "widget-1"})
            order_b = engine_b.submit_order({
                "payload_b64": quote_b["payload_b64"],
                "signature_b64": quote_b["signature_b64"],
                "approval_token": quote_b["approval_token"],
            })
            order_b_id = order_b["order"]["order_id"]
            held = ledger_b.wallet("quota:%s" % pairwise_b)
            check("an_order_reserves_the_quota_ledger",
                  held["available_minor"] == 4000 and held["reserved_minor"] == 1000)
            check("a_pricing_snapshot_is_kept",
                  db_b.scalar("SELECT COUNT(*) FROM ledger_pricing_snapshots WHERE order_id = ?",
                              (order_b_id,)) == 1)
            engine_b.record_payment(order_b_id, payment_ref="sandbox:b1", provider="sandbox")
            settled = ledger_b.wallet("quota:%s" % pairwise_b)
            check("payment_captures_the_held_half",
                  settled["available_minor"] == 4000 and settled["reserved_minor"] == 0)
            engine_b.fulfill(order_b_id, {"license": "B-1"})
            refunded_b = engine_b.refund(order_b_id, reason="billing-on refund")
            restored = ledger_b.wallet("quota:%s" % pairwise_b)
            check("a_refund_reverses_the_capture_in_the_ledger",
                  refunded_b["refund"]["ledger_txn_id"] != ""
                  and restored["available_minor"] == 5000)
            check("the_ledger_chain_survives_the_whole_flow",
                  ledger_b.verify_chain() and ledger_b.summary()["balanced"] is True)
            check("the_ledger_kept_reserve_capture_and_refund",
                  [row["kind"] for row in reversed(ledger_b.transactions())]
                  == ["grant", "reserve", "capture", "refund"])
        finally:
            db_b.close()
    return checks


def _quote_and_submit(engine: "TradingEngine", pairwise: str) -> Dict[str, Any]:
    quote = engine.create_quote({"pairwise_uid": pairwise, "sku": "widget-1"})
    return {
        "payload_b64": quote["payload_b64"],
        "signature_b64": quote["signature_b64"],
        "approval_token": quote["approval_token"],
    }
