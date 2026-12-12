# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Catalog, carts, orders and the digital-goods settlement rule.

An order moves through one closed state machine::

    draft -> pending_confirmation -> confirmed -> processing -> fulfilled
          -> completed, plus cancelled / refund_requested / refunded

The confirmation step is where the compliance rule is enforced: a
``digital_entitlement`` line is issued through ``suite.entitlements`` and an
``ai_compute`` line is recorded through ``suite.metering`` (POPX-CP). A line
of either type never produces an external checkout link, and the card builder
refuses one even if a merchant writes it into the item metadata.

Physical stock is decremented once, at confirmation, and restored if the
order is cancelled or refunded. Carts are keyed by the pairwise connection,
so the same human shopping at two merchants has two unrelated carts.
"""

import json
import re
import secrets
import time
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.cards import (
    DIGITAL_FULFILLMENT_TYPES,
    FULFILLMENT_TYPES,
    action,
    assert_no_external_payment,
    build_card,
    verify_card,
)
from business.consents import ConsentService
from business.errors import BusinessError
from business.merchants import MerchantService
from business.privacy import assert_no_global_identity, validate_pairwise_id
from business.signing import BusinessSigner
from suite.errors import SuiteError

__all__ = ["CommerceService", "ORDER_STATES", "ORDER_TRANSITIONS", "self_test"]

ORDER_STATES = (
    "draft",
    "pending_confirmation",
    "confirmed",
    "processing",
    "fulfilled",
    "completed",
    "cancelled",
    "refund_requested",
    "refunded",
)

ORDER_TRANSITIONS = {
    "draft": ("pending_confirmation", "cancelled"),
    "pending_confirmation": ("confirmed", "cancelled"),
    "confirmed": ("processing", "fulfilled", "cancelled", "refund_requested"),
    "processing": ("fulfilled", "refund_requested"),
    "fulfilled": ("completed", "refund_requested"),
    "completed": ("refund_requested",),
    "refund_requested": ("refunded", "processing"),
    "cancelled": (),
    "refunded": (),
}

_CURRENCY = re.compile(r"^[A-Za-z][A-Za-z0-9-]{1,15}$")
_EXTERNAL_ITEM = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_MAX_LINES = 50
_MAX_QUANTITY = 999


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _item_dict(row: Any) -> Dict[str, Any]:
    return {
        "item_id": row["item_id"],
        "merchant_id": row["merchant_id"],
        "external_item_id": row["external_item_id"],
        "title": row["title"],
        "description": row["description"],
        "fulfillment_type": row["fulfillment_type"],
        "price_minor": int(row["price_minor"]),
        "currency": row["currency"],
        "credit_unit": row["credit_unit"],
        "inventory": int(row["inventory"]),
        "sku": row["sku"],
        "listing_state": row["listing_state"],
        "metadata": json.loads(row["metadata_json"] or "{}"),
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


def _cart_dict(row: Any) -> Dict[str, Any]:
    return {
        "cart_id": row["cart_id"],
        "merchant_id": row["merchant_id"],
        "pairwise_connection_id": row["pairwise_connection_id"],
        "items": json.loads(row["items_json"] or "[]"),
        "status": row["status"],
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


def _order_dict(row: Any) -> Dict[str, Any]:
    return {
        "order_id": row["order_id"],
        "merchant_id": row["merchant_id"],
        "pairwise_connection_id": row["pairwise_connection_id"],
        "cart_id": row["cart_id"],
        "external_order_id": row["external_order_id"],
        "state": row["state"],
        "items": json.loads(row["items_json"] or "[]"),
        "total_minor": int(row["total_minor"]),
        "currency": row["currency"],
        "consent_id": row["consent_id"],
        "erp_synced": bool(row["erp_synced"]),
        "metadata": json.loads(row["metadata_json"] or "{}"),
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


class CommerceService:
    def __init__(self, db: Database, *, signer: BusinessSigner,
                 merchants: MerchantService, consents: ConsentService,
                 entitlements: Any = None, metering: Any = None,
                 on_order_event: Optional[Callable[..., Any]] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.signer = signer
        self.merchants = merchants
        self.consents = consents
        self.entitlements = entitlements
        self.metering = metering
        self.on_order_event = on_order_event
        self.clock = clock

    # ── catalog ─────────────────────────────────────────────────────────────

    def create_item(self, merchant_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        row = self._normalize_item(body, existing=None)
        ts = self.clock()
        if self.db.query_one(
            "SELECT 1 FROM biz_catalog_items WHERE merchant_id = ? AND external_item_id = ?",
            (merchant["merchant_id"], row["external_item_id"]),
        ) is not None:
            raise BusinessError(409, "duplicate_external_item_id",
                                "external_item_id %r already exists for this merchant"
                                % row["external_item_id"])
        item_id = "item_%s" % secrets.token_hex(10)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_catalog_items (item_id, merchant_id, external_item_id,"
                " title, description, fulfillment_type, price_minor, currency, credit_unit,"
                " inventory, sku, listing_state, metadata_json, created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (item_id, merchant["merchant_id"], row["external_item_id"], row["title"],
                 row["description"], row["fulfillment_type"], row["price_minor"],
                 row["currency"], row["credit_unit"], row["inventory"], row["sku"],
                 row["listing_state"], _json(row["metadata"]), ts, ts),
            )
        return self.get_item(item_id)

    def update_item(self, merchant_id: str, item_id: str,
                    body: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        existing = self.get_item(item_id)
        if existing["merchant_id"] != merchant["merchant_id"]:
            raise BusinessError(403, "item_belongs_to_another_merchant",
                                "item %r does not belong to this merchant" % item_id)
        row = self._normalize_item(body, existing=existing)
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_catalog_items SET external_item_id = ?, title = ?,"
                " description = ?, fulfillment_type = ?, price_minor = ?, currency = ?,"
                " credit_unit = ?, inventory = ?, sku = ?, listing_state = ?,"
                " metadata_json = ?, updated_at_ms = ? WHERE item_id = ?",
                (row["external_item_id"], row["title"], row["description"],
                 row["fulfillment_type"], row["price_minor"], row["currency"],
                 row["credit_unit"], row["inventory"], row["sku"], row["listing_state"],
                 _json(row["metadata"]), self.clock(), item_id),
            )
        return self.get_item(item_id)

    def get_item(self, item_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_catalog_items WHERE item_id = ?", (item_id,))
        if row is None:
            raise BusinessError(404, "item_not_found", "no catalog item %r" % item_id)
        return _item_dict(row)

    def list_items(self, merchant_id: str, *, listed_only: bool = False,
                   limit: int = 200) -> List[Dict[str, Any]]:
        merchant = self.merchants.get(merchant_id)
        clause = " AND listing_state = 'listed'" if listed_only else ""
        rows = self.db.query(
            "SELECT * FROM biz_catalog_items WHERE merchant_id = ?%s"
            " ORDER BY created_at_ms DESC, item_id LIMIT ?" % clause,
            (merchant["merchant_id"], max(1, min(int(limit), 500))),
        )
        return [_item_dict(row) for row in rows]

    def sync_items(self, merchant_id: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        if not isinstance(items, list) or not items:
            raise BusinessError(400, "invalid_items", "items must be a non-empty list")
        if len(items) > 200:
            raise BusinessError(400, "too_many_items", "at most 200 items per sync")
        created = 0
        updated = 0
        seen: List[str] = []
        for body in items:
            if not isinstance(body, dict):
                raise BusinessError(400, "invalid_items", "each item must be an object")
            external = str(body.get("external_item_id") or "").strip()
            if not _EXTERNAL_ITEM.match(external):
                raise BusinessError(400, "invalid_external_item_id",
                                    "external_item_id %r has an invalid shape" % external)
            if external in seen:
                raise BusinessError(400, "duplicate_external_item_id",
                                    "external_item_id %r appears twice" % external)
            seen.append(external)
            existing_row = self.db.query_one(
                "SELECT * FROM biz_catalog_items WHERE merchant_id = ?"
                " AND external_item_id = ?",
                (merchant["merchant_id"], external),
            )
            existing = _item_dict(existing_row) if existing_row is not None else None
            row = self._normalize_item(body, existing=existing)
            ts = self.clock()
            if existing is None:
                with self.db.transaction() as conn:
                    conn.execute(
                        "INSERT INTO biz_catalog_items (item_id, merchant_id,"
                        " external_item_id, title, description, fulfillment_type,"
                        " price_minor, currency, credit_unit, inventory, sku,"
                        " listing_state, metadata_json, created_at_ms, updated_at_ms)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        ("item_%s" % secrets.token_hex(10), merchant["merchant_id"],
                         row["external_item_id"], row["title"], row["description"],
                         row["fulfillment_type"], row["price_minor"], row["currency"],
                         row["credit_unit"], row["inventory"], row["sku"],
                         row["listing_state"], _json(row["metadata"]), ts, ts),
                    )
                created += 1
            else:
                with self.db.transaction() as conn:
                    conn.execute(
                        "UPDATE biz_catalog_items SET title = ?, description = ?,"
                        " fulfillment_type = ?, price_minor = ?, currency = ?,"
                        " credit_unit = ?, inventory = ?, sku = ?, listing_state = ?,"
                        " metadata_json = ?, updated_at_ms = ? WHERE item_id = ?",
                        (row["title"], row["description"], row["fulfillment_type"],
                         row["price_minor"], row["currency"], row["credit_unit"],
                         row["inventory"], row["sku"], row["listing_state"],
                         _json(row["metadata"]), ts, existing["item_id"]),
                    )
                updated += 1
        return {"created": created, "updated": updated,
                "items": [self._by_external(merchant["merchant_id"], ext) for ext in seen]}

    def _by_external(self, merchant_id: str, external_item_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_catalog_items WHERE merchant_id = ? AND external_item_id = ?",
            (merchant_id, external_item_id),
        )
        if row is None:
            raise BusinessError(404, "item_not_found", "no item %r" % external_item_id)
        return _item_dict(row)

    def _normalize_item(self, body: Dict[str, Any],
                        existing: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        def pick(name: str, default: Any) -> Any:
            if name in body and body[name] is not None:
                return body[name]
            if existing is not None:
                return existing[name]
            return default

        title = str(pick("title", "") or "").strip()
        if not title or len(title) > 200:
            raise BusinessError(400, "invalid_item_title",
                                "title must be 1-200 characters")
        fulfillment = str(pick("fulfillment_type", "") or "").strip()
        if fulfillment not in FULFILLMENT_TYPES:
            raise BusinessError(400, "invalid_fulfillment_type",
                                "fulfillment_type must be one of %s"
                                % ", ".join(FULFILLMENT_TYPES))
        currency = str(pick("currency", "CNY") or "CNY").strip().upper()
        if not _CURRENCY.match(currency):
            raise BusinessError(400, "invalid_currency", "currency has an invalid shape")
        price = pick("price_minor", 0)
        if isinstance(price, bool) or not isinstance(price, int) or price < 0:
            raise BusinessError(400, "invalid_price", "price_minor must be an integer >= 0")
        inventory = pick("inventory", 0)
        if isinstance(inventory, bool) or not isinstance(inventory, int) or inventory < 0:
            raise BusinessError(400, "invalid_inventory",
                                "inventory must be an integer >= 0")
        credit_unit = str(pick("credit_unit", "") or "").strip()
        if len(credit_unit) > 32:
            raise BusinessError(400, "invalid_credit_unit", "credit_unit is too long")
        listing = str(pick("listing_state", "listed") or "listed")
        if listing not in ("listed", "unlisted", "archived"):
            raise BusinessError(400, "invalid_listing_state",
                                "listing_state must be listed, unlisted or archived")
        metadata = pick("metadata", {})
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, dict):
            raise BusinessError(400, "invalid_item_metadata",
                                "metadata must be an object")
        try:
            if len(json.dumps(metadata)) > 4000:
                raise ValueError("too large")
        except (TypeError, ValueError):
            raise BusinessError(400, "invalid_item_metadata",
                                "metadata must be small JSON") from None
        if fulfillment in DIGITAL_FULFILLMENT_TYPES:
            assert_no_external_payment(
                {"fulfillment_type": fulfillment, "metadata": metadata})
        external = str(pick("external_item_id", "") or "").strip()
        if not _EXTERNAL_ITEM.match(external):
            raise BusinessError(400, "invalid_external_item_id",
                                "external_item_id %r has an invalid shape" % external)
        return {
            "external_item_id": external,
            "title": title,
            "description": str(pick("description", "") or "")[:2000],
            "fulfillment_type": fulfillment,
            "price_minor": int(price),
            "currency": currency,
            "credit_unit": credit_unit,
            "inventory": int(inventory),
            "sku": str(pick("sku", "") or "")[:64],
            "listing_state": listing,
            "metadata": metadata,
        }

    # ── customer catalog card ───────────────────────────────────────────────

    def catalog_cards(self, pairwise_connection_id: str,
                      merchant_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "catalog:read")
        items = self.list_items(merchant["merchant_id"], listed_only=True)
        cards = [self.item_card(merchant, item) for item in items]
        return {"merchant": merchant, "cards": cards}

    def item_card(self, merchant: Dict[str, Any], item: Dict[str, Any]) -> Dict[str, Any]:
        actions = []
        if item["fulfillment_type"] == "local_service":
            actions.append(action("book_slot", "Book a slot",
                                  "/api/v1/business/bookings/slots"))
        if item["fulfillment_type"] == "ai_compute":
            actions.append(action("ask_ai", "Ask the assistant",
                                  "/api/v1/business/ai/support"))
        actions.append(action("add_to_cart", "Add to cart", "/api/v1/business/cart",
                              requires_confirmation=True))
        fields = {
            "item_id": item["item_id"],
            "title": item["title"],
            "description": item["description"],
            "fulfillment_type": item["fulfillment_type"],
            "price_minor": item["price_minor"],
            "currency": item["currency"],
            "credit_unit": item["credit_unit"],
            "inventory": item["inventory"],
            "sku": item["sku"],
            "availability": merchant["availability"],
        }
        return build_card(
            "catalog_item", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields=fields, actions=actions,
        )

    # ── carts ───────────────────────────────────────────────────────────────

    def put_cart(self, pairwise_connection_id: str, items: List[Dict[str, Any]], *,
                 merchant_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        assert_no_global_identity({"items": items})
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "order:write")
        lines = self._normalize_lines(merchant, items)
        total = sum(line["line_total_minor"] for line in lines)
        currency = lines[0]["currency"]
        ts = self.clock()
        row = self.db.query_one(
            "SELECT * FROM biz_carts WHERE merchant_id = ?"
            " AND pairwise_connection_id = ? AND status = 'open'",
            (merchant["merchant_id"], pairwise),
        )
        with self.db.transaction() as conn:
            if row is None:
                cart_id = "cart_%s" % secrets.token_hex(10)
                conn.execute(
                    "INSERT INTO biz_carts (cart_id, merchant_id,"
                    " pairwise_connection_id, items_json, status, created_at_ms,"
                    " updated_at_ms) VALUES (?, ?, ?, ?, 'open', ?, ?)",
                    (cart_id, merchant["merchant_id"], pairwise, _json(lines), ts, ts),
                )
            else:
                cart_id = row["cart_id"]
                conn.execute(
                    "UPDATE biz_carts SET items_json = ?, updated_at_ms = ?"
                    " WHERE cart_id = ?",
                    (_json(lines), ts, cart_id),
                )
        cart = _cart_dict(self.db.query_one(
            "SELECT * FROM biz_carts WHERE cart_id = ?", (cart_id,)))
        cart.update({"total_minor": total, "currency": currency})
        return cart

    def _normalize_lines(self, merchant: Dict[str, Any],
                         items: Any) -> List[Dict[str, Any]]:
        if not isinstance(items, list) or not items:
            raise BusinessError(400, "invalid_cart_items", "items must be a non-empty list")
        if len(items) > _MAX_LINES:
            raise BusinessError(400, "too_many_cart_lines",
                                "at most %d lines per cart" % _MAX_LINES)
        quantities: Dict[str, int] = {}
        for entry in items:
            if not isinstance(entry, dict):
                raise BusinessError(400, "invalid_cart_items", "each line must be an object")
            item_id = str(entry.get("item_id") or "").strip()
            quantity = entry.get("quantity", 1)
            if not item_id or isinstance(quantity, bool) or not isinstance(quantity, int):
                raise BusinessError(400, "invalid_cart_items",
                                    "each line needs item_id and an integer quantity")
            if quantity < 1 or quantity > _MAX_QUANTITY:
                raise BusinessError(400, "invalid_quantity",
                                    "quantity must be 1-%d" % _MAX_QUANTITY)
            quantities[item_id] = quantities.get(item_id, 0) + quantity
        lines: List[Dict[str, Any]] = []
        currency = None
        for item_id, quantity in quantities.items():
            item = self.get_item(item_id)
            if item["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(400, "item_not_available",
                                    "item %r does not belong to this merchant" % item_id)
            if item["listing_state"] != "listed":
                raise BusinessError(400, "item_not_available",
                                    "item %r is %s" % (item_id, item["listing_state"]))
            if item["inventory"] and quantity > item["inventory"]:
                raise BusinessError(409, "insufficient_inventory",
                                    "item %r has %d left" % (item_id, item["inventory"]))
            if currency is None:
                currency = item["currency"]
            elif currency != item["currency"]:
                raise BusinessError(400, "cart_currency_mismatch",
                                    "a cart cannot mix currencies")
            lines.append({
                "item_id": item["item_id"],
                "external_item_id": item["external_item_id"],
                "title": item["title"],
                "fulfillment_type": item["fulfillment_type"],
                "unit_price_minor": item["price_minor"],
                "currency": item["currency"],
                "quantity": quantity,
                "line_total_minor": item["price_minor"] * quantity,
                "capability_id": str(item["metadata"].get("capability_id") or ""),
            })
        return lines

    def get_cart(self, cart_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM biz_carts WHERE cart_id = ?", (cart_id,))
        if row is None:
            raise BusinessError(404, "cart_not_found", "no cart %r" % cart_id)
        return _cart_dict(row)

    # ── orders ──────────────────────────────────────────────────────────────

    def place_order(self, pairwise_connection_id: str, *,
                    cart_id: str = "", merchant_id: Optional[str] = None,
                    delivery_address: Any = None,
                    vault: Any = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        consent = self.consents.require(merchant["merchant_id"], pairwise, "order:write")
        if not cart_id:
            raise BusinessError(400, "cart_required", "place_order needs a cart_id")
        cart = self.get_cart(str(cart_id))
        if cart["pairwise_connection_id"] != pairwise or cart["status"] != "open":
            raise BusinessError(403, "cart_not_available",
                                "cart %r is not open for this connection" % cart_id)
        if cart["merchant_id"] != merchant["merchant_id"]:
            raise BusinessError(400, "cart_merchant_mismatch",
                                "the cart belongs to another merchant")
        if not cart["items"]:
            raise BusinessError(400, "empty_cart", "the cart has no items")
        order_id = "order_%s" % secrets.token_hex(10)
        sealed = ""
        if delivery_address is not None:
            if vault is None or not getattr(vault, "enabled", False):
                raise BusinessError(503, "vault_required_for_delivery",
                                    "delivery addresses need an enabled vault key")
            assert_no_global_identity({"delivery_address": delivery_address})
            sealed = vault.seal(_json(delivery_address), table="biz_orders",
                                column="delivery_address_sealed", subject=order_id)
        total = sum(line["line_total_minor"] for line in cart["items"])
        currency = cart["items"][0]["currency"]
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_orders (order_id, merchant_id, pairwise_connection_id,"
                " cart_id, external_order_id, state, items_json, total_minor, currency,"
                " delivery_address_sealed, consent_id, erp_synced, metadata_json,"
                " created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, '',"
                " 'pending_confirmation', ?, ?, ?, ?, ?, 0, '{}', ?, ?)",
                (order_id, merchant["merchant_id"], pairwise, cart["cart_id"],
                 _json(cart["items"]), total, currency, sealed,
                 consent["consent_id"], ts, ts),
            )
            conn.execute(
                "INSERT INTO biz_order_events (order_id, from_state, to_state, actor,"
                " detail_json, ts_ms) VALUES (?, 'draft', 'pending_confirmation',"
                " 'customer', '{}', ?)", (order_id, ts),
            )
            conn.execute("UPDATE biz_carts SET status = 'ordered', updated_at_ms = ?"
                         " WHERE cart_id = ?", (ts, cart["cart_id"]))
            self._audit(conn, merchant["merchant_id"], "order", order_id,
                        "created", {"total_minor": total, "currency": currency})
        order = self.get_order(order_id)
        self._hook("order.created", order)
        return order

    def quick_order(self, pairwise_connection_id: str, item_id: str, *,
                    quantity: int = 1,
                    merchant_id: Optional[str] = None) -> Dict[str, Any]:
        """Cart → order → confirmation in one call for sandbox and quote conversion."""
        cart = self.put_cart(pairwise_connection_id,
                             [{"item_id": str(item_id), "quantity": quantity}],
                             merchant_id=merchant_id)
        order = self.place_order(pairwise_connection_id, cart_id=cart["cart_id"],
                                 merchant_id=merchant_id)
        return self.confirm_order(order["order_id"], pairwise_connection_id)

    def confirm_order(self, order_id: str, pairwise_connection_id: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        order = self.get_order(order_id)
        if order["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "order_not_yours",
                                "order %r does not belong to this connection" % order_id)
        merchant = self.merchants.get(order["merchant_id"])
        self.consents.require(merchant["merchant_id"], pairwise, "order:write")
        if order["state"] != "pending_confirmation":
            raise BusinessError(409, "order_not_confirmable",
                                "order %r is %s" % (order_id, order["state"]))
        items = []
        for line in order["items"]:
            item = self.get_item(line["item_id"])
            if item["listing_state"] != "listed":
                raise BusinessError(409, "item_not_available",
                                    "item %r is %s" % (item["item_id"],
                                                       item["listing_state"]))
            if item["inventory"] and line["quantity"] > item["inventory"]:
                raise BusinessError(409, "insufficient_inventory",
                                    "item %r has %d left"
                                    % (item["item_id"], item["inventory"]))
            items.append((item, line))
        settlement = self._settle(merchant, order, items)
        all_digital = all(item["fulfillment_type"] in DIGITAL_FULFILLMENT_TYPES
                          for item, _line in items)
        ts = self.clock()
        metadata = dict(order["metadata"])
        metadata["settlement"] = settlement
        decremented: List[str] = []
        with self.db.transaction() as conn:
            for item, line in items:
                if item["inventory"]:
                    conn.execute(
                        "UPDATE biz_catalog_items SET inventory = inventory - ?,"
                        " updated_at_ms = ? WHERE item_id = ? AND inventory >= ?",
                        (line["quantity"], ts, item["item_id"], line["quantity"]),
                    )
                    decremented.append(item["item_id"])
            metadata["stock_decremented"] = bool(decremented)
            metadata["stock_decremented_items"] = decremented
            target = "fulfilled" if all_digital else "confirmed"
            conn.execute(
                "UPDATE biz_orders SET state = ?, metadata_json = ?, updated_at_ms = ?"
                " WHERE order_id = ?",
                (target, _json(metadata), ts, order_id),
            )
            conn.execute(
                "INSERT INTO biz_order_events (order_id, from_state, to_state, actor,"
                " detail_json, ts_ms) VALUES (?, 'pending_confirmation', 'confirmed',"
                " 'customer', ?, ?)",
                (order_id, _json({"settlement": settlement}), ts),
            )
            if all_digital:
                conn.execute(
                    "INSERT INTO biz_order_events (order_id, from_state, to_state, actor,"
                    " detail_json, ts_ms) VALUES (?, 'confirmed', 'fulfilled',"
                    " 'system', '{\"digital\":true}', ?)", (order_id, ts),
                )
            self._audit(conn, merchant["merchant_id"], "order", order_id, "confirmed",
                        {"state": target})
        order = self.get_order(order_id)
        self._hook("order.confirmed", order)
        if all_digital:
            self._hook("order.fulfilled", order)
        return order

    def _settle(self, merchant: Dict[str, Any], order: Dict[str, Any],
                items: List[Any]) -> Dict[str, Any]:
        refs: Dict[str, List[str]] = {"entitlement_ids": [], "usage_event_ids": []}
        for item, line in items:
            if item["fulfillment_type"] == "digital_entitlement":
                if self.entitlements is None:
                    raise BusinessError(503, "entitlements_unavailable",
                                        "digital goods need the entitlement engine")
                capability = (line.get("capability_id")
                              or str(item["metadata"].get("capability_id") or "")
                              or ("catalog." + item["item_id"]))
                entitlement = self.entitlements.issue({
                    "subject_id": order["pairwise_connection_id"],
                    "service_id": merchant["service_id"],
                    "capability_id": capability,
                    "quota_total": int(line["quantity"]),
                    "source": "operator_grant",
                    "scope": "business",
                    "source_ref": order["order_id"],
                })
                refs["entitlement_ids"].append(entitlement["entitlement_id"])
            elif item["fulfillment_type"] == "ai_compute":
                if self.metering is None:
                    raise BusinessError(503, "metering_unavailable",
                                        "ai_compute lines need the metering engine")
                try:
                    self.metering.get_price(merchant["service_id"], "compute_ms")
                except SuiteError:
                    self.metering.set_price(
                        merchant["service_id"], "compute_ms",
                        max(1, int(line["unit_price_minor"])), "POPX-CP")
                event = self.metering.record({
                    "service_id": merchant["service_id"],
                    "subject_id": order["pairwise_connection_id"],
                    "meter": "compute_ms",
                    "quantity": int(line["quantity"]),
                    "idempotency_key": "biz-order:%s:%s"
                                       % (order["order_id"], item["item_id"]),
                    "detail": {"order_id": order["order_id"],
                               "item_id": item["item_id"]},
                })
                refs["usage_event_ids"].append(event["event"]["event_id"])
        return refs

    def transition_order(self, order_id: str, to_state: str, *,
                         actor: str = "merchant",
                         detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        order = self.get_order(order_id)
        if to_state not in ORDER_STATES:
            raise BusinessError(400, "invalid_order_state",
                                "state must be one of %s" % ", ".join(ORDER_STATES))
        allowed = ORDER_TRANSITIONS.get(order["state"], ())
        if to_state not in allowed:
            raise BusinessError(409, "invalid_order_transition",
                                "order %r cannot move from %s to %s"
                                % (order_id, order["state"], to_state))
        ts = self.clock()
        metadata = dict(order["metadata"])
        with self.db.transaction() as conn:
            if (to_state in ("cancelled", "refunded")
                    and metadata.get("stock_decremented")):
                restored = set(metadata.get("stock_decremented_items") or [])
                for line in order["items"]:
                    if line["item_id"] in restored:
                        conn.execute(
                            "UPDATE biz_catalog_items SET inventory = inventory + ?,"
                            " updated_at_ms = ? WHERE item_id = ?",
                            (line["quantity"], ts, line["item_id"]),
                        )
                metadata["stock_decremented"] = False
                metadata["stock_decremented_items"] = []
            conn.execute(
                "UPDATE biz_orders SET state = ?, metadata_json = ?, updated_at_ms = ?"
                " WHERE order_id = ?",
                (to_state, _json(metadata), ts, order_id),
            )
            conn.execute(
                "INSERT INTO biz_order_events (order_id, from_state, to_state, actor,"
                " detail_json, ts_ms) VALUES (?, ?, ?, ?, ?, ?)",
                (order_id, order["state"], to_state, actor,
                 _json(detail or {}), ts),
            )
            self._audit(conn, order["merchant_id"], "order", order_id, to_state,
                        detail or {})
        updated = self.get_order(order_id)
        self._hook("order." + to_state, updated)
        return updated

    def set_external_order(self, order_id: str, external_order_id: str) -> Dict[str, Any]:
        order = self.get_order(order_id)
        external = str(external_order_id or "").strip()
        if not external:
            raise BusinessError(400, "invalid_external_order_id",
                                "external_order_id must not be empty")
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_orders SET external_order_id = ?, erp_synced = 1,"
                " updated_at_ms = ? WHERE order_id = ?",
                (external, self.clock(), order["order_id"]),
            )
        return self.get_order(order_id)

    def get_order(self, order_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM biz_orders WHERE order_id = ?", (order_id,))
        if row is None:
            raise BusinessError(404, "order_not_found", "no order %r" % order_id)
        return _order_dict(row)

    def list_orders(self, *, merchant_id: Optional[str] = None,
                    state: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if merchant_id:
            clauses.append("merchant_id = ?")
            params.append(merchant_id)
        if state:
            if state not in ORDER_STATES:
                raise BusinessError(400, "invalid_order_state", "unknown state %r" % state)
            clauses.append("state = ?")
            params.append(state)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_orders%s ORDER BY created_at_ms DESC, order_id LIMIT ?"
            % where, tuple(params),
        )
        return [_order_dict(row) for row in rows]

    def orders_for_pairwise(self, pairwise_connection_id: str, *,
                            limit: int = 100) -> List[Dict[str, Any]]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        rows = self.db.query(
            "SELECT o.*, m.display_name, m.service_id FROM biz_orders o"
            " JOIN biz_merchants m ON m.merchant_id = o.merchant_id"
            " JOIN biz_customer_consents c ON c.merchant_id = o.merchant_id"
            " AND c.pairwise_connection_id = o.pairwise_connection_id"
            " AND c.status = 'active'"
            " WHERE o.pairwise_connection_id = ?"
            " ORDER BY o.created_at_ms DESC, o.order_id LIMIT ?",
            (pairwise, max(1, min(int(limit), 500))),
        )
        if not rows:
            if self.merchants.merchant_for_pairwise(pairwise) is None:
                raise BusinessError(403, "connection_revoked", "no active connection")
        result = []
        for row in rows:
            item = _order_dict(row)
            item["merchant"] = {"display_name": row["display_name"],
                                "service_id": row["service_id"]}
            result.append(item)
        return result

    # ── order cards ─────────────────────────────────────────────────────────

    def order_card(self, order: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(order["merchant_id"])
        actions = []
        if order["state"] == "pending_confirmation":
            actions.append(action("confirm_order", "Confirm order",
                                  "/api/v1/business/orders/confirm",
                                  requires_confirmation=True))
            actions.append(action("cancel_order", "Cancel",
                                  "/api/v1/business/orders/cancel",
                                  requires_confirmation=True))
        if order["state"] in ("confirmed", "processing", "fulfilled", "completed"):
            actions.append(action("request_after_sales", "After-sales",
                                  "/api/v1/business/after-sales"))
        settlement = order["metadata"].get("settlement") or {}
        fields = {
            "order_id": order["order_id"],
            "state": order["state"],
            "items": order["items"],
            "total_minor": order["total_minor"],
            "currency": order["currency"],
            "external_order_id": order["external_order_id"],
            "entitlement_ids": settlement.get("entitlement_ids", []),
            "usage_event_ids": settlement.get("usage_event_ids", []),
            "created_at_ms": order["created_at_ms"],
        }
        return build_card(
            "order_summary", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields=fields, actions=actions,
        )

    # ── helpers ─────────────────────────────────────────────────────────────

    def _hook(self, event_type: str, order: Dict[str, Any],
              extra: Optional[Dict[str, Any]] = None) -> None:
        if self.on_order_event is None:
            return
        try:
            self.on_order_event(event_type, order, extra or {})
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
    from suite.entitlements import EntitlementEngine
    from suite.metering import MeteringEngine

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
        db = Database(Path(tmp) / "commerce.db")
        signer = BusinessSigner("55" * 32)
        consents = ConsentService(db)
        merchants = MerchantService(db, signer=signer, consents=consents)
        entitlements = EntitlementEngine(db, signing_seed=b"e" * 32)
        metering = MeteringEngine(db, entitlements=entitlements)
        events: List[str] = []
        commerce = CommerceService(
            db, signer=signer, merchants=merchants, consents=consents,
            entitlements=entitlements, metering=metering,
            on_order_event=lambda name, order, extra: events.append(name),
        )

        shop = merchants.create(display_name="Demo Shop", industry="ecommerce",
                                apply_template=False)
        studio = merchants.create(display_name="AI Studio", industry="ai_agent",
                                  apply_template=False)
        pair = "pw_" + "a" * 46
        other_pair = "pw_" + "b" * 46
        consents.grant(shop["merchant_id"], pair)
        consents.grant(studio["merchant_id"], pair)

        synced = commerce.sync_items(shop["merchant_id"], [
            {"external_item_id": "sku-001", "title": "Ceramic mug",
             "fulfillment_type": "physical_goods", "price_minor": 5000,
             "currency": "CNY", "inventory": 3},
            {"external_item_id": "sku-002", "title": "Pro plan",
             "fulfillment_type": "digital_entitlement", "price_minor": 1000,
             "currency": "CNY", "metadata": {"capability_id": "plan.pro"}},
        ])
        check("sync_creates_new_items", synced["created"] == 2 and synced["updated"] == 0)
        again = commerce.sync_items(shop["merchant_id"], [
            {"external_item_id": "sku-001", "title": "Ceramic mug (new)",
             "fulfillment_type": "physical_goods", "price_minor": 5000,
             "currency": "CNY", "inventory": 3},
        ])
        check("sync_is_idempotent_by_external_item_id",
              again["created"] == 0 and again["updated"] == 1)
        check("the_updated_title_is_stored", again["items"][0]["title"] == "Ceramic mug (new)")

        ai_synced = commerce.sync_items(studio["merchant_id"], [
            {"external_item_id": "ai-001", "title": "Compute credits",
             "fulfillment_type": "ai_compute", "price_minor": 2000,
             "currency": "POPX-CP", "credit_unit": "credit"},
        ])
        ai_item = ai_synced["items"][0]

        refuses("a_digital_item_with_an_external_checkout_is_refused",
                "external_payment_link_forbidden",
                lambda: commerce.sync_items(shop["merchant_id"], [
                    {"external_item_id": "sku-003", "title": "Bad",
                     "fulfillment_type": "digital_entitlement", "price_minor": 100,
                     "metadata": {"checkout_url": "https://evil.example/pay"}},
                ]))
        refuses("an_unknown_fulfillment_type_is_refused", "invalid_fulfillment_type",
                lambda: commerce.create_item(shop["merchant_id"], {
                    "external_item_id": "sku-x", "title": "X",
                    "fulfillment_type": "teleportation"}))
        refuses("a_duplicate_external_item_id_is_refused",
                "duplicate_external_item_id",
                lambda: commerce.create_item(shop["merchant_id"], {
                    "external_item_id": "sku-001", "title": "Dup",
                    "fulfillment_type": "physical_goods"}))

        items = commerce.list_items(shop["merchant_id"], listed_only=True)
        mug = next(item for item in items if item["external_item_id"] == "sku-001")
        plan = next(item for item in items if item["external_item_id"] == "sku-002")

        cart = commerce.put_cart(pair, [
            {"item_id": mug["item_id"], "quantity": 2},
            {"item_id": plan["item_id"], "quantity": 1}],
            merchant_id=shop["merchant_id"])
        check("the_cart_totals_the_lines", cart["total_minor"] == 11000)
        check("the_cart_is_open", cart["status"] == "open")
        refuses("a_cart_from_another_merchant_is_refused", "item_not_available",
                lambda: commerce.put_cart(pair, [{"item_id": ai_item["item_id"],
                                                  "quantity": 1}],
                                          merchant_id=shop["merchant_id"]))
        refuses("a_pair_without_consent_cannot_cart", "connection_revoked",
                lambda: commerce.put_cart(other_pair, [{"item_id": mug["item_id"],
                                                        "quantity": 1}]))
        refuses("a_global_identity_key_is_refused", "global_identity_forbidden",
                lambda: commerce.put_cart(pair, [
                    {"item_id": mug["item_id"], "quantity": 1,
                     "phone": "13800000000"}]))

        order = commerce.place_order(pair, cart_id=cart["cart_id"],
                                    merchant_id=shop["merchant_id"])
        check("an_order_starts_pending_confirmation",
              order["state"] == "pending_confirmation")
        card = commerce.order_card(order)
        check("the_order_card_verifies", verify_card(card, signer.public_key) is True)
        check("the_order_card_offers_confirmation",
              any(entry["action_id"] == "confirm_order" for entry in card["actions"]))
        refuses("another_pair_cannot_confirm_the_order", "order_not_yours",
                lambda: commerce.confirm_order(order["order_id"], other_pair))

        confirmed = commerce.confirm_order(order["order_id"], pair)
        check("confirming_a_mixed_order_marks_it_confirmed",
              confirmed["state"] == "confirmed")
        check("physical_stock_is_decremented",
              commerce.get_item(mug["item_id"])["inventory"] == 1)
        granted = entitlements.list_entitlements(subject_id=pair, status="active")
        check("the_digital_line_issues_an_entitlement", len(granted) == 1)
        check("the_entitlement_carries_the_capability",
              granted[0]["capability_id"] == "plan.pro" and granted[0]["quota_total"] == 1)
        check("the_order_created_hook_fired", "order.created" in events)
        check("the_order_confirmed_hook_fired", "order.confirmed" in events)

        ai_cart = commerce.put_cart(pair, [{"item_id": ai_item["item_id"],
                                            "quantity": 2}],
                                    merchant_id=studio["merchant_id"])
        ai_order = commerce.place_order(pair, cart_id=ai_cart["cart_id"],
                                        merchant_id=studio["merchant_id"])
        ai_done = commerce.confirm_order(ai_order["order_id"], pair)
        check("an_all_digital_order_is_fulfilled_immediately",
              ai_done["state"] == "fulfilled")
        usage = metering.summary(service_id=studio["service_id"])
        check("the_ai_compute_line_records_usage_through_metering",
              usage["events"]["count"] == 1 and usage["events"]["quantity"] == 2)

        mine = commerce.orders_for_pairwise(pair)
        check("my_orders_lists_both_orders", len(mine) == 2)
        refuses("a_revoked_pair_loses_my_orders", "connection_revoked",
                lambda: commerce.orders_for_pairwise(other_pair))

        processing = commerce.transition_order(order["order_id"], "processing")
        check("a_merchant_can_advance_the_order", processing["state"] == "processing")
        fulfilled = commerce.transition_order(order["order_id"], "fulfilled")
        completed = commerce.transition_order(order["order_id"], "completed")
        check("the_order_reaches_completed", completed["state"] == "completed")
        refuses("an_invalid_transition_is_refused", "invalid_order_transition",
                lambda: commerce.transition_order(order["order_id"],
                                                  "pending_confirmation"))

        refund_cart = commerce.put_cart(pair, [{"item_id": mug["item_id"],
                                                "quantity": 1}],
                                       merchant_id=shop["merchant_id"])
        refund_order = commerce.place_order(pair, cart_id=refund_cart["cart_id"],
                                           merchant_id=shop["merchant_id"])
        commerce.confirm_order(refund_order["order_id"], pair)
        check("the_second_mug_was_taken_from_stock",
              commerce.get_item(mug["item_id"])["inventory"] == 0)
        cancelled = commerce.transition_order(refund_order["order_id"], "cancelled")
        check("cancelling_restores_the_stock", cancelled["state"] == "cancelled"
              and commerce.get_item(mug["item_id"])["inventory"] == 1)
        refuses("a_cancelled_order_is_terminal", "invalid_order_transition",
                lambda: commerce.transition_order(refund_order["order_id"],
                                                  "confirmed"))

        db.close()
    return checks
