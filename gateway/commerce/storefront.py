# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The merchant's own storefront: identity, profile, products, manifest.

One instance is one store. The merchant identity is an Ed25519 keypair this
file mints on first use; the private half is sealed through the vault, and
the public half signs the ``popopx.store.manifest.v1`` document that peer
nodes and directory consumers verify without calling back. Nothing in this
file knows a consumer's name, email or password — a storefront only ever
sees the opaque ``pairwise_uid`` carried by its quotes and orders.
"""

import hashlib
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from app.vault import VaultError, vault_for
from commerce import ed25519
from commerce.errors import StoreError

__all__ = ["MANIFEST_SCHEMA", "Storefront"]

MANIFEST_SCHEMA = "popopx.store.manifest.v1"

PAYMENT_PROVIDERS = ("sandbox", "btcpay", "webhook")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_SKU = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _http_url(value: Any, field: str, *, allow_empty: bool = False) -> str:
    text = str(value or "").strip()
    if not text and allow_empty:
        return ""
    if not text.startswith(("http://", "https://")):
        raise StoreError(400, "invalid_%s" % field, "%s must start with http:// or https://" % field)
    if len(text) > 500:
        raise StoreError(400, "invalid_%s" % field, "%s is too long" % field)
    return text.rstrip("/")


class Storefront:
    """Identity, profile, catalogue and the signed manifest of one node."""

    def __init__(
        self,
        db: Database,
        config: Any = None,
        *,
        vault: Any = None,
        secret_factory: Optional[Callable[[int], bytes]] = None,
        clock: Callable[[], int] = now_ms,
    ) -> None:
        self.db = db
        self.config = config
        self.vault = vault if vault is not None else vault_for(
            getattr(config, "vault_key", ""), getattr(config, "vault_keys_old", [])
        )
        self.secret_factory = secret_factory or (lambda size: secrets.token_bytes(size))
        self.clock = clock

    # ── identity ────────────────────────────────────────────────────────────

    def identity(self) -> Optional[Dict[str, Any]]:
        row = self.db.query_one("SELECT * FROM store_identity WHERE id = 1")
        if row is None:
            return None
        return {
            "key_id": row["key_id"],
            "public_key": row["public_key"],
            "store_id": store_id_for(row["public_key"]),
            "created_at_ms": int(row["created_at_ms"]),
        }

    def ensure_identity(self) -> Dict[str, Any]:
        existing = self.identity()
        if existing is not None:
            return existing
        secret = self.secret_factory(32)
        if len(secret) != 32:
            raise StoreError(500, "store_key_factory_failed", "a 32-byte secret was expected")
        public = ed25519.public_key(secret)
        key_id = "ed25519:" + hashlib.sha256(public).hexdigest()[:16]
        sealed = self.vault.seal(
            ed25519.b64encode(secret),
            table="store_identity",
            column="private_key_sealed",
            subject=key_id,
        )
        try:
            with self.db.transaction():
                self.db.execute(
                    "INSERT INTO store_identity (id, key_id, public_key, private_key_sealed,"
                    " created_at_ms) VALUES (1, ?, ?, ?, ?)",
                    (key_id, public.hex(), sealed, self.clock()),
                )
        except Exception:
            # Another thread may have won the singleton insert; a readable
            # identity is the outcome both callers wanted.
            raced = self.identity()
            if raced is not None:
                return raced
            raise
        created = self.identity()
        assert created is not None
        return created

    def public_key_bytes(self) -> bytes:
        identity = self.identity()
        if identity is None:
            raise StoreError(409, "store_identity_missing", "create the store identity first")
        return bytes.fromhex(identity["public_key"])

    def _secret_key(self) -> bytes:
        row = self.db.query_one("SELECT * FROM store_identity WHERE id = 1")
        if row is None:
            raise StoreError(409, "store_identity_missing", "create the store identity first")
        try:
            plain = self.vault.open(
                row["private_key_sealed"],
                table="store_identity",
                column="private_key_sealed",
                subject=row["key_id"],
            )
            return ed25519.b64decode(plain)
        except (VaultError, ed25519.PublicKeyError) as exc:
            raise StoreError(503, "store_key_unreadable", str(exc)) from None

    def sign(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """The canonical bytes, their signature, and the key that made them."""
        raw = ed25519.canonical_json(payload)
        signature = ed25519.sign(self._secret_key(), raw)
        return {
            "payload_b64": ed25519.b64encode(raw),
            "signature_b64": ed25519.b64encode(signature),
            "public_key": self.public_key_bytes().hex(),
        }

    # ── profile ─────────────────────────────────────────────────────────────

    def profile(self) -> Optional[Dict[str, Any]]:
        row = self.db.query_one("SELECT * FROM store_profile WHERE id = 1")
        if row is None:
            return None
        return {
            "store_id": row["store_id"],
            "name": row["name"],
            "description": row["description"],
            "logo_url": row["logo_url"],
            "public_base_url": row["public_base_url"],
            "currency": row["currency"],
            "fulfillment_methods": row["fulfillment_methods"],
            "payment_methods": row["payment_methods"],
            "status": row["status"],
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def set_profile(self, body: Dict[str, Any]) -> Dict[str, Any]:
        identity = self.ensure_identity()
        current = self.profile() or {}
        name = str(body.get("name", current.get("name", "")) or "").strip()
        if not name or len(name) > 120:
            raise StoreError(400, "invalid_name", "name is required and at most 120 characters")
        description = str(body.get("description", current.get("description", "")) or "")[:2000]
        logo_url = _http_url(body.get("logo_url", current.get("logo_url", "")), "logo_url",
                             allow_empty=True)
        public_base_url = _http_url(
            body.get("public_base_url")
            or current.get("public_base_url")
            or (getattr(self.config, "public_base_url", "") if self.config else ""),
            "public_base_url",
        )
        currency = str(body.get("currency", current.get("currency", "")) or "").strip().upper()
        if not _CURRENCY.match(currency):
            raise StoreError(400, "invalid_currency", "currency must be an ISO-4217 code like USD")
        fulfillment = _method_list(
            body.get("fulfillment_methods", current.get("fulfillment_methods", "digital")),
            ("digital", "physical", "booking", "gift_card"), "fulfillment_methods",
        )
        payments = _method_list(
            body.get("payment_methods", current.get("payment_methods", "sandbox")),
            PAYMENT_PROVIDERS, "payment_methods",
        )
        status = str(body.get("status", current.get("status", "draft")) or "draft").strip().lower()
        if status not in ("draft", "open", "closed"):
            raise StoreError(400, "invalid_status", "status must be draft|open|closed")
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO store_profile (id, store_id, name, description, logo_url,"
                " public_base_url, currency, fulfillment_methods, payment_methods, status,"
                " updated_at_ms) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET store_id=excluded.store_id,"
                " name=excluded.name, description=excluded.description,"
                " logo_url=excluded.logo_url, public_base_url=excluded.public_base_url,"
                " currency=excluded.currency, fulfillment_methods=excluded.fulfillment_methods,"
                " payment_methods=excluded.payment_methods, status=excluded.status,"
                " updated_at_ms=excluded.updated_at_ms",
                (identity["store_id"], name, description, logo_url, public_base_url,
                 currency, fulfillment, payments, status, self.clock()),
            )
        opened = self.profile()
        assert opened is not None
        return opened

    # ── payment configuration ───────────────────────────────────────────────

    def set_payment_config(self, body: Dict[str, Any]) -> Dict[str, Any]:
        provider = str(body.get("provider", "sandbox") or "sandbox").strip().lower()
        if provider not in PAYMENT_PROVIDERS:
            raise StoreError(400, "invalid_provider",
                             "provider must be one of %s" % ", ".join(PAYMENT_PROVIDERS))
        endpoint_url = _http_url(body.get("endpoint_url", ""), "endpoint_url", allow_empty=True)
        secret_param = body.get("webhook_secret")
        sealed = self.db.scalar(
            "SELECT webhook_secret_sealed FROM store_payment_config WHERE id = 1", default=""
        ) or ""
        if secret_param is not None:
            text = str(secret_param)
            if text and len(text.encode("utf-8")) < 16:
                raise StoreError(400, "weak_webhook_secret",
                                 "webhook_secret must be at least 16 bytes or empty")
            sealed = self.vault.seal(
                text, table="store_payment_config",
                column="webhook_secret_sealed", subject=provider,
            ) if text else ""
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO store_payment_config (id, provider, endpoint_url,"
                " webhook_secret_sealed, updated_at_ms) VALUES (1, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,"
                " endpoint_url=excluded.endpoint_url,"
                " webhook_secret_sealed=excluded.webhook_secret_sealed,"
                " updated_at_ms=excluded.updated_at_ms",
                (provider, endpoint_url, sealed, self.clock()),
            )
        return self.payment_config()

    def payment_config(self) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None:
            return {"provider": "sandbox", "endpoint_url": "", "webhook_secret_set": False}
        return {
            "provider": row["provider"],
            "endpoint_url": row["endpoint_url"],
            "webhook_secret_set": bool(row["webhook_secret_sealed"]),
        }

    def payment_secret(self) -> str:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or not row["webhook_secret_sealed"]:
            return ""
        try:
            return self.vault.open(
                row["webhook_secret_sealed"],
                table="store_payment_config",
                column="webhook_secret_sealed",
                subject=row["provider"],
            )
        except VaultError:
            return ""

    # ── products and inventory ──────────────────────────────────────────────

    def product(self, product_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.query_one(
            "SELECT p.*, i.on_hand, i.reserved FROM store_products p"
            " LEFT JOIN store_inventory i ON i.product_id = p.product_id"
            " WHERE p.product_id = ?", (product_id,))
        return _product_view(dict(row)) if row is not None else None

    def product_by_sku(self, sku: str) -> Optional[Dict[str, Any]]:
        row = self.db.query_one(
            "SELECT p.*, i.on_hand, i.reserved FROM store_products p"
            " LEFT JOIN store_inventory i ON i.product_id = p.product_id"
            " WHERE p.sku = ?", (sku,))
        return _product_view(dict(row)) if row is not None else None

    def products(self, include_archived: bool = True) -> List[Dict[str, Any]]:
        clause = "" if include_archived else " WHERE p.status = 'active'"
        rows = self.db.query(
            "SELECT p.*, i.on_hand, i.reserved FROM store_products p"
            " LEFT JOIN store_inventory i ON i.product_id = p.product_id" + clause +
            " ORDER BY p.created_at_ms, p.sku")
        return [_product_view(dict(row)) for row in rows]

    def upsert_product(self, body: Dict[str, Any], product_id: str = "") -> Dict[str, Any]:
        profile = self.profile()
        currency_default = profile["currency"] if profile else "USD"
        sku = str(body.get("sku") or "").strip()
        name = str(body.get("name") or "").strip()
        existing = self.product(product_id) if product_id else None
        if product_id and existing is None:
            raise StoreError(404, "product_not_found", "no product %r" % product_id)
        if existing is None and (not sku or not name):
            raise StoreError(400, "product_fields_required", "sku and name are required")
        if sku and not _SKU.match(sku):
            raise StoreError(400, "invalid_sku", "sku must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
        try:
            price_minor = int(body.get("price_minor", existing["price_minor"] if existing else None))
        except (TypeError, ValueError):
            raise StoreError(400, "invalid_price", "price_minor must be an integer") from None
        if isinstance(body.get("price_minor"), bool) or price_minor < 0:
            raise StoreError(400, "invalid_price", "price_minor must be a non-negative integer")
        currency = str(body.get("currency") or (existing["currency"] if existing else currency_default)).upper()
        if not _CURRENCY.match(currency):
            raise StoreError(400, "invalid_currency", "currency must be an ISO-4217 code like USD")
        kind = str(body.get("kind") or (existing["kind"] if existing else "digital")).lower()
        if kind not in ("digital", "physical", "booking", "gift_card"):
            raise StoreError(400, "invalid_kind",
                             "kind must be digital, physical, booking or gift_card")
        status = str(body.get("status") or (existing["status"] if existing else "active")).lower()
        if status not in ("active", "archived"):
            raise StoreError(400, "invalid_status", "status must be active or archived")
        description = str(body.get("description", existing["description"] if existing else "") or "")[:2000]
        metadata = body.get("metadata", {})
        if not isinstance(metadata, dict):
            raise StoreError(400, "invalid_metadata", "metadata must be an object")
        if kind == "gift_card":
            if price_minor <= 0:
                raise StoreError(400, "invalid_price",
                                 "a gift card product needs a positive denomination")
            denominations = metadata.get("gift_denominations")
            if denominations is not None:
                if (not isinstance(denominations, list) or not (1 <= len(denominations) <= 20)
                        or any(isinstance(d, bool) or not isinstance(d, int) or d <= 0
                               for d in denominations)):
                    raise StoreError(400, "invalid_gift_denominations",
                                     "gift_denominations must be 1..20 positive integers")
        ts = self.clock()
        if existing is None:
            product_id = "prd_%s" % secrets.token_hex(8)
            try:
                with self.db.transaction():
                    self.db.execute(
                        "INSERT INTO store_products (product_id, sku, name, description,"
                        " price_minor, currency, kind, status, metadata_json, created_at_ms,"
                        " updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (product_id, sku, name, description, price_minor, currency, kind,
                         status, json.dumps(metadata, ensure_ascii=False, separators=(",", ":")),
                         ts, ts),
                    )
                    self.db.execute(
                        "INSERT INTO store_inventory (product_id, on_hand, reserved, updated_at_ms)"
                        " VALUES (?, 0, 0, ?)", (product_id, ts),
                    )
            except Exception:
                if self.product_by_sku(sku) is not None:
                    raise StoreError(409, "sku_taken", "sku %r already exists" % sku) from None
                raise
            if body.get("stock") is not None:
                self.set_stock(product_id, {"on_hand": body.get("stock")})
        else:
            try:
                with self.db.transaction():
                    self.db.execute(
                        "UPDATE store_products SET sku = ?, name = ?, description = ?,"
                        " price_minor = ?, currency = ?, kind = ?, status = ?,"
                        " metadata_json = ?, updated_at_ms = ? WHERE product_id = ?",
                        (sku or existing["sku"], name or existing["name"], description,
                         price_minor, currency, kind, status,
                         json.dumps(metadata, ensure_ascii=False, separators=(",", ":")),
                         ts, product_id),
                    )
            except Exception:
                clash = self.product_by_sku(sku)
                if clash is not None and clash["product_id"] != product_id:
                    raise StoreError(409, "sku_taken", "sku %r already exists" % sku) from None
                raise
        result = self.product(product_id)
        assert result is not None
        return result

    def set_stock(self, product_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        product = self.product(product_id)
        if product is None:
            raise StoreError(404, "product_not_found", "no product %r" % product_id)
        on_hand = body.get("on_hand")
        delta = body.get("delta")
        if on_hand is not None:
            if isinstance(on_hand, bool) or not isinstance(on_hand, int) or on_hand < 0:
                raise StoreError(400, "invalid_stock", "on_hand must be a non-negative integer")
            new_on_hand = on_hand
            movement = on_hand - int(product["on_hand"] or 0)
        elif delta is not None:
            if isinstance(delta, bool) or not isinstance(delta, int):
                raise StoreError(400, "invalid_stock", "delta must be an integer")
            new_on_hand = int(product["on_hand"] or 0) + delta
            movement = delta
        else:
            raise StoreError(400, "invalid_stock", "pass on_hand or delta")
        if new_on_hand < int(product["reserved"] or 0):
            raise StoreError(409, "stock_below_reserved",
                             "%d reserved; on_hand cannot fall to %d" % (product["reserved"], new_on_hand))
        ts = self.clock()
        with self.db.transaction() as conn:
            try:
                cursor = conn.execute(
                    "UPDATE store_inventory SET on_hand = ?, updated_at_ms = ? WHERE product_id = ?",
                    (new_on_hand, ts, product_id))
            except Exception:
                raise StoreError(409, "stock_below_reserved", "reserved exceeds the new stock") from None
            if cursor.rowcount != 1:
                raise StoreError(404, "product_not_found", "no inventory row for %r" % product_id)
            conn.execute(
                "INSERT INTO store_inventory_movements (product_id, delta, reason, order_id,"
                " on_hand_after, reserved_after, created_at_ms) VALUES (?, ?, 'stock', '', ?, ?, ?)",
                (product_id, movement, new_on_hand, int(product["reserved"] or 0), ts))
        updated = self.product(product_id)
        assert updated is not None
        return updated

    def catalog(self) -> Dict[str, Any]:
        profile = self.profile()
        identity = self.identity()
        products = [p for p in self.products(include_archived=False) if p["status"] == "active"]
        return {
            "store": {
                "store_id": (identity or {}).get("store_id", ""),
                "key_id": (identity or {}).get("key_id", ""),
                "name": (profile or {}).get("name", ""),
                "description": (profile or {}).get("description", ""),
                "currency": (profile or {}).get("currency", ""),
                "payment_methods": (profile or {}).get("payment_methods", "sandbox"),
                "status": (profile or {}).get("status", "draft"),
            },
            "products": products,
        }

    # ── the signed manifest ─────────────────────────────────────────────────

    def manifest(self) -> Dict[str, Any]:
        profile = self.profile()
        identity = self.identity()
        if profile is None or identity is None:
            raise StoreError(404, "store_not_configured",
                             "create the identity and profile before publishing a manifest")

        def sellable(product: Dict[str, Any]) -> bool:
            if product["kind"] == "gift_card":
                return True
            if product["kind"] == "booking":
                return bool(self.db.scalar(
                    "SELECT COUNT(*) FROM store_booking_schedules WHERE product_id = ?",
                    (product["product_id"],)))
            return product["available"] > 0

        products = [
            {
                "sku": p["sku"],
                "name": p["name"],
                "price_minor": p["price_minor"],
                "currency": p["currency"],
                "kind": p["kind"],
                "in_stock": sellable(p),
            }
            for p in self.products(include_archived=False)
            if p["status"] == "active"
        ]
        payload = {
            "schema": MANIFEST_SCHEMA,
            "store_id": profile["store_id"],
            "key_id": identity["key_id"],
            "service_id": str(getattr(self.config, "service_id", "") or ""),
            "name": profile["name"],
            "description": profile["description"],
            "logo_url": profile["logo_url"],
            "public_base_url": profile["public_base_url"],
            "currency": profile["currency"],
            "payment_methods": profile["payment_methods"],
            "fulfillment_methods": profile["fulfillment_methods"],
            "products": products,
            "product_count": len(products),
            "generated_at_ms": self.clock(),
        }
        signed = self.sign(payload)
        return {
            "manifest_b64": signed["payload_b64"],
            "signature_b64": signed["signature_b64"],
            "public_key": signed["public_key"],
            "key_id": identity["key_id"],
            "store_id": profile["store_id"],
        }

    def summary(self) -> Dict[str, Any]:
        identity = self.identity()
        profile = self.profile()
        return {
            "identity": identity,
            "profile": profile,
            "payment": self.payment_config(),
            "products": len(self.products()),
            "orders": {
                "total": int(self.db.scalar("SELECT COUNT(*) FROM store_orders") or 0),
                "fulfilled": int(self.db.scalar(
                    "SELECT COUNT(*) FROM store_orders WHERE status = 'fulfilled'") or 0),
                "refunded": int(self.db.scalar(
                    "SELECT COUNT(*) FROM store_orders WHERE status = 'refunded'") or 0),
            },
            "billing_mode": "quota-ledger" if bool(
                getattr(self.config, "commercial_billing", False)) else "voucher-compatible",
        }


def store_id_for(public_key_hex: str) -> str:
    """A stable, unforgeable-looking id derived from the merchant key."""
    return "store_" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:24]


def _product_view(row: Dict[str, Any]) -> Dict[str, Any]:
    on_hand = int(row["on_hand"] or 0)
    reserved = int(row["reserved"] or 0)
    return {
        "product_id": row["product_id"],
        "sku": row["sku"],
        "name": row["name"],
        "description": row["description"],
        "price_minor": int(row["price_minor"]),
        "currency": row["currency"],
        "kind": row["kind"],
        "status": row["status"],
        "metadata": json.loads(row["metadata_json"] or "{}"),
        "on_hand": on_hand,
        "reserved": reserved,
        "available": on_hand - reserved,
        "updated_at_ms": int(row["updated_at_ms"]),
    }


def _method_list(value: Any, allowed: tuple, field: str) -> str:
    if isinstance(value, str):
        items = [part.strip().lower() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip().lower() for part in value if str(part).strip()]
    else:
        raise StoreError(400, "invalid_%s" % field, "%s must be a comma string or list" % field)
    unknown = [item for item in items if item not in allowed]
    if not items or unknown:
        raise StoreError(400, "invalid_%s" % field,
                         "%s must be a non-empty subset of %s" % (field, ", ".join(allowed)))
    return ",".join(sorted(set(items)))


def self_test() -> List[str]:
    """Identity, profile, products, stock, and manifest signature roundtrips."""
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("storefront self_test failed: %s" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-storefront-") as tmp:
        db = Database(Path(tmp) / "store.db")
        try:
            counter = [0]

            def secret_factory(size: int) -> bytes:
                counter[0] += 1
                return hashlib.sha256(b"storefront-%d" % counter[0]).digest()[:size]

            front = Storefront(db, None, secret_factory=secret_factory,
                               clock=lambda: 1_700_000_000_000)
            check("no_identity_before_it_is_created", front.identity() is None)
            first = front.ensure_identity()
            again = front.ensure_identity()
            check("the_identity_is_stable", first == again and first["store_id"].startswith("store_"))
            check("the_identity_never_repeats_the_secret",
                  db.scalar("SELECT COUNT(*) FROM store_identity") == 1)
            check("the_key_id_names_the_algorithm", first["key_id"].startswith("ed25519:"))
            check("the_public_key_is_32_bytes", len(bytes.fromhex(first["public_key"])) == 32)

            profile = front.set_profile({
                "name": "Lantern Books", "currency": "USD",
                "payment_methods": ["sandbox", "webhook"],
                "public_base_url": "https://books.example.com",
            })
            check("the_profile_carries_the_identity_store_id",
                  profile["store_id"] == first["store_id"])
            check("payment_methods_are_normalised",
                  profile["payment_methods"] == "sandbox,webhook")
            check("an_invalid_currency_is_refused",
                  _raises_code(lambda: front.set_profile({"name": "x", "currency": "US"}),
                               "invalid_currency"))
            check("an_invalid_logo_url_is_refused",
                  _raises_code(lambda: front.set_profile({"name": "x", "logo_url": "javascript:1"}),
                               "invalid_logo_url"))

            product = front.upsert_product(
                {"sku": "bk-001", "name": "Map of the River", "price_minor": 1200,
                 "stock": 5})
            check("a_product_starts_in_stock", product["on_hand"] == 5 and product["available"] == 5)
            check("a_duplicate_sku_is_refused", _raises_code(
                lambda: front.upsert_product({"sku": "bk-001", "name": "Other", "price_minor": 1}),
                "sku_taken"))
            check("an_invalid_sku_is_refused", _raises_code(
                lambda: front.upsert_product({"sku": "bk 001", "name": "x", "price_minor": 1}),
                "invalid_sku"))
            stock = front.set_stock(product["product_id"], {"delta": 3})
            check("a_stock_delta_is_applied", stock["on_hand"] == 8)
            check("a_negative_stock_is_refused", _raises_code(
                lambda: front.set_stock(product["product_id"], {"on_hand": -1}), "invalid_stock"))
            check("the_catalog_lists_only_active_products",
                  len(front.catalog()["products"]) == 1)
            front.upsert_product({"status": "archived"}, product["product_id"])
            check("an_archived_product_leaves_the_catalog", front.catalog()["products"] == [])

            manifest = front.manifest()
            check("the_manifest_is_signed_by_the_identity",
                  manifest["key_id"] == first["key_id"]
                  and manifest["public_key"] == first["public_key"])
            payload_raw = ed25519.b64decode(manifest["manifest_b64"])
            check("the_manifest_bytes_verify",
                  ed25519.verify(bytes.fromhex(manifest["public_key"]), payload_raw,
                                 ed25519.b64decode(manifest["signature_b64"])))
            payload = json.loads(payload_raw)
            check("the_manifest_names_its_schema", payload["schema"] == MANIFEST_SCHEMA)
            check("the_manifest_matches_the_store",
                  payload["store_id"] == first["store_id"] and payload["product_count"] == 0)
            tampered = json.loads(payload_raw)
            tampered["product_count"] = 1
            check("a_tampered_manifest_does_not_verify",
                  not ed25519.verify(bytes.fromhex(manifest["public_key"]),
                                     ed25519.canonical_json(tampered),
                                     ed25519.b64decode(manifest["signature_b64"])))

            payment = front.set_payment_config({"provider": "webhook",
                                                "endpoint_url": "https://pay.example.com/cb",
                                                "webhook_secret": "0123456789abcdef"})
            check("the_payment_config_reports_a_secret_without_showing_it",
                  payment["provider"] == "webhook" and payment["webhook_secret_set"] is True
                  and "0123456789abcdef" not in json.dumps(payment))
            check("the_payment_secret_round_trips", front.payment_secret() == "0123456789abcdef")
            check("a_weak_payment_secret_is_refused", _raises_code(
                lambda: front.set_payment_config({"provider": "webhook", "webhook_secret": "short"}),
                "weak_webhook_secret"))
        finally:
            db.close()
    return checks


def _raises_code(call: Any, code: str) -> bool:
    try:
        call()
    except StoreError as exc:
        return exc.code == code
    return False
