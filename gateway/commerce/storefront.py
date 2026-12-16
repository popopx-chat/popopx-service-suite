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
import ipaddress
import json
import re
import secrets
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from app.vault import VaultError, vault_for
from commerce import ed25519
from commerce.btcpay import mask_xpub
from commerce.errors import StoreError
from commerce.shkeeper_adapter import (
    ASSET_CATALOG,
    CRYPTO_CALLBACK_PATH,
    DEFAULT_GATEWAY_ASSETS,
    normalize_assets,
    normalize_wallets,
)

__all__ = ["MANIFEST_SCHEMA", "Storefront"]

MANIFEST_SCHEMA = "popopx.store.manifest.v1"

PAYMENT_PROVIDERS = ("sandbox", "btcpay", "webhook", "direct_address", "selfhosted_crypto")
_PROVIDER_ALIASES = {"shkeeper": "selfhosted_crypto"}
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_SKU = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_HOST_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_INTRANET_SUFFIXES = (".local", ".internal", ".lan", ".intranet", ".home.arpa")


def _http_url(value: Any, field: str, *, allow_empty: bool = False) -> str:
    text = str(value or "").strip()
    if not text and allow_empty:
        return ""
    if not text.startswith(("http://", "https://")):
        raise StoreError(400, "invalid_%s" % field, "%s must start with http:// or https://" % field)
    if len(text) > 500:
        raise StoreError(400, "invalid_%s" % field, "%s is too long" % field)
    return text.rstrip("/")


def _direct_text(value: Any, field: str, limit: int, *, required: bool = False) -> str:
    text = _CONTROL_CHARS.sub("", str(value or "")).strip()
    if required and not text:
        raise StoreError(400, "invalid_%s" % field, "%s is required" % field)
    if len(text) > limit:
        raise StoreError(400, "invalid_%s" % field,
                         "%s is too long (max %d characters)" % (field, limit))
    return text


def _normalize_provider(value: Any) -> str:
    text = str(value or "").strip().lower()
    return _PROVIDER_ALIASES.get(text, text)


def _safe_gateway_url(value: Any) -> str:
    """Only a loopback or isolated-intranet http(s) base URL is accepted.

    The payment node must never be a public host: the merchant's console and
    the suite's webhook talk to it over the private link, and exposing its
    native admin port to the internet is an explicit red line. Credentials,
    paths (beyond a trailing slash), query strings and fragments are refused
    so the normalized base URL is unambiguous.
    """
    text = _CONTROL_CHARS.sub("", str(value or "")).strip()
    if not text:
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url is required for the self-hosted crypto gateway")
    if any(ch.isspace() for ch in text) or len(text) > 300:
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url must be one address without whitespace")
    parsed = urllib.parse.urlsplit(text)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url must start with http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url must not embed credentials")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url must be a base address without path, query or fragment")
    try:
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url has an invalid host or port") from None
    if not host:
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url needs a host")
    allowed = False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host in ("localhost", "host.docker.internal"):
            allowed = True
        elif host.endswith(_INTRANET_SUFFIXES):
            label = host.split(".")[0]
            allowed = bool(_HOST_LABEL.match(label))
        elif "." not in host:
            allowed = bool(_HOST_LABEL.match(host))
    else:
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        allowed = bool(
            not ip.is_unspecified
            and not ip.is_multicast
            and not ip.is_reserved
            and (ip.is_loopback or ip.is_private or ip.is_link_local)
        )
    if not allowed:
        raise StoreError(400, "invalid_gateway_base_url",
                         "gateway_base_url must be a loopback or private intranet address")
    netloc = "[%s]" % host if ":" in host else host
    if port is not None:
        netloc += ":%d" % port
    return "%s://%s" % (scheme, netloc)


def _gateway_secret_text(value: Any, field: str, *, min_bytes: int) -> str:
    text = str(value if value is not None else "").strip()
    if _CONTROL_CHARS.search(text):
        raise StoreError(400, "invalid_%s" % field, "%s contains control characters" % field)
    if len(text) > 512:
        raise StoreError(400, "invalid_%s" % field, "%s is too long" % field)
    if len(text.encode("utf-8")) < min_bytes:
        raise StoreError(400, "weak_%s" % field,
                         "%s must be at least %d bytes" % (field, min_bytes))
    return text


def _parse_json_object(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(str(raw or "{}"))
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _normalize_sweep(raw: Any) -> Dict[str, Any]:
    existing = _parse_json_object(raw)
    address = _CONTROL_CHARS.sub("", str(existing.get("address") or "")).strip()[:200]
    threshold = _CONTROL_CHARS.sub("", str(existing.get("threshold") or "")).strip()[:40]
    return {"address": address, "threshold": threshold,
            "enabled": bool(existing.get("enabled", False))}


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
        provider = _normalize_provider(body.get("provider", "sandbox") or "sandbox")
        if provider not in PAYMENT_PROVIDERS:
            raise StoreError(400, "invalid_provider",
                             "provider must be one of %s" % ", ".join(PAYMENT_PROVIDERS))
        existing = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        direct_address = _direct_text(body.get("direct_address", ""), "direct_address", 256)
        direct_network = _direct_text(body.get("direct_network", ""), "direct_network", 40)
        direct_instructions = _direct_text(
            body.get("direct_instructions", ""), "direct_instructions", 500)
        gateway_base_url = str(existing["gateway_base_url"] if existing is not None else "")
        gateway_api_key_sealed = str(
            existing["gateway_api_key_sealed"] if existing is not None else "")
        gateway_webhook_sealed = str(
            existing["gateway_webhook_secret_sealed"] if existing is not None else "")
        enabled_assets_json = str(
            existing["enabled_assets_json"] if existing is not None else "")
        gateway_sweep = _parse_json_object(
            existing["gateway_sweep_json"] if existing is not None else "{}")
        gateway_wallets = _parse_json_object(
            existing["gateway_wallets_json"] if existing is not None else "{}")
        gateway_payout_sealed = str(
            existing["gateway_payout_secret_sealed"] if existing is not None else "")
        if provider == "selfhosted_crypto":
            if body.get("gateway_base_url") is not None:
                gateway_base_url = _safe_gateway_url(body.get("gateway_base_url"))
            elif not gateway_base_url:
                raise StoreError(400, "invalid_gateway_base_url",
                                 "gateway_base_url is required for the self-hosted crypto gateway")
            else:
                gateway_base_url = _safe_gateway_url(gateway_base_url)
            if "enabled_assets" in body or "enabled_assets_json" in body:
                requested = body.get("enabled_assets", body.get("enabled_assets_json"))
                assets = normalize_assets(requested)
            else:
                current = []
                if enabled_assets_json:
                    try:
                        current = normalize_assets(json.loads(enabled_assets_json))
                    except (ValueError, TypeError, StoreError):
                        current = []
                assets = current or list(DEFAULT_GATEWAY_ASSETS)
            enabled_assets_json = json.dumps(assets, separators=(",", ":"))
            raw_key = body.get("gateway_api_key", body.get("api_key"))
            if raw_key is not None and str(raw_key).strip():
                gateway_api_key_sealed = self.vault.seal(
                    _gateway_secret_text(raw_key, "gateway_api_key", min_bytes=8),
                    table="store_payment_config",
                    column="gateway_api_key_sealed", subject="selfhosted_crypto",
                )
            raw_hook = body.get("gateway_webhook_secret", body.get("webhook_secret"))
            if raw_hook is not None and str(raw_hook).strip():
                gateway_webhook_sealed = self.vault.seal(
                    _gateway_secret_text(raw_hook, "gateway_webhook_secret", min_bytes=16),
                    table="store_payment_config",
                    column="gateway_webhook_secret_sealed", subject="selfhosted_crypto",
                )
            if any(k in body for k in ("sweep_address", "sweep_threshold", "sweep_enabled")):
                sweep = _normalize_sweep(gateway_sweep)
                if "sweep_address" in body:
                    sweep["address"] = _CONTROL_CHARS.sub(
                        "", str(body.get("sweep_address") or "")).strip()[:200]
                if "sweep_threshold" in body:
                    threshold = _CONTROL_CHARS.sub(
                        "", str(body.get("sweep_threshold") or "")).strip()[:40]
                    if threshold:
                        try:
                            from decimal import Decimal
                            if Decimal(threshold) <= 0:
                                raise ValueError
                        except Exception:
                            raise StoreError(400, "invalid_sweep_threshold",
                                             "sweep_threshold must be a positive number") from None
                    sweep["threshold"] = threshold
                if "sweep_enabled" in body:
                    sweep["enabled"] = bool(body.get("sweep_enabled"))
                gateway_sweep = sweep
            if "gateway_wallets" in body:
                gateway_wallets = normalize_wallets(body.get("gateway_wallets"))
            raw_payout = body.get("gateway_payout_secret")
            if raw_payout is not None and str(raw_payout).strip():
                gateway_payout_sealed = self.vault.seal(
                    _gateway_secret_text(raw_payout, "gateway_payout_secret", min_bytes=12),
                    table="store_payment_config",
                    column="gateway_payout_secret_sealed", subject="selfhosted_crypto",
                )
        if provider == "direct_address":
            if not direct_address:
                raise StoreError(400, "invalid_direct_address",
                                 "direct_address is required for the direct_address provider")
            endpoint_url = ""
            sealed = ""
        elif provider == "selfhosted_crypto":
            endpoint_url = ""
            sealed = ""
        else:
            endpoint_url = _http_url(body.get("endpoint_url", ""), "endpoint_url", allow_empty=True)
            secret_param = body.get("webhook_secret")
            sealed = str(existing["webhook_secret_sealed"] if existing is not None else "")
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
                " webhook_secret_sealed, direct_address, direct_network, direct_instructions,"
                " gateway_base_url, gateway_api_key_sealed, gateway_webhook_secret_sealed,"
                " enabled_assets_json, gateway_status_json, gateway_checked_at_ms,"
                " gateway_sweep_json, gateway_wallets_json,"
                " gateway_payout_secret_sealed, updated_at_ms)"
                " VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 0, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,"
                " endpoint_url=excluded.endpoint_url,"
                " webhook_secret_sealed=excluded.webhook_secret_sealed,"
                " direct_address=excluded.direct_address,"
                " direct_network=excluded.direct_network,"
                " direct_instructions=excluded.direct_instructions,"
                " gateway_base_url=excluded.gateway_base_url,"
                " gateway_api_key_sealed=excluded.gateway_api_key_sealed,"
                " gateway_webhook_secret_sealed=excluded.gateway_webhook_secret_sealed,"
                " enabled_assets_json=excluded.enabled_assets_json,"
                " gateway_status_json=excluded.gateway_status_json,"
                " gateway_checked_at_ms=excluded.gateway_checked_at_ms,"
                " gateway_sweep_json=excluded.gateway_sweep_json,"
                " gateway_wallets_json=excluded.gateway_wallets_json,"
                " gateway_payout_secret_sealed=excluded.gateway_payout_secret_sealed,"
                " updated_at_ms=excluded.updated_at_ms",
                (provider, endpoint_url, sealed, direct_address, direct_network,
                 direct_instructions, gateway_base_url, gateway_api_key_sealed,
                 gateway_webhook_sealed, enabled_assets_json,
                 json.dumps(gateway_sweep, separators=(",", ":")),
                 json.dumps(gateway_wallets, separators=(",", ":")),
                 gateway_payout_sealed, self.clock()),
            )
        return self.payment_config()

    def payment_config(self) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None:
            return {"provider": "sandbox", "endpoint_url": "", "webhook_secret_set": False,
                    "direct_address": "", "direct_network": "", "direct_instructions": "",
                    "btcpay_store_id": "", "btcpay_xpub_masked": "",
                    "btcpay_api_key_set": False, "btcpay_webhook_id": "",
                    "btcpay_webhook_ready": False, "btcpay_public_url": "",
                    "gateway_base_url": "", "gateway_api_key_set": False,
                    "gateway_webhook_secret_set": False, "gateway_enabled_assets": [],
                    "gateway_status": {}, "gateway_checked_at_ms": 0,
                    "gateway_sweep": _normalize_sweep({}),
                    "gateway_wallets": {},
                    "gateway_payout_secret_set": False,
                    "gateway_webhook_path": CRYPTO_CALLBACK_PATH}
        assets: List[str] = []
        if row["enabled_assets_json"]:
            try:
                assets = normalize_assets(json.loads(row["enabled_assets_json"]))
            except (ValueError, TypeError, StoreError):
                assets = []
        return {
            "provider": row["provider"],
            "endpoint_url": row["endpoint_url"],
            "webhook_secret_set": bool(row["webhook_secret_sealed"]),
            "direct_address": row["direct_address"],
            "direct_network": row["direct_network"],
            "direct_instructions": row["direct_instructions"],
            "btcpay_store_id": row["btcpay_store_id"],
            "btcpay_xpub_masked": mask_xpub(row["btcpay_xpub"]),
            "btcpay_api_key_set": bool(row["btcpay_api_key_sealed"]),
            "btcpay_webhook_id": row["btcpay_webhook_id"],
            "btcpay_webhook_ready": bool(
                row["btcpay_store_id"] and row["webhook_secret_sealed"]),
            "btcpay_public_url": row["btcpay_public_url"],
            "gateway_base_url": row["gateway_base_url"],
            "gateway_api_key_set": bool(row["gateway_api_key_sealed"]),
            "gateway_webhook_secret_set": bool(row["gateway_webhook_secret_sealed"]),
            "gateway_enabled_assets": assets,
            "gateway_status": _parse_json_object(row["gateway_status_json"]),
            "gateway_checked_at_ms": int(row["gateway_checked_at_ms"]),
            "gateway_sweep": _normalize_sweep(row["gateway_sweep_json"]),
            "gateway_wallets": _parse_json_object(row["gateway_wallets_json"]),
            "gateway_payout_secret_set": bool(row["gateway_payout_secret_sealed"]),
            "gateway_webhook_path": CRYPTO_CALLBACK_PATH,
        }

    def gateway_binding(self) -> Optional[Dict[str, Any]]:
        """Internal credentials/base URL for the self-hosted crypto gateway.

        The sealed key is opened only here for an outbound header; no route
        echoes this dict. A missing or unreadable key is a named refusal.
        """
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or not row["gateway_base_url"]:
            return None
        api_key = ""
        if row["gateway_api_key_sealed"]:
            try:
                api_key = self.vault.open(
                    row["gateway_api_key_sealed"], table="store_payment_config",
                    column="gateway_api_key_sealed", subject="selfhosted_crypto")
            except VaultError:
                raise StoreError(
                    503, "gateway_key_unreadable",
                    "gateway credentials cannot be decrypted; re-enter them in the console",
                ) from None
        webhook_secret = ""
        if row["gateway_webhook_secret_sealed"]:
            try:
                webhook_secret = self.vault.open(
                    row["gateway_webhook_secret_sealed"], table="store_payment_config",
                    column="gateway_webhook_secret_sealed", subject="selfhosted_crypto")
            except VaultError:
                webhook_secret = ""
        assets: List[str] = []
        if row["enabled_assets_json"]:
            try:
                assets = normalize_assets(json.loads(row["enabled_assets_json"]))
            except (ValueError, TypeError, StoreError):
                assets = []
        payout_secret = ""
        if row["gateway_payout_secret_sealed"]:
            try:
                payout_secret = self.vault.open(
                    row["gateway_payout_secret_sealed"], table="store_payment_config",
                    column="gateway_payout_secret_sealed", subject="selfhosted_crypto")
            except VaultError:
                payout_secret = ""
        return {
            "base_url": row["gateway_base_url"],
            "api_key": api_key,
            "webhook_secret": webhook_secret,
            "enabled_assets": assets,
            "sweep": _normalize_sweep(row["gateway_sweep_json"]),
            "wallets": _parse_json_object(row["gateway_wallets_json"]),
            "payout_secret": payout_secret,
            "payout_user": str(getattr(self.config, "crypto_gateway_admin_user", "admin") or "admin"),
            "enabled": row["provider"] == "selfhosted_crypto",
        }

    def gateway_webhook_secret(self) -> str:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or not row["gateway_webhook_secret_sealed"]:
            return ""
        try:
            return self.vault.open(
                row["gateway_webhook_secret_sealed"], table="store_payment_config",
                column="gateway_webhook_secret_sealed", subject="selfhosted_crypto")
        except VaultError:
            return ""

    def gateway_api_key(self) -> str:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or not row["gateway_api_key_sealed"]:
            return ""
        try:
            return self.vault.open(
                row["gateway_api_key_sealed"], table="store_payment_config",
                column="gateway_api_key_sealed", subject="selfhosted_crypto")
        except VaultError:
            return ""

    def gateway_payout_secret(self) -> str:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or not row["gateway_payout_secret_sealed"]:
            return ""
        try:
            return self.vault.open(
                row["gateway_payout_secret_sealed"], table="store_payment_config",
                column="gateway_payout_secret_sealed", subject="selfhosted_crypto")
        except VaultError:
            return ""

    def bootstrap_gateway_config(self, base_url: str, api_key: str,
                                 webhook_secret: str, payout_secret: str = "",
                                 enabled_assets: Any = None) -> Dict[str, Any]:
        """Idempotently apply the installer-minted local engine configuration.

        Fresh installs start from the default sandbox row; the installer writes
        loopback-only base URL and high-entropy keys into the environment and
        this method seals them so the console opens already connected. A
        merchant who already chose another provider or saved their own gateway
        credentials is left untouched.
        """
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is not None and row["provider"] != "sandbox":
            if row["provider"] != "selfhosted_crypto":
                return self.payment_config()
            if (row["gateway_base_url"] and row["gateway_api_key_sealed"]
                    and row["gateway_webhook_secret_sealed"]):
                if not payout_secret or row["gateway_payout_secret_sealed"]:
                    return self.payment_config()
                sealed_payout = self.vault.seal(
                    _gateway_secret_text(payout_secret, "gateway_payout_secret", min_bytes=12),
                    table="store_payment_config",
                    column="gateway_payout_secret_sealed",
                    subject="selfhosted_crypto")
                with self.db.transaction():
                    self.db.execute(
                        "UPDATE store_payment_config SET gateway_payout_secret_sealed = ?,"
                        " updated_at_ms = ? WHERE id = 1",
                        (sealed_payout, self.clock()))
                return self.payment_config()
        safe_url = _safe_gateway_url(base_url)
        sealed_key = self.vault.seal(
            _gateway_secret_text(api_key, "gateway_api_key", min_bytes=8),
            table="store_payment_config", column="gateway_api_key_sealed",
            subject="selfhosted_crypto")
        sealed_hook = self.vault.seal(
            _gateway_secret_text(webhook_secret, "gateway_webhook_secret", min_bytes=16),
            table="store_payment_config", column="gateway_webhook_secret_sealed",
            subject="selfhosted_crypto")
        sealed_payout = row["gateway_payout_secret_sealed"] if row is not None else ""
        if payout_secret:
            sealed_payout = self.vault.seal(
                _gateway_secret_text(payout_secret, "gateway_payout_secret", min_bytes=12),
                table="store_payment_config", column="gateway_payout_secret_sealed",
                subject="selfhosted_crypto")
        assets = list(DEFAULT_GATEWAY_ASSETS)
        if enabled_assets is not None:
            try:
                assets = normalize_assets(enabled_assets)
            except StoreError:
                assets = list(DEFAULT_GATEWAY_ASSETS)
        elif row is not None and row["enabled_assets_json"]:
            try:
                existing_assets = normalize_assets(json.loads(row["enabled_assets_json"]))
                if existing_assets:
                    assets = existing_assets
            except (ValueError, TypeError, StoreError):
                pass
        sweep_raw = row["gateway_sweep_json"] if row is not None else "{}"
        wallets_raw = row["gateway_wallets_json"] if row is not None else "{}"
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO store_payment_config (id, provider, endpoint_url,"
                " webhook_secret_sealed, direct_address, direct_network,"
                " direct_instructions, gateway_base_url, gateway_api_key_sealed,"
                " gateway_webhook_secret_sealed, enabled_assets_json,"
                " gateway_status_json, gateway_checked_at_ms, gateway_sweep_json,"
                " gateway_wallets_json, gateway_payout_secret_sealed, updated_at_ms)"
                " VALUES (1, 'selfhosted_crypto', '', '', '', '', '', ?, ?, ?, ?,"
                " '{}', 0, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET provider='selfhosted_crypto',"
                " gateway_base_url=excluded.gateway_base_url,"
                " gateway_api_key_sealed=excluded.gateway_api_key_sealed,"
                " gateway_webhook_secret_sealed=excluded.gateway_webhook_secret_sealed,"
                " gateway_payout_secret_sealed=excluded.gateway_payout_secret_sealed,"
                " enabled_assets_json=excluded.enabled_assets_json,"
                " gateway_status_json='{}', gateway_checked_at_ms=0,"
                " updated_at_ms=excluded.updated_at_ms",
                (safe_url, sealed_key, sealed_hook,
                 json.dumps(assets, separators=(",", ":")),
                 str(sweep_raw or "{}"), str(wallets_raw or "{}"),
                 sealed_payout, self.clock()),
            )
        return self.payment_config()

    def rotate_gateway_credentials(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Update the sealed access/verification keys without touching orders."""
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or not row["gateway_base_url"]:
            raise StoreError(409, "gateway_not_configured",
                             "安全收款服务尚未启用，请先点击一键启用")
        api_key = str(body.get("gateway_api_key", body.get("api_key")) or "").strip()
        hook = str(body.get("gateway_webhook_secret", body.get("webhook_secret")) or "").strip()
        payout = str(body.get("gateway_payout_secret", body.get("payout_secret")) or "").strip()
        if not api_key and not hook and not payout:
            raise StoreError(400, "credentials_required",
                             "请填写新的访问密钥、回调校验密钥或自动转入凭据")
        sealed_key = row["gateway_api_key_sealed"]
        sealed_hook = row["gateway_webhook_secret_sealed"]
        sealed_payout = row["gateway_payout_secret_sealed"]
        if api_key:
            sealed_key = self.vault.seal(
                _gateway_secret_text(api_key, "gateway_api_key", min_bytes=8),
                table="store_payment_config", column="gateway_api_key_sealed",
                subject="selfhosted_crypto")
        if hook:
            sealed_hook = self.vault.seal(
                _gateway_secret_text(hook, "gateway_webhook_secret", min_bytes=16),
                table="store_payment_config", column="gateway_webhook_secret_sealed",
                subject="selfhosted_crypto")
        if payout:
            sealed_payout = self.vault.seal(
                _gateway_secret_text(payout, "gateway_payout_secret", min_bytes=12),
                table="store_payment_config", column="gateway_payout_secret_sealed",
                subject="selfhosted_crypto")
        with self.db.transaction():
            self.db.execute(
                "UPDATE store_payment_config SET gateway_api_key_sealed = ?,"
                " gateway_webhook_secret_sealed = ?, gateway_payout_secret_sealed = ?,"
                " gateway_status_json = '{}',"
                " gateway_checked_at_ms = 0, updated_at_ms = ? WHERE id = 1",
                (sealed_key, sealed_hook, sealed_payout, self.clock()),
            )
        return self.payment_config()

    def save_gateway_status(self, status: Dict[str, Any]) -> None:
        if not isinstance(status, dict):
            return
        with self.db.transaction():
            self.db.execute(
                "UPDATE store_payment_config SET gateway_status_json = ?,"
                " gateway_checked_at_ms = ?, updated_at_ms = ? WHERE id = 1",
                (json.dumps(status, sort_keys=True, separators=(",", ":")),
                 self.clock(), self.clock()),
            )

    def direct_payment_instructions(self) -> Optional[Dict[str, str]]:
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if row is None or row["provider"] != "direct_address" or not row["direct_address"]:
            return None
        return {
            "provider": "direct_address",
            "address": row["direct_address"],
            "network": row["direct_network"],
            "instructions": row["direct_instructions"],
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

    # ── BTCPay store binding (auto-provisioned, watch-only) ────────────────

    def btcpay_binding(self) -> Optional[Dict[str, Any]]:
        """Internal server-side credentials for BTCPay proxy calls.

        The API key is opened only here for an outbound Authorization header;
        no route echoes this dict. A missing binding returns None; an unreadable
        vault secret is a named refusal, never a silent fallback.
        """
        row = self.db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        if (row is None or not row["btcpay_store_id"]
                or not row["btcpay_api_key_sealed"]):
            return None
        try:
            api_key = self.vault.open(
                row["btcpay_api_key_sealed"],
                table="store_payment_config",
                column="btcpay_api_key_sealed",
                subject=row["btcpay_store_id"],
            )
        except VaultError as exc:
            raise StoreError(503, "btcpay_key_unreadable", str(exc)) from None
        return {
            "store_id": row["btcpay_store_id"],
            "api_key": api_key,
            "xpub": row["btcpay_xpub"],
            "webhook_id": row["btcpay_webhook_id"],
            "webhook_secret_set": bool(row["webhook_secret_sealed"]),
            "public_url": row["btcpay_public_url"],
            "enabled": row["provider"] == "btcpay",
        }

    def save_btcpay_provision(
        self,
        *,
        store_id: str,
        api_key: str,
        xpub: str,
        webhook_id: str,
        webhook_secret: str,
        public_url: str,
        endpoint_url: str = "",
    ) -> Dict[str, Any]:
        sealed_key = self.vault.seal(
            api_key,
            table="store_payment_config",
            column="btcpay_api_key_sealed",
            subject=store_id,
        )
        sealed_hook = self.vault.seal(
            webhook_secret,
            table="store_payment_config",
            column="webhook_secret_sealed",
            subject="btcpay",
        )
        now = self.clock()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT id FROM store_payment_config WHERE id = 1"
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO store_payment_config (id, provider, endpoint_url,"
                    " webhook_secret_sealed, btcpay_store_id, btcpay_api_key_sealed,"
                    " btcpay_xpub, btcpay_webhook_id, btcpay_public_url, updated_at_ms)"
                    " VALUES (1, 'btcpay', ?, ?, ?, ?, ?, ?, ?, ?)",
                    (endpoint_url, sealed_hook, store_id, sealed_key, xpub,
                     webhook_id, public_url, now),
                )
            else:
                conn.execute(
                    "UPDATE store_payment_config SET provider = 'btcpay',"
                    " endpoint_url = ?, webhook_secret_sealed = ?,"
                    " btcpay_store_id = ?, btcpay_api_key_sealed = ?,"
                    " btcpay_xpub = ?, btcpay_webhook_id = ?,"
                    " btcpay_public_url = ?, updated_at_ms = ? WHERE id = 1",
                    (endpoint_url, sealed_hook, store_id, sealed_key, xpub,
                     webhook_id, public_url, now),
                )
            profile = conn.execute(
                "SELECT payment_methods FROM store_profile WHERE id = 1"
            ).fetchone()
            if profile is not None:
                methods = {
                    item.strip()
                    for item in str(profile["payment_methods"] or "").split(",")
                    if item.strip()
                }
                methods.add("btcpay")
                conn.execute(
                    "UPDATE store_profile SET payment_methods = ?, updated_at_ms = ?"
                    " WHERE id = 1",
                    (",".join(sorted(methods)), now),
                )
        return self.payment_config()

    def save_btcpay_xpub(self, xpub: str) -> Dict[str, Any]:
        now = self.clock()
        with self.db.transaction() as conn:
            updated = conn.execute(
                "UPDATE store_payment_config SET btcpay_xpub = ?, updated_at_ms = ?"
                " WHERE id = 1", (xpub, now),
            ).rowcount
        if updated != 1:
            raise StoreError(409, "btcpay_not_provisioned",
                             "provision or configure BTCPay before updating its wallet")
        return self.payment_config()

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
    if field == "payment_methods":
        items = [_PROVIDER_ALIASES.get(item, item) for item in items]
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

            direct_profile = front.set_profile(
                {"payment_methods": ["direct_address", "sandbox"]})
            check("direct_address_is_a_listed_profile_payment_method",
                  direct_profile["payment_methods"] == "direct_address,sandbox")
            direct = front.set_payment_config({
                "provider": "direct_address",
                "direct_address": "  bc1qexampleaddress\x00\x07 ",
                "direct_network": "BTC-CHAIN\x1b",
                "direct_instructions": "转账时请备注订单号后 6 位\x00",
            })
            check("direct_address_config_round_trips_without_secrets",
                  direct["provider"] == "direct_address"
                  and direct["direct_address"] == "bc1qexampleaddress"
                  and direct["direct_network"] == "BTC-CHAIN"
                  and direct["direct_instructions"] == "转账时请备注订单号后 6 位"
                  and direct["endpoint_url"] == ""
                  and direct["webhook_secret_set"] is False)
            check("direct_payment_instructions_return_the_saved_fields",
                  front.direct_payment_instructions() == {
                      "provider": "direct_address", "address": "bc1qexampleaddress",
                      "network": "BTC-CHAIN",
                      "instructions": "转账时请备注订单号后 6 位"})
            check("a_blank_direct_address_is_refused", _raises_code(
                lambda: front.set_payment_config({"provider": "direct_address",
                                                  "direct_address": " \x00 "}),
                "invalid_direct_address"))
            check("overlong_direct_instructions_are_refused", _raises_code(
                lambda: front.set_payment_config({"provider": "direct_address",
                                                  "direct_address": "bc1qok",
                                                  "direct_instructions": "x" * 501}),
                "invalid_direct_instructions"))
            front.set_payment_config({"provider": "sandbox"})
            check("direct_instructions_disappear_for_other_providers",
                  front.direct_payment_instructions() is None)
        finally:
            db.close()
    return checks


def _raises_code(call: Any, code: str) -> bool:
    try:
        call()
    except StoreError as exc:
        return exc.code == code
    return False
