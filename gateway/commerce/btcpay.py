# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Watch-only BTCPay Store orchestration and admin proxy helpers.

Three boundaries live here:

1. **Watch-only only.** A merchant pastes an extended *public* key
   (``xpub``/``ypub``/``zpub``/``tpub``/``vpub``). Anything that looks like a
   private key — extended private key, WIF, hex secret or mnemonic phrase — is
   refused before a single network request can be built, and the submitted
   value is never echoed back.
2. **Least privilege.** Auto-provision creates an isolated BTCPay user, a
   store, binds ``BTC-CHAIN`` to the public key, issues one API key scoped to
   that store with only the ``btcpay.store.*`` policies the wallet/invoice
   proxies need (``cancreateinvoice``, ``canviewinvoices``,
   ``canviewstoresettings``, ``canmodifystoresettings``) and registers one
   ``InvoiceSettled`` webhook. Only public identifiers leave in responses; the
   issued API key and webhook secret are vault-sealed by the storefront and
   never returned.
3. **Injectable transport.** Production dials through ``request_pinned`` (the
   SSRF-pinned connector transport); tests and self-tests inject a fake so the
   full five-step pipeline is proven without touching the network.

Module rule: stdlib only at import time. FastAPI is not needed here.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.database import Database, now_ms
from commerce.errors import StoreError

__all__ = [
    "BtcPayService",
    "CALLBACK_PATH",
    "DEFAULT_PUBLIC_URL",
    "MINIMAL_PERMISSIONS",
    "mask_xpub",
    "validate_xpub",
]

DEFAULT_PUBLIC_URL = "https://bpay.popopx.im"
CALLBACK_PATH = "/api/v1/store/payment/callback"
MINIMAL_PERMISSIONS: Tuple[str, ...] = (
    "btcpay.store.cancreateinvoice",
    "btcpay.store.canviewinvoices",
    "btcpay.store.canviewstoresettings",
    "btcpay.store.canmodifystoresettings",
)
PROVISION_DISABLED_MESSAGE = (
    "当前节点未配置公共 BTCPay 自动开通密钥，请使用手动填写或个人直连地址模式"
)


def _store_scoped_permissions(store_id: str) -> List[str]:
    return ["%s:%s" % (policy, store_id) for policy in MINIMAL_PERMISSIONS]


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {char: index for index, char in enumerate(_B58_ALPHABET)}

#: SLIP-132 / BIP-32 version bytes accepted as watch-only extended public keys.
_XPUB_VERSIONS: Dict[bytes, str] = {
    bytes.fromhex("0488b21e"): "xpub",
    bytes.fromhex("049d7cb2"): "ypub",
    bytes.fromhex("04b24746"): "zpub",
    bytes.fromhex("043587cf"): "tpub",
    bytes.fromhex("045f1cf6"): "vpub",
}
#: Extended private counterparts. Rejected by name so the refusal is explicit.
_XPRV_VERSIONS: Dict[bytes, str] = {
    bytes.fromhex("0488ade4"): "xprv",
    bytes.fromhex("049d7878"): "yprv",
    bytes.fromhex("04b2430c"): "zprv",
    bytes.fromhex("04358394"): "tprv",
    bytes.fromhex("045f18bc"): "vprv",
    bytes.fromhex("044a4e28"): "uprv",
}
_XPRV_PREFIXES = frozenset(("xprv", "yprv", "zprv", "tprv", "vprv", "uprv"))
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _refuse_private() -> None:
    raise StoreError(
        400,
        "private_key_refused",
        "private keys, WIF and mnemonic seed phrases are refused; "
        "only a watch-only xpub/zpub public key is accepted",
    )


def _b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        index = _B58_INDEX.get(char)
        if index is None:
            raise ValueError("invalid base58 character")
        number = number * 58 + index
    raw = bytearray()
    while number:
        number, remainder = divmod(number, 256)
        raw.append(remainder)
    raw.reverse()
    padding = 0
    for char in text:
        if char == "1":
            padding += 1
        else:
            break
    return b"\x00" * padding + bytes(raw)


def _b58encode(raw: bytes) -> str:
    number = int.from_bytes(raw, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _B58_ALPHABET[remainder] + encoded
    padding = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * padding + encoded


def validate_xpub(value: Any) -> str:
    """Return a verified watch-only extended public key or raise StoreError.

    Private material is rejected by prefix/shape first (never decoded or
    echoed); public keys must be Base58Check encoded, 78-byte payloads with an
    accepted public version and a compressed-point key byte.
    """
    text = "" if value is None else str(value).strip()
    if not text:
        raise StoreError(400, "invalid_xpub", "xpub is required")
    if len(text) > 200:
        raise StoreError(400, "invalid_xpub", "xpub is too long")
    if any(char.isspace() for char in text):
        _refuse_private()
    if text[:4].lower() in _XPRV_PREFIXES:
        _refuse_private()
    if text.startswith("-----BEGIN"):
        _refuse_private()
    if len(text) == 64 and all(char in _HEX_CHARS for char in text):
        _refuse_private()
    if len(text) in (51, 52) and text[0] in "5KL9c":
        _refuse_private()
    if any(char not in _B58_INDEX for char in text):
        raise StoreError(
            400, "invalid_xpub",
            "xpub must be a Base58Check extended public key",
        )
    try:
        raw = _b58decode(text)
    except ValueError:
        raise StoreError(400, "invalid_xpub", "xpub is not valid Base58") from None
    if len(raw) != 82:
        raise StoreError(400, "invalid_xpub", "xpub must decode to 78 payload bytes")
    payload, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise StoreError(400, "invalid_xpub", "xpub checksum does not verify")
    version = payload[:4]
    if version in _XPRV_VERSIONS:
        _refuse_private()
    if version not in _XPUB_VERSIONS:
        raise StoreError(
            400, "invalid_xpub",
            "unsupported extended public key prefix; use xpub/ypub/zpub/tpub/vpub",
        )
    key_bytes = payload[45:78]
    if len(key_bytes) != 33 or key_bytes[0] not in (0x02, 0x03):
        raise StoreError(400, "invalid_xpub", "xpub does not carry a compressed public key")
    return text


def mask_xpub(value: Any) -> str:
    text = "" if value is None else str(value).strip()
    if not text:
        return ""
    if len(text) <= 12:
        return text[:2] + "..." + text[-2:]
    return text[:6] + "..." + text[-4:]


def _valid_public_base_url(value: Any) -> str:
    text = str(value or "").strip().rstrip("/")
    if not text or " " in text:
        raise StoreError(
            400, "public_base_url_required",
            "set the store public_base_url before provisioning BTCPay so the "
            "InvoiceSettled webhook has a reachable callback",
        )
    lowered = text.lower()
    if not (lowered.startswith("http://") or lowered.startswith("https://")):
        raise StoreError(
            400, "public_base_url_required",
            "store public_base_url must be an http(s) URL",
        )
    rest = text.split("://", 1)[1]
    host = rest.split("/", 1)[0]
    if not host:
        raise StoreError(
            400, "public_base_url_required",
            "store public_base_url has no host",
        )
    return text


def _safe_address(value: Any) -> str:
    text = str(value or "").replace("\x00", "").strip()
    return text[:256]


def extract_preview_addresses(data: Any, limit: int = 3) -> List[str]:
    """Pull derived addresses out of the Greenfield preview response shapes."""
    items: Any = data
    if isinstance(data, dict):
        items = None
        for key in ("addresses", "derivedAddresses", "preview", "result", "wallet"):
            candidate = data.get(key)
            if isinstance(candidate, (list, dict)):
                items = candidate
                break
        if items is None:
            items = [data]
    if not isinstance(items, list):
        return []
    addresses: List[str] = []
    for item in items:
        if isinstance(item, str):
            address = _safe_address(item)
        elif isinstance(item, dict):
            address = _safe_address(
                item.get("address") or item.get("derivedAddress") or item.get("Address")
            )
        else:
            address = ""
        if address:
            addresses.append(address)
        if len(addresses) >= limit:
            break
    return addresses


def _extract_invoice_items(data: Any) -> List[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("invoices", "items", "data", "results"):
            candidate = data.get(key)
            if isinstance(candidate, list):
                return candidate
    return []


def _sanitize_invoice(item: Any, base_url: str) -> Optional[Dict[str, Any]]:
    if not isinstance(item, dict):
        return None
    invoice_id = str(item.get("invoiceId") or item.get("id") or "").strip()
    if not invoice_id:
        return None
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    order_id = (
        metadata.get("orderId")
        or metadata.get("order_id")
        or item.get("orderId")
        or ""
    )
    amount = item.get("amount")
    amount_text = "" if amount is None else str(amount)
    currency = str(item.get("currency") or "").strip()
    status = str(item.get("status") or "").strip()
    created = item.get("createdTime")
    created_value: Any = ""
    created_at_ms: Optional[int] = None
    if isinstance(created, bool):
        created_value = ""
    elif isinstance(created, (int, float)):
        created_value = created
        seconds = int(created)
        created_at_ms = seconds * 1000 if seconds < 10_000_000_000 else seconds
    elif isinstance(created, str):
        created_value = created
    checkout_link = str(item.get("checkoutLink") or "").strip()
    if checkout_link.startswith("/"):
        checkout_link = base_url.rstrip("/") + checkout_link
    if not (
        checkout_link.lower().startswith("https://")
        or checkout_link.lower().startswith("http://")
    ):
        checkout_link = ""
    return {
        "invoiceId": invoice_id[:200],
        "orderId": str(order_id or "")[:200],
        "amount": amount_text[:80],
        "currency": currency[:20],
        "status": status[:40],
        "createdTime": created_value,
        "createdAtMs": created_at_ms,
        "checkoutLink": checkout_link[:2048],
    }


class BtcPayService:
    """Greenfield auto-provision + per-store wallet/invoice admin proxy."""

    def __init__(
        self,
        storefront: Any,
        config: Any,
        *,
        transport: Optional[Callable[..., Any]] = None,
        clock: Callable[[], int] = now_ms,
    ) -> None:
        self.storefront = storefront
        self.config = config
        self.transport = transport
        self.clock = clock

    # ── transport ───────────────────────────────────────────────────────────

    def _base_url(self) -> str:
        base = str(getattr(self.config, "btcpay_public_url", "") or "").strip()
        return (base or DEFAULT_PUBLIC_URL).rstrip("/")

    def _admin_key(self) -> str:
        return str(getattr(self.config, "btcpay_provision_admin_key", "") or "").strip()

    def _request(
        self,
        method: str,
        url: str,
        *,
        token: str,
        body: Optional[Dict[str, Any]] = None,
        step: str,
    ) -> Any:
        headers = {
            "Accept": "application/json",
            "Authorization": "token " + str(token or ""),
        }
        payload = b""
        if body is not None:
            payload = json.dumps(
                body, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            if self.transport is not None:
                response = self.transport(method, url, headers, payload, 15.0)
            else:
                from app.connectors import request_pinned

                response = request_pinned(
                    url,
                    method=method,
                    headers=headers,
                    body=payload,
                    timeout=15.0,
                    max_bytes=1_000_000,
                    allow_private=True,
                )
        except StoreError:
            raise
        except Exception as exc:  # noqa: BLE001 — remote failure is a stable refusal
            raise StoreError(
                502,
                "btcpay_unreachable",
                "BTCPay request failed during %s: %s" % (step, type(exc).__name__),
            ) from None
        status = int(
            getattr(response, "status", getattr(response, "status_code", 0)) or 0
        )
        raw = getattr(response, "body", b"") or b""
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        data: Any = None
        if raw:
            try:
                data = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                data = None
        if status < 200 or status >= 300:
            raise StoreError(
                502,
                "btcpay_request_failed",
                "BTCPay %s answered HTTP %d" % (step, status),
            )
        return data

    @staticmethod
    def _dict_response(data: Any, step: str) -> Dict[str, Any]:
        if not isinstance(data, dict):
            raise StoreError(
                502, "btcpay_bad_response",
                "BTCPay %s did not return a JSON object" % step,
            )
        return data

    # ── auto-provision (5 steps, local write only after all remote calls) ───

    def auto_provision(self, body: Dict[str, Any]) -> Dict[str, Any]:
        payload = body if isinstance(body, dict) else {}
        raw_xpub = payload.get("xpub")
        if raw_xpub is None:
            raw_xpub = payload.get("zpub")
        xpub = validate_xpub(raw_xpub)
        admin_key = self._admin_key()
        if not admin_key:
            raise StoreError(
                503, "btcpay_provision_not_configured", PROVISION_DISABLED_MESSAGE
            )
        profile = self.storefront.profile()
        if profile is None:
            raise StoreError(
                409, "store_profile_required",
                "create the store profile before provisioning BTCPay",
            )
        public_base_url = _valid_public_base_url(profile.get("public_base_url"))
        base = self._base_url()
        suffix = secrets.token_hex(8)
        user_email = "store-%s@provision.popopx.local" % suffix
        user_password = secrets.token_hex(24)

        self._request(
            "POST",
            base + "/api/v1/users",
            token=admin_key,
            body={
                "email": user_email,
                "password": user_password,
                "isAdministrator": False,
            },
            step="create_user",
        )
        store_data = self._dict_response(
            self._request(
                "POST",
                base + "/api/v1/stores",
                token=admin_key,
                body={
                    "name": str(profile.get("name") or ""),
                    "defaultCurrency": str(profile.get("currency") or "USD"),
                },
                step="create_store",
            ),
            "create_store",
        )
        store_id = str(store_data.get("id") or "").strip()
        if not store_id:
            raise StoreError(
                502, "btcpay_bad_response",
                "BTCPay create_store returned no store id",
            )
        quoted_store = urllib.parse.quote(store_id, safe="")
        self._request(
            "PUT",
            "%s/api/v1/stores/%s/payment-methods/BTC-CHAIN" % (base, quoted_store),
            token=admin_key,
            body={"enabled": True, "config": {"derivationScheme": xpub}},
            step="bind_wallet",
        )
        key_data = self._dict_response(
            self._request(
                "POST",
                base + "/api/v1/api-keys",
                token=admin_key,
                body={
                    "label": "popopx-store-%s" % suffix,
                    "permissions": _store_scoped_permissions(store_id),
                },
                step="create_api_key",
            ),
            "create_api_key",
        )
        api_key = str(
            key_data.get("apiKey") or key_data.get("api_key") or ""
        ).strip()
        if not api_key:
            raise StoreError(
                502, "btcpay_bad_response",
                "BTCPay create_api_key returned no apiKey",
            )
        callback_url = public_base_url.rstrip("/") + CALLBACK_PATH
        webhook_data = self._dict_response(
            self._request(
                "POST",
                "%s/api/v1/stores/%s/webhooks" % (base, quoted_store),
                token=admin_key,
                body={
                    "url": callback_url,
                    "enabled": True,
                    "automaticRedelivery": True,
                    "authorizedEvents": {
                        "everything": False,
                        "specificEvents": ["InvoiceSettled"],
                    },
                },
                step="create_webhook",
            ),
            "create_webhook",
        )
        webhook_id = str(webhook_data.get("id") or "").strip()
        webhook_secret = str(webhook_data.get("secret") or "").strip()
        if not webhook_id or not webhook_secret:
            raise StoreError(
                502, "btcpay_bad_response",
                "BTCPay create_webhook returned no id/secret",
            )

        payment = self.storefront.save_btcpay_provision(
            store_id=store_id,
            api_key=api_key,
            xpub=xpub,
            webhook_id=webhook_id,
            webhook_secret=webhook_secret,
            public_url=base,
            endpoint_url=base,
        )
        return {
            "store_id": store_id,
            "xpub_masked": mask_xpub(xpub),
            "webhook_ready": True,
            "webhook_id": webhook_id,
            "public_url": base,
            "payment": payment,
        }

    # ── embedded store + watch-only wallet manager ─────────────────────────

    def _binding(self) -> Tuple[Dict[str, Any], str]:
        binding = self.storefront.btcpay_binding()
        if binding is None:
            raise StoreError(
                409, "btcpay_not_provisioned",
                "先使用一键自动开通或保存 BTCPay 凭证后再管理 Store 与钱包",
            )
        base = str(binding.get("public_url") or self._base_url()).rstrip("/")
        return binding, base

    def wallet(self) -> Dict[str, Any]:
        binding, base = self._binding()
        store_id = str(binding["store_id"])
        quoted_store = urllib.parse.quote(store_id, safe="")
        data = self._request(
            "GET",
            "%s/api/v1/stores/%s/payment-methods/BTC-CHAIN/wallet/preview"
            % (base, quoted_store),
            token=str(binding["api_key"]),
            step="wallet_preview",
        )
        if data is not None and not isinstance(data, (list, dict)):
            raise StoreError(
                502, "btcpay_bad_response",
                "BTCPay wallet_preview returned an unexpected shape",
            )
        return {
            "store_id": store_id,
            "xpub_masked": mask_xpub(binding.get("xpub")),
            "enabled": bool(binding.get("enabled")),
            "webhook_ready": bool(binding.get("webhook_secret_set")),
            "public_url": base,
            "addresses": extract_preview_addresses(data, limit=3),
        }

    def update_wallet(self, body: Dict[str, Any]) -> Dict[str, Any]:
        payload = body if isinstance(body, dict) else {}
        raw_xpub = payload.get("xpub")
        if raw_xpub is None:
            raw_xpub = payload.get("zpub")
        xpub = validate_xpub(raw_xpub)
        binding, base = self._binding()
        store_id = str(binding["store_id"])
        quoted_store = urllib.parse.quote(store_id, safe="")
        self._request(
            "PUT",
            "%s/api/v1/stores/%s/payment-methods/BTC-CHAIN" % (base, quoted_store),
            token=str(binding["api_key"]),
            body={"enabled": True, "config": {"derivationScheme": xpub}},
            step="update_wallet",
        )
        self.storefront.save_btcpay_xpub(xpub)
        return self.wallet()

    def invoices(self) -> List[Dict[str, Any]]:
        binding, base = self._binding()
        store_id = str(binding["store_id"])
        quoted_store = urllib.parse.quote(store_id, safe="")
        data = self._request(
            "GET",
            "%s/api/v1/stores/%s/invoices?take=20" % (base, quoted_store),
            token=str(binding["api_key"]),
            step="invoices",
        )
        items = _extract_invoice_items(data)
        sanitized: List[Dict[str, Any]] = []
        for item in items:
            row = _sanitize_invoice(item, base)
            if row is not None:
                sanitized.append(row)
            if len(sanitized) >= 20:
                break
        return sanitized


# ── self-test ───────────────────────────────────────────────────────────────


def _make_xpub(prefix: str, seed: bytes) -> str:
    version = next(v for v, name in _XPUB_VERSIONS.items() if name == prefix)
    chain = hashlib.sha256(b"chain|" + seed).digest()
    key = b"\x02" + hashlib.sha256(b"key|" + seed).digest()
    payload = version + bytes([0]) + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x00" + chain + key
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


def _raises_code(call: Any, code: str) -> bool:
    try:
        call()
    except StoreError as exc:
        return exc.code == code
    return False


def self_test() -> List[str]:
    """Watch-only validation, five-step provisioning, and wallet/invoice proxy."""
    import tempfile
    from pathlib import Path
    from types import SimpleNamespace

    from commerce.storefront import Storefront

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("btcpay self_test failed: %s" % name)
        checks.append(name)

    seen = ["xpub", "ypub", "zpub", "tpub", "vpub"]
    keys = {prefix: _make_xpub(prefix, prefix.encode("ascii")) for prefix in seen}
    check(
        "validate_xpub_accepts_the_five_watch_only_prefixes",
        all(validate_xpub(keys[prefix]) == keys[prefix] for prefix in seen),
    )
    check(
        "extended_private_keys_are_refused_by_prefix",
        all(
            _raises_code(
                lambda value=prefix + "1" * 107: validate_xpub(value),
                "private_key_refused",
            )
            for prefix in ("xprv", "yprv", "zprv", "tprv", "vprv")
        ),
    )
    check(
        "wif_hex_and_mnemonic_secrets_are_refused",
        _raises_code(lambda: validate_xpub("5" + "H" * 50), "private_key_refused")
        and _raises_code(lambda: validate_xpub("K" + "x" * 51), "private_key_refused")
        and _raises_code(lambda: validate_xpub("ab" * 32), "private_key_refused")
        and _raises_code(
            lambda: validate_xpub("alpha beta gamma delta epsilon zeta eta theta"),
            "private_key_refused",
        ),
    )
    check(
        "malformed_xpub_is_refused",
        _raises_code(lambda: validate_xpub(keys["xpub"][:-1] + "1"), "invalid_xpub")
        and _raises_code(lambda: validate_xpub("not-base58-0OIl"), "invalid_xpub")
        and _raises_code(lambda: validate_xpub(""), "invalid_xpub"),
    )
    check(
        "mask_xpub_keeps_the_prefix_and_suffix",
        mask_xpub(keys["zpub"]) == keys["zpub"][:6] + "..." + keys["zpub"][-4:]
        and mask_xpub("") == "",
    )

    with tempfile.TemporaryDirectory(prefix="popopx-btcpay-") as tmp:
        db = Database(Path(tmp) / "btcpay.db")
        try:
            counter = [0]

            def secret_factory(size: int) -> bytes:
                counter[0] += 1
                return hashlib.sha256(b"btcpay-%d" % counter[0]).digest()[:size]

            config = SimpleNamespace(
                btcpay_public_url="https://bpay.popopx.im",
                btcpay_provision_admin_key="provision-admin-secret-key",
            )
            front = Storefront(
                db, config, secret_factory=secret_factory,
                clock=lambda: 1_700_000_000_000,
            )
            front.set_profile({
                "name": "Lantern Books",
                "currency": "USD",
                "public_base_url": "https://books.example.com",
                "payment_methods": ["sandbox"],
            })
            if front.profile() and "sandbox" not in front.profile()["payment_methods"]:
                raise AssertionError("btcpay self_test setup failed")

            calls: List[Dict[str, Any]] = []
            api_key_secret = "store-api-key-secret-0001"
            webhook_secret = "webhook-secret-0001"

            def transport(method, url, headers, body, timeout):
                parsed = json.loads(body.decode("utf-8")) if body else {}
                calls.append({
                    "method": method, "url": url,
                    "headers": dict(headers), "body": parsed,
                })
                if method == "POST" and url.endswith("/api/v1/users"):
                    return SimpleNamespace(status=200, body=b'{"id":"user-1"}')
                if method == "POST" and url.endswith("/api/v1/stores"):
                    return SimpleNamespace(status=200, body=b'{"id":"store-btc-1"}')
                if method == "PUT" and url.endswith("/payment-methods/BTC-CHAIN"):
                    return SimpleNamespace(status=200, body=b'{"enabled":true}')
                if method == "POST" and url.endswith("/api/v1/api-keys"):
                    return SimpleNamespace(
                        status=200,
                        body=json.dumps({"apiKey": api_key_secret}).encode(),
                    )
                if method == "POST" and url.endswith("/webhooks"):
                    return SimpleNamespace(
                        status=200,
                        body=json.dumps({
                            "id": "wh-1", "secret": webhook_secret,
                        }).encode(),
                    )
                if method == "GET" and url.endswith("/wallet/preview"):
                    return SimpleNamespace(
                        status=200,
                        body=json.dumps([
                            "bc1qpreview0001", "bc1qpreview0002",
                            "bc1qpreview0003", "bc1qpreview0004",
                        ]).encode(),
                    )
                if method == "GET" and "/invoices?take=20" in url:
                    invoices = [
                        {
                            "invoiceId": "inv-%d" % index,
                            "metadata": {"orderId": "ord-%d" % index},
                            "amount": "12.00",
                            "currency": "USD",
                            "status": "Settled",
                            "createdTime": 1_700_000_000 + index,
                            "checkoutLink": "https://bpay.popopx.im/i/inv-%d" % index,
                        }
                        for index in range(22)
                    ]
                    return SimpleNamespace(
                        status=200, body=json.dumps(invoices).encode()
                    )
                return SimpleNamespace(status=404, body=b"{}")

            service = BtcPayService(front, config, transport=transport)
            provisioned = service.auto_provision({"xpub": keys["zpub"]})
            check(
                "auto_provision_runs_the_five_greenfield_steps",
                len(calls) == 5
                and [(c["method"], c["url"].replace(
                    "https://bpay.popopx.im", "")) for c in calls]
                == [
                    ("POST", "/api/v1/users"),
                    ("POST", "/api/v1/stores"),
                    ("PUT", "/api/v1/stores/store-btc-1/payment-methods/BTC-CHAIN"),
                    ("POST", "/api/v1/api-keys"),
                    ("POST", "/api/v1/stores/store-btc-1/webhooks"),
                ]
                and all(
                    c["headers"].get("Authorization") == "token provision-admin-secret-key"
                    for c in calls
                ),
            )
            check(
                "the_five_steps_carry_the_merchant_terms_and_minimal_permissions",
                calls[1]["body"].get("name") == "Lantern Books"
                and calls[1]["body"].get("defaultCurrency") == "USD"
                and calls[2]["body"].get("config", {}).get("derivationScheme") == keys["zpub"]
                and calls[3]["body"].get("permissions")
                == _store_scoped_permissions("store-btc-1")
                and calls[4]["body"].get("url")
                == "https://books.example.com" + CALLBACK_PATH
                and calls[4]["body"].get("authorizedEvents") == {
                    "everything": False,
                    "specificEvents": ["InvoiceSettled"],
                },
            )
            payment = front.payment_config()
            dump = json.dumps({"provisioned": provisioned, "payment": payment})
            check(
                "auto_provision_persists_btcpay_and_never_returns_secrets",
                provisioned["store_id"] == "store-btc-1"
                and provisioned["webhook_ready"] is True
                and provisioned["xpub_masked"] == mask_xpub(keys["zpub"])
                and payment["provider"] == "btcpay"
                and payment["btcpay_store_id"] == "store-btc-1"
                and payment["btcpay_api_key_set"] is True
                and payment["btcpay_webhook_ready"] is True
                and api_key_secret not in dump
                and webhook_secret not in dump
                and "btcpay" in (front.profile() or {}).get("payment_methods", "").split(","),
            )

            no_key_service = BtcPayService(
                front,
                SimpleNamespace(
                    btcpay_public_url="https://bpay.popopx.im",
                    btcpay_provision_admin_key="",
                ),
                transport=transport,
            )
            check(
                "auto_provision_without_an_admin_key_degrades_gracefully",
                _raises_code(
                    lambda: no_key_service.auto_provision({"xpub": keys["xpub"]}),
                    "btcpay_provision_not_configured",
                )
                and len(calls) == 5,
            )
            try:
                no_key_service.auto_provision({"xpub": keys["xpub"]})
            except StoreError as exc:
                check(
                    "the_unconfigured_message_names_both_fallbacks",
                    exc.detail == PROVISION_DISABLED_MESSAGE
                    and "手动填写" in exc.detail and "个人直连地址" in exc.detail,
                )

            # Separate fresh store for an atomic-failure proof.
            fail_db = Database(Path(tmp) / "fail.db")
            try:
                fail_front = Storefront(
                    fail_db, config, secret_factory=secret_factory,
                    clock=lambda: 1_700_000_000_000,
                )
                fail_front.set_profile({
                    "name": "Fail Store", "currency": "USD",
                    "public_base_url": "https://fail.example.com",
                    "payment_methods": ["sandbox"],
                })

                def failing_transport(method, url, headers, body, timeout):
                    if url.endswith("/api/v1/api-keys"):
                        return SimpleNamespace(status=500, body=b"{}")
                    return transport(method, url, headers, body, timeout)

                failing = BtcPayService(
                    fail_front, config, transport=failing_transport
                )
                refused = _raises_code(
                    lambda: failing.auto_provision({"xpub": keys["xpub"]}),
                    "btcpay_request_failed",
                )
                check(
                    "a_remote_failure_leaves_local_state_untouched",
                    refused
                    and fail_front.payment_config()["provider"] == "sandbox"
                    and fail_front.payment_config()["btcpay_store_id"] == ""
                    and "btcpay" not in (
                        fail_front.profile() or {}
                    ).get("payment_methods", "").split(","),
                )
            finally:
                fail_db.close()

            calls.clear()
            wallet = service.wallet()
            check(
                "wallet_status_returns_three_preview_addresses_and_uses_store_key",
                wallet["store_id"] == "store-btc-1"
                and wallet["xpub_masked"] == mask_xpub(keys["zpub"])
                and wallet["addresses"] == [
                    "bc1qpreview0001", "bc1qpreview0002", "bc1qpreview0003"
                ]
                and len(calls) == 1
                and calls[0]["headers"].get("Authorization") == "token " + api_key_secret
                and api_key_secret not in json.dumps(wallet)
                and webhook_secret not in json.dumps(wallet),
            )
            new_key = _make_xpub("xpub", b"replacement")
            calls.clear()
            updated = service.update_wallet({"xpub": new_key})
            check(
                "wallet_update_rebinds_btc_chain_and_refreshes_preview",
                len(calls) == 2
                and calls[0]["method"] == "PUT"
                and calls[0]["body"].get("config", {}).get("derivationScheme") == new_key
                and calls[1]["method"] == "GET"
                and updated["xpub_masked"] == mask_xpub(new_key)
                and front.payment_config()["btcpay_xpub_masked"] == mask_xpub(new_key),
            )
            before = len(calls)
            check(
                "wallet_update_refuses_private_keys_before_any_request",
                _raises_code(
                    lambda: service.update_wallet({"xpub": "zprv" + "1" * 107}),
                    "private_key_refused",
                )
                and len(calls) == before,
            )
            calls.clear()
            invoices = service.invoices()
            check(
                "invoices_proxy_returns_twenty_sanitized_rows",
                len(invoices) == 20
                and len(calls) == 1
                and calls[0]["url"].endswith("/invoices?take=20")
                and invoices[0]["invoiceId"] == "inv-0"
                and invoices[0]["orderId"] == "ord-0"
                and invoices[0]["amount"] == "12.00"
                and invoices[0]["currency"] == "USD"
                and invoices[0]["status"] == "Settled"
                and invoices[0]["createdAtMs"] == 1_700_000_000_000
                and invoices[0]["checkoutLink"].startswith("https://bpay.popopx.im/")
                and api_key_secret not in json.dumps(invoices)
                and webhook_secret not in json.dumps(invoices),
            )
        finally:
            db.close()
    return checks
