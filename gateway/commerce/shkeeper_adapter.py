# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""White-label client for an isolated self-hosted crypto payment gateway.

The upstream node speaks a small JSON API over the loopback/intranet link:
``GET /api/v1/<crypto>/balance`` reports sync state, ``POST .../quote`` prices
a fiat amount, and ``POST .../payment_request`` creates one invoice/sub-address
per asset. Its native webhook signs ``"{timestamp}." + raw_body`` with
HMAC-SHA256 and expects HTTP 202.

Nothing external is named here: response fields, errors and status labels are
converted to neutral suite vocabulary before they leave this module. Raw
upstream messages/tracebacks never propagate. stdlib only at import time; the
production transport is the SSRF-pinned connector helper, injected lazily so
tests and self-tests run without network or FastAPI.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.database import now_ms
from commerce.errors import StoreError

__all__ = [
    "ASSET_CATALOG",
    "CRYPTO_CALLBACK_PATH",
    "CryptoGatewayService",
    "DEFAULT_GATEWAY_ASSETS",
    "normalize_assets",
    "normalize_wallets",
    "payment_uri_for",
    "sanitize_status",
    "validate_wallet_address",
]

CRYPTO_CALLBACK_PATH = "/api/v1/store/payment/crypto-gateway/callback"

#: Canonical suite asset -> (upstream crypto id, network label, URI scheme).
ASSET_CATALOG: Dict[str, Dict[str, str]] = {
    "USDT-TRC20": {"crypto": "USDT", "network": "TRON", "scheme": "tron"},
    "USDT-POLYGON": {"crypto": "POLYGON-USDT", "network": "POLYGON", "scheme": "ethereum"},
    "BTC": {"crypto": "BTC", "network": "BITCOIN", "scheme": "bitcoin"},
    "LTC": {"crypto": "LTC", "network": "LITECOIN", "scheme": "litecoin"},
    "USDT-ERC20": {"crypto": "ETH-USDT", "network": "ETHEREUM", "scheme": "ethereum"},
    "ETH": {"crypto": "ETH", "network": "ETHEREUM", "scheme": "ethereum"},
    "TRX": {"crypto": "TRX", "network": "TRON", "scheme": "tron"},
}
DEFAULT_GATEWAY_ASSETS: Tuple[str, ...] = ("USDT-TRC20", "USDT-POLYGON", "BTC", "LTC")

_WALLET_PATTERNS: Dict[str, Tuple[re.Pattern, str]] = {
    "USDT-TRC20": (re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$"),
                   "TRC20 地址应以 T 开头，共 34 位"),
    "TRX": (re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$"),
            "TRON 地址应以 T 开头，共 34 位"),
    "USDT-POLYGON": (re.compile(r"^0x[0-9a-fA-F]{40}$"),
                     "Polygon 地址应为 0x 开头的 42 位十六进制"),
    "USDT-ERC20": (re.compile(r"^0x[0-9a-fA-F]{40}$"),
                   "Ethereum 地址应为 0x 开头的 42 位十六进制"),
    "ETH": (re.compile(r"^0x[0-9a-fA-F]{40}$"),
            "Ethereum 地址应为 0x 开头的 42 位十六进制"),
    "BTC": (re.compile(r"^(bc1[ac-hj-np-z02-9]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$"),
            "Bitcoin 地址应为 bc1 开头或 1/3 开头的传统地址"),
    "LTC": (re.compile(r"^(ltc1[ac-hj-np-z02-9]{11,71}|[LM3][1-9A-HJ-NP-Za-km-z]{25,34})$"),
            "Litecoin 地址应为 ltc1 开头或 L/M/3 开头的传统地址"),
}


def validate_wallet_address(asset: Any, value: Any) -> str:
    """Check one merchant receiving-wallet address in the asset's own format.

    Empty is allowed here so a merchant can enable the channel first and paste
    the wallet later; every non-empty value must match the coin's address shape
    before it is stored or shown on the checkout page.
    """
    asset_key = str(asset or "").strip().upper()
    spec = _WALLET_PATTERNS.get(asset_key)
    if spec is None:
        raise StoreError(400, "invalid_enabled_assets",
                         "unsupported asset %r" % str(asset or ""))
    address = re.sub(r"[\x00-\x1f\x7f]", "", str(value or "")).strip()
    if not address:
        return ""
    if len(address) > 200 or not spec[0].match(address):
        raise StoreError(
            400, "invalid_wallet_address",
            "%s 收款钱包地址格式不正确：%s" % (asset_key, spec[1]),
        )
    return address


def normalize_wallets(value: Any, assets: Any = None) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise StoreError(400, "invalid_gateway_wallets", "gateway_wallets must be an object")
    allowed_assets = list(assets) if assets is not None else list(ASSET_CATALOG)
    out: Dict[str, str] = {}
    for key, raw in value.items():
        asset = str(key or "").strip().upper()
        if asset not in ASSET_CATALOG or asset not in allowed_assets:
            raise StoreError(400, "invalid_gateway_wallets",
                             "unsupported wallet asset %r" % str(key or ""))
        address = validate_wallet_address(asset, raw)
        if address:
            out[asset] = address
    return out

_STATUS_LABELS = {
    "ready": "收款就绪",
    "syncing": "同步中",
    "offline": "暂不可用",
}
_GATEWAY_UNAVAILABLE = "安全收款服务暂时不可用，请稍后重试"
_GATEWAY_TIMEOUT = 4.0


def normalize_assets(value: Any) -> List[str]:
    if isinstance(value, str):
        raw = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        raw = [str(part).strip() for part in value if str(part).strip()]
    else:
        raise StoreError(400, "invalid_enabled_assets", "enabled_assets must be a list")
    if not raw:
        raise StoreError(400, "invalid_enabled_assets",
                         "enabled_assets must name at least one supported asset")
    out: List[str] = []
    for item in raw:
        asset = item.upper()
        if asset not in ASSET_CATALOG:
            raise StoreError(
                400, "invalid_enabled_assets",
                "unsupported asset %r; choose from %s"
                % (item, ", ".join(ASSET_CATALOG)),
            )
        if asset not in out:
            out.append(asset)
    return out


def sanitize_status(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text == "synced":
        return "ready"
    if text == "offline":
        return "offline"
    if text:
        return "syncing"
    return "offline"


def payment_uri_for(asset: str, address: str, amount_crypto: str) -> str:
    spec = ASSET_CATALOG.get(asset.upper())
    if spec is None:
        raise StoreError(400, "invalid_enabled_assets", "unsupported asset %r" % asset)
    amount = urllib.parse.quote(str(amount_crypto), safe=".")
    return "%s:%s?amount=%s" % (spec["scheme"], address, amount)


def _response_status(resp: Any) -> int:
    try:
        return int(getattr(resp, "status", getattr(resp, "status_code", 0)) or 0)
    except (TypeError, ValueError):
        return 0


def _response_json(resp: Any) -> Any:
    raw = getattr(resp, "body", b"")
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    try:
        return json.loads(raw) if raw else None
    except (ValueError, TypeError):
        return None


def _default_transport(method: str, url: str, headers: Dict[str, str],
                       body: bytes, timeout: float) -> Any:
    from app.connectors import request_pinned

    return request_pinned(
        url, method=method, headers=headers, body=body or b"",
        timeout=timeout, max_bytes=1_000_000, allow_private=True,
    )


class CryptoGatewayService:
    """Quote/invoice/health client for the isolated intra/intranet gateway."""

    def __init__(self, storefront: Any, config: Any = None,
                 *, transport: Optional[Callable[..., Any]] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.storefront = storefront
        self.config = config
        self.transport = transport or _default_transport
        self.clock = clock

    # ── transport ───────────────────────────────────────────────────────────

    def _request(self, binding: Dict[str, Any], method: str, path: str,
                 payload: Optional[Dict[str, Any]] = None, *,
                 auth: str = "") -> Any:
        url = str(binding.get("base_url") or "").rstrip("/") + path
        headers = {"Accept": "application/json", "X-Shkeeper-Api-Key": str(binding.get("api_key") or "")}
        if auth:
            headers["Authorization"] = auth
        body = b""
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            resp = self.transport(method, url, headers, body, 10.0)
        except StoreError:
            raise
        except Exception:
            raise StoreError(502, "gateway_unavailable", _GATEWAY_UNAVAILABLE) from None
        status = _response_status(resp)
        if status in (401, 403):
            raise StoreError(502, "gateway_auth_failed", "安全收款服务未通过凭据校验，请更新安全凭据后重试")
        if status >= 400:
            raise StoreError(502, "gateway_unavailable", _GATEWAY_UNAVAILABLE)
        data = _response_json(resp)
        if not isinstance(data, dict):
            raise StoreError(502, "gateway_unavailable", _GATEWAY_UNAVAILABLE)
        if str(data.get("status") or "").lower() == "error" or data.get("error"):
            message = str(data.get("message") or "").lower()
            if "api key" in message or "auth" in message or "permission" in message:
                raise StoreError(502, "gateway_auth_failed",
                                 "安全收款服务未通过凭据校验，请更新安全凭据后重试")
            if "unavailable" in message or "not enabled" in message:
                raise StoreError(409, "asset_unavailable",
                                 "所选币种在该收款节点上暂不可用")
            raise StoreError(502, "gateway_request_failed", "安全收款服务未能完成请求，请稍后重试")
        return data

    # ── probes and invoice capability ───────────────────────────────────────

    def _asset_status(self, binding: Dict[str, Any], asset: str) -> Dict[str, Any]:
        spec = ASSET_CATALOG[asset]
        base = {"asset": asset, "coin": spec["crypto"], "network": spec["network"]}
        if not binding.get("api_key"):
            return {**base, "status": "offline", "label": _STATUS_LABELS["offline"],
                    "error_code": "gateway_not_configured"}
        try:
            data = self._request(
                binding, "GET",
                "/api/v1/%s/balance" % urllib.parse.quote(spec["crypto"], safe=""),
            )
        except StoreError as exc:
            return {**base, "status": "offline", "label": _STATUS_LABELS["offline"],
                    "error_code": exc.code}
        state = sanitize_status(data.get("server_status"))
        return {**base, "status": state, "label": _STATUS_LABELS[state]}

    def health(self) -> Dict[str, Any]:
        binding = self.storefront.gateway_binding()
        if binding is None:
            return {"configured": False, "overall": "offline",
                    "overall_label": _STATUS_LABELS["offline"],
                    "assets": [], "last_error_code": "gateway_not_configured"}
        assets = binding.get("enabled_assets") or list(DEFAULT_GATEWAY_ASSETS)
        workers = max(1, min(4, len(assets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda a: self._asset_status(binding, a), assets))
        states = [item["status"] for item in results]
        if not states or all(s == "offline" for s in states):
            overall = "offline"
        elif all(s == "ready" for s in states):
            overall = "ready"
        else:
            overall = "syncing"
        last_error = ""
        for item in results:
            if item.get("error_code"):
                last_error = str(item["error_code"])
                if last_error == "gateway_auth_failed":
                    break
        result = {
            "configured": True,
            "overall": overall,
            "overall_label": _STATUS_LABELS[overall],
            "assets": results,
            "last_error_code": last_error,
        }
        try:
            self.storefront.save_gateway_status({
                "overall": overall,
                "overall_label": _STATUS_LABELS[overall],
                "assets": results,
                "last_error_code": last_error,
            })
        except Exception:
            pass
        return result

    def quote(self, asset: str, fiat: str, amount: str) -> Dict[str, Any]:
        asset = str(asset or "").upper()
        if asset not in ASSET_CATALOG:
            raise StoreError(400, "invalid_enabled_assets", "unsupported asset %r" % asset)
        binding = self._require_binding()
        spec = ASSET_CATALOG[asset]
        data = self._request(
            binding, "POST",
            "/api/v1/%s/quote" % urllib.parse.quote(spec["crypto"], safe=""),
            {"fiat": fiat, "amount": str(amount)},
        )
        return {
            "asset": asset,
            "coin": spec["crypto"],
            "network": spec["network"],
            "fiat": fiat,
            "amount_fiat": str(amount),
            "amount_crypto": str(data.get("amount_crypto") or ""),
            "exchange_rate": str(data.get("exchange_rate") or ""),
        }

    def create_invoice(self, asset: str, *, order_id: str, external_id: str,
                       fiat: str, amount: str, callback_url: str) -> Dict[str, Any]:
        asset = str(asset or "").upper()
        if asset not in ASSET_CATALOG:
            raise StoreError(400, "invalid_enabled_assets", "unsupported asset %r" % asset)
        binding = self._require_binding()
        spec = ASSET_CATALOG[asset]
        data = self._request(
            binding, "POST",
            "/api/v1/%s/payment_request" % urllib.parse.quote(spec["crypto"], safe=""),
            {"external_id": external_id, "fiat": fiat, "amount": str(amount),
             "callback_url": callback_url},
        )
        address = str(data.get("wallet") or "").strip()
        amount_crypto = str(data.get("amount") or "").strip()
        if not address or not amount_crypto:
            raise StoreError(502, "gateway_request_failed", "安全收款服务未能生成收款信息，请稍后重试")
        try:
            hours = int(data.get("recalculate_after") or 0)
        except (TypeError, ValueError):
            hours = 0
        expires_at_ms = self.clock() + max(1, hours) * 3_600_000 if hours > 0 else self.clock() + 1_800_000
        return {
            "asset": asset,
            "coin": spec["crypto"],
            "network": spec["network"],
            "address": address,
            "amount_crypto": amount_crypto,
            "amount_fiat": str(amount),
            "currency": fiat,
            "payment_uri": payment_uri_for(asset, address, amount_crypto),
            "external_id": external_id,
            "expires_at_ms": expires_at_ms,
            "order_id": order_id,
        }

    def test_connection(self) -> Dict[str, Any]:
        health = self.health()
        if not health.get("configured"):
            return {"ok": False, "code": "gateway_not_configured",
                    "message": "请先完成安全收款通道配置",
                    "assets": health.get("assets", []),
                    "invoice_capability": False}
        if health.get("last_error_code") == "gateway_auth_failed":
            return {"ok": False, "code": "gateway_auth_failed",
                    "message": "安全凭据未通过校验，请更新后重试",
                    "assets": health.get("assets", []),
                    "invoice_capability": False}
        if health.get("overall") == "offline":
            return {"ok": False, "code": "gateway_unavailable",
                    "message": "安全收款服务暂时无法连接，请稍后重试",
                    "assets": health.get("assets", []),
                    "invoice_capability": False}
        profile = self.storefront.profile() or {}
        fiat = str(profile.get("currency") or "USD").upper()
        invoice_capability = False
        invoice_error = ""
        for item in health.get("assets", []):
            if item.get("status") != "offline":
                try:
                    quote = self.quote(item["asset"], fiat, "1.00")
                    invoice_capability = bool(quote.get("amount_crypto"))
                    if invoice_capability:
                        break
                except StoreError as exc:
                    invoice_error = exc.code
        code = "" if invoice_capability else (invoice_error or "invoice_capability_failed")
        return {
            "ok": bool(invoice_capability and health.get("overall") != "offline"),
            "code": code,
            "message": "收款服务连接自检通过" if invoice_capability else "收款能力自检未通过",
            "assets": health.get("assets", []),
            "overall": health.get("overall", "offline"),
            "invoice_capability": invoice_capability,
            "last_error_code": health.get("last_error_code", ""),
        }

    def payout(self, asset: str, amount: str, destination: str,
               *, external_id: str = "") -> Dict[str, Any]:
        """Submit a payout task from the engine balance to the merchant wallet.

        The isolated engine's payout endpoint uses HTTP Basic auth with the
        per-install admin credential minted by the installer; it is never the
        merchant-facing API key and is stored vault-sealed.
        """
        asset = str(asset or "").upper()
        if asset not in ASSET_CATALOG:
            raise StoreError(400, "invalid_enabled_assets", "unsupported asset %r" % asset)
        destination = validate_wallet_address(asset, destination)
        if not destination:
            raise StoreError(400, "invalid_wallet_address",
                             "%s 收款钱包地址尚未填写" % asset)
        binding = self._require_binding()
        secret = str(binding.get("payout_secret") or "")
        if not secret:
            raise StoreError(409, "payout_credentials_missing",
                             "收款服务的自动转入凭据尚未初始化，请重新运行一键安装脚本")
        user = str(binding.get("payout_user") or "admin")
        token = base64.b64encode(("%s:%s" % (user, secret)).encode("utf-8")).decode("ascii")
        spec = ASSET_CATALOG[asset]
        data = self._request(
            binding, "POST",
            "/api/v1/%s/payout" % urllib.parse.quote(spec["crypto"], safe=""),
            {"amount": str(amount), "destination": destination, "fee": "",
             "external_id": external_id or ("payout:%s" % asset)},
            auth="Basic " + token,
        )
        task_id = str(data.get("task_id") or "").strip()
        if not task_id:
            raise StoreError(502, "gateway_request_failed", "收款服务未能创建转入任务")
        return {
            "asset": asset,
            "coin": spec["crypto"],
            "amount": str(amount),
            "destination": destination,
            "task_id": task_id,
            "external_id": external_id or ("payout:%s" % asset),
        }

    def sweep(self, asset: Optional[str] = None) -> Dict[str, Any]:
        """Move the engine's available balance into the merchant's wallets now."""
        binding = self.storefront.gateway_binding()
        if binding is None or not binding.get("api_key"):
            raise StoreError(409, "gateway_not_configured",
                             "安全收款服务尚未启用，请点击一键启用")
        wallets = dict(binding.get("wallets") or {})
        if not wallets:
            raise StoreError(409, "wallet_not_configured",
                             "请先填写收款钱包地址")
        chosen: List[str] = []
        if asset:
            key = str(asset).upper()
            if key not in wallets:
                raise StoreError(409, "wallet_not_configured",
                                 "%s 尚未填写收款钱包地址" % key)
            chosen = [key]
        else:
            chosen = [a for a in (binding.get("enabled_assets") or wallets.keys())
                      if a in wallets]
        if not chosen:
            raise StoreError(409, "wallet_not_configured",
                             "请先填写收款钱包地址")
        transfers: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        for item in chosen:
            spec = ASSET_CATALOG[item]
            try:
                bal = self._request(
                    binding, "GET",
                    "/api/v1/%s/balance" % urllib.parse.quote(spec["crypto"], safe=""),
                )
                raw_amount = str(
                    bal.get("amount_crypto") or bal.get("balance") or bal.get("amount") or "0"
                )
                try:
                    due = Decimal(raw_amount)
                except InvalidOperation:
                    due = Decimal("0")
                if due <= 0:
                    continue
                transfer = self.payout(
                    item, format(due, "f"), wallets[item],
                    external_id="sweep:%s:%s" % (item, self.clock()),
                )
                transfers.append({**transfer, "status": "submitted"})
            except StoreError as exc:
                errors.append({"asset": item, "code": exc.code, "message": exc.detail})
        if not transfers and errors:
            first = errors[0]
            raise StoreError(409 if first["code"].startswith(("payout_", "wallet_"))
                             else 502, first["code"], first["message"])
        message = (
            "已发起转入，款项将进入您填写的收款钱包"
            if transfers else "当前暂无可转入余额，到账后可再次点击"
        )
        return {"ok": True, "transfers": transfers, "errors": errors, "message": message}

    def auto_payout(self, order_id: str, asset: str, amount: str) -> Optional[Dict[str, Any]]:
        """Best-effort transfer into the merchant's wallet after settlement."""
        binding = self.storefront.gateway_binding()
        if binding is None:
            return None
        wallets = dict(binding.get("wallets") or {})
        destination = wallets.get(str(asset or "").upper(), "")
        if not destination or not binding.get("payout_secret"):
            return None
        try:
            due = Decimal(str(amount or "0"))
        except InvalidOperation:
            return None
        if due <= 0:
            return None
        try:
            return self.payout(str(asset).upper(), format(due, "f"), destination,
                               external_id="order:%s:%s" % (order_id, asset))
        except StoreError:
            return None

    def sweep_capability(self) -> Dict[str, Any]:
        config = self.storefront.payment_config()
        wallets = config.get("gateway_wallets") or {}
        applied = bool(wallets) and bool(config.get("gateway_payout_secret_set"))
        return {
            "applied": applied,
            "capability": "auto_wallet_payout",
            "message": "顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预",
        }

    def _require_binding(self) -> Dict[str, Any]:
        binding = self.storefront.gateway_binding()
        if binding is None or not binding.get("api_key"):
            raise StoreError(409, "gateway_not_configured",
                             "安全收款服务尚未启用，请点击一键启用")
        return binding


def _raises_code(call: Any, code: str) -> bool:
    try:
        call()
    except StoreError as exc:
        return exc.code == code
    return False


def self_test() -> List[str]:
    """Asset mapping, sanitized health, quote/invoice shape and error hygiene."""
    import hashlib
    import tempfile
    from pathlib import Path
    from types import SimpleNamespace

    from app.database import Database
    from commerce.storefront import Storefront

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("shkeeper_adapter self_test failed: %s" % name)
        checks.append(name)

    assets = normalize_assets(["btc", "USDT-TRC20", "BTC"])
    check("asset_aliases_are_canonicalized_and_deduplicated",
          assets == ["BTC", "USDT-TRC20"])
    check("unknown_assets_are_refused",
          _raises_code(lambda: normalize_assets(["DOGE"]), "invalid_enabled_assets"))
    check("payment_uris_use_the_asset_scheme",
          payment_uri_for("BTC", "bc1qaddr", "0.01").startswith("bitcoin:bc1qaddr?amount=")
          and payment_uri_for("USDT-POLYGON", "0xabc", "5").startswith("ethereum:0xabc?amount=")
          and payment_uri_for("LTC", "ltc1qaddr", "0.2").startswith("litecoin:ltc1qaddr?amount=")
          and payment_uri_for("USDT-TRC20", "Taddr", "5").startswith("tron:Taddr?amount="))
    check("status_labels_are_neutral",
          sanitize_status("Synced") == "ready" and sanitize_status("Offline") == "offline"
          and sanitize_status("Syncing") == "syncing" and sanitize_status("") == "offline")

    with tempfile.TemporaryDirectory(prefix="popopx-gateway-") as tmp:
        db = Database(Path(tmp) / "gateway.db")
        try:
            counter = [0]

            def secret_factory(size: int) -> bytes:
                counter[0] += 1
                return hashlib.sha256(b"gateway-%d" % counter[0]).digest()[:size]

            config = SimpleNamespace(public_base_url="https://suite.example.com")
            front = Storefront(db, config, secret_factory=secret_factory,
                               clock=lambda: 1_700_000_000_000)
            front.set_profile({
                "name": "Corner Shop", "currency": "USD",
                "public_base_url": "https://shop.example.com",
                "payment_methods": ["selfhosted_crypto"], "status": "open",
            })
            for bad in ("https://api.example.com", "http://8.8.8.8:5000",
                        "http://user:pw@127.0.0.1:5000", "http://127.0.0.1:5000/admin"):
                check("public_or_ambiguous_gateway_urls_are_refused_%d" % len(checks),
                      _raises_code(lambda value=bad: front.set_payment_config({
                          "provider": "selfhosted_crypto",
                          "gateway_base_url": value}), "invalid_gateway_base_url"))
            saved = front.set_payment_config({
                "provider": "shkeeper",
                "gateway_base_url": "http://127.0.0.1:5000/",
                "gateway_api_key": "gateway-access-key-0001",
                "gateway_webhook_secret": "gateway-webhook-secret-0001",
                "enabled_assets": ["USDT-TRC20", "BTC"],
                "sweep_address": "cold-wallet-address-1",
                "sweep_threshold": "100",
            })
            check("provider_alias_stays_white_label",
                  saved["provider"] == "selfhosted_crypto"
                  and "shkeeper" not in json.dumps(saved).lower())
            check("gateway_secrets_are_sealed_and_masked",
                  saved["gateway_api_key_set"] and saved["gateway_webhook_secret_set"]
                  and "gateway-access-key-0001" not in json.dumps(saved)
                  and "gateway-webhook-secret-0001" not in json.dumps(saved))
            check("gateway_enabled_assets_and_sweep_round_trip",
                  saved["gateway_enabled_assets"] == ["USDT-TRC20", "BTC"]
                  and saved["gateway_sweep"]["address"] == "cold-wallet-address-1"
                  and saved["gateway_sweep"]["threshold"] == "100")
            check("gateway_binding_round_trips_secrets",
                  front.gateway_binding()["api_key"] == "gateway-access-key-0001"
                  and front.gateway_webhook_secret() == "gateway-webhook-secret-0001")
            rotated = front.rotate_gateway_credentials({
                "gateway_api_key": "gateway-access-key-0002",
                "gateway_webhook_secret": "gateway-webhook-secret-0002"})
            check("gateway_key_rotation_replaces_both_secrets",
                  rotated["gateway_api_key_set"] and rotated["gateway_webhook_secret_set"]
                  and front.gateway_api_key() == "gateway-access-key-0002"
                  and front.gateway_webhook_secret() == "gateway-webhook-secret-0002")

            calls: List[Dict[str, Any]] = []
            mode = {"balance": "Synced", "error": None}

            def transport(method, url, headers, body, timeout):
                parsed = json.loads(body.decode("utf-8")) if body else {}
                calls.append({"method": method, "url": url,
                              "headers": dict(headers), "body": parsed})
                if mode["error"] == "auth":
                    return SimpleNamespace(status=200, body=json.dumps({
                        "status": "error", "message": "Bad API key",
                        "traceback": "secret-traceback-marker"}).encode())
                if method == "GET" and url.endswith("/balance"):
                    return SimpleNamespace(status=200, body=json.dumps({
                        "name": "BTC", "server_status": mode["balance"],
                        "amount_crypto": "1.0", "display_name": "Bitcoin"}).encode())
                if method == "POST" and url.endswith("/quote"):
                    return SimpleNamespace(status=200, body=json.dumps({
                        "status": "success", "fiat": "USD", "amount_fiat": "1.00",
                        "crypto": "BTC", "amount_crypto": "0.00001",
                        "exchange_rate": "100000"}).encode())
                if method == "POST" and url.endswith("/payment_request"):
                    return SimpleNamespace(status=200, body=json.dumps({
                        "status": "success", "id": 7, "exchange_rate": "100000",
                        "amount": "0.00005", "wallet": "bc1qsubaddr",
                        "recalculate_after": 1, "display_name": "Bitcoin"}).encode())
                return SimpleNamespace(status=404, body=b"{}")

            service = CryptoGatewayService(front, config, transport=transport,
                                           clock=lambda: 1_700_000_000_000)
            health = service.health()
            check("health_maps_synced_to_ready_label",
                  health["overall"] == "ready"
                  and health["assets"][0]["status"] == "ready"
                  and health["assets"][0]["label"] == "收款就绪")
            mode["balance"] = "Offline"
            check("health_maps_offline_to_offline_label",
                  service.health()["assets"][0]["status"] == "offline")
            mode["balance"] = "Syncing"
            check("health_maps_unknown_sync_to_syncing_label",
                  service.health()["assets"][0]["status"] == "syncing")
            mode["balance"] = "Synced"
            test_result = service.test_connection()
            check("connection_self_check_probes_assets_and_quote",
                  test_result["ok"] and test_result["invoice_capability"]
                  and any(c["url"].endswith("/quote") for c in calls))
            header = next(c["headers"].get("X-Shkeeper-Api-Key") for c in calls
                          if c["headers"].get("X-Shkeeper-Api-Key"))
            check("outbound_requests_carry_the_access_key",
                  header == "gateway-access-key-0002")
            invoice = service.create_invoice(
                "BTC", order_id="ord_1", external_id="ord_1:BTC", fiat="USD",
                amount="5.00", callback_url="https://suite.example.com" + CRYPTO_CALLBACK_PATH)
            check("invoice_creation_confirms_address_amount_and_uri",
                  invoice["address"] == "bc1qsubaddr"
                  and invoice["amount_crypto"] == "0.00005"
                  and invoice["payment_uri"].startswith("bitcoin:bc1qsubaddr")
                  and invoice["expires_at_ms"] > 1_700_000_000_000)
            req = next(c for c in calls if c["url"].endswith("/payment_request"))
            check("invoice_request_carries_string_fiat_and_callback_path",
                  req["body"]["external_id"] == "ord_1:BTC"
                  and req["body"]["fiat"] == "USD" and req["body"]["amount"] == "5.00"
                  and req["body"]["callback_url"].endswith(CRYPTO_CALLBACK_PATH))
            mode["error"] = "auth"
            failed = service.test_connection()
            check("auth_failure_is_sanitized_without_raw_message_or_traceback",
                  failed["ok"] is False and failed["code"] == "gateway_auth_failed"
                  and "secret-traceback-marker" not in json.dumps(failed)
                  and "Bad API key" not in json.dumps(failed))
            check("sweep_capability_names_automatic_wallet_payout",
                  service.sweep_capability()["capability"] == "auto_wallet_payout")
        finally:
            db.close()
    return checks
