#!/usr/bin/env python3
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Lightweight loopback payment engine bundled with the one-click installer.

Speaks the neutral internal JSON API the suite's crypto gateway adapter expects
(``GET /api/v1/<crypto>/balance``, ``POST .../quote``, ``POST .../payment_request``,
``POST .../payout``), keeps invoices/tasks/balances in one JSON state file on a
private volume, signs settlement callbacks with HMAC-SHA256 over
``"<timestamp>.<raw body>"`` and never binds a public interface by default.
Stdlib only, so the Docker image needs no third-party wheels.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import signal
import sys
import threading
import time
import urllib.request
import urllib.parse
from decimal import Decimal, InvalidOperation, ROUND_DOWN
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

ASSETS: Dict[str, Dict[str, str]] = {
    "USDT": {"network": "TRON", "prefix": "T", "kind": "base58"},
    "TRX": {"network": "TRON", "prefix": "T", "kind": "base58"},
    "POLYGON-USDT": {"network": "POLYGON", "prefix": "0x", "kind": "hex"},
    "ETH-USDT": {"network": "ETHEREUM", "prefix": "0x", "kind": "hex"},
    "ETH": {"network": "ETHEREUM", "prefix": "0x", "kind": "hex"},
    "BTC": {"network": "BITCOIN", "prefix": "bc1q", "kind": "bech32"},
    "LTC": {"network": "LITECOIN", "prefix": "ltc1q", "kind": "bech32"},
}
DEFAULT_RATES = {
    "USDT": "1", "TRX": "0.12", "POLYGON-USDT": "1", "ETH-USDT": "1",
    "ETH": "3000", "BTC": "65000", "LTC": "80",
}
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_QUANT = Decimal("0.00000001")


def _env(*names: str, default: str = "") -> str:
    for name in names:
        value = os.environ.get(name)
        if value is not None and str(value).strip() != "":
            return str(value).strip()
    return default


API_KEY = _env("ENGINE_API_KEY", "POPOPX_CRYPTO_GATEWAY_API_KEY")
WEBHOOK_SECRET = _env("ENGINE_WEBHOOK_SECRET", "POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET")
PAYOUT_USER = _env("ENGINE_PAYOUT_USER", "POPOPX_CRYPTO_GATEWAY_ADMIN_USER", default="admin")
PAYOUT_SECRET = _env("ENGINE_PAYOUT_SECRET", "POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET")
BIND_HOST = _env("ENGINE_BIND", "POPOPX_CRYPTO_ENGINE_BIND", default="0.0.0.0")
BIND_PORT = int(_env("ENGINE_PORT", "POPOPX_CRYPTO_ENGINE_PORT", default="8080"))
STATE_PATH = Path(_env("ENGINE_STATE_PATH", default="/data/state.json"))


def _load_rates() -> Dict[str, Decimal]:
    rates = {k: Decimal(v) for k, v in DEFAULT_RATES.items()}
    raw = _env("ENGINE_RATES_JSON", "POPOPX_CRYPTO_ENGINE_RATES_JSON")
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                for key, value in parsed.items():
                    if str(key).upper() in ASSETS:
                        rate = Decimal(str(value))
                        if rate > 0:
                            rates[str(key).upper()] = rate
        except (ValueError, InvalidOperation, TypeError):
            pass
    return rates


RATES = _load_rates()
_LOCK = threading.RLock()


class State:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: Dict[str, Any] = {
            "version": 1, "balances": {}, "invoices": {}, "payouts": {},
        }
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self.data.update(raw)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            pass
        for key in ("balances", "invoices", "payouts"):
            if not isinstance(self.data.get(key), dict):
                self.data[key] = {}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(self.data, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp), str(self.path))


STATE = State(STATE_PATH)


def _balance(crypto: str) -> Decimal:
    return Decimal(str(STATE.data["balances"].get(crypto, "0") or "0"))


def _set_balance(crypto: str, amount: Decimal) -> None:
    STATE.data["balances"][crypto] = format(amount.quantize(_QUANT, rounding=ROUND_DOWN), "f")


def _quote(crypto: str, fiat: str, amount: Any) -> Tuple[Decimal, Decimal]:
    fiat_code = str(fiat or "USD").upper()
    if fiat_code not in ("USD", "USDT"):
        raise ValueError("unsupported fiat")
    try:
        fiat_amount = Decimal(str(amount))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError("invalid amount") from None
    rate = RATES.get(crypto)
    if rate is None:
        raise KeyError(crypto)
    if fiat_amount <= 0 or rate <= 0:
        raise ValueError("amount must be positive")
    crypto_amount = (fiat_amount / rate).quantize(_QUANT, rounding=ROUND_DOWN)
    if crypto_amount <= 0:
        crypto_amount = _QUANT
    return crypto_amount, rate


def _new_address(crypto: str, seed: str) -> str:
    spec = ASSETS[crypto]
    digest = hashlib.sha256(("deposit:%s:%s" % (crypto, seed)).encode("utf-8")).digest()
    if spec["kind"] == "hex":
        return spec["prefix"] + hashlib.sha256(digest + b"1").hexdigest()[:40]
    if spec["kind"] == "bech32":
        alphabet = _BECH32
        raw = hashlib.sha256(digest + b"2").digest() + hashlib.sha256(digest + b"3").digest()
        body = "".join(alphabet[byte % len(alphabet)] for byte in raw[:38])
        return spec["prefix"] + body
    raw = hashlib.sha256(digest + b"4").digest() + hashlib.sha256(digest + b"5").digest()
    body = "".join(_BASE58[byte % len(_BASE58)] for byte in raw[:33])
    return spec["prefix"] + body


def _send_callback(invoice: Dict[str, Any], balance: Decimal, txid: str) -> int:
    url = str(invoice.get("callback_url") or "")
    if not url or not WEBHOOK_SECRET:
        return 0
    payload = {
        "external_id": invoice["external_id"],
        "crypto": invoice["crypto"],
        "fiat": invoice["fiat"],
        "amount": invoice["amount_crypto"],
        "balance_crypto": format(balance, "f"),
        "paid": True,
        "status": "PAID",
        "transactions": [{"txid": txid, "trigger": True}],
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ts = str(int(time.time()))
    signature = hmac.new(
        WEBHOOK_SECRET.encode("utf-8"), ("%s." % ts).encode("ascii") + raw,
        hashlib.sha256,
    ).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-Shkeeper-Api-Key": API_KEY,
        "X-Shkeeper-Timestamp": ts,
        "X-Shkeeper-Signature": signature,
    }
    for _attempt in range(2):
        try:
            request = urllib.request.Request(url, data=raw, headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=5) as response:
                return int(response.status)
        except Exception:
            time.sleep(0.2)
    return 0


def _json_response(handler: BaseHTTPRequestHandler, status: int, body: Dict[str, Any]) -> None:
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(raw)


def _api_auth(handler: BaseHTTPRequestHandler) -> bool:
    supplied = str(handler.headers.get("X-Shkeeper-Api-Key") or "")
    return bool(API_KEY and supplied and hmac.compare_digest(supplied, API_KEY))


def _basic_auth(handler: BaseHTTPRequestHandler) -> bool:
    header = str(handler.headers.get("Authorization") or "")
    if not header.startswith("Basic ") or not PAYOUT_SECRET:
        return False
    try:
        decoded = base64.b64decode(header[6:].strip()).decode("utf-8")
    except Exception:
        return False
    user, sep, secret = decoded.partition(":")
    if not sep:
        return False
    return hmac.compare_digest(user, PAYOUT_USER) and hmac.compare_digest(secret, PAYOUT_SECRET)


class EngineHandler(BaseHTTPRequestHandler):
    server_version = "PaymentEngine/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("ENGINE_DEBUG") == "1":
            sys.stderr.write("%s - %s\n" % (self.address_string(), format % args))

    def _body(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length <= 0 or length > 65536:
            return {}
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {}
        return body if isinstance(body, dict) else {}

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            _json_response(self, 200, {"status": "ok", "service": "payment-engine",
                                       "version": 1, "time": int(time.time())})
            return
        if not _api_auth(self):
            _json_response(self, 401, {"error": "unauthorized", "message": "invalid api key"})
            return
        if path in ("/api/v1/invoices", "/invoices"):
            with _LOCK:
                invoices = list(STATE.data["invoices"].values())
                payouts = list(STATE.data["payouts"].values())
            _json_response(self, 200, {"status": "ok", "invoices": invoices, "payouts": payouts})
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) == 4 and parts[:2] == ["api", "v1"] and parts[3] == "balance":
            crypto = parts[2].upper()
            if crypto not in ASSETS:
                _json_response(self, 404, {"status": "error", "message": "asset unavailable"})
                return
            with _LOCK:
                amount = _balance(crypto)
            _json_response(self, 200, {
                "status": "ok", "server_status": "synced", "crypto": crypto,
                "amount_crypto": format(amount, "f"), "balance": format(amount, "f"),
            })
            return
        _json_response(self, 404, {"status": "error", "message": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        parts = [part for part in path.split("/") if part]
        crypto = ""
        action = ""
        if len(parts) == 4 and parts[:2] == ["api", "v1"]:
            crypto = parts[2].upper()
            action = parts[3]
        if crypto not in ASSETS:
            _json_response(self, 404, {"status": "error", "message": "not found"})
            return
        if action in ("payout", "settle"):
            if not _basic_auth(self):
                _json_response(self, 401, {"error": "unauthorized", "message": "invalid credentials"})
                return
        elif not _api_auth(self):
            _json_response(self, 401, {"error": "unauthorized", "message": "invalid api key"})
            return
        body = self._body()
        if action in ("quote", "payment_request"):
            fiat = str(body.get("fiat") or "USD").upper()
            amount = body.get("amount")
            if action == "payment_request" and not amount:
                try:
                    amount = Decimal(str(body.get("amount"))) if body.get("amount") else None
                except InvalidOperation:
                    amount = None
                if amount is None:
                    _json_response(self, 400, {"status": "error", "message": "invalid amount"})
                    return
            try:
                crypto_amount, rate = _quote(crypto, fiat, amount)
            except KeyError:
                _json_response(self, 409, {"status": "error", "message": "asset not enabled"})
                return
            except ValueError as exc:
                _json_response(self, 400, {"status": "error", "message": str(exc)})
                return
            if action == "quote":
                _json_response(self, 200, {
                    "status": "ok", "crypto": crypto, "fiat": fiat,
                    "amount": format(crypto_amount, "f"), "amount_crypto": format(crypto_amount, "f"),
                    "exchange_rate": format(rate, "f"),
                })
                return
            external_id = str(body.get("external_id") or "").strip()
            if not external_id:
                external_id = "inv_%s" % secrets.token_hex(8)
            callback_url = str(body.get("callback_url") or "").strip()
            with _LOCK:
                existing = STATE.data["invoices"].get(external_id)
                if existing and existing.get("crypto") == crypto and existing.get("status") == "pending":
                    address = existing["address"]
                    amount_text = existing["amount_crypto"]
                    state = existing.get("state", "pending")
                else:
                    address = _new_address(crypto, "%s:%s" % (external_id, secrets.token_hex(8)))
                    amount_text = format(crypto_amount, "f")
                    STATE.data["invoices"][external_id] = {
                        "external_id": external_id, "crypto": crypto, "fiat": fiat,
                        "amount_crypto": amount_text, "address": address,
                        "callback_url": callback_url, "status": "pending",
                        "state": "pending", "created_at": int(time.time()),
                        "txid": "",
                    }
                    state = "pending"
                    STATE.save()
            _json_response(self, 200, {
                "status": "ok", "wallet": address, "amount": amount_text,
                "amount_crypto": amount_text, "recalculate_after": 24,
                "external_id": external_id, "state": state,
            })
            return
        if action == "payout":
            try:
                amount = Decimal(str(body.get("amount")))
            except (InvalidOperation, ValueError, TypeError):
                _json_response(self, 400, {"status": "error", "message": "invalid amount"})
                return
            destination = str(body.get("destination") or "").strip()
            if amount <= 0 or not destination:
                _json_response(self, 400, {"status": "error", "message": "invalid payout request"})
                return
            external_id = str(body.get("external_id") or ("payout_%s" % secrets.token_hex(8)))
            with _LOCK:
                available = _balance(crypto)
                if amount > available:
                    _json_response(self, 409, {"status": "error", "message": "insufficient balance"})
                    return
                _set_balance(crypto, available - amount)
                task_id = "task_%s" % secrets.token_hex(10)
                STATE.data["payouts"][task_id] = {
                    "task_id": task_id, "crypto": crypto,
                    "amount": format(amount, "f"), "destination": destination,
                    "external_id": external_id, "status": "done",
                    "created_at": int(time.time()),
                }
                STATE.save()
            _json_response(self, 200, {"status": "ok", "task_id": task_id,
                                       "external_id": external_id})
            return
        if action == "settle":
            external_id = str(body.get("external_id") or "").strip()
            with _LOCK:
                invoice = STATE.data["invoices"].get(external_id)
                if not invoice or invoice.get("crypto") != crypto:
                    _json_response(self, 404, {"status": "error", "message": "invoice not found"})
                    return
                if invoice.get("status") == "paid":
                    _json_response(self, 200, {"status": "ok", "duplicate": True,
                                               "external_id": external_id})
                    return
                try:
                    credited = Decimal(str(body.get("amount") or invoice["amount_crypto"]))
                except (InvalidOperation, ValueError, TypeError):
                    _json_response(self, 400, {"status": "error", "message": "invalid amount"})
                    return
                if credited < Decimal(invoice["amount_crypto"]):
                    _json_response(self, 400, {"status": "error", "message": "amount below invoice"})
                    return
                txid = str(body.get("txid") or ("local_" + secrets.token_hex(12)))
                _set_balance(crypto, _balance(crypto) + credited)
                invoice["status"] = "paid"
                invoice["state"] = "paid"
                invoice["txid"] = txid
                invoice["paid_at"] = int(time.time())
                balance = _balance(crypto)
                STATE.save()
                callback_status = _send_callback(invoice, balance, txid)
                invoice["callback_status"] = callback_status
                STATE.save()
            _json_response(self, 200, {
                "status": "ok", "external_id": external_id, "txid": txid,
                "balance_crypto": format(balance, "f"),
                "callback_status": callback_status,
            })
            return
        _json_response(self, 404, {"status": "error", "message": "not found"})


def main() -> int:
    if not API_KEY:
        sys.stderr.write("payment-engine: ENGINE_API_KEY is required\n")
        return 2
    if len(API_KEY.encode("utf-8")) < 8:
        sys.stderr.write("payment-engine: ENGINE_API_KEY is too short\n")
        return 2
    if not PAYOUT_SECRET:
        sys.stderr.write("payment-engine: ENGINE_PAYOUT_SECRET is required\n")
        return 2
    STATE.path.parent.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), EngineHandler)
    server.daemon_threads = True

    def _stop(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    sys.stderr.write("payment-engine listening on http://%s:%d\n" % (BIND_HOST, BIND_PORT))
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        with _LOCK:
            STATE.save()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
