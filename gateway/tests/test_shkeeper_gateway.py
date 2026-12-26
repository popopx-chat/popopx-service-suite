# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Self-hosted crypto gateway adapter over the real HTTP app (white-label).

Covers the full contract without touching the network: schema v17 migration,
vault-sealed credentials/masking and safe intranet URL validation, multi-coin
quote/order channel provisioning through an injected transport, the script-free
suite checkout page, webhook verification (API key, timestamp window, HMAC over
raw bytes, asset/currency/amount checks) with idempotent settlement and
sanitized audit rows, admin status/test/rotate routes, and brand-leak scans of
API responses and the built console.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")

from app.database import Database, SCHEMA_VERSION

ADMIN = "pytest-crypto-gateway-0123456789abcdef"
PAIRWISE = "pw_crypto_buyer_0001"
VAULT_KEY = "22" * 32
GATEWAY_URL = "http://127.0.0.1:5000"
GATEWAY_API_KEY = "gateway-access-key-0001"
GATEWAY_WEBHOOK_SECRET = "gateway-webhook-secret-0001"
NEW_API_KEY = "gateway-access-key-0002"
NEW_WEBHOOK_SECRET = "gateway-webhook-secret-0002"
PAYOUT_SECRET = "gateway-payout-secret-0001"
NEW_PAYOUT_SECRET = "gateway-payout-secret-0002"
WALLETS = {
    "USDT-TRC20": "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
    "USDT-POLYGON": "0x" + "ab" * 20,
    "BTC": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    "LTC": "ltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
}
CALLBACK_PATH = "/api/v1/store/payment/crypto-gateway/callback"
API_KEY_HEADER = "X-Shkeeper-Api-Key"
TIMESTAMP_HEADER = "X-Shkeeper-Timestamp"
SIGNATURE_HEADER = "X-Shkeeper-Signature"


def _build_node(tmp_path, monkeypatch, extra_env=None):
    from app.config import load_config
    from app.main import Gateway, create_app
    from starlette.testclient import TestClient

    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)
    tmp_path.mkdir(parents=True, exist_ok=True)
    env_file = tmp_path / "node.env"
    db_path = tmp_path / "node.db"
    lines = [
        "POPOPX_DB_PATH=%s" % db_path,
        "POPOPX_ADMIN_TOKEN=%s" % ADMIN,
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099",
        "POPOPX_SERVICE_ID=svc-crypto",
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1",
        "POPOPX_VAULT_KEY=%s" % VAULT_KEY,
        "POPOPX_COMMERCIAL_BILLING=0",
    ]
    for key, value in (extra_env or {}).items():
        lines.append("%s=%s" % (key, value))
    env_file.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    config = load_config(env_path=env_file)
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    return {
        "client": TestClient(app, raise_server_exceptions=False),
        "gateway": gateway,
        "db_path": db_path,
        "root": {"X-Admin-Token": ADMIN},
    }


@pytest.fixture()
def node(tmp_path, monkeypatch):
    built = _build_node(tmp_path, monkeypatch)
    try:
        yield built
    finally:
        built["gateway"].db.close()


def _call(node, verb, path, *, body=None, params=None, headers=None):
    return node["client"].request(verb, path, json=body, params=params, headers=headers or {})


def _ok(res):
    assert res.status_code == 200, (res.status_code, res.text)
    return res.json()


def _refused(res, status, code):
    assert res.status_code == status, (res.status_code, res.text)
    payload = res.json()
    assert payload.get("error") == code, payload
    return payload


def _transport(calls, *, statuses=None, fail=None):
    """Fake isolated-node transport keyed on the upstream API contract."""
    statuses = dict(statuses or {
        "USDT": "Synced", "POLYGON-USDT": "Syncing", "BTC": "Synced", "LTC": "Offline",
    })
    amounts = {
        "USDT": "12.500000", "POLYGON-USDT": "12.500000",
        "BTC": "0.00025000", "LTC": "0.05000000",
        "ETH-USDT": "12.500000", "ETH": "0.01000000", "TRX": "50.000000",
    }
    addresses = {
        "USDT": "TAddrUSDT", "POLYGON-USDT": "0xPolyAddr",
        "BTC": "bc1qbtcaddr", "LTC": "ltc1qltcaddr",
        "ETH-USDT": "0xEthUsdtAddr", "ETH": "0xEthAddr", "TRX": "TAddrTRX",
    }
    counter = {"value": 0}

    def send(method, url, headers, body, timeout):
        parsed = json.loads(body.decode("utf-8")) if body else {}
        calls.append({
            "method": method, "url": url, "headers": dict(headers),
            "body": parsed, "raw_body": body, "timeout": timeout,
        })
        if fail is not None:
            failure = fail(method, url)
            if failure is not None:
                return failure
        path = url.split("/api/v1/", 1)[1] if "/api/v1/" in url else ""
        parts = [p for p in path.split("/") if p]
        if method == "GET" and len(parts) == 2 and parts[1] == "balance":
            crypto = parts[0]
            return SimpleNamespace(status=200, body=json.dumps({
                "name": crypto, "display_name": crypto,
                "amount_crypto": "1.0", "rate": "1", "fiat": "USD",
                "amount_fiat": "1.0", "server_status": statuses.get(crypto, "Offline"),
            }).encode())
        if method == "POST" and len(parts) == 2 and parts[1] == "quote":
            crypto = parts[0]
            return SimpleNamespace(status=200, body=json.dumps({
                "status": "success", "fiat": str(parsed.get("fiat") or "USD"),
                "amount_fiat": str(parsed.get("amount") or "0"),
                "crypto": crypto, "amount_crypto": amounts.get(crypto, "1.0"),
                "exchange_rate": "100",
            }).encode())
        if method == "POST" and len(parts) == 2 and parts[1] == "payment_request":
            crypto = parts[0]
            counter["value"] += 1
            base_addr = addresses.get(crypto, "addr-" + crypto)
            return SimpleNamespace(status=200, body=json.dumps({
                "status": "success", "id": counter["value"],
                "exchange_rate": "100", "amount": amounts.get(crypto, "1.0"),
                "wallet": "%s-%d" % (base_addr, counter["value"]),
                "recalculate_after": 2, "display_name": crypto,
            }).encode())
        if method == "POST" and len(parts) == 2 and parts[1] == "payout":
            counter["value"] += 1
            return SimpleNamespace(status=200, body=json.dumps({
                "status": "ok", "task_id": "task-%d" % counter["value"],
                "external_id": parsed.get("external_id") or "",
            }).encode())
        return SimpleNamespace(status=404, body=b"{}")

    return send


def _configure(node, **overrides):
    body = {
        "provider": "selfhosted_crypto",
        "gateway_base_url": GATEWAY_URL,
        "gateway_api_key": GATEWAY_API_KEY,
        "gateway_webhook_secret": GATEWAY_WEBHOOK_SECRET,
        "enabled_assets": ["USDT-TRC20", "USDT-POLYGON", "BTC", "LTC"],
        "sweep_address": "cold-wallet-address-0001",
        "sweep_threshold": "250",
        "sweep_enabled": True,
        "gateway_wallets": dict(WALLETS),
        "gateway_payout_secret": PAYOUT_SECRET,
    }
    body.update(overrides)
    return _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config",
                     headers=node["root"], body=body))["payment"]


def _profile(node):
    return _ok(_call(node, "PUT", "/api/v1/store/admin/profile", headers=node["root"], body={
        "name": "Lantern Crypto Shop", "currency": "USD",
        "public_base_url": "https://store.example.com", "status": "open",
        "payment_methods": ["selfhosted_crypto"], "fulfillment_methods": ["digital"],
    }))["profile"]


def _add_product(node):
    return _ok(_call(node, "POST", "/api/v1/store/admin/products", headers=node["root"], body={
        "sku": "crypto-1", "name": "Crypto Licence",
        "price_minor": 500, "kind": "digital", "stock": 5,
    }))["product"]


def _quote(node):
    return _ok(_call(node, "POST", "/api/v1/store/quote", body={
        "sku": "crypto-1", "quantity": 1, "pairwise_uid": PAIRWISE,
        "payment_method": "selfhosted_crypto",
    }))


def _submit(node, quote):
    return _call(node, "POST", "/api/v1/store/orders", body={
        "payload_b64": quote["payload_b64"],
        "signature_b64": quote["signature_b64"],
        "approval_token": quote["approval_token"],
    })


def _sign(secret, body, ts):
    return hmac.new(secret.encode("utf-8"), ("%d." % ts).encode("ascii") + body,
                    hashlib.sha256).hexdigest()


def _callback_headers(body, *, key=GATEWAY_API_KEY, secret=GATEWAY_WEBHOOK_SECRET,
                      ts=None, signature=None):
    ts = int(time.time()) if ts is None else int(ts)
    headers = {
        "Content-Type": "application/json",
        API_KEY_HEADER: key,
        TIMESTAMP_HEADER: str(ts),
        SIGNATURE_HEADER: _sign(secret, body, ts) if signature is None else signature,
    }
    return headers


def _post_callback(node, body_obj_or_bytes, headers):
    raw = (body_obj_or_bytes if isinstance(body_obj_or_bytes, bytes)
           else json.dumps(body_obj_or_bytes, separators=(",", ":")).encode("utf-8"))
    return node["client"].post("/api/v1/store/payment/crypto-gateway/callback",
                               content=raw, headers=headers), raw


def _create_crypto_order(node):
    calls = []
    node["gateway"].crypto_gateway.transport = _transport(calls)
    _profile(node)
    _add_product(node)
    quote = _quote(node)
    res = _submit(node, quote)
    assert res.status_code == 200, (res.status_code, res.text)
    return res.json(), quote, calls


# ── config sealing, validation, rotation ───────────────────────────────────


def test_config_validation_sealing_masking_and_rotation(node):
    root = node["root"]
    for bad in ("https://api.example.com", "http://8.8.8.8:5000",
                "http://user:pw@127.0.0.1:5000", "http://127.0.0.1:5000/admin",
                "http://127.0.0.1:5000/?x=1", "ftp://127.0.0.1:5000"):
        _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
            "provider": "selfhosted_crypto", "gateway_base_url": bad,
            "gateway_api_key": GATEWAY_API_KEY,
            "gateway_webhook_secret": GATEWAY_WEBHOOK_SECRET,
        }), 400, "invalid_gateway_base_url")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "selfhosted_crypto", "gateway_base_url": GATEWAY_URL,
        "gateway_api_key": "short", "gateway_webhook_secret": GATEWAY_WEBHOOK_SECRET,
    }), 400, "weak_gateway_api_key")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "selfhosted_crypto", "gateway_base_url": GATEWAY_URL,
        "gateway_api_key": GATEWAY_API_KEY, "gateway_webhook_secret": "too-short",
    }), 400, "weak_gateway_webhook_secret")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "selfhosted_crypto", "gateway_base_url": GATEWAY_URL,
        "gateway_api_key": GATEWAY_API_KEY,
        "gateway_webhook_secret": GATEWAY_WEBHOOK_SECRET,
        "enabled_assets": ["DOGE"],
    }), 400, "invalid_enabled_assets")
    for asset, bad in (
        ("USDT-TRC20", "0xnot-tron"),
        ("USDT-POLYGON", "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"),
        ("BTC", "bc1qinvalid0"),
        ("LTC", "not-litecoin"),
    ):
        _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
            "provider": "selfhosted_crypto", "gateway_base_url": GATEWAY_URL,
            "gateway_wallets": {asset: bad},
        }), 400, "invalid_wallet_address")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "selfhosted_crypto", "gateway_base_url": GATEWAY_URL,
        "gateway_wallets": ["not-an-object"],
    }), 400, "invalid_gateway_wallets")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "selfhosted_crypto", "gateway_base_url": GATEWAY_URL,
        "gateway_api_key": GATEWAY_API_KEY,
        "gateway_webhook_secret": GATEWAY_WEBHOOK_SECRET,
        "gateway_payout_secret": "short",
    }), 400, "weak_gateway_payout_secret")

    # Internal provider alias maps to selfhosted_crypto and prints neutrally.
    saved = _configure(node, provider="shkeeper", gateway_base_url="http://10.0.0.5:5000/")
    assert saved["provider"] == "selfhosted_crypto"
    assert saved["gateway_base_url"] == "http://10.0.0.5:5000"
    assert saved["gateway_api_key_set"] is True
    assert saved["gateway_webhook_secret_set"] is True
    assert saved["gateway_enabled_assets"] == ["USDT-TRC20", "USDT-POLYGON", "BTC", "LTC"]
    assert saved["gateway_sweep"]["address"] == "cold-wallet-address-0001"
    assert saved["gateway_sweep"]["threshold"] == "250"
    assert saved["gateway_wallets"] == WALLETS
    assert saved["gateway_payout_secret_set"] is True
    assert saved["gateway_webhook_path"] == CALLBACK_PATH
    text = json.dumps(saved)
    assert GATEWAY_API_KEY not in text and GATEWAY_WEBHOOK_SECRET not in text
    assert PAYOUT_SECRET not in text
    assert "shkeeper" not in text.lower()

    row = node["gateway"].db.query_one(
        "SELECT * FROM store_payment_config WHERE id = 1")
    assert row["provider"] == "selfhosted_crypto"
    assert row["gateway_base_url"] == "http://10.0.0.5:5000"
    assert row["gateway_api_key_sealed"].startswith("vault2:")
    assert row["gateway_webhook_secret_sealed"].startswith("vault2:")
    assert row["gateway_payout_secret_sealed"].startswith("vault2:")
    assert GATEWAY_API_KEY not in row["gateway_api_key_sealed"]
    assert GATEWAY_WEBHOOK_SECRET not in row["gateway_webhook_secret_sealed"]
    assert PAYOUT_SECRET not in row["gateway_payout_secret_sealed"]
    assert row["enabled_assets_json"] == '["USDT-TRC20","USDT-POLYGON","BTC","LTC"]'
    assert json.loads(row["gateway_wallets_json"]) == WALLETS
    binding = node["gateway"].storefront.gateway_binding()
    assert binding["api_key"] == GATEWAY_API_KEY
    assert binding["webhook_secret"] == GATEWAY_WEBHOOK_SECRET
    assert binding["payout_secret"] == PAYOUT_SECRET
    assert binding["payout_user"] == "admin"
    assert binding["wallets"] == WALLETS

    # Saving without key/payout fields preserves the sealed secrets.
    kept = _configure(node, gateway_api_key="", gateway_webhook_secret="",
                      gateway_payout_secret=None, gateway_base_url=GATEWAY_URL)
    assert kept["gateway_api_key_set"] and kept["gateway_webhook_secret_set"]
    assert kept["gateway_payout_secret_set"]
    assert node["gateway"].storefront.gateway_api_key() == GATEWAY_API_KEY
    assert node["gateway"].storefront.gateway_payout_secret() == PAYOUT_SECRET

    # A complete wallet map replaces the stored map, so clearing removes one.
    cleared = _configure(node, gateway_wallets={"USDT-TRC20": WALLETS["USDT-TRC20"]})
    assert cleared["gateway_wallets"] == {"USDT-TRC20": WALLETS["USDT-TRC20"]}
    _configure(node, gateway_wallets=dict(WALLETS))

    # Loopback is accepted after the private address.
    assert kept["gateway_base_url"] == GATEWAY_URL

    # Rotation needs at least one credential and replaces without echo.
    _refused(_call(node, "POST", "/api/v1/store/admin/payment/gateway/rotate",
                   headers=root, body={}), 400, "credentials_required")
    rotated = _ok(_call(node, "POST", "/api/v1/store/admin/payment/gateway/rotate",
                        headers=root, body={
                            "gateway_api_key": NEW_API_KEY,
                            "gateway_webhook_secret": NEW_WEBHOOK_SECRET,
                            "gateway_payout_secret": NEW_PAYOUT_SECRET,
                        }))["payment"]
    assert (rotated["gateway_api_key_set"] and rotated["gateway_webhook_secret_set"]
            and rotated["gateway_payout_secret_set"])
    assert NEW_API_KEY not in json.dumps(rotated)
    assert NEW_WEBHOOK_SECRET not in json.dumps(rotated)
    assert NEW_PAYOUT_SECRET not in json.dumps(rotated)
    assert node["gateway"].storefront.gateway_api_key() == NEW_API_KEY
    assert node["gateway"].storefront.gateway_webhook_secret() == NEW_WEBHOOK_SECRET
    assert node["gateway"].storefront.gateway_payout_secret() == NEW_PAYOUT_SECRET


# ── schema v17 migration ───────────────────────────────────────────────────


def test_schema_v18_migrates_v16_payment_row_and_tables(tmp_path):
    path = tmp_path / "legacy-v16.db"
    fresh = Database(path)
    fresh.connection()
    fresh.close()

    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("DROP TABLE IF EXISTS store_crypto_channels")
        conn.execute("DROP TABLE IF EXISTS store_crypto_webhook_audit")
        conn.execute(
            "CREATE TABLE store_payment_config_v16 ("
            " id INTEGER PRIMARY KEY CHECK (id = 1),"
            " provider TEXT NOT NULL DEFAULT 'sandbox'"
            "  CHECK (provider IN ('sandbox','btcpay','webhook','direct_address')),"
            " endpoint_url TEXT NOT NULL DEFAULT '',"
            " webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
            " direct_address TEXT NOT NULL DEFAULT '',"
            " direct_network TEXT NOT NULL DEFAULT '',"
            " direct_instructions TEXT NOT NULL DEFAULT '',"
            " btcpay_store_id TEXT NOT NULL DEFAULT '',"
            " btcpay_api_key_sealed TEXT NOT NULL DEFAULT '',"
            " btcpay_xpub TEXT NOT NULL DEFAULT '',"
            " btcpay_webhook_id TEXT NOT NULL DEFAULT '',"
            " btcpay_public_url TEXT NOT NULL DEFAULT '',"
            " updated_at_ms INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO store_payment_config_v16 (id, provider, endpoint_url,"
            " webhook_secret_sealed, direct_address, direct_network,"
            " direct_instructions, btcpay_store_id, btcpay_api_key_sealed,"
            " btcpay_xpub, btcpay_webhook_id, btcpay_public_url, updated_at_ms)"
            " VALUES (1, 'direct_address', 'https://legacy.example',"
            " 'vault2:legacy:sealed', 'bc1qlegacy', 'BTC-CHAIN', 'old note',"
            " 'store-old', 'vault2:legacy:btcpay', 'zpublegacy', 'wh-old',"
            " 'https://bpay.example', 123456)"
        )
        conn.execute("DROP TABLE store_payment_config")
        conn.execute("ALTER TABLE store_payment_config_v16 RENAME TO store_payment_config")
        conn.execute("PRAGMA user_version=16")
        conn.commit()
    finally:
        conn.close()

    migrated = Database(path)
    try:
        assert SCHEMA_VERSION == 18
        assert migrated.connection().execute("PRAGMA user_version").fetchone()[0] == 18
        row = migrated.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        assert row["provider"] == "direct_address"
        assert row["endpoint_url"] == "https://legacy.example"
        assert row["webhook_secret_sealed"] == "vault2:legacy:sealed"
        assert row["direct_address"] == "bc1qlegacy"
        assert row["btcpay_store_id"] == "store-old"
        assert row["updated_at_ms"] == 123456
        for column, expected in (
            ("gateway_base_url", ""), ("gateway_api_key_sealed", ""),
            ("gateway_webhook_secret_sealed", ""), ("enabled_assets_json", ""),
            ("gateway_status_json", "{}"), ("gateway_checked_at_ms", 0),
            ("gateway_sweep_json", "{}"), ("gateway_wallets_json", "{}"),
            ("gateway_payout_secret_sealed", ""),
        ):
            assert row[column] == expected, column
        table_sql = migrated.scalar(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='store_payment_config'")
        assert "'selfhosted_crypto'" in table_sql
        tables = {r[0] for r in migrated.query(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"store_crypto_channels", "store_crypto_webhook_audit"} <= tables
        with migrated.transaction():
            migrated.execute(
                "UPDATE store_payment_config SET provider='selfhosted_crypto',"
                " gateway_base_url='http://127.0.0.1:5000' WHERE id = 1")
        assert migrated.query_one(
            "SELECT provider FROM store_payment_config WHERE id = 1")["provider"] == "selfhosted_crypto"
        assert migrated.connection().execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        migrated.close()


def test_schema_v18_migrates_v17_payment_row_in_place(tmp_path):
    path = tmp_path / "legacy-v17.db"
    fresh = Database(path)
    fresh.connection()
    fresh.close()

    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("DROP TABLE store_payment_config")
        conn.execute(
            "CREATE TABLE store_payment_config ("
            " id INTEGER PRIMARY KEY CHECK (id = 1),"
            " provider TEXT NOT NULL DEFAULT 'sandbox'"
            "  CHECK (provider IN ('sandbox','btcpay','webhook','direct_address','selfhosted_crypto')),"
            " endpoint_url TEXT NOT NULL DEFAULT '',"
            " webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
            " direct_address TEXT NOT NULL DEFAULT '',"
            " direct_network TEXT NOT NULL DEFAULT '',"
            " direct_instructions TEXT NOT NULL DEFAULT '',"
            " btcpay_store_id TEXT NOT NULL DEFAULT '',"
            " btcpay_api_key_sealed TEXT NOT NULL DEFAULT '',"
            " btcpay_xpub TEXT NOT NULL DEFAULT '',"
            " btcpay_webhook_id TEXT NOT NULL DEFAULT '',"
            " btcpay_public_url TEXT NOT NULL DEFAULT '',"
            " gateway_base_url TEXT NOT NULL DEFAULT '',"
            " gateway_api_key_sealed TEXT NOT NULL DEFAULT '',"
            " gateway_webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
            " enabled_assets_json TEXT NOT NULL DEFAULT '',"
            " gateway_status_json TEXT NOT NULL DEFAULT '{}',"
            " gateway_checked_at_ms INTEGER NOT NULL DEFAULT 0,"
            " gateway_sweep_json TEXT NOT NULL DEFAULT '{}',"
            " updated_at_ms INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO store_payment_config (id, provider, gateway_base_url,"
            " gateway_api_key_sealed, gateway_webhook_secret_sealed,"
            " enabled_assets_json, updated_at_ms)"
            " VALUES (1, 'selfhosted_crypto', 'http://127.0.0.1:5000',"
            " 'vault2:legacy:api', 'vault2:legacy:hook',"
            " '[\"BTC\"]', 222222)"
        )
        conn.execute("PRAGMA user_version=17")
        conn.commit()
    finally:
        conn.close()

    migrated = Database(path)
    try:
        assert migrated.connection().execute("PRAGMA user_version").fetchone()[0] == 18
        row = migrated.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        assert row["provider"] == "selfhosted_crypto"
        assert row["gateway_base_url"] == "http://127.0.0.1:5000"
        assert row["gateway_api_key_sealed"] == "vault2:legacy:api"
        assert row["gateway_webhook_secret_sealed"] == "vault2:legacy:hook"
        assert row["enabled_assets_json"] == '[\"BTC\"]'
        assert row["gateway_wallets_json"] == "{}"
        assert row["gateway_payout_secret_sealed"] == ""
        assert row["updated_at_ms"] == 222222
        assert migrated.connection().execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        migrated.close()


# ── multi-coin order/checkout flow + admin dashboard ───────────────────────


def test_multi_coin_order_channels_checkout_and_dashboard(node):
    root = node["root"]
    configured = _configure(node)
    assert configured["gateway_enabled_assets"] == [
        "USDT-TRC20", "USDT-POLYGON", "BTC", "LTC"]
    result, quote, calls = _create_crypto_order(node)
    assert quote["payment_channels"] == []
    assert {a["asset"] for a in quote["payment_assets"]} == {
        "USDT-TRC20", "USDT-POLYGON", "BTC", "LTC"}
    order = result["order"]
    order_id = order["order_id"]
    assert order["status"] == "authorized"
    assert order["payment_method"] == "selfhosted_crypto"
    assert order["checkout_url"] == "/checkout/%s" % order_id
    channels = order["payment_channels"]
    assert {c["asset"] for c in channels} == {
        "USDT-TRC20", "USDT-POLYGON", "BTC", "LTC"}
    expected = {
        "USDT-TRC20": ("USDT", "TRON", "tron:"),
        "USDT-POLYGON": ("POLYGON-USDT", "POLYGON", "ethereum:"),
        "BTC": ("BTC", "BITCOIN", "bitcoin:"),
        "LTC": ("LTC", "LITECOIN", "litecoin:"),
    }
    addresses = set()
    for channel in channels:
        coin, network, scheme = expected[channel["asset"]]
        assert channel["coin"] == coin and channel["network"] == network
        assert channel["amount_crypto"]
        assert channel["amount_fiat"] == "5.00" and channel["currency"] == "USD"
        assert channel["payment_uri"].startswith(scheme + channel["address"] + "?amount=")
        assert channel["expires_at_ms"] > int(time.time() * 1000)
        assert channel["status"] == "pending"
        addresses.add(channel["address"])
    assert len(addresses) == len(channels)

    invoice_calls = [c for c in calls if c["url"].endswith("/payment_request")]
    assert len(invoice_calls) == 4
    for call in invoice_calls:
        assert call["url"].startswith(GATEWAY_URL + "/api/v1/")
        assert call["headers"][API_KEY_HEADER] == GATEWAY_API_KEY
        assert call["timeout"] == 10.0
        assert call["body"]["fiat"] == "USD"
        assert call["body"]["amount"] == "5.00"
        assert call["body"]["callback_url"] == (
            "http://127.0.0.1:8099" + CALLBACK_PATH)
    external_ids = {c["body"]["external_id"] for c in invoice_calls}
    assert external_ids == {"%s:%s" % (order_id, asset) for asset in expected}

    stored = node["gateway"].db.query(
        "SELECT * FROM store_crypto_channels WHERE order_id = ? ORDER BY rowid",
        (order_id,))
    assert len(stored) == 4
    assert all(row["external_id"] == "%s:%s" % (order_id, row["asset"])
               for row in stored)

    # Suite-hosted settlement page: script-free, strict CSP, no upstream URL/secrets.
    page = node["client"].get("/checkout/%s" % order_id)
    assert page.status_code == 200
    assert "script-src 'none'" in page.headers.get("content-security-policy", "")
    html = page.text
    assert "<script" not in html.lower()
    assert GATEWAY_URL not in html and "127.0.0.1:5000" not in html
    assert GATEWAY_API_KEY not in html and GATEWAY_WEBHOOK_SECRET not in html
    assert "shkeeper" not in html.lower()
    assert "Lantern Crypto Shop" in html and order_id in html
    for channel in channels:
        assert channel["address"] in html
        assert channel["amount_crypto"] in html
        assert channel["payment_uri"] in html
    missing = node["client"].get("/checkout/ord_does_not_exist")
    assert missing.status_code == 404
    assert "script-src 'none'" in missing.headers.get("content-security-policy", "")
    assert "<script" not in missing.text.lower()

    # Public order view keeps the additive channel/checkouts without delivery leaks.
    public = _ok(_call(node, "GET", "/api/v1/store/orders/%s" % order_id,
                       params={"pairwise_uid": PAIRWISE}))["order"]
    assert len(public["payment_channels"]) == 4
    assert public["checkout_url"] == "/checkout/%s" % order_id

    # Admin dashboard: per-coin neutral badges + invoice stream + test route.
    assert _call(node, "GET", "/api/v1/store/admin/payment/gateway/status").status_code == 401
    assert _call(node, "POST", "/api/v1/store/admin/payment/gateway/test").status_code == 401
    assert _call(node, "POST", "/api/v1/store/admin/payment/gateway/rotate",
                 body={}).status_code == 401
    status = _ok(_call(node, "GET", "/api/v1/store/admin/payment/gateway/status",
                       headers=root, params={"limit": 20}))
    gw = status["gateway"]
    assert gw["configured"] is True and gw["overall"] == "syncing"
    assert gw["overall_label"] == "同步中"
    by_asset = {a["asset"]: a for a in gw["assets"]}
    assert by_asset["USDT-TRC20"]["status"] == "ready"
    assert by_asset["USDT-TRC20"]["label"] == "收款就绪"
    assert by_asset["USDT-POLYGON"]["status"] == "syncing"
    assert by_asset["USDT-POLYGON"]["label"] == "同步中"
    assert by_asset["BTC"]["status"] == "ready"
    assert by_asset["LTC"]["status"] == "offline"
    assert by_asset["LTC"]["label"] == "暂不可用"
    assert gw["api_key_set"] and gw["webhook_secret_set"]
    assert gw["payout_secret_set"] is True
    assert gw["wallets"] == WALLETS
    assert gw["webhook_path"] == CALLBACK_PATH
    assert gw["sweep"]["address"] == "cold-wallet-address-0001"
    assert gw["sweep_capability"]["applied"] is True
    assert gw["sweep_capability"]["capability"] == "auto_wallet_payout"
    assert gw["sweep_capability"]["message"] == (
        "顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预")
    assert len(status["invoices"]) == 4
    inv = next(i for i in status["invoices"] if i["asset"] == "BTC")
    assert inv["order_id"] == order_id and inv["coin"] == "BTC"
    assert inv["amount_crypto"] and inv["status"] == "pending"
    assert inv["order_status"] == "authorized"
    status_text = json.dumps(status)
    assert GATEWAY_API_KEY not in status_text
    assert GATEWAY_WEBHOOK_SECRET not in status_text
    assert PAYOUT_SECRET not in status_text
    assert "shkeeper" not in status_text.lower()

    tested = _ok(_call(node, "POST", "/api/v1/store/admin/payment/gateway/test",
                       headers=root, body={}))["test"]
    assert tested["ok"] is True and tested["invoice_capability"] is True
    assert tested["overall"] == "syncing"
    assert any(a["label"] == "暂不可用" for a in tested["assets"])
    assert "shkeeper" not in json.dumps(tested).lower()
    assert GATEWAY_API_KEY not in json.dumps(tested)

    # Status cache is persisted on the singleton row.
    cached = node["gateway"].storefront.payment_config()
    assert cached["gateway_status"]["overall"] == "syncing"
    assert cached["gateway_checked_at_ms"] > 0

    # Rotate keys: historical paid/order queries remain intact.
    rotated = _ok(_call(node, "POST", "/api/v1/store/admin/payment/gateway/rotate",
                        headers=root, body={
                            "gateway_api_key": NEW_API_KEY,
                            "gateway_webhook_secret": NEW_WEBHOOK_SECRET,
                        }))["payment"]
    assert rotated["gateway_api_key_set"] and rotated["gateway_webhook_secret_set"]
    hist = _ok(_call(node, "GET", "/api/v1/store/admin/orders/%s" % order_id,
                     headers=root))["order"]
    assert hist["order_id"] == order_id
    assert len(hist["payment_channels"]) == 4
    after = _ok(_call(node, "GET", "/api/v1/store/admin/payment/gateway/status",
                      headers=root, params={"limit": 20}))
    assert len(after["invoices"]) == 4
    # Old key can no longer authenticate a callback write.
    _refused_after_rotate = _call(
        node, "POST", CALLBACK_PATH,
        body={"external_id": "%s:BTC" % order_id, "crypto": "BTC", "fiat": "USD"},
        headers={API_KEY_HEADER: GATEWAY_API_KEY,
                 TIMESTAMP_HEADER: str(int(time.time())),
                 SIGNATURE_HEADER: "0" * 64})
    assert _refused_after_rotate.status_code == 401
    assert _refused_after_rotate.json()["error"] == "invalid_api_key"


# ── webhook verification, settlement, idempotency, audit ───────────────────


def test_webhook_verification_settlement_idempotency_and_audit(node):
    _configure(node)
    result, _quote, _calls = _create_crypto_order(node)
    order = result["order"]
    order_id = order["order_id"]
    channel = next(c for c in order["payment_channels"] if c["asset"] == "USDT-TRC20")
    external_id = "%s:USDT-TRC20" % order_id
    gw = node["gateway"]

    base_payload = {
        "external_id": external_id,
        "crypto": channel["coin"],
        "addr": channel["address"],
        "fiat": "USD",
        "balance_fiat": "5.00",
        "balance_crypto": channel["amount_crypto"],
        "paid": True,
        "status": "PAID",
        "transactions": [{
            "txid": "tx-paid-0001", "trigger": True,
            "amount_crypto": channel["amount_crypto"], "crypto": channel["coin"],
        }],
        "fee_percent": "0", "fee_fixed": "0", "fee_policy": "PERCENT_FEE",
        "overpaid_fiat": "0.00",
        "raw_secret_marker": "RAW-PAYLOAD-SHOULD-NOT-BE-STORED",
    }
    body = json.dumps(base_payload, separators=(",", ":")).encode("utf-8")

    def expect_refused(table, status, code):
        res = node["client"].post(CALLBACK_PATH, content=table["raw"],
                                  headers=table["headers"])
        _refused(res, status, code)
        text = res.text
        assert GATEWAY_WEBHOOK_SECRET not in text
        assert GATEWAY_API_KEY not in text
        assert "shkeeper" not in text.lower()
        assert "RAW-PAYLOAD-SHOULD-NOT-BE-STORED" not in text
        return res

    now = int(time.time())
    good = _callback_headers(body, ts=now)
    # Missing API key header.
    h = dict(good)
    h.pop(API_KEY_HEADER)
    expect_refused({"raw": body, "headers": h}, 401, "invalid_api_key")
    # Wrong API key.
    expect_refused({"raw": body, "headers": _callback_headers(body, key="wrong-key-0001", ts=now)},
                   401, "invalid_api_key")
    # Missing timestamp.
    h = dict(good)
    h.pop(TIMESTAMP_HEADER)
    expect_refused({"raw": body, "headers": h}, 401, "invalid_timestamp")
    # Expired timestamp (signed correctly for that old timestamp).
    expect_refused({"raw": body, "headers": _callback_headers(body, ts=now - 1000)},
                   401, "invalid_timestamp")
    # Wrong signature shape/value.
    expect_refused({"raw": body, "headers": _callback_headers(body, ts=now, signature="0" * 64)},
                   401, "invalid_signature")
    expect_refused({"raw": body, "headers": _callback_headers(body, ts=now, signature="abc")},
                   401, "invalid_signature")
    # Tampered payload: headers sign the original bytes, body differs.
    tampered = body.replace(b'"5.00"', b'"0.01"')
    expect_refused({"raw": tampered, "headers": good}, 401, "invalid_signature")

    # Validly signed but semantically wrong events.
    wrong_coin = dict(base_payload, crypto="BTC")
    expect_refused({"raw": json.dumps(wrong_coin).encode("utf-8"),
                    "headers": _callback_headers(json.dumps(wrong_coin).encode("utf-8"), ts=now)},
                   400, "asset_mismatch")
    wrong_fiat = dict(base_payload, fiat="EUR")
    wf_raw = json.dumps(wrong_fiat).encode("utf-8")
    expect_refused({"raw": wf_raw, "headers": _callback_headers(wf_raw, ts=now)},
                   400, "currency_mismatch")
    underpay = dict(base_payload, balance_crypto="0.000001")
    up_raw = json.dumps(underpay).encode("utf-8")
    expect_refused({"raw": up_raw, "headers": _callback_headers(up_raw, ts=now)},
                   400, "amount_mismatch")
    unpaid = dict(base_payload, paid=False, status="UNPAID")
    np_raw = json.dumps(unpaid).encode("utf-8")
    expect_refused({"raw": np_raw, "headers": _callback_headers(np_raw, ts=now)},
                   409, "payment_not_complete")
    unknown = dict(base_payload, external_id="ord_missing:USDT-TRC20")
    uk_raw = json.dumps(unknown).encode("utf-8")
    expect_refused({"raw": uk_raw, "headers": _callback_headers(uk_raw, ts=now)},
                   404, "unknown_invoice")

    # None of the refusals touched the order or channel or sent notifications.
    row = gw.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
    assert row["status"] == "authorized"
    ch_row = gw.db.query_one(
        "SELECT * FROM store_crypto_channels WHERE external_id = ?", (external_id,))
    assert ch_row["status"] == "pending"
    notif_before = gw.db.scalar("SELECT COUNT(*) FROM store_notifications")
    assert notif_before == 1
    assert gw.db.scalar(
        "SELECT COUNT(*) FROM store_notifications WHERE kind = 'order_paid'") == 0

    # Unconfirmed notice: authenticated, acknowledged 202, no settlement.
    unconfirmed = {"status": "unconfirmed", "external_id": external_id,
                   "txid": "tx-unconfirmed-1", "amount": channel["amount_crypto"]}
    uc_raw = json.dumps(unconfirmed, separators=(",", ":")).encode("utf-8")
    uc = node["client"].post(CALLBACK_PATH, content=uc_raw,
                             headers=_callback_headers(uc_raw, ts=now))
    assert uc.status_code == 202, uc.text
    uc_json = uc.json()
    assert uc_json["accepted"] is True and uc_json["ignored"] is True
    assert uc_json["reason"] == "unconfirmed"
    assert gw.db.query_one("SELECT status FROM store_orders WHERE order_id = ?",
                           (order_id,))["status"] == "authorized"

    # Confirmed paid callback: 202 + settles order once.
    first = node["client"].post(CALLBACK_PATH, content=body, headers=good)
    assert first.status_code == 202, first.text
    first_json = first.json()
    assert first_json["accepted"] is True and first_json["ignored"] is False
    assert first_json["order"]["status"] == "paid"
    assert first_json["payout"]["asset"] == "USDT-TRC20"
    assert first_json["payout"]["destination"] == WALLETS["USDT-TRC20"]
    assert "shkeeper" not in first.text.lower()
    assert GATEWAY_API_KEY not in first.text and GATEWAY_WEBHOOK_SECRET not in first.text
    assert PAYOUT_SECRET not in first.text
    paid_order = gw.db.query_one("SELECT * FROM store_orders WHERE order_id = ?", (order_id,))
    assert paid_order["status"] == "paid"
    assert paid_order["payment_ref"] == "selfhosted_crypto:tx-paid-0001"
    assert paid_order["paid_at_ms"] is not None
    paid_channel = gw.db.query_one(
        "SELECT * FROM store_crypto_channels WHERE external_id = ?", (external_id,))
    assert paid_channel["status"] == "paid"
    assert paid_channel["paid_txid"] == "tx-paid-0001"
    assert paid_channel["paid_amount_crypto"] == channel["amount_crypto"]
    assert paid_channel["paid_at_ms"] is not None
    notif_count = gw.db.scalar("SELECT COUNT(*) FROM store_notifications")
    assert notif_count == notif_before + 1
    assert gw.db.scalar(
        "SELECT COUNT(*) FROM store_notifications WHERE order_id = ? AND kind = 'order_paid'",
        (order_id,)) == 1

    # Duplicate delivery: 202 ignored, no re-fulfilment/re-notification.
    second = node["client"].post(CALLBACK_PATH, content=body,
                                 headers=_callback_headers(body, ts=int(time.time())))
    assert second.status_code == 202, second.text
    second_json = second.json()
    assert second_json["accepted"] is True and second_json["ignored"] is True
    assert second_json["reason"] == "duplicate"
    assert second_json["order"]["status"] == "paid"
    assert gw.db.scalar("SELECT COUNT(*) FROM store_notifications") == notif_count
    assert gw.db.query_one("SELECT status FROM store_crypto_channels WHERE external_id = ?",
                           (external_id,))["status"] == "paid"

    # Another channel's invoice for the same order also settles as duplicate.
    btc_external = "%s:BTC" % order_id
    btc_payload = dict(base_payload, external_id=btc_external, crypto="BTC",
                       balance_crypto=next(c for c in order["payment_channels"]
                                           if c["asset"] == "BTC")["amount_crypto"])
    btc_raw = json.dumps(btc_payload, separators=(",", ":")).encode("utf-8")
    third = node["client"].post(CALLBACK_PATH, content=btc_raw,
                                headers=_callback_headers(btc_raw, ts=int(time.time())))
    assert third.status_code == 202, third.text
    assert third.json()["ignored"] is True and third.json()["reason"] == "duplicate"
    assert gw.db.scalar("SELECT COUNT(*) FROM store_notifications") == notif_count

    # Audit log holds sanitized reason codes and opaque ids only.
    audit = gw.db.query(
        "SELECT * FROM store_crypto_webhook_audit ORDER BY id")
    reasons = [r["reason"] for r in audit]
    for expected_reason in (
        "bad_api_key", "stale_timestamp", "bad_signature", "asset_mismatch",
        "currency_mismatch", "amount_mismatch", "unpaid", "unknown_invoice",
        "ignored_unconfirmed", "accepted", "duplicate",
    ):
        assert expected_reason in reasons, expected_reason
    assert reasons[-3:] == ["accepted", "duplicate", "duplicate"]
    assert gw.db.query_one(
        "SELECT status FROM store_crypto_channels WHERE external_id = ?",
        (btc_external,))["status"] == "paid"
    for row in audit:
        assert row["reason"].replace("_", "").isalnum()
    audit_blob = json.dumps([dict(r) for r in audit])
    assert "RAW-PAYLOAD-SHOULD-NOT-BE-STORED" not in audit_blob
    assert GATEWAY_API_KEY not in audit_blob
    assert GATEWAY_WEBHOOK_SECRET not in audit_blob
    assert "shkeeper" not in audit_blob.lower()

    # Checkout page now reflects the settled status.
    page = node["client"].get("/checkout/%s" % order_id).text
    assert "支付已确认" in page and "已收款" in page


# ── installer bootstrap, one-click enable, wallets & payout ────────────────


def test_installer_bootstrap_and_one_click_enable(tmp_path, monkeypatch):
    env = {
        "POPOPX_CRYPTO_ENGINE_PORT": "5005",
        "POPOPX_CRYPTO_GATEWAY_URL": "http://127.0.0.1:5005",
        "POPOPX_CRYPTO_GATEWAY_API_KEY": "installer-api-key-0001",
        "POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET": "installer-webhook-secret-0001",
        "POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET": "installer-payout-secret-0001",
        "POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS": "USDT-TRC20,BTC",
    }

    boot = _build_node(tmp_path / "boot", monkeypatch, extra_env=env)
    try:
        payment = boot["gateway"].storefront.payment_config()
        assert payment["provider"] == "selfhosted_crypto"
        assert payment["gateway_base_url"] == "http://127.0.0.1:5005"
        assert payment["gateway_api_key_set"] is True
        assert payment["gateway_webhook_secret_set"] is True
        assert payment["gateway_payout_secret_set"] is True
        assert payment["gateway_enabled_assets"] == ["USDT-TRC20", "BTC"]
        assert payment["gateway_wallets"] == {}
        row = boot["gateway"].db.query_one(
            "SELECT * FROM store_payment_config WHERE id = 1")
        assert row["gateway_api_key_sealed"].startswith("vault2:")
        assert row["gateway_webhook_secret_sealed"].startswith("vault2:")
        assert row["gateway_payout_secret_sealed"].startswith("vault2:")
        text = json.dumps(payment)
        assert "installer-api-key-0001" not in text
        assert "installer-webhook-secret-0001" not in text
        assert "installer-payout-secret-0001" not in text
        calls = []
        boot["gateway"].crypto_gateway.transport = _transport(calls)
        status = _ok(_call(boot, "GET", "/api/v1/store/admin/payment/gateway/status",
                           headers=boot["root"]))["gateway"]
        assert status["configured"] is True
        assert status["overall"] == "ready"
        assert status["overall_label"] == "收款就绪"
        assert {a["asset"] for a in status["assets"]} == {"USDT-TRC20", "BTC"}
        assert status["payout_secret_set"] is True
        assert status["wallets"] == {}
    finally:
        boot["gateway"].db.close()

    # Missing installer env: the one-click route reports a clear refusal.
    enable = _build_node(tmp_path / "enable", monkeypatch)
    try:
        _refused(_call(enable, "POST", "/api/v1/store/admin/payment/gateway/enable",
                       headers=enable["root"], body={}), 409, "gateway_not_provisioned")
        cfg = enable["gateway"].config
        cfg.crypto_gateway_url = "http://127.0.0.1:5005"
        cfg.crypto_gateway_api_key = "installer-api-key-0001"
        cfg.crypto_gateway_webhook_secret = "installer-webhook-secret-0001"
        cfg.crypto_gateway_payout_secret = "installer-payout-secret-0001"
        cfg.crypto_gateway_enabled_assets = "USDT-TRC20,BTC"
        res = _ok(_call(enable, "POST", "/api/v1/store/admin/payment/gateway/enable",
                        headers=enable["root"], body={}))
        assert res["ok"] is True
        assert res["payment"]["provider"] == "selfhosted_crypto"
        assert res["payment"]["gateway_api_key_set"] is True
        assert res["payment"]["gateway_payout_secret_set"] is True
        assert "installer-api-key-0001" not in json.dumps(res)
        # Idempotent second call leaves the merchant config intact.
        again = _ok(_call(enable, "POST", "/api/v1/store/admin/payment/gateway/enable",
                          headers=enable["root"], body={}))
        assert again["payment"]["gateway_base_url"] == "http://127.0.0.1:5005"
    finally:
        enable["gateway"].db.close()

    # A merchant who already chose another provider is never overwritten.
    custom = _build_node(tmp_path / "custom", monkeypatch)
    try:
        _ok(_call(custom, "PUT", "/api/v1/store/admin/payment-config",
                  headers=custom["root"], body={
                      "provider": "direct_address",
                      "direct_address": "bc1qmerchantchosenaddr",
                  }))
    finally:
        custom["gateway"].db.close()
    reopened = _build_node(tmp_path / "custom", monkeypatch, extra_env=env)
    try:
        kept = reopened["gateway"].storefront.payment_config()
        assert kept["provider"] == "direct_address"
        assert kept["direct_address"] == "bc1qmerchantchosenaddr"
        assert kept["gateway_base_url"] == ""
        assert kept["gateway_api_key_set"] is False
    finally:
        reopened["gateway"].db.close()


def test_auto_transfer_manual_sweep_and_missing_wallet(node):
    import base64

    root = node["root"]
    _configure(node)
    result, _quote, calls = _create_crypto_order(node)
    order_id = result["order"]["order_id"]
    channel = next(c for c in result["order"]["payment_channels"]
                   if c["asset"] == "USDT-TRC20")
    external_id = "%s:USDT-TRC20" % order_id
    payload = {
        "external_id": external_id, "crypto": channel["coin"],
        "addr": channel["address"], "fiat": "USD",
        "balance_fiat": "5.00", "balance_crypto": channel["amount_crypto"],
        "paid": True, "status": "PAID",
        "transactions": [{"txid": "tx-auto-payout-1", "trigger": True}],
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    settled = node["client"].post(
        CALLBACK_PATH, content=raw,
        headers=_callback_headers(raw, ts=int(time.time())))
    assert settled.status_code == 202, settled.text
    body = settled.json()
    assert body["order"]["status"] == "paid"
    payout = body["payout"]
    assert payout["asset"] == "USDT-TRC20"
    assert payout["destination"] == WALLETS["USDT-TRC20"]
    assert payout["amount"] == channel["amount_crypto"]
    assert payout["task_id"]
    assert PAYOUT_SECRET not in settled.text

    payout_calls = [c for c in calls if c["url"].endswith("/payout")]
    assert len(payout_calls) == 1
    first = payout_calls[0]
    assert first["url"] == GATEWAY_URL + "/api/v1/USDT/payout"
    assert first["body"]["destination"] == WALLETS["USDT-TRC20"]
    assert first["body"]["amount"] == channel["amount_crypto"]
    assert first["body"]["external_id"] == "order:%s:USDT-TRC20" % order_id
    assert first["headers"][API_KEY_HEADER] == GATEWAY_API_KEY
    auth = first["headers"]["Authorization"]
    assert auth.startswith("Basic ")
    decoded = base64.b64decode(auth[6:]).decode("utf-8")
    assert decoded == "admin:" + PAYOUT_SECRET

    # Manual transfer moves the available balance into the chosen wallet.
    swept = _ok(_call(node, "POST", "/api/v1/store/admin/payment/gateway/payout",
                      headers=root, body={"asset": "BTC"}))["payout"]
    assert swept["ok"] is True
    assert swept["message"] == "已发起转入，款项将进入您填写的收款钱包"
    assert len(swept["transfers"]) == 1
    transfer = swept["transfers"][0]
    assert transfer["asset"] == "BTC"
    assert transfer["destination"] == WALLETS["BTC"]
    assert transfer["task_id"]
    payout_calls = [c for c in calls if c["url"].endswith("/payout")]
    assert len(payout_calls) == 2
    second = payout_calls[1]
    assert second["url"] == GATEWAY_URL + "/api/v1/BTC/payout"
    assert second["body"]["destination"] == WALLETS["BTC"]
    assert second["body"]["external_id"].startswith("sweep:BTC:")

    # Clearing wallets blocks sweeps with a clear merchant-facing refusal.
    _configure(node, gateway_wallets={"USDT-TRC20": WALLETS["USDT-TRC20"]})
    _refused(_call(node, "POST", "/api/v1/store/admin/payment/gateway/payout",
                   headers=root, body={"asset": "BTC"}), 409, "wallet_not_configured")
    _configure(node, gateway_wallets={})
    _refused(_call(node, "POST", "/api/v1/store/admin/payment/gateway/payout",
                   headers=root, body={}), 409, "wallet_not_configured")
    status = _ok(_call(node, "GET", "/api/v1/store/admin/payment/gateway/status",
                       headers=root))["gateway"]
    assert status["wallets"] == {}
    assert status["sweep_capability"]["applied"] is False


# ── white-label scans ──────────────────────────────────────────────────────


def test_console_and_api_have_no_upstream_brand_leakage():
    gateway_dir = Path(__file__).resolve().parents[1]
    built = gateway_dir / "app" / "static" / "index.html"
    assert built.is_file()
    html = built.read_text(encoding="utf-8")
    for needle in (
        "安全收款通道已就绪", "一键启用收款服务", "高级接入设置（一般无需修改）",
        "立即转入我的钱包", "更新安全凭据", "收款钱包地址", "一键粘贴",
        "顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预",
        "安全收款服务（推荐 · 一键开通）",
    ):
        assert needle in html, needle
    assert "shkeeper" not in html.lower()
    assert "手动归集" not in html and "轮换网关密钥" not in html
    source = (gateway_dir.parent / "console" / "index.html").read_text(encoding="utf-8")
    assert "shkeeper" not in source.lower()
    assert "storeCryptoGatewayCallback" in source
    assert "storeGatewayEnable" in source and "storeGatewayPayout" in source
    panel = (gateway_dir.parent / "console" / "src" / "panels" / "storeNode.tsx").read_text(
        encoding="utf-8")
    assert "shkeeper" not in panel.lower()
    for needle in (
        "安全收款通道已就绪", "一键启用收款服务", "高级接入设置（一般无需修改）",
        "立即转入我的钱包", "更新安全凭据", "收款钱包地址", "一键粘贴",
        "顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预",
    ):
        assert needle in panel, needle
    for retired in ("第 1 步", "密钥轮换", "手动归集", "轮换密钥"):
        assert retired not in panel, retired
