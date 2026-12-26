# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""direct_address + BTCPay orchestration/wallet proxy over the real HTTP app.

Every scenario drives a freshly built ``Gateway`` (real SQLite file, real
FastAPI routes, ``TestClient``) with an injected Greenfield transport so no
network is touched:

* ``direct_address``: config validation/echo, quote/order instructions,
  buyer progress rows, admin settle -> ``order_paid`` and the bound-follower
  chat push.
* BTCPay auto-provision: the 5 remote Greenfield calls in order with the
  minimal permissions and callback URL, sealed credentials, no secret echoes;
  private material refused before any request; missing admin key degrades
  gracefully; remote failure leaves local state untouched.
* Store & watch-only wallet manager: preview top-3 addresses, masked xpub,
  wallet replacement + refresh, recent invoices sanitized to 20, admin 401s.
* Native ``BTCPay-Sig`` InvoiceSettled callback settles the order idempotently.
* v14 -> v15 singleton migration preserves the existing payment row.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from types import SimpleNamespace

import pytest

pytest.importorskip("fastapi")

from app.database import Database, SCHEMA_VERSION
from commerce import ed25519
from commerce.btcpay import PROVISION_DISABLED_MESSAGE

ADMIN = "pytest-store-payments-0123456789abcdef"
PAIRWISE = "pw_pay_buyer_0001"
VAULT_KEY = "11" * 32
PROVISION_KEY = "provision-admin-key-0123456789"
STORE_API_KEY = "store-api-key-secret-0001"
WEBHOOK_SECRET = "webhook-secret-btcpay-0001"
PUBLIC_BTCPAY = "https://bpay.popopx.im"
STORE_ID = "store-btc-1"
XPUB_VERSION = bytes.fromhex("04b24746")  # zpub


def _b58encode(raw: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(raw, "big")
    out = ""
    while number:
        number, remainder = divmod(number, 58)
        out = alphabet[remainder] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def _make_xpub(seed: bytes, version: bytes = XPUB_VERSION) -> str:
    chain = hashlib.sha256(b"chain|" + seed).digest()
    key = b"\x02" + hashlib.sha256(b"key|" + seed).digest()
    payload = version + bytes([0]) + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x00" + chain + key
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


ZPUB = _make_xpub(b"first")
ZPUB_NEXT = _make_xpub(b"next")
XPUB_NEXT = _make_xpub(b"xpub-next", bytes.fromhex("0488b21e"))


def _build_node(
    tmp_path,
    monkeypatch,
    *,
    provision_key=PROVISION_KEY,
    public_url=PUBLIC_BTCPAY,
):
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
        "POPOPX_SERVICE_ID=svc-payments",
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1",
        "POPOPX_VAULT_KEY=%s" % VAULT_KEY,
        "POPOPX_COMMERCIAL_BILLING=0",
        "POPOPX_BTCPAY_PUBLIC_URL=%s" % public_url,
    ]
    if provision_key:
        lines.append("POPOPX_BTCPAY_PROVISION_ADMIN_KEY=%s" % provision_key)
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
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
    return node["client"].request(
        verb, path, json=body, params=params, headers=headers or {}
    )


def _ok(res):
    assert res.status_code == 200, (res.status_code, res.text)
    return res.json()


def _refused(res, status, code):
    assert res.status_code == status, (res.status_code, res.text)
    payload = res.json()
    assert payload.get("error") == code, payload
    return payload


def _profile(node, *, payment_methods="direct_address", public_base_url="https://store.example.com"):
    body = {
        "name": "Lantern Books",
        "currency": "USD",
        "public_base_url": public_base_url,
        "status": "open",
        "payment_methods": payment_methods,
        "fulfillment_methods": ["digital"],
    }
    return _ok(_call(node, "PUT", "/api/v1/store/admin/profile",
                     headers=node["root"], body=body))["profile"]


def _add_product(node, *, price=500, stock=5):
    return _ok(_call(node, "POST", "/api/v1/store/admin/products",
                     headers=node["root"], body={
                         "sku": "copy-1", "name": "Copy Licence",
                         "price_minor": price, "kind": "digital", "stock": stock,
                     }))["product"]


def _quote(node, *, payment_method=None):
    body = {"sku": "copy-1", "quantity": 1, "pairwise_uid": PAIRWISE}
    if payment_method is not None:
        body["payment_method"] = payment_method
    return _ok(_call(node, "POST", "/api/v1/store/quote", body=body))


def _submit(node, quote):
    return _call(node, "POST", "/api/v1/store/orders", body={
        "payload_b64": quote["payload_b64"],
        "signature_b64": quote["signature_b64"],
        "approval_token": quote["approval_token"],
    })


def _bind_buyer_chat(node, contact_id=4242):
    gw = node["gateway"]
    with gw.db.transaction():
        gw.db.execute(
            "INSERT INTO contacts (contact_id, pairwise_uid, local_display_name,"
            " first_seen_ms, last_seen_ms) VALUES (?, ?, 'Store Buyer', 1, 1)",
            (contact_id, PAIRWISE),
        )
    gw.notify.record_issued("tk_store_1", "mch_store", contact_id)
    gw.notify.on_redeemed("tk_store_1", PAIRWISE, "mch_store")


def _transport(calls, *, api_key=STORE_API_KEY, webhook_secret=WEBHOOK_SECRET,
               preview=None, invoices=None, fail=None):
    """Fake Greenfield transport recording every request for assertions."""
    preview_box = {"value": list(preview or [
        "bc1qpreview0001", "bc1qpreview0002", "bc1qpreview0003", "bc1qpreview0004",
    ])}
    invoice_box = {"value": list(invoices or [])}

    def send(method, url, headers, body, timeout):
        parsed = json.loads(body.decode("utf-8")) if body else {}
        calls.append({
            "method": method, "url": url,
            "headers": dict(headers), "body": parsed,
            "timeout": timeout,
        })
        if fail is not None and fail(method, url):
            return SimpleNamespace(status=500, body=b'{"message":"secret-body-not-echoed"}')
        if method == "POST" and url == PUBLIC_BTCPAY + "/api/v1/users":
            return SimpleNamespace(status=200, body=b'{"id":"user-1"}')
        if method == "POST" and url == PUBLIC_BTCPAY + "/api/v1/stores":
            return SimpleNamespace(status=200, body=json.dumps({"id": STORE_ID}).encode())
        if method == "PUT" and url.endswith("/payment-methods/BTC-CHAIN"):
            return SimpleNamespace(status=200, body=b'{"enabled":true}')
        if method == "POST" and url == PUBLIC_BTCPAY + "/api/v1/api-keys":
            return SimpleNamespace(status=200,
                                   body=json.dumps({"apiKey": api_key}).encode())
        if method == "POST" and url.endswith("/webhooks"):
            return SimpleNamespace(status=200, body=json.dumps({
                "id": "wh-1", "secret": webhook_secret,
            }).encode())
        if method == "GET" and url.endswith("/wallet/preview"):
            return SimpleNamespace(status=200,
                                   body=json.dumps(preview_box["value"]).encode())
        if method == "GET" and url.endswith("/invoices?take=20"):
            return SimpleNamespace(status=200,
                                   body=json.dumps(invoice_box["value"]).encode())
        return SimpleNamespace(status=404, body=b"{}")

    return send, preview_box, invoice_box


def _provision(node, transport):
    node["gateway"].btcpay.transport = transport
    return _ok(_call(node, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                     headers=node["root"], body={"xpub": ZPUB}))


# ── direct_address ──────────────────────────────────────────────────────────


def test_direct_address_config_validation_and_echo(node):
    root = node["root"]
    secret = "old-webhook-secret-0123456789"
    saved = _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root,
                      body={
                          "provider": "webhook",
                          "endpoint_url": "https://hooks.example.com/pay",
                          "webhook_secret": secret,
                      }))["payment"]
    assert saved["provider"] == "webhook" and saved["webhook_secret_set"] is True
    assert secret not in json.dumps(saved)

    direct = _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root,
                       body={
                           "provider": "direct_address",
                           "direct_address": " \x00bc1q\x07cleanaddr\n",
                           "direct_network": "BTC-CHAIN",
                           "direct_instructions": "转账时请备注订单号后 6 位，店主核对后秒发卡密",
                           "endpoint_url": "https://ignored.example.com",
                           "webhook_secret": "should-be-cleared-0123456789",
                       }))["payment"]
    assert direct == {
        "provider": "direct_address",
        "endpoint_url": "",
        "webhook_secret_set": False,
        "direct_address": "bc1qcleanaddr",
        "direct_network": "BTC-CHAIN",
        "direct_instructions": "转账时请备注订单号后 6 位，店主核对后秒发卡密",
        "btcpay_store_id": "",
        "btcpay_xpub_masked": "",
        "btcpay_api_key_set": False,
        "btcpay_webhook_id": "",
        "btcpay_webhook_ready": False,
        "btcpay_public_url": "",
        "gateway_base_url": "",
        "gateway_api_key_set": False,
        "gateway_webhook_secret_set": False,
        "gateway_enabled_assets": [],
        "gateway_status": {},
        "gateway_checked_at_ms": 0,
        "gateway_sweep": {"address": "", "threshold": "", "enabled": False},
        "gateway_wallets": {},
        "gateway_payout_secret_set": False,
        "gateway_webhook_path": "/api/v1/store/payment/crypto-gateway/callback",
    }
    echoed = _ok(_call(node, "GET", "/api/v1/store/admin/payment-config",
                       headers=root))["payment"]
    assert echoed == direct
    assert "webhook_secret" not in echoed
    assert node["gateway"].storefront.payment_secret() == ""

    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root,
                   body={"provider": "direct_address", "direct_address": " \x00\n"}),
             400, "invalid_direct_address")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root,
                   body={"provider": "direct_address", "direct_address": "bc1qok",
                         "direct_instructions": "a" * 501}),
             400, "invalid_direct_instructions")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root,
                   body={"provider": "direct_address", "direct_address": "bc1q" + "a" * 253}),
             400, "invalid_direct_address")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root,
                   body={"provider": "not_a_provider"}),
             400, "invalid_provider")


def test_direct_address_quote_order_notifications_and_chat_push(node):
    root = node["root"]
    _profile(node, payment_methods="direct_address")
    _add_product(node)
    address = "alice@getalby.com"
    network = "LIGHTNING"
    instructions = "转账时请备注订单号后 6 位，店主核对后秒发卡密"
    _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "direct_address",
        "direct_address": address,
        "direct_network": network,
        "direct_instructions": instructions,
    }))
    _bind_buyer_chat(node, 4242)
    gw = node["gateway"]

    quote = _quote(node)
    expected = {
        "provider": "direct_address",
        "address": address,
        "network": network,
        "instructions": instructions,
    }
    assert quote["payment_instructions"] == expected
    signed_payload = json.loads(ed25519.b64decode(quote["payload_b64"]).decode("utf-8"))
    assert signed_payload["payment_method"] == "direct_address"
    assert signed_payload["payment_instructions"] == expected
    assert (gw.db.scalar("SELECT COUNT(*) FROM outbox") or 0) == 0

    created = _ok(_submit(node, quote))["order"]
    order_id = created["order_id"]
    assert created["status"] == "authorized"
    assert created["payment_method"] == "direct_address"
    assert created["payment_instructions"] == expected

    public = _ok(_call(node, "GET", "/api/v1/store/orders/" + order_id,
                       params={"pairwise_uid": PAIRWISE}))["order"]
    assert public["payment_instructions"] == expected

    notes = _ok(_call(node, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": PAIRWISE}))["notifications"]
    assert [note["kind"] for note in notes] == ["order_awaiting_payment"]
    assert notes[0]["payload"]["order_id"] == order_id
    assert notes[0]["payload"]["payment_instructions"] == expected
    assert "claim_secret" not in json.dumps(notes[0]["payload"])

    frames = [str(row["body"]) for row in gw.db.query(
        "SELECT * FROM outbox WHERE contact_id = 4242 ORDER BY id")]
    assert len(frames) == 1
    assert order_id in frames[0] and address in frames[0]
    assert network in frames[0] and instructions in frames[0]
    assert "等待付款" in frames[0]

    paid = _ok(_call(node, "POST", "/api/v1/store/admin/orders/%s/pay" % order_id,
                     headers=root, body={"payment_ref": "txhash-0001"}))["order"]
    assert paid["status"] == "paid" and paid["payment_ref"] == "txhash-0001"
    assert paid["payment_instructions"] == expected

    # The notification queue is one-shot: the first pull above delivered the
    # awaiting row, so the next pull carries exactly the new paid row.
    notes = _ok(_call(node, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": PAIRWISE}))["notifications"]
    assert [note["kind"] for note in notes] == ["order_paid"]
    assert notes[0]["payload"]["status"] == "paid"
    assert notes[0]["payload"]["total_minor"] == 500
    stored_kinds = [row["kind"] for row in gw.db.query(
        "SELECT kind FROM store_notifications WHERE pairwise_uid = ? ORDER BY rowid",
        (PAIRWISE,))]
    assert stored_kinds == ["order_awaiting_payment", "order_paid"]

    frames = [str(row["body"]) for row in gw.db.query(
        "SELECT * FROM outbox WHERE contact_id = 4242 ORDER BY id")]
    assert len(frames) == 2
    assert order_id in frames[1] and "支付已确认" in frames[1]

    # The console's quick-confirm button sends `direct:<order_id>` as the ref.
    second = _ok(_submit(node, _quote(node)))["order"]
    quick = _ok(_call(node, "POST", "/api/v1/store/admin/orders/%s/pay" % second["order_id"],
                      headers=root, body={"payment_ref": "direct:" + second["order_id"]}))["order"]
    assert quick["status"] == "paid"
    assert quick["payment_ref"] == "direct:" + second["order_id"]
    frames = [str(row["body"]) for row in gw.db.query(
        "SELECT * FROM outbox WHERE contact_id = 4242 ORDER BY id")]
    assert len(frames) == 4  # awaiting + paid for each of the two orders


def test_direct_address_quote_refused_without_a_configured_address(node):
    _profile(node, payment_methods="direct_address")
    _add_product(node)
    _refused(_call(node, "POST", "/api/v1/store/quote", body={
        "sku": "copy-1", "pairwise_uid": PAIRWISE, "payment_method": "direct_address",
    }), 409, "direct_address_unavailable")

    # Once configured, switching the provider away removes the instructions.
    _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=node["root"], body={
        "provider": "direct_address", "direct_address": "bc1qconfigured",
    }))
    quote = _quote(node, payment_method="direct_address")
    assert quote["payment_instructions"]["address"] == "bc1qconfigured"
    _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=node["root"], body={
        "provider": "sandbox",
    }))
    assert node["gateway"].storefront.direct_payment_instructions() is None
    refused = _call(node, "POST", "/api/v1/store/quote", body={
        "sku": "copy-1", "pairwise_uid": PAIRWISE, "payment_method": "direct_address",
    })
    _refused(refused, 409, "direct_address_unavailable")


# ── BTCPay auto-provision ───────────────────────────────────────────────────


def test_btcpay_auto_provision_runs_five_steps_and_keeps_secrets_private(node):
    _profile(node, payment_methods="sandbox", public_base_url="https://store.example.com/")
    calls = []
    transport, _, _ = _transport(calls)
    result = _provision(node, transport)

    assert result["ok"] is True
    assert result["store_id"] == STORE_ID
    assert result["xpub_masked"] == ZPUB[:6] + "..." + ZPUB[-4:]
    assert result["webhook_ready"] is True
    assert result["webhook_id"] == "wh-1"
    assert result["public_url"] == PUBLIC_BTCPAY
    payment = result["payment"]
    assert payment["provider"] == "btcpay"
    assert payment["endpoint_url"] == PUBLIC_BTCPAY
    assert payment["btcpay_store_id"] == STORE_ID
    assert payment["btcpay_xpub_masked"] == ZPUB[:6] + "..." + ZPUB[-4:]
    assert payment["btcpay_api_key_set"] is True
    assert payment["btcpay_webhook_id"] == "wh-1"
    assert payment["btcpay_webhook_ready"] is True
    assert payment["btcpay_public_url"] == PUBLIC_BTCPAY
    assert payment["webhook_secret_set"] is True
    rendered = json.dumps(result)
    assert STORE_API_KEY not in rendered
    assert WEBHOOK_SECRET not in rendered

    assert [(c["method"], c["url"].replace(PUBLIC_BTCPAY, "")) for c in calls] == [
        ("POST", "/api/v1/users"),
        ("POST", "/api/v1/stores"),
        ("PUT", "/api/v1/stores/%s/payment-methods/BTC-CHAIN" % STORE_ID),
        ("POST", "/api/v1/api-keys"),
        ("POST", "/api/v1/stores/%s/webhooks" % STORE_ID),
    ]
    assert all(c["headers"]["Authorization"] == "token " + PROVISION_KEY for c in calls)
    assert all(c["headers"]["Accept"] == "application/json" for c in calls)
    assert all(c["headers"]["Content-Type"] == "application/json" for c in calls)

    user, store, wallet, api_key, webhook = (c["body"] for c in calls)
    assert user["email"].startswith("store-") and user["email"].endswith(
        "@provision.popopx.local")
    assert user["isAdministrator"] is False
    assert len(user["password"]) == 48
    assert store == {"name": "Lantern Books", "defaultCurrency": "USD"}
    assert wallet == {"enabled": True, "config": {"derivationScheme": ZPUB}}
    assert api_key["permissions"] == [
        "btcpay.store.cancreateinvoice:" + STORE_ID,
        "btcpay.store.canviewinvoices:" + STORE_ID,
        "btcpay.store.canviewstoresettings:" + STORE_ID,
        "btcpay.store.canmodifystoresettings:" + STORE_ID,
    ]
    assert api_key["label"].startswith("popopx-store-")
    assert webhook == {
        "url": "https://store.example.com/api/v1/store/payment/callback",
        "enabled": True,
        "automaticRedelivery": True,
        "authorizedEvents": {
            "everything": False,
            "specificEvents": ["InvoiceSettled"],
        },
    }

    row = node["gateway"].db.query_one(
        "SELECT * FROM store_payment_config WHERE id = 1")
    assert row["provider"] == "btcpay"
    assert row["btcpay_store_id"] == STORE_ID
    assert row["btcpay_xpub"] == ZPUB
    assert row["btcpay_webhook_id"] == "wh-1"
    assert row["btcpay_public_url"] == PUBLIC_BTCPAY
    assert row["btcpay_api_key_sealed"].startswith("vault2:")
    assert STORE_API_KEY not in row["btcpay_api_key_sealed"]
    assert row["webhook_secret_sealed"].startswith("vault2:")
    assert WEBHOOK_SECRET not in row["webhook_secret_sealed"]

    binding = node["gateway"].storefront.btcpay_binding()
    assert binding["store_id"] == STORE_ID
    assert binding["api_key"] == STORE_API_KEY
    assert binding["xpub"] == ZPUB
    assert node["gateway"].storefront.payment_secret() == WEBHOOK_SECRET

    config = _ok(_call(node, "GET", "/api/v1/store/admin/payment-config",
                       headers=node["root"]))["payment"]
    assert config == payment
    assert STORE_API_KEY not in json.dumps(config)
    assert WEBHOOK_SECRET not in json.dumps(config)
    profile = _ok(_call(node, "GET", "/api/v1/store/admin/profile",
                        headers=node["root"]))["profile"]
    assert "btcpay" in str(profile["payment_methods"]).split(",")


def test_btcpay_auto_provision_refuses_private_keys_before_any_request(node):
    _profile(node, payment_methods="sandbox")
    calls = []
    transport, _, _ = _transport(calls)
    node["gateway"].btcpay.transport = transport
    secrets = [
        "xprv" + "1" * 107,
        "zprv" + "1" * 107,
        "5" + "H" * 50,
        "ab" * 32,
        "alpha beta gamma delta epsilon zeta eta theta",
    ]
    for secret in secrets:
        res = _call(node, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                    headers=node["root"], body={"xpub": secret})
        _refused(res, 400, "private_key_refused")
        assert secret not in res.text
    assert calls == []
    _refused(_call(node, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                   headers=node["root"], body={"xpub": "not-a-valid-xpub"}),
             400, "invalid_xpub")
    assert calls == []
    row = node["gateway"].db.query_one("SELECT * FROM store_payment_config WHERE id = 1")
    assert row is None


def test_btcpay_auto_provision_unconfigured_key_degrades_gracefully(tmp_path, monkeypatch):
    disabled = _build_node(tmp_path, monkeypatch, provision_key="")
    try:
        _profile(disabled, payment_methods="sandbox")
        calls = []
        transport, _, _ = _transport(calls)
        disabled["gateway"].btcpay.transport = transport
        res = _call(disabled, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                    headers=disabled["root"], body={"xpub": ZPUB})
        payload = _refused(res, 503, "btcpay_provision_not_configured")
        assert payload["detail"] == PROVISION_DISABLED_MESSAGE
        assert calls == []
        assert disabled["gateway"].storefront.btcpay_binding() is None
    finally:
        disabled["gateway"].db.close()


def test_btcpay_auto_provision_requires_profile_and_public_base_url(tmp_path, monkeypatch):
    no_profile = _build_node(tmp_path, monkeypatch)
    try:
        calls = []
        transport, _, _ = _transport(calls)
        no_profile["gateway"].btcpay.transport = transport
        _refused(_call(no_profile, "POST",
                       "/api/v1/store/admin/payment/btcpay/auto-provision",
                       headers=no_profile["root"], body={"xpub": ZPUB}),
                 409, "store_profile_required")
        assert calls == []
    finally:
        no_profile["gateway"].db.close()

    no_url = _build_node(tmp_path / "second", monkeypatch)
    try:
        _profile(no_url, payment_methods="sandbox")
        with no_url["gateway"].db.transaction():
            no_url["gateway"].db.execute(
                "UPDATE store_profile SET public_base_url = '' WHERE id = 1")
        calls = []
        transport, _, _ = _transport(calls)
        no_url["gateway"].btcpay.transport = transport
        _refused(_call(no_url, "POST",
                       "/api/v1/store/admin/payment/btcpay/auto-provision",
                       headers=no_url["root"], body={"xpub": ZPUB}),
                 400, "public_base_url_required")
        assert calls == []
        assert no_url["gateway"].storefront.btcpay_binding() is None
    finally:
        no_url["gateway"].db.close()


def test_btcpay_auto_provision_remote_failure_leaves_local_state_untouched(node):
    _profile(node, payment_methods="sandbox")
    calls = []
    transport, _, _ = _transport(
        calls, fail=lambda method, url: url.endswith("/api/v1/api-keys"))
    node["gateway"].btcpay.transport = transport
    res = _call(node, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                headers=node["root"], body={"xpub": ZPUB})
    payload = _refused(res, 502, "btcpay_request_failed")
    assert payload["detail"] == "BTCPay create_api_key answered HTTP 500"
    assert "secret-body-not-echoed" not in res.text
    assert len(calls) == 4
    assert node["gateway"].db.query_one(
        "SELECT * FROM store_payment_config WHERE id = 1") is None
    assert node["gateway"].storefront.btcpay_binding() is None
    profile = _ok(_call(node, "GET", "/api/v1/store/admin/profile",
                        headers=node["root"]))["profile"]
    assert str(profile["payment_methods"]) == "sandbox"

    # Transport exceptions become a stable 502 and still write nothing local.
    def boom(method, url, headers, body, timeout):
        raise OSError("network down")

    node["gateway"].btcpay.transport = boom
    _refused(_call(node, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                   headers=node["root"], body={"xpub": ZPUB}),
             502, "btcpay_unreachable")
    assert node["gateway"].db.query_one(
        "SELECT * FROM store_payment_config WHERE id = 1") is None


# ── embedded Store & watch-only wallet manager ──────────────────────────────


def test_btcpay_wallet_preview_update_and_invoices_proxy(node):
    _profile(node, payment_methods="sandbox")
    calls = []
    invoices_fixture = [
        {
            "invoiceId": "inv-%d" % index,
            "metadata": {"orderId": "ord-%d" % index},
            "amount": "12.00",
            "currency": "USD",
            "status": "Settled" if index % 2 == 0 else "New",
            "createdTime": 1_700_000_000 + index,
            "checkoutLink": (
                "/i/inv-%d" % index if index == 0
                else ("javascript:alert(1)" if index == 1
                      else "https://bpay.popopx.im/i/inv-%d" % index)
            ),
        }
        for index in range(22)
    ]
    transport, preview_box, _ = _transport(calls, invoices=invoices_fixture)
    _provision(node, transport)
    calls.clear()

    wallet = _ok(_call(node, "GET", "/api/v1/store/admin/payment/btcpay/wallet",
                       headers=node["root"]))["wallet"]
    assert wallet == {
        "store_id": STORE_ID,
        "xpub_masked": ZPUB[:6] + "..." + ZPUB[-4:],
        "enabled": True,
        "webhook_ready": True,
        "public_url": PUBLIC_BTCPAY,
        "addresses": ["bc1qpreview0001", "bc1qpreview0002", "bc1qpreview0003"],
    }
    assert STORE_API_KEY not in json.dumps(wallet)
    assert WEBHOOK_SECRET not in json.dumps(wallet)
    assert calls[-1]["method"] == "GET"
    assert calls[-1]["url"] == (
        PUBLIC_BTCPAY + "/api/v1/stores/%s/payment-methods/BTC-CHAIN/wallet/preview"
        % STORE_ID)
    assert calls[-1]["headers"]["Authorization"] == "token " + STORE_API_KEY

    invoices = _ok(_call(node, "GET", "/api/v1/store/admin/payment/btcpay/invoices",
                         headers=node["root"]))["invoices"]
    assert len(invoices) == 20
    assert list(invoices[0]) == [
        "invoiceId", "orderId", "amount", "currency", "status",
        "createdTime", "createdAtMs", "checkoutLink",
    ]
    assert invoices[0]["invoiceId"] == "inv-0"
    assert invoices[0]["orderId"] == "ord-0"
    assert invoices[0]["amount"] == "12.00"
    assert invoices[0]["currency"] == "USD"
    assert invoices[0]["status"] == "Settled"
    assert invoices[0]["createdTime"] == 1_700_000_000
    assert invoices[0]["createdAtMs"] == 1_700_000_000_000
    assert invoices[0]["checkoutLink"] == PUBLIC_BTCPAY + "/i/inv-0"
    assert invoices[1]["checkoutLink"] == ""
    assert invoices[2]["checkoutLink"] == "https://bpay.popopx.im/i/inv-2"
    assert [row["invoiceId"] for row in invoices][-1] == "inv-19"
    assert calls[-1]["method"] == "GET"
    assert calls[-1]["url"] == (
        PUBLIC_BTCPAY + "/api/v1/stores/%s/invoices?take=20" % STORE_ID)
    assert calls[-1]["headers"]["Authorization"] == "token " + STORE_API_KEY
    assert STORE_API_KEY not in json.dumps(invoices)

    before = len(calls)
    preview_box["value"] = ["bc1qnew0001", "bc1qnew0002", "bc1qnew0003"]
    updated = _ok(_call(node, "PUT", "/api/v1/store/admin/payment/btcpay/wallet",
                        headers=node["root"], body={"xpub": XPUB_NEXT}))["wallet"]
    assert updated["store_id"] == STORE_ID
    assert updated["xpub_masked"] == XPUB_NEXT[:6] + "..." + XPUB_NEXT[-4:]
    assert updated["addresses"] == ["bc1qnew0001", "bc1qnew0002", "bc1qnew0003"]
    assert updated["enabled"] is True and updated["webhook_ready"] is True
    new_calls = calls[before:]
    assert [(c["method"], c["url"]) for c in new_calls] == [
        ("PUT", PUBLIC_BTCPAY + "/api/v1/stores/%s/payment-methods/BTC-CHAIN" % STORE_ID),
        ("GET", PUBLIC_BTCPAY + "/api/v1/stores/%s/payment-methods/BTC-CHAIN/wallet/preview"
         % STORE_ID),
    ]
    assert all(c["headers"]["Authorization"] == "token " + STORE_API_KEY for c in new_calls)
    assert new_calls[0]["body"] == {
        "enabled": True, "config": {"derivationScheme": XPUB_NEXT},
    }
    row = node["gateway"].db.query_one(
        "SELECT btcpay_xpub FROM store_payment_config WHERE id = 1")
    assert row["btcpay_xpub"] == XPUB_NEXT

    before = len(calls)
    res = _call(node, "PUT", "/api/v1/store/admin/payment/btcpay/wallet",
                headers=node["root"], body={"xpub": "zprv" + "2" * 107})
    _refused(res, 400, "private_key_refused")
    assert "zprv" not in res.text
    assert len(calls) == before
    row = node["gateway"].db.query_one(
        "SELECT btcpay_xpub FROM store_payment_config WHERE id = 1")
    assert row["btcpay_xpub"] == XPUB_NEXT


def test_btcpay_wallet_and_invoices_require_a_provisioned_store(node):
    _refused(_call(node, "GET", "/api/v1/store/admin/payment/btcpay/wallet",
                   headers=node["root"]), 409, "btcpay_not_provisioned")
    _refused(_call(node, "PUT", "/api/v1/store/admin/payment/btcpay/wallet",
                   headers=node["root"], body={"xpub": ZPUB}),
             409, "btcpay_not_provisioned")
    _refused(_call(node, "GET", "/api/v1/store/admin/payment/btcpay/invoices",
                   headers=node["root"]), 409, "btcpay_not_provisioned")


def test_btcpay_admin_routes_require_the_admin_token(node):
    assert _call(node, "POST", "/api/v1/store/admin/payment/btcpay/auto-provision",
                 body={"xpub": ZPUB}).status_code == 401
    assert _call(node, "GET", "/api/v1/store/admin/payment/btcpay/wallet").status_code == 401
    assert _call(node, "PUT", "/api/v1/store/admin/payment/btcpay/wallet",
                 body={"xpub": ZPUB}).status_code == 401
    assert _call(node, "GET", "/api/v1/store/admin/payment/btcpay/invoices").status_code == 401


# ── BTCPay webhook settlement ───────────────────────────────────────────────


def test_btcpay_signed_invoice_settled_callback_settles_order_idempotently(node):
    root = node["root"]
    _profile(node, payment_methods="btcpay")
    _add_product(node)
    _ok(_call(node, "PUT", "/api/v1/store/admin/payment-config", headers=root, body={
        "provider": "btcpay",
        "endpoint_url": PUBLIC_BTCPAY,
        "webhook_secret": WEBHOOK_SECRET,
    }))
    order = _ok(_submit(node, _quote(node)))["order"]
    order_id = order["order_id"]
    assert order["payment_method"] == "btcpay"
    assert order["payment_instructions"] is None

    body = json.dumps({
        "type": "InvoiceSettled",
        "invoiceId": "inv-settled-1",
        "metadata": {"orderId": order_id},
    }).encode("utf-8")
    signature = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()

    ignored_body = json.dumps({
        "type": "InvoiceCreated", "invoiceId": "inv-settled-1",
    }).encode("utf-8")
    ignored_sig = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode("utf-8"), ignored_body, hashlib.sha256).hexdigest()

    raw_client = node["client"]
    bad = raw_client.post("/api/v1/store/payment/callback", content=body,
                          headers={"BTCPay-Sig": "sha256=" + "0" * 64,
                                   "Content-Type": "application/json"})
    _refused(bad, 401, "invalid_signature")
    ignored = _ok(raw_client.post("/api/v1/store/payment/callback", content=ignored_body,
                                  headers={"BTCPay-Sig": ignored_sig,
                                           "Content-Type": "application/json"}))
    assert ignored["ignored"] is True
    assert ignored["event"] == "InvoiceCreated"
    assert ignored["order"] is None
    current = _ok(_call(node, "GET", "/api/v1/store/orders/" + order_id,
                        params={"pairwise_uid": PAIRWISE}))["order"]
    assert current["status"] == "authorized"

    res = _ok(raw_client.post("/api/v1/store/payment/callback", content=body,
                              headers={"BTCPay-Sig": signature,
                                       "Content-Type": "application/json"}))
    assert res["idempotent"] is False
    assert res["order"]["status"] == "paid"
    assert res["order"]["payment_ref"] == "btcpay:inv-settled-1"

    notes = _ok(_call(node, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": PAIRWISE}))["notifications"]
    assert [note["kind"] for note in notes] == ["order_paid"]
    assert notes[0]["payload"]["status"] == "paid"

    replay = _ok(raw_client.post("/api/v1/store/payment/callback", content=body,
                                 headers={"BTCPay-Sig": signature,
                                          "Content-Type": "application/json"}))
    assert replay["idempotent"] is True
    assert replay["order"]["payment_ref"] == "btcpay:inv-settled-1"
    notes = _ok(_call(node, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": PAIRWISE}))["notifications"]
    assert notes == []
    assert node["gateway"].db.scalar(
        "SELECT COUNT(*) FROM store_notifications WHERE pairwise_uid = ?",
        (PAIRWISE,)) == 1


# ── schema migration ────────────────────────────────────────────────────────


def test_schema_v15_migrates_a_v14_payment_row_without_loss(tmp_path):
    path = tmp_path / "legacy.db"
    fresh = Database(path)
    fresh.connection()
    fresh.close()

    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute(
            "CREATE TABLE store_payment_config_v14 ("
            " id INTEGER PRIMARY KEY CHECK (id = 1),"
            " provider TEXT NOT NULL DEFAULT 'sandbox'"
            "  CHECK (provider IN ('sandbox','btcpay','webhook')),"
            " endpoint_url TEXT NOT NULL DEFAULT '',"
            " webhook_secret_sealed TEXT NOT NULL DEFAULT '',"
            " updated_at_ms INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO store_payment_config_v14"
            " (id, provider, endpoint_url, webhook_secret_sealed, updated_at_ms)"
            " VALUES (1, 'btcpay', 'https://legacy-btcpay.example',"
            " 'vault2:legacy:sealed', 123456)"
        )
        conn.execute("DROP TABLE store_payment_config")
        conn.execute("ALTER TABLE store_payment_config_v14 RENAME TO store_payment_config")
        conn.execute("PRAGMA user_version=14")
        conn.commit()
    finally:
        conn.close()

    migrated = Database(path)
    try:
        assert SCHEMA_VERSION == 18
        version = migrated.connection().execute("PRAGMA user_version").fetchone()[0]
        assert version == 18
        row = migrated.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        assert row["provider"] == "btcpay"
        assert row["endpoint_url"] == "https://legacy-btcpay.example"
        assert row["webhook_secret_sealed"] == "vault2:legacy:sealed"
        assert row["updated_at_ms"] == 123456
        for column in ("direct_address", "direct_network", "direct_instructions",
                       "btcpay_store_id", "btcpay_api_key_sealed", "btcpay_xpub",
                       "btcpay_webhook_id", "btcpay_public_url"):
            assert row[column] == ""
        assert row["gateway_wallets_json"] == "{}"
        assert row["gateway_payout_secret_sealed"] == ""
        table_sql = migrated.scalar(
            "SELECT sql FROM sqlite_master WHERE type='table'"
            " AND name='store_payment_config'")
        assert "'direct_address'" in table_sql
        with migrated.transaction():
            migrated.execute(
                "UPDATE store_payment_config SET provider='direct_address',"
                " direct_address='bc1qmigrated', direct_instructions='note'"
                " WHERE id = 1"
            )
        row = migrated.query_one("SELECT * FROM store_payment_config WHERE id = 1")
        assert row["provider"] == "direct_address"
        assert row["direct_address"] == "bc1qmigrated"
        assert migrated.connection().execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        migrated.close()
