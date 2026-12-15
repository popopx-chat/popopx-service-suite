# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Business Commerce & Workflow — end to end over a real FastAPI app.

Every test below drives HTTP routes against a temporary SQLite file with the
node socket pointed at ``ws://127.0.0.1:1`` (nothing listens there). The
business layer must work with the chat node down, so that is the state all
assertions are made in.

* **E2E 1** — a zero-config cold start in a fresh data directory: no env file,
  no admin token, the bootstrap mints 0600 secrets and a v13 database, then the
  3-step wizard seeds an industry template, publishes a ``popopx://service/``
  connect URI, and the built-in sandbox walks connect → catalog → order →
  after-sales → AI → reset.
* **E2E 2** — the customer loop: redeem → catalog cards (Ed25519-verified) →
  mixed cart → order → confirmation with entitlement settlement → merchant
  fulfilment → after-sales → refund, with every card action staying inside
  ``/api/v1/business/``.
* **E2E 3** — the ERP bridge: outbound deliveries are HMAC-signed with the
  merchant secret, inbound events are verified before parsing, replayed event
  ids are deduped, and stock/shipment/refund events move real state.
* **E2E 4** — compliance negatives: a digital item may not carry an external
  checkout, a forged ERP signature is refused, and one pairwise connection
  cannot confirm another connection's order.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from urllib.parse import quote

import pytest

pytest.importorskip("fastapi")

ADMIN_TOKEN = "pytest-business-admin-0123456789abcdef"


def _clean_env(monkeypatch) -> None:
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)


@pytest.fixture()
def zero_config_gateway(tmp_path, monkeypatch):
    """A genuinely unconfigured deployment: bootstrap must do the rest."""
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    _clean_env(monkeypatch)
    data_dir = tmp_path / "data"
    monkeypatch.setenv("POPOPX_DATA_DIR", str(data_dir))
    monkeypatch.setenv("POPOPX_ENV_FILE", str(tmp_path / "absent.env"))

    config = load_config(env_path=tmp_path / "absent.env")
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield {
            "client": client,
            "gateway": gateway,
            "config": config,
            "data_dir": data_dir,
            "root": {"X-Admin-Token": config.admin_token},
        }
    finally:
        gateway.db.close()


@pytest.fixture()
def business_gateway(tmp_path, monkeypatch):
    """A configured gateway (the zero-config branch stays out of the way)."""
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=svc-pytest-business\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_ZERO_CONFIG=off\n" % (tmp_path / "gateway.db", ADMIN_TOKEN),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    _clean_env(monkeypatch)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))

    config = load_config()
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield {
            "client": client,
            "gateway": gateway,
            "config": config,
            "root": {"X-Admin-Token": ADMIN_TOKEN},
        }
    finally:
        gateway.db.close()


def _create_merchant(client, root, **body):
    payload = {"display_name": "Acme Studio", "industry": "service",
               "routing_mode": "hybrid", "apply_template": True}
    payload.update(body)
    response = client.post("/api/v1/admin/business/merchants",
                           headers=root, json=payload)
    assert response.status_code == 200, response.text
    return response.json()["merchant"]


def _complete(client, root, merchant_id):
    response = client.post(
        "/api/v1/admin/business/merchants/%s/complete" % merchant_id, headers=root)
    assert response.status_code == 200, response.text
    return response.json()


def _redeem(client, token, nonce):
    response = client.post("/api/v1/business/connect/redeem",
                           json={"token": token, "client_nonce": nonce})
    assert response.status_code == 200, response.text
    redeemed = response.json()
    redeemed["headers"] = {
        "X-Business-Pairwise": redeemed["pairwise_connection_id"],
        "X-Business-Session": redeemed["session_token"],
    }
    return redeemed


def _items(client, root, merchant_id):
    response = client.get(
        "/api/v1/admin/business/merchants/%s/catalog" % merchant_id, headers=root)
    assert response.status_code == 200, response.text
    return response.json()["items"]


def _assert_business_card(card, public_key):
    from business.cards import verify_card

    assert card["schema"] == "popopx.business.card.v1"
    assert verify_card(card, public_key) is True
    for entry in card["actions"]:
        assert entry["endpoint"].startswith("/api/v1/business/"), entry


def test_zero_config_cold_start_wizard_connect_uri_and_sandbox(zero_config_gateway):
    from app.database import SCHEMA_VERSION

    client = zero_config_gateway["client"]
    root = zero_config_gateway["root"]
    config = zero_config_gateway["config"]
    data_dir = zero_config_gateway["data_dir"]

    # ── cold start: files, modes, database ──────────────────────────────────
    assert len(config.admin_token) == 64
    assert config.zero_config["admin_token_generated"] is True
    assert config.public_base_url.startswith("http://127.0.0.1:")
    assert str(config.db_path) == str(data_dir / "gateway.db")
    assert (data_dir.stat().st_mode & 0o777) == 0o700
    for name in ("admin.token", "master.key", "signing.key"):
        path = data_dir / name
        assert path.is_file(), name
        assert (path.stat().st_mode & 0o777) == 0o600, name
    with sqlite3.connect(config.db_path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 17

    # ── step 0: an empty install needs onboarding ───────────────────────────
    onboarding = client.get("/api/v1/admin/business/onboarding", headers=root).json()
    assert onboarding["ok"] is True and onboarding["needs_onboarding"] is True
    assert len(onboarding["industries"]) == 8

    # ── step 1: create the draft merchant ───────────────────────────────────
    merchant = _create_merchant(client, root, display_name="Acme Studio",
                                industry="service", routing_mode="hybrid",
                                apply_template=False)
    merchant_id = merchant["merchant_id"]
    assert merchant["onboarding_state"] == "draft"

    # ── step 2: the industry template seeds catalog, slots and FAQ ──────────
    templated = client.post(
        "/api/v1/admin/business/merchants/%s/templates" % merchant_id,
        headers=root, json={"industry": "service"}).json()
    assert templated["ok"] is True
    assert templated["welcome_message"].startswith("Book a time")
    items = _items(client, root, merchant_id)
    assert len(items) == 2
    assert {item["fulfillment_type"] for item in items} == {"local_service"}

    # ── step 3: publish the signed card and the connect URI ─────────────────
    done = _complete(client, root, merchant_id)
    assert done["merchant"]["onboarding_state"] == "ready"
    uri = done["uri"]
    assert uri.startswith("popopx://service/%s?fp=" % done["merchant"]["service_id"])
    assert "&channel=%s" % done["token"] in uri
    # the zero-config public origin is the default ``&gateway=`` base
    assert uri.endswith(
        "&gateway=" + quote(config.public_base_url.rstrip("/"), safe=""))
    _assert_business_card(
        done["card"], zero_config_gateway["gateway"].business.merchants.signer.public_key)

    # ── the sandbox: connect → catalog → order → after-sales → AI → reset ───
    started = client.get(
        "/api/v1/admin/business/sandbox/%s/start" % merchant_id, headers=root).json()
    assert started["step"] == "connect"
    pairwise = started["pairwise_connection_id"]
    assert len(started["slots"]) == 6
    assert len(started["items"]) == 2

    catalog = client.post(
        "/api/v1/admin/business/sandbox/%s/step" % merchant_id, headers=root,
        json={"step": "catalog", "pairwise_connection_id": pairwise}).json()
    assert len(catalog["result"]["cards"]) == 2

    placed = client.post(
        "/api/v1/admin/business/sandbox/%s/step" % merchant_id, headers=root,
        json={"step": "order", "pairwise_connection_id": pairwise}).json()
    order = placed["result"]["order"]
    assert order["state"] == "confirmed"
    assert placed["cards"][0]["card_type"] == "order_summary"

    refunded = client.post(
        "/api/v1/admin/business/sandbox/%s/step" % merchant_id, headers=root,
        json={"step": "after_sales", "pairwise_connection_id": pairwise}).json()
    assert refunded["result"]["order"]["state"] == "refunded"
    assert refunded["result"]["tickets"]
    assert refunded["result"]["tickets"][0]["state"] == "resolved"

    support = client.post(
        "/api/v1/admin/business/sandbox/%s/step" % merchant_id, headers=root,
        json={"step": "ai", "pairwise_connection_id": pairwise,
              "message": "Can I reschedule?"}).json()
    assert support["result"]["route"] == "hybrid"
    task = support["result"]["task"]
    assert task["state"] == "proposed"
    enabled = client.post("/api/v1/suite/adapters/bot_studio/state",
                          headers=root, json={"action": "enable"})
    assert enabled.status_code == 200, enabled.text
    approved = client.post(
        "/api/v1/admin/business/ai/tasks/%s/approve" % task["task_id"],
        headers=root).json()
    assert approved["task"]["state"] == "dispatched"
    finished = client.post(
        "/api/v1/admin/business/ai/tasks/%s/complete" % task["task_id"],
        headers=root, json={"ok": True, "result": {"reply": "yes"}}).json()
    assert finished["task"]["state"] == "completed"

    reset = client.post(
        "/api/v1/admin/business/sandbox/%s/step" % merchant_id, headers=root,
        json={"step": "reset", "pairwise_connection_id": pairwise}).json()
    assert reset["step"] == "reset"
    # Disconnect is terminal: the old pairwise session is gone.
    stale = client.get("/api/v1/business/merchant", headers={
        "X-Business-Pairwise": pairwise,
        "X-Business-Session": started["session_token"],
    })
    assert stale.status_code == 401
    assert stale.json()["error"] == "business_session_invalid"


def test_customer_order_loop_settlement_and_after_sales(business_gateway):
    client = business_gateway["client"]
    root = business_gateway["root"]
    public_key = business_gateway["gateway"].business.merchants.signer.public_key

    merchant = _create_merchant(client, root, display_name="Acme Shop",
                                industry="ecommerce", routing_mode="bot_first")
    merchant_id = merchant["merchant_id"]
    done = _complete(client, root, merchant_id)
    customer = _redeem(client, done["token"], "pytest-customer-loop-0001")

    # 1. the customer sees a signed merchant card and the catalog
    seen = client.get("/api/v1/business/merchant", headers=customer["headers"]).json()
    _assert_business_card(seen["card"], public_key)
    catalog = client.get("/api/v1/business/catalog", headers=customer["headers"]).json()
    for card in catalog["cards"]:
        _assert_business_card(card, public_key)
    by_type = {}
    prices = {}
    for item in _items(client, root, merchant_id):
        by_type[item["fulfillment_type"]] = item["item_id"]
        prices[item["item_id"]] = item["price_minor"]
    physical = by_type["physical_goods"]
    digital = by_type["digital_entitlement"]

    # 2. a mixed cart: one shipped shirt and one entitlement
    cart = client.post("/api/v1/business/cart", headers=customer["headers"], json={
        "items": [{"item_id": physical, "quantity": 1},
                  {"item_id": digital, "quantity": 1}],
    }).json()["cart"]
    assert cart["total_minor"] == prices[physical] + prices[digital]

    # 3. place the order; pending_confirmation is the customer's decision point
    placed = client.post("/api/v1/business/orders", headers=customer["headers"],
                         json={"cart_id": cart["cart_id"]}).json()
    order = placed["order"]
    assert order["state"] == "pending_confirmation"
    _assert_business_card(placed["card"], public_key)

    # 4. confirm: the digital line settles through suite entitlements
    confirmed_response = client.post("/api/v1/business/orders/confirm",
                                     headers=customer["headers"],
                                     json={"order_id": order["order_id"]})
    assert confirmed_response.status_code == 200, confirmed_response.text
    confirmed = confirmed_response.json()["order"]
    assert confirmed["state"] == "confirmed"
    settlement = confirmed["metadata"]["settlement"]
    assert len(settlement["entitlement_ids"]) == 1
    assert settlement["usage_event_ids"] == []
    assert confirmed["metadata"]["stock_decremented"] is True

    # 5. "my services" carries the order and its entitlement
    mine = client.get("/api/v1/business/mine", headers=customer["headers"]).json()
    assert [entry["order_id"] for entry in mine["orders"]] == [order["order_id"]]
    assert settlement["entitlement_ids"][0] in {
        entry["entitlement_id"] for entry in mine["entitlements"]}

    # 6. the merchant fulfils: confirmed → processing → fulfilled → completed
    assert client.get("/api/v1/admin/business/orders?merchant_id=%s" % merchant_id,
                      headers=root).json()["orders"][0]["state"] == "confirmed"
    for target in ("processing", "fulfilled", "completed"):
        moved = client.post(
            "/api/v1/admin/business/orders/%s/transition" % order["order_id"],
            headers=root, json={"state": target}).json()
        assert moved["order"]["state"] == target
    _assert_business_card(moved["card"], public_key)

    # 7. after-sales: the customer opens a refund, the merchant approves it
    ticket = client.post("/api/v1/business/after-sales", headers=customer["headers"],
                         json={"kind": "refund", "reason": "arrived damaged",
                               "order_id": order["order_id"]}).json()["ticket"]
    assert ticket["state"] == "open"
    listing = client.get(
        "/api/v1/admin/business/merchants/%s/after-sales" % merchant_id,
        headers=root).json()["tickets"]
    assert [entry["ticket_id"] for entry in listing] == [ticket["ticket_id"]]
    approved = client.post(
        "/api/v1/admin/business/after-sales/%s/update" % ticket["ticket_id"],
        headers=root, json={"state": "approved"}).json()
    assert approved["ticket"]["state"] == "approved"
    progressing = client.get(
        "/api/v1/admin/business/orders?merchant_id=%s" % merchant_id,
        headers=root).json()["orders"][0]
    assert progressing["state"] == "refund_requested"

    # 8. completing the refund resolves the ticket and refunds the order
    refunded = client.post(
        "/api/v1/admin/business/after-sales/%s/refund" % ticket["ticket_id"],
        headers=root).json()
    assert refunded["order"]["state"] == "refunded"
    assert [entry["state"] for entry in refunded["tickets"]] == ["resolved"]
    progress = client.get(
        "/api/v1/business/after-sales/progress?ticket_id=%s" % ticket["ticket_id"],
        headers=customer["headers"]).json()
    assert progress["ticket"]["state"] == "resolved"
    final = client.get("/api/v1/business/orders", headers=customer["headers"]).json()
    assert final["orders"][0]["state"] == "refunded"
    _assert_business_card(final["cards"][0], public_key)


def test_signed_erp_bridge_outbound_inbound_and_dedupe(business_gateway):
    client = business_gateway["client"]
    root = business_gateway["root"]
    gateway = business_gateway["gateway"]

    merchant = _create_merchant(client, root, display_name="Acme ERP",
                                industry="ecommerce", routing_mode="bot_first")
    merchant_id = merchant["merchant_id"]
    configured = client.post(
        "/api/v1/admin/business/merchants/%s/erp" % merchant_id, headers=root,
        json={"webhook_url": "http://127.0.0.1:1/erp", "enabled": True}).json()
    secret = bytes.fromhex(configured["erp_secret"])
    assert configured["erp_key_id"] == hashlib.sha256(secret).hexdigest()[:16]

    done = _complete(client, root, merchant_id)
    customer = _redeem(client, done["token"], "pytest-customer-erp-0001")
    physical = [item for item in _items(client, root, merchant_id)
                if item["fulfillment_type"] == "physical_goods"][0]

    cart = client.post("/api/v1/business/cart", headers=customer["headers"], json={
        "items": [{"item_id": physical["item_id"], "quantity": 1}]}).json()["cart"]
    order = client.post("/api/v1/business/orders", headers=customer["headers"],
                        json={"cart_id": cart["cart_id"]}).json()["order"]
    order = client.post("/api/v1/business/orders/confirm",
                        headers=customer["headers"],
                        json={"order_id": order["order_id"]}).json()["order"]
    assert order["state"] == "confirmed"

    # ── outbound: every delivery carries a verifiable HMAC ──────────────────
    calls = []

    def capture(url, body, headers):
        calls.append({"url": url, "body": body, "headers": headers})
        return 200, "ok"

    gateway.business.erp.sender = capture
    flushed = client.post(
        "/api/v1/admin/business/merchants/%s/erp/flush" % merchant_id,
        headers=root).json()
    assert flushed["delivered"] >= 2
    assert len(calls) == flushed["delivered"]
    for call in calls:
        assert call["url"] == "http://127.0.0.1:1/erp"
        assert call["headers"]["X-Popopx-Key-Id"] == configured["erp_key_id"]
        expected = "sha256=" + hmac.new(
            secret, call["body"], hashlib.sha256).hexdigest()
        assert call["headers"]["X-Popopx-Signature"] == expected
    deliveries = client.get(
        "/api/v1/admin/business/merchants/%s/deliveries?direction=outbound"
        % merchant_id, headers=root).json()["deliveries"]
    assert {entry["status"] for entry in deliveries} == {"delivered"}

    # ── inbound stock.changed: verify, apply, dedupe on replay ──────────────
    stock = {"event_id": "evt_pytest_stock_1", "event_type": "stock.changed",
             "external_item_id": physical["external_item_id"], "inventory": 7}
    body = json.dumps(stock, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
    applied = client.post(
        "/api/v1/business/erp/inbound/%s" % merchant_id,
        content=body, headers={"X-Popopx-Signature": "sha256=" + signature}).json()
    assert applied["ok"] is True and applied["duplicate"] is False
    assert applied["applied"]["inventory"] == 7
    replayed = client.post(
        "/api/v1/business/erp/inbound/%s" % merchant_id,
        content=body, headers={"X-Popopx-Signature": "sha256=" + signature}).json()
    assert replayed["duplicate"] is True and replayed["applied"] == {}
    still = [item for item in _items(client, root, merchant_id)
             if item["item_id"] == physical["item_id"]][0]
    assert still["inventory"] == 7

    # ── inbound shipment.updated fulfils the order ──────────────────────────
    shipped = {"event_id": "evt_pytest_ship_1", "event_type": "shipment.updated",
               "order_id": order["order_id"], "carrier": "SF",
               "tracking": "SF1234567890"}
    body = json.dumps(shipped, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
    fulfilled = client.post(
        "/api/v1/business/erp/inbound/%s" % merchant_id,
        content=body, headers={"X-Popopx-Signature": "sha256=" + signature}).json()
    assert fulfilled["applied"]["state"] == "fulfilled"
    assert fulfilled["cards"][0]["card_type"] == "order_summary"

    # ── inbound refund.completed resolves the approved ticket ──────────────
    ticket = client.post("/api/v1/business/after-sales", headers=customer["headers"],
                         json={"kind": "refund", "reason": "damaged",
                               "order_id": order["order_id"]}).json()["ticket"]
    client.post("/api/v1/admin/business/after-sales/%s/update" % ticket["ticket_id"],
                headers=root, json={"state": "approved"})
    refund = {"event_id": "evt_pytest_refund_1",
              "event_type": "refund.completed", "order_id": order["order_id"]}
    body = json.dumps(refund, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
    resolved = client.post(
        "/api/v1/business/erp/inbound/%s" % merchant_id,
        content=body, headers={"X-Popopx-Signature": "sha256=" + signature}).json()
    assert resolved["applied"]["state"] == "refunded"
    assert resolved["applied"]["tickets"] == 1


def test_compliance_negatives(business_gateway):
    client = business_gateway["client"]
    root = business_gateway["root"]

    merchant = _create_merchant(client, root, display_name="Acme Compliance",
                                industry="ecommerce")
    merchant_id = merchant["merchant_id"]
    done = _complete(client, root, merchant_id)
    alice = _redeem(client, done["token"], "pytest-alice-0001")
    bob = _redeem(client, done["token"], "pytest-bob-0001")
    assert alice["pairwise_connection_id"] != bob["pairwise_connection_id"]

    # 1. a digital entitlement may not carry an external checkout link
    refused = client.post(
        "/api/v1/admin/business/merchants/%s/catalog" % merchant_id, headers=root,
        json={"external_item_id": "sku.bad.digital", "title": "Bad gift card",
              "fulfillment_type": "digital_entitlement", "price_minor": 100,
              "metadata": {"checkout_url": "https://evil.example/pay"}})
    assert refused.status_code == 400
    assert refused.json()["error"] == "external_payment_link_forbidden"
    listed = [item["external_item_id"] for item in _items(client, root, merchant_id)]
    assert "sku.bad.digital" not in listed

    # 2. an ERP inbound body with a forged signature never reaches the parser
    client.post("/api/v1/admin/business/merchants/%s/erp" % merchant_id,
                headers=root, json={"webhook_url": "http://127.0.0.1:1/erp"})
    forged = client.post(
        "/api/v1/business/erp/inbound/%s" % merchant_id,
        content=b'{"event_id":"evt_forged","event_type":"stock.changed",'
                b'"external_item_id":"seed.ecommerce.tshirt","inventory":1}',
        headers={"X-Popopx-Signature": "sha256=" + "00" * 32})
    assert forged.status_code == 401
    assert forged.json()["error"] == "erp_signature_invalid"

    # 3. a second pairwise connection cannot confirm the first one's order
    physical = [item for item in _items(client, root, merchant_id)
                if item["fulfillment_type"] == "physical_goods"][0]
    cart = client.post("/api/v1/business/cart", headers=alice["headers"], json={
        "items": [{"item_id": physical["item_id"], "quantity": 1}]}).json()["cart"]
    order = client.post("/api/v1/business/orders", headers=alice["headers"],
                        json={"cart_id": cart["cart_id"]}).json()["order"]
    stolen = client.post("/api/v1/business/orders/confirm", headers=bob["headers"],
                         json={"order_id": order["order_id"]})
    assert stolen.status_code == 403
    assert stolen.json()["error"] == "order_not_yours"
    still = client.get("/api/v1/business/orders", headers=alice["headers"]).json()
    assert still["orders"][0]["state"] == "pending_confirmation"


def test_complete_uri_gateway_parameter_default_override_and_off(business_gateway):
    client = business_gateway["client"]
    root = business_gateway["root"]
    gateway = business_gateway["gateway"]
    config = business_gateway["config"]

    # the configured public origin (trailing slash trimmed) is the default base
    assert config.public_base_url == "http://127.0.0.1:8099"
    assert config.business_gateway_url == "http://127.0.0.1:8099"
    merchant = _create_merchant(client, root, display_name="Acme Gateway",
                                industry="ecommerce", routing_mode="bot_first")
    merchant_id = merchant["merchant_id"]
    endpoint = "/api/v1/admin/business/merchants/%s/complete" % merchant_id

    # 1. no request input: the configured base is appended, percent-encoded
    default = _complete(client, root, merchant_id)
    assert default["uri"].endswith(
        "&gateway=" + quote("http://127.0.0.1:8099", safe=""))
    assert "channel=%s" % default["token"] in default["uri"]

    # 2. a body gateway overrides the configured base for this call only
    overridden = client.post(
        endpoint, headers=root,
        json={"gateway": "https://alt.example.test/"}).json()
    assert overridden["uri"].endswith(
        "&gateway=" + quote("https://alt.example.test", safe=""))
    assert "127.0.0.1" not in overridden["uri"]
    assert "channel=%s" % overridden["token"] in overridden["uri"]

    # 3. the query string is the second explicit per-call channel
    queried = client.post(
        endpoint + "?gateway=" + quote("https://q.example.test", safe=""),
        headers=root).json()
    assert queried["uri"].endswith(
        "&gateway=" + quote("https://q.example.test", safe=""))

    # 4. an empty gateway switches the parameter off
    off = client.post(endpoint, headers=root, json={"gateway": ""}).json()
    assert "&gateway=" not in off["uri"]
    assert "channel=%s" % off["token"] in off["uri"]

    # 5. a non-http gateway is refused before a channel token is minted
    def channel_tokens():
        return gateway.db.query_one(
            "SELECT COUNT(*) AS n FROM biz_connection_tokens"
            " WHERE merchant_id = ? AND kind = 'channel'",
            (merchant_id,))["n"]

    before = channel_tokens()
    refused = client.post(endpoint, headers=root,
                          json={"gateway": "ftp://files.example.test"})
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_gateway_url"
    assert channel_tokens() == before


def test_customer_disconnect_revokes_the_session_and_is_idempotent(business_gateway):
    from business.consents import verify_audit_chain

    client = business_gateway["client"]
    root = business_gateway["root"]
    gateway = business_gateway["gateway"]

    merchant = _create_merchant(client, root, display_name="Acme Lifecycle",
                                industry="ecommerce", routing_mode="bot_first")
    merchant_id = merchant["merchant_id"]
    done = _complete(client, root, merchant_id)
    customer = _redeem(client, done["token"], "pytest-disconnect-0001")
    pairwise = customer["pairwise_connection_id"]

    # 1. the session is genuinely usable before the disconnect
    assert client.get("/api/v1/business/mine",
                      headers=customer["headers"]).status_code == 200

    # 2. the customer disconnects, naming the reason
    response = client.post("/api/v1/business/connect/disconnect",
                           headers=customer["headers"],
                           json={"reason": "user_initiated"})
    assert response.status_code == 200, response.text
    receipt = response.json()
    assert receipt["ok"] is True
    assert receipt["status"] == "revoked"
    assert receipt["pairwise_connection_id"] == pairwise
    assert receipt["merchant_id"] == merchant_id
    assert receipt["revoked_at"].endswith("Z")
    assert receipt["reason"] == "user_initiated"
    assert receipt["revoked"] == 1
    assert receipt["tokens_revoked"] >= 1

    # 3. the consent row itself carries the reason and the timestamp
    row = gateway.db.query_one(
        "SELECT * FROM biz_customer_consents WHERE pairwise_connection_id = ?",
        (pairwise,))
    assert row["status"] == "revoked"
    assert row["revoked_reason"] == "user_initiated"
    assert int(row["revoked_at_ms"]) == receipt["revoked_at_ms"]

    # 4. exactly one hash-chained event; the chain verifies end to end
    events = gateway.db.query(
        "SELECT * FROM biz_audit WHERE action = 'business_customer_disconnected'")
    assert len(events) == 1
    assert verify_audit_chain(gateway.db) >= 1
    detail = json.loads(events[0]["detail_json"])
    assert detail["reason"] == "user_initiated"
    assert detail["entry_hash"]

    # 5. replay: the same request is a 200 carrying the original receipt
    replay = client.post("/api/v1/business/connect/disconnect",
                         headers=customer["headers"],
                         json={"reason": "user_initiated"}).json()
    assert replay["ok"] is True and replay["status"] == "revoked"
    assert replay["revoked_at_ms"] == receipt["revoked_at_ms"]
    assert replay["reason"] == "user_initiated"
    assert replay["revoked"] == 0
    assert len(gateway.db.query(
        "SELECT * FROM biz_audit"
        " WHERE action = 'business_customer_disconnected'")) == 1

    # 6. the old token is useless immediately, reads and writes alike
    stale = client.get("/api/v1/business/mine", headers=customer["headers"])
    assert stale.status_code == 401
    assert stale.json()["error"] == "business_session_invalid"
    stale_cart = client.post("/api/v1/business/cart",
                             headers=customer["headers"], json={"items": []})
    assert stale_cart.status_code in (401, 403)
    stale_order = client.post("/api/v1/business/orders",
                              headers=customer["headers"],
                              json={"cart_id": "cart_any"})
    assert stale_order.status_code in (401, 403)

    # 7. the merchant's channel token still opens a fresh connection
    fresh = _redeem(client, done["token"], "pytest-disconnect-0002")
    assert fresh["pairwise_connection_id"] != pairwise
    assert client.get("/api/v1/business/mine",
                      headers=fresh["headers"]).status_code == 200

    # 8. the new rows did not open the append-only audit to edits
    with pytest.raises(Exception):
        gateway.db.execute("UPDATE biz_audit SET action = 'edited'")


def test_disconnect_requires_the_pairs_own_session(business_gateway):
    client = business_gateway["client"]
    root = business_gateway["root"]
    gateway = business_gateway["gateway"]

    merchant = _create_merchant(client, root, display_name="Acme Doors",
                                industry="service", routing_mode="bot_first")
    done = _complete(client, root, merchant["merchant_id"])
    alice = _redeem(client, done["token"], "pytest-alice-gate-0001")
    bob = _redeem(client, done["token"], "pytest-bob-gate-0001")

    # no token at all
    bare = client.post("/api/v1/business/connect/disconnect")
    assert bare.status_code == 401
    assert bare.json()["error"] == "business_session_required"
    # only half of the pair
    half = client.post(
        "/api/v1/business/connect/disconnect",
        headers={"X-Business-Pairwise": alice["pairwise_connection_id"]})
    assert half.status_code == 401
    assert half.json()["error"] == "business_session_required"
    # a forged token against a real pairwise id
    forged = client.post(
        "/api/v1/business/connect/disconnect",
        headers={"X-Business-Pairwise": alice["pairwise_connection_id"],
                 "X-Business-Session": "bcs_forged"})
    assert forged.status_code == 401
    assert forged.json()["error"] == "business_session_invalid"

    # Alice's valid token aimed at Bob's pairwise id: 403, and neither side
    # changes — the handler acts on the token's own pair or not at all.
    cross = client.post(
        "/api/v1/business/connect/disconnect",
        headers={"X-Business-Pairwise": bob["pairwise_connection_id"],
                 "X-Business-Session": alice["session_token"]})
    assert cross.status_code == 403
    assert cross.json()["error"] == "business_session_scope_mismatch"
    assert client.get("/api/v1/business/mine",
                      headers=alice["headers"]).status_code == 200
    assert client.get("/api/v1/business/mine",
                      headers=bob["headers"]).status_code == 200

    # a non-string reason and a malformed body are refused before any mutation
    bad_reason = client.post(
        "/api/v1/business/connect/disconnect", headers=bob["headers"],
        json={"reason": 7})
    assert bad_reason.status_code == 400
    assert bad_reason.json()["error"] == "invalid_disconnect_reason"
    malformed = client.post(
        "/api/v1/business/connect/disconnect",
        headers={"X-Business-Pairwise": bob["pairwise_connection_id"],
                 "X-Business-Session": bob["session_token"]},
        content=b"{not-json")
    assert malformed.status_code == 400
    assert malformed.json()["error"] == "invalid_json"
    assert client.get("/api/v1/business/mine",
                      headers=bob["headers"]).status_code == 200

    # no body at all is the documented empty JSON object
    empty = client.post("/api/v1/business/connect/disconnect",
                        headers=alice["headers"])
    assert empty.status_code == 200, empty.text
    assert empty.json()["status"] == "revoked"
    assert empty.json()["reason"] == ""

    # the failed attempts wrote no disconnect event; the successful one wrote one
    assert len(gateway.db.query(
        "SELECT * FROM biz_audit"
        " WHERE action = 'business_customer_disconnected'")) == 1
