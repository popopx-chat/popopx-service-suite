# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The commerce connector over real HTTP: SKU, receipt-gated order, provider sync.

The state machine is one-way and this suite walks it end to end — `pending_payment`
→ (a `pxaa1.` receipt confirms) → `paid` → `fulfilled` → `refunded` — then tries to
walk it backwards with a replayed Shopify delivery. A customer name and phone
number sent alongside the order are asserted absent from both the response and
every SQLite byte, with a control string so the scan cannot pass blind.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from connectors import sign_api

PAYMENT_SECRET = "pytest-payment-secret-0123456789ab"
COMMERCE_SECRET = "pytest-commerce-secret-0123456789ab"
PHONE_SENTINEL = "13800001111"
NAME_SENTINEL = "commerce-NAME-SENTINEL-77aa"
PII_CONTROL = "commerce-CONTROL-must-be-found-c20e"


def put_sku(client, root, *, sku_id="sku_tea", price=9900, name="龙井礼盒"):
    return client.post(
        "/api/v1/connectors/commerce/skus",
        headers=root,
        json={"sku": {"sku_id": sku_id, "name": name, "price_cents": price,
                      "currency": "CNY", "stock_status": "in_stock", "active": True}},
    )


def new_order(client, root, **overrides):
    body = {"sku_id": "sku_tea", "quantity": 1}
    body.update(overrides)
    res = client.post("/api/v1/connectors/commerce/orders", headers=root, json=body)
    assert res.status_code == 200, res.text
    return res.json()


def confirm_order(client, root, order, receipt=None):
    order_id = order["order"]["order_id"] if "order" in order else order["order_id"]
    return client.post(
        "/api/v1/connectors/commerce/orders/%s/confirm" % order_id,
        headers=root,
        json={"receipt": receipt if receipt is not None else order["approval"]["receipt"]},
    )


def settle_order_payment(client, root, order_id):
    made = client.post(
        "/api/v1/connectors/payment/checkout",
        headers=root,
        json={"amount_cents": 9900, "currency": "CNY", "credits": 10,
              "checkout_url": "https://pay.example.test/checkout/tea", "order_id": order_id},
    )
    assert made.status_code == 200, made.text
    session_id = made.json()["session"]["session_id"]
    event = {"id": "evt_ord_1", "type": "payment.succeeded",
             "data": {"session_id": session_id, "amount_cents": 9900, "currency": "CNY"}}
    raw = json.dumps(event, separators=(",", ":")).encode("utf-8")
    signature = sign_api(raw, PAYMENT_SECRET, int(time.time() * 1000))
    settled = client.post(
        "/api/v1/connectors/payment/webhook",
        content=raw,
        headers={"X-Popopx-Signature": signature, "Content-Type": "application/json"},
    )
    assert settled.status_code == 200, settled.text
    assert settled.json()["order_synced"] is True
    return settled.json()


def shopify_headers(raw, *, topic, delivery):
    digest = hmac.new(COMMERCE_SECRET.encode("utf-8"), raw, hashlib.sha256).digest()
    return {
        "X-Shopify-Hmac-Sha256": base64.b64encode(digest).decode("ascii"),
        "X-Shopify-Topic": topic,
        "X-Shopify-Webhook-Id": delivery,
        "Content-Type": "application/json",
    }


def order_status(client, root, order_id):
    rows = client.get("/api/v1/connectors/commerce/orders", headers=root).json()["orders"]
    return next(row["status"] for row in rows if row["order_id"] == order_id)


def test_the_order_walks_from_receipt_to_fulfilled_to_refunded(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    assert put_sku(client, root).status_code == 200
    made = new_order(client, root)
    order = made["order"]
    assert order["status"] == "pending_payment" and order["approval_state"] == "pending"
    assert made["approval"]["receipt"].startswith("pxaa1.")
    assert made["sku_card"]["title"] == "龙井礼盒"

    refused = confirm_order(client, root, made, receipt="pxaa1.forged")
    assert refused.status_code == 403 and refused.json()["error"] == "approval_refused"
    confirmed = confirm_order(client, root, made)
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["order"]["approval_state"] == "confirmed"
    assert confirmed.json()["order"]["status"] == "pending_payment"

    settle_order_payment(client, root, order["order_id"])
    assert order_status(client, root, order["order_id"]) == "paid"

    fulfilled = client.post(
        "/api/v1/connectors/commerce/orders/%s/fulfill" % order["order_id"], headers=root
    )
    assert fulfilled.status_code == 200, fulfilled.text
    assert fulfilled.json()["order"]["status"] == "fulfilled"
    refunded = client.post(
        "/api/v1/connectors/commerce/orders/%s/refund" % order["order_id"], headers=root
    )
    assert refunded.status_code == 200, refunded.text
    assert refunded.json()["order"]["status"] == "refunded"


def test_a_shopify_delivery_moves_an_order_once_and_a_replay_does_nothing(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    assert put_sku(client, root).status_code == 200
    made = new_order(client, root, external_ref="#1001")
    order_id = made["order"]["order_id"]
    assert confirm_order(client, root, made).status_code == 200

    raw = json.dumps({"name": "#1001"}, separators=(",", ":")).encode("utf-8")
    paid = client.post(
        "/api/v1/connectors/commerce/webhook",
        content=raw,
        headers=shopify_headers(raw, topic="orders/paid", delivery="dlv_1"),
    )
    assert paid.status_code == 200, paid.text
    assert paid.json()["applied"] is True and paid.json()["provider"] == "shopify"
    assert order_status(client, root, order_id) == "paid"

    replay = client.post(
        "/api/v1/connectors/commerce/webhook",
        content=raw,
        headers=shopify_headers(raw, topic="orders/paid", delivery="dlv_1"),
    )
    assert replay.status_code == 200
    assert replay.json()["applied"] is False and replay.json()["outcome"] == "duplicate"
    assert order_status(client, root, order_id) == "paid"

    fulfilled_raw = json.dumps({"name": "#1001"}, separators=(",", ":")).encode("utf-8")
    fulfilled = client.post(
        "/api/v1/connectors/commerce/webhook",
        content=fulfilled_raw,
        headers=shopify_headers(fulfilled_raw, topic="orders/fulfilled", delivery="dlv_2"),
    )
    assert fulfilled.status_code == 200, fulfilled.text
    assert fulfilled.json()["applied"] is True
    assert order_status(client, root, order_id) == "fulfilled"


def test_an_unsigned_provider_webhook_is_refused(gateway_client):
    client = gateway_client["client"]
    res = client.post("/api/v1/connectors/commerce/webhook", json={"status": "processing", "number": "#1"})
    assert res.status_code == 401 and res.json()["error"] == "signature_missing"


def test_customer_pii_in_the_order_body_is_not_echoed_or_stored(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    assert put_sku(client, root).status_code == 200
    made = new_order(client, root, customer_name=NAME_SENTINEL, customer_phone=PHONE_SENTINEL)
    assert NAME_SENTINEL not in json.dumps(made) and PHONE_SENTINEL not in json.dumps(made)
    gateway = gateway_client["gateway"]
    gateway.db.execute(
        "INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('commerce_control', ?, 1)",
        ('"%s"' % PII_CONTROL,),
    )
    gateway.db.connection().execute("PRAGMA wal_checkpoint(FULL)")
    path = gateway.db.path
    raw = b"".join(
        item.read_bytes() for item in (path, path.with_name(path.name + "-wal")) if item.exists()
    )
    assert PHONE_SENTINEL.encode() not in raw and NAME_SENTINEL.encode() not in raw
    assert PII_CONTROL.encode() in raw  # control: the scan really sees the file
