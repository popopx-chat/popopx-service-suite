# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The payment connector over real HTTP: signature, replay, idempotent grant, refund.

The suite drives the routes the way a provider and an operator do — no adapter
is constructed directly — so a missing `admin_required`, a public route that
forgot its key, or an exception handler that turns a refusal into a 500 fails
here. The zero-storage half is a byte scan of every SQLite file against a card
number the caller sent, with a control string written alongside it so a scan
that cannot see bytes fails instead of passing.
"""

from __future__ import annotations

import json
import time

from connectors import sign_api

PAYMENT_SECRET = "pytest-payment-secret-0123456789ab"
CARD_SENTINEL = "4111111111111111"
PII_CONTROL = "payment-CONTROL-must-be-found-a13f"


def signed(payload, secret=PAYMENT_SECRET, *, seconds_ago=0):
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    timestamp = int(time.time() * 1000) - int(seconds_ago * 1000)
    return raw, sign_api(raw, secret, timestamp)


def settle_event(session_id, amount, *, event_id="evt_pay_1"):
    return {
        "id": event_id,
        "type": "checkout.session.completed",
        "data": {"session_id": session_id, "amount_cents": amount, "currency": "CNY"},
    }


def post_webhook(client, raw, signature, header="Stripe-Signature"):
    return client.post(
        "/api/v1/connectors/payment/webhook",
        content=raw,
        headers={header: signature, "Content-Type": "application/json"},
    )


def checkout(client, root, **overrides):
    body = {
        "amount_cents": 9900,
        "currency": "CNY",
        "credits": 120,
        "checkout_url": "https://pay.example.test/checkout/abc",
    }
    body.update(overrides)
    return client.post("/api/v1/connectors/payment/checkout", headers=root, json=body)


def settle(client, session_id, amount=9900, *, event_id="evt_pay_1", secret=PAYMENT_SECRET):
    raw, signature = signed(settle_event(session_id, amount, event_id=event_id), secret)
    return post_webhook(client, raw, signature)


def balance(client, root):
    return client.get("/api/v1/billing/account", headers=root).json()["account"]["balance"]


def checkpoint(gateway):
    gateway.db.connection().execute("PRAGMA wal_checkpoint(FULL)")


def database_bytes(gateway):
    checkpoint(gateway)
    path = gateway.db.path
    return b"".join(
        suffix.read_bytes() for suffix in (path, path.with_name(path.name + "-wal"))
        if suffix.exists()
    )


def test_the_checkout_route_is_admin_only_and_the_card_names_the_store(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    assert client.post("/api/v1/connectors/payment/checkout", json={"amount_cents": 100}).status_code == 401
    made = checkout(client, root)
    assert made.status_code == 200, made.text
    payload = made.json()
    assert payload["session"]["status"] == "pending"
    assert payload["session"]["credits"] == 120
    card = payload["card"]
    assert card["title"] == "支付确认"
    assert "银行卡号" in card["body"]
    assert card["actions"][0]["url"] == "https://pay.example.test/checkout/abc"
    assert "card_number" not in json.dumps(payload)


def test_a_card_number_sent_to_checkout_is_neither_echoed_nor_stored(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    made = checkout(client, root, card_number=CARD_SENTINEL, customer_name="张三")
    assert made.status_code == 200, made.text
    body = made.text
    assert CARD_SENTINEL not in body and "张三" not in body
    gateway = gateway_client["gateway"]
    gateway.db.execute(
        "INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('payment_control', ?, 1)",
        ('"%s"' % PII_CONTROL,),
    )
    raw = database_bytes(gateway)
    assert CARD_SENTINEL.encode() not in raw
    assert PII_CONTROL.encode() in raw  # control: the scan really sees the file


def test_a_signed_settlement_grants_popx_cp_exactly_once(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    session_id = checkout(client, root).json()["session"]["session_id"]
    first = settle(client, session_id)
    assert first.status_code == 200, first.text
    assert first.json()["credits_granted"] == 120
    assert first.json()["duplicate"] is False
    assert balance(client, root) == 120

    again = settle(client, session_id)
    assert again.status_code == 200, again.text
    assert again.json()["duplicate"] is True
    assert again.json()["credits_granted"] == 0
    assert balance(client, root) == 120


def test_a_forged_stale_or_missing_signature_is_refused_without_granting(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    session_id = checkout(client, root).json()["session"]["session_id"]
    raw, signature = signed(settle_event(session_id, 9900))

    forged = post_webhook(client, raw.replace(b"9900", b"1"), signature)
    assert forged.status_code == 401 and forged.json()["error"] == "signature_invalid"
    stale_raw, stale_signature = signed(settle_event(session_id, 9900), seconds_ago=600)
    stale = post_webhook(client, stale_raw, stale_signature)
    assert stale.status_code == 401 and stale.json()["error"] == "signature_stale"
    missing = client.post(
        "/api/v1/connectors/payment/webhook",
        content=raw,
        headers={"Content-Type": "application/json"},
    )
    assert missing.status_code == 401 and missing.json()["error"] == "signature_missing"
    assert balance(client, root) == 0


def test_the_admin_refund_needs_both_the_root_token_and_the_refund_signature(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    session_id = checkout(client, root, credits=50).json()["session"]["session_id"]
    assert settle(client, session_id).json()["credits_granted"] == 50
    assert balance(client, root) == 50

    refund = {"session_id": session_id, "amount_cents": 9900,
              "reason": "damaged", "request_id": "rf-1"}
    raw, signature = signed(refund)
    unsigned_admin = client.post(
        "/api/v1/admin/connectors/payment/refund",
        content=raw,
        headers={"X-Popopx-Signature": signature, "Content-Type": "application/json"},
    )
    assert unsigned_admin.status_code == 401
    signed_without_token = client.post(
        "/api/v1/admin/connectors/payment/refund",
        content=raw,
        headers={"X-Admin-Token": "not-the-root-token", "X-Popopx-Signature": signature},
    )
    assert signed_without_token.status_code == 401

    ok = client.post(
        "/api/v1/admin/connectors/payment/refund",
        content=raw,
        headers={**root, "X-Popopx-Signature": signature, "Content-Type": "application/json"},
    )
    assert ok.status_code == 200, ok.text
    receipt = ok.json()
    assert receipt["refund"]["status"] == "settled"
    assert receipt["refund"]["credits_revoked"] == 50
    assert receipt["receipt"]["title"] == "退款回执"
    assert balance(client, root) == 0

    replay = client.post(
        "/api/v1/admin/connectors/payment/refund",
        content=raw,
        headers={**root, "X-Popopx-Signature": signature, "Content-Type": "application/json"},
    )
    assert replay.status_code == 200 and replay.json()["duplicate"] is True
    assert balance(client, root) == 0
    listed = client.get("/api/v1/connectors/payment/refunds", headers=root).json()["refunds"]
    assert len(listed) == 1


def test_a_checkout_with_nothing_to_settle_is_refused(gateway_client):
    made = checkout(gateway_client["client"], gateway_client["root"], credits=0)
    assert made.status_code == 400
    assert made.json()["error"] == "settlement_required"
