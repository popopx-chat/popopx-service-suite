# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The booking concierge preset, asserted against real SQLite and real HMACs.

The flow test walks the whole loop the brief promises — availability query, a
slot card whose button carries a signed offer token, the pick that returns a
signed receipt card, and the verify that turns that receipt into a voucher
check. The tokens are then searched for in every database file, with a control
row that must be found, because "the receipt exists only on the card" is the
zero-retention promise this preset is built on.

The webhook test plays the merchant: it verifies the gateway's request
signature and signs its own answer, then repeats the exchange with a wrong
signature to prove the adapter refuses an unsigned answer instead of parsing it.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import json

import pytest

from app.agent_bridge import InboundCallback, InboundMessage
from app.data_lifecycle.policy_engine import ZeroRetentionBroker
from app.database import Database
from app.main import InboundRouter
from presets.booking_concierge import (
    CALLBACK_PREFIX,
    MENU_ITEMS,
    SLOT_TTL_MS,
    match_text,
    parse_callback,
    render_tool,
    run_click,
    verify_token,
)
from presets.booking_concierge import adapter as booking_adapter

# Monday 2026-11-30 08:00 in the preset's +08:00 booking timezone.
MONDAY = int(datetime.datetime(2026, 11, 30, 8, 0, tzinfo=booking_adapter.CST).timestamp() * 1000)
SENTINEL = "booking-pytest-SENTINEL-77b3"
CONTROL = "booking-pytest-CONTROL-f0d2"


@pytest.fixture()
def db(tmp_path):
    database = Database(tmp_path / "booking.db")
    try:
        yield database
    finally:
        database.close()


def checkpoint(database) -> None:
    database.connection().execute("PRAGMA wal_checkpoint(FULL)")


def database_bytes(tmp_path) -> bytes:
    return b"".join(
        path.read_bytes() for path in sorted(tmp_path.glob("booking.db*")) if path.is_file()
    )


def test_the_booking_menu_is_two_levels_and_every_leaf_names_a_tool():
    tops = list(MENU_ITEMS)
    assert [item["title"] for item in tops] == ["会议室预约", "行程编排", "演示说明"]
    assert [len(item["sub_items"]) for item in tops] == [3, 3, 2]
    leaves = [leaf for item in tops for leaf in item["sub_items"]]
    assert all(not leaf.get("sub_items") and leaf["kind"] == "click" for leaf in leaves)
    assert all(parse_callback(leaf["action"]["payload"]) is not None for leaf in leaves)
    assert match_text("查询会议室空闲时段").tool_id == "slots"
    assert match_text("预约 明天").argument == "明天"
    assert match_text("我明天想预约一个会议室聊聊") is None


def test_availability_query_to_signed_receipt_to_voucher_verification(db, tmp_path):
    slots_reply = render_tool(db, "slots", "明天", card_id="slots-pytest", now_ms_value=MONDAY)
    assert slots_reply.style == "standard"
    actions = list(slots_reply.card["actions"])
    assert len(actions) == 4
    first_payload = str(actions[0]["payload"])
    assert first_payload.startswith(CALLBACK_PREFIX + "pick:pxbk1.")
    offer_token = first_payload[len(CALLBACK_PREFIX) + len("pick:"):]
    offer = verify_token(db, offer_token, expected_kind="s", now_ms_value=MONDAY)
    assert offer["room"] and offer["end"] - offer["start"] == 3_600_000

    receipt_reply = render_tool(db, "pick", offer_token, card_id="pick-pytest", now_ms_value=MONDAY + 1_000)
    assert receipt_reply.style == "receipt"
    fields = {entry["k"]: entry["v"] for entry in receipt_reply.card["fields"]}
    assert fields["会议室"] == offer["room"]
    assert fields["状态"] == "已确认"
    assert fields["商家确认编号"].startswith("demo-")

    verify_payload = str(receipt_reply.card["actions"][0]["payload"])
    assert verify_payload.startswith(CALLBACK_PREFIX + "verify:pxbk1.")
    receipt = verify_payload[len(CALLBACK_PREFIX) + len("verify:"):]
    claim = verify_token(db, receipt, expected_kind="r", now_ms_value=MONDAY + 2_000)
    assert claim["sid"] == offer["sid"] and claim["mer"] == fields["商家确认编号"]

    voucher = render_tool(db, "verify", receipt, card_id="verify-pytest", now_ms_value=MONDAY + 2_000)
    assert voucher.style == "security"
    voucher_fields = {entry["k"]: entry["v"] for entry in voucher.card["fields"]}
    assert voucher_fields["状态"] == "有效"
    assert voucher_fields["回执指纹"] == fields["回执指纹"]

    # Neither token may exist anywhere on disk; the control proves the scan works.
    checkpoint(db)
    assert offer_token.encode() not in database_bytes(tmp_path)
    assert receipt.encode() not in database_bytes(tmp_path)
    db.execute(
        "INSERT INTO data_lifecycle_audit"
        " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
        " VALUES (?, '', 'control', 'ephemeral', 'admit', 200, 1)",
        (CONTROL,),
    )
    checkpoint(db)
    raw = database_bytes(tmp_path)
    assert CONTROL.encode() in raw
    assert offer_token.encode() not in raw and SENTINEL.encode() not in raw


def test_offer_tokens_refuse_tampering_wrong_kind_and_expiry(db):
    slots_reply = render_tool(db, "slots", "明天", card_id="slots-tokens", now_ms_value=MONDAY)
    token = str(slots_reply.card["actions"][0]["payload"])[len(CALLBACK_PREFIX) + len("pick:"):]

    def refusal(code, call):
        with pytest.raises(ValueError) as refused:
            call()
        assert str(refused.value) == code

    # Flip the MAC's first character: deterministic corruption, unlike a fixed
    # suffix that can equal the minted tail and make the tamper a no-op.
    prefix, body, mac = token.split(".")
    tampered = prefix + "." + body + "." + ("A" if mac[0] != "A" else "B") + mac[1:]
    refusal("token_bad_signature",
            lambda: verify_token(db, tampered, expected_kind="s", now_ms_value=MONDAY))
    refusal("token_wrong_kind",
            lambda: verify_token(db, token, expected_kind="r", now_ms_value=MONDAY))
    refusal("token_expired",
            lambda: verify_token(db, token, expected_kind="s", now_ms_value=MONDAY + SLOT_TTL_MS + 1))
    refusal("token_malformed",
            lambda: verify_token(db, "pxbk1.only-one-part", expected_kind="s", now_ms_value=MONDAY))

    expired_card = render_tool(
        db, "pick", token, card_id="pick-expired", now_ms_value=MONDAY + SLOT_TTL_MS + 1
    )
    assert expired_card.style == "security"
    assert any(entry["v"] == "token_expired" for entry in expired_card.card["fields"])


def test_a_booking_click_keeps_no_payload_card_outbox_or_token_anywhere(db, tmp_path):
    broker = ZeroRetentionBroker()
    outcome = run_click(
        db, broker,
        tool_id="slots",
        argument="明天 " + SENTINEL,
        context={},
        card_id="booking-click",
        contact_id=42,
        now_ms_value=MONDAY,
    )
    assert outcome["persisted"] is False and outcome["receipt"]["persisted"] is False
    assert outcome["reply"].card
    assert broker.active_tasks() == 0
    assert db.scalar("SELECT COUNT(*) FROM cards") == 0
    assert db.scalar("SELECT COUNT(*) FROM outbox") == 0

    audit_rows = db.query("SELECT * FROM data_lifecycle_audit ORDER BY id")
    assert len(audit_rows) == 1
    assert audit_rows[0]["tool"] == "preset.booking_concierge:slots"
    assert SENTINEL not in str(dict(audit_rows[0]))

    checkpoint(db)
    raw = database_bytes(tmp_path)
    assert SENTINEL.encode() not in raw
    assert b"pxbk1." not in raw
    db.execute(
        "INSERT INTO data_lifecycle_audit"
        " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
        " VALUES (?, '', 'control', 'ephemeral', 'admit', 200, 1)",
        (CONTROL,),
    )
    checkpoint(db)
    assert CONTROL.encode() in database_bytes(tmp_path)


def test_the_webhook_adapter_signs_requests_and_refuses_an_unsigned_answer():
    secret = "merchant-pytest-secret-0123456789"
    requests = []

    def good_transport(url, **kwargs):
        body = kwargs.get("body") or b""
        headers = dict(kwargs.get("headers") or {})
        expected = hmac.new(secret.encode(), str(headers["X-Popopx-Timestamp"]).encode() + b"." + body,
                            hashlib.sha256).hexdigest()
        assert headers.get("X-Popopx-Signature") == expected
        assert b"contact" not in body and b"queue" not in body and b"uid" not in body
        requests.append({"url": url, "body": body})
        if url.endswith("/availability"):
            payload = json.dumps({"ok": True, "slots": [
                {"slot_id": "w1", "room": "外联厅", "start_ms": MONDAY + 90_000_000,
                 "end_ms": MONDAY + 93_600_000},
            ]}, sort_keys=True, separators=(",", ":")).encode()
        else:
            payload = json.dumps({"ok": True, "merchant_ref": "m-4242"},
                                 sort_keys=True, separators=(",", ":")).encode()
        signature = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        return type("Resp", (), {"status": 200, "headers": {"X-Popopx-Signature": signature}, "body": payload})()

    webhook = booking_adapter.WebhookBookingAdapter(
        "https://merchant.example.test/bk", secret, transport=good_transport
    )
    slots = booking_adapter.availability(webhook, day="2026-12-01", kind="room", now_ms_value=MONDAY)
    assert len(slots) == 1 and slots[0].slot_id == "w1" and slots[0].room == "外联厅"
    confirmation = booking_adapter.confirm(webhook, slots[0], now_ms_value=MONDAY)
    assert confirmation.merchant_ref == "m-4242"
    assert len(requests) == 2

    def unsigned_transport(url, **kwargs):
        payload = b'{"ok":true,"slots":[]}'
        return type("Resp", (), {"status": 200, "headers": {"X-Popopx-Signature": "00"}, "body": payload})()

    unsigned = booking_adapter.WebhookBookingAdapter(
        "https://merchant.example.test/bk", secret, transport=unsigned_transport
    )
    with pytest.raises(booking_adapter.AdapterError) as refused:
        booking_adapter.availability(unsigned, day="2026-12-01", kind="room", now_ms_value=MONDAY)
    assert refused.value.code == "adapter_signature_invalid"

    with pytest.raises(booking_adapter.AdapterError) as secretless:
        booking_adapter.WebhookBookingAdapter("https://merchant.example.test/bk", "")
    assert secretless.value.code == "adapter_config_invalid"


class _RouterEco:
    service_id = "popopx.pytest"

    def __init__(self):
        self.sent = []

    def bridge_connected(self):
        return True

    def menu_reply_for(self, text):
        return None

    def channel_state(self, channel_id):
        return None

    async def deliver_ephemeral(self, contact_id, text):
        self.sent.append((contact_id, text))
        return True


class _Config:
    booking_webhook_url = ""
    booking_webhook_secret = ""


def _router_with_booking(tmp_path):
    db = Database(tmp_path / "router.db")
    db.execute(
        "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms) VALUES (?, 1, 1)",
        (42,),
    )
    eco = _RouterEco()
    router = InboundRouter(_Config(), db, object(), eco, {}, broker=ZeroRetentionBroker())
    return db, eco, router


def test_the_router_redacts_a_booking_callback_and_its_text_before_the_row(tmp_path):
    db, eco, router = _router_with_booking(tmp_path)
    payload = CALLBACK_PREFIX + "pick:pxbk1.%s.signature" % SENTINEL
    message = InboundMessage(
        contact_id=42,
        display_name="",
        item_id=11,
        text="::CB::" + payload,
        callback=InboundCallback(kind="card_callback", raw="::CB::" + payload, payload=payload),
        direction="rcv",
    )
    try:
        asyncio.run(router.on_message(message))
        assert len(eco.sent) == 1 and eco.sent[0][0] == 42
        row = dict(db.query_one("SELECT * FROM callbacks"))
        assert row["status"] == "handled"
        assert row["handler"] == "preset:booking_concierge:callback"
        assert row["payload"] == CALLBACK_PREFIX + "pick"
        assert row["raw"] == "preset:booking:redacted"
        assert SENTINEL not in str(row)
        assert db.scalar("SELECT COUNT(*) FROM cards") == 0
        assert db.scalar("SELECT COUNT(*) FROM outbox") == 0
        checkpoint(db)
        assert SENTINEL.encode() not in database_bytes(tmp_path)
    finally:
        db.close()
