# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The two official presets, asserted against real SQLite and real crypto.

The zero-retention test follows ``test_data_lifecycle``: it checkpoints the WAL,
scans every database file for the argument, and writes a control string that
*must* be found. The router tests go one layer up and prove the same property
before the ``callbacks`` row exists — the argument is redacted during
``_record``, not after dispatch.

The channel tests decrypt the three welcome broadcasts with the epoch key and
tamper with one ciphertext to prove the signature/AEAD path is actually
exercised. A subscription test wraps the fake service in a ``__getattr__`` that
raises on every method except the two the preset is allowed to call, and hashes
the database before and after: zero subscriber storage means zero writes.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json

import pytest

from app.agent_bridge import InboundCallback, InboundMessage
from app.crypto_service import (
    EcoError,
    build_channel_public_uri,
    build_menu,
    b64_url,
    make_channel_identity,
    make_epoch_key,
    open_envelope,
)
from app.data_lifecycle.policy_engine import ZeroRetentionBroker
from app.database import Database
from app.main import InboundRouter
from presets import official_channel, utility_service

SENTINEL = "pytest-SENTINEL-3c7d91"


def database_bytes(tmp_path, name: str) -> bytes:
    return b"".join(
        path.read_bytes() for path in sorted(tmp_path.glob(name + "*")) if path.is_file()
    )


def checkpoint(db) -> None:
    db.connection().execute("PRAGMA wal_checkpoint(FULL)")


# ───────────────────────────── utility service ─────────────────────────────


def test_utility_menu_is_the_specified_3x5_two_level_shape():
    menu = build_menu(utility_service.MENU_ITEMS)
    tops = menu["items"]
    assert [item["title"] for item in tops] == ["隐私工具", "安全体检", "生态导航"]
    assert [len(item["sub"]) for item in tops] == [3, 2, 3]
    leaves = [sub for item in tops for sub in item["sub"]]
    assert [leaf["title"] for leaf in leaves] == list(utility_service.LEAF_TITLES)
    assert all(leaf["action"] == "callback" for leaf in leaves)
    assert all(str(leaf["payload"]).startswith("preset:utility:") for leaf in leaves)
    assert all(not (leaf["sub"]) for leaf in leaves)


def test_utility_scrub_strips_tracking_parameters_and_keeps_the_rest():
    url = (
        "https://shop.example.com/p/42?utm_source=news&utm_medium=email&id=7"
        "&fbclid=abc&q=%E4%B8%AD%E6%96%87&utm_campaign=x#reviews"
    )
    result = utility_service.strip_tracking_parameters(url)
    assert result.ok
    assert set(result.removed) == {"utm_source", "utm_medium", "fbclid", "utm_campaign"}
    assert result.cleaned == "https://shop.example.com/p/42?id=7&q=%E4%B8%AD%E6%96%87#reviews"
    assert "utm_" not in result.cleaned and "fbclid" not in result.cleaned
    assert utility_service.strip_tracking_parameters("javascript:alert(1)").error == "not_http"
    assert (
        utility_service.strip_tracking_parameters("https://example.com/p?utm_source=x&fbclid=y").cleaned
        == "https://example.com/p"
    )


def test_utility_click_renders_a_receipt_and_all_three_card_styles():
    url = "https://example.com/a?utm_source=" + SENTINEL + "&id=1"
    call = utility_service.parse_callback("preset:utility:scrub:" + url)
    assert call == utility_service.ToolCall("scrub", url)
    reply = utility_service.render_tool(call.tool_id, call.argument, {"node_connected": True})
    assert reply.style == "receipt"
    assert reply.frame.startswith("::POPOPX_ECO::") and '"t":"sc"' in reply.frame
    assert "https://example.com/a?id=1" in reply.frame
    assert SENTINEL not in reply.frame

    styles = {
        utility_service.render_tool("qrcard", "").style,
        utility_service.render_tool("relay", "").style,
        reply.style,
    }
    assert styles == {"standard", "receipt", "security"}
    # A plaintext that shares no substring with the `::POPOPX_ECO::` marker,
    # or the "not echoed" assertion would pass for the wrong reason.
    plaintext = "echo-check-91c2"
    digest = utility_service.render_tool("checksum", plaintext)
    assert digest.style == "receipt"
    assert hashlib.sha256(plaintext.encode()).hexdigest() in digest.frame
    assert plaintext not in digest.frame  # the digest replaces the text, it is not echoed beside it


def test_utility_click_is_zero_retention_across_every_database_file(tmp_path):
    db = Database(tmp_path / "preset.db")
    broker = ZeroRetentionBroker()
    try:
        url = "https://example.com/p?utm_source=%s&id=7" % SENTINEL
        outcome = utility_service.run_click(
            db,
            broker,
            tool_id="scrub",
            argument=url,
            context={"node_connected": True},
            card_id="utility-pytest-1",
            contact_id=42,
            principal="pytest",
        )
        assert outcome["reply"].style == "receipt"
        assert outcome["receipt"]["persisted"] is False
        assert broker.active_tasks() == 0
        assert db.scalar("SELECT COUNT(*) FROM data_lifecycle_tasks") == 0
        assert db.scalar("SELECT COUNT(*) FROM data_lifecycle_ephemeral") == 0
        assert db.scalar("SELECT COUNT(*) FROM cards") == 0
        assert db.scalar("SELECT COUNT(*) FROM outbox") == 0
        audit = [dict(row) for row in db.query("SELECT * FROM data_lifecycle_audit")]
        assert len(audit) == 1
        assert audit[0]["action"] == "admit" and audit[0]["mode"] == "zero_retention"
        assert SENTINEL not in str(audit[0])

        control = "persisted-CONTROL-91ab70"
        db.execute(
            "INSERT INTO data_lifecycle_audit"
            " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
            " VALUES ('control', ?, 'control', 'ephemeral', 'admit', 200, 1)",
            (control,),
        )
        checkpoint(db)
        raw = database_bytes(tmp_path, "preset.db")
        assert control.encode() in raw, "the scan cannot see a row that was meant to persist"
        assert SENTINEL.encode() not in raw
    finally:
        db.close()


class _RouterEco:
    service_id = "popopx.pytest"

    def __init__(self) -> None:
        self.sent = []

    def bridge_connected(self) -> bool:
        return True

    def menu_reply_for(self, text):
        return None

    def channel_state(self, channel_id):
        return None

    async def deliver_ephemeral(self, contact_id, text):
        self.sent.append((contact_id, text))
        return True


def _router(tmp_path, broker):
    db = Database(tmp_path / "router.db")
    # `callbacks.contact_id` is a foreign key; a row for a contact the node
    # never introduced is rejected as an IntegrityError, which the router
    # (deliberately) reads as a replay and drops. Seed the two contacts the
    # tests speak as, exactly as a real first `msgReceived` would.
    for contact in (42, 43):
        db.execute(
            "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms) VALUES (?, 1, 1)",
            (contact,),
        )
    eco = _RouterEco()
    router = InboundRouter(object(), db, object(), eco, {}, broker=broker)
    return db, eco, router


def test_menu_callback_click_is_redacted_before_the_callback_row_and_never_stored(tmp_path):
    db, eco, router = _router(tmp_path, ZeroRetentionBroker())
    payload = "preset:utility:scrub:https://e.com/a?utm_source=%s&id=1" % SENTINEL
    message = InboundMessage(
        contact_id=42,
        display_name="",
        item_id=7,
        text="::CB::" + payload,
        callback=InboundCallback(kind="card_callback", raw="::CB::" + payload, payload=payload),
        direction="rcv",
    )
    try:
        asyncio.run(router.on_message(message))
        assert len(eco.sent) == 1 and eco.sent[0][0] == 42
        assert '"v":"receipt"' in eco.sent[0][1]
        row = dict(db.query_one("SELECT * FROM callbacks"))
        assert row["status"] == "handled"
        assert row["handler"] == "preset:utility_service:callback"
        assert row["payload"] == "preset:utility:scrub"
        assert row["raw"] == "preset:utility:redacted"
        assert SENTINEL not in str(row)
        assert db.scalar("SELECT COUNT(*) FROM cards") == 0
        assert db.scalar("SELECT COUNT(*) FROM outbox") == 0
        assert db.scalar("SELECT COUNT(*) FROM data_lifecycle_tasks") == 0
        checkpoint(db)
        assert SENTINEL.encode() not in database_bytes(tmp_path, "router.db")
    finally:
        db.close()


def test_typed_scrub_command_is_redacted_and_answered(tmp_path):
    db, eco, router = _router(tmp_path, ZeroRetentionBroker())
    text = "净化 https://e.com/a?utm_source=%s&id=9" % SENTINEL
    message = InboundMessage(
        contact_id=43,
        display_name="",
        item_id=8,
        text=text,
        callback=InboundCallback(kind="text", raw=text, payload=text),
        direction="rcv",
    )
    try:
        asyncio.run(router.on_message(message))
        assert len(eco.sent) == 1
        assert "https://e.com/a?id=9" in eco.sent[0][1]
        row = dict(db.query_one("SELECT * FROM callbacks"))
        assert row["status"] == "handled"
        assert row["payload"] == "preset:utility:scrub"
        assert row["raw"] == "preset:utility:redacted"
        checkpoint(db)
        assert SENTINEL.encode() not in database_bytes(tmp_path, "router.db")
    finally:
        db.close()


# ───────────────────────────── official channel ─────────────────────────────


def test_official_channel_ships_three_fixed_broadcasts():
    assert len(official_channel.BROADCASTS) == 3
    assert len(set(official_channel.BROADCAST_IDS)) == 3
    assert [item.published_at_ms for item in official_channel.BROADCASTS] == list(
        official_channel.WELCOME_PUBLISHED_AT_MS
    )
    for item in official_channel.BROADCASTS:
        canonical = official_channel.canonical_broadcast(item)
        assert b"\n" not in canonical
        assert official_channel.parse_broadcast(canonical) == item


def _material(epoch_key=None, epoch_one_key=None, epoch=1):
    identity_private, identity_public = make_channel_identity()
    epoch_one_key = epoch_one_key or make_epoch_key()
    epoch_key = epoch_key or make_epoch_key()
    uri = build_channel_public_uri(
        "smp1.example.com", official_channel.CHANNEL_ID, b64_url(epoch_one_key), b64_url(identity_public)
    )
    return {
        "channel_id": official_channel.CHANNEL_ID,
        "current_epoch": epoch,
        "epoch_key": epoch_key,
        "epoch_one_key": epoch_one_key,
        "identity_private": identity_private,
        "identity_public": identity_public,
        "public_uri": uri,
    }


def test_official_subscription_decrypts_all_three_broadcasts():
    pytest.importorskip("cryptography")
    material = _material()
    package = official_channel.build_subscription(material)
    assert len(package.messages) == 4
    assert package.public_uri == material["public_uri"]
    card_frame = package.messages[0].rstrip().split("\n")[-1]
    assert card_frame.startswith("::POPOPX_ECO::")
    envelope_payload = json.loads(card_frame[len("::POPOPX_ECO::"):])
    assert any(
        action.get("action") == "open_channel"
        for action in envelope_payload["card"].get("actions") or []
    )

    opened = [
        official_channel.open_broadcast(
            official_channel.CHANNEL_ID,
            json.loads(text),
            material["epoch_key"],
            material["identity_public"],
        )
        for text in package.messages[1:]
    ]
    assert opened == list(official_channel.BROADCASTS)

    tampered = dict(json.loads(package.messages[1]))
    raw = bytearray(base64.b64decode(tampered["ciphertext"]))
    raw[0] ^= 0x01
    tampered["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
    with pytest.raises(EcoError):
        official_channel.open_broadcast(
            official_channel.CHANNEL_ID, tampered, material["epoch_key"], material["identity_public"]
        )
    with pytest.raises(EcoError):
        open_envelope(
            "another-channel",
            json.loads(package.messages[1]),
            material["epoch_key"],
            material["identity_public"],
        )


def test_official_rotation_package_hands_over_epoch_two_from_epoch_one():
    pytest.importorskip("cryptography")
    epoch_one_key = make_epoch_key()
    epoch_two_key = make_epoch_key()
    material = _material(epoch_key=epoch_two_key, epoch_one_key=epoch_one_key, epoch=2)
    package = official_channel.build_subscription(material)
    assert len(package.messages) == 5
    frame = json.loads(package.messages[1][len("::POPOPX_ECO::"):])
    assert frame["t"] == "ku"
    assert frame["update"]["se"] == 1
    assert frame["update"]["env"]["epoch"] == 2
    plaintext = open_envelope(
        official_channel.CHANNEL_ID,
        frame["update"]["env"],
        epoch_one_key,
        material["identity_public"],
        expected_epoch=2,
    )
    assert json.loads(plaintext)["keyBase64URL"] == b64_url(epoch_two_key)
    opened = [
        official_channel.open_broadcast(
            official_channel.CHANNEL_ID,
            json.loads(text),
            epoch_two_key,
            material["identity_public"],
        )
        for text in package.messages[2:]
    ]
    assert opened == list(official_channel.BROADCASTS)


class _MinimalEco:
    """Only the two methods ``subscribe`` is allowed to call; all else explodes."""

    def __init__(self, material, db):
        self.material = material
        self.db = db
        self.sent = []

    def channel_material(self, channel_id):
        return self.material

    async def deliver_ephemeral(self, contact_id, text):
        self.sent.append((int(contact_id), text))
        return True

    def __getattr__(self, name):
        raise AssertionError("subscribe touched eco.%s; it must not" % name)


def test_official_subscribe_writes_no_subscriber_or_message_rows(tmp_path):
    pytest.importorskip("cryptography")
    material = _material()
    db = Database(tmp_path / "channel.db")
    try:
        checkpoint(db)
        before = hashlib.sha256(database_bytes(tmp_path, "channel.db")).hexdigest()
        eco = _MinimalEco(material, db)
        result = asyncio.run(official_channel.subscribe(eco, 4242))
        checkpoint(db)
        after = hashlib.sha256(database_bytes(tmp_path, "channel.db")).hexdigest()
        assert result["ok"] is True and result["delivered"] == 4
        assert result["subscriber_recorded"] is False
        assert [contact for contact, _ in eco.sent] == [4242] * 4
        assert before == after, "subscribe wrote to the database"
        assert db.scalar("SELECT COUNT(*) FROM channel_members") == 0
        assert db.scalar("SELECT COUNT(*) FROM contacts") == 0
        assert db.scalar("SELECT COUNT(*) FROM callbacks") == 0
        raw = database_bytes(tmp_path, "channel.db")
        assert b"4242" not in raw
    finally:
        db.close()


def test_official_subscribe_reports_inactive_channel_and_missing_relay():
    pytest.importorskip("cryptography")
    inactive = _MinimalEco(None, None)
    result = asyncio.run(official_channel.subscribe(inactive, 42))
    assert result["ok"] is False and result["error"] == "channel_not_active"
    assert inactive.sent == []

    no_relay = _MinimalEco(dict(_material(), public_uri=""), None)
    result = asyncio.run(official_channel.subscribe(no_relay, 42))
    assert result["ok"] is False and result["error"] == "channel_relay_missing"
    assert no_relay.sent == []


def test_official_rotation_delegates_with_member_notification_off():
    pytest.importorskip("cryptography")

    class _RotatingEco:
        def __init__(self):
            self.calls = []

        async def rotate_channel_key(self, channel_id, **kwargs):
            self.calls.append((channel_id, kwargs))
            return {"ok": True, "channel_id": channel_id, "epoch": 2}

    eco = _RotatingEco()
    result = asyncio.run(official_channel.rotate(eco))
    assert result["notified_members"] == 0
    assert result["subscriber_records"] == "none"
    channel_id, kwargs = eco.calls[0]
    assert channel_id == official_channel.CHANNEL_ID
    assert kwargs["notify_members"] is False


def test_preset_activation_uses_the_existing_service_apis():
    class _MenuEco:
        def __init__(self):
            self.items = None

        def store_menu(self, items):
            self.items = list(items)
            return {"menu": {"items": list(items), "rev": 1}}

    menu_eco = _MenuEco()
    result = utility_service.activate(menu_eco)
    assert result["ok"] is True and result["revision"] == 1
    assert [item["title"] for item in menu_eco.items] == ["隐私工具", "安全体检", "生态导航"]

    class _ChannelEco:
        def __init__(self):
            self.state = None
            self.created = []
            self.rels = []

        def channel_state(self, channel_id):
            return self.state

        def create_channel(self, channel_id, title, *, relay=""):
            self.created.append((channel_id, title, relay))
            self.state = {"channel_id": channel_id, "title": title, "relay": relay, "current_epoch": 1}
            return self.state

        def set_channel_relay(self, channel_id, relay):
            self.rels.append((channel_id, relay))
            self.state["relay"] = relay
            return self.state

        def channel_public_uri(self, channel_id):
            return "popopx://channel/%s/%s#key=%s&pub=%s" % (
                self.state["relay"],
                channel_id,
                b64_url(b"\x01" * 32),
                b64_url(b"\x02" * 32),
            )

    channel_eco = _ChannelEco()
    result = official_channel.activate(channel_eco, relay="smp1.example.com")
    assert result["created"] is True and result["relay"] == "smp1.example.com"
    assert channel_eco.created[0][0] == official_channel.CHANNEL_ID
    assert result["subscriber_records"] == "none"
    again = official_channel.activate(channel_eco, relay="smp2.example.com")
    assert again["created"] is False
    assert channel_eco.rels == [(official_channel.CHANNEL_ID, "smp2.example.com")]
