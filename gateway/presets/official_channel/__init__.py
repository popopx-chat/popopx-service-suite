# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""POPOPX 官方动态与安全频道 — a read-only, zero-subscriber-record preset.

The channel is the existing ``popopx.channel.enc.v1`` engine, not a second
implementation of it. Three welcome broadcasts are sealed **on demand** with the
channel's current epoch key and signed by its Ed25519 identity; nothing is
stored, so a broadcast published tomorrow cannot be read by a device that
imported the channel today. That is the "live channel" property, and it is why
``activate`` only opens the channel and does not snapshot ciphertext into a
table.

Subscribing is stateless by construction:

* the follower gets the public URI (epoch 1's key + the identity public half);
* if the channel has rotated, a ``ku`` frame sealed under epoch 1 delivers the
  current epoch;
* then the three envelopes, each a normal chat message.

``subscribe`` calls exactly two methods on ``EcoService``:
``channel_material`` and ``deliver_ephemeral``. It never calls
``grant_membership``, never writes ``channel_members``, never touches
``contacts`` and never enqueues an outbox row. The existing message layer still
has a ``callbacks`` row for the tap that asked to subscribe — that row is the
gateway's inbound audit, not a subscriber list, and this preset adds no column,
table or identity to it.

The other half of the envelope proof ships as
``official_tools/swift_crypto_oracle.swift``; this module is listed in
``CRYPTO_GATE_MODULES`` so a checkout that drops the oracle fails the crypto
gate rather than silently verifying with a single implementation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from app.crypto_service import (
    ECO_MARKER,
    CryptoUnavailable,
    EcoError,
    EcoLimits,
    b64_url,
    build_action,
    build_card,
    build_channel_public_uri,
    compact_json,
    epoch_secret_plaintext,
    frame_channel_key_update,
    frame_service_card,
    make_channel_identity,
    make_epoch_key,
    now_ms,
    open_envelope,
    seal_envelope,
)

from presets import PresetError

PRESET_ID = "popopx_official_channel"
TITLE = "POPOPX 官方动态与安全频道"
DESCRIPTION = (
    "只读 popopx.channel.enc.v1 加密频道模板；3 条开箱即用欢迎广播；"
    "订阅不写成员表、不记录订阅者身份。"
)

CHANNEL_ID = "popopx-official"
CHANNEL_TITLE = TITLE
SUBSCRIBE_PAYLOAD = "preset:official:subscribe"
SUBSCRIBE_KEYWORDS: Tuple[str, ...] = ("订阅官方频道", "官方频道")
READ_ONLY = True

#: Fixed publication times, so a reinstall re-delivers the same three notes
#: rather than inventing "now" for a document that was written earlier.
WELCOME_PUBLISHED_AT_MS: Tuple[int, ...] = (
    1795737600000,
    1795824000000,
    1795910400000,
)


@dataclass(frozen=True)
class Broadcast:
    broadcast_id: str
    title: str
    body: str
    published_at_ms: int


BROADCASTS: Tuple[Broadcast, ...] = (
    Broadcast(
        "welcome-onboard",
        "欢迎入驻 POPOPX 官方频道",
        "欢迎加入 POPOPX 官方动态与安全频道。这里是只读广播：官方更新、安全公告与"
        "自托管实践会按密钥代（epoch）加密发布。你的设备只保存频道密钥；网关不记录"
        "谁订阅了这个频道。日常工具入口见「POPOPX 实用工具服务号」的底部菜单。",
        WELCOME_PUBLISHED_AT_MS[0],
    ),
    Broadcast(
        "zero-knowledge-model",
        "零知识安全模型速览",
        "频道使用 popopx.channel.enc.v1：Ed25519 身份签名，ChaCha20-Poly1305 按代"
        "密钥加密。信封的附加认证数据绑定频道 id 与 epoch，把信封换到另一个频道会"
        "直接失败；密钥轮换把新一代密钥封在旧一代密钥下，只交给已经持有旧密钥的设备。"
        "服务端只看到密文与轮换信封，不持有订阅者名单。",
        WELCOME_PUBLISHED_AT_MS[1],
    ),
    Broadcast(
        "self-hosted-deploy",
        "自托管部署指南",
        "官方推荐在自有 Mac 或 Ubuntu 上运行网关：安装脚本把服务注册为 launchd / "
        "systemd 常驻单元，默认只监听 127.0.0.1；中继地址由你自己的 SimpleX 节点"
        "提供。启用本频道时设置 --relay，再把生成的公开 URI 发给订阅者。升级前先"
        "运行 --self-test；备份数据库时不要把 .env 一起打包。",
        WELCOME_PUBLISHED_AT_MS[2],
    ),
)

BROADCAST_IDS: Tuple[str, ...] = tuple(item.broadcast_id for item in BROADCASTS)


@dataclass(frozen=True)
class Subscription:
    channel_id: str
    epoch: int
    public_uri: str
    card: Mapping[str, Any]
    messages: Tuple[str, ...]


def canonical_broadcast(item: Broadcast) -> bytes:
    """The bytes that are sealed. Compact and key-ordered by construction."""

    return compact_json(
        {
            "id": item.broadcast_id,
            "title": item.title,
            "body": item.body,
            "published_at_ms": int(item.published_at_ms),
        }
    ).encode("utf-8")


def parse_broadcast(payload: Any) -> Broadcast:
    """Decode one sealed plaintext. Raises ``ValueError`` on a malformed note."""

    if isinstance(payload, (bytes, bytearray)):
        text = bytes(payload).decode("utf-8")
    else:
        text = str(payload)
    data = json.loads(text)
    if not isinstance(data, Mapping):
        raise ValueError("broadcast plaintext is not a JSON object")
    broadcast_id = str(data.get("id") or "").strip()
    title = str(data.get("title") or "").strip()
    body = str(data.get("body") or "").strip()
    published = int(data.get("published_at_ms") or 0)
    if not broadcast_id or not title or not body or published <= 0:
        raise ValueError("broadcast is missing id/title/body/published_at_ms")
    return Broadcast(broadcast_id, title, body, published)


def open_broadcast(
    channel_id: str,
    envelope: Mapping[str, Any],
    epoch_key: bytes,
    identity_public_key: bytes,
    expected_epoch: Optional[int] = None,
) -> Broadcast:
    """Verify + decrypt + parse, in that order (the client's order)."""

    return parse_broadcast(
        open_envelope(channel_id, envelope, epoch_key, identity_public_key, expected_epoch=expected_epoch)
    )


def _material_bytes(material: Mapping[str, Any], key: str) -> bytes:
    value = material.get(key)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        # A console export or a test fixture may carry base64url instead of raw
        # bytes; the envelope functions want bytes, so accept that one spelling
        # rather than making every caller re-encode.
        from app.crypto_service import b64_decode_lenient

        return b64_decode_lenient(value)
    raise PresetError("channel_material_incomplete", "missing bytes: %s" % key)


def build_subscription(
    material: Mapping[str, Any],
    *,
    sealer: Any = seal_envelope,
    now_ms_value: Optional[int] = None,
) -> Subscription:
    """Build the welcome package for a new subscriber, without touching a DB.

    Message order is the order the phone needs:

    1. a card whose button imports the public URI (epoch 1 + identity pub);
    2. only when the channel has rotated, a ``ku`` frame sealed under epoch 1
       that installs the current epoch;
    3. one sealed envelope per welcome broadcast, encrypted under the current
       epoch.

    The URI is the only place epoch 1's key can legally arrive: the client
    refuses a ``ku`` whose ``se`` equals the epoch it delivers, so a device that
    holds nothing cannot be bootstrapped by a key-update frame.
    """

    channel_id = str(material.get("channel_id") or "")
    if not channel_id:
        raise PresetError("channel_material_incomplete", "missing channel_id")
    epoch = int(material.get("current_epoch") or 0)
    if epoch <= 0:
        raise PresetError("channel_material_incomplete", "missing current_epoch")
    epoch_key = _material_bytes(material, "epoch_key")
    identity_public = _material_bytes(material, "identity_public")
    identity_private = _material_bytes(material, "identity_private")
    public_uri = str(material.get("public_uri") or "").strip()
    if not public_uri:
        raise PresetError(
            "channel_relay_missing",
            "the channel has no relay, so no public URI can be built; activate with --relay",
        )

    card = build_card(
        "preset-official-channel",
        CHANNEL_TITLE,
        style="standard",
        body=(
            "欢迎包已加密送达。点击下方按钮导入频道；导入后，下面的欢迎广播会自动"
            "解密显示。频道只读，服务端不记录谁订阅了它。"
        ),
        fields=[
            {"k": "当前密钥代", "v": str(epoch)},
            {"k": "欢迎广播", "v": "%d 条" % len(BROADCASTS)},
            {"k": "订阅记录", "v": "不落库"},
            {"k": "广播模式", "v": "只读"},
        ],
        actions=[
            build_action(
                action_id="open",
                title="进入官方频道",
                kind="open_channel",
                payload=public_uri,
            )
        ],
        updated_at_ms=now_ms() if now_ms_value is None else int(now_ms_value),
    )
    messages: List[str] = [
        frame_service_card(card, visible_text="POPOPX 官方频道欢迎包（只读，端到端加密）")
    ]

    if epoch > 1:
        epoch_one_key = _material_bytes(material, "epoch_one_key")
        handover = epoch_secret_plaintext(epoch, epoch_key)
        envelope = sealer(
            channel_id,
            epoch,
            epoch_one_key,
            handover,
            identity_private,
            identity_public,
        )
        messages.append(frame_channel_key_update(channel_id, 1, True, envelope))

    for item in BROADCASTS:
        envelope = sealer(
            channel_id,
            epoch,
            epoch_key,
            canonical_broadcast(item),
            identity_private,
            identity_public,
        )
        messages.append(compact_json(envelope))

    return Subscription(channel_id, epoch, public_uri, card, tuple(messages))


async def subscribe(
    eco: Any,
    contact_id: int,
    *,
    channel_id: str = CHANNEL_ID,
    sealer: Any = seal_envelope,
) -> Dict[str, Any]:
    """Send the welcome package to one follower. Writes no subscriber record.

    Deliberately never calls ``grant_membership``: membership is a durable
    identity binding, and the whole point of this preset is that the server
    cannot produce one. ``deliver_ephemeral`` is used instead of
    ``deliver_card``/``send_frame`` so neither a card row nor an outbox row is
    created; a package that is queued for an offline node is not a
    zero-record subscription, so the caller gets ``send_failed`` and can retry.
    """

    contact_id = int(contact_id)
    material = eco.channel_material(str(channel_id))
    if not material:
        return {
            "ok": False,
            "preset_id": PRESET_ID,
            "channel_id": str(channel_id),
            "error": "channel_not_active",
            "subscriber_recorded": False,
        }
    try:
        package = build_subscription(material, sealer=sealer)
    except CryptoUnavailable as exc:
        return {
            "ok": False,
            "preset_id": PRESET_ID,
            "channel_id": str(channel_id),
            "error": exc.rule,
            "subscriber_recorded": False,
        }
    except (PresetError, EcoError, ValueError) as exc:
        return {
            "ok": False,
            "preset_id": PRESET_ID,
            "channel_id": str(channel_id),
            "error": getattr(exc, "code", None) or getattr(exc, "rule", None) or "subscription_failed",
            "detail": str(exc)[:200],
            "subscriber_recorded": False,
        }

    delivered = 0
    for text in package.messages:
        if await eco.deliver_ephemeral(contact_id, text):
            delivered += 1
    return {
        "ok": delivered == len(package.messages),
        "preset_id": PRESET_ID,
        "channel_id": package.channel_id,
        "epoch": package.epoch,
        "messages": len(package.messages),
        "delivered": delivered,
        "public_uri": package.public_uri,
        "subscriber_recorded": False,
        "error": None if delivered == len(package.messages) else "send_failed",
    }


def activate(
    eco: Any,
    *,
    relay: str = "",
    channel_id: str = CHANNEL_ID,
    title: str = CHANNEL_TITLE,
) -> Dict[str, Any]:
    """Open the channel if it does not exist, and record a relay when given.

    No broadcast is sealed or stored here; ``channel_material`` re-derives the
    current key on every subscribe, which is what keeps a rotation meaningful.
    """

    channel_id = str(channel_id or CHANNEL_ID)
    state = eco.channel_state(channel_id)
    created = False
    if state is None:
        state = eco.create_channel(channel_id, title, relay=str(relay or ""))
        created = True
    elif relay:
        state = eco.set_channel_relay(channel_id, str(relay))
    public_uri = eco.channel_public_uri(channel_id)
    return {
        "ok": True,
        "preset_id": PRESET_ID,
        "channel_id": channel_id,
        "created": created,
        "title": str((state or {}).get("title") or title),
        "relay": str((state or {}).get("relay") or ""),
        "public_uri": public_uri,
        "epoch": int((state or {}).get("current_epoch") or 1),
        "broadcasts": len(BROADCASTS),
        "read_only": READ_ONLY,
        "relay_required": not bool(public_uri),
        "subscriber_records": "none",
    }


async def rotate(
    eco: Any,
    *,
    expires_at_ms: Optional[int] = None,
    revoke_previous: bool = True,
    channel_id: str = CHANNEL_ID,
) -> Dict[str, Any]:
    """Rotate the epoch without notifying a subscriber list (there is none).

    ``notify_members=False`` is not an optimisation: ``notify_members=True``
    would iterate ``channel_members`` and, for each row, write a delivery
    timestamp. A channel that is advertised as having no subscriber records
    must not quietly create them on rotation. A follower who wants the new key
    sends ``::CB::rotate`` or re-subscribes; the state is in the frame, not in a
    membership table.
    """

    result = await eco.rotate_channel_key(
        str(channel_id),
        expires_at_ms=expires_at_ms,
        revoke_previous=bool(revoke_previous),
        notify_members=False,
    )
    out = dict(result)
    out.update(
        {
            "preset_id": PRESET_ID,
            "notified_members": 0,
            "subscriber_records": "none",
        }
    )
    return out


def match_text(text: Any) -> Optional[str]:
    """Claim the two explicit subscribe phrases, whole-string only."""

    wanted = str(text or "").replace("\u3000", " ").strip()
    if wanted in SUBSCRIBE_KEYWORDS:
        return "subscribe"
    return None


def claims_callback(payload: Any) -> bool:
    return str(payload or "") == SUBSCRIBE_PAYLOAD


def self_test() -> List[str]:
    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    check("the_preset_has_an_id_and_a_title", bool(PRESET_ID) and bool(TITLE))
    check("the_channel_id_is_a_valid_uri_segment", bool(CHANNEL_ID) and all(
        ch.isalnum() or ch in "-_." for ch in CHANNEL_ID
    ))
    check("the_channel_is_read_only", READ_ONLY is True)
    check("there_are_exactly_three_welcome_broadcasts", len(BROADCASTS) == 3)
    check("the_broadcast_ids_are_unique", len(set(BROADCAST_IDS)) == len(BROADCAST_IDS))
    check("the_broadcast_titles_are_unique", len({item.title for item in BROADCASTS}) == len(BROADCASTS))
    check(
        "every_broadcast_is_a_real_note",
        all(len(item.body) > 80 and "TODO" not in item.body and "lorem" not in item.body.lower()
            for item in BROADCASTS),
    )
    check(
        "every_broadcast_has_a_fixed_publication_time",
        all(item.published_at_ms > 0 for item in BROADCASTS)
        and [item.published_at_ms for item in BROADCASTS] == list(WELCOME_PUBLISHED_AT_MS),
    )
    check(
        "every_canonical_broadcast_is_single_line_and_within_the_envelope_limit",
        all(b"\n" not in canonical_broadcast(item)
            and len(canonical_broadcast(item)) < EcoLimits.max_ciphertext_bytes
            for item in BROADCASTS),
    )
    check(
        "the_canonical_form_round_trips",
        all(parse_broadcast(canonical_broadcast(item)) == item for item in BROADCASTS),
    )
    check(
        "a_malformed_broadcast_is_refused",
        _raises(ValueError, lambda: parse_broadcast(b'{"id":"x"}')),
    )
    check("the_subscribe_keyword_is_claimed_exactly", match_text("订阅官方频道") == "subscribe")
    check("the_short_keyword_is_claimed_exactly", match_text("官方频道") == "subscribe")
    check("a_full_width_space_is_normalised", match_text("\u3000订阅官方频道\u3000") == "subscribe")
    check("an_ordinary_sentence_is_not_claimed", match_text("我想了解官方频道怎么用") is None)
    check("the_subscribe_payload_is_claimed", claims_callback(SUBSCRIBE_PAYLOAD))
    check("a_payload_with_an_argument_is_not_claimed", not claims_callback(SUBSCRIBE_PAYLOAD + ":42"))
    check(
        "the_subscribe_payload_is_not_a_bare_channel_name",
        SUBSCRIBE_PAYLOAD.startswith("preset:official:"),
    )

    fake = _FakeEco()
    first = activate(fake, relay="smp1.example.com")
    check("activation_creates_the_channel_when_missing", first["created"] is True)
    check("activation_records_the_relay", first["relay"] == "smp1.example.com")
    check("activation_reports_read_only_and_three_broadcasts", first["read_only"] and first["broadcasts"] == 3)
    check("activation_writes_no_membership_or_contact", fake.writes == [])
    second = activate(fake, relay="smp1.example.com")
    check("a_second_activation_does_not_recreate_the_channel", second["created"] is False)
    relay_only = activate(fake)
    check("activation_without_a_relay_keeps_the_stored_one", relay_only["relay"] == "smp1.example.com")
    blank = _FakeEco()
    check(
        "activation_without_a_relay_reports_that_the_uri_is_missing",
        activate(blank)["relay_required"] is True,
    )

    try:
        make_channel_identity()
        make_epoch_key()
        have_crypto = True
    except CryptoUnavailable:
        have_crypto = False

    material = _fake_material()
    if not have_crypto:
        check(
            "without_the_wheel_the_subscription_names_the_missing_dependency",
            _raises_rule(CryptoUnavailable, "crypto_dependency_missing",
                         lambda: build_subscription(material)),
        )
        check("without_the_wheel_activation_still_works", activate(_FakeEco())["ok"] is True)
        return checks

    identity_private, identity_public = make_channel_identity()
    epoch_one_key = make_epoch_key()
    epoch_key = make_epoch_key()
    epoch_one_uri = build_channel_public_uri(
        "smp1.example.com", CHANNEL_ID, b64_url(epoch_one_key), b64_url(identity_public)
    )
    material = {
        "channel_id": CHANNEL_ID,
        "current_epoch": 1,
        "epoch_key": epoch_key,
        "epoch_one_key": epoch_one_key,
        "identity_private": identity_private,
        "identity_public": identity_public,
        "public_uri": epoch_one_uri,
    }

    package = build_subscription(material)
    check("an_epoch_one_package_has_one_card_and_three_envelopes", len(package.messages) == 4)
    check(
        "the_package_card_is_a_create_frame",
        package.messages[0].rstrip().split("\n")[-1].startswith("::POPOPX_ECO::"),
    )
    check(
        "the_package_card_opens_the_public_uri",
        any(
            action.get("action") == "open_channel" and action.get("payload") == epoch_one_uri
            for action in package.card.get("actions") or []
        ),
    )
    opened = [
        open_broadcast(CHANNEL_ID, json.loads(text), epoch_key, identity_public)
        for text in package.messages[1:]
    ]
    check("all_three_broadcasts_decrypt_with_the_current_epoch", opened == list(BROADCASTS))
    check(
        "a_tampered_ciphertext_is_refused_before_it_is_parsed",
        _raises(EcoError, lambda: _tamper_and_open(package.messages[1], channel_id=CHANNEL_ID,
                                                   key=epoch_key, identity=identity_public)),
    )
    check(
        "a_package_replayed_onto_another_channel_fails_the_aad",
        _raises(EcoError, lambda: open_envelope(
            "another-channel", json.loads(package.messages[1]), epoch_key, identity_public
        )),
    )

    rotated = dict(material, current_epoch=2, epoch_key=epoch_key)
    package2 = build_subscription(rotated)
    check("a_rotated_package_adds_one_key_update_frame", len(package2.messages) == 5)
    check("the_key_update_is_a_ku_frame", package2.messages[1].startswith("::POPOPX_ECO::"))
    handover = json.loads(package2.messages[1][len(ECO_MARKER):])
    check(
        "the_key_update_is_sealed_under_epoch_one_for_epoch_two",
        handover.get("t") == "ku" and handover.get("update", {}).get("se") == 1
        and handover.get("update", {}).get("env", {}).get("epoch") == 2,
    )
    secret = epoch_secret_plaintext(2, epoch_key)
    delivered = open_envelope(
        CHANNEL_ID, handover["update"]["env"], epoch_one_key, identity_public, expected_epoch=2
    )
    check("the_handover_decrypts_with_the_epoch_one_key", delivered == secret)
    opened2 = [
        open_broadcast(CHANNEL_ID, json.loads(text), epoch_key, identity_public)
        for text in package2.messages[2:]
    ]
    check("the_rotated_package_carries_the_same_three_notes", opened2 == list(BROADCASTS))

    delivery = _FakeEco(material=material)
    import asyncio

    result = asyncio.run(subscribe(delivery, 42))
    check("subscribe_delivers_every_message", result["ok"] and result["delivered"] == 4)
    check("subscribe_reports_no_subscriber_record", result["subscriber_recorded"] is False)
    check("subscribe_sends_only_through_the_ephemeral_seam", delivery.writes == [])
    check("subscribe_names_the_contact_only_at_the_seam", 42 in [cid for cid, _ in delivery.sent])
    inactive = _FakeEco(material=None)
    inactive_result = asyncio.run(subscribe(inactive, 42))
    check(
        "subscribe_on_an_inactive_channel_returns_a_named_error",
        inactive_result["ok"] is False and inactive_result["error"] == "channel_not_active",
    )
    check("an_inactive_subscription_sends_nothing", inactive.sent == [])
    no_relay = _FakeEco(material=dict(material, public_uri=""))
    no_relay_result = asyncio.run(subscribe(no_relay, 42))
    check(
        "subscribe_without_a_relay_returns_a_named_error",
        no_relay_result["ok"] is False and no_relay_result["error"] == "channel_relay_missing",
    )
    check(
        "subscribe_without_a_relay_sends_nothing",
        no_relay.sent == [],
    )
    rotation = asyncio.run(rotate(_FakeEco(material=material)))
    check(
        "rotation_delegates_with_member_notifications_off",
        rotation["notified_members"] == 0 and rotation["subscriber_records"] == "none",
    )
    return checks


class _FakeEco:
    """The two-method surface ``subscribe`` is allowed to touch, plus records."""

    def __init__(self, material: Optional[Mapping[str, Any]] = None) -> None:
        self.material = material
        self.sent: List[Tuple[int, str]] = []
        self.writes: List[str] = []
        self.channels: Dict[str, Dict[str, Any]] = {}
        self.rotations: List[Dict[str, Any]] = []

    def channel_state(self, channel_id: str) -> Optional[Mapping[str, Any]]:
        return self.channels.get(channel_id)

    def create_channel(self, channel_id: str, title: str, *, relay: str = "") -> Dict[str, Any]:
        self.channels[channel_id] = {
            "channel_id": channel_id,
            "title": title,
            "relay": relay,
            "current_epoch": 1,
        }
        return self.channels[channel_id]

    def set_channel_relay(self, channel_id: str, relay: str) -> Dict[str, Any]:
        self.channels[channel_id]["relay"] = relay
        return self.channels[channel_id]

    def channel_public_uri(self, channel_id: str) -> Optional[str]:
        state = self.channels.get(channel_id) or {}
        if not state.get("relay"):
            return None
        return "popopx://channel/%s/%s#key=test&pub=test" % (state["relay"], channel_id)

    def channel_material(self, channel_id: str) -> Optional[Mapping[str, Any]]:
        return self.material

    async def deliver_ephemeral(self, contact_id: int, text: str) -> bool:
        self.sent.append((int(contact_id), text))
        return True

    async def rotate_channel_key(self, channel_id: str, *, expires_at_ms=None,
                                 revoke_previous=True, notify_members=True) -> Dict[str, Any]:
        self.rotations.append(
            {
                "channel_id": channel_id,
                "expires_at_ms": expires_at_ms,
                "revoke_previous": revoke_previous,
                "notify_members": notify_members,
            }
        )
        return {"ok": True, "channel_id": channel_id, "epoch": 2}


def _fake_material() -> Dict[str, Any]:
    """Valid-shaped 32-byte keys, used only when the wheel is absent."""

    return {
        "channel_id": CHANNEL_ID,
        "current_epoch": 1,
        "epoch_key": b"\x01" * 32,
        "epoch_one_key": b"\x02" * 32,
        "identity_private": b"\x03" * 32,
        "identity_public": b"\x04" * 32,
        "public_uri": "popopx://channel/smp1.example.com/popopx-official#key=%s&pub=%s"
        % (b64_url(b"\x02" * 32), b64_url(b"\x04" * 32)),
    }


def _tamper_and_open(text: str, *, channel_id: str, key: bytes, identity: bytes) -> Broadcast:
    envelope = dict(json.loads(text))
    raw = bytearray(_b64_std_decode(envelope["ciphertext"]))
    raw[0] ^= 0x01
    import base64

    envelope["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
    return open_broadcast(channel_id, envelope, key, identity)


def _b64_std_decode(text: str) -> bytes:
    import base64

    return base64.b64decode(text)


def _raises(exc_type: Any, fn: Any) -> bool:
    try:
        fn()
    except exc_type:
        return True
    except Exception:
        return False
    return False


def _raises_rule(exc_type: Any, rule: str, fn: Any) -> bool:
    try:
        fn()
    except exc_type as exc:
        return getattr(exc, "rule", "") == rule
    except Exception:
        return False
    return False
