# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""智能会议室与日程预约演示服务号 — the official booking-concierge preset.

The loop the brief specifies, entirely inside the gateway process:

1. ``availability_query`` — a leaf asks the adapter for the day's slots and the
   answer becomes a ``slot_options`` card. The query (a date, at most) is
   admitted under ``zero_retention`` and wiped; no row keeps it.
2. ``booking_confirm`` — tapping a slot button carries a signed, expiring offer
   token (``pxbk1.<b64url>.<b64url>``, HMAC-SHA256). The preset verifies the
   token, asks the adapter to confirm the slot, and answers with a signed
   ``booking_receipt`` card.
3. ``booking_receipt`` — the receipt card is the voucher: merchant reference,
   slot, validity, and a receipt token the follower can re-verify from the
   «查看预约凭证» leaf at any time.

There is no phone number, no name and no free-text note anywhere in the flow:
the merchant is a scheduling system, and the token carries slot metadata only.
State is *stateless* by design — the signature and the expiry are the only
facts the gateway checks, and the receipt is verifiable without a database row.

Like the utility preset, every answer leaves through ``deliver_ephemeral``:
no ``cards`` row, no ``outbox`` row, no charge, and the argument is wiped from
the zero-retention broker before the click returns.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from app.crypto_service import (
    EcoLimits,
    b64_decode_lenient,
    b64_url,
    build_action,
    build_card,
    build_menu,
    frame_service_card,
    now_ms,
)
from app.data_lifecycle.policy_engine import admit_task
from presets.booking_concierge import adapter as booking_adapter

PRESET_ID = "popopx_booking_concierge"
TITLE = "智能会议室与日程预约演示服务号"
DESCRIPTION = (
    "两级菜单；会议室/行程空闲时段查询、带 HMAC 签名的预约回执与凭证校验；"
    "查询与选择全程 zero_retention，不写卡片/任务/外发队列，不收集任何联系方式。"
)

CALLBACK_PREFIX = "preset:booking:"
MENU_SERVICE = "presets.booking_concierge"
POLICY_ID = "zero_retention"
TOKEN_PREFIX = "pxbk1."
RECEIPT_KEY_SETTING = "preset.booking.receipt_key_b64"

SLOT_TTL_MS = 15 * 60 * 1000
RECEIPT_TTL_MS = 24 * 3600 * 1000
DEMO_ARG = "~demo"

LEAF_TITLES: Tuple[str, ...] = (
    "查询会议室空闲时段",
    "查看预约凭证",
    "会议室与服务规则",
    "查询行程候选时段",
    "会议室规格与容量",
    "联系演示商家",
    "预约流程说明",
    "商家接入与数据说明",
)

TOOL_IDS: Tuple[str, ...] = (
    "overview_room",
    "overview_travel",
    "overview_demo",
    "slots",
    "verify",
    "rules",
    "travel_slots",
    "rooms",
    "contact",
    "flow",
    "merchant",
    "pick",
)


def _callback(tool_id: str, argument: str = "") -> Dict[str, Any]:
    payload = CALLBACK_PREFIX + tool_id
    if argument:
        payload += ":" + argument
    if len(payload) > EcoLimits.payload_chars:
        payload = CALLBACK_PREFIX + tool_id
    return {"action_id": "run", "title": "打开", "action": "callback", "payload": payload}


def _leaf(title: str, tool_id: str) -> Dict[str, Any]:
    return {"title": title, "kind": "click", "action": _callback(tool_id)}


MENU_ITEMS: Tuple[Dict[str, Any], ...] = (
    {
        "title": "会议室预约",
        "kind": "click",
        "action": _callback("overview_room"),
        "sub_items": [
            _leaf("查询会议室空闲时段", "slots"),
            _leaf("查看预约凭证", "verify"),
            _leaf("会议室与服务规则", "rules"),
        ],
    },
    {
        "title": "行程编排",
        "kind": "click",
        "action": _callback("overview_travel"),
        "sub_items": [
            _leaf("查询行程候选时段", "travel_slots"),
            _leaf("会议室规格与容量", "rooms"),
            _leaf("联系演示商家", "contact"),
        ],
    },
    {
        "title": "演示说明",
        "kind": "click",
        "action": _callback("overview_demo"),
        "sub_items": [
            _leaf("预约流程说明", "flow"),
            _leaf("商家接入与数据说明", "merchant"),
        ],
    },
)


@dataclass(frozen=True)
class ToolCall:
    tool_id: str
    argument: str = ""


@dataclass(frozen=True)
class ToolReply:
    tool_id: str
    style: str
    card: Mapping[str, Any]
    frame: str
    persisted: bool = False


# ────────────────────────────── token codec ────────────────────────────────


def _receipt_key(db: Any) -> bytes:
    """The HMAC key, created once per database and never rotated implicitly.

    Stored in ``settings`` because it must survive restarts (a receipt issued
    yesterday has to verify today) and must work without ``cryptography`` (the
    vault is unavailable on the wheel-less tier). It is a server-side signing
    key, not user data, so storing it beside the ledger is not a privacy trade.
    """

    stored = db.get_setting(RECEIPT_KEY_SETTING)
    if isinstance(stored, str) and stored:
        return b64_decode_lenient(stored)
    fresh = secrets.token_bytes(32)
    # INSERT OR IGNORE, not set_setting: two concurrent first clicks must not
    # rotate each other's key, and set_setting is an upsert.
    db.execute(
        "INSERT OR IGNORE INTO settings (key, value_json, updated_at_ms) VALUES (?, ?, ?)",
        (RECEIPT_KEY_SETTING, json.dumps(b64_url(fresh)), _now()),
    )
    stored = db.get_setting(RECEIPT_KEY_SETTING)
    if not isinstance(stored, str) or not stored:
        raise RuntimeError("the booking receipt key could not be persisted")
    return b64_decode_lenient(stored)


def _token_body(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_token(db: Any, payload: Mapping[str, Any]) -> str:
    body = _token_body(payload)
    signature = hmac.new(_receipt_key(db), body, hashlib.sha256).digest()
    return TOKEN_PREFIX + b64_url(body) + "." + b64_url(signature)


def verify_token(
    db: Any, token: Any, *, expected_kind: str, now_ms_value: Optional[int] = None
) -> Dict[str, Any]:
    """Verify signature, kind and expiry; raise ``ValueError(code)`` on refusal.

    ``ValueError`` carries a stable machine code as its message so a card can
    name the reason without scraping exception text.
    """

    text = str(token or "").strip()
    if not text.startswith(TOKEN_PREFIX):
        raise ValueError("token_malformed")
    body_part, separator, signature_part = text[len(TOKEN_PREFIX):].partition(".")
    if not separator or not body_part or not signature_part:
        raise ValueError("token_malformed")
    try:
        body = b64_decode_lenient(body_part)
        signature = b64_decode_lenient(signature_part)
    except Exception:  # noqa: BLE001 — any decode failure is one refusal code
        raise ValueError("token_malformed") from None
    if not hmac.compare_digest(signature, hmac.new(_receipt_key(db), body, hashlib.sha256).digest()):
        raise ValueError("token_bad_signature")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("token_malformed") from None
    if not isinstance(payload, dict) or int(payload.get("v") or 0) != 1:
        raise ValueError("token_malformed")
    if str(payload.get("k") or "") != expected_kind:
        raise ValueError("token_wrong_kind")
    if int(payload.get("exp") or 0) <= _now(now_ms_value):
        raise ValueError("token_expired")
    return payload


def slot_token(db: Any, slot: Any, *, now_ms_value: Optional[int] = None) -> str:
    moment = _now(now_ms_value)
    return sign_token(
        db,
        {
            "v": 1,
            "k": "s",
            "sid": slot.slot_id,
            "room": slot.room,
            "start": int(slot.start_ms),
            "end": int(slot.end_ms),
            "exp": moment + SLOT_TTL_MS,
        },
    )


def receipt_token(
    db: Any,
    *,
    slot_id: str,
    room: str,
    start_ms: int,
    end_ms: int,
    merchant_ref: str,
    now_ms_value: Optional[int] = None,
) -> str:
    return sign_token(
        db,
        {
            "v": 1,
            "k": "r",
            "sid": slot_id,
            "room": room,
            "start": int(start_ms),
            "end": int(end_ms),
            "mer": merchant_ref,
            "at": _now(now_ms_value),
            "exp": int(end_ms) + RECEIPT_TTL_MS,
        },
    )


# ─────────────────────────── inbound matching ──────────────────────────────


def parse_callback(payload: Any) -> Optional[ToolCall]:
    text = str(payload or "")
    if not text.startswith(CALLBACK_PREFIX):
        return None
    rest = text[len(CALLBACK_PREFIX):]
    tool_id, separator, argument = rest.partition(":")
    if tool_id not in TOOL_IDS:
        return None
    return ToolCall(tool_id, argument if separator else "")


def claims_callback(payload: Any) -> bool:
    return parse_callback(payload) is not None


def claims_text(text: Any) -> bool:
    return match_text(text) is not None


def match_text(text: Any) -> Optional[ToolCall]:
    """Anchored matching only: an exact leaf title, or ``关键词 <argument>``.

    No substring rule: in Chinese there are no word boundaries, and 「我明天想
    预约会议室」 is ordinary speech for the AI plugin, not a command. The three
    keywords are short enough to type and cannot be a sentence prefix by
    accident (they are followed by a space in the command form).
    """

    cleaned = str(text or "").replace("\u3000", " ").strip()
    if not cleaned:
        return None
    for title, tool_id in (
        ("查询会议室空闲时段", "slots"),
        ("查看预约凭证", "verify"),
        ("会议室与服务规则", "rules"),
        ("查询行程候选时段", "travel_slots"),
        ("会议室规格与容量", "rooms"),
        ("联系演示商家", "contact"),
        ("预约流程说明", "flow"),
        ("商家接入与数据说明", "merchant"),
    ):
        if cleaned == title:
            return ToolCall(tool_id, "")
    for keyword, tool_id in (("预约", "slots"), ("行程", "travel_slots"), ("凭证", "verify")):
        if cleaned == keyword:
            return ToolCall(tool_id, "")
        if cleaned.startswith(keyword + " "):
            argument = cleaned[len(keyword) + 1:].strip()
            if argument:
                return ToolCall(tool_id, argument)
    return None


def redact_inbound(callback: Any, text: Any = "") -> Optional[Tuple[str, str]]:
    """Return ``(marker, payload)`` safe to persist for a booking message.

    The slot-offer and receipt tokens are signed but are *not* stored: a token
    in an audit row would be a token someone else could replay while it is
    live, and the operator only needs to know which leaf was tapped. The
    argument (a date, a command, a token) and the raw text never reach the
    ``callbacks`` row.
    """

    kind = str(getattr(callback, "kind", "") or "")
    payload = str(getattr(callback, "payload", "") or "")
    if kind == "card_callback":
        call = parse_callback(payload)
        if call is None:
            return None
        return ("preset:booking", CALLBACK_PREFIX + call.tool_id)
    if kind == "text":
        call = match_text(text)
        if call is None:
            return None
        return ("preset:booking", CALLBACK_PREFIX + call.tool_id)
    return None


# ─────────────────────────────── rendering ─────────────────────────────────


def _now(now_ms_value: Optional[int] = None) -> int:
    return int(now_ms_value) if now_ms_value is not None else now_ms()


def _cst(ms_value: int) -> "Any":
    import datetime

    return datetime.datetime.fromtimestamp(int(ms_value) / 1000.0, booking_adapter.CST)


def _cst_stamp(ms_value: int) -> str:
    return _cst(ms_value).strftime("%Y-%m-%d %H:%M (UTC+8)")


def _cst_window(start_ms: int, end_ms: int) -> str:
    start = _cst(start_ms)
    end = _cst(end_ms)
    return "%s %s–%s" % (start.strftime("%Y-%m-%d"), start.strftime("%H:%M"), end.strftime("%H:%M"))


def _card(
    card_id: str,
    title: str,
    *,
    style: str,
    body: str,
    fields: Sequence[Mapping[str, Any]] = (),
    actions: Sequence[Mapping[str, Any]] = (),
    updated_at_ms: Optional[int] = None,
) -> Dict[str, Any]:
    return build_card(
        card_id,
        title,
        style=style,
        body=body,
        fields=list(fields),
        actions=list(actions),
        updated_at_ms=_now(updated_at_ms),
    )


def _reply(tool_id: str, card: Mapping[str, Any]) -> ToolReply:
    return ToolReply(tool_id, str(card.get("v") or "standard"), card, frame_service_card(card))


def card_id_for(tool_id: str, contact_id: int, *, token: Optional[str] = None) -> str:
    suffix = token if token is not None else secrets.token_hex(4)
    return ("booking-%s-%d-%s" % (tool_id, int(contact_id), suffix))[: EcoLimits.card_id_chars]


def _adapter_from(context: Optional[Mapping[str, Any]]) -> Any:
    if context:
        supplied = context.get("booking_adapter")
        if supplied is not None:
            return supplied
    return booking_adapter.DemoBookingAdapter()


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:20]


def _guide_card(
    card_id: str,
    title: str,
    body: str,
    *,
    fields: Sequence[Mapping[str, Any]] = (),
    actions: Sequence[Mapping[str, Any]] = (),
    style: str = "standard",
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    return _card(
        card_id,
        title,
        style=style,
        body=body,
        fields=fields,
        actions=actions,
        updated_at_ms=now_ms_value,
    )


def _error_card(card_id: str, reason: str, advice: str, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
    return _guide_card(
        card_id,
        "预约未完成",
        advice + " 本服务只保存本次操作的元数据，不保存查询内容。",
        fields=[{"k": "原因", "v": reason}],
        actions=[
            build_action(
                action_id="retry",
                title="重新查询会议室",
                kind="callback",
                payload=CALLBACK_PREFIX + "slots:" + DEMO_ARG,
            )
        ],
        style="security",
        now_ms_value=now_ms_value,
    )


def _render_slots(
    db: Any,
    card_id: str,
    *,
    kind: str,
    argument: Any,
    context: Optional[Mapping[str, Any]],
    now_ms_value: Optional[int],
) -> Dict[str, Any]:
    moment = _now(now_ms_value)
    try:
        day = booking_adapter.parse_day(argument, now_ms_value=moment)
    except booking_adapter.AdapterError as exc:
        return _error_card(
            card_id,
            exc.code,
            "请用「今天」「明天」或 YYYY-MM-DD 指定日期（可提前 30 天）。",
            now_ms_value=moment,
        )
    adapter = _adapter_from(context)
    try:
        slots = booking_adapter.availability(adapter, day=day, kind=kind, now_ms_value=moment)
    except booking_adapter.AdapterError as exc:
        return _error_card(
            card_id,
            exc.code,
            "商家排期系统暂时无法回答，请稍后重试。",
            now_ms_value=moment,
        )
    if not slots:
        return _guide_card(
            card_id,
            "当天没有可预约时段",
            "该日期商家没有放出可预约时段（周末与已约满的时段不显示）。换个日期再试。",
            fields=[{"k": "日期", "v": day}, {"k": "商家", "v": str(getattr(adapter, "name", "demo"))}],
            actions=[
                build_action(
                    action_id="retry",
                    title="查询明天",
                    kind="callback",
                    payload=CALLBACK_PREFIX + "slots:" + DEMO_ARG,
                )
            ],
            now_ms_value=moment,
        )
    actions = []
    for index, slot in enumerate(slots[: EcoLimits.max_actions], start=1):
        token = slot_token(db, slot, now_ms_value=moment)
        actions.append(
            build_action(
                action_id="pick%d" % index,
                title="%s %s" % (_cst(slot.start_ms).strftime("%H:%M"), slot.room),
                kind="callback",
                payload=CALLBACK_PREFIX + "pick:" + token,
            )
        )
    return _guide_card(
        card_id,
        "可选预约时段",
        "以下时段来自 availability_query。点击一个时段即可确认预约并领取签名回执；"
        "查询内容不落盘，回执是本机 HMAC 签名、可在 24 小时内随时校验。",
        fields=[
            {"k": "日期", "v": day},
            {"k": "商家", "v": str(getattr(adapter, "name", "demo"))},
            {"k": "候选时段", "v": str(len(slots))},
        ],
        actions=actions,
        now_ms_value=moment,
    )


def _render_pick(
    db: Any,
    card_id: str,
    *,
    token: Any,
    context: Optional[Mapping[str, Any]],
    now_ms_value: Optional[int],
) -> Dict[str, Any]:
    moment = _now(now_ms_value)
    try:
        offer = verify_token(db, token, expected_kind="s", now_ms_value=moment)
    except ValueError as exc:
        return _error_card(
            card_id,
            str(exc),
            "这个时段按钮已失效，请重新查询空闲时段。",
            now_ms_value=moment,
        )
    slot = booking_adapter.Slot(
        str(offer.get("sid") or ""),
        str(offer.get("room") or ""),
        int(offer.get("start") or 0),
        int(offer.get("end") or 0),
    )
    adapter = _adapter_from(context)
    try:
        confirmation = booking_adapter.confirm(adapter, slot, now_ms_value=moment)
    except booking_adapter.AdapterError as exc:
        return _error_card(
            card_id,
            exc.code,
            "商家排期系统没有确认这个时段，请重新查询后再试。",
            now_ms_value=moment,
        )
    receipts = receipt_token(
        db,
        slot_id=slot.slot_id,
        room=slot.room,
        start_ms=slot.start_ms,
        end_ms=slot.end_ms,
        merchant_ref=confirmation.merchant_ref,
        now_ms_value=moment,
    )
    verify_payload = CALLBACK_PREFIX + "verify:" + receipts
    actions = []
    if len(verify_payload) <= EcoLimits.payload_chars:
        actions.append(
            build_action(
                action_id="verify",
                title="校验这张回执",
                kind="callback",
                payload=verify_payload,
            )
        )
    return _guide_card(
        card_id,
        "预约确认回执",
        "商家已确认该时段，这张回执就是预约凭证。回执由本机 HMAC 签名并带到期时间；"
        "出示回执指纹或再次校验即可证明真伪。系统未保存任何联系方式或查询正文。",
        fields=[
            {"k": "会议室", "v": slot.room},
            {"k": "时段", "v": _cst_window(slot.start_ms, slot.end_ms)},
            {"k": "商家确认编号", "v": confirmation.merchant_ref},
            {"k": "回执指纹", "v": _fingerprint(receipts)},
            {"k": "校验有效期至", "v": _cst_stamp(slot.end_ms + RECEIPT_TTL_MS)},
            {"k": "状态", "v": "已确认"},
        ],
        actions=actions,
        style="receipt",
        now_ms_value=moment,
    )


def _render_verify(
    db: Any,
    card_id: str,
    *,
    token: Any,
    now_ms_value: Optional[int],
) -> Dict[str, Any]:
    moment = _now(now_ms_value)
    try:
        claim = verify_token(db, token, expected_kind="r", now_ms_value=moment)
    except ValueError as exc:
        return _error_card(
            card_id,
            str(exc),
            "这张回执无法通过签名校验（或已过期）。请从预约回执卡片上重新进入校验。",
            now_ms_value=moment,
        )
    return _guide_card(
        card_id,
        "回执校验通过",
        "签名、类型与有效期全部通过。回执没有绑定任何个人身份，出示它即可入场或改期。",
        fields=[
            {"k": "状态", "v": "有效"},
            {"k": "会议室", "v": str(claim.get("room") or "")},
            {"k": "时段", "v": _cst_window(int(claim.get("start") or 0), int(claim.get("end") or 0))},
            {"k": "商家确认编号", "v": str(claim.get("mer") or "")},
            {"k": "回执指纹", "v": _fingerprint(str(token))},
        ],
        style="security",
        now_ms_value=moment,
    )


def render_tool(
    db: Any,
    tool_id: str,
    argument: Any,
    context: Optional[Mapping[str, Any]] = None,
    *,
    card_id: str = "booking-preview",
    now_ms_value: Optional[int] = None,
) -> ToolReply:
    """Render one card. Pure with respect to the follower: no contact id is read."""

    moment = _now(now_ms_value)
    text = "" if argument is None else str(argument)

    if tool_id in ("slots", "travel_slots"):
        card = _render_slots(
            db,
            card_id,
            kind="room" if tool_id == "slots" else "travel",
            argument=text,
            context=context,
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "pick":
        return _reply(tool_id, _render_pick(db, card_id, token=text, context=context, now_ms_value=moment))

    if tool_id == "verify":
        return _reply(tool_id, _render_verify(db, card_id, token=text, now_ms_value=moment))

    if tool_id == "overview_room":
        card = _guide_card(
            card_id,
            "会议室预约",
            "先查询空闲时段，再点选一个时段完成确认，最后会拿到一张签名回执。"
            "整个过程不收集姓名、电话或备注。",
            fields=[{"k": "流程", "v": "查询 → 选择 → 确认 → 回执"}],
            actions=[
                build_action(
                    action_id="query",
                    title="查询明天的空闲时段",
                    kind="callback",
                    payload=CALLBACK_PREFIX + "slots:" + DEMO_ARG,
                )
            ],
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "overview_travel":
        card = _guide_card(
            card_id,
            "行程编排",
            "同一个签名回执机制也覆盖行程类预约：候选时段 → 选择确认 → 凭证校验。",
            actions=[
                build_action(
                    action_id="query",
                    title="查询行程候选时段",
                    kind="callback",
                    payload=CALLBACK_PREFIX + "travel_slots:" + DEMO_ARG,
                )
            ],
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "overview_demo":
        card = _guide_card(
            card_id,
            "演示说明",
            "本服务号演示「查询不落库、回执可验证」的预约闭环，任何商家都可以通过标准 "
            "Webhook Adapter 接入，无需用户升级手机客户端。",
            actions=[
                build_action(
                    action_id="flow",
                    title="查看预约流程说明",
                    kind="callback",
                    payload=CALLBACK_PREFIX + "flow",
                )
            ],
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "rules":
        card = _guide_card(
            card_id,
            "会议室与服务规则",
            "1. 可预约未来 30 天（含今天）的工作日时段；2. 回执有效期至会议结束后 24 小时；"
            "3. 改动或取消请把回执编号交给商家前台；4. 本演示不收费、不收集联系方式。",
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "rooms":
        card = _guide_card(
            card_id,
            "会议室规格与容量",
            "A101 云杉厅：8 人，电视 + 白板；B202 溪谷厅：12 人，投影 + 电话会议。"
            "演示数据由内置商家适配器提供，接真实商家后以商家返回为准。",
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "contact":
        card = _guide_card(
            card_id,
            "联系演示商家",
            "演示环境没有人工坐席：可预约时段即为全部可约资源，回执编号可交给前台核验。"
            "接入真实商家后，联系方式由商家在预约确认中提供。",
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "flow":
        card = _guide_card(
            card_id,
            "预约流程说明",
            "① availability_query 查询空闲时段 → ② slot_options 卡片点选 → "
            "③ booking_confirm 商家确认并返回商户编号 → ④ booking_receipt 签名凭证。"
            "签名含时段、商户编号与到期时间，校验不依赖任何数据库行。",
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    if tool_id == "merchant":
        card = _guide_card(
            card_id,
            "商家接入与数据说明",
            "商家实现 POST /availability 与 POST /confirm 两个接口即可接入；"
            "请求与响应均用共享密钥 HMAC 签名。网关只发送时段信息，不发送任何用户身份、"
            "队列地址或查询正文，也不把查询结果写入数据库。",
            now_ms_value=moment,
        )
        return _reply(tool_id, card)

    card = _guide_card(
        card_id,
        "未知入口",
        "这个入口不属于预约演示服务号。请从底部菜单重新选择。",
        now_ms_value=moment,
    )
    return _reply(str(tool_id), card)


# ─────────────────────────────── execution ─────────────────────────────────


def run_click(
    db: Any,
    broker: Any,
    *,
    tool_id: str,
    argument: Any = "",
    context: Optional[Mapping[str, Any]] = None,
    card_id: Optional[str] = None,
    contact_id: int = 0,
    principal: str = "preset.booking_concierge",
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Admit one click under ``zero_retention``, render, and wipe."""

    call = parse_callback(CALLBACK_PREFIX + str(tool_id))
    if call is None:
        raise ValueError("%r is not a booking tool" % (tool_id,))
    text = "" if argument is None else str(argument)
    task_id = "preset-booking-%s" % secrets.token_hex(8)
    wire_id = card_id or card_id_for(call.tool_id, contact_id)
    box: Dict[str, Any] = {}

    def sink(data: bytes) -> None:
        box["reply"] = render_tool(
            db,
            call.tool_id,
            data.decode("utf-8"),
            context,
            card_id=wire_id,
            now_ms_value=now_ms_value,
        )

    receipt = admit_task(
        db,
        broker,
        task_id=task_id,
        policy_id=POLICY_ID,
        principal=principal,
        tool="preset.booking_concierge:" + call.tool_id,
        payload=text,
        deliver=sink,
        now_ms=now_ms_value,
    )
    reply = box.get("reply")
    if reply is None:  # pragma: no cover — admit_task calls the sink synchronously
        raise RuntimeError("zero-retention sink did not render a card")
    return {
        "task_id": task_id,
        "tool_id": call.tool_id,
        "reply": reply,
        "receipt": receipt,
        "persisted": False,
    }


def activate(eco: Any) -> Dict[str, Any]:
    """Store the two-level menu as a new revision. No push, no route, no table."""

    stored = eco.store_menu(MENU_ITEMS)
    return {
        "ok": True,
        "preset_id": PRESET_ID,
        "menu": stored.get("menu"),
        "revision": int((stored.get("menu") or {}).get("rev") or 0),
        "pushed": False,
    }


# ──────────────────────────────── self-test ────────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database
    from app.data_lifecycle.policy_engine import ZeroRetentionBroker

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def raises_value(code: str, func: Any) -> None:
        try:
            func()
        except ValueError as exc:
            check("refuses_%s" % code, str(exc) == code)
            return
        raise AssertionError("expected %r, nothing was raised" % code)

    # 2026-11-30 is a Monday; 08:00 CST (UTC+8), the moment before the demo grid.
    import datetime

    monday_ms = int(
        datetime.datetime(2026, 11, 30, 8, 0, tzinfo=booking_adapter.CST).timestamp() * 1000
    )

    built = build_menu(MENU_ITEMS)
    tops = list(built.get("items") or [])
    check("the_menu_has_exactly_three_top_level_items", len(tops) == 3)
    check(
        "the_top_level_titles_are_the_configured_ones",
        [item.get("title") for item in tops] == ["会议室预约", "行程编排", "演示说明"],
    )
    check(
        "the_room_parent_has_three_leaves",
        [sub.get("title") for sub in tops[0].get("sub") or []] == list(LEAF_TITLES[:3]),
    )
    check(
        "the_travel_parent_has_three_leaves",
        [sub.get("title") for sub in tops[1].get("sub") or []] == list(LEAF_TITLES[3:6]),
    )
    check(
        "the_demo_parent_has_two_leaves",
        [sub.get("title") for sub in tops[2].get("sub") or []] == list(LEAF_TITLES[6:]),
    )
    leaves = [sub for item in tops for sub in (item.get("sub") or [])]
    check("the_menu_has_eight_leaves", len(leaves) == 8)
    check(
        "every_leaf_names_a_known_booking_tool",
        all(parse_callback(leaf.get("payload")) is not None for leaf in leaves),
    )
    check(
        "no_menu_entry_has_a_third_level",
        all(not (entry.get("sub") or []) for entry in leaves),
    )
    check(
        "every_callback_payload_fits_the_wire_limit",
        all(len(str(entry.get("payload") or "")) <= EcoLimits.payload_chars for entry in leaves),
    )

    check("an_exact_leaf_title_matches", match_text("查询会议室空闲时段") == ToolCall("slots", ""))
    check("a_keyword_and_argument_match", match_text("预约 明天") == ToolCall("slots", "明天"))
    check("a_full_width_space_is_normalised",
          match_text("凭证\u3000pxbk1.abc.def") == ToolCall("verify", "pxbk1.abc.def"))
    check("an_ordinary_sentence_is_not_claimed", match_text("我明天想预约一个会议室聊聊") is None)
    check("an_unknown_command_is_not_claimed", match_text("预约系统") is None)
    check("booking_callbacks_are_claimed",
          claims_callback("preset:booking:pick:pxbk1.x.y") and not claims_callback("preset:utility:scrub"))

    class _Callback:
        def __init__(self, kind: str, payload: str) -> None:
            self.kind = kind
            self.payload = payload

    redacted_card = redact_inbound(_Callback("card_callback", "preset:booking:pick:pxbk1.SECRETTOKEN.sig"))
    check("a_card_callback_is_redacted_to_its_tool",
          redacted_card == ("preset:booking", CALLBACK_PREFIX + "pick"))
    redacted_text = redact_inbound(_Callback("text", ""), "预约 明天 SENTINEL-date")
    check("a_text_command_is_redacted_to_its_tool",
          redacted_text == ("preset:booking", CALLBACK_PREFIX + "slots"))
    check("an_unrelated_callback_is_not_claimed",
          redact_inbound(_Callback("card_callback", "preset:utility:scrub:x")) is None)

    check("parse_day_defaults_to_today", booking_adapter.parse_day("", now_ms_value=monday_ms) == "2026-11-30")
    check("parse_day_reads_tomorrow", booking_adapter.parse_day("明天", now_ms_value=monday_ms) == "2026-12-01")
    check("parse_day_reads_an_iso_date", booking_adapter.parse_day("2026-12-05", now_ms_value=monday_ms) == "2026-12-05")
    for code, value in (("day_invalid", "十二月一号"), ("day_in_past", "2026-11-01"), ("day_too_far", "2027-02-01")):
        try:
            booking_adapter.parse_day(value, now_ms_value=monday_ms)
        except booking_adapter.AdapterError as exc:
            check("parse_day_refuses_%s" % code, exc.code == code)
        else:
            raise AssertionError("parse_day accepted %r" % value)

    demo = booking_adapter.DemoBookingAdapter()
    weekday = booking_adapter.availability(demo, day="2026-12-01", kind="room", now_ms_value=monday_ms)
    check("the_demo_adapter_offers_four_room_slots", len(weekday) == 4)
    check("the_demo_slots_are_cst_morning_to_afternoon",
          [_cst(slot.start_ms).strftime("%H:%M") for slot in weekday] == ["09:00", "11:00", "14:00", "16:00"]
          and all(slot.end_ms - slot.start_ms == 3_600_000 for slot in weekday))
    weekend = booking_adapter.availability(demo, day="2026-12-05", kind="room", now_ms_value=monday_ms)
    check("the_demo_adapter_has_no_weekend_slots", weekend == [])
    travel = booking_adapter.availability(demo, day="2026-12-01", kind="travel", now_ms_value=monday_ms)
    check("the_demo_adapter_offers_two_travel_slots", len(travel) == 2 and travel[0].room == "行程协调员")

    # A fake merchant for the webhook adapter: records the request and signs the
    # response with the same secret, exactly as a real integration must.
    requests: List[Dict[str, Any]] = []
    secret = "webhook-test-secret-0123456789"

    def fake_transport(url: str, **kwargs: Any) -> Any:
        body = kwargs.get("body") or b""
        requests.append({"url": url, "headers": dict(kwargs.get("headers") or {}), "body": body})
        if url.endswith("/availability"):
            payload = json.dumps(
                {"ok": True, "slots": [
                    {"slot_id": "w1", "room": "外联厅", "start_ms": monday_ms + 86_400_000 + 3_600_000,
                     "end_ms": monday_ms + 86_400_000 + 7_200_000},
                ]},
                sort_keys=True, separators=(",", ":"),
            ).encode()
        else:
            payload = json.dumps({"ok": True, "merchant_ref": "m-77"}, sort_keys=True, separators=(",", ":")).encode()
        signature = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
        return type("Resp", (), {
            "status": 200,
            "headers": {"X-Popopx-Signature": signature},
            "body": payload,
        })()

    webhook = booking_adapter.WebhookBookingAdapter("https://merchant.example.test/bk", secret, transport=fake_transport)
    wh_slots = booking_adapter.availability(webhook, day="2026-12-01", kind="room", now_ms_value=monday_ms)
    check("the_webhook_adapter_parses_the_merchants_slots", len(wh_slots) == 1 and wh_slots[0].slot_id == "w1")
    request = requests[0]
    expected_sig = hmac.new(
        secret.encode(),
        str(monday_ms).encode() + b"." + request["body"],
        hashlib.sha256,
    ).hexdigest()
    check("the_webhook_request_carries_a_valid_hmac", request["headers"].get("X-Popopx-Signature") == expected_sig)
    check("the_webhook_request_names_no_follower",
          b"contact" not in request["body"] and b"queue" not in request["body"] and b"uid" not in request["body"])
    confirmation = booking_adapter.confirm(webhook, wh_slots[0], now_ms_value=monday_ms)
    check("the_webhook_confirm_returns_the_merchant_reference", confirmation.merchant_ref == "m-77")

    def bad_signature_transport(url: str, **kwargs: Any) -> Any:
        payload = b'{"ok":true,"slots":[]}'
        return type("Resp", (), {"status": 200, "headers": {"X-Popopx-Signature": "00"}, "body": payload})()

    try:
        booking_adapter.availability(
            booking_adapter.WebhookBookingAdapter("https://merchant.example.test/bk", secret,
                                                 transport=bad_signature_transport),
            day="2026-12-01", kind="room", now_ms_value=monday_ms,
        )
    except booking_adapter.AdapterError as exc:
        check("the_webhook_adapter_refuses_an_unsigned_answer", exc.code == "adapter_signature_invalid")
    else:
        raise AssertionError("an unsigned merchant answer was accepted")

    try:
        booking_adapter.WebhookBookingAdapter("https://merchant.example.test/bk", "")
    except booking_adapter.AdapterError as exc:
        check("a_webhook_adapter_without_a_secret_is_refused_at_construction",
              exc.code == "adapter_config_invalid")
    else:
        raise AssertionError("a secretless webhook adapter was constructed")

    sentinel = "booking-SENTINEL-5c1e88"
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "booking.db")
        broker = ZeroRetentionBroker()
        try:
            offer = slot_token(db, weekday[0], now_ms_value=monday_ms)
            check("an_offer_token_verifies", verify_token(db, offer, expected_kind="s", now_ms_value=monday_ms)["sid"] == weekday[0].slot_id)
            # Flip the signature's first character, not its last: the final base64
            # character carries padding bits, so a fixed "…AA" suffix is a no-op
            # whenever the random HMAC happens to end in those exact characters.
            offer_body, _, offer_sig = offer[len(TOKEN_PREFIX):].partition(".")
            tampered_offer = (TOKEN_PREFIX + offer_body + "."
                              + ("A" if offer_sig[:1] != "A" else "B") + offer_sig[1:])
            check("the_tampered_offer_really_differs", tampered_offer != offer)
            raises_value("token_bad_signature",
                         lambda: verify_token(db, tampered_offer, expected_kind="s", now_ms_value=monday_ms))
            raises_value("token_wrong_kind", lambda: verify_token(db, offer, expected_kind="r", now_ms_value=monday_ms))
            raises_value("token_expired",
                         lambda: verify_token(db, offer, expected_kind="s", now_ms_value=monday_ms + SLOT_TTL_MS + 1))
            raises_value("token_malformed", lambda: verify_token(db, "pxbk1.only-one-part", expected_kind="s",
                                                                 now_ms_value=monday_ms))

            slots_reply = render_tool(db, "slots", DEMO_ARG, card_id="booking-slots-1", now_ms_value=monday_ms)
            check("the_slots_card_is_standard_style", slots_reply.style == "standard")
            actions = list(slots_reply.card.get("actions") or [])
            action_payloads = [str(entry.get("payload") or "") for entry in actions]
            check("the_slots_card_draws_one_button_per_slot",
                  len(action_payloads) == len(weekday) <= EcoLimits.max_actions)
            check("every_slot_button_carries_an_offer_token",
                  all(payload.startswith(CALLBACK_PREFIX + "pick:pxbk1.") for payload in action_payloads))
            check("every_slot_button_payload_fits_the_wire_limit",
                  all(len(payload) <= EcoLimits.payload_chars for payload in action_payloads))
            check("the_slots_card_body_keeps_at_most_eight_fields",
                  len(slots_reply.card.get("fields") or []) <= EcoLimits.max_fields)
            first_token = action_payloads[0][len(CALLBACK_PREFIX) + len("pick:"):]
            receipt_reply = render_tool(db, "pick", first_token, card_id="booking-pick-1", now_ms_value=monday_ms + 1_000)
            check("picking_a_slot_returns_a_receipt_card", receipt_reply.style == "receipt")
            receipt_fields = {field.get("k") for field in (receipt_reply.card.get("fields") or [])}
            check("the_receipt_card_names_the_merchant_and_the_slot",
                  {"会议室", "时段", "商家确认编号", "回执指纹"} <= receipt_fields)
            verify_payload = str((receipt_reply.card.get("actions") or [{}])[0].get("payload") or "")
            check("the_receipt_card_offers_a_verification_button",
                  verify_payload.startswith(CALLBACK_PREFIX + "verify:pxbk1."))
            receipt_verified = render_tool(
                db, "verify", verify_payload[len(CALLBACK_PREFIX) + len("verify:"):],
                card_id="booking-verify-1", now_ms_value=monday_ms + 2_000,
            )
            check("the_receipt_verifies_from_its_own_button",
                  receipt_verified.style == "security"
                  and any(field.get("v") == "有效" for field in receipt_verified.card.get("fields") or []))
            expired_pick = render_tool(db, "pick", first_token, card_id="booking-expired-1",
                                       now_ms_value=monday_ms + SLOT_TTL_MS + 1)
            check("an_expired_offer_renders_a_named_refusal",
                  expired_pick.style == "security"
                  and any(field.get("v") == "token_expired" for field in expired_pick.card.get("fields") or []))

            outcome = run_click(
                db, broker,
                tool_id="slots",
                argument="明天 " + sentinel,
                context={},
                card_id="booking-run-1",
                contact_id=42,
                now_ms_value=monday_ms,
            )
            check("a_click_returns_a_card_and_a_zero_retention_receipt",
                  outcome["receipt"].get("persisted") is False and outcome["persisted"] is False)
            check("the_zero_retention_buffer_is_gone_after_the_click", broker.active_tasks() == 0)
            check("the_click_writes_no_card",
                  (db.query_one("SELECT COUNT(*) AS n FROM cards") or {"n": 0})["n"] == 0)
            check("the_click_writes_no_outbox_row",
                  (db.query_one("SELECT COUNT(*) AS n FROM outbox") or {"n": 0})["n"] == 0)
            audit_rows = db.query("SELECT * FROM data_lifecycle_audit ORDER BY id")
            check("the_click_writes_one_metadata_only_audit_row", len(audit_rows) == 1)
            check("the_audit_row_names_the_tool_not_the_argument",
                  audit_rows[0]["tool"] == "preset.booking_concierge:slots"
                  and sentinel not in str(dict(audit_rows[0])))
            stored_key = db.get_setting(RECEIPT_KEY_SETTING)
            check("the_receipt_key_is_persisted_as_one_setting",
                  isinstance(stored_key, str) and len(b64_decode_lenient(stored_key)) == 32)
            check("the_receipt_key_is_not_regenerated_between_calls",
                  _receipt_key(db) == _receipt_key(db))

            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            files = sorted(Path(tmp).glob("booking.db*"))
            raw = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_argument_is_absent_from_every_database_file", sentinel.encode() not in raw)
            check("the_offer_token_is_absent_from_every_database_file", first_token.encode() not in raw)
            db.execute(
                "INSERT INTO data_lifecycle_audit"
                " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
                " VALUES ('control', '', 'control', 'ephemeral', 'admit', 200, 1)"
            )
            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            raw_control = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_database_byte_scan_finds_a_written_control_string", b"control" in raw_control)
        finally:
            db.close()

    check("the_preset_description_names_zero_retention", "zero_retention" in DESCRIPTION)
    check("the_menu_and_the_tool_catalog_agree",
          {parse_callback(leaf.get("payload")).tool_id for leaf in leaves} <= set(TOOL_IDS))
    return checks
