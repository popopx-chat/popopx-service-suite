# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""POPOPX 实用工具服务号 — the official zero-retention utility preset.

The menu is the product contract: three top-level items, five leaves for privacy
and security, and three links into the ecosystem. Every leaf is a **local**
computation; nothing here opens a socket, calls the node or writes the argument
to disk.

The lifetime of one click is deliberately short and auditable:

1. ``InboundRouter`` redacts the raw message before its ``callbacks`` audit row
   is written (``redact_inbound`` in this module).
2. ``run_click`` admits the argument under the built-in ``zero_retention``
   policy, whose broker keeps it in a process-memory bytearray only.
3. The delivery sink receives the bytes, renders a card, and the broker wipes its
   buffer **before** this function returns.
4. The frame is sent with ``EcoService.deliver_ephemeral``: no ``cards`` row, no
   ``outbox`` row, no charge, and no queue while the node is offline. A
   zero-retention answer that lands in the outbox is not zero-retention.

The only durable trace of a click is the metadata-only audit row written by
``admit_task`` (task id, tool id, mode, status) plus the redacted callback row.
Neither contains the argument, the cleaned URL or a digest of it.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from app.crypto_service import (
    EcoLimits,
    b64_url,
    build_action,
    build_card,
    build_menu,
    frame_service_card,
    now_ms,
)
from app.data_lifecycle.policy_engine import admit_task

PRESET_ID = "popopx_utility_service"
TITLE = "POPOPX 实用工具服务号"
DESCRIPTION = (
    "3x5 两级菜单；URL 追踪参数剥离、文本 SHA-256 校验、一次性加盐备忘指纹；"
    "全部本地计算，强制 zero_retention，不写卡片/任务/外发队列。"
)

CALLBACK_PREFIX = "preset:utility:"
MENU_SERVICE = "presets.utility_service"
POLICY_ID = "zero_retention"

HELP_ARG = "~help"
DEMO_ARG = "~demo"

TRACKING_EXACT = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "msclkid",
        "yclid",
        "twclid",
        "igshid",
        "mc_cid",
        "mc_eid",
        "_ga",
        "_gl",
        "_hsenc",
        "_hsmi",
        "hsctatracking",
        "vero_id",
        "oly_anon_id",
        "oly_enc_id",
        "wickedid",
        "srsltid",
        "mkt_tok",
        "spm",
        "scm",
    }
)
TRACKING_PREFIXES = ("utm_", "pk_", "mtm_", "hsa_", "matomo_")

DEMO_INPUT = {
    "scrub": (
        "https://shop.example.com/item/42"
        "?utm_source=newsletter&utm_medium=email&id=42&fbclid=demo#reviews"
    ),
    "memo": "示例备忘：周五 18:00 前完成备份",
    "checksum": "POPOPX",
}

#: The exact leaf titles the brief specifies. The order is the order the phone
#: draws; changing it changes the product, so it is asserted in the self-test.
LEAF_TITLES: Tuple[str, ...] = (
    "隐私文本净化（去追踪参数）",
    "临时加密备忘",
    "二维码名片说明",
    "查看当前中继连接状态",
    "零知识频道介绍",
    "了解 Mac Node",
    "了解 Bot Studio",
    "开源与安全报告",
)

TOOL_IDS: Tuple[str, ...] = (
    "privacy_overview",
    "security_overview",
    "eco_overview",
    "scrub",
    "memo",
    "qrcard",
    "relay",
    "zk_intro",
    "mac_node",
    "bot_studio",
    "oss_security",
    "checksum",
)


def _callback(tool_id: str, argument: str = "") -> Dict[str, Any]:
    payload = CALLBACK_PREFIX + tool_id
    if argument:
        payload += ":" + argument
    if len(payload) > EcoLimits.payload_chars:
        payload = CALLBACK_PREFIX + tool_id
    # `build_menu_item` reads the flattened wire spelling (`action` is the kind
    # string), not `build_action`'s keyword spelling (`kind`). The two are one
    # letter apart and the wrong one is refused at build time, which is why this
    # helper is the only place in the preset that writes a menu action.
    return {"action_id": "run", "title": "打开", "action": "callback", "payload": payload}


def _leaf(title: str, tool_id: str) -> Dict[str, Any]:
    return {"title": title, "kind": "click", "action": _callback(tool_id)}


#: ``build_menu`` refuses a third level and more than five sub-items; both rules
#: are the client's, not this module's. The parent entries carry their own action
#: so a tap on "隐私工具" still answers instead of doing nothing.
MENU_ITEMS: Tuple[Dict[str, Any], ...] = (
    {
        "title": "隐私工具",
        "kind": "click",
        "action": _callback("privacy_overview"),
        "sub_items": [
            _leaf("隐私文本净化（去追踪参数）", "scrub"),
            _leaf("临时加密备忘", "memo"),
            _leaf("二维码名片说明", "qrcard"),
        ],
    },
    {
        "title": "安全体检",
        "kind": "click",
        "action": _callback("security_overview"),
        "sub_items": [
            _leaf("查看当前中继连接状态", "relay"),
            _leaf("零知识频道介绍", "zk_intro"),
        ],
    },
    {
        "title": "生态导航",
        "kind": "click",
        "action": _callback("eco_overview"),
        "sub_items": [
            _leaf("了解 Mac Node", "mac_node"),
            _leaf("了解 Bot Studio", "bot_studio"),
            _leaf("开源与安全报告", "oss_security"),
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


@dataclass(frozen=True)
class ScrubResult:
    ok: bool
    original: str
    cleaned: str
    removed: Tuple[str, ...] = ()
    error: str = ""


def is_tracking_parameter(name: str) -> bool:
    key = str(name or "").strip().lower()
    if not key:
        return False
    return key in TRACKING_EXACT or any(key.startswith(prefix) for prefix in TRACKING_PREFIXES)


def strip_tracking_parameters(raw: Any, *, max_chars: int = 1800) -> ScrubResult:
    """Remove campaign/referrer parameters, preserving everything else byte-for-byte.

    The query is split and joined as *raw* pairs rather than through
    ``parse_qsl``/``urlencode``: re-encoding would normalise ``+``, ``%20`` and
    repeated keys, and a cleaned URL that no longer opens the original page is
    not a privacy tool. The fragment is kept: in a single-page app it is often
    part of the address the user meant to share.
    """

    text = str(raw or "").strip()
    if not text:
        return ScrubResult(False, "", "", error="empty")
    if len(text) > max_chars:
        return ScrubResult(False, text, "", error="too_long")
    if any(ch.isspace() for ch in text):
        return ScrubResult(False, text, "", error="whitespace")
    try:
        parts = urlsplit(text)
    except (ValueError, UnicodeError):
        return ScrubResult(False, text, "", error="unparseable")
    if parts.scheme.lower() not in ("http", "https"):
        return ScrubResult(False, text, "", error="not_http")
    if not parts.netloc:
        return ScrubResult(False, text, "", error="no_host")

    kept: List[str] = []
    removed: List[str] = []
    for pair in parts.query.split("&") if parts.query else ():
        if not pair:
            continue
        name = unquote_plus(pair.split("=", 1)[0])
        if is_tracking_parameter(name):
            removed.append(name)
        else:
            kept.append(pair)
    cleaned = urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(kept), parts.fragment))
    return ScrubResult(True, text, cleaned, tuple(removed))


def text_checksum(text: Any) -> Dict[str, Any]:
    data = str(text or "").encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    return {
        "sha256": digest,
        "short": digest[:16],
        "chars": len(str(text or "")),
        "bytes": len(data),
    }


def memo_fingerprint(text: Any) -> Dict[str, Any]:
    """A one-way, per-call salted fingerprint — never a ciphertext.

    The menu label is "临时加密备忘" because that is the brief's product name, but
    the honest operation is a fingerprint: without the memo there is nothing to
    encrypt to, and inventing a passphrase-protected blob the gateway cannot
    open would be a worse promise. The salt travels with the receipt only; the
    gateway keeps neither it nor the memo.
    """

    raw = str(text or "")
    salt = secrets.token_bytes(16)
    digest = hmac.new(salt, raw.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "salt_b64": b64_url(salt),
        "fingerprint": digest,
        "short": digest[:16],
        "chars": len(raw),
    }


def parse_callback(payload: Any) -> Optional[ToolCall]:
    text = str(payload or "")
    if not text.startswith(CALLBACK_PREFIX):
        return None
    rest = text[len(CALLBACK_PREFIX):]
    tool_id, sep, argument = rest.partition(":")
    if tool_id not in TOOL_IDS:
        return None
    return ToolCall(tool_id, argument if sep else "")


def claims_text(text: Any) -> bool:
    return match_text(text) is not None


def match_text(text: Any) -> Optional[ToolCall]:
    """Claim only an exact leaf title, or ``keyword <argument>``.

    A substring rule would be wrong in Chinese (no word boundaries) and would
    steal ordinary sentences from the AI plugin, so every match here is anchored:
    the whole string is a title, or the string starts with one of three short
    keywords followed by whitespace. The argument is everything after the first
    whitespace, with full-width spaces normalised — a phone keyboard produces
    them constantly.
    """

    cleaned = str(text or "").replace("\u3000", " ").strip()
    if not cleaned:
        return None
    for title, tool_id in (
        ("隐私文本净化（去追踪参数）", "scrub"),
        ("临时加密备忘", "memo"),
        ("二维码名片说明", "qrcard"),
        ("查看当前中继连接状态", "relay"),
        ("零知识频道介绍", "zk_intro"),
        ("了解 Mac Node", "mac_node"),
        ("了解 Bot Studio", "bot_studio"),
        ("开源与安全报告", "oss_security"),
    ):
        if cleaned == title:
            return ToolCall(tool_id, "")
    for keyword, tool_id in (("净化", "scrub"), ("备忘", "memo"), ("校验", "checksum")):
        if cleaned == keyword:
            return ToolCall(tool_id, "")
        if cleaned.startswith(keyword + " "):
            argument = cleaned[len(keyword) + 1:].strip()
            if argument:
                return ToolCall(tool_id, argument)
    return None


def redact_inbound(callback: Any, text: Any = "") -> Optional[Tuple[str, str]]:
    """Return ``(marker, payload)`` safe to persist for a utility message.

    Called by ``InboundRouter._record`` *before* the ``callbacks`` row exists.
    ``None`` means "not this preset's message". The original text never reaches
    the database — not in ``raw``, not in ``payload``, not in the 24-character
    marker.
    """

    kind = str(getattr(callback, "kind", "") or "")
    payload = str(getattr(callback, "payload", "") or "")
    if kind == "card_callback":
        call = parse_callback(payload)
        if call is None:
            return None
        return ("preset:utility", CALLBACK_PREFIX + call.tool_id)
    if kind == "text":
        call = match_text(text)
        if call is None:
            return None
        return ("preset:utility", CALLBACK_PREFIX + call.tool_id)
    return None


def _now(now_ms_value: Optional[int] = None) -> int:
    return int(now_ms_value) if now_ms_value is not None else now_ms()


def _utc_stamp(timestamp_ms: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(timestamp_ms) / 1000.0))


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
    return ("utility-%s-%d-%s" % (tool_id, int(contact_id), suffix))[: EcoLimits.card_id_chars]


def render_tool(
    tool_id: str,
    argument: Any,
    context: Optional[Mapping[str, Any]] = None,
    *,
    card_id: str = "utility-preview",
    now_ms_value: Optional[int] = None,
) -> ToolReply:
    """Render one tool answer as a wire card. Total: unknown input gets a card.

    ``~help`` and ``~demo`` are reserved because a card button cannot know
    whether the user has typed something yet. An empty argument is always the
    guide; a supplied argument is the operation.
    """

    ctx: Mapping[str, Any] = context or {}
    tool = str(tool_id or "")
    arg = "" if argument is None else str(argument)
    if arg == HELP_ARG:
        arg = ""
    elif arg == DEMO_ARG:
        arg = DEMO_INPUT.get(tool, "")

    if tool == "scrub":
        if not arg:
            return _reply(
                tool,
                _card(
                    card_id,
                    "隐私文本净化：使用说明",
                    style="standard",
                    body=(
                        "发送「净化 <链接>」，服务号会移除 utm_*、fbclid、gclid、"
                        "mc_cid 等追踪参数，保留其余参数与锚点。链接只在进程内存中处理，"
                        "不写数据库，也不进入离线队列。"
                    ),
                    fields=[
                        {"k": "示例", "v": "净化 https://example.com/a?utm_source=x&id=1"},
                        {"k": "策略", "v": "zero_retention（仅内存）"},
                        {"k": "外发", "v": "不调用任何外部服务"},
                    ],
                    actions=[
                        build_action(
                            action_id="demo",
                            title="查看示例回执",
                            kind="callback",
                            payload=CALLBACK_PREFIX + "scrub:" + DEMO_ARG,
                        )
                    ],
                    updated_at_ms=now_ms_value,
                ),
            )
        result = strip_tracking_parameters(arg)
        if not result.ok:
            reason = {
                "empty": "没有收到链接",
                "too_long": "链接超过 1800 字符",
                "whitespace": "链接中包含空白字符",
                "unparseable": "无法解析这个链接",
                "not_http": "只接受 http(s) 链接",
                "no_host": "链接缺少主机名",
            }.get(result.error, "无法处理这个链接")
            return _reply(
                tool,
                _card(
                    card_id,
                    "隐私净化：输入未通过检查",
                    style="security",
                    body="%s。请检查后重试；本次输入已经随内存缓冲区一起擦除。" % reason,
                    fields=[
                        {"k": "检查结果", "v": "未净化"},
                        {"k": "存储", "v": "未写入数据库"},
                    ],
                    actions=[
                        build_action(
                            action_id="guide",
                            title="查看使用说明",
                            kind="callback",
                            payload=CALLBACK_PREFIX + "scrub",
                        )
                    ],
                    updated_at_ms=now_ms_value,
                ),
            )
        removed_text = "、".join(result.removed) if result.removed else "无"
        return _reply(
            tool,
            _card(
                card_id,
                "隐私净化回执",
                style="receipt",
                body=(
                    "已移除 %d 个追踪参数：%s。\n净化结果：%s\n\n"
                    "该链接只在本次内存中处理，未写入数据库，也未进入离线队列。"
                    % (len(result.removed), removed_text, result.cleaned)
                ),
                fields=[
                    {"k": "移除数量", "v": str(len(result.removed))},
                    {"k": "变更", "v": "已净化" if result.removed else "无需净化"},
                    {"k": "存储", "v": "未落库"},
                ],
                actions=[
                    build_action(
                        action_id="checksum",
                        title="校验一个文本",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "checksum",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "checksum":
        if not arg:
            return _reply(
                tool,
                _card(
                    card_id,
                    "文本 SHA-256 校验",
                    style="standard",
                    body=(
                        "发送「校验 <文本>」，服务号在本地计算 UTF-8 的 SHA-256 摘要。"
                        "文本不会离开这台网关，也不会写入数据库；回执只包含摘要与长度。"
                    ),
                    fields=[
                        {"k": "算法", "v": "SHA-256（UTF-8）"},
                        {"k": "依赖", "v": "Python 标准库"},
                        {"k": "存储", "v": "仅内存"},
                    ],
                    actions=[
                        build_action(
                            action_id="demo",
                            title="查看示例回执",
                            kind="callback",
                            payload=CALLBACK_PREFIX + "checksum:" + DEMO_ARG,
                        )
                    ],
                    updated_at_ms=now_ms_value,
                ),
            )
        digest = text_checksum(arg)
        return _reply(
            tool,
            _card(
                card_id,
                "文本校验回执",
                style="receipt",
                body="已在本地计算摘要。原文未保存，回执无法还原原文。",
                fields=[
                    {"k": "SHA-256", "v": digest["sha256"], "mono": True},
                    {"k": "短摘要", "v": digest["short"], "mono": True},
                    {"k": "字符数", "v": str(digest["chars"])},
                    {"k": "字节数", "v": str(digest["bytes"])},
                    {"k": "存储", "v": "未落库"},
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "memo":
        if not arg:
            return _reply(
                tool,
                _card(
                    card_id,
                    "临时加密备忘：使用说明",
                    style="standard",
                    body=(
                        "发送「备忘 <内容>」，服务号会立即计算一个一次性加盐指纹作为回执。"
                        "网关不保存备忘内容、盐或指纹；指纹无法还原原文。"
                        "需要真正保密的备忘，请使用你自己的密码管理器。"
                    ),
                    fields=[
                        {"k": "操作", "v": "HMAC-SHA256 + 一次性随机盐"},
                        {"k": "可还原", "v": "否"},
                        {"k": "存储", "v": "仅内存，交付后清零"},
                    ],
                    actions=[
                        build_action(
                            action_id="demo",
                            title="查看示例回执",
                            kind="callback",
                            payload=CALLBACK_PREFIX + "memo:" + DEMO_ARG,
                        )
                    ],
                    updated_at_ms=now_ms_value,
                ),
            )
        fingerprint = memo_fingerprint(arg)
        return _reply(
            tool,
            _card(
                card_id,
                "临时备忘回执",
                style="receipt",
                body="已生成一次性加盐指纹。原文与盐都没有写入数据库；离开本条消息后无法还原。",
                fields=[
                    {"k": "指纹", "v": fingerprint["short"], "mono": True},
                    {"k": "盐", "v": fingerprint["salt_b64"], "mono": True},
                    {"k": "字符数", "v": str(fingerprint["chars"])},
                    {"k": "存储", "v": "未落库"},
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "qrcard":
        return _reply(
            tool,
            _card(
                card_id,
                "二维码名片说明",
                style="standard",
                body=(
                    "POPOPX 的名片二维码承载的是联系地址或频道公开 URI，不包含手机号、"
                    "邮箱或设备标识。扫码只会打开本地客户端并导入地址；服务号不会上传"
                    "或保存你扫到的内容。"
                ),
                fields=[
                    {"k": "内容", "v": "联系地址 / 频道公开 URI"},
                    {"k": "身份信息", "v": "不含手机号、邮箱、设备标识"},
                    {"k": "校验", "v": "频道 URI 内含公钥与密钥代"},
                ],
                actions=[
                    build_action(
                        action_id="zk",
                        title="零知识频道怎么工作",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "zk_intro",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "relay":
        connected = bool(ctx.get("node_connected"))
        service_id = str(ctx.get("service_id") or "popopx.service")[:60]
        stamp = _utc_stamp(_now(now_ms_value))
        return _reply(
            tool,
            _card(
                card_id,
                "中继连接体检",
                style="security",
                body=(
                    "中继链路正常，菜单与卡片可以即时送达。"
                    if connected
                    else "中继链路当前未连接；普通消息会排队，但零存储工具的回执不会被排队或落库。"
                ),
                fields=[
                    {"k": "中继链路", "v": "已连接" if connected else "未连接"},
                    {"k": "服务标识", "v": service_id},
                    {"k": "零存储工具", "v": "仅内存，交付即擦除"},
                    {"k": "检查时间", "v": stamp},
                ],
                actions=[
                    build_action(
                        action_id="refresh",
                        title="重新体检",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "relay",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "security_overview":
        connected = bool(ctx.get("node_connected"))
        active = bool(ctx.get("official_channel_active"))
        return _reply(
            tool,
            _card(
                card_id,
                "安全体检总览",
                style="security",
                body="四项检查全部在本地完成，不会向外部服务发送探测请求。",
                fields=[
                    {"k": "中继链路", "v": "已连接" if connected else "未连接"},
                    {"k": "工具策略", "v": "zero_retention（不落库）"},
                    {"k": "官方频道", "v": "已启用" if active else "未启用"},
                    {"k": "开源许可", "v": "AGPL-3.0-only"},
                ],
                actions=[
                    build_action(
                        action_id="relay",
                        title="查看中继详情",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "relay",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "oss_security":
        return _reply(
            tool,
            _card(
                card_id,
                "开源与安全报告",
                style="security",
                body=(
                    "网关以 AGPL-3.0-only 开源，安全模型建立在三条可核对的边界上："
                    "数据库只保存服务运行所需的最小元数据；频道密钥由你的节点中继；"
                    "零存储工具的输入从不落盘。"
                ),
                fields=[
                    {"k": "许可证", "v": "AGPL-3.0-only"},
                    {"k": "频道加密", "v": "Ed25519 + ChaCha20-Poly1305"},
                    {"k": "数据策略", "v": "零存储输入 + 最小元数据"},
                    {"k": "审计入口", "v": "本地日志 / callbacks 元数据"},
                ],
                actions=[
                    build_action(
                        action_id="relay",
                        title="查看当前安全状态",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "relay",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "zk_intro":
        active = bool(ctx.get("official_channel_active"))
        epoch = int(ctx.get("channel_epoch") or 0)
        actions: List[Dict[str, Any]] = []
        if active:
            actions.append(
                build_action(
                    action_id="subscribe",
                    title="订阅官方频道",
                    kind="callback",
                    payload="preset:official:subscribe",
                )
            )
        actions.append(
            build_action(
                action_id="report",
                title="查看开源安全报告",
                kind="callback",
                payload=CALLBACK_PREFIX + "oss_security",
            )
        )
        return _reply(
            tool,
            _card(
                card_id,
                "零知识频道介绍",
                style="standard",
                body=(
                    "频道消息用 popopx.channel.enc.v1 端到端加密：Ed25519 身份签名，"
                    "ChaCha20-Poly1305 按代密钥加密消息。服务端只转发密文；订阅动作不写"
                    "成员表，也不告诉你订阅了哪个频道。"
                ),
                fields=[
                    {"k": "协议", "v": "popopx.channel.enc.v1"},
                    {"k": "身份", "v": "Ed25519"},
                    {"k": "消息", "v": "ChaCha20-Poly1305"},
                    {"k": "当前密钥代", "v": str(epoch) if epoch else "未启用"},
                ],
                actions=actions,
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "mac_node":
        return _reply(
            tool,
            _card(
                card_id,
                "了解 Mac Node",
                style="standard",
                body=(
                    "Mac Node 把 SimpleX 节点和 POPOPX 网关装在同一台 Mac 上：安装脚本"
                    "注册 launchd 常驻服务，默认只监听 127.0.0.1，数据与密钥留在本机。"
                    "需要给局域网内的手机使用时，再显式开启 LAN 监听。"
                ),
                fields=[
                    {"k": "形态", "v": "自托管 Python 网关"},
                    {"k": "默认监听", "v": "127.0.0.1:8080"},
                    {"k": "数据", "v": "本机 SQLite + 本机密钥"},
                    {"k": "常驻", "v": "launchd（无 Docker）"},
                ],
                actions=[
                    build_action(
                        action_id="report",
                        title="查看开源安全报告",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "oss_security",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "bot_studio":
        return _reply(
            tool,
            _card(
                card_id,
                "了解 Bot Studio",
                style="standard",
                body=(
                    "Bot Studio 用菜单、服务卡片和加密频道组织一个机器人的对外界面。"
                    "本服务号就是它的一个开箱即用样例：3x5 两级菜单、三种卡片样式、"
                    "零存储工具，以及一个不记录订阅者的官方频道。"
                ),
                fields=[
                    {"k": "组成", "v": "菜单 + 卡片 + 频道"},
                    {"k": "依赖", "v": "SimpleX 节点 + 本网关"},
                    {"k": "部署", "v": "Mac / Ubuntu / 容器"},
                ],
                actions=[
                    build_action(
                        action_id="node",
                        title="了解 Mac Node",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "mac_node",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "privacy_overview":
        return _reply(
            tool,
            _card(
                card_id,
                "隐私工具",
                style="standard",
                body="三个工具都在网关进程内完成计算，输入不落盘、不外发；回执发送后即擦除内存缓冲区。",
                fields=[
                    {"k": "净化", "v": "移除 URL 追踪参数"},
                    {"k": "备忘", "v": "一次性加盐指纹，不可还原"},
                    {"k": "二维码", "v": "说明名片与频道 URI 的边界"},
                ],
                actions=[
                    build_action(
                        action_id="scrub",
                        title="打开隐私文本净化",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "scrub",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    if tool == "eco_overview":
        return _reply(
            tool,
            _card(
                card_id,
                "生态导航",
                style="standard",
                body="从本机节点到机器人工作台，再到开源安全报告；每一项都可以在自有服务器上复现。",
                fields=[
                    {"k": "Mac Node", "v": "本机常驻网关"},
                    {"k": "Bot Studio", "v": "菜单 / 卡片 / 频道"},
                    {"k": "安全报告", "v": "许可证与加密边界"},
                ],
                actions=[
                    build_action(
                        action_id="node",
                        title="了解 Mac Node",
                        kind="callback",
                        payload=CALLBACK_PREFIX + "mac_node",
                    )
                ],
                updated_at_ms=now_ms_value,
            ),
        )

    return _reply(
        "unknown",
        _card(
            card_id,
            "未知工具",
            style="standard",
            body="这个入口不属于实用工具服务号。请从底部菜单重新选择。",
            fields=[{"k": "状态", "v": "未执行任何操作"}],
            updated_at_ms=now_ms_value,
        ),
    )


def run_click(
    db: Any,
    broker: Any,
    *,
    tool_id: str,
    argument: Any = "",
    context: Optional[Mapping[str, Any]] = None,
    card_id: Optional[str] = None,
    contact_id: int = 0,
    principal: str = "preset.utility_service",
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Admit one click under ``zero_retention``, render, and wipe.

    The argument is handed to the broker as bytes and is *not* captured by the
    sink closure: the sink reads the broker's buffer, so the only reference that
    survives the call is the receipt, which contains no input. The task id is
    random and the audit row's ``tool`` is the tool id, never the argument.
    """

    call = parse_callback(CALLBACK_PREFIX + str(tool_id))
    if call is None:
        raise ValueError("%r is not a utility tool" % (tool_id,))
    text = "" if argument is None else str(argument)
    task_id = "preset-utility-%s" % secrets.token_hex(8)
    wire_id = card_id or card_id_for(call.tool_id, contact_id)
    box: Dict[str, Any] = {}

    def sink(data: bytes) -> None:
        box["reply"] = render_tool(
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
        tool="preset.utility_service:" + call.tool_id,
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
    """Store the 3x5 menu, as a new revision. No push, no route, no table."""

    stored = eco.store_menu(MENU_ITEMS)
    return {
        "ok": True,
        "preset_id": PRESET_ID,
        "menu": stored.get("menu"),
        "revision": int((stored.get("menu") or {}).get("rev") or 0),
        "pushed": False,
    }


def self_test() -> List[str]:
    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    built = build_menu(MENU_ITEMS)
    tops = list(built.get("items") or [])
    check("the_menu_has_exactly_three_top_level_items", len(tops) == 3)
    check(
        "the_top_level_titles_are_the_configured_ones",
        [item.get("title") for item in tops] == ["隐私工具", "安全体检", "生态导航"],
    )
    check(
        "the_privacy_parent_has_three_leaves",
        [sub.get("title") for sub in tops[0].get("sub") or []] == list(LEAF_TITLES[:3]),
    )
    check(
        "the_security_parent_has_two_leaves",
        [sub.get("title") for sub in tops[1].get("sub") or []] == list(LEAF_TITLES[3:5]),
    )
    check(
        "the_eco_parent_has_three_leaves",
        [sub.get("title") for sub in tops[2].get("sub") or []] == list(LEAF_TITLES[5:]),
    )
    leaves = [sub for item in tops for sub in (item.get("sub") or [])]
    check("the_menu_has_eight_leaves", len(leaves) == 8)
    check(
        "every_leaf_names_a_known_local_tool",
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
    check(
        "the_two_style_tools_and_their_guides_cover_all_three_card_styles",
        {render_tool("scrub", DEMO_ARG).style, render_tool("qrcard", "").style, render_tool("relay", "").style}
        == {"receipt", "standard", "security"},
    )
    check(
        "every_rendered_frame_is_a_single_eco_card",
        all(
            reply.frame.startswith("::POPOPX_ECO::") and '"t":"sc"' in reply.frame
            for reply in (
                render_tool("scrub", DEMO_ARG),
                render_tool("memo", DEMO_ARG),
                render_tool("checksum", DEMO_ARG),
                render_tool("relay", ""),
            )
        ),
    )

    demo = strip_tracking_parameters(DEMO_INPUT["scrub"])
    check("the_demo_url_is_scrubbed", demo.ok)
    check(
        "the_tracking_parameters_are_removed_by_name",
        set(demo.removed) == {"utm_source", "utm_medium", "fbclid"},
    )
    check("the_business_parameter_survives", "id=42" in demo.cleaned)
    check("the_fragment_survives", demo.cleaned.endswith("#reviews"))
    check("the_question_mark_survives_when_a_parameter_remains", "?" in demo.cleaned.split("#")[0])
    stripped = strip_tracking_parameters("https://example.com/p?utm_source=x&fbclid=y")
    check("a_tracking_only_query_loses_the_question_mark", stripped.cleaned == "https://example.com/p")
    check(
        "a_non_http_url_is_refused_without_echoing_it_in_an_error_code",
        strip_tracking_parameters("javascript:alert(1)").error == "not_http",
    )
    check(
        "a_url_with_a_tracking_parameter_in_its_path_is_not_mangled",
        strip_tracking_parameters("https://example.com/utm_source/x?utm_source=y").cleaned
        == "https://example.com/utm_source/x",
    )

    digest = text_checksum("POPOPX")
    check(
        "the_text_checksum_is_sha256_over_utf8",
        digest["sha256"] == hashlib.sha256("POPOPX".encode("utf-8")).hexdigest(),
    )
    first = memo_fingerprint("same")
    second = memo_fingerprint("same")
    check("the_memo_fingerprint_is_salted_per_call", first["fingerprint"] != second["fingerprint"])
    check("the_memo_fingerprint_is_not_a_bare_sha256", first["fingerprint"] != text_checksum("same")["sha256"])
    check(
        "the_memo_receipt_does_not_contain_the_memo",
        "周五 18:00" not in render_tool("memo", DEMO_INPUT["memo"]).frame,
    )
    check(
        "an_unknown_tool_renders_a_standard_card_instead_of_raising",
        render_tool("no-such-tool", "x").style == "standard",
    )
    check(
        "the_help_sentinel_renders_a_guide_instead_of_a_receipt",
        render_tool("scrub", HELP_ARG).style == "standard",
    )
    check("an_empty_argument_renders_a_guide", render_tool("checksum", "").style == "standard")

    typed = match_text("净化 https://example.com/a?utm_source=x")
    check("a_typed_command_keeps_its_argument", typed is not None and typed.argument.startswith("https://"))
    check(
        "an_exact_leaf_title_opens_the_guide_with_no_argument",
        match_text("隐私文本净化（去追踪参数）") == ToolCall("scrub", ""),
    )
    check(
        "a_full_width_space_separates_the_command",
        match_text("校验\u3000abc") == ToolCall("checksum", "abc"),
    )
    check("an_ordinary_sentence_is_not_claimed", match_text("你好，帮我看看这个") is None)
    check(
        "a_menu_click_payload_is_claimed_and_its_argument_is_kept",
        parse_callback(CALLBACK_PREFIX + "scrub:https://e.com") == ToolCall("scrub", "https://e.com"),
    )
    check(
        "a_callback_from_another_preset_is_not_claimed",
        parse_callback("preset:official:subscribe") is None,
    )
    check(
        "the_redactor_turns_a_typed_url_into_a_tool_only_payload",
        redact_inbound(type("C", (), {"kind": "text", "payload": "净化 https://e.com?utm_source=x"})(),
                       "净化 https://e.com?utm_source=x")
        == ("preset:utility", CALLBACK_PREFIX + "scrub"),
    )

    import tempfile
    from pathlib import Path

    from app.database import Database
    from app.data_lifecycle.policy_engine import ZeroRetentionBroker

    sentinel = "zdr-SENTINEL-7f3a9c"
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "utility.db")
        broker = ZeroRetentionBroker()
        try:
            outcome = run_click(
                db,
                broker,
                tool_id="scrub",
                argument="https://example.com/p?utm_source=%s&id=7" % sentinel,
                context={"node_connected": True},
                card_id="utility-test-1",
                contact_id=42,
            )
            check("a_click_returns_a_receipt_style_card", outcome["reply"].style == "receipt")
            check("a_click_reports_the_zero_retention_receipt", outcome["receipt"].get("persisted") is False)
            check("the_zero_retention_buffer_is_gone_after_the_click", broker.active_tasks() == 0)
            check(
                "the_click_writes_no_data_lifecycle_task",
                (db.query_one("SELECT COUNT(*) AS n FROM data_lifecycle_tasks") or {"n": 0})["n"] == 0,
            )
            audit_rows = db.query("SELECT * FROM data_lifecycle_audit ORDER BY id")
            check("the_click_writes_one_metadata_only_audit_row", len(audit_rows) == 1)
            check(
                "the_audit_row_does_not_contain_the_argument",
                sentinel not in str(dict(audit_rows[0])),
            )
            check(
                "the_click_writes_no_card",
                (db.query_one("SELECT COUNT(*) AS n FROM cards") or {"n": 0})["n"] == 0,
            )
            check(
                "the_click_writes_no_outbox_row",
                (db.query_one("SELECT COUNT(*) AS n FROM outbox") or {"n": 0})["n"] == 0,
            )
            empty = run_click(
                db,
                broker,
                tool_id="relay",
                argument="",
                context={"node_connected": False},
                card_id="utility-test-2",
            )
            check("an_empty_argument_click_is_admitted", empty["reply"].style == "security")

            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            files = sorted(Path(tmp).glob("utility.db*"))
            raw = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_click_argument_is_absent_from_every_database_file", sentinel.encode() not in raw)

            # Control: prove this scan can find a string that *is* written, so the
            # absence above is evidence rather than a broken instrument.
            db.execute(
                "INSERT INTO data_lifecycle_audit"
                " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
                " VALUES ('control', '', 'control', 'ephemeral', 'admit', 200, 1)"
            )
            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            raw_control = b"".join(path.read_bytes() for path in files if path.is_file())
            check(
                "the_database_byte_scan_finds_a_written_control_string",
                b"control" in raw_control,
            )
        finally:
            db.close()

    check(
        "the_preset_description_is_not_a_placeholder",
        "zero_retention" in DESCRIPTION and "3x5" in DESCRIPTION,
    )
    check(
        "the_menu_and_the_tool_catalog_agree",
        {parse_callback(leaf.get("payload")).tool_id for leaf in leaves} <= set(TOOL_IDS),
    )
    return checks
