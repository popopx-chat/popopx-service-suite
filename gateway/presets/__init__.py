# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Official, out-of-the-box presets for the POPOPX service suite.

A preset is *not* a plugin: it adds no HTTP route, no background task and no
table. It is a small, self-contained module that configures the existing
gateway objects (a menu, a channel, a few cards) and proves itself with its own
``self_test()``. That keeps the FastAPI surface byte-for-byte compatible with a
deployment that never activates a preset, and it keeps every preset auditable
on a machine with no wheels installed.

Four presets ship today:
``utility_service``
    The POPOPX 实用工具服务号. A standard 3x5 two-level menu whose leaves do
    local-only work (URL tracking-parameter scrubbing, a salted memo
    fingerprint, a text checksum) and answer with ``standard`` / ``receipt`` /
    ``security`` cards. Click arguments are admitted under the built-in
    ``zero_retention`` policy and wiped before the card is rendered; the preset
    writes no card, outbox or task row.

``official_channel``
    The POPOPX 官方动态与安全频道. A read-only ``popopx.channel.enc.v1``
    channel template with three sealed welcome broadcasts. Subscribing is
    stateless: the follower receives the public URI (plus a ``ku`` frame when
    the channel has rotated) and the three envelopes, and the gateway writes no
    membership, contact or subscriber row. Nobody on the server can say who
    subscribed.

``booking_concierge``
    The 智能会议室与日程预约演示服务号. Availability queries render a
    ``slot_options`` card; picking a slot confirms it through a merchant
    adapter and answers with a signed ``booking_receipt`` voucher. The offer
    and receipt are HMAC-signed, expiring tokens carrying slot metadata only —
    no contact, no phone number, no free text — and every click runs under
    ``zero_retention``.

``action_approval``
    The high-risk action gate used by service-account code, not a menu. It
    builds a ``popopx.agent.task.v1`` approval card, mints one HMAC-signed
    expiring confirmation receipt, and releases the action exactly once — only
    for a valid receipt, from memory only, wiped on confirm/deny/cancel/expiry.
    It has nothing to activate: no route, no menu revision, no table.

Activation is explicit and can be done without a browser or a new endpoint::

    cd gateway
    python -m presets list
    python -m presets activate utility_service --push
    python -m presets activate official_channel --relay smp1.example.com

``activate`` only mutates the database the configured gateway points at. It
does not start the node link, so it is safe to run while the service is up.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

__all__ = ["PRESET_SPECS", "PresetError", "PresetSpec", "get_preset", "load_preset"]


class PresetError(Exception):
    """A preset refused to act, with a machine-readable ``code``."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__("%s: %s" % (code, detail) if detail else str(code))
        self.code = str(code)
        self.detail = str(detail)


@dataclass(frozen=True)
class PresetSpec:
    preset_id: str
    package: str
    title: str
    description: str
    needs_crypto: bool = False
    #: False for a preset that configures nothing in a database (a library gate
    #: the service code calls); ``python -m presets activate`` must not offer it.
    activatable: bool = True


PRESET_SPECS: Tuple[PresetSpec, ...] = (
    PresetSpec(
        preset_id="utility_service",
        package="presets.utility_service",
        title="POPOPX 实用工具服务号",
        description="3x5 two-level menu, local-only tools, zero-retention cards.",
    ),
    PresetSpec(
        preset_id="official_channel",
        package="presets.official_channel",
        title="POPOPX 官方动态与安全频道",
        description="Read-only encrypted channel, three sealed welcome broadcasts, anonymous subscribe.",
        needs_crypto=True,
    ),
    PresetSpec(
        preset_id="booking_concierge",
        package="presets.booking_concierge",
        title="智能会议室与日程预约演示服务号",
        description="Slot query → signed booking receipt → verifiable voucher, zero-retention, no contact data.",
    ),
    PresetSpec(
        preset_id="action_approval",
        package="presets.action_approval",
        title="高风险操作人工确认门",
        description="popopx.agent.task.v1 approval card; one HMAC-signed receipt releases the action exactly once.",
        activatable=False,
    ),
)


def get_preset(preset_id: Any) -> PresetSpec:
    wanted = str(preset_id or "").strip()
    for spec in PRESET_SPECS:
        if spec.preset_id == wanted or spec.package == wanted:
            return spec
    raise PresetError(
        "unknown_preset",
        "%r is not one of %s" % (wanted, [spec.preset_id for spec in PRESET_SPECS]),
    )


def load_preset(preset_id: Any) -> Any:
    """Import one preset module on demand (never at package import time)."""

    import importlib

    return importlib.import_module(get_preset(preset_id).package)


def preset_status(module: Any) -> Mapping[str, Any]:
    """The 1-line descriptor the CLI prints, without touching a gateway."""

    return {
        "preset_id": str(getattr(module, "PRESET_ID", "")),
        "title": str(getattr(module, "TITLE", "")),
        "description": str(getattr(module, "DESCRIPTION", "")),
    }
