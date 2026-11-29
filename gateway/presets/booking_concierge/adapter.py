# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Booking adapters — the seam between the preset and a merchant system.

A merchant integrates by speaking the two documented calls, not by changing a
phone client:

``POST {base}/availability``
    ``{"day": "2026-12-01", "kind": "room"}`` → ``{"ok": true, "slots": [
    {"slot_id": "...", "room": "...", "start_ms": 300, "end_ms": 601}]}``

``POST {base}/confirm``
    ``{"slot_id": "...", "room": "...", "start_ms": 300, "end_ms": 601}`` →
    ``{"ok": true, "merchant_ref": "..."}``

Both directions are signed with the shared secret:

* the request carries ``X-Popopx-Timestamp`` and
  ``X-Popopx-Signature: HMAC-SHA256(secret, timestamp + "." + body)``;
* the response must carry ``X-Popopx-Signature`` = HMAC-SHA256(secret, body),
  so a hostile proxy between the gateway and the merchant cannot answer in the
  merchant's name.

Neither payload has a field for who is booking. The merchant is a scheduling
system, not a CRM: it is told *which slot*, never *which follower*, and there is
no key it could put a contact into. The demo adapter is the default whenever the
pair ``POPOPX_BOOKING_WEBHOOK_URL`` / ``POPOPX_BOOKING_WEBHOOK_SECRET`` is empty.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence

CST = datetime.timezone(datetime.timedelta(hours=8))
MAX_SLOTS = 4  # the client draws at most four card buttons
MAX_DAYS_AHEAD = 30
DAY_RE = r"^\d{4}-\d{2}-\d{2}$"

DEMO_SLOT_HOURS = ((9, 0), (11, 0), (14, 0), (16, 0))
DEMO_TRAVEL_HOURS = ((10, 0), (15, 0))
DEMO_ROOMS = ("A101 云杉厅", "B202 溪谷厅")


class AdapterError(Exception):
    """The merchant side refused or answered something unusable, with a stable ``code``."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = str(code)
        self.detail = str(detail or code)
        super().__init__("%s: %s" % (self.code, self.detail))


@dataclass(frozen=True)
class Slot:
    slot_id: str
    room: str
    start_ms: int
    end_ms: int

    def to_wire(self) -> Dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "room": self.room,
            "start_ms": int(self.start_ms),
            "end_ms": int(self.end_ms),
        }


@dataclass(frozen=True)
class AvailabilityQuery:
    day: str
    kind: str = "room"
    now_ms: int = 0


@dataclass(frozen=True)
class Confirmation:
    merchant_ref: str

    def to_wire(self) -> Dict[str, Any]:
        return {"merchant_ref": self.merchant_ref}


def today_in_cst(now_ms_value: int) -> datetime.date:
    return datetime.datetime.fromtimestamp(int(now_ms_value) / 1000.0, CST).date()


def parse_day(argument: Any, *, now_ms_value: int) -> str:
    """``""``/``~demo``/``今天``/``明天``/``YYYY-MM-DD`` → a CST calendar day string.

    The window is deliberately narrow (today through 30 days ahead): a booking
    stub that accepts any date is a booking stub an operator cannot demo, and a
    past date can never be confirmed anyway.
    """

    text = str(argument or "").strip()
    today = today_in_cst(now_ms_value)
    if not text or text == "~demo" or text == "今天":
        return today.isoformat()
    if text == "明天":
        return (today + datetime.timedelta(days=1)).isoformat()
    try:
        wanted = datetime.date.fromisoformat(text)
    except ValueError:
        raise AdapterError("day_invalid", "%r is not 今天/明天/YYYY-MM-DD" % text) from None
    if wanted < today:
        raise AdapterError("day_in_past", text)
    if (wanted - today).days > MAX_DAYS_AHEAD:
        raise AdapterError("day_too_far", text)
    return wanted.isoformat()


def _day_start_ms(day: str, hour: int, minute: int) -> int:
    parsed = datetime.date.fromisoformat(day)
    moment = datetime.datetime(parsed.year, parsed.month, parsed.day, hour, minute, tzinfo=CST)
    return int(moment.timestamp() * 1000)


class DemoBookingAdapter:
    """A deterministic merchant that runs inside the gateway process.

    Weekdays only, a fixed grid, no network. Deterministic on purpose: the
    self-test and any demo need the same answer for the same day, and a random
    stub would make "the card the follower saw" unreproducible.
    """

    name = "demo"

    def availability_query(self, query: AvailabilityQuery) -> List[Slot]:
        day = datetime.date.fromisoformat(query.day)
        if day.weekday() >= 5:
            return []
        if query.kind == "travel":
            slots = [
                Slot("t-%s-%02d%02d" % (day.strftime("%Y%m%d"), hour, minute), "行程协调员",
                     _day_start_ms(query.day, hour, minute), _day_start_ms(query.day, hour + 1, minute))
                for hour, minute in DEMO_TRAVEL_HOURS
            ]
        else:
            slots = []
            for index, (hour, minute) in enumerate(DEMO_SLOT_HOURS):
                if index % 2 == 0:
                    room = DEMO_ROOMS[0]
                    suffix = "a101"
                else:
                    room = DEMO_ROOMS[1]
                    suffix = "b202"
                slots.append(
                    Slot(
                        "r1-%s-%02d%02d-%s" % (day.strftime("%Y%m%d"), hour, minute, suffix),
                        room,
                        _day_start_ms(query.day, hour, minute),
                        _day_start_ms(query.day, hour + 1, minute),
                    )
                )
        return [slot for slot in slots if slot.start_ms > int(query.now_ms)][:MAX_SLOTS]

    def booking_confirm(self, slot: Slot, *, now_ms_value: int) -> Confirmation:
        return Confirmation("demo-" + slot.slot_id)


def _default_transport(url: str, **kwargs: Any) -> Any:
    # Imported lazily so this module loads (and self-tests) without a running
    # gateway, exactly like every other preset-visible seam.
    from app.connectors import request_pinned

    return request_pinned(url, **kwargs)


def _sign(secret: bytes, payload: bytes) -> str:
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


class WebhookBookingAdapter:
    """A merchant reached over HTTPS with a shared HMAC secret in both directions."""

    name = "webhook"

    def __init__(
        self,
        url: str,
        secret: str,
        *,
        transport: Any = None,
        timeout: float = 8.0,
    ) -> None:
        base = str(url or "").strip().rstrip("/")
        shared = str(secret or "").strip()
        if not base.startswith(("https://", "http://")) or not shared:
            raise AdapterError("adapter_config_invalid", "a webhook adapter needs an http(s) URL and a secret")
        self.base_url = base
        self._secret = shared.encode("utf-8")
        self._transport = transport or _default_transport
        self._timeout = float(timeout)

    # ── transport ───────────────────────────────────────────────────────────

    def _post(self, path: str, payload: Mapping[str, Any], *, now_ms_value: int) -> Dict[str, Any]:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = str(int(now_ms_value))
        signature = _sign(self._secret, timestamp.encode() + b"." + body)
        try:
            response = self._transport(
                self.base_url + path,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-Popopx-Timestamp": timestamp,
                    "X-Popopx-Signature": signature,
                },
                body=body,
                timeout=self._timeout,
            )
        except Exception as exc:  # noqa: BLE001 — the connector vocabulary is private to the transport
            raise AdapterError("adapter_unreachable", type(exc).__name__) from exc
        status = int(getattr(response, "status", 0) or 0)
        if status != 200:
            raise AdapterError("adapter_status", str(status))
        raw = bytes(getattr(response, "body", b"") or b"")
        headers = {str(k).lower(): str(v) for k, v in dict(getattr(response, "headers", {}) or {}).items()}
        if not hmac.compare_digest(str(headers.get("x-popopx-signature") or ""), _sign(self._secret, raw)):
            raise AdapterError("adapter_signature_invalid")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise AdapterError("adapter_body_invalid", "response is not JSON") from None
        if not isinstance(parsed, dict) or parsed.get("ok") is not True:
            raise AdapterError("adapter_refused", str((parsed or {}).get("error") or "")[:64])
        return parsed

    # ── the two documented calls ────────────────────────────────────────────

    def availability_query(self, query: AvailabilityQuery) -> List[Slot]:
        parsed = self._post(
            "/availability",
            {"day": query.day, "kind": query.kind},
            now_ms_value=query.now_ms,
        )
        raw_slots = parsed.get("slots")
        if not isinstance(raw_slots, list):
            raise AdapterError("adapter_body_invalid", "slots is not a list")
        slots: List[Slot] = []
        for entry in raw_slots[:MAX_SLOTS]:
            try:
                slot = Slot(
                    str(entry["slot_id"])[:64],
                    str(entry["room"])[:80],
                    int(entry["start_ms"]),
                    int(entry["end_ms"]),
                )
            except (KeyError, TypeError, ValueError):
                raise AdapterError("adapter_body_invalid", "a slot is missing slot_id/room/start_ms/end_ms") from None
            if not slot.slot_id or slot.end_ms <= slot.start_ms:
                raise AdapterError("adapter_body_invalid", "a slot has no id or no duration")
            slots.append(slot)
        return slots

    def booking_confirm(self, slot: Slot, *, now_ms_value: int) -> Confirmation:
        parsed = self._post(
            "/confirm",
            {"slot_id": slot.slot_id, "room": slot.room, "start_ms": slot.start_ms, "end_ms": slot.end_ms},
            now_ms_value=now_ms_value,
        )
        reference = str(parsed.get("merchant_ref") or "").strip()
        if not reference or len(reference) > 64:
            raise AdapterError("adapter_body_invalid", "merchant_ref must be 1..64 characters")
        return Confirmation(reference)


def availability(adapter: Any, *, day: str, kind: str, now_ms_value: int) -> List[Slot]:
    """One call, with the adapter's own vocabulary normalised into ``AdapterError``."""

    try:
        return list(adapter.availability_query(AvailabilityQuery(day=day, kind=kind, now_ms=int(now_ms_value))))
    except AdapterError:
        raise
    except Exception as exc:  # noqa: BLE001 — a broken adapter must not 500 the router
        raise AdapterError("adapter_error", type(exc).__name__) from exc


def confirm(adapter: Any, slot: Slot, *, now_ms_value: int) -> Confirmation:
    try:
        result = adapter.booking_confirm(slot, now_ms_value=now_ms_value)
    except AdapterError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise AdapterError("adapter_error", type(exc).__name__) from exc
    reference = str(getattr(result, "merchant_ref", "") or "").strip()
    if not reference or len(reference) > 64:
        raise AdapterError("adapter_body_invalid", "merchant_ref must be 1..64 characters")
    return Confirmation(reference)
