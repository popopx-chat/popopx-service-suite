# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Booking schedules, slot holds and anonymous appointment notifications.

A booking product owns one weekly schedule; every slot is derived from it, so
the catalogue and the trade engine agree on what a "slot" is without a
materialised slot table. The hold row is the atomic capacity reservation:
capacity is summed from active holds inside the caller's ``BEGIN IMMEDIATE``
transaction, which makes "two buyers, one seat" a database-ordering question
instead of an application race. Holds expire on their own clock and are
recycled lazily on every slot read and every write, so an abandoned quote
never deadens a slot.

Windows are computed in UTC (weekday 0 = Monday): the schedule records a
``timezone`` label, but the MVP arithmetic runs on epoch milliseconds, which
is what keeps it deterministic on hosts with or without a tz database. The
check-in token is a one-time bearer credential pushed through the anonymous
notification outbox — only its SHA-256 is stored, and the outbox row is wiped
when the caller's ``pairwise_uid`` pulls it.
"""

import hashlib
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from commerce.errors import StoreError

__all__ = ["BookingEngine", "CHECKIN_PREFIX", "slot_id_for"]

CHECKIN_PREFIX = "chk1."
_DAY_MS = 86_400_000
_HHMM = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
_PAIRWISE = re.compile(r"^[A-Za-z0-9_\-]{8,128}$")
_WINDOW_MAX = 28


def slot_id_for(product_id: str, start_at_ms: int, end_at_ms: int) -> str:
    """Deterministic id for (product, start, end) — the buyer can re-derive it."""
    digest = hashlib.sha256(
        ("%s|%d|%d" % (product_id, start_at_ms, end_at_ms)).encode("utf-8")
    ).hexdigest()
    return "slot_%s" % digest[:16]


def _minutes(hhmm: Any, field: str) -> int:
    match = _HHMM.match(str(hhmm or "").strip())
    if not match:
        raise StoreError(400, "invalid_schedule", "%s must be HH:MM (00:00..23:59)" % field)
    return int(match.group(1)) * 60 + int(match.group(2))


def _weekday_of(ms: int) -> int:
    """UTC weekday, Monday = 0 (epoch day 0 is a Thursday)."""
    return (ms // _DAY_MS + 3) % 7


class BookingEngine:
    """Schedules, slots, holds and the one-time check-in credential."""

    def __init__(self, db: Database, config: Any = None, *, ledger: Any = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.config = config
        self.ledger = ledger
        self.clock = clock
        self.hold_seconds = int(getattr(config, "store_booking_hold_seconds", 600))

    # ── schedules ───────────────────────────────────────────────────────────

    def set_schedule(self, product_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        product = self.db.query_one(
            "SELECT product_id, kind FROM store_products WHERE product_id = ?", (product_id,))
        if product is None:
            raise StoreError(404, "product_not_found", "no product %r" % product_id)
        if product["kind"] != "booking":
            raise StoreError(409, "not_a_booking_product",
                             "product %r is %r, not booking" % (product_id, product["kind"]))
        duration = body.get("duration_minutes", 60)
        if isinstance(duration, bool) or not isinstance(duration, int) or not (5 <= duration <= 1440):
            raise StoreError(400, "invalid_schedule", "duration_minutes must be an integer 5..1440")
        buffer_minutes = body.get("buffer_minutes", 0)
        if isinstance(buffer_minutes, bool) or not isinstance(buffer_minutes, int) or not (0 <= buffer_minutes <= 1440):
            raise StoreError(400, "invalid_schedule", "buffer_minutes must be an integer 0..1440")
        capacity = body.get("capacity", 1)
        if isinstance(capacity, bool) or not isinstance(capacity, int) or not (1 <= capacity <= 1000):
            raise StoreError(400, "invalid_schedule", "capacity must be an integer 1..1000")
        cutoff = body.get("cancel_cutoff_minutes", 0)
        if isinstance(cutoff, bool) or not isinstance(cutoff, int) or not (0 <= cutoff <= 10080):
            raise StoreError(400, "invalid_schedule",
                             "cancel_cutoff_minutes must be an integer 0..10080")
        timezone = str(body.get("timezone") or "UTC").strip()[:64] or "UTC"
        windows = body.get("weekly")
        if not isinstance(windows, list) or not (1 <= len(windows) <= _WINDOW_MAX):
            raise StoreError(400, "invalid_schedule",
                             "weekly must be a list of 1..%d windows" % _WINDOW_MAX)
        normalized = []
        for window in windows:
            if not isinstance(window, dict):
                raise StoreError(400, "invalid_schedule", "each weekly window must be an object")
            weekday = window.get("weekday")
            if isinstance(weekday, bool) or not isinstance(weekday, int) or not (0 <= weekday <= 6):
                raise StoreError(400, "invalid_schedule", "weekday must be an integer 0..6 (Mon=0)")
            start = _minutes(window.get("start"), "start")
            end = _minutes(window.get("end"), "end")
            if end <= start:
                raise StoreError(400, "invalid_schedule",
                                 "window end must be after start (weekday %d)" % weekday)
            if end - start < duration:
                raise StoreError(400, "invalid_schedule",
                                 "window %d is shorter than duration_minutes" % weekday)
            normalized.append({"weekday": weekday, "start": start, "end": end,
                               "start_text": window.get("start"), "end_text": window.get("end")})
        # Overlapping windows on the same day would make some grid points
        # ambiguous (which capacity bucket owns the slot?); refuse them.
        for day in range(7):
            spans = sorted((w for w in normalized if w["weekday"] == day),
                           key=lambda w: w["start"])
            for previous, current in zip(spans, spans[1:]):
                if current["start"] < previous["end"]:
                    raise StoreError(400, "invalid_schedule",
                                     "windows overlap on weekday %d" % day)
        stored = [{"weekday": w["weekday"], "start": w["start_text"], "end": w["end_text"]}
                  for w in normalized]
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO store_booking_schedules (product_id, timezone, weekly_json,"
                " duration_minutes, buffer_minutes, capacity, cancel_cutoff_minutes,"
                " updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(product_id) DO UPDATE SET timezone=excluded.timezone,"
                " weekly_json=excluded.weekly_json, duration_minutes=excluded.duration_minutes,"
                " buffer_minutes=excluded.buffer_minutes, capacity=excluded.capacity,"
                " cancel_cutoff_minutes=excluded.cancel_cutoff_minutes,"
                " updated_at_ms=excluded.updated_at_ms",
                (product_id, timezone,
                 json.dumps(stored, ensure_ascii=False, separators=(",", ":")),
                 duration, buffer_minutes, capacity, cutoff, self.clock()),
            )
        schedule = self.schedule(product_id)
        assert schedule is not None
        return schedule

    def schedule(self, product_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.query_one(
            "SELECT * FROM store_booking_schedules WHERE product_id = ?", (product_id,))
        if row is None:
            return None
        return {
            "product_id": row["product_id"],
            "timezone": row["timezone"],
            "weekly": json.loads(row["weekly_json"] or "[]"),
            "duration_minutes": int(row["duration_minutes"]),
            "buffer_minutes": int(row["buffer_minutes"]),
            "capacity": int(row["capacity"]),
            "cancel_cutoff_minutes": int(row["cancel_cutoff_minutes"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def require_schedule(self, product_id: str) -> Dict[str, Any]:
        schedule = self.schedule(product_id)
        if schedule is None:
            raise StoreError(409, "schedule_missing",
                             "product %r has no booking schedule yet" % product_id)
        return schedule

    # ── slots ───────────────────────────────────────────────────────────────

    def _grid_starts(self, schedule: Dict[str, Any], day_start_ms: int) -> List[int]:
        """Every slot start generated by the windows of that UTC day."""
        weekday = _weekday_of(day_start_ms)
        step = (int(schedule["duration_minutes"]) + int(schedule["buffer_minutes"])) * 60_000
        duration = int(schedule["duration_minutes"]) * 60_000
        starts: List[int] = []
        for window in schedule["weekly"]:
            if int(window["weekday"]) != weekday:
                continue
            match_start = _HHMM.match(str(window["start"]))
            match_end = _HHMM.match(str(window["end"]))
            if not match_start or not match_end:  # stored rows are validated; defensive only
                continue
            begin = day_start_ms + (int(match_start.group(1)) * 60 + int(match_start.group(2))) * 60_000
            close = day_start_ms + (int(match_end.group(1)) * 60 + int(match_end.group(2))) * 60_000
            cursor = begin
            while cursor + duration <= close:
                starts.append(cursor)
                cursor += step
        starts.sort()
        return starts

    def _bounds_for_start(self, schedule: Dict[str, Any], start_at_ms: int) -> Optional[int]:
        """The end of the slot that starts exactly at ``start_at_ms``, else None."""
        if start_at_ms % 60_000 != 0:
            return None
        day_start = start_at_ms - start_at_ms % _DAY_MS
        if start_at_ms not in self._grid_starts(schedule, day_start):
            return None
        return start_at_ms + int(schedule["duration_minutes"]) * 60_000

    def _recycle(self, conn: Any, product_id: str = "") -> int:
        now = self.clock()
        if product_id:
            return conn.execute(
                "UPDATE store_booking_holds SET status = 'expired', updated_at_ms = ?"
                " WHERE status = 'held' AND expires_at_ms <= ? AND product_id = ?",
                (now, now, product_id),
            ).rowcount
        return conn.execute(
            "UPDATE store_booking_holds SET status = 'expired', updated_at_ms = ?"
            " WHERE status = 'held' AND expires_at_ms <= ?",
            (now, now),
        ).rowcount

    def _booked(self, conn: Any, product_id: str, start_at_ms: int) -> int:
        row = conn.execute(
            "SELECT COALESCE(SUM(quantity), 0) FROM store_booking_holds"
            " WHERE product_id = ? AND start_at_ms = ? AND status IN ('held','confirmed')",
            (product_id, start_at_ms),
        ).fetchone()
        return int(row[0] or 0)

    def slots(self, product_id: str, *, from_ms: Optional[int] = None,
              days: int = 14, limit: int = 120) -> Dict[str, Any]:
        schedule = self.require_schedule(product_id)
        product = self.db.query_one(
            "SELECT price_minor, currency FROM store_products WHERE product_id = ?",
            (product_id,))
        if product is None:
            raise StoreError(404, "product_not_found", "no product %r" % product_id)
        start_at = int(from_ms or self.clock())
        days = max(1, min(int(days or 14), 60))
        limit = max(1, min(int(limit or 120), 500))
        duration = int(schedule["duration_minutes"]) * 60_000
        horizon_end = start_at + days * _DAY_MS
        with self.db.transaction() as conn:
            self._recycle(conn, product_id)
            rows = conn.execute(
                "SELECT start_at_ms, SUM(quantity) FROM store_booking_holds"
                " WHERE product_id = ? AND status IN ('held','confirmed')"
                " AND start_at_ms >= ? AND start_at_ms < ? GROUP BY start_at_ms",
                (product_id, start_at, horizon_end),
            ).fetchall()
        booked = {int(row[0]): int(row[1] or 0) for row in rows}
        capacity = int(schedule["capacity"])
        out: List[Dict[str, Any]] = []
        day_start = (start_at - start_at % _DAY_MS) + _DAY_MS
        cursor_day = day_start - _DAY_MS
        while cursor_day < horizon_end and len(out) < limit:
            for begin in self._grid_starts(schedule, cursor_day):
                if begin < start_at or begin >= horizon_end:
                    continue
                taken = booked.get(begin, 0)
                out.append({
                    "slot_id": slot_id_for(product_id, begin, begin + duration),
                    "start_at_ms": begin,
                    "end_at_ms": begin + duration,
                    "capacity": capacity,
                    "booked": taken,
                    "remaining": max(0, capacity - taken),
                    "price_minor": int(product["price_minor"]),
                    "currency": product["currency"],
                })
                if len(out) >= limit:
                    break
            cursor_day += _DAY_MS
        return {
            "product_id": product_id,
            "timezone": schedule["timezone"],
            "duration_minutes": schedule["duration_minutes"],
            "cancel_cutoff_minutes": schedule["cancel_cutoff_minutes"],
            "slots": out,
        }

    # ── holds (always inside the caller's write transaction) ────────────────

    def place_hold(self, conn: Any, *, product_id: str, schedule: Dict[str, Any],
                   start_at_ms: int, quantity: int, quote_id: str) -> Dict[str, Any]:
        end_at_ms = self._bounds_for_start(schedule, start_at_ms)
        if end_at_ms is None:
            raise StoreError(400, "invalid_slot", "no slot starts at %d on this schedule" % start_at_ms)
        self._recycle(conn, product_id)
        taken = self._booked(conn, product_id, start_at_ms)
        remaining = int(schedule["capacity"]) - taken
        if quantity > remaining:
            raise StoreError(409, "slot_unavailable",
                             "%d seat(s) remain, %d requested" % (max(0, remaining), quantity))
        now = self.clock()
        hold = {
            "hold_id": "hld_%s" % secrets.token_hex(10),
            "quote_id": quote_id,
            "product_id": product_id,
            "slot_id": slot_id_for(product_id, start_at_ms, end_at_ms),
            "start_at_ms": start_at_ms,
            "end_at_ms": end_at_ms,
            "quantity": quantity,
            "status": "held",
            "expires_at_ms": now + self.hold_seconds * 1000,
        }
        conn.execute(
            "INSERT INTO store_booking_holds (hold_id, quote_id, order_id, product_id,"
            " slot_id, start_at_ms, end_at_ms, quantity, status, expires_at_ms,"
            " created_at_ms, updated_at_ms) VALUES (?, ?, '', ?, ?, ?, ?, ?, 'held', ?, ?, ?)",
            (hold["hold_id"], quote_id, product_id, hold["slot_id"], start_at_ms,
             end_at_ms, quantity, hold["expires_at_ms"], now, now),
        )
        hold["created_at_ms"] = now
        return hold

    def confirm_hold(self, conn: Any, quote_id: str, order_id: str) -> Dict[str, Any]:
        self._recycle(conn)
        now = self.clock()
        changed = conn.execute(
            "UPDATE store_booking_holds SET status = 'confirmed', order_id = ?,"
            " updated_at_ms = ? WHERE quote_id = ? AND status = 'held'",
            (order_id, now, quote_id),
        ).rowcount
        if changed != 1:
            raise StoreError(409, "hold_expired",
                             "the slot hold expired; request a new quote")
        row = conn.execute(
            "SELECT * FROM store_booking_holds WHERE quote_id = ?", (quote_id,)).fetchone()
        return dict(row)

    def confirm_new_hold(self, conn: Any, *, product_id: str, schedule: Dict[str, Any],
                         start_at_ms: int, quantity: int, order_id: str) -> Dict[str, Any]:
        """A confirmed hold born of a reschedule: capacity check + insert, atomic."""
        end_at_ms = self._bounds_for_start(schedule, start_at_ms)
        if end_at_ms is None:
            raise StoreError(400, "invalid_slot", "no slot starts at %d on this schedule" % start_at_ms)
        self._recycle(conn, product_id)
        taken = self._booked(conn, product_id, start_at_ms)
        remaining = int(schedule["capacity"]) - taken
        if quantity > remaining:
            raise StoreError(409, "slot_unavailable",
                             "%d seat(s) remain, %d requested" % (max(0, remaining), quantity))
        now = self.clock()
        hold_id = "hld_%s" % secrets.token_hex(10)
        conn.execute(
            "INSERT INTO store_booking_holds (hold_id, quote_id, order_id, product_id,"
            " slot_id, start_at_ms, end_at_ms, quantity, status, expires_at_ms,"
            " created_at_ms, updated_at_ms) VALUES (?, '', ?, ?, ?, ?, ?, ?, 'confirmed', ?, ?, ?)",
            (hold_id, order_id, product_id,
             slot_id_for(product_id, start_at_ms, end_at_ms), start_at_ms, end_at_ms,
             quantity, now, now, now),
        )
        row = conn.execute(
            "SELECT * FROM store_booking_holds WHERE hold_id = ?", (hold_id,)).fetchone()
        return dict(row)

    def active_hold_for(self, conn: Any, order_id: str) -> Optional[Dict[str, Any]]:
        row = conn.execute(
            "SELECT * FROM store_booking_holds WHERE order_id = ? AND status = 'confirmed'"
            " ORDER BY created_at_ms DESC LIMIT 1", (order_id,)).fetchone()
        return dict(row) if row is not None else None

    def release_for_order(self, conn: Any, order_id: str) -> Optional[Dict[str, Any]]:
        row = self.active_hold_for(conn, order_id)
        if row is None:
            return None
        conn.execute(
            "UPDATE store_booking_holds SET status = 'released', updated_at_ms = ?"
            " WHERE hold_id = ? AND status = 'confirmed'", (self.clock(), row["hold_id"]))
        row["status"] = "released"
        return row

    # ── check-in credentials ────────────────────────────────────────────────

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def mint_checkin_token(self, order_id: str, *, expires_at_ms: int) -> str:
        token = CHECKIN_PREFIX + secrets.token_urlsafe(32)
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO store_checkin_tokens (token_hash, order_id, expires_at_ms,"
                " consumed_at_ms, created_at_ms) VALUES (?, ?, ?, NULL, ?)",
                (self._token_hash(token), order_id, int(expires_at_ms), self.clock()),
            )
        return token

    def consume_checkin_token(self, token: str) -> str:
        text = str(token or "").strip()
        if not text.startswith(CHECKIN_PREFIX) or len(text) < len(CHECKIN_PREFIX) + 16:
            raise StoreError(400, "invalid_checkin_token", "the check-in token is malformed")
        token_hash = self._token_hash(text)
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM store_checkin_tokens WHERE token_hash = ?", (token_hash,)
            ).fetchone()
            if row is None:
                raise StoreError(404, "checkin_token_unknown", "no such check-in token")
            if row["consumed_at_ms"] is not None:
                raise StoreError(409, "checkin_token_consumed",
                                 "the check-in token was already used")
            if self.clock() > int(row["expires_at_ms"]):
                raise StoreError(409, "checkin_token_expired", "the check-in token expired")
            changed = conn.execute(
                "UPDATE store_checkin_tokens SET consumed_at_ms = ?"
                " WHERE token_hash = ? AND consumed_at_ms IS NULL",
                (self.clock(), token_hash),
            ).rowcount
            if changed != 1:
                raise StoreError(409, "checkin_token_consumed",
                                 "the check-in token was already used")
        return str(row["order_id"])

    def revoke_checkin_tokens(self, conn: Any, order_id: str) -> int:
        return conn.execute(
            "DELETE FROM store_checkin_tokens WHERE order_id = ? AND consumed_at_ms IS NULL",
            (order_id,),
        ).rowcount

    # ── anonymous notifications ─────────────────────────────────────────────

    @staticmethod
    def _pairwise(value: Any) -> str:
        text = str(value or "").strip()
        if not _PAIRWISE.match(text):
            raise StoreError(400, "invalid_pairwise_uid",
                             "pairwise_uid must be 8..128 chars of [A-Za-z0-9_-]")
        return text

    def notify(self, pairwise_uid: str, kind: str, *, order_id: str = "",
               payload: Optional[Dict[str, Any]] = None) -> str:
        uid = self._pairwise(pairwise_uid)
        notification_id = "ntf_%s" % secrets.token_hex(10)
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO store_notifications (notification_id, pairwise_uid, kind,"
                " order_id, payload_json, status, created_at_ms)"
                " VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                (notification_id, uid, str(kind)[:64], order_id,
                 json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")),
                 self.clock()),
            )
        return notification_id

    def pending_notifications(self, pairwise_uid: str, limit: int = 50) -> List[Dict[str, Any]]:
        uid = self._pairwise(pairwise_uid)
        limit = max(1, min(int(limit or 50), 200))
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM store_notifications WHERE pairwise_uid = ?"
                " AND status = 'pending' ORDER BY created_at_ms LIMIT ?", (uid, limit),
            ).fetchall()
            delivered = []
            now = self.clock()
            for row in rows:
                changed = conn.execute(
                    "UPDATE store_notifications SET status = 'delivered',"
                    " delivered_at_ms = ?, payload_json = '{}'"
                    " WHERE notification_id = ? AND status = 'pending'",
                    (now, row["notification_id"]),
                ).rowcount
                if changed == 1:
                    delivered.append({
                        "notification_id": row["notification_id"],
                        "kind": row["kind"],
                        "order_id": row["order_id"],
                        "payload": json.loads(row["payload_json"] or "{}"),
                        "created_at_ms": int(row["created_at_ms"]),
                    })
        return delivered


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Schedule math, slot grid, capacity, hold expiry, check-in, outbox."""
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("booking self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except StoreError as exc:
            if exc.code != code:
                raise AssertionError(
                    "booking self_test: %s raised %r, expected %r" % (name, exc.code, code)
                ) from None
        else:
            raise AssertionError("booking self_test: %s was accepted" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-booking-") as tmp:
        # 2026-12-07T00:00:00Z — a Monday, so weekday 0 windows apply.
        base = [1_796_601_600_000]
        clock = lambda: base[0]
        db = Database(Path(tmp) / "booking.db")
        try:
            engine = BookingEngine(db, None, clock=clock)
            ts = clock()
            db.execute(
                "INSERT INTO store_products (product_id, sku, name, price_minor, currency,"
                " kind, status, metadata_json, created_at_ms, updated_at_ms)"
                " VALUES ('prd_room', 'room-1', 'Consulting hour', 5000, 'USD',"
                " 'booking', 'active', '{}', ?, ?)", (ts, ts))
            db.execute(
                "INSERT INTO store_products (product_id, sku, name, price_minor, currency,"
                " kind, status, metadata_json, created_at_ms, updated_at_ms)"
                " VALUES ('prd_plain', 'plain-1', 'Widget', 100, 'USD',"
                " 'digital', 'active', '{}', ?, ?)", (ts, ts))

            refuses("a_non_booking_product_has_no_schedule", "not_a_booking_product",
                    lambda: engine.set_schedule("prd_plain", {
                        "duration_minutes": 60, "capacity": 1,
                        "weekly": [{"weekday": 0, "start": "09:00", "end": "10:00"}]}))
            schedule = engine.set_schedule("prd_room", {
                "duration_minutes": 60, "buffer_minutes": 0, "capacity": 1,
                "cancel_cutoff_minutes": 120, "timezone": "UTC",
                "weekly": [{"weekday": 0, "start": "09:00", "end": "11:00"},
                           {"weekday": 2, "start": "14:00", "end": "16:00"}]})
            check("the_schedule_is_stored_and_returned",
                  schedule["duration_minutes"] == 60 and schedule["capacity"] == 1
                  and len(schedule["weekly"]) == 2)
            refuses("overlapping_windows_are_refused", "invalid_schedule",
                    lambda: engine.set_schedule("prd_room", {
                        "duration_minutes": 60, "weekly": [
                            {"weekday": 0, "start": "09:00", "end": "11:00"},
                            {"weekday": 0, "start": "10:00", "end": "12:00"}]}))
            refuses("a_malformed_time_is_refused", "invalid_schedule",
                    lambda: engine.set_schedule("prd_room", {
                        "duration_minutes": 60,
                        "weekly": [{"weekday": 0, "start": "9am", "end": "12:00"}]}))
            refuses("a_window_shorter_than_the_slot_is_refused", "invalid_schedule",
                    lambda: engine.set_schedule("prd_room", {
                        "duration_minutes": 90,
                        "weekly": [{"weekday": 0, "start": "09:00", "end": "10:00"}]}))
            schedule = engine.set_schedule("prd_room", {
                "duration_minutes": 60, "buffer_minutes": 0, "capacity": 1,
                "cancel_cutoff_minutes": 120, "timezone": "UTC",
                "weekly": [{"weekday": 0, "start": "09:00", "end": "11:00"},
                           {"weekday": 2, "start": "14:00", "end": "16:00"}]})

            listing = engine.slots("prd_room", days=7, limit=100)
            check("slots_are_generated_on_the_weekly_grid",
                  [s["start_at_ms"] - base[0] for s in listing["slots"]]
                  == [9 * 3_600_000, 10 * 3_600_000,
                      2 * _DAY_MS + 14 * 3_600_000, 2 * _DAY_MS + 15 * 3_600_000])
            check("each_slot_carries_its_price_and_capacity",
                  all(s["price_minor"] == 5000 and s["remaining"] == 1
                      for s in listing["slots"]))
            first = listing["slots"][0]
            check("the_slot_id_is_deterministic",
                  first["slot_id"] == slot_id_for(
                      "prd_room", first["start_at_ms"], first["end_at_ms"]))

            with db.transaction() as conn:
                hold = engine.place_hold(
                    conn, product_id="prd_room", schedule=schedule,
                    start_at_ms=first["start_at_ms"], quantity=1, quote_id="qte_test_1")
            check("a_hold_names_the_slot_it_owns",
                  hold["status"] == "held" and hold["slot_id"] == first["slot_id"]
                  and hold["expires_at_ms"] == base[0] + 600_000)
            with db.transaction() as conn:
                refuses("capacity_is_enforced_inside_the_transaction", "slot_unavailable",
                        lambda: engine.place_hold(
                            conn, product_id="prd_room", schedule=schedule,
                            start_at_ms=first["start_at_ms"], quantity=1,
                            quote_id="qte_test_2"))
            listing = engine.slots("prd_room", days=7, limit=100)
            check("the_held_seat_is_reported_as_gone",
                  listing["slots"][0]["remaining"] == 0
                  and listing["slots"][1]["remaining"] == 1)
            check("an_off_grid_start_has_no_slot",
                  engine._bounds_for_start(
                      schedule, base[0] + 9 * 3_600_000 + 60_000) is None
                  and engine._bounds_for_start(schedule, base[0] + 9 * 3_600_000)
                  == base[0] + 10 * 3_600_000)

            def _hold_off_grid() -> None:
                with db.transaction() as conn:
                    engine.place_hold(
                        conn, product_id="prd_room", schedule=schedule,
                        start_at_ms=base[0] + 9 * 3_600_000 + 60_000, quantity=1,
                        quote_id="qte_test_offgrid")

            refuses("an_off_grid_start_is_refused", "invalid_slot", _hold_off_grid)

            with db.transaction() as conn:
                confirmed = engine.confirm_hold(conn, "qte_test_1", "ord_test_1")
            check("a_hold_confirms_into_the_order",
                  confirmed["status"] == "confirmed" and confirmed["order_id"] == "ord_test_1")

            def _reconfirm() -> None:
                with db.transaction() as conn:
                    engine.confirm_hold(conn, "qte_test_1", "ord_test_1b")

            refuses("a_quote_confirms_only_once", "hold_expired", _reconfirm)

            # A second hold on the neighbouring slot is abandoned; after the
            # hold window passes it must be recycled while the confirmed one stays.
            with db.transaction() as conn:
                engine.place_hold(conn, product_id="prd_room", schedule=schedule,
                                  start_at_ms=first["start_at_ms"] + 3_600_000, quantity=1,
                                  quote_id="qte_stale")
            base[0] += 601_000
            listing = engine.slots("prd_room", days=7, limit=100)
            check("expired_holds_are_recycled_lazily",
                  listing["slots"][1]["remaining"] == 1
                  and db.scalar("SELECT status FROM store_booking_holds"
                                " WHERE quote_id = 'qte_stale'") == "expired")
            check("confirmed_holds_survive_the_expiry_sweep",
                  listing["slots"][0]["remaining"] == 0
                  and db.scalar("SELECT status FROM store_booking_holds"
                                " WHERE quote_id = 'qte_test_1'") == "confirmed")
            with db.transaction() as conn:
                engine.release_for_order(conn, "ord_test_1")
            check("releasing_the_order_frees_the_slot",
                  engine.slots("prd_room", days=7, limit=100)["slots"][0]["remaining"] == 1
                  and db.scalar("SELECT status FROM store_booking_holds"
                                " WHERE quote_id = 'qte_test_1'") == "released")

            # A fresh hold that expires before confirmation is refused.
            base[0] += 3_600_000
            second = engine.slots("prd_room", days=7, limit=100)["slots"][1]
            with db.transaction() as conn:
                engine.place_hold(conn, product_id="prd_room", schedule=schedule,
                                  start_at_ms=second["start_at_ms"], quantity=1,
                                  quote_id="qte_test_3")
            base[0] += 601_000
            with db.transaction() as conn:
                refuses("an_expired_hold_cannot_become_an_order", "hold_expired",
                        lambda: engine.confirm_hold(conn, "qte_test_3", "ord_test_3"))
            check("the_refused_quote_left_the_seat_free",
                  engine.slots("prd_room", days=7, limit=100)["slots"][1]["remaining"] == 1)

            token = engine.mint_checkin_token("ord_test_1",
                                              expires_at_ms=clock() + 86_400_000)
            check("the_token_is_prefixed_and_not_stored_in_plaintext",
                  token.startswith(CHECKIN_PREFIX)
                  and db.scalar("SELECT COUNT(*) FROM store_checkin_tokens WHERE token_hash = ?",
                                (token,)) == 0
                  and db.scalar("SELECT COUNT(*) FROM store_checkin_tokens") == 1)
            check("a_token_consumes_exactly_once",
                  engine.consume_checkin_token(token) == "ord_test_1")
            refuses("a_second_consume_is_refused", "checkin_token_consumed",
                    lambda: engine.consume_checkin_token(token))
            stale = engine.mint_checkin_token("ord_test_1", expires_at_ms=clock() - 1)
            refuses("an_expired_token_is_refused", "checkin_token_expired",
                    lambda: engine.consume_checkin_token(stale))

            engine.notify("pw_buyer_alpha", "booking_confirmed", order_id="ord_test_1",
                          payload={"slot_id": first["slot_id"], "start_at_ms": first["start_at_ms"]})
            engine.notify("pw_buyer_beta", "booking_confirmed", order_id="ord_test_9")
            pulled = engine.pending_notifications("pw_buyer_alpha")
            check("notifications_are_scoped_to_the_caller",
                  len(pulled) == 1 and pulled[0]["order_id"] == "ord_test_1"
                  and pulled[0]["payload"]["slot_id"] == first["slot_id"])
            check("a_notification_is_delivered_exactly_once",
                  engine.pending_notifications("pw_buyer_alpha") == []
                  and db.scalar("SELECT COUNT(*) FROM store_notifications"
                                " WHERE status = 'delivered'") == 1)
            check("the_delivered_payload_is_wiped",
                  db.scalar("SELECT COUNT(*) FROM store_notifications"
                            " WHERE status = 'delivered' AND payload_json != '{}'") == 0)
        finally:
            db.close()
    return checks
