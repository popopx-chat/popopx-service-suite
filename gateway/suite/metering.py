# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Metering & billing 2.0 — usage priced by the server, never by the caller.

The one rule this module exists to enforce: a service reports *what it did*,
never *what it costs*. ``record`` takes a ``service_id``/``meter``/``quantity``
and multiplies the price the platform stored in ``suite_meter_prices`` by the
quantity; any ``amount`` the caller sends is ignored because there is nowhere
for it to go. Money is integer minor units end to end — no float touches a
price, an event, a hold or a settlement, so an invoice can never disagree with
the ledger by a rounding step.

Four movements share the same tables:

* a **usage event** is the priced atom (one meter, one quantity, one amount)
  and is deduplicated on its ``idempotency_key``: a retry returns the original
  row, a key reused for different usage is a conflict;
* a **reservation** holds funds for work that has not finished. When it names
  a wallet the hold is booked by ``PlatformLedger.usage_reserve`` *before* the
  reservation row exists, so an ``insufficient_funds`` refusal leaves no row
  behind — and capture/release/refund walk the ledger's own state machine;
* a **quota** is delegated to the entitlement engine through the explicit
  ``consume_in(conn, ...)`` seam. It runs inside the event's transaction, so a
  quota refusal rolls the event back rather than leaving unpriced usage;
* a **settlement run** aggregates a half-open period by service and splits the
  total with integer floor math (``total * bps // 10000``), then stores the
  snapshot so a later report reads the same numbers.

``reconcile`` is the honest check: for every wallet-backed reservation that
was captured or refunded, the summed amount must equal the ledger's
``usage_capture`` transaction for that reservation, and the hash chain must
still verify. Nothing here retries or repairs silently; a mismatch is reported
with both numbers.
"""

import json
import secrets
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from suite.errors import SuiteError

__all__ = ["MeteringEngine", "METERS"]

METERS = ("requests", "tokens", "compute_ms", "storage_mb", "media")

_RESERVATION_STATUSES = ("reserved", "captured", "released", "refunded")
_IDEMPOTENCY_MIN = 8
_IDEMPOTENCY_MAX = 200


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _text(value: Any, field: str, limit: int = 128) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SuiteError(400, "invalid_%s" % field, "%s must be a non-empty string" % field)
    text = value.strip()
    if len(text) > limit:
        raise SuiteError(400, "invalid_%s" % field, "%s exceeds %d chars" % (field, limit))
    return text


def _optional_text(value: Any, field: str, limit: int = 128) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SuiteError(400, "invalid_%s" % field, "%s must be a string" % field)
    text = value.strip()
    if not text:
        return ""
    if len(text) > limit:
        raise SuiteError(400, "invalid_%s" % field, "%s exceeds %d chars" % (field, limit))
    return text


def _meter(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if text not in METERS:
        raise SuiteError(400, "invalid_meter", "meter must be one of %s" % ", ".join(METERS))
    return text


def _quantity(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise SuiteError(400, "invalid_quantity", "quantity must be a positive integer")
    return value


def _idempotency_key(value: Any) -> str:
    if not isinstance(value, str):
        raise SuiteError(400, "invalid_idempotency_key", "idempotency_key must be a string")
    text = value.strip()
    if len(text) < _IDEMPOTENCY_MIN or len(text) > _IDEMPOTENCY_MAX:
        raise SuiteError(
            400, "invalid_idempotency_key",
            "idempotency_key must be %d..%d chars" % (_IDEMPOTENCY_MIN, _IDEMPOTENCY_MAX),
        )
    return text


def _unit_price(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteError(400, "invalid_price", "unit_price_minor must be an integer")
    if value < 0:
        raise SuiteError(400, "invalid_price", "unit_price_minor must be >= 0")
    return value


def _currency(value: Any) -> str:
    if not isinstance(value, str):
        raise SuiteError(400, "invalid_currency", "currency must be a string")
    text = value.strip()
    if not text or len(text) > 16:
        raise SuiteError(400, "invalid_currency", "currency must be 1..16 chars")
    return text


class MeteringEngine:
    """Server-side meter prices, usage events, wallet holds and settlement."""

    def __init__(self, db: Database, *, ledger: Any = None, entitlements: Any = None,
                 platform_fee_bps: int = 500,
                 clock: Callable[[], int] = now_ms) -> None:
        if (isinstance(platform_fee_bps, bool) or not isinstance(platform_fee_bps, int)
                or platform_fee_bps < 0 or platform_fee_bps > 10000):
            raise SuiteError(400, "invalid_platform_fee",
                             "platform_fee_bps must be an integer within 0..10000")
        self.db = db
        self.ledger = ledger
        self.entitlements = entitlements
        self.platform_fee_bps = int(platform_fee_bps)
        self.clock = clock

    # ── prices ──────────────────────────────────────────────────────────────

    def set_price(self, service_id: Any, meter: Any, unit_price_minor: Any,
                  currency: Any = "POPX-CP") -> Dict[str, Any]:
        """Upsert the one price a service has for a meter."""
        service_id = _text(service_id, "service_id", 128)
        meter = _meter(meter)
        unit_price_minor = _unit_price(unit_price_minor)
        currency = _currency(currency)
        ts = self.clock()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT service_id FROM suite_meter_prices WHERE service_id = ? AND meter = ?",
                (service_id, meter),
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO suite_meter_prices (service_id, meter, unit_price_minor,"
                    " currency, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
                    (service_id, meter, unit_price_minor, currency, ts),
                )
            else:
                conn.execute(
                    "UPDATE suite_meter_prices SET unit_price_minor = ?, currency = ?,"
                    " updated_at_ms = ? WHERE service_id = ? AND meter = ?",
                    (unit_price_minor, currency, ts, service_id, meter),
                )
        return self.get_price(service_id, meter)

    def get_price(self, service_id: Any, meter: Any) -> Dict[str, Any]:
        service_id = _text(service_id, "service_id", 128)
        meter = _meter(meter)
        row = self.db.query_one(
            "SELECT * FROM suite_meter_prices WHERE service_id = ? AND meter = ?",
            (service_id, meter),
        )
        if row is None:
            raise SuiteError(404, "price_unknown",
                             "%r has no price for meter %r" % (service_id, meter))
        item = dict(row)
        item["unit_price_minor"] = int(item["unit_price_minor"])
        item["updated_at_ms"] = int(item["updated_at_ms"])
        return item

    def prices(self, service_id: Optional[Any] = None) -> List[Dict[str, Any]]:
        if service_id is None:
            rows = self.db.query(
                "SELECT * FROM suite_meter_prices ORDER BY service_id, meter"
            )
        else:
            sid = _text(service_id, "service_id", 128)
            rows = self.db.query(
                "SELECT * FROM suite_meter_prices WHERE service_id = ? ORDER BY meter", (sid,)
            )
        result = []
        for row in rows:
            item = dict(row)
            item["unit_price_minor"] = int(item["unit_price_minor"])
            item["updated_at_ms"] = int(item["updated_at_ms"])
            result.append(item)
        return result

    # ── usage events ────────────────────────────────────────────────────────

    def record(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Price and store one usage event; the caller reports no amount.

        The idempotency key is answered before anything else: a replay returns
        the original row untouched (no quota is consumed), and a key reused for
        a different service/subject/meter/quantity is a 409. A quota refusal
        from the entitlement seam bubbles up inside the same transaction, so
        the event is never stored for usage the quota did not allow.
        """
        if not isinstance(body, dict):
            raise SuiteError(400, "invalid_body", "a usage event must be an object")
        service_id = _text(body.get("service_id"), "service_id", 128)
        subject_id = _text(body.get("subject_id"), "subject_id", 128)
        meter = _meter(body.get("meter"))
        quantity = _quantity(body.get("quantity"))
        key = _idempotency_key(body.get("idempotency_key"))
        entitlement_id = _optional_text(body.get("entitlement_id"), "entitlement_id", 128)
        detail = body.get("detail")
        if detail is None:
            detail = {}
        if not isinstance(detail, dict):
            raise SuiteError(400, "invalid_detail", "detail must be an object")
        ts = self.clock()
        occurred_at = body.get("occurred_at_ms")
        if occurred_at is None:
            occurred_at = ts
        elif isinstance(occurred_at, bool) or not isinstance(occurred_at, int):
            raise SuiteError(400, "invalid_occurred_at_ms", "occurred_at_ms must be an integer")
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM suite_usage_events WHERE idempotency_key = ?", (key,)
            ).fetchone()
            if existing is not None:
                if (existing["service_id"] != service_id
                        or existing["subject_id"] != subject_id
                        or existing["meter"] != meter
                        or int(existing["quantity"]) != quantity):
                    raise SuiteError(
                        409, "idempotency_conflict",
                        "idempotency_key %r already names different usage" % key,
                    )
                return {"created": False, "event": self._event_dict(existing)}
            price_row = conn.execute(
                "SELECT * FROM suite_meter_prices WHERE service_id = ? AND meter = ?",
                (service_id, meter),
            ).fetchone()
            if price_row is None:
                raise SuiteError(404, "price_unknown",
                                 "%r has no price for meter %r" % (service_id, meter))
            unit_price_minor = int(price_row["unit_price_minor"])
            currency = str(price_row["currency"])
            amount_minor = unit_price_minor * quantity
            if entitlement_id and self.entitlements is not None:
                self.entitlements.consume_in(conn, entitlement_id, quantity, now=ts)
            event_id = "uev_%s" % secrets.token_hex(12)
            conn.execute(
                "INSERT INTO suite_usage_events (event_id, idempotency_key, service_id,"
                " subject_id, entitlement_id, meter, quantity, unit_price_minor,"
                " amount_minor, currency, occurred_at_ms, received_at_ms, reservation_id,"
                " detail_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)",
                (event_id, key, service_id, subject_id, entitlement_id, meter, quantity,
                 unit_price_minor, amount_minor, currency, occurred_at, ts, _json(detail)),
            )
            row = conn.execute(
                "SELECT * FROM suite_usage_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return {"created": True, "event": self._event_dict(row)}

    def summary(self, *, service_id: Optional[Any] = None) -> Dict[str, Any]:
        """Counts and sums by meter/currency, reservations by status, ledger health."""
        sid = _text(service_id, "service_id", 128) if service_id is not None else ""
        clauses: List[str] = []
        params: List[Any] = []
        if sid:
            clauses.append("service_id = ?")
            params.append(sid)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        by_meter = []
        for row in self.db.query(
            "SELECT meter, currency, COUNT(*) AS events,"
            " COALESCE(SUM(quantity), 0) AS quantity,"
            " COALESCE(SUM(amount_minor), 0) AS amount_minor"
            " FROM suite_usage_events%s GROUP BY meter, currency ORDER BY meter, currency"
            % where, tuple(params),
        ):
            by_meter.append({
                "meter": str(row["meter"]),
                "currency": str(row["currency"]),
                "events": int(row["events"]),
                "quantity": int(row["quantity"]),
                "amount_minor": int(row["amount_minor"]),
            })
        reservations: Dict[str, Dict[str, int]] = {
            status: {"count": 0, "amount_minor": 0} for status in _RESERVATION_STATUSES
        }
        for row in self.db.query(
            "SELECT status, COUNT(*) AS count, COALESCE(SUM(amount_minor), 0) AS amount_minor"
            " FROM suite_usage_reservations%s GROUP BY status ORDER BY status" % where,
            tuple(params),
        ):
            reservations[str(row["status"])] = {
                "count": int(row["count"]),
                "amount_minor": int(row["amount_minor"]),
            }
        result: Dict[str, Any] = {
            "service_id": sid,
            "events": {
                "count": sum(item["events"] for item in by_meter),
                "quantity": sum(item["quantity"] for item in by_meter),
                "amount_minor": sum(item["amount_minor"] for item in by_meter),
            },
            "by_meter": by_meter,
            "reservations": reservations,
            "reservations_total": sum(item["count"] for item in reservations.values()),
        }
        if self.ledger is not None:
            result["ledger"] = {
                "chain_valid": bool(self.ledger.verify_chain()),
                "summary": self.ledger.summary(),
            }
        return result

    # ── reservations ────────────────────────────────────────────────────────

    def reserve(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Price a hold; with a wallet the ledger books it before the row exists."""
        if not isinstance(body, dict):
            raise SuiteError(400, "invalid_body", "a reservation must be an object")
        service_id = _text(body.get("service_id"), "service_id", 128)
        subject_id = _text(body.get("subject_id"), "subject_id", 128)
        meter = _meter(body.get("meter"))
        quantity = _quantity(body.get("quantity"))
        wallet_id = _optional_text(body.get("wallet_id"), "wallet_id", 128)
        currency = body.get("currency")
        currency = "POPX-CP" if currency is None else _currency(currency)
        price = self.get_price(service_id, meter)
        amount_minor = int(price["unit_price_minor"]) * quantity
        if amount_minor <= 0:
            raise SuiteError(400, "invalid_amount",
                             "a reservation needs a positive amount; free usage needs no hold")
        reservation_id = "urs_%s" % secrets.token_hex(12)
        ts = self.clock()
        if wallet_id:
            self._require_ledger()
            self.ledger.usage_reserve(
                wallet_id, amount_minor, reservation_id=reservation_id,
                currency=currency,
                detail={"service_id": service_id, "subject_id": subject_id,
                        "meter": meter, "quantity": quantity},
            )
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_usage_reservations (reservation_id, subject_id,"
                " service_id, meter, amount_minor, currency, wallet_id, status,"
                " created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?)",
                (reservation_id, subject_id, service_id, meter, amount_minor, currency,
                 wallet_id, ts, ts),
            )
            row = conn.execute(
                "SELECT * FROM suite_usage_reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            return self._reservation_dict(row)

    def capture(self, reservation_id: Any) -> Dict[str, Any]:
        """Releases the hold into revenue; a captured reservation answers itself."""
        rid = _text(reservation_id, "reservation_id", 128)
        row = self._reservation(rid)
        if row["status"] == "captured":
            return row
        if row["status"] != "reserved":
            raise SuiteError(409, "reservation_not_reserved",
                             "reservation %r is %s" % (rid, row["status"]))
        wallet_id = str(row["wallet_id"] or "")
        if wallet_id:
            self._require_ledger()
            self._transition(rid, "reserved", "captured")
            try:
                self.ledger.usage_capture(
                    wallet_id, int(row["amount_minor"]), reservation_id=rid,
                    currency=str(row["currency"]),
                )
            except BaseException:
                self._revert(rid, "captured", "reserved")
                raise
            return self._reservation(rid)
        self._transition(rid, "reserved", "captured")
        return self._reservation(rid)

    def release(self, reservation_id: Any) -> Dict[str, Any]:
        """Gives the hold back; a released reservation answers itself."""
        rid = _text(reservation_id, "reservation_id", 128)
        row = self._reservation(rid)
        if row["status"] == "released":
            return row
        if row["status"] != "reserved":
            raise SuiteError(409, "reservation_not_reserved",
                             "reservation %r is %s" % (rid, row["status"]))
        wallet_id = str(row["wallet_id"] or "")
        if wallet_id:
            self._require_ledger()
            self._transition(rid, "reserved", "released")
            try:
                self.ledger.usage_release(
                    wallet_id, int(row["amount_minor"]), reservation_id=rid,
                    currency=str(row["currency"]),
                )
            except BaseException:
                self._revert(rid, "released", "reserved")
                raise
            return self._reservation(rid)
        self._transition(rid, "reserved", "released")
        return self._reservation(rid)

    def refund(self, reservation_id: Any, reason: str = "") -> Dict[str, Any]:
        """Reverses a capture; a refunded reservation answers itself."""
        rid = _text(reservation_id, "reservation_id", 128)
        row = self._reservation(rid)
        if row["status"] == "refunded":
            return row
        if row["status"] != "captured":
            raise SuiteError(409, "reservation_not_reserved",
                             "reservation %r is %s, not captured" % (rid, row["status"]))
        wallet_id = str(row["wallet_id"] or "")
        reason_text = str(reason or "").strip()[:512]
        if wallet_id:
            self._require_ledger()
            self._transition(rid, "captured", "refunded")
            try:
                self.ledger.usage_refund(
                    wallet_id, int(row["amount_minor"]), reservation_id=rid,
                    currency=str(row["currency"]), reason=reason_text,
                )
            except BaseException:
                self._revert(rid, "refunded", "captured")
                raise
            return self._reservation(rid)
        self._transition(rid, "captured", "refunded")
        return self._reservation(rid)

    # ── settlement ──────────────────────────────────────────────────────────

    def settle(self, *, period_start_ms: int, period_end_ms: int) -> Dict[str, Any]:
        """Aggregate ``[start, end)`` by service and store the fee split snapshot."""
        if isinstance(period_start_ms, bool) or not isinstance(period_start_ms, int):
            raise SuiteError(400, "invalid_period", "period_start_ms must be an integer")
        if isinstance(period_end_ms, bool) or not isinstance(period_end_ms, int):
            raise SuiteError(400, "invalid_period", "period_end_ms must be an integer")
        start, end = int(period_start_ms), int(period_end_ms)
        if end <= start:
            raise SuiteError(400, "invalid_period",
                             "period_end_ms must be greater than period_start_ms")
        ts = self.clock()
        with self.db.transaction() as conn:
            rows = conn.execute(
                "SELECT service_id, COUNT(*) AS events,"
                " COALESCE(SUM(amount_minor), 0) AS total_minor"
                " FROM suite_usage_events WHERE occurred_at_ms >= ? AND occurred_at_ms < ?"
                " GROUP BY service_id ORDER BY service_id",
                (start, end),
            ).fetchall()
            currency_rows = conn.execute(
                "SELECT DISTINCT currency FROM suite_usage_events"
                " WHERE occurred_at_ms >= ? AND occurred_at_ms < ? ORDER BY currency",
                (start, end),
            ).fetchall()
            held = conn.execute(
                "SELECT COUNT(*) FROM suite_usage_reservations"
                " WHERE status = 'reserved' AND created_at_ms < ?", (end,),
            ).fetchone()[0]
            currencies = [str(row[0]) for row in currency_rows]
            if len(currencies) == 1:
                currency = currencies[0]
            elif currencies:
                currency = "MIXED"
            else:
                currency = "POPX-CP"
            services = []
            for row in rows:
                total_minor = int(row["total_minor"])
                platform_fee_minor = total_minor * self.platform_fee_bps // 10000
                services.append({
                    "service_id": str(row["service_id"]),
                    "events": int(row["events"]),
                    "total_minor": total_minor,
                    "platform_fee_minor": platform_fee_minor,
                    "merchant_share_minor": total_minor - platform_fee_minor,
                })
            totals = {
                "services": len(services),
                "events": sum(item["events"] for item in services),
                "total_minor": sum(item["total_minor"] for item in services),
                "platform_fee_minor": sum(item["platform_fee_minor"] for item in services),
                "merchant_share_minor": sum(item["merchant_share_minor"] for item in services),
            }
            totals_json = {
                "currency": currency,
                "services": services,
                "reserved_at_period_end": int(held),
                "totals": totals,
            }
            run_id = "stl_%s" % secrets.token_hex(12)
            conn.execute(
                "INSERT INTO suite_settlement_runs (run_id, period_start_ms, period_end_ms,"
                " currency, platform_fee_bps, totals_json, created_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, start, end, currency, self.platform_fee_bps,
                 _json(totals_json), ts),
            )
        return {
            "run_id": run_id,
            "period_start_ms": start,
            "period_end_ms": end,
            "currency": currency,
            "platform_fee_bps": self.platform_fee_bps,
            "totals": totals_json,
            "created_at_ms": ts,
        }

    # ── reconciliation ──────────────────────────────────────────────────────

    def reconcile(self, *, service_id: Optional[Any] = None) -> Dict[str, Any]:
        """Compare wallet-backed reservations with the ledger's captures."""
        if self.ledger is None:
            raise SuiteError(409, "ledger_unavailable",
                             "reconciliation needs a ledger to compare against")
        params: List[Any] = []
        filter_sql = ""
        if service_id is not None:
            filter_sql = " AND service_id = ?"
            params.append(_text(service_id, "service_id", 128))
        reservations = self.db.query(
            "SELECT reservation_id, wallet_id, amount_minor FROM suite_usage_reservations"
            " WHERE wallet_id != '' AND status IN ('captured','refunded')" + filter_sql
            + " ORDER BY reservation_id",
            tuple(params),
        )
        ledger_db = getattr(self.ledger, "db", self.db)
        captured: Dict[str, int] = {}
        for row in ledger_db.query(
            "SELECT order_id, COALESCE(SUM(amount_minor), 0) AS amount_minor"
            " FROM ledger_transactions WHERE kind = 'usage_capture' GROUP BY order_id"
        ):
            captured[str(row["order_id"])] = int(row["amount_minor"])
        mismatches: List[Dict[str, Any]] = []
        for row in reservations:
            rid = str(row["reservation_id"])
            expected = int(row["amount_minor"])
            booked = captured.get(rid)
            if booked is None:
                mismatches.append({
                    "reservation_id": rid,
                    "wallet_id": str(row["wallet_id"]),
                    "expected_minor": expected,
                    "ledger_minor": None,
                    "reason": "capture_missing",
                })
            elif booked != expected:
                mismatches.append({
                    "reservation_id": rid,
                    "wallet_id": str(row["wallet_id"]),
                    "expected_minor": expected,
                    "ledger_minor": booked,
                    "reason": "amount_mismatch",
                })
        chain_valid = bool(self.ledger.verify_chain())
        return {
            "checked": len(reservations),
            "mismatches": mismatches,
            "ledger_chain_valid": chain_valid,
            "balanced": chain_valid and not mismatches,
        }

    # ── internals ───────────────────────────────────────────────────────────

    def _event_dict(self, row: Any) -> Dict[str, Any]:
        item = dict(row)
        item["detail"] = json.loads(item.pop("detail_json") or "{}")
        for key in ("quantity", "unit_price_minor", "amount_minor",
                    "occurred_at_ms", "received_at_ms"):
            item[key] = int(item[key])
        return item

    def _reservation_dict(self, row: Any) -> Dict[str, Any]:
        item = dict(row)
        for key in ("amount_minor", "created_at_ms", "updated_at_ms"):
            item[key] = int(item[key])
        item["wallet_id"] = str(item.get("wallet_id") or "")
        return item

    def _reservation(self, reservation_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_usage_reservations WHERE reservation_id = ?",
            (reservation_id,),
        )
        if row is None:
            raise SuiteError(404, "reservation_unknown",
                             "reservation %r does not exist" % reservation_id)
        return self._reservation_dict(row)

    def _transition(self, reservation_id: str, from_status: str, to_status: str) -> None:
        ts = self.clock()
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE suite_usage_reservations SET status = ?, updated_at_ms = ?"
                " WHERE reservation_id = ? AND status = ?",
                (to_status, ts, reservation_id, from_status),
            )
            if cursor.rowcount != 1:
                raise SuiteError(409, "reservation_not_reserved",
                                 "reservation %r left %s concurrently"
                                 % (reservation_id, from_status))

    def _revert(self, reservation_id: str, from_status: str, to_status: str) -> None:
        """Best effort: put the row back after the ledger refused the movement."""
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE suite_usage_reservations SET status = ?, updated_at_ms = ?"
                    " WHERE reservation_id = ? AND status = ?",
                    (to_status, self.clock(), reservation_id, from_status),
                )
        except Exception:  # noqa: BLE001 — the original ledger refusal is the error
            pass

    def _require_ledger(self) -> None:
        if self.ledger is None:
            raise SuiteError(409, "ledger_unavailable",
                             "a wallet-backed reservation needs a ledger")


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Metering 2.0: pricing, dedupe, quota rollback, holds, settlement, reconcile."""
    from app.billing_service import LedgerError, PlatformLedger

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("metering self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "metering self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("metering self_test failed: %s did not raise" % name)

    def refuses_ledger(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except LedgerError as exc:
            if exc.code != code:
                raise AssertionError(
                    "metering self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("metering self_test failed: %s did not raise" % name)

    class StubEntitlements:
        """The entitlement engine's consume_in seam, held still for the test."""

        def __init__(self) -> None:
            self.limits: Dict[str, int] = {}
            self.used: Dict[str, int] = {}

        def add(self, entitlement_id: str, quota_total: int) -> None:
            self.limits[entitlement_id] = quota_total
            self.used[entitlement_id] = 0

        def consume_in(self, conn: Any, entitlement_id: str, quantity: int, *,
                       now: int) -> Dict[str, Any]:
            if conn is None:
                raise AssertionError("consume_in needs the event's connection")
            if entitlement_id not in self.limits:
                raise SuiteError(404, "entitlement_unknown",
                                 "no entitlement %r" % entitlement_id)
            total = self.limits[entitlement_id]
            used = self.used[entitlement_id]
            if total and used + quantity > total:
                raise SuiteError(
                    409, "entitlement_exhausted",
                    "entitlement %r has %d of %d left" % (entitlement_id, total - used, total),
                )
            self.used[entitlement_id] = used + quantity
            return {"entitlement_id": entitlement_id, "quantity": quantity,
                    "used": self.used[entitlement_id], "quota_total": total, "now": now}

    with tempfile.TemporaryDirectory(prefix="popopx-suite-metering-") as tmp:
        db = Database(Path(tmp) / "metering.db")
        clock = [1_800_000_000_000]
        engine = MeteringEngine(db, clock=lambda: clock[0])
        quota = StubEntitlements()
        metered = MeteringEngine(db, entitlements=quota, clock=lambda: clock[0])
        ledger = PlatformLedger(db, clock=lambda: clock[0])
        wallet_engine = MeteringEngine(db, ledger=ledger, clock=lambda: clock[0])
        service_id = "svc.metering.example"
        subject_id = "pw_metering_test"

        def body(**overrides: Any) -> Dict[str, Any]:
            values: Dict[str, Any] = {
                "service_id": service_id,
                "subject_id": subject_id,
                "meter": "requests",
                "quantity": 1,
                "idempotency_key": "metering-0001",
            }
            values.update(overrides)
            return values

        try:
            # ── prices ──────────────────────────────────────────────────────
            first = engine.set_price(service_id, "requests", 7)
            check("metering.set_price_upserts",
                  first["unit_price_minor"] == 7 and first["currency"] == "POPX-CP")
            second = engine.set_price(service_id, "requests", 9)
            check("metering.set_price_replaces",
                  second["unit_price_minor"] == 9
                  and engine.get_price(service_id, "requests")["unit_price_minor"] == 9
                  and db.scalar("SELECT COUNT(*) FROM suite_meter_prices") == 1)
            refuses("metering.refuses_negative_price", "invalid_price",
                    lambda: engine.set_price(service_id, "requests", -1))
            refuses("metering.refuses_bool_price", "invalid_price",
                    lambda: engine.set_price(service_id, "requests", True))
            refuses("metering.refuses_float_price", "invalid_price",
                    lambda: engine.set_price(service_id, "requests", 2.5))
            refuses("metering.refuses_unknown_meter", "invalid_meter",
                    lambda: engine.set_price(service_id, "gigabytes", 1))
            refuses("metering.refuses_empty_service_id", "invalid_service_id",
                    lambda: engine.set_price("", "requests", 1))
            engine.set_price(service_id, "requests", 7)
            refuses("metering.unknown_price_is_404", "price_unknown",
                    lambda: engine.get_price(service_id, "media"))
            check("metering.prices_lists",
                  [p["meter"] for p in engine.prices(service_id)] == ["requests"]
                  and len(engine.prices()) == 1)

            # ── usage events ────────────────────────────────────────────────
            refuses("metering.refuses_unpriced_record", "price_unknown",
                    lambda: engine.record(body(meter="media", idempotency_key="metering-0000")))
            refuses("metering.refuses_zero_quantity", "invalid_quantity",
                    lambda: engine.record(body(quantity=0)))
            refuses("metering.refuses_bool_quantity", "invalid_quantity",
                    lambda: engine.record(body(quantity=True)))
            refuses("metering.refuses_float_quantity", "invalid_quantity",
                    lambda: engine.record(body(quantity=3.0)))
            refuses("metering.refuses_short_key", "invalid_idempotency_key",
                    lambda: engine.record(body(idempotency_key="short")))

            recorded = engine.record(
                body(quantity=3, idempotency_key="metering-0001", amount=999_999)
            )
            event = recorded["event"]
            check("metering.record_prices_server_side",
                  recorded["created"] is True and event["unit_price_minor"] == 7
                  and event["quantity"] == 3 and event["amount_minor"] == 21
                  and event["currency"] == "POPX-CP")
            check("metering.ignores_caller_amount",
                  "amount" not in event
                  and db.scalar("SELECT amount_minor FROM suite_usage_events"
                                " WHERE idempotency_key = ?", ("metering-0001",)) == 21)
            replay = engine.record(
                body(quantity=3, idempotency_key="metering-0001", amount=1)
            )
            check("metering.dedupe_returns_original",
                  replay["created"] is False
                  and replay["event"]["event_id"] == event["event_id"])
            check("metering.dedupe_does_not_double_count",
                  db.scalar("SELECT COUNT(*) FROM suite_usage_events"
                            " WHERE idempotency_key = ?", ("metering-0001",)) == 1)
            refuses("metering.conflicting_reuse_refused", "idempotency_conflict",
                    lambda: engine.record(body(quantity=4, idempotency_key="metering-0001")))

            # ── entitlement quota via the consume_in seam ──────────────────
            quota.add("ent_quota_2", 2)
            metered.record(body(quantity=1, idempotency_key="ent-00001",
                                entitlement_id="ent_quota_2"))
            metered.record(body(quantity=1, idempotency_key="ent-00002",
                                entitlement_id="ent_quota_2"))
            refuses("metering.entitlement_quota_enforced", "entitlement_exhausted",
                    lambda: metered.record(body(quantity=1, idempotency_key="ent-00003",
                                                entitlement_id="ent_quota_2")))
            check("metering.entitlement_refusal_rolls_back",
                  db.scalar("SELECT COUNT(*) FROM suite_usage_events"
                            " WHERE entitlement_id = ?", ("ent_quota_2",)) == 2)
            replay_quota = metered.record(
                body(quantity=1, idempotency_key="ent-00001", entitlement_id="ent_quota_2")
            )
            check("metering.dedupe_skips_quota",
                  replay_quota["created"] is False and quota.used["ent_quota_2"] == 2)
            quota.add("ent_unlimited", 0)
            for index in range(3):
                metered.record(body(quantity=1, idempotency_key="unl-0000%d" % index,
                                    entitlement_id="ent_unlimited"))
            check("metering.unlimited_quota_consumes",
                  quota.used["ent_unlimited"] == 3
                  and db.scalar("SELECT COUNT(*) FROM suite_usage_events"
                                " WHERE entitlement_id = ?", ("ent_unlimited",)) == 3)

            # ── reservations without a wallet ──────────────────────────────
            engine.set_price(service_id, "compute_ms", 5)
            no_wallet = engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_1",
                "meter": "compute_ms", "quantity": 10,
            })
            check("metering.reservation_without_wallet",
                  no_wallet["reservation_id"].startswith("urs_")
                  and no_wallet["wallet_id"] == ""
                  and no_wallet["status"] == "reserved"
                  and no_wallet["amount_minor"] == 50)
            captured = engine.capture(no_wallet["reservation_id"])
            check("metering.capture_without_wallet", captured["status"] == "captured")
            again = engine.capture(no_wallet["reservation_id"])
            check("metering.capture_is_idempotent",
                  again["status"] == "captured"
                  and again["reservation_id"] == no_wallet["reservation_id"])
            refuses("metering.unknown_reservation_is_404", "reservation_unknown",
                    lambda: engine.capture("urs_missing"))

            released = engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_2",
                "meter": "compute_ms", "quantity": 2,
            })
            engine.release(released["reservation_id"])
            refuses("metering.released_capture_refused", "reservation_not_reserved",
                    lambda: engine.capture(released["reservation_id"]))
            check("metering.release_is_idempotent",
                  engine.release(released["reservation_id"])["status"] == "released")

            orphan = engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_3",
                "meter": "compute_ms", "quantity": 3,
            })
            refuses("metering.refund_before_capture_refused", "reservation_not_reserved",
                    lambda: engine.refund(orphan["reservation_id"]))
            engine.release(orphan["reservation_id"])

            # ── reservations with a PlatformLedger hold ────────────────────
            ledger.ensure_wallet("usage:pw_test", owner="pw_test", currency="POPX-CP")
            ledger.grant("usage:pw_test", 1000, idempotency_key="grant:pw_test:seed")
            engine.set_price(service_id, "media", 3)

            hold = wallet_engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_w",
                "meter": "media", "quantity": 20, "wallet_id": "usage:pw_test",
            })
            wallet = ledger.wallet("usage:pw_test")
            check("metering.reserve_books_ledger_first",
                  hold["amount_minor"] == 60
                  and wallet["available_minor"] == 940
                  and wallet["reserved_minor"] == 60)
            wallet_engine.capture(hold["reservation_id"])
            wallet = ledger.wallet("usage:pw_test")
            check("metering.capture_clears_hold",
                  wallet["available_minor"] == 940 and wallet["reserved_minor"] == 0)
            check("metering.capture_keeps_chain_valid", ledger.verify_chain() is True)
            wallet_engine.refund(hold["reservation_id"], reason="self_test")
            wallet = ledger.wallet("usage:pw_test")
            check("metering.refund_after_capture",
                  wallet["available_minor"] == 1000 and wallet["reserved_minor"] == 0
                  and db.scalar("SELECT status FROM suite_usage_reservations"
                                " WHERE reservation_id = ?",
                                (hold["reservation_id"],)) == "refunded")

            hold2 = wallet_engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_w",
                "meter": "media", "quantity": 10, "wallet_id": "usage:pw_test",
            })
            held = ledger.wallet("usage:pw_test")
            wallet_engine.release(hold2["reservation_id"])
            wallet = ledger.wallet("usage:pw_test")
            check("metering.release_restores_available",
                  held["available_minor"] == 970 and held["reserved_minor"] == 30
                  and wallet["available_minor"] == 1000 and wallet["reserved_minor"] == 0)

            hold3 = wallet_engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_w",
                "meter": "media", "quantity": 5, "wallet_id": "usage:pw_test",
            })
            wallet_engine.capture(hold3["reservation_id"])
            again3 = wallet_engine.capture(hold3["reservation_id"])
            check("metering.capture_ledger_books_once",
                  again3["status"] == "captured"
                  and db.scalar("SELECT COUNT(*) FROM ledger_transactions"
                                " WHERE kind = 'usage_capture' AND order_id = ?",
                                (hold3["reservation_id"],)) == 1)
            refuses("metering.captured_release_refused", "reservation_not_reserved",
                    lambda: wallet_engine.release(hold3["reservation_id"]))

            reservation_rows = db.scalar("SELECT COUNT(*) FROM suite_usage_reservations")
            refuses_ledger("metering.overspend_refused", "insufficient_funds",
                           lambda: wallet_engine.reserve({
                               "service_id": service_id, "subject_id": "pw_res_w",
                               "meter": "media", "quantity": 100_000,
                               "wallet_id": "usage:pw_test",
                           }))
            check("metering.overspend_books_nothing",
                  db.scalar("SELECT COUNT(*) FROM suite_usage_reservations") == reservation_rows
                  and ledger.wallet("usage:pw_test")["available_minor"] == 985)

            # ── reconciliation ─────────────────────────────────────────────
            refuses("metering.reconcile_requires_ledger", "ledger_unavailable",
                    lambda: engine.reconcile())
            report = wallet_engine.reconcile()
            check("metering.reconcile_balanced",
                  report["checked"] == 2 and report["mismatches"] == []
                  and report["ledger_chain_valid"] is True and report["balanced"] is True)

            # A hold that must still be "reserved" when the period closes.
            alive = wallet_engine.reserve({
                "service_id": service_id, "subject_id": "pw_res_w",
                "meter": "media", "quantity": 2, "wallet_id": "usage:pw_test",
            })
            check("metering.reservation_stays_reserved", alive["status"] == "reserved")

            # ── settlement ─────────────────────────────────────────────────
            period_start = 1_000
            period_end = clock[0] + 60_000
            engine.set_price("svc.settle.example", "requests", 1)
            engine.record({
                "service_id": "svc.settle.example", "subject_id": "pw_settle",
                "meter": "requests", "quantity": 500, "idempotency_key": "settle-0001",
                "occurred_at_ms": clock[0],
            })
            engine.record({
                "service_id": "svc.settle.example", "subject_id": "pw_settle",
                "meter": "requests", "quantity": 501, "idempotency_key": "settle-0002",
                "occurred_at_ms": clock[0],
            })
            refuses("metering.settle_period_validated", "invalid_period",
                    lambda: engine.settle(period_start_ms=5_000, period_end_ms=5_000))
            refuses("metering.settle_period_types", "invalid_period",
                    lambda: engine.settle(period_start_ms="0", period_end_ms=period_end))
            run = engine.settle(period_start_ms=period_start, period_end_ms=period_end)
            settle_rows = [item for item in run["totals"]["services"]
                           if item["service_id"] == "svc.settle.example"]
            check("metering.settle_integer_fee_math",
                  len(settle_rows) == 1
                  and settle_rows[0]["total_minor"] == 1001
                  and settle_rows[0]["platform_fee_minor"] == 50
                  and settle_rows[0]["merchant_share_minor"] == 951)
            check("metering.settle_totals_match_events",
                  run["totals"]["totals"]["events"]
                  == db.scalar("SELECT COUNT(*) FROM suite_usage_events"
                               " WHERE occurred_at_ms >= ? AND occurred_at_ms < ?",
                               (period_start, period_end))
                  and run["totals"]["totals"]["total_minor"]
                  == db.scalar("SELECT COALESCE(SUM(amount_minor), 0)"
                               " FROM suite_usage_events"
                               " WHERE occurred_at_ms >= ? AND occurred_at_ms < ?",
                               (period_start, period_end)))
            check("metering.settle_holds_period_end",
                  run["totals"]["reserved_at_period_end"] == 1)
            stored_run = db.query_one(
                "SELECT * FROM suite_settlement_runs WHERE run_id = ?", (run["run_id"],)
            )
            check("metering.settle_stores_run",
                  run["run_id"].startswith("stl_")
                  and run["currency"] == "POPX-CP"
                  and stored_run is not None
                  and int(stored_run["platform_fee_bps"]) == 500
                  and json.loads(stored_run["totals_json"])["currency"] == "POPX-CP")

            # ── summary ────────────────────────────────────────────────────
            summary = engine.summary()
            raw_events = db.scalar("SELECT COUNT(*) FROM suite_usage_events")
            raw_amount = db.scalar(
                "SELECT COALESCE(SUM(amount_minor), 0) FROM suite_usage_events"
            )
            check("metering.summary_shape",
                  summary["events"]["count"] == raw_events
                  and summary["events"]["amount_minor"] == raw_amount
                  and isinstance(summary["by_meter"], list)
                  and {entry["meter"] for entry in summary["by_meter"]} == {"requests"}
                  and all({"meter", "currency", "events", "quantity", "amount_minor"}
                          <= set(entry) for entry in summary["by_meter"]))
            check("metering.summary_reservations_by_status",
                  summary["reservations"]["reserved"]["count"] == 1
                  and summary["reservations"]["captured"]["count"] == 2
                  and summary["reservations"]["released"]["count"] == 3
                  and summary["reservations"]["refunded"]["count"] == 1
                  and summary["reservations_total"] == 7)
            check("metering.summary_filters_service",
                  engine.summary(service_id="svc.settle.example")["events"]["count"] == 2)
            ledger_summary = wallet_engine.summary()
            check("metering.summary_reports_ledger",
                  "ledger" not in summary
                  and ledger_summary["ledger"]["chain_valid"] is True
                  and ledger_summary["ledger"]["summary"]["transactions"] >= 3
                  and ledger_summary["ledger"]["summary"]["balanced"] is True)

            # ── audit: rows persist and integers come back as integers ─────
            stored_event = db.query_one(
                "SELECT * FROM suite_usage_events WHERE idempotency_key = ?",
                ("metering-0001",),
            )
            check("metering.audit_event_ints",
                  stored_event is not None
                  and type(stored_event["quantity"]) is int
                  and type(stored_event["unit_price_minor"]) is int
                  and type(stored_event["amount_minor"]) is int
                  and type(stored_event["occurred_at_ms"]) is int)
            stored_hold = db.query_one(
                "SELECT * FROM suite_usage_reservations WHERE reservation_id = ?",
                (no_wallet["reservation_id"],),
            )
            check("metering.audit_reservation_ints",
                  stored_hold is not None
                  and type(stored_hold["amount_minor"]) is int
                  and type(stored_hold["created_at_ms"]) is int)
            check("metering.audit_rows_persist",
                  db.scalar("SELECT COUNT(*) FROM suite_usage_reservations") == 7
                  and db.scalar("SELECT COUNT(*) FROM suite_settlement_runs") == 1
                  and db.scalar("SELECT COUNT(*) FROM suite_usage_events") == raw_events)
        finally:
            db.close()

    return checks
