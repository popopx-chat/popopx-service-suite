# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Anonymous usage metering: counts per service and time window, nothing else.

``usage_meter`` has five columns — ``service_id``, ``window_start_ms``,
``status_code``, ``calls``, ``updated_at_ms``. There is no column for a caller,
a contact, the node's queue address or a request body, and the write API refuses
identity-shaped field names (``identity_field_refused``) instead of ignoring
them, so an integration that tries to report "who called" learns immediately
that this ledger cannot hold the answer.

A quota is a number of *calls* per window (the window length is the service's
``quota_window_ms``). ``record_call`` checks and increments inside one
``BEGIN IMMEDIATE`` transaction: two concurrent calls at the last unit of quota
cannot both pass a read-then-write. A call that would exceed the quota is
refused and **not** counted; a call that fits is counted whatever its status
code, because the status histogram is the evidence an operator uses to decide
whether a service is broken.

The summary is aggregate by construction: totals, a status histogram and the
per-window rows. It is safe to hand to the merchant whose service it describes,
and it is the only export this module offers.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from . import store as store_module
from .errors import MarketplaceError

__all__ = [
    "ALLOWED_BODY_FIELDS",
    "IDENTITY_FIELDS",
    "METER_COLUMNS",
    "record_call",
    "record_from_body",
    "self_test",
    "summary",
]

#: The exact column set of the ledger. The self-test asserts the live schema
#: equals this, so a future migration that adds "just an ip column" fails there.
METER_COLUMNS = frozenset({"service_id", "window_start_ms", "status_code", "calls", "updated_at_ms"})

#: What the HTTP write body may contain.
ALLOWED_BODY_FIELDS = frozenset({"service_id", "status_code", "cost", "enforce_quota"})

#: Field names that mean "store who called". Refused by name, never ignored.
IDENTITY_FIELDS = frozenset(
    {
        "address",
        "body",
        "caller",
        "caller_id",
        "contact",
        "contact_id",
        "email",
        "ip",
        "message",
        "pairwise_uid",
        "payload",
        "phone",
        "prompt",
        "queue",
        "queue_address",
        "text",
        "uid",
        "uri",
        "user_id",
    }
)

MAX_COST = 1000


def _now(now_ms_value: Optional[int]) -> int:
    from app.database import now_ms

    return int(now_ms_value) if now_ms_value is not None else now_ms()


def _service_for_meter(db: Any, service_id: Any) -> Dict[str, Any]:
    wanted = str(service_id or "").strip()
    if not wanted:
        raise MarketplaceError("service_id_required")
    # Only a published row is a live contract; metering a draft, a suspended
    # or a removed service would hand out free quota to something the directory
    # does not offer.
    row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,))
    if row is None or str(row["status"]) != "published":
        raise MarketplaceError("service_not_found", wanted, status=404)
    return {key: row[key] for key in row.keys()}


def _window_for(now: int, window_ms: int) -> int:
    window = max(int(window_ms), 1)
    return (int(now) // window) * window


def record_call(
    db: Any,
    service_id: Any,
    *,
    status_code: Any = 200,
    cost: Any = 1,
    enforce_quota: bool = True,
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Count ``cost`` calls, or refuse them, against the service's window quota."""

    service = _service_for_meter(db, service_id)
    if isinstance(status_code, bool) or not isinstance(status_code, int) or not 100 <= status_code <= 599:
        raise MarketplaceError("status_code_invalid", "status_code must be 100..599")
    if isinstance(cost, bool) or not isinstance(cost, int) or not 1 <= cost <= MAX_COST:
        raise MarketplaceError("cost_invalid", "cost must be 1..%d" % MAX_COST)
    now = _now(now_ms_value)
    window_ms = int(service.get("quota_window_ms") or store_module.DAY_MS)
    window_start = _window_for(now, window_ms)
    quota = service.get("quota_calls")

    with db.transaction(immediate=True):
        used = int(
            db.scalar(
                "SELECT COALESCE(SUM(calls), 0) FROM usage_meter WHERE service_id = ? AND window_start_ms = ?",
                (service["service_id"], window_start),
            )
            or 0
        )
        if quota is not None and enforce_quota and used + cost > int(quota):
            return {
                "ok": True,
                "allowed": False,
                "recorded": False,
                "service_id": service["service_id"],
                "window_start_ms": window_start,
                "quota_window_ms": window_ms,
                "quota_calls": int(quota),
                "used": used,
                "remaining": max(0, int(quota) - used),
                "status_code": int(status_code),
                "cost": int(cost),
            }
        db.execute(
            "INSERT INTO usage_meter (service_id, window_start_ms, status_code, calls, updated_at_ms)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(service_id, window_start_ms, status_code)"
            " DO UPDATE SET calls = usage_meter.calls + excluded.calls, updated_at_ms = excluded.updated_at_ms",
            (service["service_id"], window_start, int(status_code), int(cost), now),
        )
        used_after = used + cost
        return {
            "ok": True,
            "allowed": True,
            "recorded": True,
            "service_id": service["service_id"],
            "window_start_ms": window_start,
            "quota_window_ms": window_ms,
            "quota_calls": int(quota) if quota is not None else None,
            "used": used_after,
            "remaining": max(0, int(quota) - used_after) if quota is not None else None,
            "status_code": int(status_code),
            "cost": int(cost),
        }


def record_from_body(db: Any, body: Mapping[str, Any], *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
    """Validate the HTTP body and record one call.

    The body is a closed vocabulary: four keys, and the identity-shaped ones are
    refused *by name* first, because "unknown field" would let a caller believe
    a `contact_id` was accepted-and-anonymised when it was merely a typo.
    """

    if not isinstance(body, Mapping):
        raise MarketplaceError("body_required", "expected a JSON object")
    for key in body.keys():
        name = str(key)
        if name in IDENTITY_FIELDS:
            raise MarketplaceError(
                "identity_field_refused",
                "%r is not a metering field; this ledger stores counts only" % name,
            )
        if name not in ALLOWED_BODY_FIELDS:
            raise MarketplaceError("field_unknown", name)
    if "service_id" not in body:
        raise MarketplaceError("service_id_required")
    enforce = body.get("enforce_quota", True)
    if not isinstance(enforce, bool):
        raise MarketplaceError("enforce_quota_invalid", "enforce_quota must be a boolean")
    return record_call(
        db,
        body.get("service_id"),
        status_code=body.get("status_code", 200),
        cost=body.get("cost", 1),
        enforce_quota=enforce,
        now_ms_value=now_ms_value,
    )


def summary(
    db: Any,
    service_id: Any,
    *,
    since_ms: Optional[int] = None,
    until_ms: Optional[int] = None,
    limit: Any = 200,
) -> Dict[str, Any]:
    """Aggregate totals for one service. Unknown services are a 404, removed ones are readable."""

    wanted = str(service_id or "").strip()
    if not wanted:
        raise MarketplaceError("service_id_required")
    row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,))
    if row is None:
        raise MarketplaceError("service_not_found", wanted, status=404)
    service = {key: row[key] for key in row.keys()}
    clauses = ["service_id = ?"]
    params: List[Any] = [wanted]
    if since_ms is not None:
        clauses.append("window_start_ms >= ?")
        params.append(int(since_ms))
    if until_ms is not None:
        clauses.append("window_start_ms < ?")
        params.append(int(until_ms))
    if isinstance(limit, bool) or not isinstance(limit, int):
        limit = 200
    rows = db.query(
        "SELECT window_start_ms, status_code, calls, updated_at_ms FROM usage_meter WHERE "
        + " AND ".join(clauses)
        + " ORDER BY window_start_ms DESC, status_code ASC LIMIT ?",
        params + [max(1, min(int(limit), 1000))],
    )
    windows: List[Dict[str, Any]] = []
    by_status: Dict[str, int] = {}
    total = 0
    for entry in rows:
        calls = int(entry["calls"])
        total += calls
        status = str(int(entry["status_code"]))
        by_status[status] = by_status.get(status, 0) + calls
        windows.append(
            {
                "window_start_ms": int(entry["window_start_ms"]),
                "status_code": int(entry["status_code"]),
                "calls": calls,
                "updated_at_ms": int(entry["updated_at_ms"]),
            }
        )
    return {
        "ok": True,
        "service_id": wanted,
        "status": str(service.get("status") or ""),
        "quota_calls": service.get("quota_calls"),
        "quota_window_ms": int(service.get("quota_window_ms") or store_module.DAY_MS),
        "total_calls": total,
        "by_status": by_status,
        "windows": windows,
    }


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refusal(code: str, func: Any) -> MarketplaceError:
        try:
            func()
        except MarketplaceError as exc:
            check("refuses_with_%s" % code, exc.code == code)
            return exc
        raise AssertionError("expected %r, nothing was raised" % code)

    base = {
        "service_id": "meter.demo",
        "name": "计量演示",
        "category": "ai_tool",
        "capabilities": ["chat.complete"],
        "pricing": "per_call",
        "price_per_call_cp": 1,
        "api_version": "v1",
    }
    sentinel = "meter-SENTINEL-4b8e21"
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "meter.db")
        try:
            store_module.register(db, dict(base, service_id="meter.demo"), quota_calls=3, quota_window_ms=3_600_000, now_ms_value=1_000)
            first = record_call(db, "meter.demo", status_code=200, now_ms_value=1_000)
            check("a_first_call_is_allowed_and_recorded", first["allowed"] is True and first["recorded"] is True)
            check("the_first_call_reports_one_used_of_three",
                  first["used"] == 1 and first["quota_calls"] == 3 and first["remaining"] == 2)
            check("the_window_starts_on_a_window_boundary", first["window_start_ms"] % 3_600_000 == 0)
            record_call(db, "meter.demo", status_code=500, cost=2, now_ms_value=1_001)
            full = record_call(db, "meter.demo", status_code=200, now_ms_value=1_002)
            check("a_call_beyond_the_quota_is_refused_and_not_recorded",
                  full["allowed"] is False and full["recorded"] is False and full["remaining"] == 0)
            stats = summary(db, "meter.demo")
            check("the_summary_counts_only_recorded_calls", stats["total_calls"] == 3)
            check("the_status_histogram_separates_success_from_failure",
                  stats["by_status"] == {"200": 1, "500": 2})
            check("the_summary_has_no_column_that_could_name_a_caller",
                  all(set(row.keys()) == {"window_start_ms", "status_code", "calls", "updated_at_ms"}
                      for row in stats["windows"]))
            later = record_call(db, "meter.demo", status_code=200, now_ms_value=3_601_000)
            check("a_new_window_resets_the_quota", later["allowed"] is True and later["used"] == 1)
            check("the_two_windows_are_both_exported",
                  len({row["window_start_ms"] for row in summary(db, "meter.demo")["windows"]}) == 2)
            narrow = summary(db, "meter.demo", since_ms=3_600_000)
            check("the_time_range_filter_works", narrow["total_calls"] == 1)
            unlimited = record_call(db, "meter.demo", status_code=200, enforce_quota=False, cost=50, now_ms_value=3_601_001)
            check("enforce_quota_false_counts_without_the_ceiling", unlimited["recorded"] is True)

            store_module.register(
                db,
                {key: value for key, value in base.items() if key != "price_per_call_cp"}
                | {"service_id": "meter.free", "pricing": "free"},
                now_ms_value=1_000,
            )
            free = record_call(db, "meter.free", status_code=200, cost=999, now_ms_value=1_000)
            check("a_service_without_a_quota_is_unlimited",
                  free["allowed"] is True and free["quota_calls"] is None and free["remaining"] is None)

            store_module.register(db, dict(base, service_id="meter.draft"), initial_status="draft", now_ms_value=1_500)
            try:
                record_call(db, "meter.draft", now_ms_value=1_500)
            except MarketplaceError as exc:
                draft_code = exc.code
            else:
                draft_code = ""
            check("a_draft_is_not_a_live_contract", draft_code == "service_not_found")
            refusal("service_not_found", lambda: record_call(db, "meter.missing"))
            store_module.remove(db, "meter.free", now_ms_value=2_000)
            refusal("service_not_found", lambda: record_call(db, "meter.free"))
            check("a_removed_service_summary_stays_readable", summary(db, "meter.free")["status"] == "removed")
            refusal("service_id_required", lambda: record_call(db, ""))
            refusal("status_code_invalid", lambda: record_call(db, "meter.demo", status_code=42))
            refusal("status_code_invalid", lambda: record_call(db, "meter.demo", status_code=True))
            refusal("cost_invalid", lambda: record_call(db, "meter.demo", cost=0))

            # Identity-shaped fields are refused by name, and the refusal is the
            # whole guarantee: nothing on disk can hold the sentinel afterwards.
            for field in ("contact_id", "queue", "body", "pairwise_uid", "ip"):
                exc = refusal(
                    "identity_field_refused",
                    lambda field=field: record_from_body(db, {"service_id": "meter.demo", field: sentinel}),
                )
                check("the_identity_refusal_names_the_field_%s" % field, field in exc.detail)
            refusal("field_unknown", lambda: record_from_body(db, {"service_id": "meter.demo", "color": "red"}))
            refusal("service_id_required", lambda: record_from_body(db, {"status_code": 200}))
            refusal("enforce_quota_invalid", lambda: record_from_body(db, {"service_id": "meter.demo", "enforce_quota": "yes"}))
            ok = record_from_body(db, {"service_id": "meter.demo", "status_code": 201})
            check("the_http_body_facade_records_a_call", ok["recorded"] is True)

            columns = {row[1] for row in db.query("PRAGMA table_info(usage_meter)")}
            check("the_ledger_schema_is_exactly_the_five_documented_columns", columns == METER_COLUMNS)
            check("the_ledger_schema_cannot_hold_a_caller_or_a_body",
                  columns.isdisjoint({"contact_id", "queue", "address", "text", "body", "payload", "uid"}))

            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            files = sorted(Path(tmp).glob("meter.db*"))
            raw = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_refused_identity_never_reaches_the_database", sentinel.encode() not in raw)
            # Control: prove the scan can find a string that *is* written.
            db.set_setting("meter.self_test.control", sentinel)
            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            raw_control = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_byte_scan_finds_a_written_control_string", sentinel.encode() in raw_control)
        finally:
            db.close()

    return checks
