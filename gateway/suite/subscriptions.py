# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Subscription Engine 2.0 — plans, a strict state machine, one webhook door.

The payment webhook does exactly one thing before it is allowed to change
anything: verify an HMAC-SHA256 over the raw request bytes. Only then does it
parse the event, book it under its unique ``event_id`` (a replayed callback
answers the first transition instead of making a second one), move the
subscription's state, and — inside the same transaction — ask the entitlement
engine to sync. The webhook path never writes an entitlement row itself; that
ordering is the property the self-test pins by injecting a recording sink.

States and their edges are explicit; anything not listed is refused with
``invalid_transition`` instead of being silently coerced:

    pending ──payment──> active ──payment_failed──> past_due
       │                   ▲                          │ sweep
       └──payment_failed──>│                    grace_period
       └──refund───────────┼───refund──> cancelled    │ sweep
                           └──payment── suspended / grace_period / past_due

``sweep()`` is the lazy clock: an ended period ages ``active -> past_due ->
grace_period -> suspended`` (or ``cancelled`` for free/trial plans, which have
no payment to recover), and the entitlement side follows each suspension.
Money fields are integer minor units of POPX-CP; there is no fiat path here.
"""

import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from suite.errors import SuiteError

__all__ = ["SubscriptionEngine", "PLAN_KINDS", "STATES"]

PLAN_KINDS = ("free", "trial", "monthly", "annual", "usage_based",
              "prepaid", "enterprise", "custom")
STATES = ("pending", "active", "past_due", "grace_period", "suspended",
          "cancelled", "expired")
TERMINAL_STATES = ("cancelled", "expired")
EVENT_KINDS = ("payment_succeeded", "payment_failed", "refunded")

_DAY_MS = 86_400_000
_SUBJECT = re.compile(r"^[A-Za-z0-9_.:-]{3,128}$")
_EVENT_ID = re.compile(r"^[A-Za-z0-9_.:-]{8,128}$")
_CAPABILITY = re.compile(r"^[a-z0-9*][a-z0-9.*:_-]{0,63}$")
_CURRENCY = "POPX-CP"
_MAX_RAW = 64 * 1024

_DEFAULT_PERIOD_DAYS = {
    "free": 0, "trial": 14, "monthly": 30, "annual": 365,
    "usage_based": 0, "prepaid": 0, "enterprise": 30, "custom": 30,
}


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class SubscriptionEngine:
    """Plans, subscriptions and the signed payment webhook."""

    def __init__(self, db: Database, *, webhook_secret: bytes = b"",
                 entitlements: Any = None, grace_hours: int = 72,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.webhook_secret = bytes(webhook_secret or b"")
        self.entitlements = entitlements
        self.grace_hours = max(1, int(grace_hours))
        self.clock = clock

    # ── plans ───────────────────────────────────────────────────────────────

    def create_plan(self, body: Dict[str, Any]) -> Dict[str, Any]:
        service_id = str(body.get("service_id") or "").strip()
        if not _SUBJECT.match(service_id):
            raise SuiteError(400, "invalid_service_id", "service_id has an invalid shape")
        name = str(body.get("name") or "").strip()
        if not name or len(name) > 128:
            raise SuiteError(400, "invalid_name", "name must be 1..128 chars")
        kind = str(body.get("kind") or "").strip()
        if kind not in PLAN_KINDS:
            raise SuiteError(400, "invalid_kind",
                             "kind must be one of %s" % ", ".join(PLAN_KINDS))
        price = body.get("price_minor", 0)
        if isinstance(price, bool) or not isinstance(price, int) or price < 0:
            raise SuiteError(400, "invalid_price", "price_minor must be an integer >= 0")
        currency = str(body.get("currency") or _CURRENCY).strip()
        if currency != _CURRENCY:
            raise SuiteError(400, "unsupported_currency",
                             "subscriptions settle in %s only" % _CURRENCY)
        period_days = body.get("period_days", _DEFAULT_PERIOD_DAYS[kind])
        if isinstance(period_days, bool) or not isinstance(period_days, int) \
                or period_days < 0 or period_days > 3660:
            raise SuiteError(400, "invalid_period_days",
                             "period_days must be an integer within 0..3660")
        quota = body.get("quota_json") or {}
        if isinstance(quota, str):
            try:
                quota = json.loads(quota)
            except ValueError:
                raise SuiteError(400, "invalid_quota_json", "quota_json is not JSON") from None
        if not isinstance(quota, dict):
            raise SuiteError(400, "invalid_quota_json", "quota_json must be an object")
        capabilities = quota.get("capabilities", [])
        if not isinstance(capabilities, list) or len(capabilities) > 32:
            raise SuiteError(400, "invalid_quota_json",
                             "capabilities must be a list of at most 32 entries")
        normalized: List[Dict[str, Any]] = []
        for entry in capabilities:
            if not isinstance(entry, dict):
                raise SuiteError(400, "invalid_quota_json", "capability entries must be objects")
            capability = str(entry.get("capability_id") or "").strip()
            if not _CAPABILITY.match(capability):
                raise SuiteError(400, "invalid_quota_json",
                                 "capability_id %r has an invalid shape" % capability)
            item_quota = entry.get("quota", 0)
            if isinstance(item_quota, bool) or not isinstance(item_quota, int) \
                    or item_quota < 0:
                raise SuiteError(400, "invalid_quota_json",
                                 "quota must be an integer >= 0")
            normalized.append({
                "capability_id": capability,
                "scope": str(entry.get("scope") or "*")[:64],
                "quota": item_quota,
            })
        quota = dict(quota)
        if capabilities:
            quota["capabilities"] = normalized
        ts = self.clock()
        plan_id = "pln_%s" % secrets.token_hex(10)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_plans (plan_id, service_id, name, kind, price_minor,"
                " currency, period_days, quota_json, status, created_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)",
                (plan_id, service_id, name, kind, price, currency, period_days,
                 _json(quota), ts),
            )
        return self.get_plan(plan_id)

    def get_plan(self, plan_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM suite_plans WHERE plan_id = ?", (plan_id,))
        if row is None:
            raise SuiteError(404, "plan_unknown", "plan %r does not exist" % plan_id)
        return self._plan_dict(row)

    def plans(self, *, service_id: Optional[str] = None,
              include_retired: bool = False, limit: int = 100) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if service_id is not None:
            clauses.append("service_id = ?")
            params.append(service_id)
        if not include_retired:
            clauses.append("status = 'active'")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM suite_plans%s ORDER BY created_at_ms DESC, plan_id LIMIT ?" % where,
            tuple(params),
        )
        return [self._plan_dict(row) for row in rows]

    def retire_plan(self, plan_id: str) -> Dict[str, Any]:
        self.get_plan(plan_id)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute("UPDATE suite_plans SET status = 'retired' WHERE plan_id = ?",
                         (plan_id,))
        plan = self.get_plan(plan_id)
        plan["retired_at_ms"] = ts
        return plan

    # ── subscriptions ───────────────────────────────────────────────────────

    def subscribe(self, body: Dict[str, Any]) -> Dict[str, Any]:
        plan = self.get_plan(str(body.get("plan_id") or ""))
        if plan["status"] != "active":
            raise SuiteError(409, "plan_retired", "plan %r is retired" % plan["plan_id"])
        subject_id = str(body.get("subject_id") or "").strip()
        if not _SUBJECT.match(subject_id):
            raise SuiteError(400, "invalid_subject_id", "subject_id has an invalid shape")
        idempotency_key = str(body.get("idempotency_key") or "").strip() or None
        if idempotency_key is not None and not (8 <= len(idempotency_key) <= 200):
            raise SuiteError(400, "invalid_idempotency_key",
                             "idempotency_key must be 8..200 chars")
        ts = self.clock()
        if idempotency_key is not None:
            row = self.db.query_one(
                "SELECT * FROM suite_subscriptions WHERE idempotency_key = ?",
                (idempotency_key,),
            )
            if row is not None:
                return {"created": False, "subscription": dict(row)}
        subscription_id = "sub_%s" % secrets.token_hex(10)
        auto_active = plan["kind"] in ("free", "trial")
        state = "active" if auto_active else "pending"
        period_end = ts + int(plan["period_days"]) * _DAY_MS if int(plan["period_days"]) else 0
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_subscriptions (subscription_id, plan_id, service_id,"
                " subject_id, state, current_period_start_ms, current_period_end_ms,"
                " state_deadline_ms, payment_ref, idempotency_key, created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, NULL, '', ?, ?, ?)",
                (subscription_id, plan["plan_id"], plan["service_id"], subject_id, state,
                 ts, period_end, idempotency_key, ts, ts),
            )
            self._event_in(conn, subscription_id, "subscription.created", "", state,
                           {"plan_id": plan["plan_id"], "auto_active": auto_active})
            subscription = dict(conn.execute(
                "SELECT * FROM suite_subscriptions WHERE subscription_id = ?",
                (subscription_id,)).fetchone())
            if auto_active and self.entitlements is not None:
                self.entitlements.sync_from_subscription_in(conn, subscription, plan, ts)
        return {"created": True, "subscription": subscription}

    def get(self, subscription_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_subscriptions WHERE subscription_id = ?",
            (subscription_id,),
        )
        if row is None:
            raise SuiteError(404, "subscription_unknown",
                             "subscription %r does not exist" % subscription_id)
        return dict(row)

    def subscriptions(self, *, subject_id: Optional[str] = None,
                      state: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        if state is not None and state not in STATES:
            raise SuiteError(400, "invalid_state", "unknown state %r" % state)
        clauses: List[str] = []
        params: List[Any] = []
        if subject_id is not None:
            clauses.append("subject_id = ?")
            params.append(subject_id)
        if state is not None:
            clauses.append("state = ?")
            params.append(state)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM suite_subscriptions%s ORDER BY created_at_ms DESC, subscription_id"
            " LIMIT ?" % where, tuple(params),
        )
        return [dict(row) for row in rows]

    def events(self, subscription_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        self.get(subscription_id)
        rows = self.db.query(
            "SELECT * FROM suite_subscription_events WHERE subscription_id = ?"
            " ORDER BY created_at_ms DESC, event_id LIMIT ?",
            (subscription_id, max(1, min(int(limit), 500))),
        )
        result = []
        for row in rows:
            item = dict(row)
            item["detail"] = json.loads(item.pop("detail_json") or "{}")
            result.append(item)
        return result

    # ── the webhook door ────────────────────────────────────────────────────

    def payment_event(self, raw: bytes, signature: str) -> Dict[str, Any]:
        if not self.webhook_secret:
            raise SuiteError(503, "webhook_unconfigured",
                             "POPOPX_SUITE_PAYMENT_WEBHOOK_SECRET is not set")
        if not isinstance(raw, (bytes, bytearray)):
            raise SuiteError(400, "invalid_body", "raw body must be bytes")
        if len(raw) > _MAX_RAW:
            raise SuiteError(413, "body_too_large", "webhook body exceeds %d bytes" % _MAX_RAW)
        if not self._signature_ok(bytes(raw), str(signature or "")):
            raise SuiteError(401, "webhook_signature_invalid",
                             "X-Popopx-Signature does not match the body")
        try:
            payload = json.loads(bytes(raw).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise SuiteError(400, "invalid_json", "webhook body is not JSON") from None
        if not isinstance(payload, dict):
            raise SuiteError(400, "invalid_json", "webhook body must be an object")
        event_id = str(payload.get("event_id") or "").strip()
        if not _EVENT_ID.match(event_id):
            raise SuiteError(400, "invalid_event_id", "event_id has an invalid shape")
        subscription_id = str(payload.get("subscription_id") or "").strip()
        kind = str(payload.get("kind") or "").strip()
        if kind not in EVENT_KINDS:
            raise SuiteError(400, "invalid_event_kind",
                             "kind must be one of %s" % ", ".join(EVENT_KINDS))
        amount = payload.get("amount_minor", 0)
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise SuiteError(400, "invalid_amount", "amount_minor must be an integer >= 0")
        currency = str(payload.get("currency") or _CURRENCY)
        if currency != _CURRENCY:
            raise SuiteError(400, "unsupported_currency",
                             "subscriptions settle in %s only" % _CURRENCY)
        period_end = payload.get("period_end_ms")
        if period_end is not None and (isinstance(period_end, bool)
                                       or not isinstance(period_end, int)):
            raise SuiteError(400, "invalid_period_end_ms", "period_end_ms must be an integer")
        ts = self.clock()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM suite_subscription_events WHERE event_id = ?", (event_id,),
            ).fetchone()
            if existing is not None:
                current = conn.execute(
                    "SELECT state FROM suite_subscriptions WHERE subscription_id = ?",
                    (subscription_id,),
                ).fetchone()
                return {"created": False, "event_id": event_id,
                        "state": current[0] if current is not None else ""}
            sub_row = conn.execute(
                "SELECT * FROM suite_subscriptions WHERE subscription_id = ?",
                (subscription_id,),
            ).fetchone()
            if sub_row is None:
                raise SuiteError(404, "subscription_unknown",
                                 "subscription %r does not exist" % subscription_id)
            subscription = dict(sub_row)
            plan = self._plan_dict(conn.execute(
                "SELECT * FROM suite_plans WHERE plan_id = ?", (subscription["plan_id"],)
            ).fetchone())
            source = subscription["state"]
            if source in TERMINAL_STATES:
                raise SuiteError(409, "invalid_transition",
                                 "subscription %r is %s" % (subscription_id, source))
            target, deadline, start, end = self._advance(
                subscription, plan, kind, period_end, ts
            )
            if target != source:
                conn.execute(
                    "UPDATE suite_subscriptions SET state = ?, current_period_start_ms = ?,"
                    " current_period_end_ms = ?, state_deadline_ms = ?, payment_ref = ?,"
                    " updated_at_ms = ? WHERE subscription_id = ?",
                    (target, start, end, deadline, event_id, ts, subscription_id),
                )
            else:
                conn.execute(
                    "UPDATE suite_subscriptions SET current_period_start_ms = ?,"
                    " current_period_end_ms = ?, state_deadline_ms = ?, payment_ref = ?,"
                    " updated_at_ms = ? WHERE subscription_id = ?",
                    (start, end, deadline, event_id, ts, subscription_id),
                )
            updated = dict(conn.execute(
                "SELECT * FROM suite_subscriptions WHERE subscription_id = ?",
                (subscription_id,)).fetchone())
            conn.execute(
                "INSERT INTO suite_subscription_events (event_id, subscription_id, kind,"
                " from_state, to_state, detail_json, created_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (event_id, subscription_id, kind, source, target,
                 _json({"amount_minor": amount, "currency": currency}), ts),
            )
            if self.entitlements is not None:
                if target == "active":
                    self.entitlements.sync_from_subscription_in(conn, updated, plan, ts)
                elif target in TERMINAL_STATES:
                    self.entitlements.suspend_for_subscription_in(
                        conn, subscription_id, ts, terminal=True)
        return {"created": True, "event_id": event_id, "state": target,
                "subscription": updated}

    def _advance(self, subscription: Dict[str, Any], plan: Dict[str, Any],
                 kind: str, period_end: Optional[int], ts: int):
        state = subscription["state"]
        deadline: Optional[int] = None
        start = int(subscription["current_period_start_ms"])
        end = int(subscription["current_period_end_ms"])
        days = int(plan["period_days"])
        grace_ms = self.grace_hours * 3600 * 1000
        if kind == "payment_succeeded":
            start = ts
            if period_end is not None:
                if period_end <= ts:
                    raise SuiteError(400, "invalid_period_end_ms",
                                     "period_end_ms must be in the future")
                end = period_end
            elif days > 0:
                end = ts + days * _DAY_MS
            return "active", None, start, end
        if kind == "payment_failed":
            if state in ("pending", "suspended"):
                # A retry is still possible; nothing is activated or aged yet.
                return state if state == "pending" else "past_due", \
                    (ts + grace_ms) if state == "suspended" else None, start, end
            deadline = ts + grace_ms
            return ("past_due" if state == "active" else state), deadline, start, end
        # refunded — the money is gone, so the right is gone now.
        return "cancelled", None, start, end

    # ── lifecycle helpers ───────────────────────────────────────────────────

    def sweep(self) -> List[Dict[str, Any]]:
        """Age ended periods: active -> past_due -> grace_period -> suspended/cancelled."""
        ts = self.clock()
        grace_ms = self.grace_hours * 3600 * 1000
        changes: List[Dict[str, Any]] = []
        rows = self.db.query(
            "SELECT * FROM suite_subscriptions WHERE state IN"
            " ('active','past_due','grace_period') ORDER BY subscription_id"
        )
        for row in rows:
            subscription = dict(row)
            state = subscription["state"]
            target = ""
            deadline: Optional[int] = None
            if state == "active":
                end = int(subscription["current_period_end_ms"])
                if end and end <= ts:
                    plan = self.db.query_one(
                        "SELECT kind FROM suite_plans WHERE plan_id = ?",
                        (subscription["plan_id"],),
                    )
                    if plan is not None and plan["kind"] in ("free", "trial"):
                        target = "cancelled"
                    else:
                        target = "past_due"
                        deadline = ts + grace_ms
            elif state == "past_due":
                if subscription["state_deadline_ms"] is not None \
                        and int(subscription["state_deadline_ms"]) <= ts:
                    target = "grace_period"
                    deadline = ts + grace_ms
            elif state == "grace_period":
                if subscription["state_deadline_ms"] is not None \
                        and int(subscription["state_deadline_ms"]) <= ts:
                    target = "suspended"
            if not target:
                continue
            with self.db.transaction() as conn:
                cursor = conn.execute(
                    "UPDATE suite_subscriptions SET state = ?, state_deadline_ms = ?,"
                    " updated_at_ms = ? WHERE subscription_id = ? AND state = ?",
                    (target, deadline, ts, subscription["subscription_id"], state),
                )
                if not int(cursor.rowcount or 0):
                    continue
                self._event_in(conn, subscription["subscription_id"], "subscription.swept",
                               state, target, {})
                if self.entitlements is not None and target in ("suspended", "cancelled"):
                    self.entitlements.suspend_for_subscription_in(
                        conn, subscription["subscription_id"], ts,
                        terminal=target == "cancelled")
            changes.append({"subscription_id": subscription["subscription_id"],
                            "from": state, "to": target})
        return changes

    def cancel(self, subscription_id: str, reason: str = "") -> Dict[str, Any]:
        subscription = self.get(subscription_id)
        if subscription["state"] in TERMINAL_STATES:
            return subscription
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_subscriptions SET state = 'cancelled', state_deadline_ms = NULL,"
                " updated_at_ms = ? WHERE subscription_id = ?", (ts, subscription_id))
            self._event_in(conn, subscription_id, "subscription.cancelled",
                           subscription["state"], "cancelled", {"reason": reason})
            if self.entitlements is not None:
                self.entitlements.suspend_for_subscription_in(
                    conn, subscription_id, ts, terminal=True)
        return self.get(subscription_id)

    def change_plan(self, subscription_id: str, new_plan_id: str) -> Dict[str, Any]:
        subscription = self.get(subscription_id)
        if subscription["state"] != "active":
            raise SuiteError(409, "invalid_transition",
                             "only an active subscription can change plan")
        plan = self.get_plan(new_plan_id)
        if plan["status"] != "active":
            raise SuiteError(409, "plan_retired", "plan %r is retired" % new_plan_id)
        if plan["service_id"] != subscription["service_id"]:
            raise SuiteError(409, "plan_service_mismatch",
                             "plan %r belongs to service %r"
                             % (new_plan_id, plan["service_id"]))
        old = self.get_plan(subscription["plan_id"])
        direction = "upgraded" if int(plan["price_minor"]) >= int(old["price_minor"]) \
            else "downgraded"
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_subscriptions SET plan_id = ?, updated_at_ms = ?"
                " WHERE subscription_id = ?", (new_plan_id, ts, subscription_id))
            updated = dict(conn.execute(
                "SELECT * FROM suite_subscriptions WHERE subscription_id = ?",
                (subscription_id,)).fetchone())
            conn.execute(
                "INSERT INTO suite_subscription_events (event_id, subscription_id, kind,"
                " from_state, to_state, detail_json, created_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("evt_%s" % secrets.token_hex(10), subscription_id, "plan.%s" % direction,
                 subscription["plan_id"], new_plan_id, _json({"direction": direction}), ts),
            )
            if self.entitlements is not None:
                self.entitlements.sync_from_subscription_in(conn, updated, plan, ts)
        return self.get(subscription_id)

    # ── internals ───────────────────────────────────────────────────────────

    def _signature_ok(self, raw: bytes, header: str) -> bool:
        expected = hmac.new(self.webhook_secret, raw, hashlib.sha256).hexdigest()
        presented = header.strip()
        if presented.startswith("sha256="):
            presented = presented[len("sha256="):]
        return hmac.compare_digest(expected, presented.lower())

    def _plan_dict(self, row: Any) -> Dict[str, Any]:
        if row is None:
            raise SuiteError(404, "plan_unknown", "plan does not exist")
        item = dict(row)
        item["quota_json"] = item["quota_json"] or "{}"
        return item

    def _event_in(self, conn: Any, subscription_id: str, kind: str, source: str,
                  target: str, detail: Dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO suite_subscription_events (event_id, subscription_id, kind,"
            " from_state, to_state, detail_json, created_at_ms)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("evt_%s" % secrets.token_hex(10), subscription_id, kind, source, target,
             _json(detail), self.clock()),
        )


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Subscriptions: plans, HMAC door, state machine, replay, entitlement sink."""
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("subscriptions self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "subscriptions self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("subscriptions self_test failed: %s did not raise" % name)

    class RecordingSink:
        def __init__(self) -> None:
            self.calls: List[tuple] = []

        def sync_from_subscription_in(self, conn: Any, subscription: Dict[str, Any],
                                      plan: Dict[str, Any], now: int) -> List[str]:
            self.calls.append(("sync", subscription["subscription_id"],
                               subscription["state"]))
            return ["ent_test"]

        def suspend_for_subscription_in(self, conn: Any, subscription_id: str,
                                        now: int, terminal: bool = False) -> int:
            self.calls.append(("suspend", subscription_id, terminal))
            return 1

    with tempfile.TemporaryDirectory(prefix="popopx-suite-sub-") as tmp:
        db = Database(Path(tmp) / "subscriptions.db")
        clock = [1_800_000_000_000]
        sink = RecordingSink()
        engine = SubscriptionEngine(db, webhook_secret=b"whsec-test-0123456789",
                                    entitlements=sink, grace_hours=24,
                                    clock=lambda: clock[0])
        day = _DAY_MS
        try:
            free_plan = engine.create_plan({
                "service_id": "chat.popopx", "name": "Free", "kind": "free",
                "quota_json": {"capabilities": [{"capability_id": "chat.send",
                                                 "quota": 100}]},
            })
            monthly = engine.create_plan({
                "service_id": "chat.popopx", "name": "Monthly", "kind": "monthly",
                "price_minor": 990, "period_days": 30,
                "quota_json": {"capabilities": [{"capability_id": "chat.pro",
                                                 "quota": 1000}]},
            })
            refuses("subscriptions.bad_kind_refused", "invalid_kind",
                    lambda: engine.create_plan({"service_id": "chat.popopx",
                                                "name": "X", "kind": "weekly"}))
            refuses("subscriptions.bad_price_refused", "invalid_price",
                    lambda: engine.create_plan({"service_id": "chat.popopx",
                                                "name": "X", "kind": "monthly",
                                                "price_minor": -1}))
            refuses("subscriptions.fiat_currency_refused", "unsupported_currency",
                    lambda: engine.create_plan({"service_id": "chat.popopx",
                                                "name": "X", "kind": "monthly",
                                                "currency": "USD"}))
            refuses("subscriptions.bad_period_refused", "invalid_period_days",
                    lambda: engine.create_plan({"service_id": "chat.popopx",
                                                "name": "X", "kind": "monthly",
                                                "period_days": 9999}))

            free_sub = engine.subscribe({"plan_id": free_plan["plan_id"],
                                         "subject_id": "pw_alice_01"})
            check("subscriptions.free_activates_immediately",
                  free_sub["created"] and free_sub["subscription"]["state"] == "active")
            check("subscriptions.free_syncs_entitlements",
                  sink.calls[-1][0] == "sync")

            paid = engine.subscribe({"plan_id": monthly["plan_id"],
                                     "subject_id": "pw_bob_0001",
                                     "idempotency_key": "idem-bob-0001"})
            check("subscriptions.paid_starts_pending",
                  paid["subscription"]["state"] == "pending")
            calls_before = len(sink.calls)
            again = engine.subscribe({"plan_id": monthly["plan_id"],
                                      "subject_id": "pw_bob_0001",
                                      "idempotency_key": "idem-bob-0001"})
            check("subscriptions.subscribe_idempotent",
                  not again["created"]
                  and again["subscription"]["subscription_id"]
                  == paid["subscription"]["subscription_id"]
                  and len(sink.calls) == calls_before)
            refuses("subscriptions.bad_subject_refused", "invalid_subject_id",
                    lambda: engine.subscribe({"plan_id": monthly["plan_id"],
                                              "subject_id": "x"}))

            bare = SubscriptionEngine(db, webhook_secret=b"", clock=lambda: clock[0])
            refuses("subscriptions.webhook_unconfigured", "webhook_unconfigured",
                    lambda: bare.payment_event(b"{}", "sha256=00"))

            sub_id = paid["subscription"]["subscription_id"]

            def event(event_id: str, kind: str, *, period_end=None,
                      amount: int = 990) -> bytes:
                payload = {"event_id": event_id, "subscription_id": sub_id,
                           "kind": kind, "amount_minor": amount,
                           "currency": "POPX-CP"}
                if period_end is not None:
                    payload["period_end_ms"] = period_end
                return json.dumps(payload).encode("utf-8")

            def sign(raw: bytes) -> str:
                return "sha256=" + hmac.new(b"whsec-test-0123456789", raw,
                                           hashlib.sha256).hexdigest()

            first = event("evt-pay-000001", "payment_succeeded",
                          period_end=clock[0] + 30 * day)
            refuses("subscriptions.bad_signature_refused", "webhook_signature_invalid",
                    lambda: engine.payment_event(first, "sha256=" + "0" * 64))
            activated = engine.payment_event(first, sign(first))
            check("subscriptions.payment_activates",
                  activated["created"] and activated["state"] == "active")
            check("subscriptions.activation_syncs_entitlements",
                  sink.calls[-1][0] == "sync" and sink.calls[-1][2] == "active")
            check("subscriptions.period_end_from_event",
                  engine.get(sub_id)["current_period_end_ms"] == clock[0] + 30 * day)

            calls_before = len(sink.calls)
            replay = engine.payment_event(first, sign(first))
            check("subscriptions.replay_no_double_transition",
                  not replay["created"] and len(sink.calls) == calls_before)

            failed = event("evt-fail-000002", "payment_failed")
            moved = engine.payment_event(failed, sign(failed))
            check("subscriptions.failure_moves_past_due", moved["state"] == "past_due")
            refused_raw = event("evt-refund-0003", "refunded")
            refunded = engine.payment_event(refused_raw, sign(refused_raw))
            check("subscriptions.refund_cancels", refunded["state"] == "cancelled")
            check("subscriptions.refund_terminal_sink",
                  sink.calls[-1] == ("suspend", sub_id, True))
            refuses("subscriptions.cancelled_refuses_payment", "invalid_transition",
                    lambda: engine.payment_event(
                        event("evt-pay-000004", "payment_succeeded"), sign(
                            event("evt-pay-000004", "payment_succeeded"))))

            recovery = engine.subscribe({"plan_id": monthly["plan_id"],
                                         "subject_id": "pw_carol_01"})
            rid = recovery["subscription"]["subscription_id"]

            def event_for(sub: str, event_id: str, kind: str) -> bytes:
                return json.dumps({"event_id": event_id, "subscription_id": sub,
                                   "kind": kind, "amount_minor": 990,
                                   "currency": "POPX-CP"}).encode("utf-8")

            engine.payment_event(event_for(rid, "evt-rec-000001", "payment_succeeded"),
                                 sign(event_for(rid, "evt-rec-000001", "payment_succeeded")))
            clock[0] += 31 * day
            swept = engine.sweep()
            check("subscriptions.sweep_active_to_past_due",
                  any(c["subscription_id"] == rid and c["to"] == "past_due" for c in swept))
            check("subscriptions.past_due_deadline_set",
                  engine.get(rid)["state_deadline_ms"] == clock[0] + 24 * 3600 * 1000)
            clock[0] += 24 * 3600 * 1000 + 1
            engine.sweep()
            check("subscriptions.sweep_past_due_to_grace",
                  engine.get(rid)["state"] == "grace_period")
            clock[0] += 24 * 3600 * 1000 + 1
            engine.sweep()
            check("subscriptions.sweep_grace_to_suspended",
                  engine.get(rid)["state"] == "suspended")
            check("subscriptions.suspend_sink_not_terminal",
                  sink.calls[-1] == ("suspend", rid, False))
            good = event_for(rid, "evt-rec-000002", "payment_succeeded")
            recovered = engine.payment_event(good, sign(good))
            check("subscriptions.payment_recovers_suspended",
                  recovered["state"] == "active")

            upgrade = engine.create_plan({
                "service_id": "chat.popopx", "name": "Pro", "kind": "monthly",
                "price_minor": 1990, "quota_json": {"capabilities": [
                    {"capability_id": "chat.pro", "quota": 5000}]},
            })
            changed = engine.change_plan(rid, upgrade["plan_id"])
            check("subscriptions.plan_upgrade_switches",
                  changed["plan_id"] == upgrade["plan_id"])
            kinds = [e["kind"] for e in engine.events(rid)]
            check("subscriptions.plan_change_audited", "plan.upgraded" in kinds)
            other = engine.create_plan({"service_id": "weather.example", "name": "W",
                                        "kind": "monthly"})
            refuses("subscriptions.cross_service_plan_refused", "plan_service_mismatch",
                    lambda: engine.change_plan(rid, other["plan_id"]))

            trial = engine.create_plan({"service_id": "chat.popopx", "name": "Trial",
                                        "kind": "trial"})
            trial_sub = engine.subscribe({"plan_id": trial["plan_id"],
                                          "subject_id": "pw_trial_01"})
            tid = trial_sub["subscription"]["subscription_id"]
            clock[0] += 15 * day
            engine.sweep()
            check("subscriptions.trial_expiry_cancels",
                  engine.get(tid)["state"] == "cancelled")

            engine.retire_plan(monthly["plan_id"])
            refuses("subscriptions.retired_plan_refused", "plan_retired",
                    lambda: engine.subscribe({"plan_id": monthly["plan_id"],
                                              "subject_id": "pw_dave_01"}))

            negative = json.dumps({"event_id": "evt-neg-000001",
                                   "subscription_id": rid,
                                   "kind": "payment_succeeded",
                                   "amount_minor": -5}).encode("utf-8")
            refuses("subscriptions.negative_amount_refused", "invalid_amount",
                    lambda: engine.payment_event(negative, sign(negative)))
            usd = json.dumps({"event_id": "evt-usd-000001", "subscription_id": rid,
                              "kind": "payment_succeeded", "amount_minor": 1,
                              "currency": "USD"}).encode("utf-8")
            refuses("subscriptions.fiat_webhook_refused", "unsupported_currency",
                    lambda: engine.payment_event(usd, sign(usd)))
            unknown = json.dumps({"event_id": "evt-unk-000001",
                                  "subscription_id": "sub_missing",
                                  "kind": "payment_succeeded"}).encode("utf-8")
            refuses("subscriptions.unknown_subscription", "subscription_unknown",
                    lambda: engine.payment_event(unknown, sign(unknown)))
            check("subscriptions.replay_after_change_reports_current",
                  engine.payment_event(first, sign(first))["state"] == "cancelled")
        finally:
            db.close()

    return checks
