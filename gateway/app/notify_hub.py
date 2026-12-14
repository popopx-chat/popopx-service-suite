# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Chat pushes for business events — ``notify_hub``.

The business suite already tells the *merchant* what happened (the ERP
outbox); this module tells the *customer*, in the chat window they actually
read. Three moving parts:

* **Binding.** A business connection is created by redeeming a ``bct_``
  channel token, and the redeem handshake never names a chat contact. So a
  connect card is minted *per contact* (``biz_connect_contacts``), and the
  redeem hook copies the binding onto the new pairwise id
  (``biz_contact_bindings``). A push without a binding is skipped and
  recorded as such — guessing a recipient is worse than not sending.
* **Templates.** Every order/booking transition the ERP hears about gets one
  short zh text plus the signed ``popopx.business.card.v1`` object as a second
  frame, which is exactly how the card protocol says cards travel over chat.
* **Dedupe.** ``notify_events`` is keyed by event + subject + state, so a
  retried hook, a restart or the reminder sweep can look at the same
  transition without messaging the follower twice.

Delivery itself lives one layer up (the gateway owns the outbox and the
bridge); this module stays stdlib-only so ``--self-test`` covers it in a
wheel-less venv.
"""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms

__all__ = [
    "NOTIFY_EVENT_TYPES",
    "REMINDER_WINDOW_MS",
    "NotifyHub",
    "describe_event",
    "due_reminders",
    "self_test",
]

#: The closed list of business transitions that reach a customer's chat
#: window. Anything else (quotes, tickets) stays HTTP-only until a client
#: renders it; inventing a message for it would be output without a contract.
NOTIFY_EVENT_TYPES = (
    "order.created",
    "order.confirmed",
    "order.processing",
    "order.fulfilled",
    "order.cancelled",
    "order.refund_requested",
    "booking.confirmed",
    "booking.rescheduled",
    "booking.cancelled",
)

#: How early a confirmed booking produces its reminder. One constant, so the
#: sweep and the console help text cannot disagree.
REMINDER_WINDOW_MS = 30 * 60 * 1000


def _fmt_time(ms: Any) -> str:
    try:
        value = int(ms)
    except (TypeError, ValueError):
        return "?"
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(value / 1000.0)) + " UTC"


def _fmt_amount(minor: Any, currency: Any) -> str:
    try:
        amount = int(minor)
    except (TypeError, ValueError):
        return "?"
    return "%d.%02d %s" % (amount // 100, amount % 100, str(currency or ""))


def describe_event(event_type: str, subject: Dict[str, Any]) -> Optional[str]:
    """The one zh sentence a follower gets for a transition (or None)."""
    if event_type not in NOTIFY_EVENT_TYPES:
        return None
    if event_type.startswith("order."):
        order_id = str(subject.get("order_id") or "")
        total = _fmt_amount(subject.get("total_minor"), subject.get("currency"))
        table = {
            "order.created": "订单 %s 已创建，等待确认（%s）。",
            "order.confirmed": "支付已确认，订单 %s 已确认（%s）。",
            "order.processing": "订单 %s 正在处理中。",
            "order.fulfilled": "订单 %s 已完成，数字权益已发放至本会话。",
            "order.cancelled": "订单 %s 已取消。",
            "order.refund_requested": "订单 %s 的退款申请已提交。",
        }
        template = table.get(event_type)
        if template is None:
            return None
        return template % ((order_id, total) if template.count("%s") == 2 else (order_id,))
    detail = subject.get("detail") if isinstance(subject.get("detail"), dict) else {}
    starts = _fmt_time(detail.get("starts_at_ms"))
    if event_type == "booking.confirmed":
        return "预约成功：%s。到店请出示本会话中的预约凭证。" % starts
    if event_type == "booking.rescheduled":
        return "预约已改期：%s。" % starts
    if event_type == "booking.cancelled":
        return "预约已取消。"
    return None


def due_reminders(
    bookings: List[Dict[str, Any]],
    now: int,
    *,
    window_ms: int = REMINDER_WINDOW_MS,
) -> List[Dict[str, Any]]:
    """Bookings inside the reminder window that have not started yet.

    Pure on purpose: the sweep query owns the SQL, this owns the rule — a
    booking exactly at ``now + window`` is due, one that already started is
    not (a reminder for a past appointment is noise), and a row without a
    parseable start is skipped rather than defaulted to "now".
    """
    due: List[Dict[str, Any]] = []
    for row in bookings:
        detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
        try:
            starts = int(detail.get("starts_at_ms"))
        except (TypeError, ValueError):
            continue
        if now <= starts <= now + int(window_ms):
            due.append(row)
    return due


class NotifyHub:
    """Business-transition → chat push, with bindings, templates and dedupe."""

    def __init__(
        self,
        db: Database,
        *,
        clock: Callable[[], int] = now_ms,
        card_builder: Optional[Callable[[str, Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
        dispatcher: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> None:
        self.db = db
        self.clock = clock
        # Injected by the gateway: turns an event into the signed
        # `popopx.business.card.v1` object. None in a bare test hub.
        self.card_builder = card_builder
        # Injected by the gateway: schedules the actual node delivery. A hub
        # without one still records events, which is what embedding tests and
        # the self-test want.
        self.dispatcher = dispatcher

    # ── bindings ────────────────────────────────────────────────────────────

    def record_issued(self, token_id: str, merchant_id: str, contact_id: int) -> None:
        """Remember which follower a connect-card token was minted for."""
        self.db.execute(
            "INSERT OR REPLACE INTO biz_connect_contacts"
            " (token_id, merchant_id, contact_id, created_at_ms) VALUES (?, ?, ?, ?)",
            (str(token_id), str(merchant_id), int(contact_id), self.clock()),
        )

    def on_redeemed(self, token_id: str, pairwise_connection_id: str, merchant_id: str) -> None:
        """Redeem hook: a minted-for-contact token becomes a durable binding."""
        row = self.db.query_one(
            "SELECT contact_id FROM biz_connect_contacts WHERE token_id = ?",
            (str(token_id),),
        )
        if row is None:
            return
        self.db.execute(
            "INSERT OR REPLACE INTO biz_contact_bindings"
            " (pairwise_connection_id, merchant_id, contact_id, created_at_ms, revoked_at_ms)"
            " VALUES (?, ?, ?, ?, NULL)",
            (str(pairwise_connection_id), str(merchant_id), int(row["contact_id"]), self.clock()),
        )

    def binding_for_pairwise(self, pairwise_connection_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.query_one(
            "SELECT * FROM biz_contact_bindings"
            " WHERE pairwise_connection_id = ? AND revoked_at_ms IS NULL",
            (str(pairwise_connection_id),),
        )
        return dict(row) if row is not None else None

    def bindings_for_contact(self, contact_id: int) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM biz_contact_bindings"
            " WHERE contact_id = ? AND revoked_at_ms IS NULL ORDER BY created_at_ms DESC",
            (int(contact_id),),
        )
        return [dict(row) for row in rows]

    # ── events ──────────────────────────────────────────────────────────────

    def on_event(self, event_type: str, subject: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Handle one business hook. Never raises; returns the job it queued."""
        try:
            return self._on_event(event_type, subject)
        except Exception:  # noqa: BLE001 — a push must not break the business write
            return None

    def _on_event(self, event_type: str, subject: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        text = describe_event(event_type, subject or {})
        if text is None:
            return None
        merchant_id = str(subject.get("merchant_id") or "")
        subject_id = str(subject.get("order_id") or subject.get("workflow_id") or "")
        state = str(subject.get("state") or "")
        event_key = "%s:%s:%s" % (event_type, subject_id or merchant_id, state)
        if self.db.query_one("SELECT event_key FROM notify_events WHERE event_key = ?", (event_key,)) is not None:
            return None
        pairwise = str(subject.get("pairwise_connection_id") or "")
        binding = self.binding_for_pairwise(pairwise) if pairwise else None
        contact_id = int(binding["contact_id"]) if binding is not None else 0
        card_json: Optional[str] = None
        if contact_id and self.card_builder is not None:
            card = self.card_builder(event_type, subject)
            if isinstance(card, dict):
                card_json = json.dumps(card, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        status = "recorded" if contact_id else "skipped"
        self.db.execute(
            "INSERT OR IGNORE INTO notify_events"
            " (event_key, kind, merchant_id, subject_id, contact_id, status, detail_json, created_at_ms)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (event_key, event_type, merchant_id, subject_id, contact_id or None, status,
             json.dumps({"pairwise": pairwise} if pairwise else {}, separators=(",", ":")),
             self.clock()),
        )
        if not contact_id:
            return None
        job = {
            "event_key": event_key,
            "kind": event_type,
            "merchant_id": merchant_id,
            "subject_id": subject_id,
            "contact_id": contact_id,
            "text": text,
            "card_json": card_json,
        }
        if self.dispatcher is not None:
            self.dispatcher(job)
        return job

    def mark(self, event_key: str, status: str, detail: Optional[Dict[str, Any]] = None) -> None:
        if status not in ("sent", "queued", "failed"):
            return
        self.db.execute(
            "UPDATE notify_events SET status = ?, detail_json = ? WHERE event_key = ?",
            (status, json.dumps(detail or {}, ensure_ascii=False, separators=(",", ":")), str(event_key)),
        )

    # ── booking reminders ───────────────────────────────────────────────────

    def reminder_jobs(self, now: Optional[int] = None, *,
                      window_ms: int = REMINDER_WINDOW_MS) -> List[Dict[str, Any]]:
        """Approved bookings inside the window that have not been reminded."""
        current = self.clock() if now is None else int(now)
        rows = self.db.query(
            "SELECT workflow_id, merchant_id, pairwise_connection_id, detail_json"
            "  FROM biz_workflows WHERE kind = 'booking' AND state = 'approved'"
        )
        candidates = []
        for row in rows:
            try:
                detail = json.loads(row["detail_json"] or "{}")
            except ValueError:
                continue
            candidates.append({
                "workflow_id": str(row["workflow_id"]),
                "merchant_id": str(row["merchant_id"]),
                "pairwise_connection_id": str(row["pairwise_connection_id"] or ""),
                "detail": detail if isinstance(detail, dict) else {},
            })
        jobs: List[Dict[str, Any]] = []
        for booking in due_reminders(candidates, current, window_ms=window_ms):
            event_key = "booking.reminder:%s:%s" % (
                booking["workflow_id"], int(booking["detail"].get("starts_at_ms") or 0))
            if self.db.query_one("SELECT event_key FROM notify_events WHERE event_key = ?", (event_key,)) is not None:
                continue
            binding = self.binding_for_pairwise(booking["pairwise_connection_id"])
            contact_id = int(binding["contact_id"]) if binding is not None else 0
            text = "预约提醒：%s。请准时到店。" % _fmt_time(booking["detail"].get("starts_at_ms"))
            self.db.execute(
                "INSERT OR IGNORE INTO notify_events"
                " (event_key, kind, merchant_id, subject_id, contact_id, status, detail_json, created_at_ms)"
                " VALUES (?, 'booking.reminder', ?, ?, ?, ?, '{}', ?)",
                (event_key, booking["merchant_id"], booking["workflow_id"],
                 contact_id or None, "recorded" if contact_id else "skipped", current),
            )
            if not contact_id:
                continue
            job = {
                "event_key": event_key,
                "kind": "booking.reminder",
                "merchant_id": booking["merchant_id"],
                "subject_id": booking["workflow_id"],
                "contact_id": contact_id,
                "text": text,
                "card_json": None,
            }
            if self.dispatcher is not None:
                self.dispatcher(job)
            jobs.append(job)
        return jobs


# ────────────────────────────────── self-test ───────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    order = {
        "order_id": "ord_abc123", "merchant_id": "mch_1", "state": "confirmed",
        "pairwise_connection_id": "pw_test", "total_minor": 12990, "currency": "CNY",
    }
    booking = {
        "workflow_id": "wf_b1", "merchant_id": "mch_1", "state": "approved",
        "pairwise_connection_id": "pw_test",
        "detail": {"starts_at_ms": 1_800_000_000_000},
    }

    checks.append("every_templated_order_state_has_a_sentence")
    for state in ("created", "confirmed", "processing", "fulfilled", "cancelled", "refund_requested"):
        assert describe_event("order." + state, order), state

    checks.append("an_unknown_event_type_describes_nothing")
    assert describe_event("quote.created", {"order_id": "x"}) is None
    assert describe_event("order.bogus", order) is None

    checks.append("the_amount_is_rendered_from_minor_units")
    assert "129.90 CNY" in describe_event("order.confirmed", order)

    checks.append("a_booking_sentence_names_the_start_in_utc")
    text = describe_event("booking.confirmed", booking)
    assert "2027-01-15 08:00 UTC" in text, text

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "hub.db")
        jobs: List[Dict[str, Any]] = []
        hub = NotifyHub(
            db, clock=lambda: 1_700_000_000_000,
            card_builder=lambda kind, subj: {"schema": "popopx.business.card.v1",
                                             "card_type": "order_summary", "n": 1},
            dispatcher=jobs.append,
        )

        checks.append("an_unbound_pair_sends_nothing_and_records_the_skip")
        assert hub.on_event("order.confirmed", dict(order, order_id="ord_skip")) is None
        assert jobs == []
        row = db.query_one("SELECT status FROM notify_events WHERE subject_id = 'ord_skip'")
        check("a_skipped_push_is_recorded_not_silent", row is not None and row["status"] == "skipped")

        checks.append("a_minted_contact_token_becomes_a_binding_at_redeem")
        hub.record_issued("tk_1", "mch_1", 42)
        hub.on_redeemed("tk_1", "pw_test", "mch_1")
        binding = hub.binding_for_pairwise("pw_test")
        check("the_binding_names_the_chat_contact",
              binding is not None and binding["contact_id"] == 42 and binding["merchant_id"] == "mch_1")
        # Re-mint for the same pair keeps one active binding per pair.
        hub.record_issued("tk_2", "mch_1", 42)
        hub.on_redeemed("tk_2", "pw_test", "mch_1")
        assert len(hub.bindings_for_contact(42)) == 1

        checks.append("an_unissued_token_redeem_creates_no_binding")
        hub.on_redeemed("tk_unknown", "pw_other", "mch_1")
        assert hub.binding_for_pairwise("pw_other") is None

        job = hub.on_event("order.confirmed", order)
        check("a_bound_pair_receives_text_plus_signed_card",
              job is not None and job["contact_id"] == 42
              and "129.90 CNY" in job["text"]
              and '"card_type":"order_summary"' in (job["card_json"] or ""))
        check("the_job_is_dispatched_once", len(jobs) == 1 and jobs[0]["event_key"] == job["event_key"])

        checks.append("a_repeated_transition_is_deduplicated")
        assert hub.on_event("order.confirmed", order) is None and len(jobs) == 1

        checks.append("a_different_state_is_a_new_message")
        moved = dict(order, state="fulfilled")
        assert hub.on_event("order.fulfilled", moved) is not None

        checks.append("mark_records_the_delivery_outcome")
        hub.mark(job["event_key"], "sent", {"attempts": 1})
        row = db.query_one("SELECT status FROM notify_events WHERE event_key = ?", (job["event_key"],))
        assert row["status"] == "sent"

        now = 1_800_000_000_000 - 10 * 60 * 1000  # ten minutes before the slot
        checks.append("a_booking_inside_the_window_is_due_and_one_past_it_is_not")
        assert len(due_reminders([booking], now)) == 1
        assert due_reminders([booking], now + 11 * 60 * 1000) == []
        assert due_reminders([{"detail": {}}], now) == []

        db.execute(
            "INSERT INTO biz_merchants (merchant_id, service_id, display_name, industry,"
            " created_at_ms, updated_at_ms)"
            " VALUES ('mch_1', 'biz.test.hub', 'Hub Test', 'ecommerce', 1, 1)")
        db.execute(
            "INSERT INTO biz_workflows (workflow_id, merchant_id, pairwise_connection_id,"
            " kind, state, subject_id, detail_json, attachments_json, receipt_signature,"
            " expires_at_ms, created_at_ms, updated_at_ms)"
            " VALUES ('wf_b1', 'mch_1', 'pw_test', 'booking', 'approved', 'slot_1', ?, '[]', '', NULL, 1, 1)",
            (json.dumps(booking["detail"]),),
        )
        reminders = hub.reminder_jobs(now)
        check("the_sweep_produces_one_reminder_for_the_bound_follower",
              len(reminders) == 1 and reminders[0]["kind"] == "booking.reminder"
              and reminders[0]["contact_id"] == 42 and "预约提醒" in reminders[0]["text"])
        checks.append("the_same_reminder_never_fires_twice")
        assert hub.reminder_jobs(now) == []

    return checks
