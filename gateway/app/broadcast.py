# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""通知与广播 — rate-smoothed bulk notices to the followers of a service号.

A broadcast is one campaign row plus one delivery row per targeted contact.
The worker (owned by the gateway, one per process) asks this module for the
next small batch and reports each send outcome back; this module owns only
the bookkeeping:

* **Audience** — every non-blocked contact, optionally narrowed by tags. The
  follower list *is* the subscription: a contact exists because the node
  accepted the request, and blocking is the documented opt-out.
* **Pacing** — ``floor((t-anchor) * rate / 60000) + 1`` releases are allowed
  at time ``t``; the anchor and the released count are persisted, so a bulk
  notice goes out evenly, survives a restart, and a paused campaign resumes
  without a catch-up burst (``pause``/``resume`` re-anchor).
* **Delivery stats** — ``sent``/``failed``/``queued`` come from the delivery
  rows themselves, which the worker updates from the actual send outcome —
  never from the number of rows that were created.
* **Dual frame** — a campaign may pin one already-signed
  ``popopx.business.card.v1`` card (a video or product card). The worker sends
  the text summary first and the card as the second frame; every recipient has
  one ``notify_events`` row (key ``broadcast:<campaign>:<contact>``) created at
  enqueue time and updated with the real outcome at ``record``.
"""

from __future__ import annotations

import json
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms

__all__ = [
    "MAX_RATE_PER_MINUTE",
    "MAX_TITLE_CHARS",
    "MAX_BODY_CHARS",
    "MAX_CARD_CHARS",
    "BroadcastService",
    "self_test",
]

MAX_RATE_PER_MINUTE = 600
MAX_TITLE_CHARS = 80
MAX_BODY_CHARS = 2000
MAX_CARD_CHARS = 8192
_CARD_SCHEMA = "popopx.business.card.v1"


class BroadcastError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class BroadcastService:
    def __init__(self, db: Database, *, clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.clock = clock

    # ── campaigns ───────────────────────────────────────────────────────────

    def create(
        self,
        title: str,
        body_text: str,
        *,
        audience_tags: Optional[List[str]] = None,
        rate_per_minute: int = 30,
        contact_ids: Optional[List[int]] = None,
        merchant_id: str = "",
        card_json: str = "",
    ) -> Dict[str, Any]:
        title = str(title or "").strip()
        body = str(body_text or "").strip()
        if not title or len(title) > MAX_TITLE_CHARS:
            raise BroadcastError("invalid_title", "title must be 1..%d characters" % MAX_TITLE_CHARS)
        if not body or len(body) > MAX_BODY_CHARS:
            raise BroadcastError("invalid_body", "body_text must be 1..%d characters" % MAX_BODY_CHARS)
        merchant = str(merchant_id or "").strip()[:64]
        card_text = str(card_json or "").strip()
        if card_text:
            try:
                card = json.loads(card_text)
            except ValueError:
                raise BroadcastError("invalid_card", "card_json is not valid JSON")
            if not isinstance(card, dict) or card.get("schema") != _CARD_SCHEMA \
                    or not isinstance(card.get("fields"), dict) \
                    or not isinstance(card.get("signature"), str) or not card["signature"] \
                    or not isinstance(card.get("actions"), list):
                raise BroadcastError(
                    "invalid_card",
                    "card_json must be a signed %s object" % _CARD_SCHEMA)
            card_text = json.dumps(card, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":"))
            if len(card_text) > MAX_CARD_CHARS:
                raise BroadcastError(
                    "card_too_long",
                    "the card second frame exceeds %d characters" % MAX_CARD_CHARS)
        try:
            rate = int(rate_per_minute)
        except (TypeError, ValueError):
            raise BroadcastError("invalid_rate", "rate_per_minute must be an integer")
        if rate < 1 or rate > MAX_RATE_PER_MINUTE:
            raise BroadcastError("invalid_rate", "rate_per_minute must be 1..%d" % MAX_RATE_PER_MINUTE)
        tags = [str(tag).strip() for tag in (audience_tags or []) if str(tag).strip()]
        if len(tags) > 20:
            raise BroadcastError("invalid_audience", "at most 20 audience tags")

        if contact_ids:
            placeholders = ",".join("?" for _ in contact_ids)
            rows = self.db.query(
                "SELECT contact_id, tags FROM contacts WHERE contact_id IN (%s) AND blocked = 0" % placeholders,
                tuple(int(cid) for cid in contact_ids),
            )
        else:
            rows = self.db.query("SELECT contact_id, tags FROM contacts WHERE blocked = 0")
        audience: List[int] = []
        for row in rows:
            if tags and not (set(tags) & set(_tags_of(row["tags"]))):
                continue
            audience.append(int(row["contact_id"]))
        audience.sort()

        campaign_id = "bc_" + secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO broadcast_campaigns (campaign_id, title, body_text,"
                " audience_tags_json, rate_per_minute, status, pacing_anchor_ms,"
                " pacing_sent, total, merchant_id, card_json, created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
                (campaign_id, title, body, json.dumps(tags, ensure_ascii=False),
                 rate, "running" if audience else "done", ts, len(audience),
                 merchant, card_text, ts, ts),
            )
            for contact_id in audience:
                conn.execute(
                    "INSERT INTO broadcast_deliveries (campaign_id, contact_id, status, error, ts_ms)"
                    " VALUES (?, ?, 'queued', '', ?)",
                    (campaign_id, contact_id, ts),
                )
                detail = json.dumps(
                    {"campaign_id": campaign_id, "title": title,
                     "has_card": bool(card_text)},
                    ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                conn.execute(
                    "INSERT OR IGNORE INTO notify_events (event_key, kind, merchant_id,"
                    " subject_id, contact_id, status, detail_json, created_at_ms)"
                    " VALUES (?, 'broadcast', ?, ?, ?, 'queued', ?, ?)",
                    ("broadcast:%s:%s" % (campaign_id, contact_id), merchant,
                     campaign_id, contact_id, detail, ts),
                )
        return self.snapshot(campaign_id)

    def campaigns(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM broadcast_campaigns ORDER BY created_at_ms DESC LIMIT ?",
            (max(1, min(int(limit), 200)),),
        )
        return [self._campaign(row) for row in rows]

    def snapshot(self, campaign_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM broadcast_campaigns WHERE campaign_id = ?", (campaign_id,))
        if row is None:
            raise BroadcastError("campaign_not_found", "no campaign %r" % campaign_id)
        data = self._campaign(row)
        counts: Dict[str, int] = {"queued": 0, "sent": 0, "failed": 0, "skipped": 0}
        for stat in self.db.query(
            "SELECT status, COUNT(*) AS n FROM broadcast_deliveries"
            " WHERE campaign_id = ? GROUP BY status",
            (campaign_id,),
        ):
            counts[str(stat["status"])] = int(stat["n"])
        data["delivery"] = counts
        return data

    def pause(self, campaign_id: str) -> Dict[str, Any]:
        return self._set_status(campaign_id, "paused", from_states=("running",))

    def resume(self, campaign_id: str) -> Dict[str, Any]:
        changed = self._set_status(campaign_id, "running", from_states=("paused",))
        # Re-anchor so a long pause does not release a catch-up burst: pacing
        # restarts from the resume instant.
        if changed["status"] == "running":
            self.db.execute(
                "UPDATE broadcast_campaigns SET pacing_anchor_ms = ?, pacing_sent = 0"
                " WHERE campaign_id = ?", (self.clock(), campaign_id))
        return self.snapshot(campaign_id)

    def cancel(self, campaign_id: str) -> Dict[str, Any]:
        return self._set_status(campaign_id, "cancelled", from_states=("draft", "running", "paused"))

    def _set_status(self, campaign_id: str, to_state: str, *, from_states: tuple) -> Dict[str, Any]:
        placeholders = ",".join("?" for _ in from_states)
        cursor = self.db.query_one(
            "SELECT status FROM broadcast_campaigns WHERE campaign_id = ?", (campaign_id,))
        if cursor is None:
            raise BroadcastError("campaign_not_found", "no campaign %r" % campaign_id)
        if str(cursor["status"]) not in from_states:
            verb = {"paused": "pause", "running": "resume", "cancelled": "cancel"}[to_state]
            raise BroadcastError(
                "campaign_not_%sable" % verb,
                "campaign is %s, cannot become %s" % (cursor["status"], to_state))
        self.db.execute(
            "UPDATE broadcast_campaigns SET status = ?, updated_at_ms = ?"
            " WHERE campaign_id = ? AND status IN (%s)" % placeholders,
            (to_state, self.clock(), campaign_id, *from_states),
        )
        return self.snapshot(campaign_id)

    # ── the worker's seam ───────────────────────────────────────────────────

    def next_batch(self, now: Optional[int] = None) -> List[Dict[str, Any]]:
        """The campaigns due to release a few messages this instant."""
        current = self.clock() if now is None else int(now)
        out: List[Dict[str, Any]] = []
        for row in self.db.query(
            "SELECT * FROM broadcast_campaigns WHERE status = 'running' ORDER BY created_at_ms"
        ):
            allowance = (1 + ((current - int(row["pacing_anchor_ms"])) * int(row["rate_per_minute"])) // 60_000
                         - int(row["pacing_sent"]))
            if allowance <= 0:
                continue
            # Five seconds' worth, so a long idle never turns into a burst even
            # when the allowance has accumulated.
            per_tick = max(1, (int(row["rate_per_minute"]) * 5) // 60)
            take = min(allowance, per_tick)
            queued = self.db.query(
                "SELECT contact_id FROM broadcast_deliveries"
                " WHERE campaign_id = ? AND status = 'queued' ORDER BY contact_id LIMIT ?",
                (row["campaign_id"], take),
            )
            if not queued:
                self.db.execute(
                    "UPDATE broadcast_campaigns SET status = 'done', updated_at_ms = ?"
                    " WHERE campaign_id = ?", (current, row["campaign_id"]))
                continue
            out.append({
                "campaign_id": str(row["campaign_id"]),
                "title": str(row["title"]),
                "body_text": str(row["body_text"]),
                "contact_ids": [int(item["contact_id"]) for item in queued],
                "merchant_id": str(row["merchant_id"] or ""),
                "card_json": str(row["card_json"] or ""),
            })
            # Claim at handout time: the pacing counter must account for the
            # batch even if the process dies before `record` runs, or a crash
            # loop would re-release the same allowance every second.
            self.db.execute(
                "UPDATE broadcast_campaigns SET pacing_sent = pacing_sent + ?"
                " WHERE campaign_id = ?", (len(queued), row["campaign_id"]))
        return out

    def record(self, campaign_id: str, contact_id: int, status: str, error: str = "",
               card_state: str = "absent") -> None:
        """Report one send outcome; the pacing claim already happened at handout."""
        if status not in ("sent", "failed", "skipped"):
            raise BroadcastError("invalid_delivery_status", "status must be sent/failed/skipped")
        error_text = str(error or "")[:300]
        self.db.execute(
            "UPDATE broadcast_deliveries SET status = ?, error = ?, ts_ms = ?"
            " WHERE campaign_id = ? AND contact_id = ?",
            (status, error_text, self.clock(), campaign_id, int(contact_id)),
        )
        detail = json.dumps(
            {"campaign_id": str(campaign_id), "card": str(card_state or "absent")[:20],
             "error": error_text},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        self.db.execute(
            "UPDATE notify_events SET status = ?, detail_json = ? WHERE event_key = ?",
            (status, detail, "broadcast:%s:%s" % (campaign_id, int(contact_id))),
        )
        remaining = self.db.scalar(
            "SELECT COUNT(*) FROM broadcast_deliveries WHERE campaign_id = ? AND status = 'queued'",
            (campaign_id,), default=0,
        )
        if not remaining:
            self.db.execute(
                "UPDATE broadcast_campaigns SET status = 'done', updated_at_ms = ?"
                " WHERE campaign_id = ? AND status = 'running'",
                (self.clock(), campaign_id),
            )

    # ── helpers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _campaign(row: Any) -> Dict[str, Any]:
        return {
            "campaign_id": str(row["campaign_id"]),
            "title": str(row["title"]),
            "body_text": str(row["body_text"]),
            "audience_tags": _tags_of(row["audience_tags_json"]),
            "rate_per_minute": int(row["rate_per_minute"]),
            "status": str(row["status"]),
            "total": int(row["total"]),
            "merchant_id": str(row["merchant_id"] or ""),
            "has_card": bool(str(row["card_json"] or "")),
            "card_type": _card_type_of(row["card_json"]),
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }


def _card_type_of(raw: Any) -> str:
    try:
        card = json.loads(raw or "{}")
    except ValueError:
        return ""
    return str(card.get("card_type") or "") if isinstance(card, dict) else ""


def _tags_of(raw: Any) -> List[str]:
    try:
        value = json.loads(raw or "[]")
    except ValueError:
        return []
    if not isinstance(value, list):
        return []
    return [str(tag) for tag in value]


# ────────────────────────────────── self-test ───────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except BroadcastError as exc:
            if exc.code != code:
                raise AssertionError("%s raised %s, expected %s" % (name, exc.code, code))
            checks.append(name)
            return
        raise AssertionError(name + " did not raise")

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "broadcast.db")
        clock = {"now": 1_700_000_000_000}
        service = BroadcastService(db, clock=lambda: clock["now"])
        for cid, tags in ((1, '["vip"]'), (2, '[]'), (3, '["vip","new"]')):
            db.execute(
                "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms, blocked, tags)"
                " VALUES (?, 1, 1, 0, ?)", (cid, tags))
        db.execute(
            "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms, blocked, tags)"
            " VALUES (4, 1, 1, 1, '[]')")

        refuses("an_empty_title_is_refused", "invalid_title", lambda: service.create(" ", "hi"))
        refuses("an_over_budget_rate_is_refused", "invalid_rate",
                lambda: service.create("t", "b", rate_per_minute=0))
        refuses("an_over_long_body_is_refused", "invalid_body",
                lambda: service.create("t", "x" * (MAX_BODY_CHARS + 1)))

        campaign = service.create("到货通知", "本周五新款到店，欢迎选购。", rate_per_minute=60)
        check("a_campaign_targets_every_non_blocked_contact",
              campaign["total"] == 3 and campaign["status"] == "running"
              and campaign["delivery"]["queued"] == 3)

        tagged = service.create("VIP 专享", "会员日 8 折", audience_tags=["vip"], rate_per_minute=60)
        check("a_tag_narrows_the_audience",
              tagged["total"] == 2 and tagged["delivery"]["queued"] == 2)

        batch = service.next_batch()
        check("the_first_batch_releases_exactly_one_slot_per_campaign", len(batch) == 2)
        first = next(item for item in batch if item["campaign_id"] == campaign["campaign_id"])
        assert len(first["contact_ids"]) == 1 and first["contact_ids"] == [1]

        checks.append("a_second_batch_inside_the_pacing_interval_releases_nothing")
        clock["now"] += 500
        second = service.next_batch()
        assert all(item["campaign_id"] != campaign["campaign_id"] for item in second), second

        service.record(campaign["campaign_id"], 1, "sent")
        clock["now"] += 1000
        third = service.next_batch()
        third_same = [item for item in third if item["campaign_id"] == campaign["campaign_id"]]
        check("a_second_release_happens_after_the_pacing_interval",
              len(third_same) == 1 and third_same[0]["contact_ids"] == [2])

        tagged_batches = [item for item in third if item["campaign_id"] == tagged["campaign_id"]]
        for item in tagged_batches:
            for contact in item["contact_ids"]:
                service.record(tagged["campaign_id"], contact, "sent")
        tagged_first = [item for item in batch if item["campaign_id"] == tagged["campaign_id"]]
        for item in tagged_first:
            for contact in item["contact_ids"]:
                service.record(tagged["campaign_id"], contact, "sent")

        service.record(campaign["campaign_id"], 2, "failed", "node refused")
        clock["now"] += 1000
        service.next_batch()
        service.record(campaign["campaign_id"], 3, "sent")
        stats = service.snapshot(campaign["campaign_id"])
        check("delivery_stats_come_from_per_contact_rows",
              stats["delivery"] == {"queued": 0, "sent": 2, "failed": 1, "skipped": 0})
        check("a_drained_campaign_finishes_itself", stats["status"] == "done")

        paused = service.create("暂停测试", "hi", rate_per_minute=60)
        service.pause(paused["campaign_id"])
        check("a_paused_campaign_releases_nothing",
              all(item["campaign_id"] != paused["campaign_id"] for item in service.next_batch()))
        clock["now"] += 600_000  # ten minutes: without re-anchoring this would burst
        service.resume(paused["campaign_id"])
        resumed_batch = [item for item in service.next_batch()
                         if item["campaign_id"] == paused["campaign_id"]]
        check("resume_re_anchors_instead_of_bursting",
              len(resumed_batch) == 1 and len(resumed_batch[0]["contact_ids"]) == 1)

        refuses("cancelling_a_done_campaign_is_refused", "campaign_not_cancelable",
                lambda: service.cancel(campaign["campaign_id"]))
        refuses("an_unknown_campaign_is_a_named_error", "campaign_not_found",
                lambda: service.snapshot("bc_missing"))

        empty = service.create("空受众", "hi", contact_ids=[999])
        check("an_empty_audience_finishes_immediately", empty["status"] == "done")

        refuses("a_card_without_the_business_schema_is_refused", "invalid_card",
                lambda: service.create("t", "b", card_json='{"schema":"other"}'))
        refuses("an_oversized_card_is_refused", "card_too_long",
                lambda: service.create("t", "b", card_json=json.dumps({
                    "schema": "popopx.business.card.v1", "card_type": "video_content",
                    "fields": {"blob": "x" * (MAX_CARD_CHARS + 100)},
                    "actions": [], "signature": "sig"})))
        card = {"schema": "popopx.business.card.v1", "card_type": "video_content",
                "fields": {"video_id": "vid_1", "title": "T"}, "actions": [],
                "signature": "sig-value"}
        dual = service.create("视频上新", "新视频已发布", contact_ids=[1, 2],
                              rate_per_minute=60, merchant_id="mer_1",
                              card_json=json.dumps(card))
        check("a_dual_frame_campaign_records_its_signed_card",
              dual["has_card"] is True and dual["card_type"] == "video_content"
              and dual["merchant_id"] == "mer_1")
        queued_events = db.scalar(
            "SELECT COUNT(*) FROM notify_events WHERE kind = 'broadcast'"
            " AND subject_id = ? AND status = 'queued'",
            (dual["campaign_id"],), default=0)
        check("every_recipient_queues_one_notify_event", queued_events == 2)
        dual_batch = [item for item in service.next_batch()
                      if item["campaign_id"] == dual["campaign_id"]]
        canonical = json.dumps(card, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"))
        check("the_batch_carries_the_canonical_card_json",
              len(dual_batch) == 1 and dual_batch[0]["contact_ids"] == [1]
              and dual_batch[0]["card_json"] == canonical)
        service.record(dual["campaign_id"], 1, "sent", card_state="sent")
        service.record(dual["campaign_id"], 1, "sent", card_state="sent")
        event = db.query_one(
            "SELECT status, detail_json FROM notify_events WHERE event_key = ?",
            ("broadcast:%s:1" % dual["campaign_id"],))
        detail = json.loads(event["detail_json"])
        check("the_broadcast_outcome_updates_its_single_notify_event",
              event["status"] == "sent" and detail["card"] == "sent")
        count = db.scalar(
            "SELECT COUNT(*) FROM notify_events WHERE event_key LIKE ?",
            ("broadcast:%s:%%" % dual["campaign_id"],), default=0)
        check("each_recipient_keeps_one_idempotent_notify_event", count == 2)

    return checks
