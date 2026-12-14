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
    "BroadcastService",
    "self_test",
]

MAX_RATE_PER_MINUTE = 600
MAX_TITLE_CHARS = 80
MAX_BODY_CHARS = 2000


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
    ) -> Dict[str, Any]:
        title = str(title or "").strip()
        body = str(body_text or "").strip()
        if not title or len(title) > MAX_TITLE_CHARS:
            raise BroadcastError("invalid_title", "title must be 1..%d characters" % MAX_TITLE_CHARS)
        if not body or len(body) > MAX_BODY_CHARS:
            raise BroadcastError("invalid_body", "body_text must be 1..%d characters" % MAX_BODY_CHARS)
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
                " pacing_sent, total, created_at_ms, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
                (campaign_id, title, body, json.dumps(tags, ensure_ascii=False),
                 rate, "running" if audience else "done", ts, len(audience), ts, ts),
            )
            for contact_id in audience:
                conn.execute(
                    "INSERT INTO broadcast_deliveries (campaign_id, contact_id, status, error, ts_ms)"
                    " VALUES (?, ?, 'queued', '', ?)",
                    (campaign_id, contact_id, ts),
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
            })
            # Claim at handout time: the pacing counter must account for the
            # batch even if the process dies before `record` runs, or a crash
            # loop would re-release the same allowance every second.
            self.db.execute(
                "UPDATE broadcast_campaigns SET pacing_sent = pacing_sent + ?"
                " WHERE campaign_id = ?", (len(queued), row["campaign_id"]))
        return out

    def record(self, campaign_id: str, contact_id: int, status: str, error: str = "") -> None:
        """Report one send outcome; the pacing claim already happened at handout."""
        if status not in ("sent", "failed", "skipped"):
            raise BroadcastError("invalid_delivery_status", "status must be sent/failed/skipped")
        self.db.execute(
            "UPDATE broadcast_deliveries SET status = ?, error = ?, ts_ms = ?"
            " WHERE campaign_id = ? AND contact_id = ?",
            (status, str(error or "")[:300], self.clock(), campaign_id, int(contact_id)),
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
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }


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

    return checks
