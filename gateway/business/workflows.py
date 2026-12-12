# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Bookings, quotes, approvals and file submissions as signed workflows.

A workflow is the general shape behind four commercial interactions:

* ``booking``   — a slot is locked atomically (``booked < capacity``), and the
  confirmed booking carries a signed receipt the customer can keep offline.
* ``quote``     — a customer asks for a quote on a listed item; the merchant
  may restate the amount before the customer approves or declines it.
* ``approval``  — a merchant-initiated decision card (for example an
  exception request) with the same approve/decline vocabulary.
* ``file_submission`` — a customer attaches an encrypted XFTP object to an
  existing order or workflow; only the SHA-256 digest and metadata are stored.

Every state change appends to the business audit stream. A booking receipt is
signed over the canonical workflow body, so rescheduling produces a new
receipt rather than editing bytes a client already stored.
"""

import hashlib
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.cards import action, build_card
from business.consents import ConsentService
from business.errors import BusinessError
from business.merchants import MerchantService
from business.privacy import validate_pairwise_id
from business.signing import BusinessSigner

__all__ = ["WorkflowService", "WORKFLOW_KINDS", "self_test"]

WORKFLOW_KINDS = ("booking", "quote", "approval", "file_submission")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DAY_MS = 86_400_000


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _workflow_dict(row: Any) -> Dict[str, Any]:
    return {
        "workflow_id": row["workflow_id"],
        "merchant_id": row["merchant_id"],
        "pairwise_connection_id": row["pairwise_connection_id"],
        "kind": row["kind"],
        "state": row["state"],
        "subject_id": row["subject_id"],
        "detail": json.loads(row["detail_json"] or "{}"),
        "attachments": json.loads(row["attachments_json"] or "[]"),
        "receipt_signature": row["receipt_signature"],
        "expires_at_ms": int(row["expires_at_ms"]) if row["expires_at_ms"] is not None else None,
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


class WorkflowService:
    def __init__(self, db: Database, *, signer: BusinessSigner,
                 merchants: MerchantService, consents: ConsentService,
                 on_quote_decided: Optional[Callable[..., Any]] = None,
                 on_booking_event: Optional[Callable[..., Any]] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.signer = signer
        self.merchants = merchants
        self.consents = consents
        self.on_quote_decided = on_quote_decided
        self.on_booking_event = on_booking_event
        self.clock = clock

    # ── booking slots ───────────────────────────────────────────────────────

    def publish_slot(self, merchant_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        starts = body.get("starts_at_ms")
        ends = body.get("ends_at_ms")
        if (isinstance(starts, bool) or not isinstance(starts, int)
                or isinstance(ends, bool) or not isinstance(ends, int)
                or starts <= 0 or ends <= starts):
            raise BusinessError(400, "invalid_slot_window",
                                "starts_at_ms/ends_at_ms must be integers, end > start")
        capacity = body.get("capacity", 1)
        if isinstance(capacity, bool) or not isinstance(capacity, int) or not 1 <= capacity <= 100:
            raise BusinessError(400, "invalid_capacity", "capacity must be 1-100")
        item_id = str(body.get("item_id") or "").strip()
        if item_id:
            item = self.db.query_one(
                "SELECT merchant_id FROM biz_catalog_items WHERE item_id = ?", (item_id,))
            if item is None or item["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(400, "item_not_available",
                                    "slot item %r does not belong to this merchant" % item_id)
        slot_id = "slot_%s" % secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_booking_slots (slot_id, merchant_id, item_id,"
                " starts_at_ms, ends_at_ms, capacity, booked, state, metadata_json,"
                " created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, 0, 'open',"
                " '{}', ?, ?)",
                (slot_id, merchant["merchant_id"], item_id, starts, ends, capacity, ts, ts),
            )
        return self.get_slot(slot_id)

    def get_slot(self, slot_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_booking_slots WHERE slot_id = ?", (slot_id,))
        if row is None:
            raise BusinessError(404, "slot_not_found", "no slot %r" % slot_id)
        return {
            "slot_id": row["slot_id"],
            "merchant_id": row["merchant_id"],
            "item_id": row["item_id"],
            "starts_at_ms": int(row["starts_at_ms"]),
            "ends_at_ms": int(row["ends_at_ms"]),
            "capacity": int(row["capacity"]),
            "booked": int(row["booked"]),
            "state": row["state"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
        }

    def list_slots(self, merchant_id: str, *, item_id: Optional[str] = None,
                   from_ms: Optional[int] = None, open_only: bool = True,
                   limit: int = 100) -> List[Dict[str, Any]]:
        merchant = self.merchants.get(merchant_id)
        clauses = ["merchant_id = ?"]
        params: List[Any] = [merchant["merchant_id"]]
        if item_id:
            clauses.append("item_id = ?")
            params.append(item_id)
        if from_ms is not None:
            clauses.append("ends_at_ms >= ?")
            params.append(int(from_ms))
        if open_only:
            clauses.append("state = 'open'")
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_booking_slots WHERE %s ORDER BY starts_at_ms LIMIT ?"
            % " AND ".join(clauses), tuple(params))
        return [self.get_slot(row["slot_id"]) for row in rows]

    def publish_slots(self, merchant_id: str,
                      slots: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not isinstance(slots, list) or not slots:
            raise BusinessError(400, "invalid_slots", "slots must be a non-empty list")
        if len(slots) > 200:
            raise BusinessError(400, "too_many_slots", "at most 200 slots per publish")
        published = [self.publish_slot(merchant_id, slot) for slot in slots]
        return {"published": len(published), "slots": published}

    def slot_cards(self, pairwise_connection_id: str, *,
                   merchant_id: Optional[str] = None,
                   item_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "workflow:write")
        slots = self.list_slots(merchant["merchant_id"], item_id=item_id)
        cards = [self.slot_card(merchant, slot) for slot in slots]
        return {"merchant": merchant, "cards": cards}

    def slot_card(self, merchant: Dict[str, Any], slot: Dict[str, Any]) -> Dict[str, Any]:
        return build_card(
            "booking_slot", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields={
                "slot_id": slot["slot_id"],
                "item_id": slot["item_id"],
                "starts_at_ms": slot["starts_at_ms"],
                "ends_at_ms": slot["ends_at_ms"],
                "capacity": slot["capacity"],
                "remaining": max(0, slot["capacity"] - slot["booked"]),
                "availability": merchant["availability"],
            },
            actions=[action("book_slot", "Book this slot",
                            "/api/v1/business/bookings",
                            requires_confirmation=True)],
        )

    def book(self, pairwise_connection_id: str, slot_id: str, *,
             merchant_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "workflow:write")
        slot = self.get_slot(slot_id)
        if slot["merchant_id"] != merchant["merchant_id"]:
            raise BusinessError(403, "slot_not_available", "the slot belongs to another merchant")
        ts = self.clock()
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE biz_booking_slots SET booked = booked + 1,"
                " state = CASE WHEN booked + 1 >= capacity THEN 'full' ELSE state END,"
                " updated_at_ms = ? WHERE slot_id = ? AND state = 'open'"
                " AND booked < capacity",
                (ts, slot["slot_id"]),
            )
            if int(cursor.rowcount or 0) != 1:
                raise BusinessError(409, "slot_full", "slot %r is no longer available" % slot_id)
            workflow_id = "wf_%s" % secrets.token_hex(10)
            detail = {"slot_id": slot["slot_id"], "item_id": slot["item_id"],
                      "starts_at_ms": slot["starts_at_ms"],
                      "ends_at_ms": slot["ends_at_ms"]}
            receipt = self.signer.sign(self._receipt_body(
                workflow_id, merchant["merchant_id"], pairwise, "booking",
                "approved", slot["slot_id"], detail, ts))
            conn.execute(
                "INSERT INTO biz_workflows (workflow_id, merchant_id,"
                " pairwise_connection_id, kind, state, subject_id, detail_json,"
                " attachments_json, receipt_signature, expires_at_ms, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, ?, 'booking', 'approved', ?, ?, '[]',"
                " ?, NULL, ?, ?)",
                (workflow_id, merchant["merchant_id"], pairwise, slot["slot_id"],
                 _json(detail), receipt, ts, ts),
            )
            self._audit(conn, merchant["merchant_id"], "workflow", workflow_id,
                        "booked", {"slot_id": slot["slot_id"]})
        booking = self.get_workflow(workflow_id)
        self._hook("booking.confirmed", booking)
        return booking

    def reschedule(self, workflow_id: str, pairwise_connection_id: str,
                   new_slot_id: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        workflow = self.get_workflow(workflow_id)
        if workflow["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "workflow_not_yours",
                                "workflow %r does not belong to this connection" % workflow_id)
        if workflow["kind"] != "booking" or workflow["state"] != "approved":
            raise BusinessError(409, "workflow_not_reschedulable",
                                "only an approved booking can be rescheduled")
        old_slot_id = str(workflow["detail"].get("slot_id") or "")
        new_slot = self.get_slot(new_slot_id)
        if new_slot["merchant_id"] != workflow["merchant_id"]:
            raise BusinessError(403, "slot_not_available", "the slot belongs to another merchant")
        ts = self.clock()
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE biz_booking_slots SET booked = booked + 1,"
                " state = CASE WHEN booked + 1 >= capacity THEN 'full' ELSE state END,"
                " updated_at_ms = ? WHERE slot_id = ? AND state = 'open'"
                " AND booked < capacity",
                (ts, new_slot_id),
            )
            if int(cursor.rowcount or 0) != 1:
                raise BusinessError(409, "slot_full", "slot %r is no longer available" % new_slot_id)
            if old_slot_id:
                conn.execute(
                    "UPDATE biz_booking_slots SET booked = MAX(booked - 1, 0),"
                    " state = 'open', updated_at_ms = ? WHERE slot_id = ?",
                    (ts, old_slot_id),
                )
            detail = {"slot_id": new_slot_id, "item_id": new_slot["item_id"],
                      "starts_at_ms": new_slot["starts_at_ms"],
                      "ends_at_ms": new_slot["ends_at_ms"]}
            receipt = self.signer.sign(self._receipt_body(
                workflow_id, workflow["merchant_id"], pairwise, "booking",
                "approved", new_slot_id, detail, ts))
            conn.execute(
                "UPDATE biz_workflows SET subject_id = ?, detail_json = ?,"
                " receipt_signature = ?, updated_at_ms = ? WHERE workflow_id = ?",
                (new_slot_id, _json(detail), receipt, ts, workflow_id),
            )
            self._audit(conn, workflow["merchant_id"], "workflow", workflow_id,
                        "rescheduled", {"slot_id": new_slot_id})
        booking = self.get_workflow(workflow_id)
        self._hook("booking.rescheduled", booking)
        return booking

    def cancel(self, workflow_id: str, pairwise_connection_id: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        workflow = self.get_workflow(workflow_id)
        if workflow["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "workflow_not_yours",
                                "workflow %r does not belong to this connection" % workflow_id)
        if workflow["state"] not in ("pending", "approved"):
            raise BusinessError(409, "workflow_not_cancellable",
                                "workflow %r is %s" % (workflow_id, workflow["state"]))
        ts = self.clock()
        with self.db.transaction() as conn:
            slot_id = str(workflow["detail"].get("slot_id") or "")
            if workflow["kind"] == "booking" and slot_id:
                conn.execute(
                    "UPDATE biz_booking_slots SET booked = MAX(booked - 1, 0),"
                    " state = 'open', updated_at_ms = ? WHERE slot_id = ?",
                    (ts, slot_id),
                )
            conn.execute(
                "UPDATE biz_workflows SET state = 'cancelled', updated_at_ms = ?"
                " WHERE workflow_id = ?", (ts, workflow_id),
            )
            self._audit(conn, workflow["merchant_id"], "workflow", workflow_id,
                        "cancelled", {})
        booking = self.get_workflow(workflow_id)
        self._hook("booking.cancelled", booking)
        return booking

    # ── quotes and approvals ────────────────────────────────────────────────

    def create_quote(self, pairwise_connection_id: str, item_id: str, *,
                     note: str = "", merchant_id: Optional[str] = None,
                     expires_at_ms: Optional[int] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "workflow:write")
        item = self.db.query_one(
            "SELECT * FROM biz_catalog_items WHERE item_id = ?", (item_id,))
        if item is None or item["merchant_id"] != merchant["merchant_id"]:
            raise BusinessError(404, "item_not_found", "no listed item %r" % item_id)
        if item["listing_state"] != "listed":
            raise BusinessError(409, "item_not_available",
                                "item %r is %s" % (item_id, item["listing_state"]))
        ts = self.clock()
        expires = int(expires_at_ms) if expires_at_ms is not None else ts + 7 * _DAY_MS
        if expires <= ts:
            raise BusinessError(400, "invalid_expiry", "expires_at_ms must be in the future")
        detail = {"item_id": item_id, "title": item["title"], "note": str(note)[:500],
                  "amount_minor": int(item["price_minor"]),
                  "currency": item["currency"]}
        workflow_id = "wf_%s" % secrets.token_hex(10)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_workflows (workflow_id, merchant_id,"
                " pairwise_connection_id, kind, state, subject_id, detail_json,"
                " attachments_json, receipt_signature, expires_at_ms, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, ?, 'quote', 'pending', ?, ?, '[]',"
                " '', ?, ?, ?)",
                (workflow_id, merchant["merchant_id"], pairwise, item_id, _json(detail),
                 expires, ts, ts),
            )
            self._audit(conn, merchant["merchant_id"], "workflow", workflow_id,
                        "quote_requested", {"item_id": item_id})
        return self.get_workflow(workflow_id)

    def request_approval(self, merchant_id: str, pairwise_connection_id: str, *,
                         subject_id: str, detail: Optional[Dict[str, Any]] = None,
                         expires_at_ms: Optional[int] = None) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        pairwise = validate_pairwise_id(pairwise_connection_id)
        self.consents.require(merchant["merchant_id"], pairwise, "workflow:write")
        ts = self.clock()
        expires = int(expires_at_ms) if expires_at_ms is not None else ts + 7 * _DAY_MS
        if expires <= ts:
            raise BusinessError(400, "invalid_expiry", "expires_at_ms must be in the future")
        body = dict(detail or {})
        workflow_id = "wf_%s" % secrets.token_hex(10)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_workflows (workflow_id, merchant_id,"
                " pairwise_connection_id, kind, state, subject_id, detail_json,"
                " attachments_json, receipt_signature, expires_at_ms, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, ?, 'approval', 'pending', ?, ?, '[]',"
                " '', ?, ?, ?)",
                (workflow_id, merchant["merchant_id"], pairwise,
                 str(subject_id)[:128], _json(body), expires, ts, ts),
            )
            self._audit(conn, merchant["merchant_id"], "workflow", workflow_id,
                        "approval_requested", {"subject_id": str(subject_id)[:128]})
        return self.get_workflow(workflow_id)

    def decide(self, workflow_id: str, pairwise_connection_id: str, *,
               approve: bool, note: str = "") -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        workflow = self.get_workflow(workflow_id)
        if workflow["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "workflow_not_yours",
                                "workflow %r does not belong to this connection" % workflow_id)
        if workflow["kind"] not in ("quote", "approval"):
            raise BusinessError(409, "workflow_not_decidable",
                                "workflow %r is a %s" % (workflow_id, workflow["kind"]))
        if workflow["state"] != "pending":
            raise BusinessError(409, "workflow_already_decided",
                                "workflow %r is %s" % (workflow_id, workflow["state"]))
        if workflow["expires_at_ms"] is not None and workflow["expires_at_ms"] <= self.clock():
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE biz_workflows SET state = 'expired', updated_at_ms = ?"
                    " WHERE workflow_id = ?", (self.clock(), workflow_id))
            raise BusinessError(409, "workflow_expired", "workflow %r has expired" % workflow_id)
        state = "approved" if approve else "rejected"
        ts = self.clock()
        detail = dict(workflow["detail"])
        detail["decision"] = {"approved": bool(approve), "note": str(note)[:500],
                              "decided_at_ms": ts}
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_workflows SET state = ?, detail_json = ?, updated_at_ms = ?"
                " WHERE workflow_id = ?", (state, _json(detail), ts, workflow_id))
            self._audit(conn, workflow["merchant_id"], "workflow", workflow_id,
                        state, {"approved": bool(approve)})
        decided = self.get_workflow(workflow_id)
        if self.on_quote_decided is not None:
            try:
                self.on_quote_decided(decided, bool(approve))
            except Exception:  # noqa: BLE001 - the decision is already recorded
                pass
        return decided

    # ── file submissions ────────────────────────────────────────────────────

    def submit_file(self, pairwise_connection_id: str, *, filename: str,
                    digest: str, size_bytes: Any, xftp_path: str = "",
                    order_id: str = "", workflow_id: str = "") -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        name = str(filename or "").strip()
        if not name or len(name) > 200 or "/" in name or "\\" in name or name in (".", ".."):
            raise BusinessError(400, "invalid_filename", "filename must be a plain 1-200 char name")
        digest_text = str(digest or "").strip().lower()
        if not _SHA256.match(digest_text):
            raise BusinessError(400, "invalid_digest", "digest must be a lowercase SHA-256 hex")
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            raise BusinessError(400, "invalid_size", "size_bytes must be an integer >= 0")
        if size_bytes > 100 * 1024 * 1024:
            raise BusinessError(400, "file_too_large", "files above 100 MB are refused")
        if bool(order_id) == bool(workflow_id):
            raise BusinessError(400, "invalid_attachment_target",
                                "name exactly one of order_id or workflow_id")
        attachment = {"filename": name, "digest": digest_text, "size_bytes": size_bytes,
                      "xftp_path": str(xftp_path)[:512], "submitted_at_ms": self.clock()}
        if order_id:
            order = self.db.query_one(
                "SELECT * FROM biz_orders WHERE order_id = ?", (order_id,))
            if order is None:
                raise BusinessError(404, "order_not_found", "no order %r" % order_id)
            if order["pairwise_connection_id"] != pairwise:
                raise BusinessError(403, "order_not_yours",
                                    "order %r does not belong to this connection" % order_id)
            if order["state"] not in ("pending_confirmation", "confirmed", "processing",
                                      "fulfilled", "completed", "refund_requested"):
                raise BusinessError(409, "order_not_attachable",
                                    "order %r is %s" % (order_id, order["state"]))
            return self._attach_to_new_workflow(
                str(order["merchant_id"]), pairwise, "order:" + order_id,
                {"order_id": order_id}, attachment)
        workflow = self.get_workflow(workflow_id)
        if workflow["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "workflow_not_yours",
                                "workflow %r does not belong to this connection" % workflow_id)
        if workflow["state"] not in ("pending", "approved"):
            raise BusinessError(409, "workflow_not_attachable",
                                "workflow %r is %s" % (workflow_id, workflow["state"]))
        attachments = list(workflow["attachments"])
        attachments.append(attachment)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_workflows SET attachments_json = ?, updated_at_ms = ?"
                " WHERE workflow_id = ?", (_json(attachments), ts, workflow_id))
            self._audit(conn, workflow["merchant_id"], "workflow", workflow_id,
                        "file_submitted", {"digest": digest_text, "size_bytes": size_bytes})
        return self.get_workflow(workflow_id)

    def _attach_to_new_workflow(self, merchant_id: str, pairwise: str, subject: str,
                                detail: Dict[str, Any],
                                attachment: Dict[str, Any]) -> Dict[str, Any]:
        ts = self.clock()
        workflow_id = "wf_%s" % secrets.token_hex(10)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_workflows (workflow_id, merchant_id,"
                " pairwise_connection_id, kind, state, subject_id, detail_json,"
                " attachments_json, receipt_signature, expires_at_ms, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, ?, 'file_submission', 'pending', ?, ?, ?,"
                " '', NULL, ?, ?)",
                (workflow_id, merchant_id, pairwise, subject[:128], _json(detail),
                 _json([attachment]), ts, ts),
            )
            self._audit(conn, merchant_id, "workflow", workflow_id, "file_submitted",
                        {"digest": attachment["digest"],
                         "size_bytes": attachment["size_bytes"]})
        return self.get_workflow(workflow_id)

    # ── reads and cards ─────────────────────────────────────────────────────

    def get_workflow(self, workflow_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_workflows WHERE workflow_id = ?", (workflow_id,))
        if row is None:
            raise BusinessError(404, "workflow_not_found", "no workflow %r" % workflow_id)
        return _workflow_dict(row)

    def workflows_for_pairwise(self, pairwise_connection_id: str, *,
                               limit: int = 100) -> List[Dict[str, Any]]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        rows = self.db.query(
            "SELECT w.* FROM biz_workflows w JOIN biz_customer_consents c"
            " ON c.merchant_id = w.merchant_id"
            " AND c.pairwise_connection_id = w.pairwise_connection_id"
            " WHERE w.pairwise_connection_id = ? AND c.status = 'active'"
            " ORDER BY w.created_at_ms DESC, w.workflow_id LIMIT ?",
            (pairwise, max(1, min(int(limit), 500))),
        )
        return [_workflow_dict(row) for row in rows]

    def list_workflows(self, *, merchant_id: Optional[str] = None,
                       pairwise_connection_id: Optional[str] = None,
                       kind: Optional[str] = None,
                       limit: int = 100) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if merchant_id:
            clauses.append("merchant_id = ?")
            params.append(merchant_id)
        if pairwise_connection_id:
            clauses.append("pairwise_connection_id = ?")
            params.append(pairwise_connection_id)
        if kind:
            if kind not in WORKFLOW_KINDS:
                raise BusinessError(400, "invalid_workflow_kind", "unknown kind %r" % kind)
            clauses.append("kind = ?")
            params.append(kind)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_workflows%s ORDER BY created_at_ms DESC, workflow_id"
            " LIMIT ?" % where, tuple(params))
        return [_workflow_dict(row) for row in rows]

    def workflow_card(self, workflow: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(workflow["merchant_id"])
        if workflow["kind"] == "booking":
            actions = []
            if workflow["state"] == "approved":
                actions.append(action("reschedule", "Reschedule",
                                      "/api/v1/business/bookings/reschedule",
                                      requires_confirmation=True))
                actions.append(action("cancel_booking", "Cancel booking",
                                      "/api/v1/business/bookings/cancel",
                                      requires_confirmation=True))
            return build_card(
                "booking_slot", signer=self.signer,
                merchant={"service_id": merchant["service_id"],
                          "display_name": merchant["display_name"],
                          "fingerprint": self.signer.fingerprint},
                fields={
                    "workflow_id": workflow["workflow_id"],
                    "state": workflow["state"],
                    "slot_id": workflow["detail"].get("slot_id", ""),
                    "item_id": workflow["detail"].get("item_id", ""),
                    "starts_at_ms": workflow["detail"].get("starts_at_ms"),
                    "ends_at_ms": workflow["detail"].get("ends_at_ms"),
                    "receipt_signature": workflow["receipt_signature"],
                },
                actions=actions,
            )
        actions = []
        if workflow["state"] == "pending":
            actions.append(action("approve", "Approve",
                                  "/api/v1/business/quotes/decide",
                                  requires_confirmation=True))
            actions.append(action("decline", "Decline",
                                  "/api/v1/business/quotes/decide"))
        return build_card(
            "quote_approval", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields={
                "workflow_id": workflow["workflow_id"],
                "kind": workflow["kind"],
                "state": workflow["state"],
                "subject_id": workflow["subject_id"],
                "detail": workflow["detail"],
                "expires_at_ms": workflow["expires_at_ms"],
            },
            actions=actions,
        )

    def _receipt_body(self, workflow_id: str, merchant_id: str, pairwise: str,
                      kind: str, state: str, subject_id: str,
                      detail: Dict[str, Any], issued_at_ms: int) -> Dict[str, Any]:
        return {"schema": "popopx.business.receipt.v1",
                "workflow_id": workflow_id, "merchant_id": merchant_id,
                "pairwise_connection_id": pairwise, "kind": kind, "state": state,
                "subject_id": subject_id, "detail": detail,
                "issued_at_ms": issued_at_ms}

    def _hook(self, event_type: str, workflow: Dict[str, Any]) -> None:
        if self.on_booking_event is None:
            return
        try:
            self.on_booking_event(event_type, workflow)
        except Exception:  # noqa: BLE001 - the ERP outbox retries on its own
            pass

    @staticmethod
    def _audit(conn: Any, merchant_id: str, subject_kind: str, subject_id: str,
               action_name: str, detail: Dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO biz_audit (ts_ms, merchant_id, subject_kind, subject_id,"
            " action, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
            (now_ms(), merchant_id, subject_kind, subject_id, action_name, _json(detail)),
        )


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except BusinessError as exc:
            if exc.code != code:
                raise AssertionError("%s raised %s, expected %s" % (name, exc.code, code))
            checks.append(name)
            return
        raise AssertionError(name + " did not raise")

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "workflows.db")
        signer = BusinessSigner("66" * 32)
        consents = ConsentService(db)
        merchants = MerchantService(db, signer=signer, consents=consents)
        decisions: List[Any] = []
        service = WorkflowService(
            db, signer=signer, merchants=merchants, consents=consents,
            on_quote_decided=lambda workflow, approved: decisions.append(
                (workflow["workflow_id"], approved)),
        )

        shop = merchants.create(display_name="Clinic", industry="service",
                                apply_template=False)
        pair = "pw_" + "a" * 46
        other_pair = "pw_" + "b" * 46
        consents.grant(shop["merchant_id"], pair)
        item = db.execute(
            "INSERT INTO biz_catalog_items (item_id, merchant_id, external_item_id,"
            " title, description, fulfillment_type, price_minor, currency, credit_unit,"
            " inventory, sku, listing_state, metadata_json, created_at_ms, updated_at_ms)"
            " VALUES ('item_service_1', ?, 'svc-1', 'Consultation', '', 'local_service',"
            " 4900, 'CNY', '', 0, '', 'listed', '{}', 1, 1)",
            (shop["merchant_id"],),
        )
        del item
        now = now_ms()
        published = service.publish_slots(shop["merchant_id"], [
            {"starts_at_ms": now + 3_600_000, "ends_at_ms": now + 7_200_000,
             "item_id": "item_service_1"},
            {"starts_at_ms": now + 10_800_000, "ends_at_ms": now + 14_400_000}])
        check("publishing_slots_reports_both", published["published"] == 2)
        slot_ids = [slot["slot_id"] for slot in published["slots"]]

        cards = service.slot_cards(pair, merchant_id=shop["merchant_id"])
        check("slot_cards_are_signed_cards", len(cards["cards"]) == 2)
        refuses("a_pair_without_consent_sees_no_slots", "connection_revoked",
                lambda: service.slot_cards(other_pair, merchant_id=shop["merchant_id"]))
        consents.grant(shop["merchant_id"], other_pair)

        booking = service.book(pair, slot_ids[0], merchant_id=shop["merchant_id"])
        check("a_booking_is_approved", booking["state"] == "approved")
        receipt = booking["receipt_signature"]
        receipt_body = service._receipt_body(
            booking["workflow_id"], booking["merchant_id"], pair, "booking",
            "approved", slot_ids[0], booking["detail"],
            booking["created_at_ms"])
        check("the_booking_receipt_verifies",
              signer.verify(receipt_body, receipt) is True)
        check("the_slot_is_now_full",
              service.get_slot(slot_ids[0])["state"] == "full")
        refuses("a_full_slot_is_refused", "slot_full",
                lambda: service.book(other_pair, slot_ids[0],
                                     merchant_id=shop["merchant_id"]))

        moved = service.reschedule(booking["workflow_id"], pair, slot_ids[1])
        check("rescheduling_moves_the_slot",
              moved["detail"]["slot_id"] == slot_ids[1])
        check("rescheduling_releases_the_old_slot",
              service.get_slot(slot_ids[0])["state"] == "open")
        check("rescheduling_reissues_the_receipt",
              moved["receipt_signature"] != receipt)
        cancelled = service.cancel(booking["workflow_id"], pair)
        check("cancelling_a_booking_releases_its_slot",
              cancelled["state"] == "cancelled"
              and service.get_slot(slot_ids[1])["state"] == "open")

        quote = service.create_quote(pair, "item_service_1", note="Need Tuesday",
                                     merchant_id=shop["merchant_id"])
        check("a_quote_starts_pending", quote["state"] == "pending")
        quote_card = service.workflow_card(quote)
        check("the_quote_card_offers_a_decision",
              {entry["action_id"] for entry in quote_card["actions"]}
              == {"approve", "decline"})
        refuses("another_pair_cannot_decide_the_quote", "workflow_not_yours",
                lambda: service.decide(quote["workflow_id"], other_pair, approve=True))
        approved = service.decide(quote["workflow_id"], pair, approve=True)
        check("an_approved_quote_is_recorded", approved["state"] == "approved")
        check("the_quote_hook_fires_once", decisions == [(quote["workflow_id"], True)])
        refuses("a_quote_cannot_be_decided_twice", "workflow_already_decided",
                lambda: service.decide(quote["workflow_id"], pair, approve=False))

        expired = service.create_quote(pair, "item_service_1",
                                       merchant_id=shop["merchant_id"])
        db.execute("UPDATE biz_workflows SET expires_at_ms = ? WHERE workflow_id = ?",
                   (now - 1, expired["workflow_id"]))
        refuses("an_expired_quote_cannot_be_decided", "workflow_expired",
                lambda: service.decide(expired["workflow_id"], pair, approve=True))

        approval = service.request_approval(
            shop["merchant_id"], pair, subject_id="order:order_1",
            detail={"amount_minor": 1000})
        declined = service.decide(approval["workflow_id"], pair, approve=False,
                                  note="too much")
        check("an_approval_can_be_declined", declined["state"] == "rejected")

        db.execute(
            "INSERT INTO biz_orders (order_id, merchant_id, pairwise_connection_id,"
            " cart_id, external_order_id, state, items_json, total_minor, currency,"
            " delivery_address_sealed, consent_id, erp_synced, metadata_json,"
            " created_at_ms, updated_at_ms) VALUES ('order_1', ?, ?, '', '', 'confirmed',"
            " '[]', 100, 'CNY', '', '', 0, '{}', ?, ?)",
            (shop["merchant_id"], pair, now, now))
        submitted = service.submit_file(
            pair, filename="receipt.pdf", digest=hashlib.sha256(b"x").hexdigest(),
            size_bytes=1234, xftp_path="xftp://drop/abc", order_id="order_1")
        check("a_file_submission_records_the_digest",
              submitted["kind"] == "file_submission"
              and submitted["attachments"][0]["digest"] == hashlib.sha256(b"x").hexdigest())
        refuses("an_invalid_digest_is_refused", "invalid_digest",
                lambda: service.submit_file(pair, filename="a.pdf", digest="nope",
                                            size_bytes=1, order_id="order_1"))
        refuses("another_pair_cannot_attach_to_the_order", "order_not_yours",
                lambda: service.submit_file(
                    other_pair, filename="a.pdf",
                    digest=hashlib.sha256(b"y").hexdigest(), size_bytes=1,
                    order_id="order_1"))
        refuses("a_path_in_the_filename_is_refused", "invalid_filename",
                lambda: service.submit_file(
                    pair, filename="../etc/passwd",
                    digest=hashlib.sha256(b"z").hexdigest(), size_bytes=1,
                    order_id="order_1"))
        refuses("a_file_needs_a_target", "invalid_attachment_target",
                lambda: service.submit_file(
                    pair, filename="a.pdf",
                    digest=hashlib.sha256(b"z").hexdigest(), size_bytes=1))

        db.close()
    return checks
