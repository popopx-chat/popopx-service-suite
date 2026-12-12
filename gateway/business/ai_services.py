# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""AI business services: merchant knowledge, support routing, gated tasks.

Support answers are grounded in the merchant's own knowledge-base documents.
The reply names the document it used, so a customer can tell a grounded answer
from the fallback. Routing follows the merchant's mode:

* ``bot_first`` — answer; escalate only when nothing matched.
* ``hybrid``    — answer *and* propose a human task on a miss.
* ``human_only`` — never auto-answer; every message becomes a task proposal.

A task is human-gated by construction: it exists in ``proposed`` until an
operator approves it. Only then is it dispatched to an adapter
(``bot_studio`` or ``mac_node``), and completion records the adapter's result.
An AI turn can therefore never reach an adapter without a human decision.
"""

import hashlib
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.cards import action, build_card, verify_card
from business.consents import ConsentService
from business.errors import BusinessError
from business.merchants import MerchantService
from business.privacy import validate_pairwise_id
from business.signing import BusinessSigner
from suite.errors import SuiteError

__all__ = ["AiService", "TASK_STATES", "self_test"]

TASK_STATES = ("proposed", "approved", "dispatched", "completed", "failed", "cancelled")
_ADAPTERS = ("bot_studio", "mac_node", "chat")
_WORD = re.compile(r"[a-z0-9]{3,}")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _task_dict(row: Any) -> Dict[str, Any]:
    return {
        "task_id": row["task_id"],
        "merchant_id": row["merchant_id"],
        "pairwise_connection_id": row["pairwise_connection_id"],
        "adapter_id": row["adapter_id"],
        "kind": row["kind"],
        "prompt": row["prompt"],
        "state": row["state"],
        "progress": json.loads(row["progress_json"] or "{}"),
        "result": json.loads(row["result_json"] or "{}"),
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
    }


class AiService:
    def __init__(self, db: Database, *, signer: BusinessSigner,
                 merchants: MerchantService, consents: ConsentService,
                 adapters: Any = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.signer = signer
        self.merchants = merchants
        self.consents = consents
        self.adapters = adapters
        self.clock = clock

    # ── knowledge base ──────────────────────────────────────────────────────

    def add_kb(self, merchant_id: str, *, title: str, body: str) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        title = str(title or "").strip()
        body = str(body or "").strip()
        if not title or len(title) > 120:
            raise BusinessError(400, "invalid_kb_title", "title must be 1-120 characters")
        if not body or len(body) > 4000:
            raise BusinessError(400, "invalid_kb_body", "body must be 1-4000 characters")
        doc_id = "kb_%s" % secrets.token_hex(10)
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_kb_docs (doc_id, merchant_id, title, body, digest,"
                " created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                (doc_id, merchant["merchant_id"], title, body, digest, self.clock()),
            )
        return self.get_kb(doc_id)

    def get_kb(self, doc_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM biz_kb_docs WHERE doc_id = ?", (doc_id,))
        if row is None:
            raise BusinessError(404, "kb_not_found", "no knowledge document %r" % doc_id)
        return {"doc_id": row["doc_id"], "merchant_id": row["merchant_id"],
                "title": row["title"], "body": row["body"], "digest": row["digest"],
                "created_at_ms": int(row["created_at_ms"])}

    def list_kb(self, merchant_id: str, limit: int = 200) -> List[Dict[str, Any]]:
        merchant = self.merchants.get(merchant_id)
        rows = self.db.query(
            "SELECT * FROM biz_kb_docs WHERE merchant_id = ?"
            " ORDER BY created_at_ms DESC, doc_id LIMIT ?",
            (merchant["merchant_id"], max(1, min(int(limit), 500))),
        )
        return [{"doc_id": row["doc_id"], "merchant_id": row["merchant_id"],
                 "title": row["title"], "body": row["body"], "digest": row["digest"],
                 "created_at_ms": int(row["created_at_ms"])} for row in rows]

    def _answer(self, merchant_id: str, message: str) -> Optional[Dict[str, Any]]:
        words = set(_WORD.findall(str(message).lower()))
        best = None
        best_score = 0
        for doc in self.list_kb(merchant_id):
            haystack = (doc["title"] + " " + doc["body"]).lower()
            score = sum(1 for word in words if word in haystack)
            if score > best_score:
                best = doc
                best_score = score
        return best

    # ── support routing ─────────────────────────────────────────────────────

    def support(self, pairwise_connection_id: str, message: str, *,
                merchant_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        text = str(message or "").strip()
        if not text or len(text) > 2000:
            raise BusinessError(400, "invalid_message", "message must be 1-2000 characters")
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "profile:read")
        mode = merchant["routing_mode"]
        doc = None if mode == "human_only" else self._answer(merchant["merchant_id"], text)
        task = None
        if doc is not None:
            answer = doc["body"]
            route = "hybrid" if mode == "hybrid" else "bot"
            if mode == "hybrid":
                task = self.create_task(pairwise, text,
                                        merchant_id=merchant["merchant_id"],
                                        kind="support_reply")
        elif mode == "human_only":
            answer = "A team member will reply in this chat shortly."
            route = "human"
            task = self.create_task(pairwise, text,
                                    merchant_id=merchant["merchant_id"],
                                    kind="human_handoff")
        else:
            answer = merchant["welcome_message"] or \
                "I could not answer that from the shop's notes; a human will follow up."
            route = mode
            task = self.create_task(pairwise, text,
                                    merchant_id=merchant["merchant_id"],
                                    kind="support_reply")
        return {
            "merchant": merchant,
            "answer": answer,
            "route": route,
            "grounded_in": None if doc is None else {
                "doc_id": doc["doc_id"], "title": doc["title"]},
            "task": task,
            "card": None if task is None else self.task_card(merchant, task),
        }

    # ── human-gated tasks ───────────────────────────────────────────────────

    def create_task(self, pairwise_connection_id: str, prompt: str, *,
                    merchant_id: Optional[str] = None,
                    kind: str = "support_reply",
                    adapter_id: str = "bot_studio") -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        self.consents.require(merchant["merchant_id"], pairwise, "workflow:write")
        if kind not in ("support_reply", "human_handoff", "automation"):
            raise BusinessError(400, "invalid_task_kind", "unknown task kind %r" % kind)
        if adapter_id not in _ADAPTERS:
            raise BusinessError(400, "invalid_adapter", "adapter must be one of %s"
                                % ", ".join(_ADAPTERS))
        text = str(prompt or "").strip()
        if not text or len(text) > 2000:
            raise BusinessError(400, "invalid_prompt", "prompt must be 1-2000 characters")
        task_id = "task_%s" % secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_ai_tasks (task_id, merchant_id,"
                " pairwise_connection_id, adapter_id, kind, prompt, state,"
                " approval_token_hash, progress_json, result_json, created_at_ms,"
                " updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, 'proposed', '', '{}', '{}',"
                " ?, ?)",
                (task_id, merchant["merchant_id"], pairwise, adapter_id, kind, text,
                 ts, ts),
            )
            self._audit(conn, merchant["merchant_id"], "ai_task", task_id,
                        "proposed", {"kind": kind, "adapter_id": adapter_id})
        return self.get_task(task_id)

    def approve_task(self, task_id: str) -> Dict[str, Any]:
        task = self.get_task(task_id)
        if task["state"] != "proposed":
            raise BusinessError(409, "task_not_proposed",
                                "task %r is %s" % (task_id, task["state"]))
        if self.adapters is not None:
            try:
                adapter = self.adapters.get(task["adapter_id"])
            except SuiteError:
                raise BusinessError(409, "adapter_unknown",
                                    "adapter %r is not configured"
                                    % task["adapter_id"]) from None
            if adapter["status"] != "enabled":
                raise BusinessError(409, "adapter_not_enabled",
                                    "adapter %r is %s"
                                    % (task["adapter_id"], adapter["status"]))
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_ai_tasks SET state = 'approved', updated_at_ms = ?"
                " WHERE task_id = ? AND state = 'proposed'", (ts, task_id))
            conn.execute(
                "UPDATE biz_ai_tasks SET state = 'dispatched', progress_json = ?,"
                " updated_at_ms = ? WHERE task_id = ?",
                (_json({"dispatched_at_ms": ts, "adapter_id": task["adapter_id"]}),
                 ts, task_id))
            self._audit(conn, task["merchant_id"], "ai_task", task_id, "dispatched",
                        {"adapter_id": task["adapter_id"]})
        return self.get_task(task_id)

    def complete_task(self, task_id: str, *, ok: bool,
                      result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        task = self.get_task(task_id)
        if task["state"] != "dispatched":
            raise BusinessError(409, "task_not_dispatched",
                                "task %r is %s" % (task_id, task["state"]))
        ts = self.clock()
        state = "completed" if ok else "failed"
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_ai_tasks SET state = ?, result_json = ?, progress_json = ?,"
                " updated_at_ms = ? WHERE task_id = ?",
                (state, _json(result or {}),
                 _json({"finished_at_ms": ts, "ok": bool(ok)}), ts, task_id))
            self._audit(conn, task["merchant_id"], "ai_task", task_id, state, {})
        if self.adapters is not None:
            try:
                self.adapters.record_result(task["adapter_id"], bool(ok),
                                            "" if ok else "task failed")
            except SuiteError:
                pass
        return self.get_task(task_id)

    def cancel_task(self, task_id: str) -> Dict[str, Any]:
        task = self.get_task(task_id)
        if task["state"] not in ("proposed", "approved", "dispatched"):
            raise BusinessError(409, "task_not_cancellable",
                                "task %r is %s" % (task_id, task["state"]))
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_ai_tasks SET state = 'cancelled', updated_at_ms = ?"
                " WHERE task_id = ?", (self.clock(), task_id))
            self._audit(conn, task["merchant_id"], "ai_task", task_id, "cancelled", {})
        return self.get_task(task_id)

    def get_task(self, task_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM biz_ai_tasks WHERE task_id = ?", (task_id,))
        if row is None:
            raise BusinessError(404, "task_not_found", "no task %r" % task_id)
        return _task_dict(row)

    def task_for_pairwise(self, task_id: str, pairwise_connection_id: str) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        task = self.get_task(task_id)
        if task["pairwise_connection_id"] != pairwise:
            raise BusinessError(403, "task_not_yours",
                                "task %r does not belong to this connection" % task_id)
        return task

    def tasks_for_pairwise(self, pairwise_connection_id: str, *,
                           limit: int = 100) -> List[Dict[str, Any]]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        rows = self.db.query(
            "SELECT t.* FROM biz_ai_tasks t JOIN biz_customer_consents c"
            " ON c.merchant_id = t.merchant_id"
            " AND c.pairwise_connection_id = t.pairwise_connection_id"
            " WHERE t.pairwise_connection_id = ? AND c.status = 'active'"
            " ORDER BY t.created_at_ms DESC, t.task_id LIMIT ?",
            (pairwise, max(1, min(int(limit), 500))),
        )
        return [_task_dict(row) for row in rows]

    def list_tasks(self, *, merchant_id: Optional[str] = None,
                   state: Optional[str] = None,
                   limit: int = 100) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if merchant_id:
            clauses.append("merchant_id = ?")
            params.append(merchant_id)
        if state:
            if state not in TASK_STATES:
                raise BusinessError(400, "invalid_task_state", "unknown state %r" % state)
            clauses.append("state = ?")
            params.append(state)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_ai_tasks%s ORDER BY created_at_ms DESC, task_id LIMIT ?"
            % where, tuple(params))
        return [_task_dict(row) for row in rows]

    def task_card(self, merchant: Dict[str, Any], task: Dict[str, Any]) -> Dict[str, Any]:
        return build_card(
            "ai_task_progress", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields={
                "task_id": task["task_id"],
                "kind": task["kind"],
                "state": task["state"],
                "adapter_id": task["adapter_id"],
                "prompt": task["prompt"][:200],
                "progress": task["progress"],
                "result": task["result"],
            },
            actions=[action("task_progress", "Check progress",
                            "/api/v1/business/ai/task")],
        )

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
        db = Database(Path(tmp) / "ai.db")
        signer = BusinessSigner("77" * 32)
        consents = ConsentService(db)
        merchants = MerchantService(db, signer=signer, consents=consents)
        service = AiService(db, signer=signer, merchants=merchants, consents=consents)

        shop = merchants.create(display_name="Bot Shop", industry="saas",
                                routing_mode="bot_first", apply_template=False)
        human = merchants.create(display_name="Human Shop", industry="service",
                                  routing_mode="human_only", apply_template=False)
        pair = "pw_" + "a" * 46
        other_pair = "pw_" + "b" * 46
        consents.grant(shop["merchant_id"], pair)
        consents.grant(human["merchant_id"], pair)

        doc = service.add_kb(shop["merchant_id"], title="Refund policy",
                             body="Refunds are processed within five business days.")
        check("the_kb_digest_is_sha256", len(doc["digest"]) == 64)
        check("the_kb_round_trips", service.get_kb(doc["doc_id"])["body"] == doc["body"])

        answer = service.support(pair, "How do refunds work?",
                                 merchant_id=shop["merchant_id"])
        check("a_grounded_answer_uses_the_document",
              "five business days" in answer["answer"])
        check("a_grounded_answer_names_its_document",
              answer["grounded_in"]["doc_id"] == doc["doc_id"])
        check("bot_first_does_not_create_a_task", answer["task"] is None)

        miss = service.support(pair, "Do you deliver to the moon?",
                               merchant_id=shop["merchant_id"])
        check("a_miss_proposes_a_human_task", miss["task"]["state"] == "proposed")
        check("the_task_card_verifies",
              verify_card(miss["card"], signer.public_key) is True)

        human_answer = service.support(pair, "hello", merchant_id=human["merchant_id"])
        check("human_only_routes_to_a_person", human_answer["route"] == "human"
              and human_answer["task"]["kind"] == "human_handoff")
        check("human_only_never_answers_from_the_kb",
              human_answer["grounded_in"] is None)

        task = miss["task"]
        refuses("an_unapproved_task_cannot_be_completed", "task_not_dispatched",
                lambda: service.complete_task(task["task_id"], ok=True))
        approved = service.approve_task(task["task_id"])
        check("approval_dispatches_the_task", approved["state"] == "dispatched")
        completed = service.complete_task(task["task_id"], ok=True,
                                          result={"reply": "done"})
        check("a_completed_task_records_its_result",
              completed["state"] == "completed"
              and completed["result"]["reply"] == "done")
        refuses("a_task_cannot_be_dispatched_twice", "task_not_proposed",
                lambda: service.approve_task(task["task_id"]))
        refuses("another_pair_cannot_read_the_task", "task_not_yours",
                lambda: service.task_for_pairwise(task["task_id"], other_pair))
        refuses("an_empty_prompt_is_refused", "invalid_prompt",
                lambda: service.create_task(pair, " ",
                                            merchant_id=shop["merchant_id"]))
        refuses("an_unknown_adapter_is_refused", "invalid_adapter",
                lambda: service.create_task(pair, "run",
                                            merchant_id=shop["merchant_id"],
                                            adapter_id="quantum"))
        refuses("a_pair_without_consent_gets_no_support", "connection_revoked",
                lambda: service.support(other_pair, "hi",
                                        merchant_id=shop["merchant_id"]))

        tasks = service.list_tasks(merchant_id=shop["merchant_id"])
        check("list_tasks_scopes_to_the_merchant", len(tasks) == 1)
        check("the_task_state_is_recorded", tasks[0]["state"] == "completed")
        db.close()
    return checks
