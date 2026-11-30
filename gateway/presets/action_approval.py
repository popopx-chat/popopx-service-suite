# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""High-risk action approval gate — no signed receipt, no execution.

A service account that is about to confirm an order, change a subscription or
call a sensitive external webhook does not execute. It *asks*: the gate emits a
``popopx.agent.task.v1`` approval card (the exact wire the iOS
``PopopxAgentTaskWire`` parses — marker line, canonical sorted-key JSON, kinds
``approval``/``awaiting_approval``, ``retention_mode: zero_retention``) and
mints one HMAC-signed, expiring confirmation receipt bound to that task.

Execution is released exactly once, and only by a valid receipt:

1. ``ActionApprovalGate.request(...)`` stores one **in-memory** pending record
   (task id, action, service id, a random nonce, expiry, and at most an opaque
   payload the caller wants to run later). Nothing is written to SQLite except
   the once-created signing key in ``settings``.
2. ``confirm(receipt, execute=…)`` verifies prefix, signature, kind, task id,
   nonce and expiry, **pops the record before running the callback** (so a
   replayed receipt can never execute twice, and an exception cannot resurrect
   it), and wipes the stored payload in ``finally``.
3. ``deny``/``cancel`` pop and wipe without executing. ``sweep`` expires stale
   requests. A process restart loses every pending record: the gate fails
   closed, which is the only honest outcome for an unconfirmed approval.

The receipt is signed by this gateway, not by the phone. That is deliberate:
the iOS receipt envelope is Ed25519-signed with a key carried *inside* the
receipt, so a server holding no key registry cannot authenticate the device.
What the gateway can authenticate is the handle it issued — the control that
matters here is that nothing executes without it, and that it works once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from app.crypto_service import b64_decode_lenient, b64_url
from security.scoped_acl import validate_service_id

PRESET_ID = "action_approval"
TITLE = "高风险操作人工确认门"
DESCRIPTION = (
    "执行前推送 popopx.agent.task.v1 确认卡片；只有携带有效 HMAC 签名回执才放行一次；"
    "待确认状态只存内存，确认/拒绝/过期即清零，全程 zero_retention。"
)

#: The exact marker and schema the iOS reader parses
#: (`PopopxAgentTaskWire.marker`, `.schemaIdentifier`).
TASK_MARKER = "::POPOPX_AGENT::"
TASK_VERSION = "v1"
TASK_SCHEMA = "popopx.agent.task.v1"

#: The gateway's HMAC confirmation-receipt vocabulary.
RECEIPT_PREFIX = "pxaa1."
KEY_SETTING = "preset.action_approval.key_b64"

TASK_TTL_MS = 5 * 60 * 1000
MAX_PENDING = 128
MAX_PERMISSIONS = 12
MAX_TITLE_CHARS = 200
MAX_DETAIL_CHARS = 500
MAX_AGENT_CHARS = 64
MAX_PERMISSION_CHARS = 120

#: What the gate is willing to guard; anything else is a wiring mistake, not a
#: new kind of approval invented at call time.
HIGH_RISK_ACTIONS: Tuple[str, ...] = ("order.confirm", "subscription.change", "callback.sensitive")

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

__all__ = [
    "ActionApprovalGate",
    "ApprovalError",
    "HIGH_RISK_ACTIONS",
    "PRESET_ID",
    "RECEIPT_PREFIX",
    "TASK_MARKER",
    "TASK_SCHEMA",
    "build_approval_task",
    "canonical_task_json",
    "self_test",
    "task_text",
]


class ApprovalError(Exception):
    """A refusal with a stable machine code."""

    def __init__(self, code: str) -> None:
        super().__init__(str(code))
        self.code = str(code)


def _now(now_ms_value: Optional[int] = None) -> int:
    return int(now_ms_value) if now_ms_value is not None else int(time.time() * 1000)


def _iso_utc(ms_value: int) -> str:
    import datetime

    return datetime.datetime.fromtimestamp(int(ms_value) / 1000.0, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _approval_key(db: Any) -> bytes:
    """The HMAC key, stored once in ``settings`` (server-side signing material)."""

    stored = db.get_setting(KEY_SETTING)
    if isinstance(stored, str) and stored:
        return b64_decode_lenient(stored)
    fresh = secrets.token_bytes(32)
    db.execute(
        "INSERT OR IGNORE INTO settings (key, value_json, updated_at_ms) VALUES (?, ?, ?)",
        (KEY_SETTING, json.dumps(b64_url(fresh)), _now()),
    )
    stored = db.get_setting(KEY_SETTING)
    if not isinstance(stored, str) or not stored:
        raise RuntimeError("the action-approval key could not be persisted")
    return b64_decode_lenient(stored)


def _service(service_id: Any) -> str:
    try:
        return validate_service_id(service_id)
    except ValueError:
        raise ApprovalError("service_id_invalid") from None


def canonical_task_json(task: Mapping[str, Any]) -> str:
    """Foundation's `.sortedKeys` / no-whitespace form the iOS reader expects."""

    return json.dumps(dict(task), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def task_text(task: Mapping[str, Any]) -> str:
    return TASK_MARKER + TASK_VERSION + "::" + canonical_task_json(task)


def build_approval_task(
    *,
    task_id: str,
    title: str,
    detail: str,
    action: str,
    service_id: str,
    permissions: Sequence[str] = (),
    agent: str = "popopx-gateway",
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """One ``popopx.agent.task.v1`` approval body, validated to the reader's limits."""

    if not _TASK_ID_RE.match(str(task_id or "")):
        raise ApprovalError("task_id_invalid")
    title_text = " ".join(str(title or "").split())
    if not title_text or len(title_text) > MAX_TITLE_CHARS:
        raise ApprovalError("title_invalid")
    detail_text = str(detail or "").strip()
    if not detail_text or len(detail_text) > MAX_DETAIL_CHARS:
        raise ApprovalError("detail_invalid")
    agent_text = str(agent or "").strip()
    if not agent_text or len(agent_text) > MAX_AGENT_CHARS:
        raise ApprovalError("agent_invalid")
    if action not in HIGH_RISK_ACTIONS:
        raise ApprovalError("action_unknown")
    _service(service_id)
    items = ["action:" + action, "service:" + service_id] + [str(p) for p in permissions]
    if len(items) > MAX_PERMISSIONS:
        raise ApprovalError("permissions_invalid")
    for item in items:
        if not item or len(item) > MAX_PERMISSION_CHARS:
            raise ApprovalError("permissions_invalid")
    return {
        "agent": agent_text,
        "detail": detail_text,
        "kind": "approval",
        "permissions": items,
        "retention": "zero",
        "retention_mode": "zero_retention",
        "schema": TASK_SCHEMA,
        "status": "awaiting_approval",
        "task": str(task_id),
        "title": title_text,
        "updated": _iso_utc(_now(now_ms_value)),
    }


@dataclass
class _Pending:
    task_id: str
    action: str
    service_id: str
    nonce: str
    expires_at_ms: int
    payload: str


def _sign(db: Any, body: Mapping[str, Any]) -> str:
    raw = json.dumps(dict(body), sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(_approval_key(db), raw, hashlib.sha256).digest()
    return RECEIPT_PREFIX + b64_url(raw) + "." + b64_url(signature)


def _verify(db: Any, receipt: Any, *, now_ms_value: Optional[int]) -> Dict[str, Any]:
    text = str(receipt or "").strip()
    if not text.startswith(RECEIPT_PREFIX):
        raise ApprovalError("receipt_malformed")
    body_part, separator, signature_part = text[len(RECEIPT_PREFIX):].partition(".")
    if not separator or not body_part or not signature_part:
        raise ApprovalError("receipt_malformed")
    try:
        body = b64_decode_lenient(body_part)
        signature = b64_decode_lenient(signature_part)
    except Exception:  # noqa: BLE001 — any decode failure is one code
        raise ApprovalError("receipt_malformed") from None
    if not hmac.compare_digest(signature, hmac.new(_approval_key(db), body, hashlib.sha256).digest()):
        raise ApprovalError("receipt_bad_signature")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ApprovalError("receipt_malformed") from None
    if not isinstance(payload, dict) or int(payload.get("v") or 0) != 1:
        raise ApprovalError("receipt_malformed")
    if str(payload.get("k") or "") != "c":
        raise ApprovalError("receipt_wrong_kind")
    if not _TASK_ID_RE.match(str(payload.get("task") or "")):
        raise ApprovalError("receipt_malformed")
    if int(payload.get("exp") or 0) <= _now(now_ms_value):
        raise ApprovalError("receipt_expired")
    return payload


class ActionApprovalGate:
    """Pending approvals for one gateway process. Fails closed on restart."""

    def __init__(
        self,
        db: Any,
        *,
        capacity: int = MAX_PENDING,
        ttl_ms: int = TASK_TTL_MS,
    ) -> None:
        self.db = db
        self.capacity = max(1, int(capacity))
        self.ttl_ms = max(1_000, int(ttl_ms))
        self._pending: Dict[str, _Pending] = {}

    # ── the request side ────────────────────────────────────────────────────
    def request(
        self,
        *,
        action: str,
        service_id: str,
        title: str,
        detail: str = "",
        permissions: Sequence[str] = (),
        payload: str = "",
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Build the approval card and mint its one confirmation receipt."""

        if action not in HIGH_RISK_ACTIONS:
            raise ApprovalError("action_unknown")
        service = _service(service_id)
        moment = _now(now_ms_value)
        self.sweep(now_ms_value=moment)
        if len(self._pending) >= self.capacity:
            raise ApprovalError("capacity_full")
        task_id = "task-" + secrets.token_hex(8)
        nonce = secrets.token_hex(16)
        expires = moment + self.ttl_ms
        task = build_approval_task(
            task_id=task_id,
            title=title,
            detail=detail or "该操作属于高风险动作，需要你的确认后才能执行一次。",
            action=action,
            service_id=service,
            permissions=permissions,
            now_ms_value=moment,
        )
        receipt = _sign(
            self.db,
            {
                "v": 1,
                "k": "c",
                "task": task_id,
                "sid": service,
                "act": action,
                "n": nonce,
                "exp": expires,
            },
        )
        self._pending[task_id] = _Pending(
            task_id=task_id,
            action=action,
            service_id=service,
            nonce=nonce,
            expires_at_ms=expires,
            payload=str(payload or ""),
        )
        return {
            "ok": True,
            "task_id": task_id,
            "action": action,
            "service_id": service,
            "task": task,
            "task_text": task_text(task),
            "receipt": receipt,
            "expires_at_ms": expires,
            "pending": len(self._pending),
        }

    # ── the confirmation side ───────────────────────────────────────────────
    def _take(self, receipt: Any, *, now_ms_value: Optional[int], expect_task_id: Optional[str] = None) -> Tuple[_Pending, Dict[str, Any]]:
        claims = _verify(self.db, receipt, now_ms_value=now_ms_value)
        task_id = str(claims.get("task") or "")
        if expect_task_id is not None and not hmac.compare_digest(task_id, str(expect_task_id)):
            # A receipt is bound to the task it was minted for. A caller that
            # knows which task it is asking about (an order, a subscription)
            # passes it here so a valid receipt for one record cannot release
            # another — refused before anything is popped or executed.
            raise ApprovalError("receipt_mismatch")
        pending = self._pending.get(task_id)
        if pending is None:
            # Either already used, cancelled, expired by sweep, or lost with a
            # restart — one code, because all of them mean "not pending".
            raise ApprovalError("receipt_not_pending")
        if not hmac.compare_digest(str(claims.get("n") or ""), pending.nonce):
            raise ApprovalError("receipt_mismatch")
        if str(claims.get("sid") or "") != pending.service_id or str(claims.get("act") or "") != pending.action:
            raise ApprovalError("receipt_mismatch")
        self._pending.pop(task_id, None)
        return pending, claims

    @staticmethod
    def _wipe(record: _Pending) -> None:
        record.payload = ""
        record.nonce = ""

    def confirm(
        self,
        receipt: Any,
        *,
        execute: Callable[[], Any],
        now_ms_value: Optional[int] = None,
        expect_task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Release the action exactly once, then wipe its temporary state."""

        pending, _claims = self._take(receipt, now_ms_value=now_ms_value, expect_task_id=expect_task_id)
        try:
            result = execute()
        finally:
            self._wipe(pending)
        return {
            "ok": True,
            "executed": True,
            "decision": "approve",
            "task_id": pending.task_id,
            "action": pending.action,
            "service_id": pending.service_id,
            "result": result,
            "pending": len(self._pending),
        }

    def deny(self, receipt: Any, *, now_ms_value: Optional[int] = None, expect_task_id: Optional[str] = None) -> Dict[str, Any]:
        pending, _claims = self._take(receipt, now_ms_value=now_ms_value, expect_task_id=expect_task_id)
        try:
            pass
        finally:
            self._wipe(pending)
        return {
            "ok": True,
            "executed": False,
            "decision": "deny",
            "task_id": pending.task_id,
            "action": pending.action,
            "service_id": pending.service_id,
            "pending": len(self._pending),
        }

    def cancel(self, task_id: Any) -> bool:
        record = self._pending.pop(str(task_id or ""), None)
        if record is None:
            return False
        self._wipe(record)
        return True

    def sweep(self, *, now_ms_value: Optional[int] = None) -> int:
        moment = _now(now_ms_value)
        expired = [key for key, record in self._pending.items() if record.expires_at_ms <= moment]
        for key in expired:
            self._wipe(self._pending.pop(key))
        return len(expired)

    def pending_count(self) -> int:
        return len(self._pending)

    def pending_bytes(self) -> int:
        """How much temporary payload the gate is still holding (zero-retention gauge)."""

        return sum(len(record.payload) for record in self._pending.values())


# ──────────────────────────────── self-test ────────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(code: str, func: Callable[[], Any]) -> None:
        try:
            func()
        except ApprovalError as exc:
            check("refuses_%s" % code, exc.code == code)
            return
        raise AssertionError("expected %r, nothing was raised" % code)

    now = 1_700_000_000_000
    task = build_approval_task(
        task_id="task-7f3a",
        title="确认订单 #1001",
        detail="向商家确认一笔演示订单；确认后只执行一次。",
        action="order.confirm",
        service_id="svc_a",
        permissions=["merchant:demo"],
        now_ms_value=now,
    )
    check("the_task_schema_is_the_ios_contract", task["schema"] == "popopx.agent.task.v1")
    check("the_task_is_an_awaiting_approval_card",
          task["kind"] == "approval" and task["status"] == "awaiting_approval")
    check("the_task_promises_zero_retention",
          task["retention_mode"] == "zero_retention" and task["retention"] == "zero")
    check("the_task_lists_what_is_being_approved",
          task["permissions"] == ["action:order.confirm", "service:svc_a", "merchant:demo"])
    check("the_task_timestamp_is_iso_utc", re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", task["updated"]) is not None)
    check("the_task_id_grammar_matches_the_reader", _TASK_ID_RE.match(task["task"]) is not None)
    canonical = canonical_task_json(task)
    check("the_canonical_json_sorts_its_keys",
          canonical == '{"agent":"popopx-gateway","detail":"向商家确认一笔演示订单；确认后只执行一次。",'
                       '"kind":"approval","permissions":["action:order.confirm","service:svc_a","merchant:demo"],'
                       '"retention":"zero","retention_mode":"zero_retention","schema":"popopx.agent.task.v1",'
                       '"status":"awaiting_approval","task":"task-7f3a","title":"确认订单 #1001",'
                       '"updated":"%s"}' % task["updated"])
    wire = task_text(task)
    check("the_wire_text_is_one_marker_line",
          wire.startswith(TASK_MARKER + TASK_VERSION + "::")
          and "\n" not in wire
          and json.loads(wire[len(TASK_MARKER) + len(TASK_VERSION) + 2:])["task"] == "task-7f3a")
    refuses("task_id_invalid", lambda: build_approval_task(
        task_id="bad id!", title="t", detail="d", action="order.confirm", service_id="svc_a", now_ms_value=now))
    refuses("action_unknown", lambda: build_approval_task(
        task_id="task-1", title="t", detail="d", action="refund.all", service_id="svc_a", now_ms_value=now))
    refuses("title_invalid", lambda: build_approval_task(
        task_id="task-1", title="x" * 201, detail="d", action="order.confirm", service_id="svc_a", now_ms_value=now))
    refuses("permissions_invalid", lambda: build_approval_task(
        task_id="task-1", title="t", detail="d", action="order.confirm", service_id="svc_a",
        permissions=["p%d" % index for index in range(11)], now_ms_value=now))
    refuses("service_id_invalid", lambda: build_approval_task(
        task_id="task-1", title="t", detail="d", action="order.confirm", service_id="alice@example.com", now_ms_value=now))

    sentinel = "approval-SENTINEL-9a3c17"
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "approval.db")
        try:
            gate = ActionApprovalGate(db, ttl_ms=60_000)
            opened = gate.request(
                action="order.confirm", service_id="svc_a",
                title="确认订单 #1001", detail="向商家确认一笔演示订单。",
                payload=sentinel, now_ms_value=now,
            )
            receipt = str(opened["receipt"])
            check("a_request_mints_a_confirmation_receipt", receipt.startswith(RECEIPT_PREFIX))
            check("a_request_holds_exactly_one_pending_record",
                  gate.pending_count() == 1 and gate.pending_bytes() == len(sentinel))
            check("the_request_writes_no_card_and_no_outbox_row",
                  (db.query_one("SELECT COUNT(*) AS n FROM cards") or {"n": 0})["n"] == 0
                  and (db.query_one("SELECT COUNT(*) AS n FROM outbox") or {"n": 0})["n"] == 0)

            executed: List[str] = []

            def execute() -> str:
                executed.append("ran")
                return "merchant-ack"

            refuses("receipt_malformed", lambda: gate.confirm("not-a-receipt", execute=execute, now_ms_value=now))
            refuses("receipt_malformed",
                    lambda: gate.confirm(RECEIPT_PREFIX + "only-one-part", execute=execute, now_ms_value=now))
            forged = receipt[:-6] + "AAAAAA"
            refuses("receipt_bad_signature", lambda: gate.confirm(forged, execute=execute, now_ms_value=now))
            wrong_kind = _sign(db, {"v": 1, "k": "x", "task": opened["task_id"], "exp": now + 60_000})
            refuses("receipt_wrong_kind", lambda: gate.confirm(wrong_kind, execute=execute, now_ms_value=now))
            check("no_invalid_receipt_executed_anything", executed == [] and gate.pending_count() == 1)

            # A receipt signed over the right task id but the wrong nonce is the
            # one a replay or a confused caller would present; the nonce, not
            # just the signature, is what binds it to this request.
            mismatched = _sign(db, {
                "v": 1, "k": "c", "task": opened["task_id"], "sid": "svc_a",
                "act": "order.confirm", "n": "00" * 16, "exp": now + 60_000,
            })
            refuses("receipt_mismatch", lambda: gate.confirm(mismatched, execute=execute, now_ms_value=now))
            refuses("receipt_expired",
                    lambda: gate.confirm(receipt, execute=execute, now_ms_value=now + 60_001))
            check("an_expired_receipt_executes_nothing", executed == [])
            check("the_sweep_drops_the_expired_request",
                  gate.sweep(now_ms_value=now + 60_001) == 1 and gate.pending_count() == 0)

            # ── the happy path: exactly once ────────────────────────────────
            reopened = gate.request(
                action="subscription.change", service_id="svc_a",
                title="变更订阅套餐", detail="把演示订阅从基础版换到专业版。",
                payload=sentinel, now_ms_value=now,
            )
            other = gate.request(
                action="order.confirm", service_id="svc_a",
                title="另一张订单", detail="用于绑定校验，不应被执行。",
                payload="other", now_ms_value=now,
            )
            refuses("receipt_mismatch", lambda: gate.confirm(
                str(reopened["receipt"]), execute=execute, now_ms_value=now,
                expect_task_id=str(other["task_id"]),
            ))
            check("a_mismatched_expectation_pops_nothing",
                  executed == [] and gate.pending_count() == 2)
            gate.cancel(str(other["task_id"]))
            done = gate.confirm(
                str(reopened["receipt"]), execute=execute, now_ms_value=now,
                expect_task_id=str(reopened["task_id"]),
            )
            check("a_valid_receipt_releases_the_action_once",
                  done["executed"] is True and done["result"] == "merchant-ack" and executed == ["ran"])
            check("the_only_recorded_execution_is_the_confirmed_one", executed == ["ran"])
            check("the_temporary_payload_is_wiped_after_execution",
                  done["pending"] == 0 and gate.pending_count() == 0 and gate.pending_bytes() == 0)
            refuses("receipt_not_pending",
                    lambda: gate.confirm(str(reopened["receipt"]), execute=execute, now_ms_value=now))
            check("a_replayed_receipt_cannot_execute_twice", executed == ["ran"])
            restarted = ActionApprovalGate(db, ttl_ms=60_000)
            refuses("receipt_not_pending",
                    lambda: restarted.confirm(str(reopened["receipt"]), execute=execute, now_ms_value=now))
            check("a_restarted_gate_fails_closed", executed == ["ran"])

            # ── deny and cancel ─────────────────────────────────────────────
            asked = gate.request(
                action="callback.sensitive", service_id="svc_a",
                title="向外部 Webhook 发送数据", detail="这将触发一次对商户的敏感外发回调。",
                payload=sentinel, now_ms_value=now,
            )
            denied = gate.deny(str(asked["receipt"]), now_ms_value=now)
            check("a_deny_verifies_the_receipt_and_executes_nothing",
                  denied["executed"] is False and denied["decision"] == "deny" and executed == ["ran"]
                  and gate.pending_count() == 0 and gate.pending_bytes() == 0)
            refuses("receipt_not_pending", lambda: gate.deny(str(asked["receipt"]), now_ms_value=now))

            cancelled = gate.request(
                action="order.confirm", service_id="svc_a",
                title="再确认一笔订单", detail="演示取消路径。",
                payload=sentinel, now_ms_value=now,
            )
            check("a_cancel_wipes_the_request",
                  gate.cancel(cancelled["task_id"]) is True
                  and gate.cancel(cancelled["task_id"]) is False
                  and gate.pending_count() == 0 and gate.pending_bytes() == 0)
            refuses("receipt_not_pending",
                    lambda: gate.confirm(str(cancelled["receipt"]), execute=execute, now_ms_value=now))

            # ── capacity is bounded, not unbounded ─────────────────────────
            small = ActionApprovalGate(db, capacity=2)
            first = small.request(action="order.confirm", service_id="svc_a", title="一", detail="d", now_ms_value=now)
            small.request(action="order.confirm", service_id="svc_a", title="二", detail="d", now_ms_value=now)
            refuses("capacity_full", lambda: small.request(
                action="order.confirm", service_id="svc_a", title="三", detail="d", now_ms_value=now))
            check("the_capacity_bound_is_enforced", small.pending_count() == 2 and bool(first["task_id"]))

            # ── the database keeps no temporary state ───────────────────────
            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            files = sorted(Path(tmp).glob("approval.db*"))
            raw = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_pending_payload_is_absent_from_every_database_file", sentinel.encode() not in raw)
            check("the_only_persisted_setting_is_the_hmac_key",
                  db.scalar("SELECT COUNT(*) FROM settings WHERE key = ?", (KEY_SETTING,)) == 1
                  and db.scalar("SELECT COUNT(*) FROM settings") == 1)
            db.execute(
                "INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('control', '\"control-9a3c17\"', 1)"
            )
            db.connection().execute("PRAGMA wal_checkpoint(FULL)")
            raw_control = b"".join(path.read_bytes() for path in files if path.is_file())
            check("the_database_byte_scan_finds_a_written_control_string", b"control-9a3c17" in raw_control)
            check("the_receipt_key_survives_between_gates", _approval_key(db) == _approval_key(db))
        finally:
            db.close()

    return checks
