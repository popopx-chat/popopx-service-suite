# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The high-risk action gate: nothing executes without a signed, pending receipt.

The threat this suite pins down is a service asking the gateway to release a
business action (confirm an order, change a subscription, fire a sensitive
callback) with a forged or replayed confirmation. Every refusal here is asserted
by its stable code *and* by the execution counter staying at zero. The
zero-retention half scans every database file for both a payload sentinel and a
control string, so a scan that cannot see bytes fails instead of passing.
"""

from __future__ import annotations

import pytest

from app.database import Database
from presets import action_approval as approval

SENTINEL = "approval-CALLER-SENTINEL-4c81"
CONTROL = "approval-CONTROL-must-be-found-90de"
NOW = 1_700_000_000_000


@pytest.fixture()
def db(tmp_path):
    database = Database(tmp_path / "approval.db")
    try:
        yield database
    finally:
        database.close()


def checkpoint(database) -> None:
    database.connection().execute("PRAGMA wal_checkpoint(FULL)")


def database_bytes(tmp_path) -> bytes:
    return b"".join(
        path.read_bytes() for path in sorted(tmp_path.glob("approval.db*")) if path.is_file()
    )


def request(gate, **overrides):
    body = {"action": "order.confirm", "service_id": "svc_booking", "title": "确认订单 2026-0001"}
    body.update(overrides)
    return gate.request(**body, now_ms_value=NOW)


def test_the_card_is_a_real_agent_task_with_zero_retention(db):
    gate = approval.ActionApprovalGate(db)
    issued = request(gate)
    task = issued["task"]
    assert task["schema"] == "popopx.agent.task.v1"
    assert task["kind"] == "approval" and task["status"] == "awaiting_approval"
    assert task["retention"] == "zero" and task["retention_mode"] == "zero_retention"
    assert task["permissions"][:2] == ["action:order.confirm", "service:svc_booking"]
    # The wire text is marker + version + canonical JSON, the exact shape the
    # iPhone's task decoder expects; the receipt travels beside it, never inside.
    assert issued["task_text"].startswith("::POPOPX_AGENT::v1::")
    assert issued["receipt"].startswith(approval.RECEIPT_PREFIX)
    assert issued["task_text"].endswith(approval.canonical_task_json(task))
    assert gate.pending_count() == 1


def test_an_unknown_high_risk_action_is_refused_at_the_request(db):
    gate = approval.ActionApprovalGate(db)
    with pytest.raises(approval.ApprovalError) as refused:
        request(gate, action="coupon.create")
    assert refused.value.code == "action_unknown"
    assert gate.pending_count() == 0


def test_forged_or_unsigned_receipts_execute_nothing_and_keep_the_card_pending(db):
    gate = approval.ActionApprovalGate(db)
    issued = request(gate)
    calls = []

    with pytest.raises(approval.ApprovalError) as unsigned:
        gate.confirm("", execute=lambda: calls.append(1), now_ms_value=NOW)
    assert unsigned.value.code == "receipt_malformed"

    with pytest.raises(approval.ApprovalError) as garbage:
        gate.confirm("pxaa1.bm90LWEtcmVjZWlwdA.c2ln", execute=lambda: calls.append(1),
                     now_ms_value=NOW)
    assert garbage.value.code == "receipt_bad_signature"

    real = issued["receipt"]
    body_part, _, signature_part = real[len(approval.RECEIPT_PREFIX):].partition(".")
    tampered = (
        approval.RECEIPT_PREFIX
        + ("A" if body_part[0] != "A" else "B") + body_part[1:]
        + "." + signature_part
    )
    with pytest.raises(approval.ApprovalError):
        gate.confirm(tampered, execute=lambda: calls.append(1), now_ms_value=NOW)

    # A receipt minted for another (real, pending) card is not interchangeable.
    other = request(gate, title="确认订单 2026-0002")
    with pytest.raises(approval.ApprovalError) as mismatch:
        gate.confirm(other["receipt"][:-6] + "AAAAAA", execute=lambda: calls.append(1),
                     now_ms_value=NOW)
    assert mismatch.value.code in ("receipt_bad_signature", "receipt_mismatch", "receipt_malformed")

    assert calls == []
    assert gate.pending_count() == 2


def test_the_signed_receipt_releases_the_action_exactly_once(db):
    gate = approval.ActionApprovalGate(db)
    issued = request(gate, payload=SENTINEL)
    assert gate.pending_bytes() == len(SENTINEL)
    calls = []

    done = gate.confirm(issued["receipt"], execute=lambda: calls.append("ran") or "ok",
                        now_ms_value=NOW)
    assert done["executed"] is True and done["result"] == "ok"
    assert calls == ["ran"]
    assert gate.pending_count() == 0 and gate.pending_bytes() == 0

    with pytest.raises(approval.ApprovalError) as replay:
        gate.confirm(issued["receipt"], execute=lambda: calls.append("again"), now_ms_value=NOW)
    assert replay.value.code == "receipt_not_pending"
    assert calls == ["ran"]


def test_deny_and_cancel_wipe_without_executing(db):
    gate = approval.ActionApprovalGate(db)
    issued = request(gate, payload=SENTINEL)
    calls = []
    denied = gate.deny(issued["receipt"], now_ms_value=NOW)
    assert denied["executed"] is False and denied["decision"] == "deny"
    assert calls == [] and gate.pending_bytes() == 0

    second = request(gate, title="确认订单 2026-0003")
    assert gate.cancel(second["task_id"]) is True
    assert gate.cancel(second["task_id"]) is False
    with pytest.raises(approval.ApprovalError) as cancelled:
        gate.confirm(second["receipt"], execute=lambda: calls.append(1), now_ms_value=NOW)
    assert cancelled.value.code == "receipt_not_pending"
    assert calls == []


def test_an_expired_card_can_neither_execute_nor_be_swept_into_a_success(db):
    gate = approval.ActionApprovalGate(db, ttl_ms=1_000)
    issued = request(gate)
    with pytest.raises(approval.ApprovalError) as expired:
        gate.confirm(issued["receipt"], execute=lambda: None, now_ms_value=NOW + 1_001)
    assert expired.value.code == "receipt_expired"
    assert gate.sweep(now_ms_value=NOW + 1_001) == 1
    assert gate.sweep(now_ms_value=NOW + 1_001) == 0


def test_a_restarted_gate_fails_closed_on_an_old_receipt(db):
    first = approval.ActionApprovalGate(db)
    issued = request(first)
    restarted = approval.ActionApprovalGate(db)
    with pytest.raises(approval.ApprovalError) as lost:
        restarted.confirm(issued["receipt"], execute=lambda: None, now_ms_value=NOW)
    assert lost.value.code == "receipt_not_pending"


def test_only_the_hmac_key_persists_and_payload_bytes_never_reach_a_file(db, tmp_path):
    gate = approval.ActionApprovalGate(db)
    issued = request(gate, payload=SENTINEL, detail="订单 " + SENTINEL)
    assert issued["task_id"]

    keys = [row["key"] for row in db.query("SELECT key FROM settings ORDER BY key")]
    assert keys == [approval.KEY_SETTING]

    checkpoint(db)
    assert SENTINEL.encode() not in database_bytes(tmp_path)

    db.execute(
        "INSERT INTO data_lifecycle_audit"
        " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
        " VALUES (?, '', 'control', 'ephemeral', 'admit', 200, 1)",
        (CONTROL,),
    )
    checkpoint(db)
    raw = database_bytes(tmp_path)
    assert CONTROL.encode() in raw, "the scan cannot see a row that was meant to persist"
    assert SENTINEL.encode() not in raw
