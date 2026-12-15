# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Compute authorisation: default deny, a signed approval, and named refusals.

The chain is asserted rung by rung — policy, registration, health, capability,
task binding, approval, capacity — because a single "denied" assertion would let
one gate stand in for another. Approval is a one-shot ``pxca1.`` HMAC token
minted for one task/workspace/node/capability; the ``{"approved": true}`` object
of the previous contract is *not read at all*, so its every spelling lands on
``approval_required`` like a missing token.

The audit assertions then prove that a denial is recorded with the principal
who asked and with *none* of the request body, which is the same "metadata, not
content" rule the lifecycle audit follows.
"""

from __future__ import annotations

import json

import pytest

from app.compute import approvals, authorizer, registry
from app.database import Database

NOW = 1_700_000_000_000
KEY = approvals.derive_key("compute-tests")


@pytest.fixture()
def db(tmp_path):
    handle = Database(tmp_path / "compute.db")
    try:
        yield handle
    finally:
        handle.close()


def register_healthy(db: Database, node_id: str = "node-a", *, gpu: bool = False,
                     labels=None) -> None:
    registry.register_node(
        db, node_id, "personal_node",
        capabilities={"gpu": gpu, "labels": labels or [], "max_concurrent_tasks": 1}, now_ms=NOW,
    )
    registry.heartbeat(db, node_id, now_ms=NOW)


def mint(db: Database, task_id: str = "compute_task_9001", capability: str = "cpu",
         workspace: str = "ws-1", node: str = "node-a", ttl: int = 120,
         at: int = NOW, key: bytes = KEY) -> str:
    return approvals.mint(
        db,
        {
            "task_id": task_id,
            "capability": capability,
            "workspace_id": workspace,
            "node_id": node,
            "ttl_seconds": ttl,
        },
        key=key,
        now_ms=at,
    )["token"]


def bare(**overrides):
    body = {
        "workspace_id": "ws-1",
        "node_id": "node-a",
        "policy_id": "zero_retention",
        "capabilities": ["cpu"],
    }
    body.update(overrides)
    return body


def allocation(workspace: str = "ws-1", task_id: str = "compute_task_9001",
               token: str = "", **overrides):
    body = bare(workspace_id=workspace, task_id=task_id, approval_token=token)
    body.update(overrides)
    return body


def test_an_unregistered_node_is_refused(db):
    decision = authorizer.authorize_allocation(
        db, allocation(token=mint(db)), principal="operator-a", now_ms=NOW,
        approval_key=KEY,
    )

    assert decision["allowed"] is False
    assert decision["reason"] == "node_not_registered"
    assert decision["status_code"] == 404
    assert decision["node"] is None and decision["allocation"] is None
    assert registry.allocation_count(db, "node-a") == 0

    rows = db.query("SELECT * FROM compute_audit WHERE outcome = 'denied'")
    assert len(rows) == 1
    assert rows[0]["reason"] == "node_not_registered"
    assert rows[0]["principal"] == "operator-a"
    assert rows[0]["status_code"] == 404


def test_a_registered_node_that_never_heartbeat_is_refused(db):
    registry.register_node(db, "node-a", "dedicated_worker", now_ms=NOW)

    decision = authorizer.authorize_allocation(
        db, allocation(token=mint(db)), now_ms=NOW, approval_key=KEY
    )

    assert decision["allowed"] is False
    assert decision["reason"] == "node_heartbeat_missing"
    assert decision["status_code"] == 409


def test_a_capability_the_node_did_not_declare_is_refused(db):
    register_healthy(db, gpu=False)

    decision = authorizer.authorize_allocation(
        db, allocation(capabilities=["gpu"], token=mint(db, capability="gpu")),
        now_ms=NOW, approval_key=KEY,
    )

    assert decision["allowed"] is False
    assert decision["reason"] == "capability_not_granted"
    assert decision["status_code"] == 403
    assert "gpu" in decision["detail"]
    assert registry.allocation_count(db, "node-a") == 0


def test_an_unknown_policy_is_refused_before_any_node_lookup(db):
    decision = authorizer.authorize_allocation(
        db, bare(policy_id="everything_is_fine"), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "policy_unknown" and decision["status_code"] == 400
    # The node was never registered, so a lax chain would answer 404 instead.
    assert decision["node"] is None


@pytest.mark.parametrize(
    ("extra", "reason", "status"),
    [
        ({}, "task_id_missing", 400),
        ({"task_id": "compute_task_9001"}, "approval_required", 403),
        ({"task_id": "compute_task_9001",
          "approval": {"approved": True, "approval_id": "apr-1"}}, "approval_required", 403),
        ({"task_id": "compute_task_9001", "approval": "yes"}, "approval_required", 403),
        ({"task_id": "compute_task_9001", "approval_token": "approved"},
         "approval_token_invalid", 403),
    ],
    ids=["no-task-no-token", "task-but-no-token", "old-approved-true-is-not-read",
         "old-shape-string-is-not-read", "a-word-is-not-a-token"],
)
def test_allocation_is_refused_without_a_signed_approval(db, extra, reason, status):
    register_healthy(db)
    body = bare()
    body.update(extra)

    decision = authorizer.authorize_allocation(db, body, now_ms=NOW, approval_key=KEY)

    assert decision["allowed"] is False
    assert (decision["reason"], decision["status_code"]) == (reason, status)
    assert registry.allocation_count(db, "node-a") == 0


def test_a_gateway_without_an_approval_key_fails_closed(db):
    register_healthy(db)

    decision = authorizer.authorize_allocation(
        db, allocation(token=mint(db)), now_ms=NOW
    )

    assert decision["allowed"] is False
    assert decision["reason"] == "approval_unavailable" and decision["status_code"] == 503
    assert registry.allocation_count(db, "node-a") == 0


def test_a_malformed_task_id_is_refused_before_the_token_is_parsed(db):
    register_healthy(db)

    decision = authorizer.authorize_allocation(
        db, allocation(task_id="short", token="pxca1.x.y"), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "task_id_invalid" and decision["status_code"] == 400


def test_a_token_for_another_task_is_refused_and_stays_pending(db):
    register_healthy(db)
    token = mint(db, task_id="compute_task_9201")

    decision = authorizer.authorize_allocation(
        db, allocation(task_id="compute_task_9202", token=token),
        now_ms=NOW, approval_key=KEY,
    )

    assert decision["reason"] == "approval_task_mismatch" and decision["status_code"] == 403
    assert db.query_one(
        "SELECT status FROM compute_approvals WHERE task_id = ?", ("compute_task_9201",)
    )["status"] == "pending"


def test_a_token_for_another_node_is_refused(db):
    register_healthy(db)
    token = mint(db, node="node-b")

    decision = authorizer.authorize_allocation(
        db, allocation(token=token), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "approval_node_mismatch" and decision["status_code"] == 403


def test_a_token_that_does_not_cover_the_requested_capability_is_refused(db):
    register_healthy(db, gpu=True)
    token = mint(db, capability="gpu")

    decision = authorizer.authorize_allocation(
        db, allocation(capabilities=["cpu"], token=token), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "approval_capability_mismatch"
    assert decision["status_code"] == 403


def test_an_allocation_that_requests_no_capability_is_refused(db):
    register_healthy(db)

    decision = authorizer.authorize_allocation(
        db, allocation(capabilities=[], token=mint(db)), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "approval_capability_unbound"


def test_an_expired_approval_is_refused(db):
    register_healthy(db)
    token = mint(db, ttl=30)

    decision = authorizer.authorize_allocation(
        db, allocation(token=token), now_ms=NOW + 31_000, approval_key=KEY
    )

    assert decision["reason"] == "approval_expired" and decision["status_code"] == 403


def test_a_tampered_approval_is_refused(db):
    register_healthy(db)
    token = mint(db)
    tampered = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")

    decision = authorizer.authorize_allocation(
        db, allocation(token=tampered), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "approval_token_invalid"
    assert registry.allocation_count(db, "node-a") == 0


def test_a_token_signed_with_another_key_is_refused(db):
    register_healthy(db)
    token = mint(db, key=approvals.derive_key("intruder"))

    decision = authorizer.authorize_allocation(
        db, allocation(token=token), now_ms=NOW, approval_key=KEY
    )

    assert decision["reason"] == "approval_token_invalid"


def test_policy_health_capability_and_approval_together_create_one_allocation(db):
    register_healthy(db, gpu=True, labels=["llm"])
    token = mint(db, capability="gpu")

    decision = authorizer.authorize_allocation(
        db, allocation(capabilities=["gpu", "label:llm"], token=token),
        principal="operator-a", now_ms=NOW, approval_key=KEY,
    )

    assert decision["allowed"] is True
    assert decision["status_code"] == 200
    assert decision["allocation"]["mode"] == "zero_retention"
    assert decision["allocation"]["capabilities"] == ["gpu", "label:llm"]
    assert decision["node"]["active_allocations"] == 1
    row = db.query_one(
        "SELECT approval_id, status, consumed_by FROM compute_approvals WHERE task_id = ?",
        ("compute_task_9001",),
    )
    assert row["status"] == "consumed" and row["consumed_by"] == "operator-a"
    assert decision["allocation"]["approval_id"] == row["approval_id"]
    allowed = db.query("SELECT * FROM compute_audit WHERE outcome = 'allowed' AND action = 'allocate'")
    assert len(allowed) == 1 and allowed[0]["reason"] == "allowed"


def test_a_consumed_approval_cannot_be_used_twice(db):
    register_healthy(db)
    token = mint(db)
    body = allocation(token=token)
    assert authorizer.authorize_allocation(
        db, body, now_ms=NOW, approval_key=KEY
    )["allowed"] is True

    reuse = authorizer.authorize_allocation(db, body, now_ms=NOW, approval_key=KEY)

    assert reuse["reason"] == "approval_consumed" and reuse["status_code"] == 409
    assert registry.allocation_count(db, "node-a") == 1


def test_a_full_node_is_refused_and_an_offline_node_after_that(db):
    register_healthy(db)
    assert authorizer.authorize_allocation(
        db, allocation(task_id="compute_task_9101", token=mint(db, task_id="compute_task_9101")),
        now_ms=NOW, approval_key=KEY,
    )["allowed"] is True

    over_capacity = authorizer.authorize_allocation(
        db,
        allocation(workspace="ws-2", task_id="compute_task_9102",
                   token=mint(db, task_id="compute_task_9102", workspace="ws-2")),
        now_ms=NOW, approval_key=KEY,
    )
    assert over_capacity["reason"] == "node_at_capacity" and over_capacity["status_code"] == 409

    registry.heartbeat(db, "node-a", now_ms=NOW)
    offline = authorizer.authorize_allocation(
        db, allocation(workspace="ws-3"), now_ms=NOW + registry.DEGRADED_WINDOW_MS + 1,
        approval_key=KEY,
    )
    assert offline["reason"] == "node_offline" and offline["status_code"] == 409


def test_a_denial_never_copies_the_request_body_into_the_audit(db):
    register_healthy(db)
    sentinel = "request-body-SENTINEL-c7d1e2"

    decision = authorizer.authorize_allocation(
        db,
        allocation(capabilities=["gpu"], note=sentinel,
                   approval_token="pxca1." + sentinel),
        principal="operator-a", now_ms=NOW, approval_key=KEY,
    )

    assert decision["allowed"] is False
    dump = json.dumps([dict(row) for row in db.query("SELECT * FROM compute_audit")])
    assert sentinel not in dump
    columns = {str(row["name"]) for row in db.query("PRAGMA table_info(compute_audit)")}
    assert columns == {
        "id", "node_id", "workspace_id", "action", "outcome", "reason",
        "status_code", "principal", "created_at_ms",
    }


def test_heartbeat_never_registers_a_node(db):
    assert registry.heartbeat(db, "nobody", now_ms=NOW) is None
    assert db.scalar("SELECT COUNT(*) FROM compute_nodes") == 0
