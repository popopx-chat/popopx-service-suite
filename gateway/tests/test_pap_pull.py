# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The pull transport: leases, acknowledgements and lazy reclamation.

A NAT-bound agent is never dialled; the scheduler parks the task targeted at it
and the agent leases work. What is asserted separately here:

* a ``pull`` candidate is never pushed — the fetcher records zero calls;
* a lease is bounded by both the TTL and the envelope's own expiry;
* the ack needs the lease id that was issued, and another agent cannot use it;
* an expired lease returns the task to the queue (attempts + 1) and a stale
  lease id is refused afterwards;
* an ack past the envelope expiry leaves a ``timed_out`` task, not a
  succeeded one.

``NOW`` is a fixed epoch so every boundary is arithmetic.
"""

from __future__ import annotations

import pytest

crypto_ed25519 = pytest.importorskip(
    "cryptography.hazmat.primitives.asymmetric.ed25519",
    reason="PAP signatures need the 'cryptography' wheel",
)

from app.database import Database
from app.pap import PapError, PapService, encode_public_key, sign_envelope

NOW = 1_793_000_001_000


@pytest.fixture()
def db(tmp_path):
    handle = Database(tmp_path / "pap_pull.db")
    try:
        yield handle
    finally:
        handle.close()


@pytest.fixture(scope="module")
def source_key():
    return crypto_ed25519.Ed25519PrivateKey.generate()


@pytest.fixture(scope="module")
def target_key():
    return crypto_ed25519.Ed25519PrivateKey.generate()


def public_of(private) -> str:
    return encode_public_key(private.public_key().public_bytes_raw())


def make_service(db, calls=None):
    def fetcher(method, url, headers, body):
        if calls is not None:
            calls.append(url)
        return 200, b'{"accepted":true}'
    return PapService(db, fetcher=fetcher, clock=lambda: NOW)


def register_pair(db, service, source_key, target_key, *,
                  expires_at=NOW + 600_000):
    service.register(
        {
            "agent_id": "bot-studio-1",
            "product": "bot-studio",
            "public_key": public_of(source_key),
            "capabilities": ["bot-studio.bot.execute"],
            "endpoint": "https://bot-studio.example/pap",
        },
        now_ms_value=NOW,
    )
    service.register(
        {
            "agent_id": "mac-node-1",
            "product": "mac-node",
            "public_key": public_of(target_key),
            "capabilities": ["mac-node.llm.inference"],
            "endpoint": "https://mac-node.example/pap",
            "transport": "pull",
        },
        now_ms_value=NOW,
    )
    return sign_envelope(
        {
            "pap_version": "1.0",
            "task_id": "pap_pull_task_0001",
            "source_product": "bot-studio",
            "target_capability": "mac-node.llm.inference",
            "payload": {"model": "popopx-small", "max_tokens": 64},
            "issued_at": NOW - 1_000,
            "expires_at": expires_at,
            "nonce": "pap_pull_nonce_0001",
        },
        source_key.private_bytes_raw(),
    )


def test_a_pull_agent_is_never_pushed_and_leases_its_task(db, source_key, target_key):
    calls = []
    service = make_service(db, calls)
    service.dispatch(register_pair(db, service, source_key, target_key), now_ms_value=NOW)

    assert calls == []
    parked = service.task("pap_pull_task_0001", now_ms_value=NOW)
    assert parked["task"]["status"] == "queued"
    assert parked["task"]["target_agent_id"] == "mac-node-1"
    assert parked["task"]["lease"] is None

    leased = service.lease("mac-node-1", now_ms_value=NOW + 10)
    lease = leased["lease"]
    assert lease is not None
    assert lease["lease_id"].startswith("pls_")
    assert lease["task_id"] == "pap_pull_task_0001"
    assert lease["capability"] == "mac-node.llm.inference"
    assert lease["envelope"]["task_id"] == "pap_pull_task_0001"
    assert lease["expires_at_ms"] == NOW + 10 + 60_000
    assert service.task("pap_pull_task_0001", now_ms_value=NOW + 10)["task"]["status"] == "leased"

    acked = service.acknowledge(
        "mac-node-1",
        "pap_pull_task_0001",
        {"lease_id": lease["lease_id"], "status": "succeeded", "result": {"text": "pulled"}},
        now_ms_value=NOW + 20,
    )
    assert acked["task"]["status"] == "succeeded"
    assert acked["task"]["result"] == {"status": "succeeded", "result": {"text": "pulled"}}
    assert service.lease("mac-node-1", now_ms_value=NOW + 30)["lease"] is None


def test_the_ack_is_idempotent_but_a_different_verdict_conflicts(db, source_key, target_key):
    service = make_service(db)
    service.dispatch(register_pair(db, service, source_key, target_key), now_ms_value=NOW)
    lease = service.lease("mac-node-1", now_ms_value=NOW)["lease"]
    body = {"lease_id": lease["lease_id"], "status": "succeeded", "result": {"text": "ok"}}

    service.acknowledge("mac-node-1", "pap_pull_task_0001", body, now_ms_value=NOW + 1)
    replay = service.acknowledge(
        "mac-node-1", "pap_pull_task_0001", body, now_ms_value=NOW + 2
    )
    assert replay["idempotent"] is True and replay["duplicate"] is True

    with pytest.raises(PapError) as caught:
        service.acknowledge(
            "mac-node-1", "pap_pull_task_0001",
            {"lease_id": lease["lease_id"], "status": "failed", "error": {"code": "boom"}},
            now_ms_value=NOW + 3,
        )
    assert caught.value.code == "task_state_conflict"


def test_the_ack_needs_the_leases_own_id_and_agent(db, source_key, target_key):
    service = make_service(db)
    service.dispatch(register_pair(db, service, source_key, target_key), now_ms_value=NOW)
    lease = service.lease("mac-node-1", now_ms_value=NOW)["lease"]

    with pytest.raises(PapError) as caught:
        service.acknowledge(
            "mac-node-1", "pap_pull_task_0001",
            {"status": "succeeded", "result": {}}, now_ms_value=NOW + 1,
        )
    assert caught.value.code == "ack_lease_required"

    with pytest.raises(PapError) as caught:
        service.acknowledge(
            "another-agent", "pap_pull_task_0001",
            {"lease_id": lease["lease_id"], "status": "succeeded", "result": {}},
            now_ms_value=NOW + 1,
        )
    assert caught.value.code == "lease_foreign" and caught.value.status_code == 403

    with pytest.raises(PapError) as caught:
        service.acknowledge(
            "mac-node-1", "pap_pull_task_0001",
            {"lease_id": "pls_not_the_one", "status": "succeeded", "result": {}},
            now_ms_value=NOW + 1,
        )
    assert caught.value.code == "lease_superseded" and caught.value.status_code == 409


def test_a_lease_is_bounded_by_the_envelope_expiry(db, source_key, target_key):
    service = make_service(db)
    service.dispatch(
        register_pair(db, service, source_key, target_key, expires_at=NOW + 30_000),
        now_ms_value=NOW,
    )

    first = service.lease("mac-node-1", now_ms_value=NOW)["lease"]
    assert first["expires_at_ms"] == NOW + 30_000  # min(TTL, envelope expiry)

    expired = service.task("pap_pull_task_0001", now_ms_value=NOW + 31_000)
    assert expired["task"]["status"] == "timed_out"

    with pytest.raises(PapError) as caught:
        service.acknowledge(
            "mac-node-1", "pap_pull_task_0001",
            {"lease_id": first["lease_id"], "status": "succeeded", "result": {}},
            now_ms_value=NOW + 31_000,
        )
    assert caught.value.code in ("lease_invalid", "task_expired")
    assert service.lease("mac-node-1", now_ms_value=NOW + 31_001)["lease"] is None


def test_a_reclaimed_lease_returns_the_task_to_the_queue(db, source_key, target_key):
    service = make_service(db)
    service.dispatch(register_pair(db, service, source_key, target_key), now_ms_value=NOW)

    first = service.lease("mac-node-1", now_ms_value=NOW)["lease"]
    second = service.lease("mac-node-1", now_ms_value=NOW + 60_001)["lease"]

    assert second is not None and second["lease_id"] != first["lease_id"]
    assert service.task("pap_pull_task_0001", now_ms_value=NOW + 60_001)["task"]["status"] == "leased"
    assert service.task("pap_pull_task_0001", now_ms_value=NOW + 60_001)["task"]["attempts"] == 2
    row = db.query_one("SELECT consecutive_failures FROM pap_agents WHERE agent_id = 'mac-node-1'")
    # The reclaim counted one failure; taking the fresh lease is evidence of
    # liveness again, which resets the counter the way a heartbeat would.
    assert int(row["consecutive_failures"]) == 0

    acked = service.acknowledge(
        "mac-node-1", "pap_pull_task_0001",
        {"lease_id": second["lease_id"], "status": "succeeded", "result": {"text": "ok"}},
        now_ms_value=NOW + 60_002,
    )
    assert acked["task"]["status"] == "succeeded"


def test_a_lease_is_refused_for_an_unknown_or_foreign_agent(db, source_key, target_key):
    service = make_service(db)
    service.dispatch(register_pair(db, service, source_key, target_key), now_ms_value=NOW)

    with pytest.raises(PapError) as caught:
        service.lease("ghost", now_ms_value=NOW)
    assert caught.value.code == "agent_not_found" and caught.value.status_code == 404

    assert service.lease("bot-studio-1", now_ms_value=NOW)["lease"] is None
