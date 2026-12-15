# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""PAP v1: signed envelopes, replay interception, routing and the timeout fallback.

The four behaviours the protocol exists for are asserted separately, because a
single "dispatch works" test would let one mechanism stand in for another:

* **signature verification** — a valid envelope routes; a tampered payload, a
  foreign key and an unregistered source are three different refusals;
* **replay interception** — byte-identical bytes are idempotent, the same nonce
  on a different envelope is a 409, and the same task id with different content
  is a different 409;
* **cross-product routing** — bot-studio dispatches to mac-node because that is
  where the capability is registered, and the delivered body is the signed
  envelope, not a rewritten one;
* **timeout fallback and the circuit** — one agent's delivery fault moves the
  task to the next candidate; three consecutive faults open the circuit until a
  heartbeat; an envelope that outlives ``expires_at`` flips the task to
  ``timed_out`` and a late callback cannot complete it.

`NOW` is a fixed epoch so every window boundary is arithmetic, not wall-clock.
"""

from __future__ import annotations

import json
import time

import pytest

crypto_ed25519 = pytest.importorskip(
    "cryptography.hazmat.primitives.asymmetric.ed25519",
    reason="PAP signatures need the 'cryptography' wheel",
)

from app.database import Database
from app.pap import (
    CALLBACK_CAPABILITY,
    PapError,
    PapService,
    encode_public_key,
    sign_envelope,
    validate_envelope,
    verify_signature,
)

NOW = 1_793_000_001_000
EXPIRES = NOW + 60_000


@pytest.fixture()
def db(tmp_path):
    handle = Database(tmp_path / "pap.db")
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


def registration(agent_id: str, product: str, private, capabilities, endpoint: str):
    return {
        "agent_id": agent_id,
        "product": product,
        "public_key": public_of(private),
        "capabilities": list(capabilities),
        "endpoint": endpoint,
    }


def envelope_fields(**overrides):
    fields = {
        "pap_version": "1.0",
        "task_id": "pap_test_task_0001",
        "source_product": "bot-studio",
        "target_capability": "mac-node.llm.inference",
        "payload": {"model": "popopx-small", "max_tokens": 64},
        "issued_at": NOW - 1_000,
        "expires_at": EXPIRES,
        "nonce": "pap_test_nonce_0001",
    }
    fields.update(overrides)
    return fields


def signed(private, **overrides):
    return sign_envelope(envelope_fields(**overrides), private.private_bytes_raw())


def make_service(db, fetcher=None, delivered=None):
    if fetcher is None:
        def fetcher(method, url, headers, body):
            if delivered is not None:
                delivered.append({"url": url, "headers": dict(headers), "body": body})
            return 200, b'{"accepted":true}'
    return PapService(db, fetcher=fetcher, clock=lambda: NOW)


def register_pair(db, service, source_key, target_key):
    service.register(
        registration("bot-studio-1", "bot-studio", source_key,
                     ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
        now_ms_value=NOW,
    )
    service.register(
        registration("mac-node-1", "mac-node", target_key,
                     ["mac-node.llm.inference"], "https://mac-node.example/pap"),
        now_ms_value=NOW,
    )


# ── registration and the capability view ────────────────────────────────────


def test_registration_publishes_capabilities_and_doubles_as_the_heartbeat(db, source_key):
    service = make_service(db)
    first = service.register(
        registration("bot-studio-1", "bot-studio", source_key,
                     ["bot-studio.bot.execute", "bot-studio.bot.execute"],
                     "https://bot-studio.example/pap"),
        now_ms_value=NOW,
    )
    assert first["agent"]["capabilities"] == ["bot-studio.bot.execute"]
    assert first["agent"]["health"] == "healthy"
    assert first["heartbeat_at_ms"] == NOW

    again = service.register(
        registration("bot-studio-1", "bot-studio", source_key,
                     ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
        now_ms_value=NOW + 5_000,
    )
    assert again["heartbeat_at_ms"] == NOW + 5_000
    assert db.scalar("SELECT COUNT(*) FROM pap_agents") == 1

    view = service.capabilities(now_ms_value=NOW + 5_000)
    summary = {row["capability"]: row for row in view["capabilities"]}
    assert summary["bot-studio.bot.execute"]["dispatchable_agents"] == ["bot-studio-1"]
    assert view["products"] == ["bot-studio", "service-suite", "mac-node", "client"]


def test_agent_identity_is_immutable(db, source_key, target_key):
    service = make_service(db)
    service.register(
        registration("bot-studio-1", "bot-studio", source_key,
                     ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
        now_ms_value=NOW,
    )
    with pytest.raises(PapError) as product_change:
        service.register(
            registration("bot-studio-1", "mac-node", source_key,
                         ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
            now_ms_value=NOW,
        )
    assert product_change.value.code == "agent_identity_conflict"
    assert product_change.value.status_code == 409

    with pytest.raises(PapError) as key_change:
        service.register(
            registration("bot-studio-1", "bot-studio", target_key,
                         ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
            now_ms_value=NOW,
        )
    assert key_change.value.code == "agent_identity_conflict"


@pytest.mark.parametrize(
    "overrides",
    [
        {"public_key": "AAAA"},
        {"endpoint": "http://mac-node.example/pap"},
        {"endpoint": "http://169.254.169.254/latest/meta-data"},
        {"endpoint": "https://user:pass@mac-node.example/pap"},
        {"capabilities": []},
        {"capabilities": ["inference"]},
        {"agent_id": "Bad_ID"},
        {"product": "some-other-product"},
        {"label": "extra"},
    ],
    ids=["short-key", "public-http", "link-local", "credentials", "empty-caps",
         "one-segment-cap", "bad-id", "unknown-product", "unknown-field"],
)
def test_registration_refuses_by_name(db, target_key, overrides):
    service = make_service(db)
    body = registration("mac-node-1", "mac-node", target_key,
                        ["mac-node.llm.inference"], "https://mac-node.example/pap")
    body.update(overrides)
    with pytest.raises(PapError):
        service.register(body, now_ms_value=NOW)
    assert db.scalar("SELECT COUNT(*) FROM pap_agents") == 0


# ── signatures and replay ───────────────────────────────────────────────────


def test_a_valid_signature_verifies_and_a_tampered_one_does_not(source_key, target_key):
    envelope = signed(source_key)
    assert verify_signature(envelope, public_of(source_key)) is True
    assert verify_signature(envelope, public_of(target_key)) is False

    tampered = dict(envelope, payload={"model": "other"})
    assert verify_signature(tampered, public_of(source_key)) is False
    assert tampered["signature"] == envelope["signature"]


def test_a_source_product_with_no_registered_key_is_refused(db, source_key):
    service = make_service(db)
    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key))
    assert refusal.value.code == "source_not_registered"
    assert refusal.value.status_code == 401
    assert db.scalar("SELECT COUNT(*) FROM pap_tasks") == 0


def test_a_tampered_dispatch_is_refused_before_any_task_row(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    tampered = dict(signed(source_key), payload={"model": "other"})

    with pytest.raises(PapError) as refusal:
        service.dispatch(tampered)
    assert refusal.value.code == "signature_invalid"
    assert db.scalar("SELECT COUNT(*) FROM pap_tasks") == 0
    assert db.scalar("SELECT COUNT(*) FROM pap_replays") == 0


def test_the_same_nonce_on_another_envelope_is_a_replay(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    first = signed(source_key)
    service.dispatch(first)

    replayed = signed(source_key, task_id="pap_test_task_0002")
    with pytest.raises(PapError) as refusal:
        service.dispatch(replayed)
    assert refusal.value.code == "replayed_nonce"
    assert refusal.value.status_code == 409
    assert db.scalar("SELECT COUNT(*) FROM pap_tasks") == 1


def test_a_byte_identical_dispatch_is_idempotent(db, source_key, target_key):
    delivered = []
    service = make_service(db, delivered=delivered)
    register_pair(db, service, source_key, target_key)

    first = service.dispatch(signed(source_key))
    second = service.dispatch(signed(source_key))

    assert first["task"]["status"] == "dispatched"
    assert second["idempotent"] is True
    assert second["task"]["task_id"] == first["task"]["task_id"]
    assert second["task"]["status"] == "dispatched"
    assert len(delivered) == 1


def test_a_task_id_reused_with_different_content_is_a_conflict(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    service.dispatch(signed(source_key))

    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key, nonce="pap_test_nonce_0002",
                                payload={"model": "different"}))
    assert refusal.value.code == "task_id_conflict"
    assert refusal.value.status_code == 409


# ── cross-product routing ───────────────────────────────────────────────────


def test_a_dispatch_routes_by_capability_not_by_request_origin(db, source_key, target_key):
    delivered = []
    service = make_service(db, delivered=delivered)
    register_pair(db, service, source_key, target_key)
    # A second capability on the same product must not attract this envelope.
    service.register(
        registration("bot-studio-2", "bot-studio", target_key,
                     ["bot-studio.bot.execute"], "https://bot-studio.example/pap2"),
        now_ms_value=NOW,
    )

    result = service.dispatch(signed(source_key))

    assert result["task"]["status"] == "dispatched"
    assert result["task"]["target_agent_id"] == "mac-node-1"
    assert result["task"]["source_agent_id"] == "bot-studio-1"
    assert len(delivered) == 1
    assert delivered[0]["url"] == "https://mac-node.example/pap"
    assert delivered[0]["headers"]["X-Popopx-Pap-Task"] == "pap_test_task_0001"
    body = json.loads(delivered[0]["body"].decode("utf-8"))
    assert body["signature"] == signed(source_key)["signature"]


def test_an_unknown_capability_is_a_404(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key, target_capability="mac-node.video.render"))
    assert refusal.value.code == "unknown_capability"
    assert refusal.value.status_code == 404


def test_an_agent_that_is_not_healthy_is_not_a_candidate(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)

    stale = NOW + 90_000 + 1
    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key, issued_at=stale - 1_000, expires_at=stale + 60_000),
                         now_ms_value=stale)
    assert refusal.value.code == "no_healthy_agent"
    assert refusal.value.status_code == 503
    assert "degraded" in refusal.value.detail or "offline" in refusal.value.detail


# ── timeout fallback and the circuit ────────────────────────────────────────


def test_a_delivery_fault_falls_back_to_the_next_agent(db, source_key, target_key):
    attempts = []

    def fetcher(method, url, headers, body):
        attempts.append(url)
        if "mac-node-a" in url:
            raise OSError("connection timed out")
        return 200, b'{"accepted":true}'

    service = make_service(db, fetcher=fetcher)
    service.register(
        registration("bot-studio-1", "bot-studio", source_key,
                     ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
        now_ms_value=NOW,
    )
    for agent_id in ("mac-node-a", "mac-node-b"):
        service.register(
            registration(agent_id, "mac-node", target_key,
                         ["mac-node.llm.inference"], "https://%s.example/pap" % agent_id),
            now_ms_value=NOW,
        )

    result = service.dispatch(signed(source_key))

    assert attempts == ["https://mac-node-a.example/pap", "https://mac-node-b.example/pap"]
    assert result["task"]["status"] == "dispatched"
    assert result["task"]["target_agent_id"] == "mac-node-b"
    failures = db.query("SELECT agent_id, consecutive_failures FROM pap_agents"
                        " WHERE agent_id LIKE 'mac-node-%' ORDER BY agent_id")
    assert [dict(row) for row in failures] == [
        {"agent_id": "mac-node-a", "consecutive_failures": 1},
        {"agent_id": "mac-node-b", "consecutive_failures": 0},
    ]


def test_all_agents_failing_is_delivery_failed_and_a_fresh_envelope_retries(db, source_key, target_key):
    state = {"ok": False}

    def fetcher(method, url, headers, body):
        if not state["ok"]:
            raise OSError("connection refused")
        return 200, b'{"accepted":true}'

    service = make_service(db, fetcher=fetcher)
    register_pair(db, service, source_key, target_key)

    first = service.dispatch(signed(source_key))
    assert first["task"]["status"] == "delivery_failed"
    assert first["task"]["attempts"] == 1
    assert first["task"]["error"]["code"] == "delivery_failed"
    assert "connection" not in json.dumps(first["task"])  # no exception text in the record

    state["ok"] = True
    retried = service.dispatch(signed(source_key, nonce="pap_test_nonce_0002"))
    assert retried["task"]["status"] == "dispatched"
    assert retried["task"]["attempts"] == 2


def test_three_faults_open_the_circuit_until_a_heartbeat(db, source_key, target_key):
    state = {"ok": False}

    def fetcher(method, url, headers, body):
        if not state["ok"]:
            raise OSError("connection refused")
        return 200, b'{"accepted":true}'

    service = make_service(db, fetcher=fetcher)
    register_pair(db, service, source_key, target_key)
    for index in range(3):
        service.dispatch(signed(source_key, task_id="pap_test_task_%04d" % (index + 1),
                                nonce="pap_test_nonce_%04d" % (index + 1)))
    agent = db.query_one("SELECT * FROM pap_agents WHERE agent_id = 'mac-node-1'")
    assert agent["consecutive_failures"] == 3
    assert service.capabilities(now_ms_value=NOW)["agents"][1]["circuit"] == "open"

    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key, task_id="pap_test_task_0009",
                                nonce="pap_test_nonce_0009"))
    assert refusal.value.code == "no_healthy_agent"
    assert "circuit_open" in refusal.value.detail

    state["ok"] = True
    service.register(
        registration("mac-node-1", "mac-node", target_key,
                     ["mac-node.llm.inference"], "https://mac-node.example/pap"),
        now_ms_value=NOW + 1_000,
    )
    recovered = service.dispatch(signed(source_key, task_id="pap_test_task_0010",
                                        nonce="pap_test_nonce_0010"),
                                 now_ms_value=NOW + 1_000)
    assert recovered["task"]["status"] == "dispatched"


# ── tasks, timeouts and callbacks ───────────────────────────────────────────


def callback_envelope(target_key, **overrides):
    fields = {
        "pap_version": "1.0",
        "task_id": "pap_test_task_0001",
        "source_product": "mac-node",
        "target_capability": CALLBACK_CAPABILITY,
        "payload": {"status": "succeeded", "result": {"text": "ok"}},
        "issued_at": NOW - 1_000,
        "expires_at": EXPIRES,
        "nonce": "pap_callback_nonce_01",
    }
    fields.update(overrides)
    return sign_envelope(fields, target_key.private_bytes_raw())


def test_a_signed_callback_completes_the_task_once(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    service.dispatch(signed(source_key))

    completed = service.callback(callback_envelope(target_key))
    assert completed["task"]["status"] == "succeeded"
    assert completed["task"]["result"]["result"] == {"text": "ok"}

    duplicate = service.callback(callback_envelope(target_key))
    assert duplicate["duplicate"] is True
    assert duplicate["task"]["status"] == "succeeded"

    with pytest.raises(PapError) as refusal:
        service.callback(callback_envelope(
            target_key, nonce="pap_callback_nonce_02",
            payload={"status": "failed", "error": {"code": "boom", "detail": ""}},
        ))
    assert refusal.value.code == "task_state_conflict"
    assert refusal.value.status_code == 409


def test_a_callback_signed_by_the_wrong_key_is_refused(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    service.dispatch(signed(source_key))

    with pytest.raises(PapError) as refusal:
        service.callback(callback_envelope(source_key))
    assert refusal.value.code == "signature_invalid"
    assert refusal.value.status_code == 401


def test_a_callback_for_an_unknown_task_is_a_404(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    with pytest.raises(PapError) as refusal:
        service.callback(callback_envelope(target_key, task_id="pap_no_such_task"))
    assert refusal.value.code == "task_not_found"
    assert refusal.value.status_code == 404


def test_an_expired_task_times_out_and_a_late_callback_cannot_complete_it(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    service.dispatch(signed(source_key, expires_at=NOW + 5_000))

    late = NOW + 6_000
    task = service.task("pap_test_task_0001", now_ms_value=late)
    assert task["task"]["status"] == "timed_out"
    assert task["task"]["completed_at_ms"] == late

    with pytest.raises(PapError) as refusal:
        service.callback(callback_envelope(target_key, issued_at=late - 1_000,
                                           expires_at=late + 60_000),
                         now_ms_value=late)
    assert refusal.value.code == "task_expired"
    assert refusal.value.status_code == 409


def test_the_task_view_carries_no_envelope_bytes(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    result = service.dispatch(signed(source_key))

    rendered = json.dumps(result)
    assert "envelope_json" not in rendered and "popopx-small" not in rendered
    assert result["task"]["request_sha256"]
    assert result["task"]["source_agent_id"] == "bot-studio-1"


def test_the_published_protocol_vector_is_byte_exact():
    vector = sign_envelope({
        "pap_version": "1.0",
        "task_id": "pap_vector_0001",
        "source_product": "bot-studio",
        "target_capability": "mac-node.llm.inference",
        "payload": {"model": "popopx-small", "prompt": "hello", "max_tokens": 64},
        "issued_at": 1793000000000,
        "expires_at": 1793000300000,
        "nonce": "vector_nonce_00000001",
    }, bytes(range(32)))
    assert vector["signature"] == (
        "oaCvcRH_qEcvBVaXUDZzs1QyjPReHa5eNRC_ke16p4cE8xBZHsektCGfCQ87YasUGmqr_rFNRbR8-4wcNtmLCA"
    )
    assert validate_envelope(vector, now_ms_value=1_793_000_001_000)["task_id"] == "pap_vector_0001"


def test_a_float_payload_is_refused_before_any_row(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key, payload={"temperature": 0.7}))
    assert refusal.value.code == "payload_float_refused"
    assert db.scalar("SELECT COUNT(*) FROM pap_tasks") == 0


def test_the_callback_capability_cannot_be_dispatched(db, source_key, target_key):
    service = make_service(db)
    register_pair(db, service, source_key, target_key)
    with pytest.raises(PapError) as refusal:
        service.dispatch(signed(source_key, target_capability=CALLBACK_CAPABILITY))
    assert refusal.value.code == "target_capability_reserved"


# ── the HTTP surface ────────────────────────────────────────────────────────


def test_the_http_surface_registers_dispatches_and_completes(gateway_client, source_key, target_key):
    wrapper = gateway_client
    client = wrapper["client"]
    headers = wrapper["root"]
    delivered = []

    def fetcher(method, url, headers_, body):
        delivered.append({"url": url, "body": body})
        return 200, b'{"accepted":true}'

    wrapper["gateway"].pap.fetcher = fetcher

    for body in (
        registration("http-bot-studio", "bot-studio", source_key,
                     ["bot-studio.bot.execute"], "https://bot-studio.example/pap"),
        registration("http-mac-node", "mac-node", target_key,
                     ["mac-node.llm.inference"], "https://mac-node.example/pap"),
    ):
        registered = client.post("/api/v1/pap/register", json=body, headers=headers)
        assert registered.status_code == 200, registered.text

    now = int(time.time() * 1000)
    envelope = sign_envelope({
        "pap_version": "1.0",
        "task_id": "pap_http_task_0001",
        "source_product": "bot-studio",
        "target_capability": "mac-node.llm.inference",
        "payload": {"model": "popopx-small", "max_tokens": 32},
        "issued_at": now - 1_000,
        "expires_at": now + 60_000,
        "nonce": "pap_http_nonce_0001",
    }, source_key.private_bytes_raw())

    dispatched = client.post("/api/v1/pap/dispatch", json=envelope, headers=headers)
    assert dispatched.status_code == 200, dispatched.text
    assert dispatched.json()["task"]["target_agent_id"] == "http-mac-node"
    assert len(delivered) == 1

    read_back = client.get("/api/v1/pap/tasks/pap_http_task_0001", headers=headers)
    assert read_back.status_code == 200
    assert read_back.json()["task"]["status"] == "dispatched"
    assert "envelope_json" not in read_back.text

    callback = sign_envelope({
        "pap_version": "1.0",
        "task_id": "pap_http_task_0001",
        "source_product": "mac-node",
        "target_capability": CALLBACK_CAPABILITY,
        "payload": {"status": "succeeded", "result": {"text": "ok"}},
        "issued_at": now - 1_000,
        "expires_at": now + 60_000,
        "nonce": "pap_http_callback_0001",
    }, target_key.private_bytes_raw())
    completed = client.post("/api/v1/pap/callback", json=callback, headers=headers)
    assert completed.status_code == 200, completed.text
    assert completed.json()["task"]["status"] == "succeeded"

    assert client.get("/api/v1/pap/agents").status_code == 401
    assert client.post("/api/v1/pap/dispatch", json=envelope).status_code == 401
