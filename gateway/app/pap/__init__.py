# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""PAP v1 — the POPOPX Agent Protocol registry and cross-product scheduler.

Public surface: :class:`PapService` (registration, dispatch, task state and
result callbacks), the envelope contract in :mod:`app.pap.envelope`, and the
constant vocabulary both halves share. ``docs/PAP-PROTOCOL-V1.md`` is the
bilingual wire specification the other two repositories implement against.

The package is stdlib-only at import; real Ed25519 verification lazy-imports
``cryptography`` so the wheel-less self-test tier can still exercise the
registry, routing and time rules.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, List

from .envelope import (
    CALLBACK_CAPABILITY,
    ENVELOPE_FIELDS,
    MAX_CLOCK_SKEW_MS,
    MAX_ENVELOPE_LIFETIME_MS,
    MAX_PAYLOAD_BYTES,
    PAP_VERSION,
    SOURCE_PRODUCTS,
    PapCryptoUnavailable,
    PapError,
    canonical_json,
    encode_public_key,
    encode_signature,
    sign_envelope,
    signing_preimage,
    validate_envelope,
    verify_signature,
)
from .scheduler import (
    AGENT_DEGRADED_WINDOW_MS,
    AGENT_HEALTHY_WINDOW_MS,
    CIRCUIT_FAILURE_THRESHOLD,
    PapService,
    health_for,
    normalize_capabilities,
    validate_endpoint,
)

__all__ = [
    "CALLBACK_CAPABILITY",
    "PAP_VERSION",
    "PapCryptoUnavailable",
    "PapError",
    "PapService",
    "SOURCE_PRODUCTS",
    "self_test",
]


def self_test() -> List[str]:
    """The protocol's facts: canonical bytes, refusals, health, routing, replay."""
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("pap self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except PapError as exc:
            if exc.code != code:
                raise AssertionError(
                    "pap self_test: %s raised %s, expected %s" % (name, exc.code, code)
                ) from None
        else:
            raise AssertionError("pap self_test: %s was accepted" % name)
        checks.append(name)

    now = 1_793_000_001_000

    def unsigned(task_id: str = "pap_selftest_0001", **overrides: Any) -> Dict[str, Any]:
        fields: Dict[str, Any] = {
            "pap_version": "1.0",
            "task_id": task_id,
            "source_product": "bot-studio",
            "target_capability": "mac-node.llm.inference",
            "payload": {"model": "popopx-small", "max_tokens": 64},
            "issued_at": now - 1_000,
            "expires_at": now + 60_000,
            "nonce": "selftest_nonce_0001",
        }
        fields.update(overrides)
        return fields

    def valid(**overrides: Any) -> Dict[str, Any]:
        fields = unsigned(**overrides)
        if "signature" not in fields:
            fields["signature"] = encode_signature(bytes(64))
        return fields

    # ── the canonical bytes ─────────────────────────────────────────────────
    check("the_protocol_version_is_1_0", PAP_VERSION == "1.0")
    check("the_source_products_are_the_four_named_ones",
          SOURCE_PRODUCTS == ("bot-studio", "service-suite", "mac-node", "client"))
    check("the_envelope_has_exactly_nine_fields",
          ENVELOPE_FIELDS == ("pap_version", "task_id", "source_product", "target_capability",
                              "payload", "issued_at", "expires_at", "nonce", "signature"))
    check("canonical_json_sorts_keys",
          canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}')
    check("canonical_json_keeps_unicode_literal",
          canonical_json({"k": "中"}) == b'{"k":"\xe4\xb8\xad"}')
    check("canonical_json_has_no_insignificant_whitespace",
          canonical_json({"a": [1, 2], "b": {"c": True}}) == b'{"a":[1,2],"b":{"c":true}}')
    check("the_signing_preimage_carries_the_domain_prefix",
          signing_preimage(valid()).startswith(b"popopx.pap.v1\n"))
    check("the_signing_preimage_excludes_the_signature",
          b"signature" not in signing_preimage(valid()))

    # ── envelope validation ─────────────────────────────────────────────────
    check("a_valid_envelope_is_accepted",
          validate_envelope(valid(), now_ms_value=now)["task_id"] == "pap_selftest_0001")
    missing = valid()
    del missing["nonce"]
    refuses("a_missing_field_is_refused", "envelope_field_missing",
            lambda: validate_envelope(missing, now_ms_value=now))
    over = valid(extra="x")
    refuses("an_unknown_field_is_refused", "envelope_field_unknown",
            lambda: validate_envelope(over, now_ms_value=now))
    refuses("an_unsupported_version_is_refused", "pap_version_unsupported",
            lambda: validate_envelope(valid(pap_version="2.0"), now_ms_value=now))
    refuses("an_unknown_source_product_is_refused", "source_product_unknown",
            lambda: validate_envelope(valid(source_product="unknown-product"), now_ms_value=now))
    refuses("a_float_payload_is_refused", "payload_float_refused",
            lambda: validate_envelope(valid(payload={"value": 1.5}), now_ms_value=now))
    refuses("a_non_string_payload_key_is_refused", "payload_key_invalid",
            lambda: validate_envelope(valid(payload={1: "x"}), now_ms_value=now))
    refuses("an_oversized_payload_is_refused", "payload_too_large",
            lambda: validate_envelope(valid(payload={"x": "a" * MAX_PAYLOAD_BYTES}), now_ms_value=now))
    deep: Any = {"leaf": 1}
    for _ in range(14):
        deep = {"n": deep}
    refuses("a_deeply_nested_payload_is_refused", "payload_too_deep",
            lambda: validate_envelope(valid(payload=deep), now_ms_value=now))
    refuses("an_overlong_lifetime_is_refused", "envelope_lifetime_invalid",
            lambda: validate_envelope(
                valid(issued_at=now, expires_at=now + MAX_ENVELOPE_LIFETIME_MS + 1), now_ms_value=now))
    refuses("an_expired_envelope_is_refused", "envelope_expired",
            lambda: validate_envelope(valid(issued_at=now - 60_000, expires_at=now), now_ms_value=now))
    refuses("an_envelope_issued_too_far_ahead_is_refused", "envelope_issued_in_future",
            lambda: validate_envelope(
                valid(issued_at=now + MAX_CLOCK_SKEW_MS + 1,
                      expires_at=now + MAX_CLOCK_SKEW_MS + 61_000), now_ms_value=now))
    refuses("a_boolean_timestamp_is_refused", "envelope_field_invalid",
            lambda: validate_envelope(valid(issued_at=True), now_ms_value=now))
    refuses("a_reversed_lifetime_is_refused", "envelope_lifetime_invalid",
            lambda: validate_envelope(valid(issued_at=now, expires_at=now - 1), now_ms_value=now))
    refuses("a_malformed_signature_is_refused", "signature_invalid",
            lambda: validate_envelope(valid(signature="AAAA"), now_ms_value=now))
    refuses("a_malformed_task_id_is_refused", "task_id_invalid",
            lambda: validate_envelope(valid(task_id="x"), now_ms_value=now))
    refuses("a_malformed_nonce_is_refused", "nonce_invalid",
            lambda: validate_envelope(valid(nonce="short"), now_ms_value=now))

    # ── callback payload ────────────────────────────────────────────────────
    from .envelope import normalize_callback_payload

    check("a_callback_with_a_result_is_accepted",
          normalize_callback_payload({"status": "succeeded", "result": {"text": "ok"}})["status"] == "succeeded")
    refuses("a_callback_with_an_unknown_status_is_refused", "callback_status_invalid",
            lambda: normalize_callback_payload({"status": "maybe"}))
    refuses("a_failed_callback_without_an_error_is_refused", "callback_payload_invalid",
            lambda: normalize_callback_payload({"status": "failed"}))
    refuses("a_callback_with_an_unknown_field_is_refused", "callback_payload_invalid",
            lambda: normalize_callback_payload({"status": "succeeded", "contact_id": 7}))
    refuses("a_callback_error_is_closed", "callback_payload_invalid",
            lambda: normalize_callback_payload(
                {"status": "failed", "error": {"code": "x", "detail": "", "ip": "10.0.0.1"}}))

    # ── capabilities and endpoints ──────────────────────────────────────────
    check("capabilities_are_deduplicated_in_order",
          normalize_capabilities(["mac-node.llm.inference", "service-suite.config.store",
                                  "mac-node.llm.inference"])
          == ["mac-node.llm.inference", "service-suite.config.store"])
    refuses("an_empty_capability_list_is_refused", "capabilities_invalid",
            lambda: normalize_capabilities([]))
    refuses("a_capability_with_one_segment_is_refused", "capability_invalid",
            lambda: normalize_capabilities(["inference"]))
    check("an_https_endpoint_is_accepted",
          validate_endpoint("https://mac-node.example/pap/task") == "https://mac-node.example/pap/task")
    check("an_http_loopback_endpoint_is_accepted",
          validate_endpoint("http://127.0.0.1:8091/pap/task").startswith("http://127.0.0.1"))
    check("an_http_private_endpoint_is_accepted",
          validate_endpoint("http://192.168.1.20:8091/pap").startswith("http://192.168.1.20"))
    refuses("a_public_http_endpoint_is_refused", "endpoint_invalid",
            lambda: validate_endpoint("http://mac-node.example/pap"))
    refuses("a_link_local_endpoint_is_refused", "endpoint_invalid",
            lambda: validate_endpoint("http://169.254.169.254/latest/meta-data"))
    refuses("an_endpoint_with_credentials_is_refused", "endpoint_invalid",
            lambda: validate_endpoint("https://user:pass@mac-node.example/pap"))
    refuses("an_endpoint_with_a_fragment_is_refused", "endpoint_invalid",
            lambda: validate_endpoint("https://mac-node.example/pap#x"))
    refuses("an_endpoint_with_whitespace_is_refused", "endpoint_invalid",
            lambda: validate_endpoint("https://mac-node.example/ pap"))

    # ── derived health ──────────────────────────────────────────────────────
    check("a_fresh_heartbeat_is_healthy", health_for(now, now) == "healthy")
    check("one_millisecond_past_the_window_is_degraded",
          health_for(now, now + AGENT_HEALTHY_WINDOW_MS + 1) == "degraded")
    check("past_the_grace_window_is_offline",
          health_for(now, now + AGENT_DEGRADED_WINDOW_MS + 1) == "offline")
    check("a_node_that_never_heartbeat_is_unknown", health_for(None, now) == "unknown")
    check("a_heartbeat_from_the_future_is_not_penalised", health_for(now + 5_000, now) == "healthy")

    # ── registry, capability view and the circuit state ─────────────────────
    from app.database import Database

    public_key = encode_public_key(bytes(range(32)))
    other_key = encode_public_key(bytes(reversed(range(32))))

    def registration(agent_id: str = "mac-node-1", product: str = "mac-node",
                     key: str = public_key, capabilities: Any = None,
                     endpoint: str = "https://mac-node.example/pap") -> Dict[str, Any]:
        return {
            "agent_id": agent_id,
            "product": product,
            "public_key": key,
            "capabilities": capabilities or ["mac-node.llm.inference"],
            "endpoint": endpoint,
        }

    with tempfile.TemporaryDirectory(prefix="popopx-pap-selftest-") as tmp:
        db = Database(Path(tmp) / "pap.db")
        try:
            service = PapService(db, clock=lambda: now, fetcher=lambda *args: (200, b"{}"))
            registered = service.register(registration(), now_ms_value=now)
            check("registration_publishes_the_capability",
                  registered["agent"]["capabilities"] == ["mac-node.llm.inference"])
            check("registration_is_the_first_heartbeat",
                  registered["agent"]["health"] == "healthy"
                  and registered["heartbeat_at_ms"] == now)
            again = service.register(registration(), now_ms_value=now + 1_000)
            check("a_re_registration_is_a_heartbeat_not_a_duplicate",
                  again["heartbeat_at_ms"] == now + 1_000
                  and db.scalar("SELECT COUNT(*) FROM pap_agents") == 1)
            refuses("a_product_change_is_refused", "agent_identity_conflict",
                    lambda: service.register(registration(product="bot-studio"), now_ms_value=now))
            refuses("a_key_change_is_refused", "agent_identity_conflict",
                    lambda: service.register(registration(key=other_key), now_ms_value=now))
            refuses("an_unknown_registration_field_is_refused", "register_field_unknown",
                    lambda: service.register(dict(registration(), label="x"), now_ms_value=now))
            refuses("a_short_public_key_is_refused", "public_key_invalid",
                    lambda: service.register(registration(key="AAAA"), now_ms_value=now))
            refuses("a_public_http_endpoint_is_refused_by_registration", "endpoint_invalid",
                    lambda: service.register(
                        registration(endpoint="http://mac-node.example/pap"), now_ms_value=now))

            view = service.capabilities(now_ms_value=now)
            summary = {row["capability"]: row for row in view["capabilities"]}
            check("the_capability_view_lists_the_agent",
                  summary["mac-node.llm.inference"]["dispatchable_agents"] == ["mac-node-1"])

            db.execute("UPDATE pap_agents SET consecutive_failures = ? WHERE agent_id = 'mac-node-1'",
                       (CIRCUIT_FAILURE_THRESHOLD,))
            view = service.capabilities(now_ms_value=now)
            check("an_open_circuit_is_not_dispatchable",
                  view["agents"][0]["circuit"] == "open" and view["agents"][0]["dispatchable"] is False)
            service.register(registration(), now_ms_value=now + 2_000)
            check("a_fresh_registration_closes_the_circuit",
                  service.capabilities(now_ms_value=now + 2_000)["agents"][0]["dispatchable"] is True)
        finally:
            db.close()

    # ── real signatures, routing, replay ────────────────────────────────────
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:  # pragma: no cover — the wheel-less self-test tier
        refuses("signature_verification_without_the_wheel_is_an_honest_503",
                "pap_crypto_unavailable",
                lambda: verify_signature(valid(), public_key))
        return checks

    source_private = Ed25519PrivateKey.generate()
    target_private = Ed25519PrivateKey.generate()
    source_key = encode_public_key(source_private.public_key().public_bytes_raw())
    target_key = encode_public_key(target_private.public_key().public_bytes_raw())
    source_raw = source_private.private_bytes_raw()
    target_raw = target_private.private_bytes_raw()

    vector_fields = {
        "pap_version": "1.0",
        "task_id": "pap_vector_0001",
        "source_product": "bot-studio",
        "target_capability": "mac-node.llm.inference",
        "payload": {"model": "popopx-small", "prompt": "hello", "max_tokens": 64},
        "issued_at": 1793000000000,
        "expires_at": 1793000300000,
        "nonce": "vector_nonce_00000001",
    }
    vector = sign_envelope(vector_fields, bytes(range(32)))
    check("the_published_vector_signature_is_byte_exact",
          vector["signature"] == "oaCvcRH_qEcvBVaXUDZzs1QyjPReHa5eNRC_ke16p4cE8xBZHsektCGfCQ87YasUGmqr_rFNRbR8-4wcNtmLCA"
          and canonical_json(vector).decode("utf-8").startswith(
              '{"expires_at":1793000300000,"issued_at":1793000000000,"nonce":"vector_nonce_00000001"'))
    check("a_valid_signature_verifies",
          verify_signature(sign_envelope(unsigned(), source_raw), source_key) is True)
    tampered = sign_envelope(unsigned(), source_raw)
    tampered["payload"] = {"model": "other"}
    check("a_tampered_payload_does_not_verify", verify_signature(tampered, source_key) is False)
    check("another_key_does_not_verify",
          verify_signature(sign_envelope(unsigned(), source_raw), target_key) is False)

    with tempfile.TemporaryDirectory(prefix="popopx-pap-selftest-e2e-") as tmp:
        db = Database(Path(tmp) / "pap.db")
        delivered: List[Dict[str, Any]] = []

        def fetcher(method: str, url: str, headers: Any, body: bytes) -> Any:
            delivered.append({"url": url, "headers": dict(headers), "body": body})
            return 200, b'{"accepted":true}'

        try:
            service = PapService(db, clock=lambda: now, fetcher=fetcher)
            service.register({
                "agent_id": "bot-studio-1", "product": "bot-studio", "public_key": source_key,
                "capabilities": ["bot-studio.bot.execute"], "endpoint": "https://bot-studio.example/pap",
            }, now_ms_value=now)
            service.register({
                "agent_id": "mac-node-1", "product": "mac-node", "public_key": target_key,
                "capabilities": ["mac-node.llm.inference"], "endpoint": "https://mac-node.example/pap",
            }, now_ms_value=now)

            envelope = sign_envelope(unsigned(), source_raw)
            first = service.dispatch(envelope)
            check("a_signed_envelope_routes_to_the_capable_agent",
                  first["task"]["status"] == "dispatched"
                  and first["task"]["target_agent_id"] == "mac-node-1"
                  and len(delivered) == 1
                  and delivered[0]["headers"]["X-Popopx-Pap-Task"] == "pap_selftest_0001")
            replay = service.dispatch(envelope)
            check("a_byte_identical_dispatch_is_idempotent",
                  replay["idempotent"] is True and len(delivered) == 1
                  and replay["task"]["task_id"] == "pap_selftest_0001")

            callback = sign_envelope(
                unsigned(task_id="pap_selftest_0001", source_product="mac-node",
                         target_capability=CALLBACK_CAPABILITY,
                         payload={"status": "succeeded", "result": {"text": "ok"}},
                         nonce="selftest_callback_0001"),
                target_raw,
            )
            completed = service.callback(callback)
            check("a_signed_callback_completes_the_task",
                  completed["task"]["status"] == "succeeded"
                  and completed["task"]["result"]["result"] == {"text": "ok"})
            repeated = service.callback(callback)
            check("a_repeated_callback_is_a_duplicate",
                  repeated["duplicate"] is True and repeated["task"]["status"] == "succeeded")

            reused_nonce = sign_envelope(
                unsigned(task_id="pap_selftest_0002", nonce="selftest_nonce_0001"), source_raw)
            refuses("a_nonce_reused_on_another_task_is_refused", "replayed_nonce",
                    lambda: service.dispatch(reused_nonce))
        finally:
            db.close()

    return checks
