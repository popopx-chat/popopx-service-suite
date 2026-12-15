# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The PAP delivery transport: pinned addresses, no redirects, no SSRF.

Registration validates the endpoint's shape; the *delivery* fetcher resolves it
again and refuses metadata/link-local answers, private answers without the
operator opt-in, and redirects. The tests drive the real
:func:`app.connectors.request_pinned` path with the resolver and the socket
connection replaced, so the refusals are proven without touching the network.
"""

from __future__ import annotations

import pytest

crypto_ed25519 = pytest.importorskip(
    "cryptography.hazmat.primitives.asymmetric.ed25519",
    reason="PAP signatures need the 'cryptography' wheel",
)

from app import connectors
from app.database import Database
from app.pap import PapService, encode_public_key, sign_envelope
from app.pap.transport import PapTransportError, pinned_fetcher

NOW = 1_793_000_001_000


class FakeResponse:
    def __init__(self, status=200, body=b'{"accepted":true}'):
        self.status = status
        self._body = body

    def read(self, limit):
        return self._body[:limit]

    def getheaders(self):
        return [("Content-Type", "application/json")]


class FakeConnection:
    instances = []

    def __init__(self, endpoint, address, status=200):
        self.endpoint = endpoint
        self.address = address
        self.status = status
        self.request_args = None
        self.closed = False
        FakeConnection.instances.append(self)

    def request(self, method, target, body=None, headers=None):
        self.request_args = (method, target, body, dict(headers or {}))

    def getresponse(self):
        return FakeResponse(status=self.status)

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def fake_dialer(monkeypatch):
    FakeConnection.instances = []
    monkeypatch.setattr(
        connectors,
        "_pinned_connection",
        lambda endpoint, address, timeout: FakeConnection(endpoint, address),
    )
    yield


def resolver_for(addresses, calls=None):
    def resolve(host, port):
        if calls is not None:
            calls.append((host, port))
        return tuple(addresses)
    return resolve


def test_a_literal_metadata_endpoint_is_refused_by_the_transport():
    fetch = pinned_fetcher()

    with pytest.raises(PapTransportError) as caught:
        fetch("POST", "https://169.254.169.254/latest/meta-data", {}, b"{}")

    assert caught.value.code == "ssrf_blocked"
    assert FakeConnection.instances == []


def test_one_private_answer_refuses_the_whole_endpoint(monkeypatch):
    monkeypatch.setattr(
        connectors, "_resolve", resolver_for(["93.184.216.34", "10.0.0.5"])
    )

    with pytest.raises(PapTransportError) as caught:
        pinned_fetcher()("POST", "https://agent.example/pap", {}, b"{}")

    assert caught.value.code == "ssrf_blocked"
    assert FakeConnection.instances == []


def test_a_private_resolution_needs_the_opt_in_but_is_then_pinned(monkeypatch):
    calls = []
    monkeypatch.setattr(connectors, "_resolve", resolver_for(["10.1.2.3"], calls))

    with pytest.raises(PapTransportError) as caught:
        pinned_fetcher()("POST", "https://agent.example/pap", {}, b"{}")
    assert caught.value.code == "ssrf_blocked"

    status, body = pinned_fetcher(allow_private=True)(
        "POST", "https://agent.example/pap", {"Content-Type": "application/json"}, b"{}"
    )
    assert status == 200 and body == b'{"accepted":true}'
    dialled = FakeConnection.instances[0]
    assert dialled.address == "10.1.2.3"
    assert dialled.endpoint.host == "agent.example"
    assert dialled.request_args[1] == "/pap"
    assert calls == [("agent.example", 443), ("agent.example", 443)]


def test_a_public_endpoint_is_dialled_at_the_validated_address(monkeypatch):
    calls = []
    monkeypatch.setattr(connectors, "_resolve", resolver_for(["93.184.216.34"], calls))

    status, _body = pinned_fetcher()("POST", "https://agent.example/pap", {}, b"{}")

    assert status == 200
    # One resolution, one dialled address: a second lookup could rebind.
    assert calls == [("agent.example", 443)]
    assert FakeConnection.instances[0].address == "93.184.216.34"
    assert FakeConnection.instances[0].endpoint.host == "agent.example"


def test_a_redirect_is_a_named_refusal_not_a_follow(monkeypatch):
    monkeypatch.setattr(connectors, "_resolve", resolver_for(["93.184.216.34"]))
    monkeypatch.setattr(
        connectors,
        "_pinned_connection",
        lambda endpoint, address, timeout: FakeConnection(endpoint, address, status=302),
    )

    with pytest.raises(PapTransportError) as caught:
        pinned_fetcher()("POST", "https://agent.example/pap", {}, b"{}")

    assert caught.value.code == "redirect_refused"
    assert len(FakeConnection.instances) == 1


def test_the_scheduler_records_the_stable_ssrf_code(monkeypatch, tmp_path):
    monkeypatch.setattr(
        connectors, "_resolve", resolver_for(["169.254.169.254"])
    )
    source_key = crypto_ed25519.Ed25519PrivateKey.generate()
    target_key = crypto_ed25519.Ed25519PrivateKey.generate()
    db = Database(tmp_path / "pap_ssrf.db")
    try:
        service = PapService(db, fetcher=pinned_fetcher(), clock=lambda: NOW)
        service.register(
            {
                "agent_id": "bot-studio-1",
                "product": "bot-studio",
                "public_key": encode_public_key(source_key.public_key().public_bytes_raw()),
                "capabilities": ["bot-studio.bot.execute"],
                "endpoint": "https://bot-studio.example/pap",
            },
            now_ms_value=NOW,
        )
        service.register(
            {
                "agent_id": "mac-node-1",
                "product": "mac-node",
                "public_key": encode_public_key(target_key.public_key().public_bytes_raw()),
                "capabilities": ["mac-node.llm.inference"],
                "endpoint": "https://agent.example/pap",
            },
            now_ms_value=NOW,
        )
        envelope = sign_envelope(
            {
                "pap_version": "1.0",
                "task_id": "pap_ssrf_task_0001",
                "source_product": "bot-studio",
                "target_capability": "mac-node.llm.inference",
                "payload": {"model": "popopx-small"},
                "issued_at": NOW - 1_000,
                "expires_at": NOW + 60_000,
                "nonce": "pap_ssrf_nonce_0001",
            },
            source_key.private_bytes_raw(),
        )

        result = service.dispatch(envelope, now_ms_value=NOW)

        assert result["task"]["status"] == "delivery_failed"
        attempt = result["task"]["error"]["attempts"][0]
        assert attempt["outcome"] == "network_error"
        assert attempt["error"] == "ssrf_blocked"
    finally:
        db.close()
