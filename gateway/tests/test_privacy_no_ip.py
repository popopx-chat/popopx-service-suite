# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Zero-IP-Retention privacy mode (``POPOPX_PRIVACY_NO_IP_LOG``).

Three boundaries are asserted here, and none of them by inspecting the
middleware's own code:

* a *handler* driven through a real FastAPI app sees ``0.0.0.0:0`` and cannot
  read ``X-Forwarded-For`` / ``CF-Connecting-IP`` even when the caller sent
  them and the transport reports a real peer (the ``TestClient`` is given a
  concrete ``client=`` tuple, which lands in ``scope["client"]`` exactly like
  a socket peer);
* the *real gateway* mounts the layer outermost, exposes the switch in
  ``/api/v1/diagnostics``, and its loopback-only catalog rule keeps working
  with the address erased (the pre-redaction loopback fact is what the rule
  consults);
* ``false`` (the legacy posture) is byte-for-byte the old behavior.
"""

import os

import pytest

from app.privacy_mode import (
    REDACTED_CLIENT,
    SCOPE_LOOPBACK_KEY,
    SCOPE_REDACTED_KEY,
    PrivacyNoIpMiddleware,
    redact_scope,
)

ADMIN_TOKEN = "pytest-admin-token-0123456789abcdef"


def _clean_env(monkeypatch):
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)


def _probe_app(enabled: bool):
    fastapi = pytest.importorskip("fastapi")
    from fastapi import Request

    app = fastapi.FastAPI()

    @app.get("/__whoami")
    async def whoami(request: Request):
        return {
            "host": request.client.host if request.client else None,
            "port": request.client.port if request.client else None,
            "xff": request.headers.get("x-forwarded-for"),
            "cf": request.headers.get("cf-connecting-ip"),
            "real": request.headers.get("x-real-ip"),
            "proto": request.headers.get("x-forwarded-proto"),
            "host_header": request.headers.get("host"),
        }

    app.add_middleware(PrivacyNoIpMiddleware, enabled=enabled)
    return app


# ── the handler's view through a real HTTP stack ────────────────────────────


def test_default_true_hands_handlers_a_placeholder_peer_and_no_ip_headers():
    from starlette.testclient import TestClient

    client = TestClient(_probe_app(enabled=True), client=("203.0.113.9", 44321))
    response = client.get(
        "/__whoami",
        headers={
            "x-forwarded-for": "6.6.6.6, 10.0.0.2",
            "cf-connecting-ip": "8.8.8.8",
            "x-real-ip": "9.9.9.9",
            "x-forwarded-proto": "https",
            "host": "shop.example.test",
        },
    )
    assert response.status_code == 200
    assert response.json() == {
        "host": "0.0.0.0",
        "port": 0,
        "xff": None,
        "cf": None,
        "real": None,
        # Protocol/host headers must survive: Host validation and HMACs
        # behind a tunnel depend on them.
        "proto": "https",
        "host_header": "shop.example.test",
    }


def test_disabled_mode_preserves_the_legacy_view_byte_for_byte():
    from starlette.testclient import TestClient

    client = TestClient(_probe_app(enabled=False), client=("203.0.113.9", 44321))
    response = client.get(
        "/__whoami",
        headers={"x-forwarded-for": "6.6.6.6, 10.0.0.2", "cf-connecting-ip": "8.8.8.8"},
    )
    assert response.json() == {
        "host": "203.0.113.9",
        "port": 44321,
        "xff": "6.6.6.6, 10.0.0.2",
        "cf": "8.8.8.8",
        "real": None,
        "proto": None,
        "host_header": "testserver",
    }


def test_websocket_scopes_are_redacted_before_the_application_runs():
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope)

    scope = {
        "type": "websocket",
        "client": ("198.51.100.7", 5000),
        "headers": [(b"x-forwarded-for", b"6.6.6.6"), (b"host", b"gw.example.test")],
    }

    async def receive():
        return {"type": "websocket.connect"}

    async def send(_message):
        return None

    import asyncio

    asyncio.run(PrivacyNoIpMiddleware(inner)(scope, receive, send))
    assert seen[0]["client"] == REDACTED_CLIENT
    assert seen[0]["headers"] == [(b"host", b"gw.example.test")]
    assert seen[0][SCOPE_REDACTED_KEY] is True and seen[0][SCOPE_LOOPBACK_KEY] is False


def test_lifespan_scopes_are_not_touched():
    scope = {"type": "lifespan"}
    assert redact_scope(scope) is False
    assert "client" not in scope and SCOPE_REDACTED_KEY not in scope


# ── the real gateway: wiring, diagnostics and the loopback rule ─────────────


def test_the_real_gateway_mounts_the_privacy_layer_outermost(gateway_client):
    from app.privacy_mode import PrivacyNoIpMiddleware as Layer

    app = gateway_client["app"]
    assert app.user_middleware, "no middleware at all?"
    assert app.user_middleware[0].cls is Layer, (
        "the privacy layer must be added last so it wraps admin_gate, HostOrigin "
        "and the router; first entry in user_middleware is the outermost"
    )


def test_the_real_gateway_reports_the_switch_in_diagnostics(gateway_client):
    response = gateway_client["client"].get(
        "/api/v1/diagnostics", headers=gateway_client["root"]
    )
    assert response.status_code == 200
    cfg = response.json()["config"]
    assert cfg["privacy_no_ip_log"] is True


def _gateway_with_local_catalog_writes(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=svc-pytest\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_CATALOG_LOCAL_WRITES=1\n"
        % (tmp_path / "gateway.db", ADMIN_TOKEN),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    _clean_env(monkeypatch)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))
    config = load_config()
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    return TestClient, app, gateway


def test_catalog_local_writes_consult_the_pre_redaction_loopback_fact(
    tmp_path, monkeypatch
):
    TestClient, app, gateway = _gateway_with_local_catalog_writes(tmp_path, monkeypatch)
    try:
        headers = {"X-Admin-Token": ADMIN_TOKEN}
        # A loopback peer: privacy mode erases the address, but the catalog's
        # default loopback rule must still accept the operator's write (the
        # discriminator is 403 local_writes_only vs the body-validation 400).
        local = TestClient(app, client=("127.0.0.1", 40000))
        accepted = local.post("/api/catalog/services", json={}, headers=headers)
        assert accepted.status_code != 403, accepted.text
        assert accepted.json().get("error") != "local_writes_only"

        # A remote peer stays refused — the flag is a fact about the socket,
        # not a blanket pass.
        remote = TestClient(app, client=("198.51.100.7", 40000))
        refused = remote.post("/api/catalog/services", json={}, headers=headers)
        assert refused.status_code == 403
        assert refused.json()["error"] == "local_writes_only"
    finally:
        gateway.db.close()


# ── config parsing ──────────────────────────────────────────────────────────


def _load_with(tmp_path, monkeypatch, extra=""):
    env_file = tmp_path / "p.env"
    env_file.write_text(
        "POPOPX_ADMIN_TOKEN=%s\nPOPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n%s"
        % (ADMIN_TOKEN, extra),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    _clean_env(monkeypatch)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))
    from app.config import load_config

    return load_config()


def test_the_switch_defaults_on(tmp_path, monkeypatch):
    assert _load_with(tmp_path, monkeypatch).privacy_no_ip_log is True


def test_the_switch_reads_an_explicit_off(tmp_path, monkeypatch):
    config = _load_with(tmp_path, monkeypatch, "POPOPX_PRIVACY_NO_IP_LOG=0\n")
    assert config.privacy_no_ip_log is False
    assert "privacy=legacy-ip" in config.redacted_summary()


def test_an_unreadable_flag_is_refused(tmp_path, monkeypatch):
    from app.config import ConfigError

    with pytest.raises(ConfigError) as excinfo:
        _load_with(tmp_path, monkeypatch, "POPOPX_PRIVACY_NO_IP_LOG=banana\n")
    assert "POPOPX_PRIVACY_NO_IP_LOG" in str(excinfo.value)


def test_the_template_documents_the_switch():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / ".env.example").read_text(encoding="utf-8")
    assert "\nPOPOPX_PRIVACY_NO_IP_LOG=true\n" in text


# ── the wizard surface, through the thin setup app ─────────────────────────


def test_the_wizard_status_carries_the_recommended_privacy_default(wizard_client):
    body = wizard_client["client"].get("/api/v1/setup/status").json()
    assert body["privacy_no_ip_log"] is True


def test_the_wizard_writes_privacy_true_by_default(wizard_client):
    from app.config import parse_dotenv

    response = wizard_client["client"].post(
        "/api/v1/setup/apply",
        json={"mode": "lan"},
        headers={"x-setup-token": wizard_client["state"].token},
    )
    assert response.status_code == 200, response.text
    assert response.json()["privacy_no_ip_log"] is True
    written = parse_dotenv(wizard_client["dir"] / ".env")
    assert written["POPOPX_PRIVACY_NO_IP_LOG"] == "true"


def test_the_wizard_can_turn_the_switch_off_explicitly(wizard_client):
    from app.config import parse_dotenv

    response = wizard_client["client"].post(
        "/api/v1/setup/apply",
        json={"mode": "lan", "privacy_no_ip_log": False},
        headers={"x-setup-token": wizard_client["state"].token},
    )
    assert response.status_code == 200, response.text
    assert response.json()["privacy_no_ip_log"] is False
    written = parse_dotenv(wizard_client["dir"] / ".env")
    assert written["POPOPX_PRIVACY_NO_IP_LOG"] == "false"


def test_a_non_boolean_privacy_flag_is_refused_and_writes_nothing(wizard_client):
    env_file = wizard_client["dir"] / ".env"
    response = wizard_client["client"].post(
        "/api/v1/setup/apply",
        json={"mode": "lan", "privacy_no_ip_log": "yes"},
        headers={"x-setup-token": wizard_client["state"].token},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_privacy_no_ip_log"
    assert not env_file.exists()
