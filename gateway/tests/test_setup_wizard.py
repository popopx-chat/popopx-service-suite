# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The browser setup wizard: cold start, token gate, atomic .env, permanent lock.

These tests drive the real thin application through Starlette's ``TestClient``
(host ``testclient``, i.e. *not* loopback, so the setup-token gate is always
exercised), and they assert the two boundaries the feature promises: an
unconfigured boot answers ``503 setup_required`` everywhere except the wizard,
and a configured deployment behaves exactly as it did before Setup Mode
existed.
"""

import json
import os
import stat
from pathlib import Path

import pytest

from app import __version__, setup_mode
from app.config import parse_dotenv

pytest.importorskip("fastapi")
from starlette.testclient import TestClient  # noqa: E402

PORT = 8787
LAN = "192.0.2.9"
ROOT = Path(__file__).resolve().parents[2]


def _clean_env(monkeypatch):
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)


# ── cold start: the decision and the thin app ───────────────────────────────


def test_unconfigured_boot_enters_setup_mode(tmp_path, monkeypatch):
    _clean_env(monkeypatch)
    env_file = tmp_path / "absent.env"
    source, used = setup_mode.load_env_source(env_file)
    decision = setup_mode.decide(source)
    assert used is None
    assert decision["setup"] is True
    assert set(decision["gaps"]) == {"admin_token", "public_base_url"}


def test_configured_env_with_production_base_stays_on_the_legacy_path(tmp_path, monkeypatch):
    _clean_env(monkeypatch)
    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_ADMIN_TOKEN=%s\nPOPOPX_PUBLIC_BASE_URL=https://suite.example.test\n" % ("a" * 40),
        encoding="utf-8",
    )
    source, used = setup_mode.load_env_source(env_file)
    assert used == env_file
    assert setup_mode.decide(source)["setup"] is False


def test_setup_app_gates_everything_except_the_wizard(wizard_client):
    client = wizard_client["client"]

    redirect = client.get("/", follow_redirects=False)
    assert redirect.status_code == 302
    assert redirect.headers["location"] == "/setup"

    page = client.get("/setup")
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assert page.headers.get("cache-control") == "no-store"
    assert page.headers.get("content-security-policy", "").startswith("default-src")

    health = client.get("/healthz")
    assert health.status_code == 200 and health.json()["setup_mode"] is True
    ready = client.get("/health/ready")
    assert ready.status_code == 200 and ready.json()["ready"] is False

    for verb, path in (
        ("GET", "/api/v1/status"),
        ("POST", "/api/v1/admin/settings"),
        ("GET", "/api/v1/business/merchant"),
        ("GET", "/definitely-not-a-route"),
    ):
        response = client.request(verb, path)
        assert response.status_code == 503, (verb, path, response.status_code)
        body = response.json()
        assert body["error"] == "setup_required"
        assert body["setup_url"] == "/setup"


def test_status_payload_carries_no_secret(wizard_client):
    state = wizard_client["state"]
    response = wizard_client["client"].get("/api/v1/setup/status")
    assert response.status_code == 200
    body = response.json()
    assert body["setup_mode"] is True and body["initialized"] is False
    assert body["lan_ip"] == LAN
    # cloudflared/nginx are fixture-injected; `local_node` is re-probed against
    # the live host per request (a developer Mac may legitimately run a node on
    # 5225), so only its presence and type are pinned here — the probe's two
    # outcomes are proven by app.setup_mode's own self-test.
    probes = dict(body["probes"])
    assert isinstance(probes.pop("local_node"), bool)
    assert probes == {"cloudflared": False, "nginx": True}
    assert body["token_required"] is True
    assert body["privacy_no_ip_log"] is True
    assert state.token is not None and state.token not in response.text


def test_a_wrong_setup_token_is_refused_and_writes_nothing(wizard_client):
    client = wizard_client["client"]
    env_file = wizard_client["dir"] / ".env"
    response = client.post(
        "/api/v1/setup/apply",
        json={"mode": "lan"},
        headers={"x-setup-token": "wrong"},
    )
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_setup_token"
    assert not env_file.exists()


def test_the_setup_token_may_travel_in_the_body(wizard_client):
    client = wizard_client["client"]
    state = wizard_client["state"]
    response = client.post(
        "/api/v1/setup/apply",
        json={"mode": "bogus", "setup_token": state.token},
    )
    # The code was accepted; the mode was not — that is a 400, not a 401.
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_mode"


def test_apply_is_atomic_0600_and_boots_through_the_real_loader(wizard_client):
    client = wizard_client["client"]
    state = wizard_client["state"]
    directory = wizard_client["dir"]
    env_file = directory / ".env"
    response = client.post(
        "/api/v1/setup/apply",
        json={"mode": "lan"},
        headers={"x-setup-token": state.token},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["ok"] is True and body["mode"] == "lan"
    assert body["public_base_url"] == "http://%s:%d" % (LAN, PORT)
    assert body["privacy_no_ip_log"] is True
    assert body["admin_token_generated"] is True
    assert len(body["admin_token"]) == 64
    assert body["backup"] is None

    assert env_file.is_file()
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    written = parse_dotenv(env_file)
    template_keys = {key for key, _ in setup_mode.template_pairs(ROOT / ".env.example")}
    assert template_keys <= set(written)
    assert written["POPOPX_GATEWAY_HOST"] == "0.0.0.0"
    assert written["POPOPX_GATEWAY_PORT"] == str(PORT)
    assert written["POPOPX_PUBLIC_BASE_URL"] == "http://%s:%d" % (LAN, PORT)
    assert written["POPOPX_ADMIN_TOKEN"] == body["admin_token"]
    assert written["POPOPX_PRIVACY_NO_IP_LOG"] == "true"

    state_file = directory / setup_mode.STATE_FILENAME
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted.get("completed") is True
    assert "setup_token" not in persisted

    assert state.completed is True and state.token is None


def test_apply_persists_installer_exported_payment_credentials(wizard_client, monkeypatch):
    client = wizard_client["client"]
    state = wizard_client["state"]
    env_file = wizard_client["dir"] / ".env"
    fixture_values = {
        "POPOPX_CRYPTO_ENGINE_PORT": "5005",
        "POPOPX_CRYPTO_GATEWAY_URL": "http://127.0.0.1:5005",
        "POPOPX_CRYPTO_GATEWAY_API_KEY": "fixture-api-" + "a" * 54,
        "POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET": "fixture-webhook-" + "b" * 49,
        "POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET": "fixture-payout-" + "c" * 33,
        "POPOPX_CRYPTO_GATEWAY_ADMIN_USER": "admin",
        "POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS": "USDT-TRC20,USDT-POLYGON,BTC,LTC",
    }
    assert set(fixture_values) == set(setup_mode.LOCAL_PAYMENT_ENV_KEYS)
    for key, value in fixture_values.items():
        monkeypatch.setenv(key, value)
    response = client.post(
        "/api/v1/setup/apply",
        json={"mode": "lan"},
        headers={"x-setup-token": state.token},
    )
    assert response.status_code == 200, response.text
    for value in fixture_values.values():
        if value not in ("5005", "admin", "USDT-TRC20,USDT-POLYGON,BTC,LTC"):
            assert value not in response.text
    written = parse_dotenv(env_file)
    for key, value in fixture_values.items():
        assert written[key] == value


def test_a_second_apply_is_permanently_locked(wizard_client):
    client = wizard_client["client"]
    state = wizard_client["state"]
    env_file = wizard_client["dir"] / ".env"
    first = client.post(
        "/api/v1/setup/apply", json={"mode": "lan"}, headers={"x-setup-token": state.token}
    )
    assert first.status_code == 200, first.text
    before = env_file.read_bytes()

    second = client.post(
        "/api/v1/setup/apply", json={"mode": "lan"}, headers={"x-setup-token": "even-the-right-one"}
    )
    assert second.status_code == 403
    assert second.json()["error"] == "setup_already_completed"
    assert env_file.read_bytes() == before


def test_public_domain_mode_composes_a_production_env(monkeypatch, tmp_path):
    _clean_env(monkeypatch)
    from app.setup_app import create_setup_app

    directory = tmp_path / "prod"
    directory.mkdir()
    state = setup_mode.SetupState.load_or_create(directory)
    app = create_setup_app(
        state=state,
        root=ROOT,
        env_target=directory / ".env",
        host="127.0.0.1",
        port=PORT,
        lan_address=None,
        version="1.2.0",
        on_complete=lambda: None,
    )
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post(
        "/api/v1/setup/apply",
        json={"mode": "public_domain", "public_url": "https://Shop.Example.test/"},
        headers={"x-setup-token": state.token},
    )
    assert response.status_code == 200, response.text
    written = parse_dotenv(directory / ".env")
    assert written["POPOPX_ENV"] == "production"
    assert written["POPOPX_PUBLIC_BASE_URL"] == "https://shop.example.test"
    assert written["POPOPX_ALLOWED_HOSTS"] == "shop.example.test"
    assert written["POPOPX_TRUSTED_PROXIES"] == "127.0.0.1"
    assert written["POPOPX_GATEWAY_HOST"] == "127.0.0.1"


def test_loopback_passwordless_is_exact():
    from types import SimpleNamespace

    from app.setup_app import _peer_may_skip_token

    def request(host, headers):
        return SimpleNamespace(
            client=SimpleNamespace(host=host),
            headers={k.lower(): v for k, v in headers.items()},
        )

    assert _peer_may_skip_token(request("127.0.0.1", {})) is True
    assert _peer_may_skip_token(request("::1", {})) is True
    assert _peer_may_skip_token(request("10.1.2.3", {})) is False
    assert _peer_may_skip_token(request("testclient", {})) is False
    # A proxied request is never "local", even when the socket is.
    assert _peer_may_skip_token(request("127.0.0.1", {"x-forwarded-for": "5.6.7.8"})) is False
    assert _peer_may_skip_token(request("127.0.0.1", {"X-Real-IP": "5.6.7.8"})) is False


# ── the configured gateway keeps its old shape (zero regression) ────────────


def test_configured_gateway_answers_the_setup_remnants_without_opening_anything(gateway_client):
    client = gateway_client["client"]

    page = client.get("/setup", follow_redirects=False)
    assert page.status_code == 302
    assert page.headers["location"] == "/"

    status = client.get("/api/v1/setup/status")
    assert status.status_code == 200
    body = status.json()
    assert body == {"ok": True, "setup_mode": False, "initialized": True, "version": __version__}

    locked = client.post("/api/v1/setup/apply", json={"mode": "lan"})
    assert locked.status_code == 403
    assert locked.json()["error"] == "setup_already_completed"

    # And the business surface still demands its credential: Setup Mode did
    # not widen the normal gate.
    business = client.get("/api/v1/business/merchant")
    assert business.status_code == 401


def test_gateway_client_admin_token_still_opens_the_console(gateway_client):
    response = gateway_client["client"].get(
        "/api/v1/status", headers=gateway_client["root"]
    )
    assert response.status_code == 200


def test_the_example_template_documents_the_wizard_keys():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "POPOPX_CLOUDFLARED_TOKEN=",
        "POPOPX_CLOUDFLARED_MODE=",
        "POPOPX_BTCPAY_STORE_URL=",
        "POPOPX_BTCPAY_STORE_ID=",
        "POPOPX_BTCPAY_API_KEY=",
        "POPOPX_BTCPAY_PUBLIC_URL=",
        "POPOPX_BTCPAY_PROVISION_ADMIN_KEY=",
        "POPOPX_PRIVACY_NO_IP_LOG=",
    ):
        assert key in text, key
    keys = {
        line.split("=", 1)[0]
        for line in text.splitlines()
        if line and not line.startswith("#") and "=" in line and line.startswith("POPOPX_")
    }
    assert len(keys) == 110
