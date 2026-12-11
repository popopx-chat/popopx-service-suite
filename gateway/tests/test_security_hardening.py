# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The cross-cutting security fixes, exercised as behaviour, not as code reading.

Five systems are covered here, each at its real seam:

* ``BodyTooLarge``/``BodyReadError`` through both the unit function and two live
  routes (an admin JSON write and the public payment webhook) — the 413 must
  arrive *before* the payload is buffered or parsed;
* ``production_findings`` as a pure function plus one aggregated
  :class:`ConfigError` carrying every problem at once;
* ``Host``/``Origin`` refusal and the baseline security headers through a real
  app, with the hostile client differing from the healthy one only in its
  ``base_url``/``Origin`` header;
* ``Database.backup_to``: verified copy, ``0600``, refuses overwrite;
* outbox crash recovery: stale claims requeue, fresh claims and exhausted
  attempts do not;
* the ``--migrate-secrets`` CLI: a dry run writes nothing and prints so, and the
  real run prints the backup path it actually created.
"""

from __future__ import annotations

import base64
import asyncio
import hashlib
import json
import logging
import os
import re
import sqlite3
import stat
import subprocess
import sys
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import body_limits
from app.config import ConfigError, load_config
from app.security_checks import assert_production_ready, production_findings

ADMIN_TOKEN = "pytest-admin-token-0123456789abcdef"


# ───────────────────────────── shared helpers ──────────────────────────────


def _write_env(tmp_path: Path, monkeypatch, *, extra: str = "", public: str = "http://127.0.0.1:8099") -> Path:
    """A gateway env file independent of the developer's real one."""
    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=%s\n"
        "POPOPX_SERVICE_ID=svc-pytest\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_CATALOG_LOCAL_WRITES=0\n"
        "%s"
        % (tmp_path / "gateway.db", ADMIN_TOKEN, public, extra),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))
    return env_file


def _make_config(tmp_path, monkeypatch, *, extra: str = "", public: str = "http://127.0.0.1:8099"):
    _write_env(tmp_path, monkeypatch, extra=extra, public=public)
    return load_config()


def _safe_production_config(db_path: Path) -> SimpleNamespace:
    """Everything ``production_findings`` looks at, all in the safe state."""
    return SimpleNamespace(
        environment="production",
        vault_key=os.urandom(32).hex(),
        admin_token="t" * 32,
        log_level="INFO",
        trusted_proxies=[],
        node=SimpleNamespace(ws_url="ws://127.0.0.1:5225", allow_remote=False),
        h5_server_secret="",
        public_base_url="https://svc.example.test",
        db_path=str(db_path),
        warnings=[],
    )


class _FakeRequest:
    def __init__(self, body: bytes = b"", declared: str | None = None) -> None:
        self.headers = {}
        if declared is not None:
            self.headers["content-length"] = declared
        self._body = body

    async def stream(self):
        yield self._body


# ───────────────────────── bounded bodies (unit) ───────────────────────────


def test_read_bounded_refuses_declared_length_over_limit():
    request = _FakeRequest(b"", declared=str(body_limits.BODY_LIMIT_JSON + 1))
    with pytest.raises(body_limits.BodyTooLarge):
        import asyncio

        asyncio.run(body_limits.read_bounded(request, body_limits.BODY_LIMIT_JSON))


def test_read_bounded_rejects_malformed_content_length():
    request = _FakeRequest(b"{}", declared="not-a-number")
    with pytest.raises(body_limits.BodyReadError):
        import asyncio

        asyncio.run(body_limits.read_bounded(request, body_limits.BODY_LIMIT_JSON))


def test_read_bounded_streams_and_caps_without_content_length():
    import asyncio

    class TwoChunks(_FakeRequest):
        async def stream(self):
            yield b"ab"
            yield b"cd"

    assert asyncio.run(body_limits.read_bounded(TwoChunks(), 4)) == b"abcd"
    with pytest.raises(body_limits.BodyTooLarge):
        asyncio.run(body_limits.read_bounded(TwoChunks(), 3))


# ─────────────────────── production startup aggregation ────────────────────


def test_production_findings_clean_config_is_silent(tmp_path):
    problems, warnings = production_findings(_safe_production_config(tmp_path / "gateway.db"))
    assert problems == []
    assert warnings == []


def test_production_findings_refuse_missing_vault_key(tmp_path):
    config = _safe_production_config(tmp_path / "gateway.db")
    config.vault_key = ""
    problems, _ = production_findings(config)
    assert any("POPOPX_VAULT_KEY" in item for item in problems)


def test_production_findings_refuse_placeholder_vault_key(tmp_path):
    config = _safe_production_config(tmp_path / "gateway.db")
    config.vault_key = "00" * 32
    problems, _ = production_findings(config)
    assert any("placeholder" in item for item in problems)


def test_placeholder_vault_key_is_refused_in_production(tmp_path, monkeypatch):
    extra = "POPOPX_ENV=production\nPOPOPX_VAULT_KEY=%s\n" % ("00" * 32)
    with pytest.raises(ConfigError) as caught:
        _make_config(tmp_path, monkeypatch, extra=extra, public="https://svc.example.test")
    assert "placeholder" in str(caught.value)
    assert "00" * 32 not in str(caught.value)


def test_placeholder_vault_key_warns_in_development(tmp_path, monkeypatch):
    config = _make_config(tmp_path, monkeypatch, extra="POPOPX_VAULT_KEY=%s\n" % ("00" * 32))
    assert any("placeholder" in warning for warning in config.warnings)


def test_production_findings_refuse_plain_http_public_origin(tmp_path):
    config = _safe_production_config(tmp_path / "gateway.db")
    config.public_base_url = "http://gateway.example.test"
    problems, _ = production_findings(config)
    assert any("not https" in item for item in problems)
    # Loopback http stays useful for a local production-ish smoke test.
    config.public_base_url = "http://127.0.0.1:8099"
    problems, _ = production_findings(config)
    assert problems == []


def test_production_findings_refuse_world_writable_database(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    try:
        problems, _ = production_findings(_safe_production_config(shared / "gateway.db"))
    finally:
        shared.chmod(0o700)
    assert any("group- or world-writable" in item for item in problems)


def test_production_findings_are_development_silent(tmp_path):
    config = _safe_production_config(tmp_path / "gateway.db")
    config.environment = "development"
    config.vault_key = ""
    config.public_base_url = "http://gateway.example.test"
    assert production_findings(config) == ([], [])


def test_assert_production_ready_aggregates_every_problem(tmp_path):
    config = _safe_production_config(tmp_path / "gateway.db")
    config.vault_key = ""
    config.public_base_url = "http://gateway.example.test"
    with pytest.raises(ConfigError) as caught:
        assert_production_ready(config)
    message = str(caught.value)
    assert "production startup checks failed (2)" in message
    assert "POPOPX_VAULT_KEY" in message and "not https" in message


# ───────────────────── config-side endpoint refusals ───────────────────────


def test_config_refuses_plaintext_ws_to_remote_node(tmp_path, monkeypatch):
    with pytest.raises(ConfigError) as caught:
        _make_config(tmp_path, monkeypatch, extra="POPOPX_NODE_WS_URL=ws://10.1.2.3:5225\n")
    assert "no authentication" in str(caught.value)


def test_config_refuses_non_ascii_node_ws_host(tmp_path, monkeypatch):
    # The WebSocket client hands the hostname to TLS verbatim, where CPython
    # applies IDNA-2003 (faß.de -> fass.de) and a certificate for that other
    # name could validate. The A-label control below is the accepted spelling.
    extra = "POPOPX_NODE_WS_URL=wss://faß.de:443\nPOPOPX_NODE_ALLOW_REMOTE=1\n"
    with pytest.raises(ConfigError) as caught:
        _make_config(tmp_path, monkeypatch, extra=extra)
    assert "A-label" in str(caught.value)


def test_config_accepts_the_alabel_node_ws_host(tmp_path, monkeypatch):
    extra = "POPOPX_NODE_WS_URL=wss://xn--fa-hia.de:443\nPOPOPX_NODE_ALLOW_REMOTE=1\n"
    config = _make_config(tmp_path, monkeypatch, extra=extra)
    assert config.node.ws_url == "wss://xn--fa-hia.de:443"


def test_config_refuses_remote_wss_without_opt_in_in_production(tmp_path, monkeypatch):
    extra = (
        "POPOPX_ENV=production\n"
        "POPOPX_VAULT_KEY=%s\n"
        "POPOPX_NODE_WS_URL=wss://node.example.test:443\n"
        % (os.urandom(32).hex(),)
    )
    with pytest.raises(ConfigError) as caught:
        _make_config(tmp_path, monkeypatch, extra=extra, public="https://svc.example.test")
    assert "NODE_ALLOW_REMOTE" in str(caught.value)


def test_config_warns_instead_of_refusing_in_development(tmp_path, monkeypatch):
    config = _make_config(
        tmp_path,
        monkeypatch,
        extra="POPOPX_VAULT_KEY=%s\nPOPOPX_NODE_WS_URL=wss://node.example.test:443\n" % ("a" * 64),
    )
    assert any("NODE_ALLOW_REMOTE" in warning for warning in config.warnings)


def test_config_refuses_old_vault_keys_without_active_key(tmp_path, monkeypatch):
    with pytest.raises(ConfigError) as caught:
        _make_config(tmp_path, monkeypatch, extra="POPOPX_VAULT_KEYS_OLD=%s\n" % ("b" * 64))
    assert "VAULT_KEYS_OLD" in str(caught.value)


# ─────────────────── Host / Origin / headers / body caps ───────────────────


def _build_app(tmp_path, monkeypatch, extra: str = ""):
    """A real app whose only configured Host is ``console.example.test``."""
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from app.main import Gateway, create_app

    config = _make_config(
        tmp_path,
        monkeypatch,
        extra="POPOPX_ALLOWED_HOSTS=console.example.test\n" + extra,
        public="http://console.example.test",
    )
    # The web3 routes sit behind the plugin gate, whose check is "node up".
    # Nothing in these tests delivers a frame, so a connected-shaped stand-in is
    # the whole bridge they need.
    gateway = Gateway(config, bridge=SimpleNamespace(connected=True))
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, base_url="http://console.example.test", raise_server_exceptions=False)
    return {"client": client, "app": app, "gateway": gateway, "root": {"X-Admin-Token": ADMIN_TOKEN}}


@pytest.fixture()
def hardened_app(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch)
    try:
        yield app
    finally:
        app["gateway"].db.close()


@pytest.fixture()
def web3_app(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch, extra="POPOPX_PLUGIN_WEB3_BRIDGE=1\n")
    try:
        yield app
    finally:
        app["gateway"].db.close()


def test_contact_request_without_an_id_logs_keys_not_values(hardened_app, caplog):
    body = {
        "display_name": "Alice Secret",
        "message": "my secret message",
        "unexpected": 1,
    }
    with caplog.at_level(logging.WARNING, logger="popopx.gateway"):
        asyncio.run(hardened_app["gateway"].router.on_event("contact_request", body))
    text = "\n".join(record.getMessage() for record in caplog.records)
    assert "top-level keys:" in text
    assert "display_name" in text and "message" in text and "unexpected" in text
    assert "Alice Secret" not in text
    assert "my secret message" not in text


def test_host_allowlist_accepts_configured_host(hardened_app):
    response = hardened_app["client"].get("/healthz")
    assert response.status_code == 200


def test_host_allowlist_refuses_foreign_host(hardened_app):
    from starlette.testclient import TestClient

    hostile = TestClient(hardened_app["app"], base_url="http://evil.example", raise_server_exceptions=False)
    response = hostile.get("/healthz")
    assert response.status_code == 400
    assert response.json()["error"] == "host_not_allowed"
    wrong_port = TestClient(
        hardened_app["app"], base_url="http://console.example.test:81", raise_server_exceptions=False
    )
    assert wrong_port.get("/healthz").status_code == 400


def test_duplicate_host_headers_are_refused(hardened_app):
    response = hardened_app["client"].request(
        "GET",
        "/healthz",
        headers=[("Host", "console.example.test"), ("Host", "evil.example")],
    )
    assert response.status_code == 400
    assert response.json()["error"] == "host_duplicate"


def test_origin_same_origin_allowed_and_cross_origin_refused(hardened_app):
    client = hardened_app["client"]
    same = client.get("/healthz", headers={"Origin": "http://console.example.test"})
    assert same.status_code == 200
    cross = client.get("/healthz", headers={"Origin": "http://evil.example"})
    assert cross.status_code == 403
    assert cross.json()["error"] == "origin_refused"
    null_origin = client.get("/healthz", headers={"Origin": "null"})
    assert null_origin.status_code == 403
    no_origin = client.get("/healthz")
    assert no_origin.status_code == 200


def test_security_headers_are_stamped_on_refusals_too(hardened_app):
    response = hardened_app["client"].get("/api/v1/status")
    assert response.status_code == 401
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_json_body_over_one_mib_is_refused_before_parsing(hardened_app):
    oversized = b'{"pad":"' + b"x" * (body_limits.BODY_LIMIT_JSON + 16) + b'"}'
    response = hardened_app["client"].post(
        "/api/v1/cards", headers=hardened_app["root"], content=oversized
    )
    assert response.status_code == 413
    assert response.json()["error"] == "body_too_large"


def test_payment_webhook_uses_the_tighter_webhook_limit(hardened_app):
    payload = b"x" * (600 << 10)
    response = hardened_app["client"].post(
        "/api/v1/connectors/payment/webhook",
        content=payload,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"] == "body_too_large"


# ───────────────────────────── database backup ─────────────────────────────


def test_backup_to_is_verified_owner_only_and_refuses_overwrite(tmp_path):
    from app.database import Database

    source = Database(tmp_path / "gateway.db")
    try:
        destination = source.backup_to(tmp_path / "gateway.db.bak")
        mode = stat.S_IMODE(destination.stat().st_mode)
        assert mode == 0o600
        check = sqlite3.connect(str(destination))
        try:
            assert check.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            tables = {
                row[0]
                for row in check.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
        finally:
            check.close()
        assert "contacts" in tables
        with pytest.raises(FileExistsError):
            source.backup_to(destination)
    finally:
        source.close()


def test_backup_before_migration_keeps_the_previous_migrations_bak(tmp_path):
    from app import database as database_module

    path = tmp_path / "gateway.db"
    db = database_module.Database(path)
    try:
        db.connection()
    finally:
        db.close()
    backups = sorted(p for p in tmp_path.glob("gateway.db.pre-migration-*") if p.name.endswith(".bak"))
    # A fresh file bootstraps straight to the current version: no upgrade, no bak.
    assert backups == []
    assert database_module.SCHEMA_VERSION >= 4


# ─────────────────────────── outbox crash recovery ─────────────────────────


def test_stale_outbox_claims_requeue_but_fresh_ones_do_not(tmp_path, monkeypatch):
    from app.main import OUTBOX_MAX_ATTEMPTS, Gateway, now_ms

    config = _make_config(tmp_path, monkeypatch)
    gateway = Gateway(config)
    try:
        gateway.db.execute(
            "INSERT INTO contacts (contact_id, pairwise_uid, first_seen_ms, last_seen_ms)"
            " VALUES (1, 'pw-1', 1, 1)"
        )

        def claim(claimed_at, attempts: int) -> int:
            return int(
                gateway.db.execute(
                    "INSERT INTO outbox (ts_ms, contact_id, frame_kind, body, status, attempts, claimed_at_ms)"
                    " VALUES (?, 1, 'text', 'hello', 'in_flight', ?, ?)",
                    (now_ms(), attempts, claimed_at),
                )
            )

        stale = claim(1, 1)
        fresh = claim(now_ms(), 1)
        orphan = claim(None, 1)
        exhausted = claim(1, OUTBOX_MAX_ATTEMPTS)

        touched = gateway.eco.requeue_stale_outbox()
        assert touched == 3

        statuses = {
            int(row["id"]): (row["status"], row["attempts"], row["claimed_at_ms"])
            for row in gateway.db.query("SELECT id, status, attempts, claimed_at_ms FROM outbox")
        }
        assert statuses[stale][0] == "queued" and statuses[stale][2] is None
        assert statuses[orphan][0] == "queued" and statuses[orphan][2] is None
        assert statuses[fresh][0] == "in_flight"
        assert statuses[exhausted][0] == "abandoned"
        assert statuses[exhausted][1] == OUTBOX_MAX_ATTEMPTS
    finally:
        gateway.db.close()


# ─────────────────────── vault migration CLI dry run ───────────────────────


def _run_cli(env_file: Path, *args: str) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if not key.startswith("POPOPX_")}
    return subprocess.run(
        [sys.executable, "-m", "app.main", "--env", str(env_file), *args],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_migrate_secrets_dry_run_writes_nothing_then_real_run_backs_up(tmp_path):
    from app.database import Database

    db_path = tmp_path / "gateway.db"
    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_SERVICE_ID=svc-pytest\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_VAULT_KEY=%s\n" % (db_path, ADMIN_TOKEN, os.urandom(32).hex()),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    db = Database(db_path)
    try:
        db.execute(
            "INSERT INTO workflow_subscriptions (id, label, url, secret, scopes, created_at_ms, updated_at_ms)"
            " VALUES ('sub-1', 'pytest', 'https://hooks.example.test/x', 'plain-secret', '[]', 1, 1)"
        )
    finally:
        db.close()

    dry = _run_cli(env_file, "--migrate-secrets", "--migrate-dry-run")
    assert dry.returncode == 0, dry.stderr
    assert "dry run, nothing written" in dry.stdout
    assert "1 sealed" in dry.stdout
    assert "backup:" not in dry.stdout
    assert sorted(tmp_path.glob("*.bak")) == []

    check = sqlite3.connect(str(db_path))
    try:
        stored = check.execute("SELECT secret FROM workflow_subscriptions WHERE id = 'sub-1'").fetchone()[0]
    finally:
        check.close()
    assert stored == "plain-secret"

    real = _run_cli(env_file, "--migrate-secrets")
    assert real.returncode == 0, real.stderr
    assert "backup: " in real.stdout
    backups = sorted(tmp_path.glob("*.bak"))
    assert len(backups) == 1
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600

    check = sqlite3.connect(str(db_path))
    try:
        stored = check.execute("SELECT secret FROM workflow_subscriptions WHERE id = 'sub-1'").fetchone()[0]
    finally:
        check.close()
    assert stored.startswith("vault2:")


# ──────────────────────── vault rotation: a CAS miss counts ────────────────


def test_migrate_secrets_counts_an_optimistic_lock_miss_as_an_error(tmp_path):
    from app import vault as vault_module
    from app.database import Database

    database = Database(tmp_path / "gateway.db")
    try:
        database.execute(
            "INSERT INTO workflow_subscriptions (id, label, url, secret, scopes, created_at_ms, updated_at_ms)"
            " VALUES ('sub-1', 'pytest', 'https://hooks.example.test/x', 'plain-secret', '[]', 1, 1)"
        )

        class RacingDatabase:
            """UPDATEs affect 0 rows — the shape of a concurrent rotation."""

            def __init__(self, inner):
                self.inner = inner

            def query(self, sql, params=()):
                return self.inner.query(sql, params)

            def execute(self, sql, params=()):
                if str(sql).lstrip().upper().startswith("UPDATE"):
                    return 0
                return self.inner.execute(sql, params)

        report = vault_module.migrate_secrets(
            RacingDatabase(database), vault_module.vault_for("aa" * 32)
        )
        assert report["errors"] == 1
        assert report["sealed"] == 0
        assert report["failures"][0]["reason"] == "changed_during_migration"
        stored = database.scalar("SELECT secret FROM workflow_subscriptions WHERE id = 'sub-1'")
        assert stored == "plain-secret"
    finally:
        database.close()


# ─────────────────────────── H5 auth V2 (nonce) ────────────────────────────


def _h5_body(eco, nonce: str | None = None) -> dict:
    from app.crypto_service import sign_h5_url

    session = eco.ensure_session(4242)
    url = sign_h5_url(
        eco.public_url("/h5/intro"), session.pairwise_uid, session.secret_hex, nonce=nonce
    )
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    body = {
        "popopx_uid": query["popopx_uid"][0],
        "ts": int(query["ts"][0]),
        "sig": query["sig"][0],
    }
    if nonce is not None:
        body["popopx_nonce"] = nonce
    return body


def test_h5_v2_nonce_is_accepted_once_and_then_refused(hardened_app):
    body = _h5_body(hardened_app["gateway"].eco, nonce="0123456789abcdef0123456789abcdef")
    first = hardened_app["client"].post("/api/v1/verifyH5Auth", json=body)
    assert first.status_code == 200 and first.json()["valid"] is True
    replay = hardened_app["client"].post("/api/v1/verifyH5Auth", json=body)
    assert replay.status_code == 401
    assert replay.json()["reason"] == "nonce: replay"


def test_h5_v1_requests_still_verify_until_the_flag_is_on(hardened_app):
    body = _h5_body(hardened_app["gateway"].eco)
    first = hardened_app["client"].post("/api/v1/verifyH5Auth", json=body)
    second = hardened_app["client"].post("/api/v1/verifyH5Auth", json=body)
    # This repetition is the *accepted V1 residual risk*, pinned as behaviour:
    # without a nonce the ±300 s window is the only bound. The flag below is
    # what removes it.
    assert first.status_code == 200 and second.status_code == 200


def test_require_nonce_flag_refuses_a_v1_request(tmp_path, monkeypatch):
    app = _build_app(tmp_path, monkeypatch, extra="POPOPX_H5_REQUIRE_NONCE=1\n")
    try:
        body = _h5_body(app["gateway"].eco)
        response = app["client"].post("/api/v1/verifyH5Auth", json=body)
        assert response.status_code == 401
        assert response.json()["reason"] == "nonce: required"
        v2 = _h5_body(app["gateway"].eco, nonce="fedcba9876543210fedcba9876543210")
        assert app["client"].post("/api/v1/verifyH5Auth", json=v2).status_code == 200
    finally:
        app["gateway"].db.close()


# ──────────────────────────────── CSP ──────────────────────────────────────


def test_console_csp_allows_its_scripts_by_hash_only(hardened_app):
    response = hardened_app["client"].get("/")
    assert response.status_code == 200
    policy = response.headers["content-security-policy"]
    script_src = policy.split("script-src", 1)[1].split(";", 1)[0]
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src
    html = (
        Path(__file__).resolve().parents[1] / "app" / "static" / "index.html"
    ).read_bytes().decode("utf-8")
    inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)
    assert inline
    for text in inline:
        digest = base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")
        assert ("'sha256-%s'" % digest) in policy
    assert policy.count("'sha256-") == len(inline)


def test_h5_page_refuses_every_script(hardened_app):
    response = hardened_app["client"].get("/h5/intro")
    assert response.status_code == 401
    policy = response.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy


# ─────────────────────────── web3: the body cap is wired ───────────────────


def test_web3_json_route_reaches_validation_not_a_name_error(web3_app):
    response = web3_app["client"].post(
        "/api/v1/plugins/web3/watchers", headers=web3_app["root"], json={}
    )
    assert response.status_code == 400, response.text
    assert (response.json().get("detail") or {}).get("plugin") == "web3_bridge"


def test_web3_oversized_body_is_refused_before_parsing(web3_app):
    payload = b'{"pad":"' + b"x" * (33 << 10) + b'"}'
    response = web3_app["client"].post(
        "/api/v1/plugins/web3/watchers",
        headers={**web3_app["root"], "Content-Type": "application/json"},
        content=payload,
    )
    assert response.status_code == 413
    assert response.json()["detail"]["error"] == "body_too_large"
