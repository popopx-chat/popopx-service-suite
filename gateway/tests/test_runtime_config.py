# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The encrypted runtime-config routes over real HTTP: root-only, write-only.

These tests drive the shipped routes with the same environment shape a
deployment uses — a root token, a vault key and a dead node socket — and then
read the database back: nothing the caller wrote may appear in a response, a
log-adjacent field or an audit row, and a cleared field must actually delete
the row rather than blank it.
"""

from __future__ import annotations

import base64
import os

import pytest

ADMIN_TOKEN = "pytest-admin-token-0123456789abcdef"
PAYMENT_SECRET = "runtime-pytest-payment-secret-0123456789"
NODE_KEY = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")
POOL_URI = "smp://%s@relay1.example.com" % NODE_KEY


def _build(tmp_path, monkeypatch, *, vault_key="b" * 64):
    pytest.importorskip("fastapi")
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    env_file = tmp_path / "gateway.env"
    lines = [
        "POPOPX_DB_PATH=%s" % (tmp_path / "gateway.db"),
        "POPOPX_ADMIN_TOKEN=%s" % ADMIN_TOKEN,
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099",
        "POPOPX_SERVICE_ID=svc-runtime-pytest",
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1",
        "POPOPX_CATALOG_LOCAL_WRITES=0",
        "POPOPX_LOG_LEVEL=INFO",
    ]
    if vault_key is not None:
        lines.append("POPOPX_VAULT_KEY=%s" % vault_key)
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env_file.chmod(0o600)

    for key in [k for k in os.environ if k.startswith("POPOPX_") or k in ("NODE_SMP_SERVERS", "NODE_XFTP_SERVERS")]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))

    config = load_config()
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, raise_server_exceptions=False)
    return {
        "client": client,
        "gateway": gateway,
        "root": {"X-Admin-Token": ADMIN_TOKEN},
    }


@pytest.fixture()
def runtime_client(tmp_path, monkeypatch):
    wrapper = _build(tmp_path, monkeypatch)
    try:
        yield wrapper
    finally:
        wrapper["gateway"].db.close()


def put(client, root, values):
    return client.put("/api/v1/admin/runtime-config", headers=root, json={"values": values})


def test_the_runtime_config_routes_are_root_only(runtime_client):
    client = runtime_client["client"]
    assert client.get("/api/v1/admin/runtime-config").status_code == 401
    assert put(client, {}, {"PAYMENT_WEBHOOK_SECRET": PAYMENT_SECRET}).status_code == 401


def test_the_status_route_describes_fields_without_values(runtime_client):
    response = runtime_client["client"].get("/api/v1/admin/runtime-config", headers=runtime_client["root"])
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True and body["write_enabled"] is True
    names = {field["name"] for field in body["fields"]}
    assert {"PAYMENT_WEBHOOK_SECRET", "NODE_SMP_SERVERS", "ALERT_MIN_SEVERITY"} <= names
    for field in body["fields"]:
        assert "value" not in field and "secret" not in field


def test_a_saved_secret_never_returns_and_is_sealed_in_the_database(runtime_client):
    client, root, gateway = runtime_client["client"], runtime_client["root"], runtime_client["gateway"]
    response = put(client, root, {"PAYMENT_WEBHOOK_SECRET": PAYMENT_SECRET})
    assert response.status_code == 200
    assert PAYMENT_SECRET not in response.text

    assert gateway.payment.webhook_secret == PAYMENT_SECRET
    rows = gateway.db.query(
        "SELECT sealed FROM runtime_config WHERE scope = 'payment' OR name = 'PAYMENT_WEBHOOK_SECRET'"
    )
    assert rows and all(PAYMENT_SECRET not in str(row["sealed"]) for row in rows)
    assert all(str(row["sealed"]).startswith("rc1:") for row in rows)

    status = client.get("/api/v1/admin/runtime-config", headers=root)
    assert PAYMENT_SECRET not in status.text
    field = next(item for item in status.json()["fields"] if item["name"] == "PAYMENT_WEBHOOK_SECRET")
    assert field["configured"] is True and field["stored"] is True and field["source"] == "vault"


def test_the_audit_rows_record_actions_without_values(runtime_client):
    client, root, gateway = runtime_client["client"], runtime_client["root"], runtime_client["gateway"]
    assert put(client, root, {"COMMERCE_WEBHOOK_SECRET": PAYMENT_SECRET}).status_code == 200
    audit = gateway.db.query("SELECT action, scope, name, detail_json FROM runtime_config_audit")
    assert audit
    assert all(PAYMENT_SECRET not in str(row["detail_json"]) for row in audit)
    assert any(row["action"] == "set" and row["name"] == "COMMERCE_WEBHOOK_SECRET" for row in audit)


def test_clearing_a_field_deletes_the_vault_row(runtime_client):
    client, root, gateway = runtime_client["client"], runtime_client["root"], runtime_client["gateway"]
    assert put(client, root, {"PAYMENT_WEBHOOK_SECRET": PAYMENT_SECRET}).status_code == 200
    assert put(client, root, {"PAYMENT_WEBHOOK_SECRET": ""}).status_code == 200
    rows = gateway.db.query("SELECT name FROM runtime_config WHERE name = 'PAYMENT_WEBHOOK_SECRET'")
    assert rows == []
    assert gateway.payment.webhook_secret == ""
    audit = gateway.db.query(
        "SELECT action FROM runtime_config_audit WHERE name = 'PAYMENT_WEBHOOK_SECRET' ORDER BY id"
    )
    assert [row["action"] for row in audit] == ["set", "clear"]


def test_server_only_keys_are_refused_by_name(runtime_client):
    client, root = runtime_client["client"], runtime_client["root"]
    response = put(client, root, {"POPOPX_VAULT_KEY": "x" * 64})
    assert response.status_code == 400
    assert response.json()["error"] == "runtime_config_refused"
    assert "server-only" in response.json()["detail"]


def test_an_incomplete_booking_pair_is_refused(runtime_client):
    client, root = runtime_client["client"], runtime_client["root"]
    response = put(client, root, {"BOOKING_WEBHOOK_URL": "https://merchant.example.test/hook"})
    assert response.status_code == 400


def test_an_invalid_domain_list_is_refused(runtime_client):
    client, root = runtime_client["client"], runtime_client["root"]
    response = put(client, root, {"CONNECTOR_ALLOWED_DOMAINS": "https://bad.example/path"})
    assert response.status_code == 400


def test_a_saved_node_pool_reports_counts_and_masked_fingerprints(runtime_client):
    client, root, gateway = runtime_client["client"], runtime_client["root"], runtime_client["gateway"]
    response = put(client, root, {"NODE_SMP_SERVERS": POOL_URI})
    assert response.status_code == 200
    assert "relay1.example.com" not in response.text and POOL_URI not in response.text
    body = response.json()
    field = next(item for item in body["fields"] if item["name"] == "NODE_SMP_SERVERS")
    assert field["source"] == "vault" and field["usable"] is True
    assert field["node_count"] == 1 and field["host_count"] == 1
    assert len(field["fingerprints"]) == 1 and field["fingerprints"][0].startswith("sha256:")
    assert field["apply"]["state"] == "pending"  # the node socket is not connected

    rows = gateway.db.query("SELECT sealed FROM runtime_config WHERE name = 'NODE_SMP_SERVERS'")
    assert rows and "relay1.example.com" not in str(rows[0]["sealed"])


def test_a_placeholder_node_pool_is_refused(runtime_client):
    client, root = runtime_client["client"], runtime_client["root"]
    response = put(client, root, {"NODE_SMP_SERVERS": "smp://%s@example.invalid" % NODE_KEY})
    assert response.status_code == 400


def test_writes_are_refused_with_a_503_without_a_vault_key(tmp_path, monkeypatch):
    wrapper = _build(tmp_path, monkeypatch, vault_key=None)
    try:
        response = put(
            wrapper["client"], wrapper["root"], {"PAYMENT_WEBHOOK_SECRET": PAYMENT_SECRET}
        )
        assert response.status_code == 503
        assert response.json()["error"] == "runtime_config_refused"
        assert wrapper["gateway"].runtime.status()["write_enabled"] is False
    finally:
        wrapper["gateway"].db.close()
