# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Per-service `pxs_` tokens, enforced over real HTTP against a real SQLite file.

The properties asserted here are the brief's: a token only acts on its own
service, a read grant cannot write, revocation applies to the very next request,
and the audit table has nowhere to put the caller or the request body. The
zero-PII half follows ``test_marketplace``: a sentinel travels in a refused
request, the WAL is checkpointed, every database file is scanned, and a control
string written into a table that is *meant* to persist proves the scan can see
bytes when they are there.
"""

from __future__ import annotations

import pytest

from security import scoped_acl

SENTINEL = "pytest-SERVICE-SENTINEL-31fa"
CONTROL = "pytest-CONTROL-must-be-found-77bd"


def manifest(service_id: str, **overrides):
    document = {
        "schema": "popopx.service.manifest.v1",
        "service_id": service_id,
        "name": "演示服务 " + service_id,
        "category": "translation",
        "capabilities": ["translate.text"],
        "pricing": "free",
        "api_version": "v1",
    }
    document.update(overrides)
    return document


def mint(client, root, **body):
    response = client.post("/api/v1/admin/service-tokens", headers=root, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def bearer(token: str):
    return {"X-Admin-Token": token}


def checkpoint(database) -> None:
    database.connection().execute("PRAGMA wal_checkpoint(FULL)")


def database_bytes(tmp_path) -> bytes:
    return b"".join(
        path.read_bytes() for path in sorted(tmp_path.glob("gateway.db*")) if path.is_file()
    )


def test_the_mint_response_is_the_only_place_the_plaintext_exists(gateway_client, tmp_path):
    client, root, database = (
        gateway_client["client"], gateway_client["root"], gateway_client["gateway"].db,
    )
    minted = mint(client, root, label="翻译服务", service_id="svc_translate",
                  scopes=["catalog:read", "catalog:write"])
    assert minted["token"].startswith("pxs_")

    listed = client.get("/api/v1/admin/service-tokens", headers=root).json()
    assert [row["service_id"] for row in listed["tokens"]] == ["svc_translate"]
    assert "token" not in listed["tokens"][0]

    row = database.query_one("SELECT token_hash, token_prefix FROM service_tokens")
    assert row["token_hash"] == scoped_acl.token_hash(minted["token"])
    assert row["token_prefix"] == minted["token"][:16]
    assert minted["token"] not in row["token_prefix"]

    checkpoint(database)
    assert minted["token"].encode() not in database_bytes(tmp_path)


def test_a_read_grant_cannot_write_and_writes_nothing(gateway_client):
    client, root, database = (
        gateway_client["client"], gateway_client["root"], gateway_client["gateway"].db,
    )
    reader = mint(client, root, label="只读", service_id="svc_reader", scopes=["catalog:read"])["token"]

    assert client.get("/api/catalog/services", headers=bearer(reader)).status_code == 200
    refused = client.post("/api/catalog/services", headers=bearer(reader),
                          json={"manifest": manifest("svc_reader")})
    assert refused.status_code == 403
    assert refused.json()["error"] == "insufficient_scope"
    assert database.scalar("SELECT COUNT(*) FROM catalog_services") == 0

    audit = client.get("/api/v1/admin/service-tokens/audit", headers=root).json()["audit"]
    denied = [row for row in audit if row["outcome"] == "deny"]
    assert denied and denied[0]["action"] == "catalog:write"
    assert denied[0]["reason"] == "insufficient_scope"


def test_a_token_cannot_register_or_touch_a_foreign_service(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    writer = mint(client, root, label="甲", service_id="svc_a", scopes=["catalog:write"])["token"]

    own = client.post("/api/catalog/services", headers=bearer(writer),
                      json={"manifest": manifest("svc_a", description="自提草稿")})
    assert own.status_code == 200, own.text
    # A self-submitted listing is a draft, not a public row.
    assert own.json()["service"]["status"] == "draft"

    foreign = client.post("/api/catalog/services", headers=bearer(writer),
                          json={"manifest": manifest("svc_b")})
    assert foreign.status_code == 403
    assert "svc_a" in foreign.json()["detail"] and "svc_b" in foreign.json()["detail"]

    delete = client.delete("/api/catalog/services/svc_b", headers=bearer(writer))
    assert delete.status_code == 403 and delete.json()["detail"] == "foreign_service"

    review = client.post("/api/catalog/services/svc_a/review", headers=bearer(writer),
                         json={"action": "publish"})
    assert review.status_code == 403 and review.json()["detail"] == "operator_only"


def test_revocation_applies_to_the_very_next_request(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    minted = mint(client, root, label="临时", service_id="svc_tmp", scopes=["catalog:read"])
    assert client.get("/api/catalog/services", headers=bearer(minted["token"])).status_code == 200

    revoked = client.delete("/api/v1/admin/service-tokens/%s" % minted["id"], headers=root)
    assert revoked.status_code == 200 and revoked.json()["revoked"] is True

    after = client.get("/api/catalog/services", headers=bearer(minted["token"]))
    assert after.status_code == 401
    assert after.json()["error"] == "unauthorized"


def test_the_plugin_allowlist_is_exact(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    polls = mint(client, root, label="投票", service_id="svc_polls",
                 scopes=["plugin:invoke"], allowed_plugins=["polls"])["token"]

    allowed = client.get("/api/v1/plugins/polls/status", headers=bearer(polls))
    assert allowed.status_code == 200, allowed.text
    refused = client.get("/api/v1/plugins/ai/status", headers=bearer(polls))
    assert refused.status_code == 403 and refused.json()["detail"] == "plugin_not_allowed"

    unmounted = client.get("/api/v1/plugins/ghost/status", headers=bearer(polls))
    assert unmounted.status_code == 403 and unmounted.json()["detail"] == "unknown_plugin"


def test_an_expired_token_is_refused_at_the_door(gateway_client):
    database = gateway_client["gateway"].db
    minted = scoped_acl.mint_token(
        database, "过期", "svc_old", ["catalog:read"],
        expires_at_ms=1_500_000, now_ms=1_000_000,
    )
    grant, rejected = scoped_acl.resolve_presented(database, minted["token"], now_ms=2_000_000)
    assert grant is None and rejected["reason"] == "expired"

    # A revoked token is not even offered to the expiry branch with a fresh clock.
    scoped_acl.revoke_token(database, minted["id"], now_ms=2_000_000)
    grant, rejected = scoped_acl.resolve_presented(database, minted["token"], now_ms=2_000_000)
    assert grant is None and rejected["reason"] == "revoked"


def test_the_audit_has_no_room_for_the_caller_or_the_body(gateway_client, tmp_path):
    client, root = gateway_client["client"], gateway_client["root"]
    database = gateway_client["gateway"].db
    writer = mint(client, root, label="审计", service_id="svc_a",
                  scopes=["catalog:write"])["token"]

    client.post("/api/catalog/services", headers=bearer(writer),
                json={"manifest": manifest("svc_b", description=SENTINEL,
                                           capabilities=[SENTINEL])})

    columns = {row["name"] for row in database.query("PRAGMA table_info(service_token_audit)")}
    assert columns == {
        "id", "token_id", "service_id", "target", "action", "outcome", "reason", "created_at_ms",
    }
    audit = client.get("/api/v1/admin/service-tokens/audit", headers=root).json()["audit"]
    assert audit and all("svc_b" != row["service_id"] for row in audit)
    assert any(row["target"] == "svc_b" and row["outcome"] == "deny" for row in audit)

    checkpoint(database)
    assert SENTINEL.encode() not in database_bytes(tmp_path)

    database.execute(
        "INSERT INTO data_lifecycle_audit"
        " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
        " VALUES (?, '', 'control', 'ephemeral', 'admit', 200, 1)",
        (CONTROL,),
    )
    checkpoint(database)
    raw = database_bytes(tmp_path)
    assert CONTROL.encode() in raw, "the scan cannot see a row that was meant to persist"
    assert SENTINEL.encode() not in raw
