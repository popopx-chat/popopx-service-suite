# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The ``pxag_`` agent credential tier: mint, resolve, authorize, revoke.

The properties asserted here are the ones the tier exists for: only a hash is
stored, a token belongs to exactly one agent, a scope implies nothing else, an
agent credential can never reach the admin surface, and every dead presentation
is a named rejection that is audited without token material.
"""

from __future__ import annotations

import json

import pytest

from app.database import Database
from security import agent_identity

NOW = 1_700_000_000_000


@pytest.fixture()
def db(tmp_path):
    handle = Database(tmp_path / "identity.db")
    try:
        handle.execute(
            "INSERT INTO pap_agents (agent_id, product, public_key, capabilities_json,"
            " endpoint, transport, org_id, display_name, status, consecutive_failures,"
            " last_heartbeat_ms, registered_at_ms, updated_at_ms)"
            " VALUES ('mac-1','mac-node','key','[\"mac-node.llm.inference\"]',"
            " 'https://mac.example/pap','pull','org-a','Mac One','active',0,?,?,?)",
            (NOW, NOW, NOW),
        )
        yield handle
    finally:
        handle.close()


def minted(db, scopes=("pap:lease", "pap:status"), agent_id="mac-1"):
    return agent_identity.mint(
        db, agent_id=agent_id, scopes=list(scopes), label="node client",
        actor="root", now_ms=NOW,
    )


def test_a_minted_token_is_stored_as_a_hash_and_shown_once(db):
    result = minted(db)
    token = result["token"]
    view = result["credential"]

    assert token.startswith("pxag_")
    stored = db.query_one(
        "SELECT token_hash, token_prefix, label FROM agent_credentials WHERE credential_id = ?",
        (view["credential_id"],),
    )
    assert stored is not None
    assert stored["token_hash"] == agent_identity.token_hash(token)
    assert token not in json.dumps(dict(stored))
    assert "token" not in view
    assert view["agent_id"] == "mac-1" and view["org_id"] == "org-a"
    assert view["scopes"] == ["pap:lease", "pap:status"]
    assert view["status"] == "active"


def test_resolve_returns_the_grant_or_nothing(db):
    token = minted(db)["token"]

    grant, rejected = agent_identity.resolve_presented(db, token, now_ms=NOW + 1)
    assert grant is not None and rejected is None
    assert grant["agent_id"] == "mac-1"
    assert grant["last_used_ms"] == NOW + 1

    unknown, unknown_rejected = agent_identity.resolve_presented(
        db, "pxag_not_a_token", now_ms=NOW + 1
    )
    assert unknown is None and unknown_rejected is None
    not_an_agent, not_an_agent_rejected = agent_identity.resolve_presented(
        db, "pxa_scoped_admin_token", now_ms=NOW + 1
    )
    assert not_an_agent is None and not_an_agent_rejected is None
    assert db.scalar("SELECT COUNT(*) FROM agent_credential_audit WHERE action = 'auth'") == 0


def test_a_scope_authorizes_its_route_and_nothing_else(db):
    grant = agent_identity.resolve_presented(db, minted(db)["token"], now_ms=NOW)[0]

    assert agent_identity.authorize_route(grant, "POST", "/api/v1/pap/lease")["allowed"] is True
    assert agent_identity.authorize_route(
        grant, "POST", "/api/v1/pap/tasks/task_1/ack"
    )["allowed"] is True
    assert agent_identity.authorize_route(
        grant, "GET", "/api/v1/pap/tasks/task_1"
    )["allowed"] is True

    dispatch = agent_identity.authorize_route(grant, "POST", "/api/v1/pap/dispatch")
    assert dispatch["allowed"] is False
    assert dispatch["reason"] == "missing_scope:pap:dispatch"

    admin = agent_identity.authorize_route(grant, "GET", "/api/v1/pap/agent-credentials")
    assert admin["reason"] == "admin_only_route"
    outside = agent_identity.authorize_route(grant, "GET", "/api/v1/status")
    assert outside["reason"] == "not_an_agent_route"
    assert agent_identity.authorize_route(None, "POST", "/api/v1/pap/lease")["allowed"] is False


def test_route_scope_matches_only_the_agent_routes():
    assert agent_identity.route_scope("POST", "/api/v1/pap/heartbeat") == "pap:heartbeat"
    assert agent_identity.route_scope("POST", "/api/v1/pap/tasks/t-1/ack") == "pap:lease"
    assert agent_identity.route_scope("GET", "/api/v1/pap/tasks/t-1") == "pap:status"
    assert agent_identity.route_scope("GET", "/api/v1/pap/tasks/t-1/extra") is None
    assert agent_identity.route_scope("DELETE", "/api/v1/pap/tasks/t-1") is None
    assert agent_identity.route_scope("POST", "/api/v1/pap/agents") is None


def test_a_revoked_token_is_a_named_rejection_audited_once(db):
    result = minted(db)
    credential_id = result["credential"]["credential_id"]

    revoked = agent_identity.revoke(db, credential_id, actor="root", now_ms=NOW + 2)
    assert revoked["status"] == "revoked" and revoked["revoked_at_ms"] == NOW + 2

    grant, rejected = agent_identity.resolve_presented(
        db, result["token"], now_ms=NOW + 3
    )
    assert grant is None and rejected["reason"] == "revoked"
    assert db.scalar(
        "SELECT COUNT(*) FROM agent_credential_audit"
        " WHERE action = 'auth' AND credential_id = ?", (credential_id,),
    ) == 1

    again = agent_identity.revoke(db, credential_id, actor="root", now_ms=NOW + 4)
    assert again["status"] == "revoked"
    assert db.scalar(
        "SELECT COUNT(*) FROM agent_credential_audit"
        " WHERE action = 'revoked' AND credential_id = ?", (credential_id,),
    ) == 1
    assert agent_identity.revoke(db, "agc_missing", actor="root") is None


def test_last_used_is_refreshed_at_most_once_a_minute(db):
    token = minted(db)["token"]

    agent_identity.resolve_presented(db, token, now_ms=NOW + 1)
    assert db.query_one("SELECT last_used_ms FROM agent_credentials")["last_used_ms"] == NOW + 1

    agent_identity.resolve_presented(db, token, now_ms=NOW + 30_000)
    assert db.query_one("SELECT last_used_ms FROM agent_credentials")["last_used_ms"] == NOW + 1

    agent_identity.resolve_presented(db, token, now_ms=NOW + 61_000)
    assert db.query_one("SELECT last_used_ms FROM agent_credentials")["last_used_ms"] == NOW + 61_000


@pytest.mark.parametrize(
    "scopes",
    [[], ["pap:nonesuch"], ["pap:lease", "pap:lease"], "pap:status", None],
    ids=["empty", "unknown", "duplicate", "a-string", "none"],
)
def test_scope_validation_is_closed(scopes):
    with pytest.raises(ValueError):
        agent_identity.normalize_scopes(scopes)


def test_minting_refuses_an_unregistered_agent_and_a_foreign_org(db):
    with pytest.raises(ValueError):
        agent_identity.mint(db, agent_id="ghost", scopes=["pap:status"], actor="root")
    with pytest.raises(ValueError):
        agent_identity.mint(
            db, agent_id="mac-1", scopes=["pap:status"], org_id="org-b", actor="root"
        )

    audit = agent_identity.list_audit(db)
    assert audit == [] or all(row["action"] != "minted" for row in audit)
