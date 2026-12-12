# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Service Suite 2.0 — identity, subscription, entitlement, metering, channel.

Everything here runs against a real FastAPI app on a temporary SQLite file with
the node socket pointed at ``ws://127.0.0.1:1`` — nothing listens there, and
nothing in this file needs it to. That is the point: the suite must be an
independent module, so every assertion below is made while the node is down.

* **E2E 1** — no-node startup, then a full offline walk: identity → client →
  session → free plan → public subscribe (automatic entitlement) → metering
  with a duplicate idempotency key → channel open → credential issue/verify.
* **E2E 2** — public doors answer without the admin token, admin doors do not.
* **E2E 3** — the paid-subscription webhook verifies its HMAC first, and the
  *observable* order is signature → state → entitlements: an unsigned body is
  refused and the subscription stays pending; a valid body activates it and the
  entitlement appears; replaying the same signed body changes nothing.
* **E2E 4** — forged, rewritten-for-another-service and expired entitlement
  wires are refused; a revoked row fails its database-side verification.
* **E2E 5** — a signed service credential refuses audience mismatches, tampered
  bodies and revocations.
* **E2E 6** — channel material is layered (identity/session/epoch), rotation
  keeps retired epochs derivable, revocation wins over that allowance, the
  database stores only fingerprints, and a tampered fingerprint is detected.
* **E2E 7** — adapters fail independently: one adapter's outage never moves
  another's state, backoff deepens 3 s → 6 s → 12 s, and revocation is terminal.
* **E2E 8** — a genuine v10 file (old ledger CHECK + a row) is migrated to v11
  in place with its rows and hashes intact, and the new vocabulary inserts.
* **E2E 9** — a sqlite backup of the suite database restores into a second
  gateway that answers with the same counts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3

import pytest

pytest.importorskip("fastapi")

ADMIN_TOKEN = "pytest-suite-admin-0123456789abcdef"
SUITE_WEBHOOK_SECRET = "pytest-suite-webhook-0123456789abcdef"
SUITE_CHANNEL_SECRET = "pytest-suite-channel-0123456789abcdef"
SUITE_CREDENTIAL_SECRET = "pytest-suite-credential-0123456789abcdef"


@pytest.fixture()
def suite_client(tmp_path, monkeypatch):
    """A Gateway with every suite service assembled, node socket dead."""
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=svc-pytest-suite\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_SUITE_PAYMENT_WEBHOOK_SECRET=%s\n"
        "POPOPX_SUITE_CHANNEL_SECRET=%s\n"
        "POPOPX_SUITE_CREDENTIAL_SECRET=%s\n"
        "POPOPX_SUITE_PLATFORM_FEE_BPS=500\n"
        "POPOPX_SUITE_SUBSCRIPTION_GRACE_HOURS=72\n"
        % (tmp_path / "gateway.db", ADMIN_TOKEN, SUITE_WEBHOOK_SECRET,
           SUITE_CHANNEL_SECRET, SUITE_CREDENTIAL_SECRET),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))

    config = load_config()
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield {
            "client": client,
            "gw": gateway,
            "config": config,
            "root": {"X-Admin-Token": ADMIN_TOKEN},
            "db_path": config.db_path,
        }
    finally:
        gateway.db.close()


def _create_client_and_session(client, root):
    r = client.post("/api/v1/suite/identity/clients",
                    json={"client_id": "client.suite1", "display_name": "Suite Client"},
                    headers=root)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/suite/identity/sessions",
                    json={"client_id": "client.suite1", "service_id": "chat.popopx",
                          "scopes": ["chat.message"], "ttl_ms": 3_600_000},
                    headers=root)
    assert r.status_code == 200, r.text
    return r.json()["session"]


def _create_plan(client, root, *, kind, name, price=0, period_days=0, quota=100):
    r = client.post("/api/v1/suite/plans", json={
        "service_id": "chat.popopx", "name": name, "kind": kind,
        "price_minor": price, "period_days": period_days,
        "quota_json": {"capabilities": [
            {"capability_id": "chat.message", "quota": quota}]},
    }, headers=root)
    assert r.status_code == 200, r.text
    return r.json()["plan"]


def _webhook(client, payload, secret=SUITE_WEBHOOK_SECRET, signature=None):
    raw = json.dumps(payload).encode("utf-8")
    sig = signature if signature is not None else hmac.new(
        secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return client.post("/api/v1/suite/webhooks/payment", content=raw,
                       headers={"X-Popopx-Signature": sig,
                                "Content-Type": "application/json"})


# ── E2E 1: no-node startup and the full offline walk ────────────────────────


def test_no_node_startup_and_full_offline_flow(suite_client):
    client, root, gw = (suite_client["client"], suite_client["root"],
                        suite_client["gw"])
    overview = client.get("/api/v1/suite/overview", headers=root)
    assert overview.status_code == 200, overview.text
    body = overview.json()
    assert body["ok"] is True
    # The node socket is dead; the core is still healthy and says so.
    assert body["adapters"]["core"] == "healthy"
    identities = client.get("/api/v1/suite/identity/services", headers=root).json()
    ids = {row["service_id"] for row in identities["services"]}
    assert {"chat.popopx", "botstudio.popopx", "macnode.popopx"} <= ids

    session = _create_client_and_session(client, root)
    assert session["status"] == "active"

    plan = _create_plan(client, root, kind="free", name="Free Tier")
    sub = client.post("/api/v1/suite/subscriptions",
                      json={"plan_id": plan["plan_id"], "subject_id": "pw_suite_01",
                            "idempotency_key": "sub-free-0001"})
    assert sub.status_code == 200, sub.text
    assert sub.json()["subscription"]["state"] == "active"
    sub_id = sub.json()["subscription"]["subscription_id"]
    # Free plans activate immediately and the entitlement appears in the same flow.
    ents = client.get("/api/v1/suite/entitlements",
                      headers=root, params={"subject_id": "pw_suite_01"}).json()
    assert len(ents["entitlements"]) == 1
    assert ents["entitlements"][0]["source"] == "subscription"

    # Server-side pricing: the caller sends a quantity, never an amount.
    r = client.put("/api/v1/suite/metering/prices", headers=root, json={
        "service_id": "chat.popopx", "meter": "requests", "unit_price_minor": 3})
    assert r.status_code == 200, r.text
    usage = {"service_id": "chat.popopx", "subject_id": "pw_suite_01",
             "meter": "requests", "quantity": 5,
             "idempotency_key": "usage-suite-0001"}
    first = client.post("/api/v1/suite/metering/usage", headers=root, json=usage)
    assert first.status_code == 200, first.text
    assert first.json()["event"]["amount_minor"] == 15
    dup = client.post("/api/v1/suite/metering/usage", headers=root, json=usage)
    assert dup.status_code == 200, dup.text
    assert dup.json()["created"] is False
    summary = client.get("/api/v1/suite/metering/summary", headers=root).json()["summary"]
    assert summary["events"]["count"] == 1
    assert summary["events"]["amount_minor"] == 15

    ch = client.post("/api/v1/suite/channels/sessions", headers=root, json={
        "channel_kind": "user_service", "initiator_id": "pw_suite_01",
        "responder_id": "chat.popopx", "ttl_ms": 60_000})
    assert ch.status_code == 200, ch.text
    channel = ch.json()["session"]
    assert channel["state"] == "active"
    assert set(channel["fingerprints"]) == {"identity", "session", "epoch"}
    assert "session_key" not in ch.text and "epoch_key" not in ch.text

    cred = client.post("/api/v1/suite/credentials", headers=root, json={
        "client_id": "client.suite1", "service_id": "chat.popopx",
        "capability_id": "chat.message", "audience": "botstudio.popopx",
        "ttl_ms": 600_000, "quota": 5})
    assert cred.status_code == 200, cred.text
    sealed = cred.json()["credential"]
    verified = client.post("/api/v1/suite/credentials/verify",
                           json={"credential": sealed,
                                 "audience": "botstudio.popopx"})
    assert verified.status_code == 200, verified.text
    assert verified.json()["credential_id"] == sealed["credential_id"]

    # The free subscription is alive at the end of the walk.
    got = client.get("/api/v1/suite/subscriptions/%s" % sub_id, headers=root)
    assert got.json()["subscription"]["state"] == "active"


# ── E2E 2: public doors vs admin doors ──────────────────────────────────────


def test_public_doors_need_no_token_and_admin_doors_do(suite_client):
    client, root = suite_client["client"], suite_client["root"]
    for method, path in (
        ("GET", "/api/v1/suite/directory"),
        ("GET", "/api/v1/suite/plans"),
        ("GET", "/api/v1/suite/credentials/public-key"),
        ("GET", "/api/v1/suite/identity/services/chat.popopx"),
    ):
        r = client.request(method, path)
        assert r.status_code == 200, "%s %s -> %s" % (method, path, r.status_code)
    for method, path in (
        ("GET", "/api/v1/suite/overview"),
        ("GET", "/api/v1/suite/identity/events"),
        ("GET", "/api/v1/suite/adapters"),
        ("GET", "/api/v1/suite/metering/summary"),
    ):
        assert client.request(method, path).status_code == 401, path
    # Control: the same admin door answers with the token.
    assert client.get("/api/v1/suite/adapters", headers=root).status_code == 200


# ── E2E 3: webhook ordering and replay idempotency ──────────────────────────


def test_paid_webhook_verifies_then_advances_then_syncs_entitlements(suite_client):
    client, root = suite_client["client"], suite_client["root"]
    plan = _create_plan(client, root, kind="monthly", name="Monthly Pro",
                        price=990, period_days=30)
    sub = client.post("/api/v1/suite/subscriptions",
                      json={"plan_id": plan["plan_id"], "subject_id": "pw_suite_02",
                            "idempotency_key": "sub-paid-0001"}).json()
    subscription = sub["subscription"]
    assert subscription["state"] == "pending"
    subject = {"subject_id": "pw_suite_02"}
    before = client.get("/api/v1/suite/entitlements", headers=root,
                        params=subject).json()["entitlements"]
    assert before == []

    payload = {"event_id": "evt_suite_0001",
               "subscription_id": subscription["subscription_id"],
               "kind": "payment_succeeded", "amount_minor": 990}
    # Unsigned body: the HMAC gate refuses and nothing moves.
    unsigned = client.post("/api/v1/suite/webhooks/payment",
                           content=json.dumps(payload).encode("utf-8"),
                           headers={"Content-Type": "application/json"})
    assert unsigned.status_code == 401, unsigned.text
    assert client.get("/api/v1/suite/subscriptions/%s"
                      % subscription["subscription_id"], headers=root
                      ).json()["subscription"]["state"] == "pending"
    # Wrong-secret signature: still refused.
    assert _webhook(client, payload, secret="not-the-secret-0123456789").status_code == 401

    ok = _webhook(client, payload)
    assert ok.status_code == 200, ok.text
    assert ok.json()["created"] is True
    state = client.get("/api/v1/suite/subscriptions/%s"
                       % subscription["subscription_id"], headers=root
                       ).json()["subscription"]
    assert state["state"] == "active"
    after = client.get("/api/v1/suite/entitlements", headers=root,
                       params=subject).json()["entitlements"]
    assert len(after) == 1
    assert after[0]["source"] == "subscription"
    assert after[0]["service_id"] == "chat.popopx"

    # Replay of the same signed body: accepted but inert (event id is the key).
    replay = _webhook(client, payload)
    assert replay.status_code == 200, replay.text
    assert replay.json()["created"] is False
    again = client.get("/api/v1/suite/entitlements", headers=root,
                       params=subject).json()["entitlements"]
    assert len(again) == 1, "a webhook replay must not mint a second entitlement"
    events = client.get("/api/v1/suite/subscriptions/%s/events"
                        % subscription["subscription_id"], headers=root).json()
    kinds = [event["kind"] for event in events["events"]]
    assert any("payment" in kind or "activated" in kind for kind in kinds), kinds

    # payment_failed on a pending subscription does not activate anything.
    plan2 = _create_plan(client, root, kind="monthly", name="Monthly Two",
                         price=1290, period_days=30)
    sub2 = client.post("/api/v1/suite/subscriptions",
                       json={"plan_id": plan2["plan_id"], "subject_id": "pw_suite_03"}
                       ).json()["subscription"]
    fail = _webhook(client, {"event_id": "evt_suite_0002",
                             "subscription_id": sub2["subscription_id"],
                             "kind": "payment_failed", "amount_minor": 1290})
    assert fail.status_code == 200, fail.text
    still = client.get("/api/v1/suite/subscriptions/%s"
                       % sub2["subscription_id"], headers=root).json()["subscription"]
    assert still["state"] == "pending"


# ── E2E 4: forged / cross-service / expired entitlement wires ──────────────


def test_entitlement_wires_refuse_forgery_expiry_and_cross_service(suite_client):
    client, root, gw = (suite_client["client"], suite_client["root"],
                        suite_client["gw"])
    r = client.post("/api/v1/suite/entitlements", headers=root, json={
        "subject_id": "pw_suite_04", "service_id": "botstudio.popopx",
        "capability_id": "bot.compile", "quota_total": 10,
        "source": "operator_grant"})
    assert r.status_code == 200, r.text
    ent = r.json()["entitlement"]
    wire = gw.suite_entitlements.export_wire(ent["entitlement_id"])
    good = client.post("/api/v1/suite/entitlements/verify", json={"wire": wire})
    assert good.status_code == 200, good.text
    assert good.json()["verified"] == "signature"

    # Rewriting service_id to another service invalidates the signature.
    forged = dict(wire)
    forged["service_id"] = "chat.popopx"
    bad = client.post("/api/v1/suite/entitlements/verify", json={"wire": forged})
    assert bad.status_code in (401, 409), bad.text

    # A wire whose expiry has passed is refused at the window check.
    past = gw.suite_entitlements.issue({
        "subject_id": "pw_suite_04", "service_id": "chat.popopx",
        "capability_id": "chat.message", "source": "operator_grant",
        "expires_at_ms": 1})
    expired_wire = gw.suite_entitlements.export_wire(past["entitlement_id"])
    expired = client.post("/api/v1/suite/entitlements/verify",
                          json={"wire": expired_wire})
    assert expired.status_code in (401, 409), expired.text

    # A revoked row fails the database-backed verification (engine path — the
    # HTTP verify door is deliberately wire-only and database-free).
    from suite.errors import SuiteError

    client.post("/api/v1/suite/entitlements/%s/revoke"
                % ent["entitlement_id"], headers=root, json={"reason": "test"})
    with pytest.raises(SuiteError) as excinfo:
        gw.suite_entitlements.verify(entitlement_id=ent["entitlement_id"])
    assert excinfo.value.code == "entitlement_inactive"


# ── E2E 5: credential audience / tamper / revocation ────────────────────────


def test_credentials_refuse_wrong_audience_tamper_and_revocation(suite_client):
    client, root = suite_client["client"], suite_client["root"]
    _create_client_and_session(client, root)
    cred = client.post("/api/v1/suite/credentials", headers=root, json={
        "client_id": "client.suite1", "service_id": "chat.popopx",
        "capability_id": "chat.message", "audience": "botstudio.popopx",
        "ttl_ms": 600_000}).json()["credential"]
    good = client.post("/api/v1/suite/credentials/verify",
                       json={"credential": cred, "audience": "botstudio.popopx"})
    assert good.status_code == 200, good.text

    wrong = client.post("/api/v1/suite/credentials/verify",
                        json={"credential": cred, "audience": "macnode.popopx"})
    assert wrong.status_code == 401
    assert wrong.json()["error"] == "audience_mismatch"

    tampered = dict(cred)
    tampered["client_id"] = "client.other"
    bad = client.post("/api/v1/suite/credentials/verify",
                      json={"credential": tampered, "audience": "botstudio.popopx"})
    assert bad.status_code == 401
    assert bad.json()["error"] == "signature_invalid"

    client.post("/api/v1/suite/credentials/%s/revoke" % cred["credential_id"],
                headers=root)
    revoked = client.post("/api/v1/suite/credentials/verify",
                          json={"credential": cred, "audience": "botstudio.popopx"})
    assert revoked.status_code == 401
    assert revoked.json()["error"] == "credential_revoked"


# ── E2E 6: channel layers, rotation, revocation, fingerprint-only storage ──


def test_channel_layers_rotate_and_revocation_win_over_retired(suite_client):
    from suite.errors import SuiteError

    client, root, gw = (suite_client["client"], suite_client["root"],
                        suite_client["gw"])
    opened = client.post("/api/v1/suite/channels/sessions", headers=root, json={
        "channel_kind": "service_service", "initiator_id": "chat.popopx",
        "responder_id": "botstudio.popopx", "ttl_ms": 120_000}).json()["session"]
    sid = opened["channel_session_id"]

    derived = gw.suite_channels.derive_session_key(sid)
    assert derived["fingerprint"] == opened["fingerprints"]["session"]
    epoch1 = gw.suite_channels.derive_epoch_key(sid)
    assert epoch1["fingerprint"] == opened["fingerprints"]["epoch"]

    rotated = client.post("/api/v1/suite/channels/sessions/%s/rotate" % sid,
                          headers=root)
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["epoch"]["epoch"] == 2
    # A retired epoch still derives — old frames must keep opening.
    retired = gw.suite_channels.derive_epoch_key(sid, epoch=1)
    assert retired["fingerprint"] == epoch1["fingerprint"]

    revoked = client.post("/api/v1/suite/channels/sessions/%s/epochs/1/revoke"
                          % sid, headers=root)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["epoch"]["status"] == "revoked"
    with pytest.raises(SuiteError) as excinfo:
        gw.suite_channels.derive_epoch_key(sid, epoch=1)
    assert excinfo.value.code == "epoch_revoked"

    closed = client.post("/api/v1/suite/channels/sessions/%s/close" % sid,
                         headers=root, json={"revoke": True})
    assert closed.status_code == 200, closed.text
    with pytest.raises(SuiteError) as excinfo:
        gw.suite_channels.derive_epoch_key(sid)
    assert excinfo.value.code == "session_inactive"

    # Only fingerprints live in the database: no key column, every commitment
    # is a sha256 hex digest.
    columns = {row["name"] for row in gw.db.query(
        "PRAGMA table_info(suite_channel_epochs)")}
    assert not {name for name in columns if name.endswith("_key")}
    rows = gw.db.query("SELECT * FROM suite_channel_epochs")
    assert rows
    for row in rows:
        for name in ("identity_fingerprint", "session_fingerprint",
                     "epoch_fingerprint"):
            value = str(row[name])
            assert len(value) == 64 and all(c in "0123456789abcdef" for c in value)

    # A tampered commitment is caught by the next derivation.
    tampered_session = client.post("/api/v1/suite/channels/sessions", headers=root,
                                   json={"channel_kind": "private",
                                         "initiator_id": "pw_suite_06",
                                         "responder_id": "chat.popopx",
                                         "ttl_ms": 60_000}).json()["session"]
    tsid = tampered_session["channel_session_id"]
    row = gw.db.query_one(
        "SELECT channel_id, epoch FROM suite_channel_epochs WHERE session_id = ?",
        (tsid,))
    with gw.db.transaction() as conn:
        conn.execute(
            "UPDATE suite_channel_epochs SET session_fingerprint = ?"
            " WHERE channel_id = ? AND epoch = ?",
            ("0" * 64, row["channel_id"], row["epoch"]))
    with pytest.raises(SuiteError) as excinfo:
        gw.suite_channels.derive_session_key(tsid)
    assert excinfo.value.code == "master_secret_mismatch"

    # A different master secret cannot speak this channel at all.
    from suite.channel import ChannelManager
    other = ChannelManager(gw.db, b"x" * 32)
    with pytest.raises(SuiteError) as excinfo:
        other.derive_session_key(tampered_session["channel_session_id"])
    assert excinfo.value.code == "master_secret_mismatch"


# ── E2E 7: adapter isolation and bounded backoff ────────────────────────────


def test_adapters_isolate_failures_and_back_off_bounded(suite_client):
    client, root, gw = (suite_client["client"], suite_client["root"],
                        suite_client["gw"])
    rows = client.get("/api/v1/suite/adapters", headers=root).json()
    by_id = {row["adapter_id"]: row for row in rows["adapters"]}
    assert set(by_id) == {"chat", "bot_studio", "mac_node"}
    assert rows["health"]["core"] == "healthy"
    # External modules ship switched off; the core never depends on them.
    assert {row["status"] for row in rows["adapters"]} == {"disabled"}

    # Enabling one adapter moves nothing else.
    client.post("/api/v1/suite/adapters/chat/state", headers=root,
                json={"action": "enable"})
    refreshed = {row["adapter_id"]: row for row in client.get(
        "/api/v1/suite/adapters", headers=root).json()["adapters"]}
    assert refreshed["chat"]["status"] == "enabled"
    assert refreshed["bot_studio"]["status"] == "disabled"
    assert refreshed["mac_node"]["status"] == "disabled"
    client.post("/api/v1/suite/adapters/chat/state", headers=root,
                json={"action": "disable"})
    assert gw.suite_adapters.get("chat")["status"] == "disabled"
    assert gw.suite_adapters.get("bot_studio")["status"] == "disabled"

    # Failures deepen the backoff 3 s → 6 s → 12 s, then mark disconnected.
    stamps = []
    for _ in range(3):
        row = gw.suite_adapters.record_result("mac_node", False, "probe failed")
        stamps.append(int(row["next_retry_ms"]) - int(row["updated_at_ms"]))
    assert stamps == [3_000, 6_000, 12_000], stamps
    assert gw.suite_adapters.get("mac_node")["health_status"] == "disconnected"
    assert gw.suite_adapters.get("bot_studio")["health_status"] == "unknown"
    assert gw.suite_adapters.get("chat")["health_status"] == "unknown"

    # One success clears the backoff without touching the neighbour.
    healed = gw.suite_adapters.record_result("mac_node", True)
    assert healed["health_status"] == "healthy"
    assert healed["failure_count"] == 0

    # Revocation is terminal; enable refuses, disable stays idempotent.
    client.post("/api/v1/suite/adapters/bot_studio/state", headers=root,
                json={"action": "revoke"})
    disabled_after_revoke = client.post("/api/v1/suite/adapters/bot_studio/state",
                                        headers=root, json={"action": "disable"})
    assert disabled_after_revoke.json()["adapter"]["status"] == "revoked"
    refused = client.post("/api/v1/suite/adapters/bot_studio/state", headers=root,
                          json={"action": "enable"})
    assert refused.status_code == 409
    assert refused.json()["error"] == "adapter_revoked"
    health = client.get("/api/v1/suite/adapters", headers=root).json()["health"]
    assert health["core"] == "healthy"


# ── E2E 8: genuine v10 file migrates in place ──────────────────────────────


def test_schema_v11_migrates_a_v10_ledger_check(tmp_path):
    from app.database import SCHEMA_VERSION, Database

    path = tmp_path / "v10.db"
    conn = sqlite3.connect(str(path))
    conn.execute(
        "CREATE TABLE ledger_transactions ("
        " txn_id TEXT PRIMARY KEY,"
        " wallet_id TEXT NOT NULL,"
        " kind TEXT NOT NULL"
        "  CHECK (kind IN ('grant','reserve','capture','release','refund',"
        "                  'gift_card_issue','gift_card_redeem','gift_card_refund')),"
        " idempotency_key TEXT NOT NULL UNIQUE,"
        " amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),"
        " currency TEXT NOT NULL,"
        " order_id TEXT NOT NULL DEFAULT '',"
        " prev_hash TEXT NOT NULL,"
        " entry_hash TEXT NOT NULL,"
        " detail_json TEXT NOT NULL DEFAULT '{}',"
        " created_at_ms INTEGER NOT NULL)")
    conn.execute(
        "INSERT INTO ledger_transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("txn_v10_0001", "wallet:v10", "grant", "grant:v10-0001", 500, "POPX-CP",
         "", "0" * 64, "a" * 64, "{}", 1_700_000_000_000))
    conn.execute("PRAGMA user_version=10")
    conn.commit()
    conn.close()

    db = Database(path)
    try:
        version = int(db.query_one("PRAGMA user_version")["user_version"])
        assert version == SCHEMA_VERSION >= 11
        sql = db.query_one(
            "SELECT sql FROM sqlite_master WHERE type='table'"
            " AND name='ledger_transactions'")["sql"]
        assert "'usage_reserve'" in sql and "'usage_capture'" in sql
        kept = db.query_one(
            "SELECT * FROM ledger_transactions WHERE txn_id = ?", ("txn_v10_0001",))
        assert int(kept["amount_minor"]) == 500 and kept["entry_hash"] == "a" * 64
    finally:
        db.close()

    # The widened CHECK admits the new vocabulary; a bogus kind still fails.
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            "INSERT INTO ledger_transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("txn_v11_0001", "wallet:v10", "usage_capture", "usage_capture:v11-0001",
             3, "POPX-CP", "", "a" * 64, "b" * 64, "{}", 1_700_000_000_001))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO ledger_transactions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("txn_v11_bad", "wallet:v10", "not_a_kind", "usage_capture:v11-bad",
                 3, "POPX-CP", "", "b" * 64, "c" * 64, "{}", 1_700_000_000_002))
    finally:
        conn.close()


# ── E2E 9: backup-restore drill ─────────────────────────────────────────────


def test_backup_restores_into_a_second_gateway(suite_client, tmp_path):
    from dataclasses import replace

    from app.database import SCHEMA_VERSION
    from app.main import Gateway

    client, root, gw, config = (suite_client["client"], suite_client["root"],
                                suite_client["gw"], suite_client["config"])
    # Put something into every family first.
    _create_client_and_session(client, root)
    plan = _create_plan(client, root, kind="free", name="Backup Free")
    client.post("/api/v1/suite/subscriptions",
                json={"plan_id": plan["plan_id"], "subject_id": "pw_suite_09"})
    client.put("/api/v1/suite/metering/prices", headers=root, json={
        "service_id": "chat.popopx", "meter": "tokens", "unit_price_minor": 1})
    client.post("/api/v1/suite/metering/usage", headers=root, json={
        "service_id": "chat.popopx", "subject_id": "pw_suite_09",
        "meter": "tokens", "quantity": 7, "idempotency_key": "usage-suite-0009"})

    source = sqlite3.connect(str(config.db_path))
    restored_path = tmp_path / "restored.db"
    dest = sqlite3.connect(str(restored_path))
    try:
        source.backup(dest)
    finally:
        dest.close()
        source.close()

    restored_cfg = replace(config, db_path=restored_path)
    restored = Gateway(restored_cfg)
    try:
        assert len(restored.suite_identity.list_services()) == len(
            gw.suite_identity.list_services())
        source_summary = client.get("/api/v1/suite/metering/summary",
                                    headers=root).json()["summary"]
        assert restored.suite_metering.summary()["events"]["count"] == \
            source_summary["events"]["count"]
        assert restored.suite_subscriptions.subscriptions()
        assert restored.platform_ledger.verify_chain() == \
            gw.platform_ledger.verify_chain()
        assert int(restored.db.query_one("PRAGMA user_version")["user_version"]) == SCHEMA_VERSION
    finally:
        restored.db.close()
