# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The docs/sheets connector: mandatory PII stripping, exact-host allowlist, menus.

Two halves that fail differently. Outbound: a booking-receipt-shaped payload with
a name, phone, e-mail and card number goes through `strip_pii` and a signed POST;
the captured body must keep the numbers the merchant needs and none of the
identities, and every SQLite byte is scanned afterwards against the sentinels with
a control string. Inbound: a document is only allowed to build the two-level menu
the phone renders, and every URL it carries — the receiver's and each entry's —
is checked against the same exact-host allowlist.
"""

from __future__ import annotations

import json

import pytest

from app.database import Database
from app.vault import SecretBox
from connectors import verify_signed_body
from connectors.docs_adapter import DocsAdapter, strip_pii

SECRET = "docs-pytest-secret-0000000001"
SENTINEL_TEXT = "张三 13800001111 guest@example.test 4111111111111111"
PII_CONTROL = "docs-CONTROL-must-be-found-51bb"
NOW = 1_790_000_000_000


@pytest.fixture()
def db(tmp_path):
    database = Database(tmp_path / "docs.db")
    try:
        yield database
    finally:
        database.close()


def adapter_with(db, responses):
    captured = []
    sinks = []

    def fetcher(method, url, headers, body):
        captured.append((method, url, dict(headers), body))
        return responses.pop(0)

    adapter = DocsAdapter(
        db,
        allowed_domains=["sheets.googleapis.com"],
        vault=SecretBox(""),
        fetcher=fetcher,
        menu_sink=lambda items: sinks.append(list(items)) or {"stored": True},
        now_fn=lambda: NOW,
    )
    return adapter, captured, sinks


def register(adapter):
    return adapter.register(
        kind="google_sheets",
        url="https://sheets.googleapis.com/v4/spreadsheets/x",
        secret=SECRET,
        now_ms_value=NOW,
    )


def test_strip_pii_drops_forbidden_keys_and_masks_shapes():
    safe = strip_pii({
        "booking": {"slot_id": "slot_1", "amount_cents": 9900,
                     "guest_name": SENTINEL_TEXT, "phone": "13800001111",
                     "note": "call 13800001111 or guest@example.test"},
        "entries": [{"card_number": "4111111111111111", "cvv": "123", "sku_id": "sku_1"}],
        "order_ref": "#1001",
    })
    rendered = json.dumps(safe, ensure_ascii=False)
    assert safe["booking"]["slot_id"] == "slot_1" and safe["booking"]["amount_cents"] == 9900
    assert safe["entries"] == [{"sku_id": "sku_1"}]
    assert "13800001111" not in rendered and "guest@example.test" not in rendered
    assert "4111111111111111" not in rendered and "guest_name" not in rendered


def test_a_push_is_scrubbed_signed_and_never_written_to_disk(db):
    adapter, captured, _sinks = adapter_with(db, [(200, b'{"ok":true}')])
    receiver = register(adapter)
    result = adapter.push(
        receiver["receiver_id"],
        {"event": "booking_receipt", "amount_cents": 9900, "order_ref": "#1001",
         "guest_name": SENTINEL_TEXT, "phone": "13800001111",
         "entries": [{"slot_id": "slot_1", "note": SENTINEL_TEXT}]},
        event="booking_receipt",
        now_ms_value=NOW,
    )
    method, url, headers, body = captured[-1]
    assert method == "POST" and url.startswith("https://sheets.googleapis.com/")
    verify_signed_body(body, headers["X-Popopx-Signature"], SECRET, now_ms_value=NOW)
    assert b"13800001111" not in body and b"guest@example.test" not in body
    assert b"4111111111111111" not in body and SENTINEL_TEXT.encode() not in body
    assert b'"amount_cents":9900' in body and b'"slot_id":"slot_1"' in body
    assert result["entry_count"] == 1

    db.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('docs_control', ?, 1)",
               ('"%s"' % PII_CONTROL,))
    db.connection().execute("PRAGMA wal_checkpoint(FULL)")
    path = db.path
    raw = b"".join(item.read_bytes() for item in (path, path.with_name(path.name + "-wal")) if item.exists())
    assert b"13800001111" not in raw and SENTINEL_TEXT.encode() not in raw
    assert PII_CONTROL.encode() in raw  # control: the scan really sees the file


def test_the_allowlist_is_exact_and_rechecked_when_the_row_is_used(db):
    adapter, captured, _sinks = adapter_with(db, [])
    with pytest.raises(Exception) as bad_host:
        adapter.register(kind="generic", url="https://evil.example.test/x", secret=SECRET)
    assert getattr(bad_host.value, "code", "") == "docs_host_not_allowed"
    with pytest.raises(Exception) as http:
        adapter.register(kind="generic", url="http://sheets.googleapis.com/x", secret=SECRET)
    assert getattr(http.value, "code", "") == "docs_url_invalid"
    receiver = register(adapter)
    assert SECRET not in json.dumps(receiver) and "spreadsheets/x" not in json.dumps(receiver)
    db.execute("UPDATE docs_receivers SET url_sealed = ? WHERE receiver_id = ?",
               ("https://evil.example.test/x", receiver["receiver_id"]))
    with pytest.raises(Exception) as moved:
        adapter.push(receiver["receiver_id"], {"ok": True})
    assert getattr(moved.value, "code", "") == "docs_host_not_allowed"
    assert captured == []


def test_a_pull_builds_a_two_level_menu_and_refuses_a_third(db):
    document = {"menus": [{"title": "客服文档", "entries": [
        {"title": "退货政策", "payload": "docs.return"},
        {"title": "门店地址", "url": "https://sheets.googleapis.com/v4/spreadsheets/x#store"},
    ]}]}
    adapter, captured, sinks = adapter_with(db, [(200, json.dumps(document).encode("utf-8"))])
    receiver = register(adapter)
    pulled = adapter.pull(receiver["receiver_id"], now_ms_value=NOW)
    assert pulled["entry_count"] == 2 and pulled["stored"] == {"stored": True}
    parent = sinks[0][0]
    assert parent["kind"] == "click" and parent["action"] == "send_cmd"
    assert [leaf["title"] for leaf in parent["sub_items"]] == ["退货政策", "门店地址"]
    assert parent["sub_items"][1]["kind"] == "view"

    too_deep = {"entries": [{"title": "x%d" % i, "payload": "p%d" % i} for i in range(6)]}
    adapter_few, _captured, _sinks = adapter_with(db, [(200, json.dumps(too_deep).encode("utf-8"))])
    with pytest.raises(Exception) as refused:
        adapter_few.pull(receiver["receiver_id"], now_ms_value=NOW)
    assert getattr(refused.value, "code", "") == "docs_menu_invalid"

    off_list = {"entries": [{"title": "evil", "url": "https://evil.example.test/x"}]}
    adapter_off, _captured2, _sinks2 = adapter_with(db, [(200, json.dumps(off_list).encode("utf-8"))])
    with pytest.raises(Exception) as blocked:
        adapter_off.pull(receiver["receiver_id"], now_ms_value=NOW)
    assert getattr(blocked.value, "code", "") == "docs_host_not_allowed"


def test_a_failed_pull_is_logged_as_counts_not_content(db):
    adapter, _captured, _sinks = adapter_with(db, [(500, b"provider said no")])
    receiver = register(adapter)
    with pytest.raises(Exception) as failed:
        adapter.pull(receiver["receiver_id"], now_ms_value=NOW)
    assert getattr(failed.value, "code", "") == "docs_pull_rejected"
    row = dict(db.query_one("SELECT * FROM docs_sync_log ORDER BY id DESC LIMIT 1"))
    assert row["status"] == "http_500" and row["entry_count"] == 0
    assert "payload" not in row and "url" not in row and "body" not in row
    audit = db.query_one("SELECT * FROM connector_audit ORDER BY id DESC LIMIT 1")
    assert dict(audit)["connector"] == "docs" and dict(audit)["outcome"] == "http_500"


def test_the_docs_routes_register_without_echoing_the_secret(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    assert client.get("/api/v1/connectors/docs/receivers").status_code == 401
    made = client.post(
        "/api/v1/connectors/docs/receivers",
        headers=root,
        json={"kind": "google_sheets", "url": "https://sheets.googleapis.com/v4/spreadsheets/x",
              "secret": SECRET},
    )
    assert made.status_code == 200, made.text
    assert SECRET not in made.text and "spreadsheets/x" not in made.text
    assert made.json()["receiver"]["host"] == "sheets.googleapis.com"
    listed = client.get("/api/v1/connectors/docs/receivers", headers=root)
    assert listed.status_code == 200
    assert listed.json()["allowed_domains"] == ["sheets.googleapis.com"]
    assert SECRET not in listed.text
    refused = client.post(
        "/api/v1/connectors/docs/receivers",
        headers=root,
        json={"kind": "generic", "url": "https://evil.example.test/x", "secret": SECRET},
    )
    assert refused.status_code == 403 and refused.json()["error"] == "docs_host_not_allowed"
