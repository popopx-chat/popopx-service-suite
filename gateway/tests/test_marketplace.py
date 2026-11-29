# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The open service catalog and its anonymous meter, asserted against real SQLite.

The privacy test follows ``test_data_lifecycle``: the sentinel is offered to the
meter under identity-shaped field names, every refusal is checked by its stable
code, no row may exist afterwards, and the WAL is checkpointed before every
database file is scanned for the sentinel. A control string is then written into
a table that is *meant* to persist, so a scan that could never find anything
fails instead of passing for the wrong reason.
"""

from __future__ import annotations

import pytest

from app.database import Database
from marketplace import manifest as manifest_module
from marketplace import metering, store
from marketplace.errors import MarketplaceError

SENTINEL = "pytest-CALLER-SENTINEL-91be"
CONTROL = "pytest-CONTROL-must-be-found-2f47"
NOW = 1_700_000_000_000
DAY_MS = 86_400_000


def base_manifest(**overrides):
    document = {
        "service_id": "demo.room-booking",
        "name": "演示会议室预约",
        "description": "两级菜单的预约演示服务",
        "category": "booking",
        "capabilities": ["room.availability", "room.book"],
        "pricing": "free",
        "api_version": "v1",
    }
    document.update(overrides)
    return document


@pytest.fixture()
def db(tmp_path):
    database = Database(tmp_path / "catalog.db")
    try:
        yield database
    finally:
        database.close()


def checkpoint(database) -> None:
    database.connection().execute("PRAGMA wal_checkpoint(FULL)")


def database_bytes(tmp_path) -> bytes:
    return b"".join(
        path.read_bytes() for path in sorted(tmp_path.glob("catalog.db*")) if path.is_file()
    )


def test_the_manifest_schema_is_closed_and_hashes_canonically():
    normalised = manifest_module.normalize(base_manifest())
    assert normalised["schema"] == manifest_module.SCHEMA
    # Key order is presentation, not identity: the hash covers canonical bytes.
    reordered = dict(reversed(list(base_manifest().items())))
    assert manifest_module.manifest_hash(manifest_module.normalize(reordered)) == (
        manifest_module.manifest_hash(normalised)
    )
    with pytest.raises(MarketplaceError) as refused:
        manifest_module.normalize(base_manifest(contact_id=42))
    assert refused.value.code == "field_unknown"
    with pytest.raises(MarketplaceError) as unpriced:
        manifest_module.normalize(base_manifest(pricing="per_call"))
    assert unpriced.value.code in ("price_required", "price_per_call_required")


def test_register_browse_and_detail_round_trip(db):
    created = store.register(db, base_manifest(), quota_calls=5, now_ms_value=NOW)
    assert created["created"] is True and created["unchanged"] is False
    assert created["service"]["signed"] is False

    other = store.register(
        db, base_manifest(service_id="demo.translate", name="演示翻译", category="translation"),
        now_ms_value=NOW + 1,
    )
    assert other["created"] is True

    names = [entry["service_id"] for entry in store.list_services(db)]
    assert names == ["demo.room-booking", "demo.translate"]
    assert [entry["service_id"] for entry in store.list_services(db, category="booking")] == [
        "demo.room-booking"
    ]
    assert [entry["service_id"] for entry in store.list_services(db, query="翻译")] == [
        "demo.translate"
    ]

    detail = store.get_service(db, "demo.room-booking", include_manifest=True)
    assert detail["manifest"]["capabilities"] == ["room.availability", "room.book"]
    # The public shape carries the signature's *presence*, never its bytes.
    assert "signature" not in detail and detail["manifest_hash"] == created["service"]["manifest_hash"]


def test_identical_bytes_are_a_noop_and_different_bytes_require_replace(db):
    first = store.register(db, base_manifest(), quota_calls=3, now_ms_value=NOW)
    same = store.register(db, base_manifest(), quota_calls=3, now_ms_value=NOW + 5)
    assert same["unchanged"] is True and same["created"] is False and same["updated"] is False

    with pytest.raises(MarketplaceError) as conflict:
        store.register(db, base_manifest(name="改了名字"), now_ms_value=NOW + 6)
    assert conflict.value.code == "service_exists"

    replaced = store.register(
        db, base_manifest(name="改了名字"), replace=True, quota_calls=3, now_ms_value=NOW + 7
    )
    assert replaced["updated"] is True and replaced["service"]["name"] == "改了名字"
    assert replaced["service"]["created_at_ms"] == first["service"]["created_at_ms"]


def test_deregister_hides_the_service_but_keeps_its_usage_readable(db):
    store.register(db, base_manifest(), quota_calls=None, now_ms_value=NOW)
    metering.record_call(db, "demo.room-booking", status_code=200, now_ms_value=NOW)

    removed = store.remove(db, "demo.room-booking", now_ms_value=NOW + 1)
    assert removed["removed"] is True
    assert store.get_service(db, "demo.room-booking") is None
    assert store.list_services(db) == []

    summary = metering.summary(db, "demo.room-booking")
    assert summary["status"] == "removed" and summary["total_calls"] == 1
    assert store.remove(db, "demo.room-booking")["removed"] is False


def test_metering_deducts_the_quota_then_refuses_and_can_be_bypassed_explicitly(db):
    store.register(db, base_manifest(), quota_calls=2, now_ms_value=NOW)

    first = metering.record_call(db, "demo.room-booking", status_code=200, now_ms_value=NOW)
    second = metering.record_call(db, "demo.room-booking", status_code=500, now_ms_value=NOW + 1)
    third = metering.record_call(db, "demo.room-booking", status_code=200, now_ms_value=NOW + 2)
    forced = metering.record_call(
        db, "demo.room-booking", status_code=200, enforce_quota=False, now_ms_value=NOW + 3
    )
    assert first["recorded"] is True and first["remaining"] == 1
    assert second["recorded"] is True and second["remaining"] == 0
    assert third["allowed"] is False and third["recorded"] is False and third["used"] == 2
    assert forced["recorded"] is True and forced["used"] == 3

    summary = metering.summary(db, "demo.room-booking")
    assert summary["total_calls"] == 3
    assert summary["by_status"] == {"200": 2, "500": 1}

    # The next window starts empty: a quota is per window, not for all time.
    rolled = metering.record_call(
        db, "demo.room-booking", status_code=200, now_ms_value=NOW + DAY_MS
    )
    assert rolled["recorded"] is True
    assert len({row["window_start_ms"] for row in metering.summary(db, "demo.room-booking")["windows"]}) == 2


def test_identity_shaped_fields_are_refused_by_name_and_never_reach_any_file(db, tmp_path):
    store.register(db, base_manifest(), quota_calls=None, now_ms_value=NOW)

    for field in ("contact_id", "queue_address", "pairwise_uid", "prompt"):
        with pytest.raises(MarketplaceError) as refused:
            metering.record_from_body(
                db, {"service_id": "demo.room-booking", field: SENTINEL}, now_ms_value=NOW
            )
        assert refused.value.code == "identity_field_refused", field
    with pytest.raises(MarketplaceError) as unknown:
        metering.record_from_body(
            db, {"service_id": "demo.room-booking", "memo": SENTINEL}, now_ms_value=NOW
        )
    assert unknown.value.code == "field_unknown"

    assert db.scalar("SELECT COUNT(*) FROM usage_meter") == 0
    columns = {row["name"] for row in db.query("PRAGMA table_info(usage_meter)")}
    assert columns == {"service_id", "window_start_ms", "status_code", "calls", "updated_at_ms"}

    checkpoint(db)
    assert SENTINEL.encode() not in database_bytes(tmp_path)

    db.execute(
        "INSERT INTO data_lifecycle_audit"
        " (task_id, principal, tool, mode, action, status_code, created_at_ms)"
        " VALUES (?, '', 'control', 'ephemeral', 'admit', 200, 1)",
        (CONTROL,),
    )
    checkpoint(db)
    raw = database_bytes(tmp_path)
    assert CONTROL.encode() in raw, "the scan cannot see a row that was meant to persist"
    assert SENTINEL.encode() not in raw


def test_recording_against_an_unknown_service_is_a_named_refusal(db):
    with pytest.raises(MarketplaceError) as missing:
        metering.record_call(db, "demo.nothing-here", now_ms_value=NOW)
    assert missing.value.code == "service_not_found"
