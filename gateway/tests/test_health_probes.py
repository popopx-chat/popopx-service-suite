# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""`/health/live` and `/health/ready`, at the seams that make them different routes.

The pair exists because the two questions have different failure semantics:

* liveness asks only "does the process answer", so a broken SQLite file must
  *not* fail it — a restart is not a fix for a database, and a container
  healthcheck that restarts on it loops;
* readiness asks "can this instance serve orders", so an unreachable database
  and a schema that is not the version this code was written for must both
  answer 503 instead of a cheerful 200.

Every failure here is injected at the `Database` layer (a raising `query_one`) or
at the version source (`app.database.SCHEMA_VERSION`), not inside the handlers,
so the tests exercise the real query calls the probe makes.
"""

from __future__ import annotations

import sqlite3

from app import __version__
from app.database import SCHEMA_VERSION


def test_live_reports_status_and_version_without_credentials(gateway_client):
    response = gateway_client["client"].get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "live", "version": __version__}


def test_live_passes_through_the_security_middleware(gateway_client):
    response = gateway_client["client"].get("/health/live")

    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"


def test_live_survives_a_broken_database(gateway_client, monkeypatch):
    def boom(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(gateway_client["gateway"].db, "query_one", boom)

    response = gateway_client["client"].get("/health/live")

    assert response.status_code == 200
    assert response.json()["status"] == "live"


def test_ready_reports_the_live_schema_version(gateway_client):
    response = gateway_client["client"].get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "version": __version__,
        "schema_version": SCHEMA_VERSION,
    }


def test_ready_fails_closed_when_the_database_raises(gateway_client, monkeypatch):
    def boom(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(gateway_client["gateway"].db, "query_one", boom)

    response = gateway_client["client"].get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "unready",
        "version": __version__,
        "error": "database_unavailable",
    }


def test_ready_fails_closed_on_schema_mismatch(gateway_client, monkeypatch):
    import app.database as database_module

    monkeypatch.setattr(database_module, "SCHEMA_VERSION", SCHEMA_VERSION + 1)

    response = gateway_client["client"].get("/health/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "unready"
    assert body["error"] == "schema_mismatch"
    assert body["schema_version"] == SCHEMA_VERSION
    assert body["expected_schema_version"] == SCHEMA_VERSION + 1


def test_both_probes_are_declared_public_and_the_table_stays_gated(gateway_client):
    from app.main import PUBLIC_ROUTE_KEYS, assert_routes_are_gated, route_census

    census = route_census()
    declared = {(str(row["verb"]).upper(), str(row["path"])) for row in census}

    assert ("GET", "/health/live") in declared
    assert ("GET", "/health/ready") in declared
    assert ("GET", "/health/live") in PUBLIC_ROUTE_KEYS
    assert ("GET", "/health/ready") in PUBLIC_ROUTE_KEYS
    assert assert_routes_are_gated() == len(census)
