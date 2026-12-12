# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Signed release updates, end to end — no mocks in the security path.

A real local HTTP release server holds the manifest, its detached signature and
the artifact archive; the keypair is generated for each test and handed to the
manager through ``POPOPX_UPDATE_PUBLIC_KEY``'s plumbing (``UpdateSettings``).
The gateway's restart is a real subprocess script that inspects the live tree —
exactly what ``popopx-suite update`` does to a running install — and /healthz is
a real HTTP server whose reported version changes only when that script runs.

* **E2E 1** — a verified upgrade: tree switched, database hot-backed-up
  (integrity ok, 0600), health probe sees the new version, audit chain verifies.
* **E2E 2** — a tampered artifact (same byte length, different digest) is
  refused before anything is switched.
* **E2E 3** — a manifest signed with another key is refused before the
  artifact is even requested.
* **E2E 4** — the new version migrates the database, then fails to answer
  /healthz: tree, database and process are rolled back to the old version, and
  the pre-upgrade backup survives as the operator's evidence.
* **E2E 5** — the checkout layout (install root is the live tree) stages the
  verified tree outside the directory it renames aside.
* **E2E 6** — automatic triggers obey POPOPX_AUTO_UPDATE_MODE; a manual
  trigger never does.
* **E2E 7** — the console doors: status/check/apply behind the admin token,
  confirm-required apply, and /healthz carrying the version the probe compares.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sqlite3
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from commerce import ed25519
from updater import (
    UpdateError,
    UpdateManager,
    UpdateSettings,
    verify_chain,
)
from updater.audit import UpdateAuditLog
from updater.manager import read_code_version

BROKEN_VERSION = "9.9.9"


# ── fixtures: two HTTP servers and the pieces of an install ──────────────────


class ReleaseServer:
    """Serves whatever bytes a test registers; records every request path."""

    def __init__(self) -> None:
        self.routes = {}
        self.hits = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler API
                outer.hits.append(self.path)
                body = outer.routes.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def __enter__(self) -> "ReleaseServer":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


class HealthServer:
    """`/healthz` that answers with whatever the restart script last wrote."""

    def __init__(self, state_path: Path) -> None:
        self.state_path = state_path
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                try:
                    state = json.loads(outer.state_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    state = {"status": 500, "version": "unreadable"}
                body = json.dumps({"ok": True,
                                   "version": str(state.get("version", ""))}).encode("utf-8")
                status = int(state.get("status", 200))
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d/healthz" % self.httpd.server_address[1]

    def __enter__(self) -> "HealthServer":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


# The "service manager": reads the live tree, then either reports the new
# version as healthy or — for the deliberately broken release — runs its
# database migration and dies before answering, which is what a real failed
# boot looks like from the probe's side.
RESTART_SCRIPT = '''\
import json, re, sqlite3, sys
from pathlib import Path

root, state_path, db_path = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
current, src = root / "current", root / "src"
live = current if current.is_symlink() else (src if (src / "gateway").is_dir() else root)
text = (live / "gateway" / "app" / "__init__.py").read_text(encoding="utf-8")
version = re.search(r'__version__ = "([^"]+)"', text).group(1)
if version == "%s":
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE IF NOT EXISTS migration_marker (version TEXT)")
    conn.execute("INSERT INTO migration_marker VALUES (?)", (version,))
    conn.commit()
    conn.close()
    sys.exit(0)
Path(state_path).write_text(json.dumps({"version": version}), encoding="utf-8")
''' % BROKEN_VERSION


def _make_tree(root: Path, version: str) -> Path:
    app = root / "gateway" / "app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "__init__.py").write_text('__version__ = "%s"\n' % version, encoding="utf-8")
    return root


def _managed_install(base: Path, version: str) -> tuple:
    root = base / "install"
    release = _make_tree(root / "releases" / version, version)
    root.mkdir(parents=True, exist_ok=True)
    os.symlink("releases/" + version, root / "current")
    return root, release


def _legacy_install(base: Path, version: str) -> Path:
    """The Ubuntu installer layout: ``<root>/src`` is the live tree."""
    root = base / "install"
    _make_tree(root / "src", version)
    return root


def _make_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE widgets (name TEXT)")
        conn.execute("INSERT INTO widgets VALUES ('pre-update')")
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    finally:
        conn.close()


def _archive(builder: Path, version: str) -> bytes:
    import io
    import tarfile

    payload = ('__version__ = "%s"\n' % version).encode("utf-8")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("gateway")
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        tar.addfile(info)
        info = tarfile.TarInfo("gateway/app")
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        tar.addfile(info)
        info = tarfile.TarInfo("gateway/app/__init__.py")
        info.size = len(payload)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _keypair(seed_text: str) -> tuple:
    secret = hashlib.sha256(seed_text.encode("utf-8")).digest()
    return secret, ed25519.public_key(secret)


def _manifest_bytes(version: str, artifact_url: str, artifact: bytes, secret: bytes,
                    *, security_patch: bool = False, min_schema: int = 1) -> bytes:
    document = {
        "format": "popopx.release.manifest.v1",
        "product": "popopx-service-suite",
        "version": version,
        "tag": "v" + version,
        "commit_sha": "a" * 40,
        "min_schema_version": min_schema,
        "security_patch": security_patch,
        "published_at": "2026-12-12T00:00:00Z",
        "artifacts": [{
            "platform": "any",
            "url": artifact_url,
            "sha256": hashlib.sha256(artifact).hexdigest(),
            "size": len(artifact),
        }],
    }
    return json.dumps(document, sort_keys=True).encode("utf-8")


def _publish(server: ReleaseServer, manifest: bytes, secret: bytes,
             artifact: bytes) -> None:
    server.routes["/release-manifest.json"] = manifest
    server.routes["/release-manifest.json.sig"] = ed25519.b64encode(
        ed25519.sign(secret, manifest)).encode("ascii")
    server.routes["/artifact.tar.gz"] = artifact


def _settings(tmp: Path, root: Path, server: ReleaseServer, public: bytes, *,
              mode: str = "manual", health_url: str, db_path: Path,
              restart_script: Path, health_timeout: int = 5) -> UpdateSettings:
    command = " ".join(shlex.quote(part) for part in (
        sys.executable, str(restart_script), str(root),
        str(tmp / "health-state.json"), str(db_path)))
    return UpdateSettings(
        manifest_url=server.base_url + "/release-manifest.json",
        public_key_text=ed25519.b64encode(public),
        mode=mode,
        install_root=str(root),
        db_path=str(db_path),
        restart_command=command,
        health_url=health_url,
        health_timeout_seconds=health_timeout,
        audit_log=str(tmp / "update-audit.jsonl"),
    )


@pytest.fixture()
def restart_script(tmp_path):
    path = tmp_path / "restart.py"
    path.write_text(RESTART_SCRIPT, encoding="utf-8")
    return path


def _events(tmp: Path) -> list:
    return [row.get("event") for row in
            UpdateAuditLog(tmp / "update-audit.jsonl").records(limit=500)]


# ── E2E 1: a verified upgrade ───────────────────────────────────────────────


def test_signed_update_switches_tree_backs_up_database_and_passes_health(
        tmp_path, restart_script):
    secret, public = _keypair("updater-e2e-success")
    artifact = _archive(tmp_path, "2.0.0")
    with ReleaseServer() as server, HealthServer(tmp_path / "health-state.json") as health:
        (tmp_path / "health-state.json").write_text(
            json.dumps({"version": "1.0.0"}), encoding="utf-8")
        root, first = _managed_install(tmp_path, "1.0.0")
        db = tmp_path / "gateway.db"
        _make_db(db)
        manifest = _manifest_bytes("2.0.0", server.base_url + "/artifact.tar.gz",
                                   artifact, secret)
        _publish(server, manifest, secret, artifact)
        manager = UpdateManager(_settings(
            tmp_path, root, server, public, health_url=health.url,
            db_path=db, restart_script=restart_script))

        result = manager.apply(trigger="manual")

        assert result["action"] == "upgraded"
        assert result["from_version"] == "1.0.0" and result["to_version"] == "2.0.0"
        assert result["layout"] == "managed"
        # The tree switch is the symlink swap, and the old release stays put.
        assert os.readlink(str(root / "current")) == "releases/2.0.0"
        assert read_code_version(root / "current") == "2.0.0"
        assert read_code_version(first) == "1.0.0"
        assert (root / "releases" / "2.0.0" / "gateway" / "app" / "__init__.py").is_file()
        # The database backup is the documented artifact: sqlite + 0600.
        backup = Path(str(db) + ".pre-update-2.0.0.bak")
        assert backup.is_file()
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        conn = sqlite3.connect(str(backup))
        try:
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert conn.execute("SELECT name FROM widgets").fetchone() == ("pre-update",)
        finally:
            conn.close()
        # The restarted "process" reports the installed version to /healthz.
        assert json.loads((tmp_path / "health-state.json").read_text())["version"] == "2.0.0"
        # The audit log is a verified chain that names every step.
        assert verify_chain(tmp_path / "update-audit.jsonl") is True
        events = _events(tmp_path)
        for name in ("apply_started", "check_ok", "manifest_verified",
                     "artifact_verified", "backup_created", "switched",
                     "restart_issued", "health_passed", "apply_succeeded"):
            assert name in events, name
        assert events.index("backup_created") < events.index("switched")


# ── E2E 2: a tampered artifact is refused before any switch ─────────────────


def test_tampered_artifact_is_refused_before_any_switch(tmp_path, restart_script):
    secret, public = _keypair("updater-e2e-tamper")
    artifact = _archive(tmp_path, "2.0.0")
    tampered = bytes([artifact[0] ^ 0xFF]) + artifact[1:]
    assert len(tampered) == len(artifact) and tampered != artifact
    with ReleaseServer() as server, HealthServer(tmp_path / "health-state.json") as health:
        (tmp_path / "health-state.json").write_text(
            json.dumps({"version": "1.0.0"}), encoding="utf-8")
        root, _ = _managed_install(tmp_path, "1.0.0")
        db = tmp_path / "gateway.db"
        _make_db(db)
        manifest = _manifest_bytes("2.0.0", server.base_url + "/artifact.tar.gz",
                                   artifact, secret)
        # The manifest blesses the real archive; the mirror serves flipped bytes.
        _publish(server, manifest, secret, tampered)
        manager = UpdateManager(_settings(
            tmp_path, root, server, public, health_url=health.url,
            db_path=db, restart_script=restart_script))

        with pytest.raises(UpdateError) as caught:
            manager.apply(trigger="manual")
        assert caught.value.code == "artifact_digest_mismatch"
        assert "/artifact.tar.gz" in server.hits  # it was fetched, then refused
        assert os.readlink(str(root / "current")) == "releases/1.0.0"
        assert sorted(p.name for p in (root / "releases").iterdir()) == ["1.0.0"]
        assert not Path(str(db) + ".pre-update-2.0.0.bak").exists()
        assert verify_chain(tmp_path / "update-audit.jsonl") is True
        events = _events(tmp_path)
        assert "switched" not in events and "backup_created" not in events
        assert events[-1] == "apply_failed"


# ── E2E 3: a forged signature stops the transaction before the download ─────


def test_forged_signature_is_refused_before_download(tmp_path, restart_script):
    real_secret, public = _keypair("updater-e2e-real-key")
    forger_secret, _ = _keypair("updater-e2e-forged-key")
    artifact = _archive(tmp_path, "2.0.0")
    with ReleaseServer() as server, HealthServer(tmp_path / "health-state.json") as health:
        (tmp_path / "health-state.json").write_text(
            json.dumps({"version": "1.0.0"}), encoding="utf-8")
        root, _ = _managed_install(tmp_path, "1.0.0")
        db = tmp_path / "gateway.db"
        _make_db(db)
        manifest = _manifest_bytes("2.0.0", server.base_url + "/artifact.tar.gz",
                                   artifact, forger_secret)
        _publish(server, manifest, forger_secret, artifact)
        manager = UpdateManager(_settings(
            tmp_path, root, server, public, health_url=health.url,
            db_path=db, restart_script=restart_script))

        with pytest.raises(UpdateError) as caught:
            manager.apply(trigger="manual")
        assert caught.value.code == "signature_invalid"
        assert "/release-manifest.json" in server.hits
        assert "/artifact.tar.gz" not in server.hits
        assert os.readlink(str(root / "current")) == "releases/1.0.0"
        assert verify_chain(tmp_path / "update-audit.jsonl") is True
        assert _events(tmp_path)[-1] == "apply_failed"


# ── E2E 4: a failed /healthz rolls back version and database ────────────────


def test_failed_health_probe_rolls_back_version_and_database(tmp_path, restart_script):
    secret, public = _keypair("updater-e2e-rollback")
    artifact = _archive(tmp_path, BROKEN_VERSION)
    with ReleaseServer() as server, HealthServer(tmp_path / "health-state.json") as health:
        (tmp_path / "health-state.json").write_text(
            json.dumps({"version": "1.0.0"}), encoding="utf-8")
        root = _legacy_install(tmp_path, "1.0.0")
        db = tmp_path / "gateway.db"
        _make_db(db)
        manifest = _manifest_bytes(BROKEN_VERSION, server.base_url + "/artifact.tar.gz",
                                   artifact, secret)
        _publish(server, manifest, secret, artifact)
        manager = UpdateManager(_settings(
            tmp_path, root, server, public, health_url=health.url, db_path=db,
            restart_script=restart_script, health_timeout=2))

        with pytest.raises(UpdateError) as caught:
            manager.apply(trigger="manual")
        assert caught.value.code == "health_check_failed"

        # The tree is the old version again; the failed release stays aside.
        assert read_code_version(root / "src") == "1.0.0"
        assert any(p.name.startswith("src.failed-") for p in root.iterdir())
        # The new version's migration ran, then rollback restored the backup:
        conn = sqlite3.connect(str(db))
        try:
            assert conn.execute("SELECT name FROM widgets").fetchone() == ("pre-update",)
            with pytest.raises(sqlite3.OperationalError):
                conn.execute("SELECT version FROM migration_marker").fetchone()
        finally:
            conn.close()
        # The pre-upgrade backup is left as evidence, not deleted.
        backup = Path(str(db) + ".pre-update-%s.bak" % BROKEN_VERSION)
        assert backup.is_file()
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        # The chain records the rollback, and the probe ended on the old version.
        assert verify_chain(tmp_path / "update-audit.jsonl") is True
        events = _events(tmp_path)
        assert "health_failed" in events
        assert events.index("rollback_started") < events.index("rollback_completed")
        assert json.loads((tmp_path / "health-state.json").read_text())["version"] == "1.0.0"


# ── E2E 5: the checkout layout (install root *is* the live tree) ────────────


def test_checkout_layout_stages_outside_the_tree_it_renames(tmp_path, restart_script):
    secret, public = _keypair("updater-e2e-checkout")
    artifact = _archive(tmp_path, "2.0.0")
    with ReleaseServer() as server, HealthServer(tmp_path / "health-state.json") as health:
        (tmp_path / "health-state.json").write_text(
            json.dumps({"version": "1.0.0"}), encoding="utf-8")
        root = _make_tree(tmp_path / "checkout", "1.0.0")
        db = tmp_path / "gateway.db"
        _make_db(db)
        manifest = _manifest_bytes("2.0.0", server.base_url + "/artifact.tar.gz",
                                   artifact, secret)
        _publish(server, manifest, secret, artifact)
        manager = UpdateManager(_settings(
            tmp_path, root, server, public, health_url=health.url,
            db_path=db, restart_script=restart_script))

        result = manager.apply(trigger="manual")

        assert result["action"] == "upgraded" and result["layout"] == "legacy"
        assert read_code_version(root) == "2.0.0"
        old = [p for p in tmp_path.iterdir() if p.name.startswith("checkout.old-")]
        assert len(old) == 1 and read_code_version(old[0]) == "1.0.0"
        assert not (tmp_path / ".update-staging-2.0.0-dead").exists()
        assert verify_chain(tmp_path / "update-audit.jsonl") is True


# ── E2E 6: OPOX_AUTO_UPDATE_MODE governs automatic runs only ────────────────
def test_automatic_triggers_obey_the_mode_policy(tmp_path, restart_script):
    secret, public = _keypair("updater-e2e-modes")
    artifact = _archive(tmp_path, "1.5.0")
    with ReleaseServer() as server, HealthServer(tmp_path / "health-state.json") as health:
        (tmp_path / "health-state.json").write_text(
            json.dumps({"version": "1.0.0"}), encoding="utf-8")
        root, _ = _managed_install(tmp_path, "1.0.0")
        db = tmp_path / "gateway.db"
        _make_db(db)
        manifest = _manifest_bytes("1.5.0", server.base_url + "/artifact.tar.gz",
                                   artifact, secret, security_patch=False)
        _publish(server, manifest, secret, artifact)

        manual = UpdateManager(_settings(
            tmp_path, root, server, public, mode="manual", health_url=health.url,
            db_path=db, restart_script=restart_script))
        check = manual.check(trigger="auto")
        assert check["newer"] is True
        assert check["policy_allowed"] is False
        assert check["policy_reason"] == "mode_manual"
        skipped = manual.apply(trigger="auto")
        assert skipped["action"] == "policy_skip"
        assert os.readlink(str(root / "current")) == "releases/1.0.0"

        security_only = UpdateManager(_settings(
            tmp_path, root, server, public, mode="security_only",
            health_url=health.url, db_path=db, restart_script=restart_script))
        assert security_only.check(trigger="auto")["policy_allowed"] is False
        # The same automatic run is admitted when it is a manual click.
        assert security_only.check(trigger="manual")["policy_allowed"] is True

        # A security patch is admitted automatically, and the upgrade runs.
        patch = _archive(tmp_path, "1.5.1")
        manifest = _manifest_bytes("1.5.1", server.base_url + "/artifact.tar.gz",
                                   patch, secret, security_patch=True)
        _publish(server, manifest, secret, patch)
        result = security_only.apply(trigger="auto")
        assert result["action"] == "upgraded"
        assert os.readlink(str(root / "current")) == "releases/1.5.1"


# ── E2E 7: the console doors ────────────────────────────────────────────────


def test_update_routes_status_check_and_guarded_apply(gateway_client, tmp_path,
                                                      monkeypatch):
    pytest.importorskip("fastapi")
    import app as app_package

    client = gateway_client["client"]
    headers = gateway_client["root"]
    gateway = gateway_client["gateway"]

    # /healthz carries the version the post-restart probe compares.
    assert client.get("/healthz").json()["version"] == app_package.__version__

    anonymous = client.get("/api/v1/admin/update/status")
    assert anonymous.status_code == 401

    status = client.get("/api/v1/admin/update/status", headers=headers).json()
    assert status["ok"] is True and status["enabled"] is False
    assert status["mode"] == "manual"

    disabled = client.post("/api/v1/admin/update/check", headers=headers)
    assert disabled.status_code == 503
    assert disabled.json()["error"] == "update_disabled"

    unconfirmed = client.post("/api/v1/admin/update/apply", headers=headers, json={})
    assert unconfirmed.status_code == 400
    assert unconfirmed.json()["error"] == "confirmation_required"

    # Point the manager at a real release server without touching the env file.
    secret, public = _keypair("updater-e2e-routes")
    artifact = _archive(tmp_path, "2.0.0")
    with ReleaseServer() as server:
        root, _ = _managed_install(tmp_path, "1.0.0")
        manifest = _manifest_bytes("2.0.0", server.base_url + "/artifact.tar.gz",
                                   artifact, secret)
        _publish(server, manifest, secret, artifact)
        from updater import UpdateManager, UpdateSettings

        gateway.updater = UpdateManager(UpdateSettings(
            manifest_url=server.base_url + "/release-manifest.json",
            public_key_text=ed25519.b64encode(public),
            mode="manual",
            install_root=str(root),
            db_path="",
            health_url="http://127.0.0.1:1/healthz",
            health_timeout_seconds=5,
            audit_log=str(tmp_path / "route-audit.jsonl"),
        ))

        checked = client.post("/api/v1/admin/update/check", headers=headers)
        assert checked.status_code == 200
        body = checked.json()
        assert body["check"]["newer"] is True
        assert body["check"]["latest"]["version"] == "2.0.0"
        assert body["check"]["verification"] == "signature_verified"

        started = []
        monkeypatch.setattr(
            gateway.updater, "start_apply",
            lambda trigger="manual": started.append(trigger) or {
                "ok": True, "started": True, "pid": 0,
                "audit_log": "audit.jsonl", "spawn_log": "spawn.log"})
        dispatched = client.post("/api/v1/admin/update/apply", headers=headers,
                                 json={"confirm": True})
        assert dispatched.status_code == 202
        assert dispatched.json()["started"] is True
        assert started == ["manual"]
