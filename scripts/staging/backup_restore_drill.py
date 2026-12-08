#!/usr/bin/env python3
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Run a verified SQLite backup and restore drill for the staging gateway.

The gateway stores the ledger, session secrets, channel identity keys and every
channel epoch key in one SQLite file. A backup that has never been opened is
not a restore capability, so this script performs the whole drill:

  1. read the source database with ``PRAGMA integrity_check``;
  2. copy it with SQLite's online backup API into a 0600 file;
  3. verify the backup with ``PRAGMA integrity_check`` and ``user_version``;
  4. restore the backup to a temporary file and verify it again;
  5. compare the table inventory and remove the temporary restore.

It never prints row contents and never writes to the source database. The
backup directory should be a staging backup target, not the live database
directory. This is a runbook helper, not a deployment workflow.

Usage:
  python3 scripts/staging/backup_restore_drill.py \
      --db /var/lib/popopx-service-suite/staging/gateway.db \
      --backup-dir /var/backups/popopx-service-suite/staging

  python3 scripts/staging/backup_restore_drill.py --self-test

Exit codes: 0 = drill passed, 1 = drill failed, 2 = usage or internal error.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional


class DrillError(RuntimeError):
    pass


def _ro_connect(path: Path) -> sqlite3.Connection:
    uri = "file:%s?mode=ro" % urllib.parse.quote(str(path))
    connection = sqlite3.connect(uri, uri=True, timeout=10.0)
    connection.execute("PRAGMA query_only=ON")
    return connection


def _integrity_check(path: Path) -> str:
    try:
        connection = _ro_connect(path)
    except sqlite3.Error as exc:
        raise DrillError("cannot open %s read-only: %s" % (path, exc)) from exc
    try:
        rows = [str(row[0]) for row in connection.execute("PRAGMA integrity_check").fetchall()]
    except sqlite3.Error as exc:
        raise DrillError("integrity_check on %s failed: %s" % (path, exc)) from exc
    finally:
        connection.close()
    if rows != ["ok"]:
        raise DrillError("integrity_check on %s reported: %s" % (path, "; ".join(rows[:5])))
    return "ok"


def _user_version(path: Path) -> int:
    try:
        connection = _ro_connect(path)
    except sqlite3.Error as exc:
        raise DrillError("cannot open %s read-only: %s" % (path, exc)) from exc
    try:
        row = connection.execute("PRAGMA user_version").fetchone()
    except sqlite3.Error as exc:
        raise DrillError("user_version on %s failed: %s" % (path, exc)) from exc
    finally:
        connection.close()
    return int(row[0]) if row else 0


def _table_names(path: Path) -> List[str]:
    try:
        connection = _ro_connect(path)
    except sqlite3.Error as exc:
        raise DrillError("cannot open %s read-only: %s" % (path, exc)) from exc
    try:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).fetchall()
    except sqlite3.Error as exc:
        raise DrillError("table inventory on %s failed: %s" % (path, exc)) from exc
    finally:
        connection.close()
    return [str(row[0]) for row in rows]


def _backup_path(backup_dir: Path) -> Path:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = backup_dir / ("gateway-%s.db" % stamp)
    counter = 1
    while candidate.exists():
        candidate = backup_dir / ("gateway-%s-%d.db" % (stamp, counter))
        counter += 1
    return candidate


def _make_backup(source: Path, backup_dir: Path) -> Path:
    backup = _backup_path(backup_dir)
    try:
        source_connection = _ro_connect(source)
    except sqlite3.Error as exc:
        raise DrillError("cannot open %s read-only: %s" % (source, exc)) from exc
    try:
        destination = sqlite3.connect(str(backup), timeout=10.0)
        try:
            source_connection.backup(destination)
        finally:
            destination.close()
    except sqlite3.Error as exc:
        try:
            backup.unlink()
        except OSError:
            pass
        raise DrillError("online backup failed: %s" % exc) from exc
    finally:
        source_connection.close()
    os.chmod(backup, 0o600)
    return backup


def _check_backup_dir(path: Path) -> None:
    if not path.exists():
        path.mkdir(parents=True, mode=0o700)
        os.chmod(path, 0o700)
        return
    if not path.is_dir():
        raise DrillError("%s is not a directory" % path)
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise DrillError("backup directory %s is mode %04o; use a private directory (0700)" % (path, mode))


def _restore_once(backup: Path, backup_dir: Path, keep: bool) -> Dict[str, object]:
    restore_dir = Path(tempfile.mkdtemp(prefix=".restore-", dir=str(backup_dir)))
    restored = restore_dir / "restored.db"
    try:
        shutil.copyfile(backup, restored)
        os.chmod(restored, 0o600)
        integrity = _integrity_check(restored)
        version = _user_version(restored)
        tables = _table_names(restored)
        return {
            "integrity": integrity,
            "user_version": version,
            "tables": tables,
            "restored_path": str(restored) if keep else "",
        }
    finally:
        if not keep:
            shutil.rmtree(restore_dir, ignore_errors=True)


def run_drill(source: Path, backup_dir: Path, keep_restore: bool = False) -> Dict[str, object]:
    if not source.exists() or not source.is_file():
        raise DrillError("source database does not exist: %s" % source)
    _check_backup_dir(backup_dir)

    started = time.time()
    source_integrity = _integrity_check(source)
    source_version = _user_version(source)
    source_tables = _table_names(source)
    if not source_tables:
        raise DrillError("source database has no tables; refusing to call this a verified backup")

    backup = _make_backup(source, backup_dir)
    backup_integrity = _integrity_check(backup)
    backup_version = _user_version(backup)
    backup_tables = _table_names(backup)
    if backup_version != source_version:
        raise DrillError("backup user_version %d != source %d" % (backup_version, source_version))
    if backup_tables != source_tables:
        raise DrillError("backup table inventory differs from source")

    restored = _restore_once(backup, backup_dir, keep=keep_restore)
    if restored["user_version"] != source_version:
        raise DrillError("restored user_version %d != source %d" % (restored["user_version"], source_version))
    if restored["tables"] != source_tables:
        raise DrillError("restored table inventory differs from source")

    return {
        "source": str(source),
        "backup": str(backup),
        "backup_bytes": backup.stat().st_size,
        "source_integrity": source_integrity,
        "backup_integrity": backup_integrity,
        "restore_integrity": restored["integrity"],
        "user_version": source_version,
        "tables": source_tables,
        "restored_path": restored["restored_path"],
        "duration_seconds": round(time.time() - started, 3),
    }


def _write_test_db(path: Path) -> None:
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("PRAGMA user_version=5")
        connection.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        connection.execute("INSERT INTO sample (value) VALUES ('one'), ('two')")
        connection.commit()
    finally:
        connection.close()
    os.chmod(path, 0o600)


def _self_test() -> int:
    checks = []

    def check(name: str, condition: bool) -> None:
        checks.append((name, bool(condition)))

    with tempfile.TemporaryDirectory(prefix="popopx-drill-") as tmp:
        root = Path(tmp)
        source = root / "source.db"
        backup_dir = root / "backups"
        _write_test_db(source)
        report = run_drill(source, backup_dir)
        check("drill reports source integrity", report["source_integrity"] == "ok")
        check("drill reports backup integrity", report["backup_integrity"] == "ok")
        check("drill reports restore integrity", report["restore_integrity"] == "ok")
        check("drill preserves user_version", report["user_version"] == 5)
        check("drill preserves table inventory", report["tables"] == ["sample"])
        check("backup file exists and is 0600", Path(str(report["backup"])).is_file()
              and stat.S_IMODE(Path(str(report["backup"])).stat().st_mode) == 0o600)
        check("backup directory is 0700", stat.S_IMODE(backup_dir.stat().st_mode) == 0o700)
        check("temporary restore was removed", not list(backup_dir.glob(".restore-*")))

        corrupt = root / "corrupt.db"
        corrupt.write_bytes(b"this is not a sqlite database")
        failed = False
        try:
            _integrity_check(corrupt)
        except DrillError:
            failed = True
        check("corrupt database is refused", failed)

    failed_names = [name for name, ok in checks if not ok]
    if failed_names:
        for name in failed_names:
            print("FAIL: %s" % name)
        return 1
    print("self-test: %d checks passed" % len(checks))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verified SQLite backup and restore drill.")
    parser.add_argument("--db", help="source database path")
    parser.add_argument("--backup-dir", help="private backup directory (0700)")
    parser.add_argument("--keep-restore", action="store_true", help="keep the temporary restored copy")
    parser.add_argument("--json", action="store_true", help="print the drill report as JSON")
    parser.add_argument("--self-test", action="store_true", help="run the drill against a temporary database")
    args = parser.parse_args()

    if args.self_test:
        return _self_test()
    if not args.db or not args.backup_dir:
        parser.error("--db and --backup-dir are required unless --self-test is used")

    try:
        report = run_drill(Path(args.db).expanduser(), Path(args.backup_dir).expanduser(), keep_restore=args.keep_restore)
    except DrillError as exc:
        print("backup/restore drill failed: %s" % exc)
        return 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("backup/restore drill passed")
        print("  source:   %s" % report["source"])
        print("  backup:   %s (%d bytes)" % (report["backup"], report["backup_bytes"]))
        print("  integrity: source=%s backup=%s restore=%s" % (
            report["source_integrity"], report["backup_integrity"], report["restore_integrity"]))
        print("  schema:   user_version=%d tables=%d" % (report["user_version"], len(report["tables"])))
        print("  duration: %.3fs" % report["duration_seconds"])
        if report["restored_path"]:
            print("  restored: %s" % report["restored_path"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
