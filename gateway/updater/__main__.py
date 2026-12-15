# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""``python -m updater`` — the command behind ``popopx-suite update``.

Subcommands::

    status    current version, mode, layout, last audit events (no network)
    check     fetch + verify the manifest and report whether an update exists
    apply     run the full transaction (manual trigger: always allowed)
    update    policy-driven one-shot: check, then auto-apply per POPOPX_AUTO_UPDATE_MODE
    daemon    ``update`` on a loop, every POPOPX_UPDATE_CHECK_INTERVAL_SECONDS

Exit status: 0 success (including "already current" and "policy skips"),
1 any refused/failed step, 2 usage errors. ``--json`` makes the human lines a
single JSON document, which is what the detached HTTP-spawned child writes to
its spawn log.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from updater.manager import (
    UpdateError,
    UpdateManager,
    UpdateSettings,
    settings_from_config,
)


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--env", default=None,
                        help="environment file to load (default: the documented search order)")
    parser.add_argument("--json", action="store_true", help="print one JSON document")
    parser.add_argument("--manifest-url", default=None, help="override POPOPX_UPDATE_MANIFEST_URL")
    parser.add_argument("--public-key", default=None, help="override POPOPX_UPDATE_PUBLIC_KEY")
    parser.add_argument("--install-root", default=None, help="override POPOPX_UPDATE_INSTALL_ROOT")
    parser.add_argument("--db-path", default=None, help="override POPOPX_DB_PATH")
    parser.add_argument("--restart-command", default=None, help="override POPOPX_UPDATE_RESTART_COMMAND")
    parser.add_argument("--health-url", default=None, help="override POPOPX_UPDATE_HEALTH_URL")
    parser.add_argument("--health-timeout", type=int, default=None,
                        help="override POPOPX_UPDATE_HEALTH_TIMEOUT_SECONDS")
    parser.add_argument("--audit-log", default=None, help="override POPOPX_UPDATE_AUDIT_LOG")
    parser.add_argument("--mode", default=None, choices=("manual", "security_only", "auto"),
                        help="override POPOPX_AUTO_UPDATE_MODE for this run")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="popopx-suite update",
        description="Verify a signed release manifest and update this self-hosted node, "
                    "with a database hot backup and automatic rollback.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("status", "show current version, mode, layout and the last audit events"),
        ("check", "fetch and verify the release manifest; never changes anything"),
        ("apply", "run the full update transaction now (manual trigger)"),
        ("update", "check, then auto-apply if POPOPX_AUTO_UPDATE_MODE allows it"),
        ("daemon", "run 'update' on a loop using POPOPX_UPDATE_CHECK_INTERVAL_SECONDS"),
    ):
        command = sub.add_parser(name, help=help_text)
        _add_common(command)
        if name == "daemon":
            command.add_argument("--interval", type=int, default=None,
                                 help="seconds between checks (default: the configured interval)")
            command.add_argument("--once", action="store_true",
                                 help="run one cycle and exit (for cron-style schedulers)")
    return parser


def _load_settings(args: argparse.Namespace, require_source: bool = True) -> UpdateSettings:
    base: Optional[UpdateSettings] = None
    try:
        from app.config import load_config

        config = load_config(Path(args.env)) if args.env else load_config()
        base = settings_from_config(config)
    except Exception as exc:  # noqa: BLE001 — flags alone may be enough to run
        if require_source and not (args.manifest_url and (args.install_root or args.db_path)):
            raise SystemExit(
                "cannot load the gateway configuration (%s); pass --manifest-url, "
                "--install-root and --db-path to run without it" % exc
            ) from None
    values = dict(
        manifest_url=base.manifest_url if base else "",
        public_key_text=base.public_key_text if base else "",
        mode=base.mode if base else "manual",
        check_interval_seconds=base.check_interval_seconds if base else 6 * 3600,
        install_root=base.install_root if base else "",
        db_path=base.db_path if base else "",
        restart_command=base.restart_command if base else "",
        health_url=base.health_url if base else "",
        health_timeout_seconds=base.health_timeout_seconds if base else 30,
        audit_log=base.audit_log if base else "",
    )
    for flag, key in (
        ("manifest_url", "manifest_url"), ("public_key", "public_key_text"),
        ("install_root", "install_root"), ("db_path", "db_path"),
        ("restart_command", "restart_command"), ("health_url", "health_url"),
        ("audit_log", "audit_log"), ("mode", "mode"),
    ):
        value = getattr(args, flag, None)
        if value is not None:
            values[key] = value
    if args.health_timeout is not None:
        values["health_timeout_seconds"] = int(args.health_timeout)
    return UpdateSettings(**values)


def _manager(args: argparse.Namespace, require_source: bool = True) -> UpdateManager:
    return UpdateManager(_load_settings(args, require_source=require_source))


def _print(args: argparse.Namespace, payload: Dict[str, Any], lines: List[str]) -> None:
    if args.json:
        sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n")
        return
    for line in lines:
        sys.stdout.write(line + "\n")


def _check_lines(result: Dict[str, Any]) -> List[str]:
    latest = result["latest"]
    lines = [
        "current version : %s" % result["current_version"],
        "manifest        : %s (tag %s, commit %s)"
        % (latest["version"], latest["tag"], latest["commit_sha"][:12]),
        "signature       : verified (key fingerprint %s)"
        % result["public_key_fingerprint"][:16],
        "security patch  : %s" % ("yes" if latest["security_patch"] else "no"),
        "artifact        : %s %d bytes sha256=%s"
        % (result["artifact"]["platform"], result["artifact"]["size"],
           result["artifact"]["sha256"][:16]),
        "policy          : %s (%s; mode=%s)"
        % ("apply allowed" if result["policy_allowed"] else "apply refused",
           result["policy_reason"], result["mode"]),
    ]
    if result["newer"]:
        lines.append("result          : update available -> %s" % latest["version"])
    else:
        lines.append("result          : already up to date")
    if not result["schema_ok"]:
        lines.append("warning         : database schema v%s is below the release minimum v%s"
                     % (result["schema_version"], latest["min_schema_version"]))
    return lines


def _run_one_shot(manager: UpdateManager, trigger: str, args: argparse.Namespace) -> int:
    check = manager.check(trigger=trigger)
    payload: Dict[str, Any] = {"ok": True, "action": "checked_only", "check": check}
    if check["newer"] and check["policy_allowed"]:
        applied = manager.apply(trigger=trigger)
        payload = {"ok": True, **applied}
    elif check["newer"]:
        payload["reason"] = check["policy_reason"]
    _print(args, payload,
           _check_lines(check) if payload.get("action") == "checked_only"
           else ["update applied: %s -> %s" % (payload.get("from_version"),
                                               payload.get("to_version")),
                 "database backup: %s" % (payload.get("backup") or "(no database on this host)")])
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        # `status` is the honest offline answer even when the configuration is
        # broken — it is exactly the command an operator reaches for then.
        manager = _manager(args, require_source=args.command != "status")
        if args.command == "status":
            status = manager.status()
            _print(args, status, [
                "current version : %s" % (status["current_version"] or "(unknown)"),
                "mode            : %s (enabled=%s)" % (status["mode"], status["enabled"]),
                "layout          : %s at %s" % (status["layout"], status["install_root"]),
                "platform        : %s" % status["platform"],
                "manifest host   : %s" % (status["manifest_url_host"] or "(not configured)"),
                "audit log       : %s (%d events, %s)"
                % (status["audit"]["path"], status["audit"]["events"],
                   "verified" if status["audit"]["verified"] else "BROKEN"),
            ])
            return 0
        if args.command == "check":
            result = manager.check(trigger="manual")
            _print(args, {"ok": True, "check": result}, _check_lines(result))
            return 0
        if args.command == "apply":
            applied = manager.apply(trigger="manual")
            _print(args, applied, [
                "action          : %s" % applied.get("action"),
                "from / to       : %s -> %s" % (applied.get("from_version", "-"),
                                                applied.get("to_version", "-")),
                "database backup : %s" % (applied.get("backup") or "(none)"),
            ])
            return 0
        if args.command == "update":
            return _run_one_shot(manager, "auto", args)
        if args.command == "daemon":
            interval = args.interval or manager.settings.check_interval_seconds
            interval = max(60, int(interval))
            while True:
                try:
                    code = _run_one_shot(manager, "auto", args)
                except UpdateError as exc:
                    if not args.json:
                        sys.stderr.write("update cycle failed: %s\n" % exc)
                    code = 1
                if args.once:
                    return code
                try:
                    time.sleep(interval)
                except KeyboardInterrupt:
                    return 0
    except UpdateError as exc:
        payload = {"ok": False, "code": exc.code, "message": exc.message}
        if args.json:
            sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
        else:
            sys.stderr.write("popopx-suite update: %s (%s)\n" % (exc.message, exc.code))
        return 1
    except KeyboardInterrupt:
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
