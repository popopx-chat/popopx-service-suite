# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Operator CLI for the official presets: ``python -m presets``.

Run it from the gateway directory, or with ``PYTHONPATH`` pointing at it::

    cd gateway
    python -m presets list
    python -m presets activate utility_service --push
    python -m presets activate official_channel --relay smp1.example.com

Activation is a database write and nothing else: it does not start the node
link, register a worker or bind a socket. Running it while the service is up is
safe, and the running process sees the new menu revision on its next read.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any, List, Optional

from presets import PRESET_SPECS, PresetError, load_preset, preset_status


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m presets",
        description="List and activate the official POPOPX service-account presets.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show the shipped presets")
    activate = commands.add_parser("activate", help="write one preset into the configured gateway")
    activate.add_argument("preset", choices=[spec.preset_id for spec in PRESET_SPECS if spec.activatable])
    activate.add_argument(
        "--relay",
        default="",
        help="channel relay host (bare hostname, e.g. smp1.example.com); official_channel only",
    )
    activate.add_argument("--channel-id", default="", help="override the official channel id")
    activate.add_argument(
        "--push",
        action="store_true",
        help="after storing the menu, push it to every follower with a session",
    )
    return parser


def _print(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, default=str))


def _activate(args: argparse.Namespace) -> int:
    try:
        from app.config import ConfigError, load_config
        from app.main import Gateway, GatewayError
    except Exception as exc:  # noqa: BLE001 — a launcher reports, it does not traceback
        print("cannot import the gateway: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2
    try:
        config = load_config()
    except ConfigError as exc:
        print("configuration error: %s" % exc, file=sys.stderr)
        return 2

    gateway = None
    try:
        gateway = Gateway(config)
        module = load_preset(args.preset)
        if args.preset == "official_channel":
            result = module.activate(
                gateway.eco,
                relay=args.relay,
                channel_id=args.channel_id or module.CHANNEL_ID,
            )
        else:
            # Both remaining presets are menu presets: store the revision and
            # offer the same optional push.
            result = module.activate(gateway.eco)
            if args.push:
                try:
                    result["pushed"] = bool(asyncio.run(gateway.eco.push_menu()))
                except GatewayError as exc:
                    result["pushed"] = False
                    result["push_error"] = exc.code
                except Exception as exc:  # noqa: BLE001 — the menu is stored; the push is a bonus
                    result["pushed"] = False
                    result["push_error"] = "%s: %s" % (type(exc).__name__, exc)
        _print(result)
        return 0 if result.get("ok", True) else 1
    except PresetError as exc:
        _print({"ok": False, "error": exc.code, "detail": exc.detail})
        return 1
    except Exception as exc:  # noqa: BLE001 — activate is an operator command, not a request
        code = getattr(exc, "code", type(exc).__name__)
        detail = getattr(exc, "detail", str(exc))
        _print({"ok": False, "error": code, "detail": detail})
        return 1
    finally:
        if gateway is not None:
            try:
                gateway.db.close()
            except Exception:  # noqa: BLE001
                pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "list":
        _print(
            [
                dict(preset_status(load_preset(spec.preset_id)), package=spec.package,
                     needs_crypto=spec.needs_crypto)
                for spec in PRESET_SPECS
            ]
        )
        return 0
    return _activate(args)


if __name__ == "__main__":
    raise SystemExit(main())
