#!/usr/bin/env python3
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Admission preflight for a POPOPX Service Suite staging gateway.

This script is deliberately read-only. It validates the staging environment
file against the same ``gateway/app/config.py`` loader the process uses, then
optionally performs read-only HTTP probes against the deployed origin. It
never creates an Environment, writes a secret, deploys a host, or mutates the
gateway database.

The staging policy is stricter than the gateway's own startup checks in two
places: the environment must be ``production`` (so staging exercises the
production refusals), and the public origin must be https on a non-loopback
host (a laptop or a runner is not staging).

Usage:
  python3 scripts/staging/staging_preflight.py \
      --env-file /etc/popopx-service-suite/staging.env

  # After the staging host is reachable:
  python3 scripts/staging/staging_preflight.py \
      --env-file /etc/popopx-service-suite/staging.env \
      --online --require-node --node-probe

  # Check the checker without any host or secret:
  python3 scripts/staging/staging_preflight.py --self-test

Exit codes: 0 = pass (warnings allowed), 1 = admission findings, 2 = usage or
internal error. Secret values are never printed; findings name keys only.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
GATEWAY_ROOT = REPO_ROOT / "gateway"
TEMPLATE_PATH = REPO_ROOT / "deploy" / "staging" / "staging.env.example"
sys.path.insert(0, str(GATEWAY_ROOT))

from app.config import Config, ConfigError, load_config, parse_dotenv  # noqa: E402

_PLACEHOLDER_RE = re.compile(
    r"(change[_-]?me|replace[_-]?me|placeholder|your[_-]|todo|example\.(com|org|net)|<[^>]+>)",
    re.IGNORECASE,
)
_WEAK_TOKENS = frozenset(
    {
        "",
        "change-me",
        "changeme",
        "replace-me",
        "secret",
        "popopx",
        "admin",
        "password",
        "test",
        "dev",
        "local",
        "example",
    }
)
_REQUIRED_KEYS = (
    "POPOPX_ENV",
    "POPOPX_PUBLIC_BASE_URL",
    "POPOPX_ALLOWED_HOSTS",
    "POPOPX_ADMIN_TOKEN",
    "POPOPX_VAULT_KEY",
    "POPOPX_DB_PATH",
    "POPOPX_NODE_WS_URL",
)
_SECRET_KEYS = (
    "POPOPX_ADMIN_TOKEN",
    "POPOPX_H5_SERVER_SECRET",
    "POPOPX_VAULT_KEY",
    "POPOPX_ALERT_WEBHOOK_TOKEN",
    "POPOPX_ALERT_WEBHOOK_SECRET",
    "POPOPX_PAYMENT_WEBHOOK_SECRET",
    "POPOPX_COMMERCE_WEBHOOK_SECRET",
    "POPOPX_BOOKING_WEBHOOK_SECRET",
)


@dataclass
class Finding:
    level: str
    key: str
    message: str


def _add(findings: List[Finding], level: str, key: str, message: str) -> None:
    findings.append(Finding(level=level, key=key, message=message))


def _is_placeholder(value: str) -> bool:
    return bool(value) and bool(_PLACEHOLDER_RE.search(value))


def _bool_value(values: Dict[str, str], key: str, default: bool = False) -> bool:
    raw = values.get(key, "")
    if raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _url_host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _host_is_loopback(host: str) -> bool:
    text = (host or "").strip().strip("[]").lower()
    if not text:
        return False
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _vault_key_ok(value: str) -> bool:
    text = value.strip()
    if not text:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return True
    try:
        return len(base64.b64decode(text, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def _file_mode(path: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return None


def _check_file(path: Path, findings: List[Finding]) -> Optional[Dict[str, str]]:
    if not path.exists():
        _add(findings, "ERROR", "env_file", "file does not exist: %s" % path)
        return None
    if not path.is_file():
        _add(findings, "ERROR", "env_file", "not a regular file: %s" % path)
        return None
    if path.name.endswith(".example"):
        _add(findings, "ERROR", "env_file", "refusing a template/example file; copy it outside the repo and fill it")
    mode = _file_mode(path)
    if mode is not None and mode & 0o077:
        _add(
            findings,
            "ERROR",
            "env_file",
            "mode %04o is readable beyond the owner; chmod 600 %s" % (mode, path),
        )
    try:
        values = parse_dotenv(path)
    except ConfigError as exc:
        _add(findings, "ERROR", "env_file", str(exc))
        return None
    if not values:
        _add(findings, "ERROR", "env_file", "no KEY=value entries found")
        return None
    return values


def _check_placeholders(values: Dict[str, str], findings: List[Finding]) -> None:
    keys = list(
        dict.fromkeys(
            _REQUIRED_KEYS
            + _SECRET_KEYS
            + (
                "POPOPX_H5_SERVER_SECRET",
                "POPOPX_PUBLIC_BASE_URL",
                "POPOPX_ALLOWED_HOSTS",
                "POPOPX_TRUSTED_PROXIES",
                "POPOPX_NODE_WS_URL",
                "POPOPX_CONNECTOR_ALLOWED_DOMAINS",
                "POPOPX_BOOKING_WEBHOOK_URL",
            )
        )
    )
    for key in keys:
        value = values.get(key, "")
        if value and _is_placeholder(value):
            _add(findings, "ERROR", key, "placeholder remains; replace it on the staging host")
    for key in _SECRET_KEYS:
        value = values.get(key, "")
        if value and not _is_placeholder(value) and value.strip().lower() in _WEAK_TOKENS:
            _add(findings, "ERROR", key, "weak value; generate a fresh staging secret")


def _check_required(values: Dict[str, str], findings: List[Finding]) -> None:
    for key in _REQUIRED_KEYS:
        if not values.get(key, "").strip():
            _add(findings, "ERROR", key, "required for staging and missing")
    if not values.get("POPOPX_TRUSTED_PROXIES", "").strip():
        _add(
            findings,
            "ERROR",
            "POPOPX_TRUSTED_PROXIES",
            "required for staging behind the TLS reverse proxy; list the proxy IPs/CIDRs",
        )


def _check_policy(values: Dict[str, str], findings: List[Finding]) -> None:
    environment = values.get("POPOPX_ENV", "").strip().lower()
    if environment != "production":
        _add(findings, "ERROR", "POPOPX_ENV", "staging must use production so the production refusals are exercised")

    public_url = values.get("POPOPX_PUBLIC_BASE_URL", "").strip()
    if public_url:
        try:
            parsed = urllib.parse.urlsplit(public_url)
        except ValueError:
            parsed = None
        if parsed is None or parsed.scheme.lower() != "https" or not parsed.hostname:
            _add(findings, "ERROR", "POPOPX_PUBLIC_BASE_URL", "staging requires an https URL with a hostname")
        else:
            if _host_is_loopback(parsed.hostname):
                _add(
                    findings,
                    "ERROR",
                    "POPOPX_PUBLIC_BASE_URL",
                    "loopback is not staging; use the staging hostname behind TLS",
                )
            if parsed.query or parsed.fragment:
                _add(findings, "ERROR", "POPOPX_PUBLIC_BASE_URL", "origin must not carry a query or fragment")
            allowed = [part.strip().lower() for part in re.split(r"[,\s]+", values.get("POPOPX_ALLOWED_HOSTS", "")) if part.strip()]
            if allowed:
                host = parsed.hostname.lower()
                host_with_port = host
                try:
                    port = parsed.port
                except ValueError:
                    _add(findings, "ERROR", "POPOPX_PUBLIC_BASE_URL", "invalid port in public URL")
                    port = None
                if port:
                    host_with_port = "%s:%d" % (host, port)
                if host not in allowed and host_with_port not in allowed:
                    _add(
                        findings,
                        "ERROR",
                        "POPOPX_ALLOWED_HOSTS",
                        "does not contain the public host %r" % host,
                    )

    db_path = values.get("POPOPX_DB_PATH", "").strip()
    if db_path:
        try:
            db = Path(db_path)
        except ValueError:
            db = None
        if db is not None:
            if not db.is_absolute():
                _add(findings, "ERROR", "POPOPX_DB_PATH", "must be an absolute path on the staging host")
            elif db.exists() and db.is_file():
                mode = _file_mode(db)
                if mode is not None and mode & 0o077:
                    _add(
                        findings,
                        "ERROR",
                        "POPOPX_DB_PATH",
                        "database is mode %04o; it holds channel keys and must be 0600" % mode,
                    )
            elif not db.parent.exists():
                _add(
                    findings,
                    "WARN",
                    "POPOPX_DB_PATH",
                    "parent directory does not exist yet; create it with mode 0700 before first start",
                )

    h5_secret = values.get("POPOPX_H5_SERVER_SECRET", "")
    if h5_secret and 0 < len(h5_secret.encode("utf-8")) < 16:
        _add(findings, "ERROR", "POPOPX_H5_SERVER_SECRET", "must be empty or at least 16 bytes")
    if values.get("POPOPX_LOG_LEVEL", "INFO").strip().upper() == "DEBUG":
        _add(findings, "ERROR", "POPOPX_LOG_LEVEL", "DEBUG is refused in production")

    vault = values.get("POPOPX_VAULT_KEY", "").strip()
    if vault and not _is_placeholder(vault) and not _vault_key_ok(vault):
        _add(findings, "ERROR", "POPOPX_VAULT_KEY", "must decode to exactly 32 bytes (hex or base64)")

    alert_enabled = _bool_value(values, "POPOPX_PLUGIN_ALERT_OPS", True)
    alert_token = values.get("POPOPX_ALERT_WEBHOOK_TOKEN", "").strip()
    if alert_enabled and not alert_token:
        _add(
            findings,
            "WARN",
            "POPOPX_ALERT_WEBHOOK_TOKEN",
            "empty while alert_ops is enabled; every alert webhook will be refused with 401",
        )
    alert_secret = values.get("POPOPX_ALERT_WEBHOOK_SECRET", "")
    if alert_secret and not _is_placeholder(alert_secret) and len(alert_secret.encode("utf-8")) < 16:
        _add(findings, "ERROR", "POPOPX_ALERT_WEBHOOK_SECRET", "must be at least 16 bytes")

    for key in ("POPOPX_PAYMENT_WEBHOOK_SECRET", "POPOPX_COMMERCE_WEBHOOK_SECRET"):
        value = values.get(key, "")
        if value and not _is_placeholder(value) and len(value.encode("utf-8")) < 16:
            _add(findings, "ERROR", key, "must be at least 16 bytes")

    booking_url = values.get("POPOPX_BOOKING_WEBHOOK_URL", "").strip()
    booking_secret = values.get("POPOPX_BOOKING_WEBHOOK_SECRET", "").strip()
    if bool(booking_url) != bool(booking_secret):
        _add(
            findings,
            "ERROR",
            "POPOPX_BOOKING_WEBHOOK_URL",
            "URL and secret must be set together or both empty",
        )
    elif booking_url:
        if _is_placeholder(booking_url) or _is_placeholder(booking_secret):
            pass
        elif not booking_url.lower().startswith("https://"):
            _add(findings, "ERROR", "POPOPX_BOOKING_WEBHOOK_URL", "staging merchant webhook must use https")
        elif len(booking_secret.encode("utf-8")) < 16:
            _add(findings, "ERROR", "POPOPX_BOOKING_WEBHOOK_SECRET", "must be at least 16 bytes")

    ai_enabled = _bool_value(values, "POPOPX_PLUGIN_AI_AGENT", True)
    if ai_enabled and not values.get("POPOPX_AI_API_KEY", "").strip():
        ai_base = values.get("POPOPX_AI_BASE_URL", "https://api.openai.com/v1")
        if "127.0.0.1" not in ai_base and "localhost" not in ai_base:
            _add(findings, "WARN", "POPOPX_AI_API_KEY", "empty while ai_agent uses a hosted endpoint")

    if _bool_value(values, "POPOPX_BILLING_REQUIRE_VOUCHER", False):
        if not values.get("POPOPX_OFFICIAL_ED25519_PUBLIC_KEY", "").strip():
            _add(
                findings,
                "ERROR",
                "POPOPX_OFFICIAL_ED25519_PUBLIC_KEY",
                "required while POPOPX_BILLING_REQUIRE_VOUCHER=1",
            )


def _load_gateway_config(env_file: Path) -> Tuple[Optional[Config], Optional[str]]:
    """Call the production loader without local POPOPX_* variables overriding it."""
    saved: Dict[str, str] = {}
    for key in list(os.environ):
        if key.startswith("POPOPX_"):
            saved[key] = os.environ.pop(key)
    try:
        try:
            return load_config(env_file), None
        except ConfigError as exc:
            return None, str(exc)
    finally:
        os.environ.update(saved)


def validate_static(path: Path) -> Tuple[List[Finding], Optional[Config]]:
    findings: List[Finding] = []
    values = _check_file(path, findings)
    if values is None:
        return findings, None
    _check_required(values, findings)
    _check_placeholders(values, findings)
    _check_policy(values, findings)

    config, error = _load_gateway_config(path)
    if error:
        _add(findings, "ERROR", "gateway.config", error)
    elif config is not None:
        for warning in config.warnings:
            _add(findings, "WARN", "gateway.config", warning)
    return findings, config


def _http_json(url: str, token: str = "", timeout: float = 10.0) -> Tuple[int, Dict[str, object]]:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    if token:
        request.add_header("X-Admin-Token", token)
    context = ssl.create_default_context()
    with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
        raw = response.read(65536)
        status = int(getattr(response, "status", response.getcode()))
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("response from %s is not JSON" % url)
    if not isinstance(body, dict):
        raise ValueError("response from %s is not a JSON object" % url)
    return status, body


def _online_findings(
    values: Dict[str, str], findings: List[Finding], require_node: bool
) -> None:
    base = values.get("POPOPX_PUBLIC_BASE_URL", "").rstrip("/")
    token = values.get("POPOPX_ADMIN_TOKEN", "")
    if not base:
        _add(findings, "ERROR", "online", "cannot probe without POPOPX_PUBLIC_BASE_URL")
        return

    try:
        status, body = _http_json(base + "/healthz")
        if status != 200 or body.get("ok") is not True:
            _add(findings, "ERROR", "online.healthz", "GET /healthz did not return 200 with ok=true")
        else:
            expected = values.get("POPOPX_SERVICE_ID", "popopx.official")
            if body.get("service_id") != expected:
                _add(
                    findings,
                    "ERROR",
                    "online.healthz",
                    "service_id is %r, expected %r" % (body.get("service_id"), expected),
                )
            if body.get("node_connected") is not True:
                level = "ERROR" if require_node else "WARN"
                _add(findings, level, "online.healthz", "node is not connected")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        _add(findings, "ERROR", "online.healthz", "GET /healthz failed: %s" % exc)

    if not token:
        _add(findings, "ERROR", "online.admin", "cannot probe admin routes without POPOPX_ADMIN_TOKEN")
        return

    for name, path, expected_key in (
        ("online.status", "/api/v1/status", None),
        ("online.channels", "/api/v1/channels", "channels"),
        ("online.catalog", "/api/catalog/services", "services"),
    ):
        try:
            status, body = _http_json(base + path, token=token if path.startswith("/api/v1/") else "")
            if status != 200 or body.get("ok") is not True:
                _add(findings, "ERROR", name, "GET %s did not return 200 with ok=true" % path)
            elif expected_key is not None and not isinstance(body.get(expected_key), list):
                _add(findings, "ERROR", name, "GET %s did not return a %s list" % (path, expected_key))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            _add(findings, "ERROR", name, "GET %s failed: %s" % (path, exc))


def _node_probe(values: Dict[str, str], findings: List[Finding]) -> None:
    raw = values.get("POPOPX_NODE_WS_URL", "").strip()
    if not raw:
        _add(findings, "ERROR", "online.node", "POPOPX_NODE_WS_URL is empty")
        return
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme.lower() == "wss" else 80)
    except ValueError as exc:
        _add(findings, "ERROR", "online.node", "cannot parse POPOPX_NODE_WS_URL: %s" % exc)
        return
    if not host:
        _add(findings, "ERROR", "online.node", "POPOPX_NODE_WS_URL has no host")
        return
    try:
        connection = socket.create_connection((host, port), timeout=5.0)
    except OSError as exc:
        _add(findings, "ERROR", "online.node", "TCP connect to %s:%d failed: %s" % (host, port, exc))
        return
    try:
        if parsed.scheme.lower() == "wss":
            context = ssl.create_default_context()
            with context.wrap_socket(connection, server_hostname=host):
                pass
        else:
            connection.close()
    except (OSError, ssl.SSLError) as exc:
        _add(findings, "ERROR", "online.node", "TLS handshake to %s:%d failed: %s" % (host, port, exc))
    finally:
        try:
            connection.close()
        except OSError:
            pass


def _print_findings(path: Path, findings: List[Finding]) -> None:
    print("staging preflight: %s" % path)
    for finding in findings:
        print("[%-5s] %-38s %s" % (finding.level, finding.key, finding.message))
    errors = sum(1 for item in findings if item.level == "ERROR")
    warnings = sum(1 for item in findings if item.level == "WARN")
    print("summary: %d error(s), %d warning(s)" % (errors, warnings))


def _findings_json(path: Path, findings: List[Finding]) -> str:
    payload = {
        "env_file": str(path),
        "errors": sum(1 for item in findings if item.level == "ERROR"),
        "warnings": sum(1 for item in findings if item.level == "WARN"),
        "findings": [
            {"level": item.level, "key": item.key, "message": item.message}
            for item in findings
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _write_fixture(path: Path, values: Dict[str, str], mode: int = 0o600) -> None:
    lines = ["%s=%s" % (key, value) for key, value in values.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, mode)


def _has_error(findings: List[Finding]) -> bool:
    return any(item.level == "ERROR" for item in findings)


def _self_test() -> int:
    base = {
        "POPOPX_ENV": "production",
        "POPOPX_PUBLIC_BASE_URL": "https://staging.popopx.test",
        "POPOPX_ALLOWED_HOSTS": "staging.popopx.test",
        "POPOPX_TRUSTED_PROXIES": "10.0.0.10/32",
        "POPOPX_ADMIN_TOKEN": "a" * 32,
        "POPOPX_H5_SERVER_SECRET": "c" * 32,
        "POPOPX_VAULT_KEY": "b" * 64,
        "POPOPX_DB_PATH": "/tmp/popopx-staging-self-test/gateway.db",
        "POPOPX_NODE_WS_URL": "ws://127.0.0.1:5225",
        "POPOPX_NODE_ALLOW_REMOTE": "0",
        "POPOPX_LOG_LEVEL": "INFO",
        "POPOPX_SERVICE_ID": "popopx.official",
        "POPOPX_PLUGIN_AI_AGENT": "0",
        "POPOPX_PLUGIN_ALERT_OPS": "0",
        "POPOPX_PLUGIN_PRIVACY_SSO": "1",
        "POPOPX_PLUGIN_POLLS": "1",
        "POPOPX_PLUGIN_WEB3_BRIDGE": "0",
        "POPOPX_PLUGIN_WORKFLOW_WEBHOOK": "0",
        "POPOPX_PLUGIN_CARDDAV_CONNECTOR": "0",
        "POPOPX_PLUGIN_CALDAV_CONNECTOR": "0",
        "POPOPX_PLUGIN_SLACK_DISCORD": "0",
    }
    checks: List[Tuple[str, bool]] = []

    def check(name: str, condition: bool) -> None:
        checks.append((name, bool(condition)))

    with tempfile.TemporaryDirectory(prefix="popopx-preflight-") as tmp:
        root = Path(tmp)
        good = root / "staging.env"
        _write_fixture(good, base)
        findings, config = validate_static(good)
        check("good fixture has no errors", not _has_error(findings))
        check("good fixture loads gateway config", config is not None and config.environment == "production")

        template = TEMPLATE_PATH
        findings, _ = validate_static(template)
        check("template is refused", _has_error(findings))

        cases = [
            ("missing admin token is refused", {"POPOPX_ADMIN_TOKEN": ""}),
            ("missing allowed hosts is refused", {"POPOPX_ALLOWED_HOSTS": ""}),
            ("weak admin token is refused", {"POPOPX_ADMIN_TOKEN": "changeme"}),
            ("http public origin is refused", {"POPOPX_PUBLIC_BASE_URL": "http://staging.popopx.test"}),
            ("loopback public origin is refused", {"POPOPX_PUBLIC_BASE_URL": "https://127.0.0.1"}),
            ("invalid public URL port is refused", {"POPOPX_PUBLIC_BASE_URL": "https://staging.popopx.test:notaport"}),
            ("development mode is refused", {"POPOPX_ENV": "development"}),
            ("empty trusted proxies is refused", {"POPOPX_TRUSTED_PROXIES": ""}),
            ("remote plaintext node is refused", {"POPOPX_NODE_WS_URL": "ws://node.popopx.test:5225"}),
            ("relative db path is refused", {"POPOPX_DB_PATH": "data/gateway.db"}),
            ("short payment secret is refused", {"POPOPX_PAYMENT_WEBHOOK_SECRET": "short"}),
            (
                "booking url without secret is refused",
                {"POPOPX_BOOKING_WEBHOOK_URL": "https://merchant.popopx.test/hook"},
            ),
        ]
        for index, (name, override) in enumerate(cases):
            fixture = root / ("case-%d.env" % index)
            values = dict(base)
            values.update(override)
            _write_fixture(fixture, values)
            findings, _ = validate_static(fixture)
            check(name, _has_error(findings))

        remote = root / "remote-wss.env"
        values = dict(base)
        values.update(
            {
                "POPOPX_NODE_WS_URL": "wss://node.popopx.test:5225",
                "POPOPX_NODE_ALLOW_REMOTE": "1",
            }
        )
        _write_fixture(remote, values)
        findings, _ = validate_static(remote)
        check("remote wss node with explicit opt-in is accepted", not _has_error(findings))

        readable = root / "world-readable.env"
        _write_fixture(readable, base, mode=0o644)
        findings, _ = validate_static(readable)
        check("world-readable env file is refused", _has_error(findings))

    failed = [name for name, ok in checks if not ok]
    if failed:
        for name in failed:
            print("FAIL: %s" % name)
        return 1
    print("self-test: %d checks passed" % len(checks))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only admission preflight for a POPOPX staging gateway."
    )
    parser.add_argument("--env-file", help="staging environment file (mode 0600)")
    parser.add_argument("--online", action="store_true", help="also probe the deployed origin read-only")
    parser.add_argument(
        "--require-node",
        action="store_true",
        help="fail when /healthz reports node_connected=false (use with --online)",
    )
    parser.add_argument("--node-probe", action="store_true", help="TCP/TLS reachability probe for POPOPX_NODE_WS_URL")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--self-test", action="store_true", help="run the checker against temporary fixtures")
    args = parser.parse_args()

    if args.self_test:
        return _self_test()
    if not args.env_file:
        parser.error("--env-file is required unless --self-test is used")

    path = Path(args.env_file).expanduser()
    findings, _config = validate_static(path)
    values = parse_dotenv(path) if path.is_file() else {}

    if args.online:
        if _has_error(findings):
            _add(findings, "WARN", "online", "skipped because the static admission checks have errors")
        else:
            _online_findings(values, findings, require_node=args.require_node)
    if args.node_probe:
        if _has_error(findings):
            _add(findings, "WARN", "online.node", "skipped because the admission checks have errors")
        else:
            _node_probe(values, findings)

    if args.json:
        print(_findings_json(path, findings))
    else:
        _print_findings(path, findings)
    return 1 if _has_error(findings) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
