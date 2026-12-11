# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Production startup checks that are too cross-cutting for the config parser.

``load_config`` already refuses the individually fatal settings (missing vault
key, DEBUG logging, a short H5 fallback key, a `*` proxy trust). This module is
the second, aggregating pass that runs once per app construction and:

* re-asserts those rules (including a placeholder vault key, not just a
  missing one) as a safety net, so a future refactor of the loader cannot
  silently drop one;
* checks what only exists as a file on disk: database/directory permission
  bits (group- or world-writable is fatal; world-readable is a warning);
* turns the "production is https" promise into a refusal for a non-loopback
  plain-http public origin, instead of a warning an operator can scroll past.

Every problem is collected before a single :class:`ConfigError` is raised, so
one boot prints the whole list rather than one line per restart. No check ever
puts a secret value in a message: key names, modes and paths only.
"""

from __future__ import annotations

import ipaddress
import stat
import urllib.parse
from pathlib import Path
from typing import Any, List, Tuple

from app.config import ConfigError

__all__ = ["assert_production_ready", "production_findings"]


def _loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(str(host or "")).is_loopback
    except ValueError:
        return str(host or "").strip().lower() in ("localhost", "")


def _check_file_permissions(db_path: Path) -> Tuple[List[str], List[str]]:
    problems: List[str] = []
    warnings: List[str] = []
    parent = db_path.parent
    if parent.exists():
        mode = stat.S_IMODE(parent.stat().st_mode)
        if mode & 0o022:
            problems.append(
                "the database directory %s is group- or world-writable (mode %04o); "
                "the file holds pairwise secrets and channel keys" % (parent, mode)
            )
    if db_path.exists():
        mode = stat.S_IMODE(db_path.stat().st_mode)
        if mode & 0o022:
            problems.append(
                "the database file %s is group- or world-writable (mode %04o)" % (db_path, mode)
            )
        elif mode & 0o004:
            warnings.append(
                "the database file %s is world-readable (mode %04o); chmod 600 it" % (db_path, mode)
            )
    return problems, warnings


def production_findings(config: Any) -> Tuple[List[str], List[str]]:
    """``(problems, warnings)`` for a production config; empty in development.

    Problems refuse the boot; warnings are appended to ``config.warnings`` and
    printed once. Development and test configurations intentionally produce
    neither — a laptop and CI must keep booting without a vault key or https.
    """
    if str(getattr(config, "environment", "development")) != "production":
        return [], []
    problems: List[str] = []
    warnings: List[str] = []
    vault_key = str(getattr(config, "vault_key", "") or "")
    if not vault_key:
        problems.append("POPOPX_VAULT_KEY is empty; production must not store plaintext secrets")
    else:
        from app.vault import parse_vault_key, weak_key_reason

        try:
            weak_reason = weak_key_reason(parse_vault_key(vault_key))
        except ValueError:
            weak_reason = "it is not a valid 32-byte key"
        if weak_reason:
            problems.append(
                "POPOPX_VAULT_KEY is a placeholder (%s); sealing secrets under it is "
                "equivalent to storing them in plaintext" % weak_reason
            )
    token = str(getattr(config, "admin_token", "") or "")
    if len(token) < 24:
        problems.append("POPOPX_ADMIN_TOKEN is shorter than 24 characters")
    if str(getattr(config, "log_level", "")).upper() == "DEBUG":
        problems.append("POPOPX_LOG_LEVEL=DEBUG logs message bodies; refused in production")
    for entry in list(getattr(config, "trusted_proxies", []) or []):
        text = str(entry)
        if text.strip() == "*":
            problems.append("POPOPX_TRUSTED_PROXIES contains '*'; that trusts any X-Forwarded-For")
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if network.prefixlen == 0:
            problems.append("POPOPX_TRUSTED_PROXIES contains %s; a /0 trusts every peer" % text)
    node = getattr(config, "node", None)
    node_url = str(getattr(node, "ws_url", "") or "")
    allow_remote = bool(getattr(node, "allow_remote", False))
    parsed_node = urllib.parse.urlsplit(node_url)
    node_host = parsed_node.hostname or ""
    if node_host and not _loopback(node_host):
        if not allow_remote:
            problems.append(
                "POPOPX_NODE_WS_URL points at a remote host while POPOPX_NODE_ALLOW_REMOTE=0"
            )
        elif parsed_node.scheme.lower() != "wss":
            problems.append("a remote node must be wss://; the node API has no authentication")
        else:
            warnings.append(
                "the node link is remote (%s): wss protects the wire, not the peer — "
                "the node API itself is unauthenticated" % node_host
            )
    secret = str(getattr(config, "h5_server_secret", "") or "")
    if 0 < len(secret.encode("utf-8")) < 16:
        problems.append("POPOPX_H5_SERVER_SECRET is 1–15 bytes; set at least 16 or leave it empty")
    parsed_public = urllib.parse.urlsplit(str(getattr(config, "public_base_url", "") or ""))
    if parsed_public.scheme.lower() != "https" and not _loopback(parsed_public.hostname or ""):
        problems.append(
            "POPOPX_PUBLIC_BASE_URL is not https; H5 signatures travel in those URLs and "
            "production must not serve them over plaintext"
        )
    file_problems, file_warnings = _check_file_permissions(Path(str(getattr(config, "db_path", ""))))
    problems.extend(file_problems)
    warnings.extend(file_warnings)
    return problems, warnings


def assert_production_ready(config: Any) -> None:
    """Raise one aggregated :class:`ConfigError`; append warnings otherwise."""
    problems, warnings = production_findings(config)
    for warning in warnings:
        if warning not in getattr(config, "warnings", []):
            config.warnings.append(warning)
    if problems:
        raise ConfigError(
            "production startup checks failed (%d):\n - %s"
            % (len(problems), "\n - ".join(problems))
        )
