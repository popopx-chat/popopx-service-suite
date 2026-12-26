# SPDX-License-Identifier: AGPL-3.0-or-later
"""Setup Mode: the browser-first first boot (``/setup``).

A merchant who downloads the suite has no ``.env`` and no idea which of the
hundred settings matter. Historically an unconfigured boot either refused with
``ConfigError`` (``POPOPX_ZERO_CONFIG=off``) or minted files through the
zero-config bootstrap (``auto``/``on``). Setup Mode replaces that first-boot
gap with a wizard: the gateway serves a thin application on the normal port,
prints a one-time ``setup_token``, and answers every business/admin route with
``503 setup_required`` until the operator finishes ``/setup`` in a browser.

Boundaries, on purpose:

* this module is stdlib-only and never imports FastAPI, so ``--self-test`` on
  a machine without wheels still covers the whole decision matrix;
* the *legacy* paths are untouched: a deployment with a configured admin token
  and public base URL boots exactly as before, and an explicit
  ``POPOPX_ZERO_CONFIG=on|off`` keeps its old meaning. Setup Mode only takes
  over the ``auto``-with-nothing-configured corner, which used to bootstrap
  silently and now asks the operator instead;
* nothing here runs after ``apply``: the touched surface is one ``.env`` file
  plus ``.setup-state.json``, both 0600, and the hot switch is main.py's job.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import socket
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from app.config import ConfigError, _WEAK_TOKENS, load_config, parse_dotenv

ENV_PREFIX = "POPOPX_"
#: The filename the wizard writes next to ``.env``. It holds the one-time
#: ``setup_token`` while the wizard is open and the completed bit afterwards;
#: deleting it re-arms the wizard (documented recovery path).
STATE_FILENAME = ".setup-state.json"
#: Access modes the wizard offers, in the order the page shows them.
MODES = ("public_domain", "tunnel", "lan")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"})
#: Exported by the one-click installers for the bundled loopback payment engine.
#: The wizard persists these process-level values into .env so the credentials
#: survive a restart and match the engine the installer started.
LOCAL_PAYMENT_ENV_KEYS = (
    ENV_PREFIX + "CRYPTO_ENGINE_PORT",
    ENV_PREFIX + "CRYPTO_GATEWAY_URL",
    ENV_PREFIX + "CRYPTO_GATEWAY_API_KEY",
    ENV_PREFIX + "CRYPTO_GATEWAY_WEBHOOK_SECRET",
    ENV_PREFIX + "CRYPTO_GATEWAY_PAYOUT_SECRET",
    ENV_PREFIX + "CRYPTO_GATEWAY_ADMIN_USER",
    ENV_PREFIX + "CRYPTO_GATEWAY_ENABLED_ASSETS",
)
MAX_BODY_BYTES = 32 * 1024

_ORDER_RE = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")


class SetupError(RuntimeError):
    """A wizard refusal with a stable code and an honest HTTP status."""

    def __init__(self, code: str, status: int, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.status = status
        self.detail = detail


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


# ────────────────────────────────── discovery ───────────────────────────────


def load_env_source(
    env_path: Optional[Path] = None, root: Optional[Path] = None
) -> Tuple[Dict[str, str], Optional[Path]]:
    """The same file+environment overlay ``load_config`` uses, without its refusals.

    Returns ``(source, env_file)``. ``env_file`` is the existing file the boot
    decided to read, or ``None`` when the deployment has no env file at all —
    the wizard then writes ``<root>/.env`` (or the ``--env`` path it was given).
    """
    root = root or repo_root()
    source: Dict[str, str] = {}
    used: Optional[Path] = None
    candidates = (
        [env_path]
        if env_path
        else [Path(os.environ.get(ENV_PREFIX + "ENV_FILE", "")), root / ".env"]
    )
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate)
        if not path.is_absolute():
            path = (root / path).resolve()
        if path.is_file():
            for key, value in parse_dotenv(path).items():
                source.setdefault(key, value)
            used = path
            break
    for key, value in os.environ.items():
        if key.startswith(ENV_PREFIX):
            source[key] = value
    # The bare node-pool keys are read by config.load_config too; a typo'd
    # wizard that ignored them would claim "configured" while the boot refused.
    for key in ("NODE_SMP_SERVERS", "NODE_XFTP_SERVERS"):
        if key in os.environ:
            source[key] = os.environ[key]
    return source, used


def _is_http_origin(value: str) -> bool:
    if not value or any(ch.isspace() for ch in value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def acceptance_gaps(source: Mapping[str, str]) -> List[str]:
    """Which required settings are missing/invalid — the setup-mode trigger."""
    gaps: List[str] = []
    token = (source.get(ENV_PREFIX + "ADMIN_TOKEN") or "").strip()
    if len(token) < 24 or token.lower() in _WEAK_TOKENS:
        gaps.append("admin_token")
    base = (source.get(ENV_PREFIX + "PUBLIC_BASE_URL") or "").strip()
    if not _is_http_origin(base):
        gaps.append("public_base_url")
    return gaps


def decide(source: Mapping[str, str]) -> Dict[str, Any]:
    """``{"setup": bool, "gaps": [...], "zero_config": mode}`` for one source.

    Only ``POPOPX_ZERO_CONFIG=auto`` (the default) may enter Setup Mode. An
    explicit ``on`` keeps the old silent bootstrap and an explicit ``off``
    keeps the old loud refusal — both are the operator saying they know what
    they are doing, and the wizard must not second-guess that.
    """
    mode = (source.get(ENV_PREFIX + "ZERO_CONFIG") or "auto").strip().lower()
    gaps = acceptance_gaps(source)
    setup = mode == "auto" and bool(gaps)
    return {"setup": setup, "gaps": gaps, "zero_config": mode}


# ─────────────────────────────────── state ──────────────────────────────────


class SetupState:
    """``.setup-state.json``: the one-time token and the permanent completion bit."""

    def __init__(self, state_dir: Path) -> None:
        self.path = Path(state_dir) / STATE_FILENAME
        self.token: Optional[str] = None
        self.completed: bool = False
        self.completed_at_ms: Optional[int] = None

    @classmethod
    def load_or_create(cls, state_dir: Path) -> "SetupState":
        state = cls(state_dir)
        state._load()
        if state.token is None and not state.completed:
            state.token = secrets.token_urlsafe(24)
            state._write({"setup_token": state.token})
        return state

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            mode = self.path.stat().st_mode
        except OSError as exc:
            raise SetupError(
                "state_file_unreadable", 500, "cannot stat %s: %s" % (self.path.name, exc)
            ) from exc
        if mode & 0o077:
            raise SetupError(
                "state_file_permissions",
                500,
                "%s is readable by others; fix with: chmod 600 %s" % (self.path, self.path),
            )
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SetupError(
                "state_file_corrupt",
                500,
                "%s is unreadable (%s); delete it to re-run the wizard" % (self.path, exc),
            ) from exc
        if not isinstance(data, dict):
            raise SetupError(
                "state_file_corrupt", 500, "%s is not an object; delete it to re-run the wizard" % self.path
            )
        token = data.get("setup_token")
        self.token = token if isinstance(token, str) and token else None
        self.completed = data.get("completed") is True
        done = data.get("completed_at_ms")
        self.completed_at_ms = int(done) if isinstance(done, int) else None

    def _write(self, payload: Dict[str, Any]) -> None:
        text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        fd, tmp = tempfile.mkstemp(prefix=".setup-state-", dir=str(self.path.parent))
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, text.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def mark_completed(self) -> None:
        self.completed = True
        self.completed_at_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        self.token = None
        self._write({"completed": True, "completed_at_ms": self.completed_at_ms})

    def token_matches(self, presented: str) -> bool:
        return bool(self.token) and secrets.compare_digest(self.token, presented or "")


# ───────────────────────────── environment probes ───────────────────────────


def lan_ip(probe_target: str = "192.0.2.1") -> Optional[str]:
    """Best-effort LAN address; ``192.0.2.1`` is TEST-NET-1 and never dialed.

    A UDP ``connect`` sends no packet; it only asks the kernel which source
    address it would use. ``None`` when the host has no route (offline box).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.25)
        sock.connect((probe_target, 9))
        candidate = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()
    if not candidate or candidate.startswith("127.") or candidate == "0.0.0.0":
        return None
    return candidate


def detect_environment(which=shutil.which) -> Dict[str, bool]:
    """What the host already has, for the wizard's mode cards. Never a secret."""
    return {
        "cloudflared": bool(which("cloudflared")),
        "nginx": bool(which("nginx")),
    }


def probe_local_node(host: str = "127.0.0.1", port: int = 5225,
                     timeout: float = 0.25) -> bool:
    """True when something accepts TCP on the managed chat node's port.

    The wizard runs *before* the gateway does, so it cannot ask the bridge
    whether the node is up; a bound port is the one fact available this early,
    and it is the same fact the gateway's first dial depends on. Any OSError
    is a False, not a raise: "node not started yet" is the normal first-boot
    state this probe exists to report, and a probe that raises would turn that
    state into a crashed wizard page.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ────────────────────────────── payload validation ──────────────────────────


def _clean_str(payload: Mapping[str, Any], key: str, limit: int = 512) -> str:
    value = payload.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SetupError("invalid_%s" % key, 400, "%s must be a string" % key)
    if "\n" in value or "\r" in value:
        raise SetupError("invalid_%s" % key, 400, "%s must be a single line" % key)
    value = value.strip()
    if len(value) > limit:
        raise SetupError("invalid_%s" % key, 400, "%s is longer than %d characters" % (key, limit))
    return value


def _https_origin(raw: str, field: str) -> str:
    if not raw:
        raise SetupError("invalid_%s" % field, 400, "%s is required" % field)
    if not _is_http_origin(raw):
        raise SetupError("invalid_%s" % field, 400, "%s must be an http(s) URL" % field)
    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise SetupError(
            "invalid_%s" % field, 400, "%s must be https:// — the phone will sign over it" % field
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise SetupError(
            "invalid_%s" % field, 400, "%s must be a plain origin (no credentials, query or fragment)" % field
        )
    if parts.path not in ("", "/"):
        raise SetupError(
            "invalid_%s" % field, 400, "%s must be an origin without a path" % field
        )
    host = (parts.hostname or "").lower()
    if not host:
        raise SetupError("invalid_%s" % field, 400, "%s has no hostname" % field)
    netloc = host if parts.port in (None, 443) else "%s:%d" % (host, parts.port)
    return "https://" + netloc


def _host_of(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.port in (None, 80, 443):
        return host
    # A Host header carries the port when it is not the scheme default; the
    # allowlist must contain the exact spelling the browser will send.
    return "%s,%s:%d" % (host, host, parts.port)


def _is_loopback_host(host: str) -> bool:
    return host in LOOPBACK_HOSTS or host.startswith("127.")


def build_overrides(
    payload: Mapping[str, Any],
    *,
    existing: Mapping[str, str],
    lan_address: Optional[str],
    gateway_port: int,
) -> Dict[str, Any]:
    """Turn one ``apply`` body into the ``.env`` override set plus its summary.

    Every refusal is a :class:`SetupError` with a stable ``code`` the wizard
    page localizes; nothing here writes to disk.
    """
    if not isinstance(payload, Mapping):
        raise SetupError("invalid_body", 400, "the request body must be a JSON object")
    mode = _clean_str(payload, "mode", limit=32)
    if mode not in MODES:
        raise SetupError(
            "invalid_mode", 400, "mode must be one of %s" % ", ".join(MODES)
        )

    overrides: Dict[str, str] = {
        ENV_PREFIX + "ZERO_CONFIG": "auto",
        ENV_PREFIX + "GATEWAY_PORT": str(gateway_port),
        ENV_PREFIX + "TRUSTED_PROXIES": "",
        ENV_PREFIX + "ALLOWED_HOSTS": "",
        ENV_PREFIX + "CLOUDFLARED_TOKEN": "",
        ENV_PREFIX + "CLOUDFLARED_MODE": "",
        ENV_PREFIX + "BTCPAY_STORE_URL": "",
        ENV_PREFIX + "BTCPAY_STORE_ID": "",
        ENV_PREFIX + "BTCPAY_API_KEY": "",
    }
    # The one-click installer exports the freshly generated local payment-engine
    # settings in this process environment. Persist them verbatim; values only,
    # never echoed in the response or logs.
    for key in LOCAL_PAYMENT_ENV_KEYS:
        env_value = (os.environ.get(key) or "").strip()
        if env_value:
            overrides[key] = env_value

    existing_token = (existing.get(ENV_PREFIX + "ADMIN_TOKEN") or "").strip()
    keep_token = len(existing_token) >= 24 and existing_token.lower() not in _WEAK_TOKENS
    admin_token = existing_token if keep_token else secrets.token_hex(32)
    overrides[ENV_PREFIX + "ADMIN_TOKEN"] = admin_token

    existing_vault = (existing.get(ENV_PREFIX + "VAULT_KEY") or "").strip()
    if len(existing_vault) >= 32:
        overrides[ENV_PREFIX + "VAULT_KEY"] = existing_vault
    else:
        overrides[ENV_PREFIX + "VAULT_KEY"] = secrets.token_hex(32)

    existing_db = (existing.get(ENV_PREFIX + "DB_PATH") or "").strip()
    # The template documents an Ubuntu-shaped absolute path; a downloader has
    # no /var/lib/popopx-service-suite. A fresh wizard writes the checkout-local
    # data/gateway.db (config resolves relative paths against the root) unless
    # the operator's own .env already names a database.
    overrides[ENV_PREFIX + "DB_PATH"] = existing_db or "data/gateway.db"

    # Zero-IP-Retention privacy mode: on unless the request says otherwise.
    # The wizard page sends a JSON boolean; anything else is a caller bug and
    # is refused rather than coerced into a surprising posture.
    privacy = payload.get("privacy_no_ip_log", True)
    if not isinstance(privacy, bool):
        raise SetupError(
            "invalid_privacy_no_ip_log",
            400,
            "privacy_no_ip_log must be the JSON boolean true or false",
        )
    overrides[ENV_PREFIX + "PRIVACY_NO_IP_LOG"] = "true" if privacy else "false"

    if mode == "public_domain":
        origin = _https_origin(_clean_str(payload, "public_url"), "public_url")
        overrides.update(
            {
                ENV_PREFIX + "ENV": "production",
                ENV_PREFIX + "GATEWAY_HOST": "127.0.0.1",
                ENV_PREFIX + "PUBLIC_BASE_URL": origin,
                ENV_PREFIX + "BUSINESS_GATEWAY_URL": origin,
                ENV_PREFIX + "TRUSTED_PROXIES": "127.0.0.1",
                ENV_PREFIX + "ALLOWED_HOSTS": _host_of(origin),
            }
        )
    elif mode == "tunnel":
        tunnel = payload.get("tunnel")
        if not isinstance(tunnel, Mapping):
            raise SetupError(
                "invalid_tunnel", 400, "tunnel mode needs a tunnel object"
            )
        kind = _clean_str(tunnel, "type", limit=16)
        token = _clean_str(tunnel, "token", limit=4096)
        public_url_raw = _clean_str(payload, "public_url")
        if kind == "token":
            if not token:
                raise SetupError(
                    "invalid_tunnel", 400, "token tunnels need the cloudflared tunnel token"
                )
            origin = _https_origin(public_url_raw, "public_url") if public_url_raw else ""
        elif kind == "quick":
            if token:
                raise SetupError(
                    "invalid_tunnel", 400, "quick tunnels take no token; choose one or the other"
                )
            if public_url_raw:
                raise SetupError(
                    "invalid_tunnel",
                    400,
                    "a quick tunnel's hostname is assigned at runtime and cannot be entered here",
                )
            origin = ""
        else:
            raise SetupError(
                "invalid_tunnel", 400, "tunnel type must be token or quick"
            )
        overrides.update(
            {
                ENV_PREFIX + "ENV": "production" if origin else "development",
                ENV_PREFIX + "GATEWAY_HOST": "127.0.0.1",
                ENV_PREFIX + "PUBLIC_BASE_URL": origin or "http://127.0.0.1:%d" % gateway_port,
                ENV_PREFIX + "BUSINESS_GATEWAY_URL": origin,
                ENV_PREFIX + "TRUSTED_PROXIES": "127.0.0.1",
                ENV_PREFIX + "ALLOWED_HOSTS": _host_of(origin) if origin else "",
                ENV_PREFIX + "CLOUDFLARED_TOKEN": token,
                ENV_PREFIX + "CLOUDFLARED_MODE": kind,
            }
        )
    else:  # lan
        if not lan_address:
            raise SetupError(
                "lan_ip_unavailable",
                400,
                "this host has no LAN address; pick a domain or tunnel instead",
            )
        origin = "http://%s:%d" % (lan_address, gateway_port)
        overrides.update(
            {
                ENV_PREFIX + "ENV": "development",
                ENV_PREFIX + "GATEWAY_HOST": "0.0.0.0",
                ENV_PREFIX + "PUBLIC_BASE_URL": origin,
                ENV_PREFIX + "BUSINESS_GATEWAY_URL": origin,
            }
        )

    node_url = _clean_str(payload, "node_url", limit=1024)
    if node_url:
        if not _is_http_origin(node_url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)):
            raise SetupError("invalid_node_url", 400, "node_url must be a ws:// or wss:// URL")
        parts = urlsplit(node_url)
        if parts.scheme not in ("ws", "wss") or not parts.hostname:
            raise SetupError("invalid_node_url", 400, "node_url must be a ws:// or wss:// URL")
        host = (parts.hostname or "").lower()
        production = overrides[ENV_PREFIX + "ENV"] == "production"
        if _is_loopback_host(host):
            allow_remote = "0"
        else:
            if production and parts.scheme != "wss":
                raise SetupError(
                    "invalid_node_url",
                    400,
                    "a remote node in production must use wss:// (the address travels in cleartext otherwise)",
                )
            allow_remote = "1"
        overrides[ENV_PREFIX + "NODE_WS_URL"] = node_url
        overrides[ENV_PREFIX + "NODE_ALLOW_REMOTE"] = allow_remote

    btcpay = payload.get("btcpay")
    if btcpay is not None:
        if not isinstance(btcpay, Mapping):
            raise SetupError("invalid_btcpay", 400, "btcpay must be an object")
        store_url = _clean_str(btcpay, "store_url", limit=512)
        store_id = _clean_str(btcpay, "store_id", limit=128)
        api_key = _clean_str(btcpay, "api_key", limit=512)
        if store_url:
            if not _is_http_origin(store_url):
                raise SetupError(
                    "invalid_btcpay", 400, "btcpay.store_url must be an http(s) URL"
                )
        if (store_id or api_key) and not store_url:
            raise SetupError(
                "invalid_btcpay", 400, "btcpay.store_id/api_key need btcpay.store_url"
            )
        overrides.update(
            {
                ENV_PREFIX + "BTCPAY_STORE_URL": store_url.rstrip("/"),
                ENV_PREFIX + "BTCPAY_STORE_ID": store_id,
                ENV_PREFIX + "BTCPAY_API_KEY": api_key,
            }
        )

    return {
        "overrides": overrides,
        "mode": mode,
        "public_base_url": overrides[ENV_PREFIX + "PUBLIC_BASE_URL"],
        "admin_token": admin_token,
        "generated_admin_token": not keep_token,
        "privacy_no_ip_log": privacy,
    }


# ────────────────────────────── .env composition ────────────────────────────


def _render_value(value: str) -> str:
    if value == "":
        return ""
    escaped = value.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t")
    # The parser unescapes exactly \\n and \\t and strips one quoting layer, so
    # a plain value round-trips unless it would confuse the line format.
    if escaped != escaped.strip() or " #" in escaped or escaped[0] in ("'", '"'):
        if '"' not in escaped:
            return '"%s"' % escaped
        if "'" not in escaped:
            return "'%s'" % escaped
        raise SetupError(
            "unrepresentable_value",
            400,
            "a value mixes both quote characters and a leading space or quote; edit .env by hand",
        )
    return escaped


def template_pairs(example_path: Path) -> List[Tuple[str, str]]:
    """``KEY`` order from the shipped template, values as the parser reads them."""
    text = Path(example_path).read_text(encoding="utf-8")
    values = parse_dotenv(Path(example_path))
    pairs: List[Tuple[str, str]] = []
    seen = set()
    for line in text.splitlines():
        match = _ORDER_RE.match(line)
        if not match:
            continue
        key = match.group(1)
        if key in seen:
            continue
        seen.add(key)
        pairs.append((key, values.get(key, "")))
    return pairs


def compose_env_text(
    example_path: Path,
    overrides: Mapping[str, str],
    existing: Optional[Mapping[str, str]] = None,
) -> str:
    """Rewrite the shipped template line-by-line with this deployment's values.

    Comments and section banners stay exactly where the template put them; a
    key the operator already set in their own ``.env`` keeps its value unless
    the wizard owns it, and keys the template does not know are preserved at
    the end so a hand-added setting never disappears through the wizard.
    """
    existing = existing or {}
    template_text = Path(example_path).read_text(encoding="utf-8")
    template_keys = {key for key, _ in template_pairs(example_path)}
    resolved: Dict[str, str] = {}
    for key, default in template_pairs(example_path):
        if key in overrides:
            resolved[key] = overrides[key]
        elif key in existing:
            resolved[key] = existing[key]
        else:
            resolved[key] = default
    applied: set = set()
    out_lines: List[str] = []
    for line in template_text.splitlines():
        match = _ORDER_RE.match(line)
        if not match:
            out_lines.append(line)
            continue
        key = match.group(1)
        if key in applied:
            continue
        applied.add(key)
        out_lines.append("%s=%s" % (key, _render_value(resolved[key])))
    extras = [k for k in overrides if k not in template_keys]
    extras += [k for k in existing if k not in template_keys and k not in overrides]
    extras = [k for k in extras if k.startswith(ENV_PREFIX) or k in ("NODE_SMP_SERVERS", "NODE_XFTP_SERVERS")]
    if extras:
        out_lines.append("")
        out_lines.append("# ── preserved settings not in the template ──")
        for key in extras:
            out_lines.append("%s=%s" % (key, _render_value(overrides.get(key, existing.get(key, "")))))
    header = (
        "# Generated by the POPOPX web setup wizard on %s. Safe to edit by hand;\n"
        "# the wizard refuses to run again once .setup-state.json says completed."
        % datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    return header + "\n" + "\n".join(out_lines) + "\n"


def write_env(target: Path, text: str) -> Optional[Path]:
    """Atomic 0600 write; an existing file is backed up 0600 first.

    Returns the backup path, or ``None`` when there was nothing to back up.
    The temp file is created in the same directory so ``os.replace`` is a
    rename, never a cross-device copy.
    """
    target = Path(target)
    backup: Optional[Path] = None
    if target.is_file():
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = target.with_name(target.name + ".bak-" + stamp)
        data = target.read_bytes()
        fd = os.open(str(backup), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
    fd, tmp = tempfile.mkstemp(prefix=".env.setup-", dir=str(target.parent))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    return backup


def probe_env_text(text: str, directory: Path) -> Any:
    """Validate a composed file through the real loader before installing it.

    ``load_config`` is the single authority on what a boot accepts (including
    the production refusals), so the wizard round-trips its own output through
    it. The probe lives in the target directory and is removed either way.
    """
    fd, tmp = tempfile.mkstemp(prefix=".env.probe-", dir=str(directory))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
        os.close(fd)
        try:
            return load_config(env_path=Path(tmp))
        except ConfigError as exc:
            raise SetupError(
                "invalid_configuration",
                400,
                "the composed .env would not boot: %s" % exc,
            ) from None
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


# ──────────────────────────────── status body ───────────────────────────────


def status_payload(
    state: SetupState,
    *,
    version: str,
    listen_host: str,
    listen_port: int,
    lan_address: Optional[str],
    probes: Mapping[str, bool],
) -> Dict[str, Any]:
    """Everything the wizard page needs before it asks for anything. No secrets."""
    return {
        "ok": True,
        "setup_mode": True,
        "initialized": False,
        "completed_before": state.completed,
        "token_required": state.token is not None,
        "version": version,
        "listen": {"host": listen_host, "port": listen_port},
        "lan_ip": lan_address,
        "probes": dict(probes),
        "modes": list(MODES),
        "state_file": STATE_FILENAME,
        # The recommended posture, pre-checked by the wizard: source IPs are
        # erased at the outermost ASGI layer unless the operator opts out.
        "privacy_no_ip_log": True,
    }


# ────────────────────────────────── self-test ───────────────────────────────


def self_test() -> List[str]:
    checks: List[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="setup-mode-self-test-"))

    try:
        # ── 1. the decision matrix ──────────────────────────────────────────
        empty = {}
        check = decide(empty)
        checks.append("an_empty_source_enters_setup_mode")
        assert check["setup"] and check["gaps"] == ["admin_token", "public_base_url"], check

        strong = "a" * 40
        checks.append("a_configured_source_stays_on_the_legacy_path")
        assert not decide(
            {
                ENV_PREFIX + "ADMIN_TOKEN": strong,
                ENV_PREFIX + "PUBLIC_BASE_URL": "https://shop.example.test",
            }
        )["setup"]

        checks.append("a_weak_admin_token_enters_setup_mode")
        assert decide(
            {ENV_PREFIX + "ADMIN_TOKEN": "password", ENV_PREFIX + "PUBLIC_BASE_URL": "https://x.test"}
        )["setup"]

        checks.append("a_schemeless_base_url_enters_setup_mode")
        assert decide(
            {ENV_PREFIX + "ADMIN_TOKEN": strong, ENV_PREFIX + "PUBLIC_BASE_URL": "shop.example.test"}
        )["setup"]

        checks.append("an_explicit_zero_config_on_keeps_the_silent_bootstrap")
        assert not decide({ENV_PREFIX + "ZERO_CONFIG": "on"})["setup"]

        checks.append("an_explicit_zero_config_off_keeps_the_loud_refusal")
        assert not decide({ENV_PREFIX + "ZERO_CONFIG": "off"})["setup"]

        # ── 2. source discovery ─────────────────────────────────────────────
        env_dir = tmp / "deploy"
        env_dir.mkdir()
        env_file = env_dir / ".env"
        env_file.write_text("POPOPX_ADMIN_TOKEN=%s\n" % strong, encoding="utf-8")
        source, used = load_env_source(env_file)
        checks.append("load_env_source_reads_the_named_file")
        assert used == env_file and source.get(ENV_PREFIX + "ADMIN_TOKEN") == strong, (used, source)
        missing, unused = load_env_source(env_dir / "absent.env")
        checks.append("load_env_source_reports_no_file_for_a_missing_path")
        assert unused is None and ENV_PREFIX + "ADMIN_TOKEN" not in missing

        # ── 3. state file lifecycle ─────────────────────────────────────────
        state_dir = tmp / "state"
        state_dir.mkdir()
        state = SetupState.load_or_create(state_dir)
        checks.append("a_fresh_state_mints_one_token_and_writes_it_0600")
        assert state.token and len(state.token) >= 32
        assert (state.path.stat().st_mode & 0o777) == 0o600

        again = SetupState.load_or_create(state_dir)
        checks.append("a_restart_reuses_the_same_token")
        assert again.token == state.token

        checks.append("token_matches_is_a_constant_time_comparison_with_a_negative")
        assert again.token_matches(state.token) and not again.token_matches(state.token + "x")

        world = state_dir / "world"
        world.mkdir()
        (world / STATE_FILENAME).write_text('{"setup_token": "x"}', encoding="utf-8")
        os.chmod(world / STATE_FILENAME, 0o644)
        try:
            SetupState.load_or_create(world)
            raise AssertionError("world-readable state was accepted")
        except SetupError as exc:
            checks.append("a_world_readable_state_file_refuses_boot")
            assert exc.code == "state_file_permissions"

        again.mark_completed()
        checks.append("mark_completed_drops_the_token_and_persists_the_lock")
        assert again.token is None
        reloaded = SetupState.load_or_create(state_dir)
        assert reloaded.completed and reloaded.token is None

        # ── 4. hosts and probes ─────────────────────────────────────────────
        checks.append("lan_ip_returns_none_or_a_non_loopback_address")
        detected = lan_ip()
        assert detected is None or (
            isinstance(detected, str)
            and not detected.startswith("127.")
            and detected.count(".") == 3
        ), detected

        checks.append("detect_environment_follows_which")
        assert detect_environment(lambda name: name == "cloudflared") == {
            "cloudflared": True,
            "nginx": False,
        }

        # The node probe, against a real socket: a live listener must read as
        # up, and the same port right after close must read as down. The
        # second half is the control — a probe hard-wired to True would pass
        # the first assertion alone.
        listener = socket.socket()
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            live_port = int(listener.getsockname()[1])
            checks.append("probe_local_node_sees_a_live_listener")
            assert probe_local_node(port=live_port) is True
        finally:
            listener.close()
        checks.append("probe_local_node_reports_a_closed_port_as_false")
        assert probe_local_node(port=live_port) is False

        # ── 5. mode matrix ──────────────────────────────────────────────────
        base = build_overrides(
            {"mode": "public_domain", "public_url": "https://Shop.Example.test/"},
            existing={},
            lan_address="192.0.2.7",
            gateway_port=8787,
        )
        ov = base["overrides"]
        checks.append("public_domain_trims_and_lowercases_the_origin")
        assert ov[ENV_PREFIX + "PUBLIC_BASE_URL"] == "https://shop.example.test", ov
        checks.append("public_domain_binds_loopback_and_trusts_the_local_proxy")
        assert ov[ENV_PREFIX + "GATEWAY_HOST"] == "127.0.0.1"
        assert ov[ENV_PREFIX + "TRUSTED_PROXIES"] == "127.0.0.1"
        assert ov[ENV_PREFIX + "ALLOWED_HOSTS"] == "shop.example.test"
        checks.append("public_domain_switches_the_environment_to_production")
        assert ov[ENV_PREFIX + "ENV"] == "production"
        checks.append("public_domain_generates_a_64_hex_admin_token")
        assert len(base["admin_token"]) == 64 and base["generated_admin_token"]
        checks.append("the_privacy_mode_defaults_on_and_lands_in_the_overrides")
        assert base["privacy_no_ip_log"] is True
        assert ov[ENV_PREFIX + "PRIVACY_NO_IP_LOG"] == "true"
        legacy = build_overrides(
            {"mode": "lan", "privacy_no_ip_log": False},
            existing={},
            lan_address="192.0.2.7",
            gateway_port=8787,
        )
        checks.append("an_explicit_privacy_opt_out_is_written_as_false")
        assert legacy["overrides"][ENV_PREFIX + "PRIVACY_NO_IP_LOG"] == "false"
        assert legacy["privacy_no_ip_log"] is False
        try:
            build_overrides(
                {"mode": "lan", "privacy_no_ip_log": "yes"},
                existing={},
                lan_address="192.0.2.7",
                gateway_port=8787,
            )
            raise AssertionError("a string privacy flag was accepted")
        except SetupError as exc:
            checks.append("a_non_boolean_privacy_flag_is_refused")
            assert exc.code == "invalid_privacy_no_ip_log"

        kept = build_overrides(
            {"mode": "lan"}, existing={ENV_PREFIX + "ADMIN_TOKEN": strong}, lan_address="192.0.2.7", gateway_port=8787
        )
        checks.append("an_existing_strong_admin_token_is_preserved_not_rotated")
        assert kept["admin_token"] == strong and not kept["generated_admin_token"]

        lan = build_overrides(
            {"mode": "lan"}, existing={}, lan_address="192.0.2.7", gateway_port=8787
        )["overrides"]
        checks.append("lan_binds_all_interfaces_on_the_detected_address")
        assert lan[ENV_PREFIX + "GATEWAY_HOST"] == "0.0.0.0"
        assert lan[ENV_PREFIX + "PUBLIC_BASE_URL"] == "http://192.0.2.7:8787"
        assert lan[ENV_PREFIX + "ENV"] == "development"

        try:
            build_overrides({"mode": "lan"}, existing={}, lan_address=None, gateway_port=8787)
            raise AssertionError("lan without an address was accepted")
        except SetupError as exc:
            checks.append("lan_without_a_detected_address_is_refused")
            assert exc.code == "lan_ip_unavailable"

        quick = build_overrides(
            {"mode": "tunnel", "tunnel": {"type": "quick"}},
            existing={},
            lan_address=None,
            gateway_port=8787,
        )["overrides"]
        checks.append("a_quick_tunnel_keeps_development_and_loopback_origin")
        assert quick[ENV_PREFIX + "CLOUDFLARED_MODE"] == "quick"
        assert quick[ENV_PREFIX + "PUBLIC_BASE_URL"] == "http://127.0.0.1:8787"
        assert quick[ENV_PREFIX + "ENV"] == "development"

        named = build_overrides(
            {
                "mode": "tunnel",
                "tunnel": {"type": "token", "token": "eyJhIjoiZXhhbXBsZSJ9"},
                "public_url": "https://tun.example.test",
            },
            existing={},
            lan_address=None,
            gateway_port=8787,
        )["overrides"]
        checks.append("a_named_tunnel_records_its_token_and_production_origin")
        assert named[ENV_PREFIX + "CLOUDFLARED_TOKEN"] == "eyJhIjoiZXhhbXBsZSJ9"
        assert named[ENV_PREFIX + "PUBLIC_BASE_URL"] == "https://tun.example.test"
        assert named[ENV_PREFIX + "ENV"] == "production"

        for body, code, name in (
            ({"mode": "tunnel", "tunnel": {"type": "token"}}, "invalid_tunnel", "a_token_tunnel_without_a_token_is_refused"),
            ({"mode": "tunnel", "tunnel": {"type": "quick", "token": "x"}}, "invalid_tunnel", "a_quick_tunnel_carrying_a_token_is_refused"),
            ({"mode": "public_domain", "public_url": "http://shop.example.test"}, "invalid_public_url", "a_plain_http_public_domain_is_refused"),
            ({"mode": "public_domain", "public_url": "https://shop.example.test/console"}, "invalid_public_url", "a_public_domain_with_a_path_is_refused"),
            ({"mode": "bogus"}, "invalid_mode", "an_unknown_mode_is_refused"),
            ({"mode": "lan", "node_url": "tcp://node:5225"}, "invalid_node_url", "a_non_ws_node_url_is_refused"),
        ):
            try:
                build_overrides(body, existing={}, lan_address="192.0.2.7", gateway_port=8787)
                raise AssertionError("%s was accepted" % name)
            except SetupError as exc:
                assert exc.code == code, (name, exc.code)
                checks.append(name)

        loop_node = build_overrides(
            {"mode": "public_domain", "public_url": "https://shop.example.test", "node_url": "ws://127.0.0.1:5225"},
            existing={},
            lan_address=None,
            gateway_port=8787,
        )["overrides"]
        checks.append("a_loopback_node_needs_no_remote_opt_in")
        assert loop_node[ENV_PREFIX + "NODE_ALLOW_REMOTE"] == "0"

        remote_node = build_overrides(
            {"mode": "public_domain", "public_url": "https://shop.example.test", "node_url": "wss://node.example.test:9000"},
            existing={},
            lan_address=None,
            gateway_port=8787,
        )["overrides"]
        checks.append("a_remote_wss_node_sets_the_remote_opt_in")
        assert remote_node[ENV_PREFIX + "NODE_ALLOW_REMOTE"] == "1"

        try:
            build_overrides(
                {"mode": "public_domain", "public_url": "https://shop.example.test", "node_url": "ws://node.example.test:5225"},
                existing={},
                lan_address=None,
                gateway_port=8787,
            )
            raise AssertionError("plaintext remote node accepted in production")
        except SetupError as exc:
            checks.append("a_plaintext_remote_node_is_refused_in_production")
            assert exc.code == "invalid_node_url"

        btc = build_overrides(
            {"mode": "lan", "btcpay": {"store_url": "https://btcpay.example.test/store", "store_id": "S1", "api_key": "k"}},
            existing={},
            lan_address="192.0.2.7",
            gateway_port=8787,
        )["overrides"]
        checks.append("a_btcpay_store_is_recorded")
        assert btc[ENV_PREFIX + "BTCPAY_STORE_URL"] == "https://btcpay.example.test/store"
        assert btc[ENV_PREFIX + "BTCPAY_STORE_ID"] == "S1"

        try:
            build_overrides(
                {"mode": "lan", "btcpay": {"store_id": "S1"}},
                existing={},
                lan_address="192.0.2.7",
                gateway_port=8787,
            )
            raise AssertionError("btcpay id without url accepted")
        except SetupError as exc:
            checks.append("a_btcpay_store_id_without_a_store_url_is_refused")
            assert exc.code == "invalid_btcpay"

        # ── 6. composition and the atomic write ─────────────────────────────
        example = repo_root() / ".env.example"
        if not example.is_file():
            raise AssertionError("setup_mode self_test: %s is missing" % example)
        pairs = template_pairs(example)
        checks.append("the_template_parses_to_its_key_order")
        assert len(pairs) >= 90 and pairs[0][0] == "POPOPX_NODE_WS_URL", pairs[0]

        text = compose_env_text(
            example,
            ov,
            existing={ENV_PREFIX + "AI_MODEL": "custom-model-1", "ARBITRARY_KEEP": "yes"},
        )
        checks.append("the_composed_file_carries_the_operator_value")
        assert "%s=custom-model-1" % (ENV_PREFIX + "AI_MODEL") in text
        checks.append("the_composed_file_renders_the_admin_token_once")
        assert text.count(ENV_PREFIX + "ADMIN_TOKEN=") == 1
        checks.append("the_composed_file_keeps_template_comments")
        assert "# ─────────────────────────── the node (IPC seam) ───────────────────────────" in text

        parsed = parse_dotenv(_write_probe(tmp, text))
        checks.append("the_composed_file_parses_back_to_the_overrides")
        assert parsed[ENV_PREFIX + "PUBLIC_BASE_URL"] == "https://shop.example.test"
        assert parsed[ENV_PREFIX + "ADMIN_TOKEN"] == base["admin_token"]
        checks.append("non_popopx_extras_are_not_carried_into_the_file")
        assert "ARBITRARY_KEEP" not in parsed

        target = tmp / "deploy-target" / ".env"
        target.parent.mkdir()
        backup_first = write_env(target, "POPOPX_ADMIN_TOKEN=%s\n" % strong)
        checks.append("a_first_write_leaves_no_backup_and_a_0600_file")
        assert backup_first is None and (target.stat().st_mode & 0o777) == 0o600
        backup = write_env(target, text)
        checks.append("a_second_write_backs_up_the_first_0600_and_replaces_it")
        assert backup is not None and (backup.stat().st_mode & 0o777) == 0o600
        assert str(strong) in backup.read_text(encoding="utf-8")
        assert target.read_text(encoding="utf-8") == text

        # The composed text must actually boot as production through the real
        # loader — the same call the post-apply hot switch will make.
        cfg = probe_env_text(text, tmp)
        checks.append("the_composed_env_passes_the_real_loader")
        assert cfg.environment == "production"
        assert cfg.admin_token == base["admin_token"]
        assert cfg.public_base_url == "https://shop.example.test"
        # data/gateway.db resolves against the checkout root, not the caller's cwd.
        assert str(cfg.db_path).endswith("data/gateway.db"), cfg.db_path
        assert cfg.db_path.is_absolute()
        checks.append("the_new_setup_keys_reach_the_config")
        assert cfg.cloudflared_mode == "" and cfg.cloudflared_token == ""
        assert cfg.btcpay_store_url == "" and cfg.btcpay_api_key == ""
        assert cfg.privacy_no_ip_log is True

        broken = text.replace(
            ENV_PREFIX + "PUBLIC_BASE_URL=https://shop.example.test",
            ENV_PREFIX + "PUBLIC_BASE_URL=not-a-url",
        )
        try:
            probe_env_text(broken, tmp)
            raise AssertionError("a broken composed env passed the loader")
        except SetupError as exc:
            checks.append("a_broken_composed_env_is_refused_by_the_loader")
            assert exc.code == "invalid_configuration"

        # ── 7. status payload ───────────────────────────────────────────────
        status = status_payload(
            SetupState.load_or_create(state_dir),
            version="1.2.0",
            listen_host="127.0.0.1",
            listen_port=8787,
            lan_address=None,
            probes={"cloudflared": False, "nginx": True},
        )
        checks.append("the_status_payload_is_setup_and_carries_no_secret")
        blob = json.dumps(status)
        assert status["setup_mode"] is True and status["initialized"] is False
        assert strong not in blob and "setup_token" not in blob
        assert status["privacy_no_ip_log"] is True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return checks


def _write_probe(directory: Path, text: str) -> Path:
    path = Path(directory) / "probe.env"
    path.write_text(text, encoding="utf-8")
    return path


if __name__ == "__main__":  # pragma: no cover — manual drill
    results = self_test()
    sys.stdout.write("setup_mode self-test: %d checks\n" % len(results))
