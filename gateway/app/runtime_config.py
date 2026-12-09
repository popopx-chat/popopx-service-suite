# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Encrypted runtime configuration for connectors, alerts and the node pool.

The six server-only settings stay in the deployment's ``0600`` env file and are
never accepted here. Everything this module stores is write-only: the admin API
returns ``configured``/``source``/counts and masked node-key fingerprints, never
a secret, a webhook URL or a server URI. Reads for request handling go through
:class:`RuntimeConfigService`, which keeps the decrypted values in process
memory only and recomputes them after every update.

Envelope: ``rc1:<key id>:<b64url(nonce || ciphertext || tag)>`` with
AES-256-GCM. It shares ``POPOPX_VAULT_KEY`` with the ChaCha20-Poly1305 vault but
uses independent HKDF salt/info and AAD, so a row sealed for one domain cannot
be moved into the other. An explicit empty ``NODE_SMP_SERVERS`` /
``NODE_XFTP_SERVERS`` means "the gateway does not manage this protocol"; an
invalid explicit value fails the boot instead of falling back to a lower layer.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .database import now_ms
from .node_pool import (
    NodePool,
    NodePoolError,
    PoolResolution,
    parse_pool,
    redact_node_uris,
    resolve_pool,
)
from .node_pool_preset import PresetResult, load_preset
from .vault import VaultError, key_id_of, parse_vault_key

RC_PREFIX = "rc1:"
_KEY_BYTES = 32
_KEY_ID_CHARS = 16
_NONCE_BYTES = 12
_HKDF_SALT = b"popopx.runtime-config.hkdf.v1"
_HKDF_INFO = b"popopx.runtime-config.aes-256-gcm.v1"
_AAD_PREFIX = b"popopx.runtime-config.v1"
_APPLY_TIMEOUT = 10.0

SERVER_ONLY_KEYS = (
    "POPOPX_VAULT_KEY",
    "POPOPX_ADMIN_TOKEN",
    "POPOPX_DB_PATH",
    "POPOPX_PUBLIC_BASE_URL",
    "POPOPX_ALLOWED_HOSTS",
    "POPOPX_TRUSTED_PROXIES",
)


class RuntimeConfigError(RuntimeError):
    """A runtime-config update was refused.  The message names fields, not values."""

    status_code = 400


class RuntimeConfigUnavailable(RuntimeConfigError):
    """The vault key or the cryptography wheel is missing; writes are refused."""

    status_code = 503


def _b64_url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _aad(scope: str, name: str) -> bytes:
    scope_b = scope.encode("utf-8")
    name_b = name.encode("utf-8")
    return _AAD_PREFIX + b"|" + str(len(scope_b)).encode("ascii") + b":" + scope_b + b"|" + str(len(name_b)).encode("ascii") + b":" + name_b


class RuntimeConfigCipher:
    """AES-256-GCM over the same operator key as the vault, in its own domain."""

    def __init__(self, master: Any = "", old_keys: Sequence[Any] = ()) -> None:
        self._raw = str(master or "").strip()
        self._master = parse_vault_key(self._raw) if self._raw else None
        self._ring: List[Tuple[str, bytes]] = []
        if self._master is not None:
            self._ring.append((key_id_of(self._master), self._master))
        for item in old_keys or ():
            text = str(item or "").strip()
            if not text:
                continue
            raw = parse_vault_key(text)
            kid = key_id_of(raw)
            if all(kid != known for known, _ in self._ring):
                self._ring.append((kid, raw))
        self._keys: Dict[str, bytes] = {}
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self._master is not None

    @property
    def available(self) -> bool:
        """``enabled`` plus a wheel that can actually do AES-GCM."""
        if not self.enabled:
            return False
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        except ImportError:
            return False
        return True

    @property
    def key_id(self) -> str:
        if self._master is None:
            raise RuntimeConfigError("the runtime-config vault is disabled")
        return self._ring[0][0]

    @property
    def old_key_ids(self) -> Tuple[str, ...]:
        return tuple(kid for kid, _ in self._ring[1:])

    def _key_for(self, kid: str) -> bytes:
        raw = next((candidate for known, candidate in self._ring if known == kid), None)
        if raw is None:
            raise RuntimeConfigError("runtime config key id %s is not configured" % kid)
        cached = self._keys.get(kid)
        if cached is not None:
            return cached
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        except ImportError as exc:
            raise RuntimeConfigUnavailable(
                "POPOPX_VAULT_KEY is configured but the 'cryptography' wheel is not installed"
            ) from exc
        with self._lock:
            if kid not in self._keys:
                self._keys[kid] = HKDF(
                    algorithm=hashes.SHA256(), length=_KEY_BYTES, salt=_HKDF_SALT, info=_HKDF_INFO
                ).derive(raw)
        return self._keys[kid]

    def seal(self, plaintext: str, *, scope: str, name: str) -> str:
        text = str(plaintext or "")
        if not text:
            raise RuntimeConfigError("an empty value is a clear, not a sealed value")
        if not self.enabled:
            raise RuntimeConfigUnavailable(
                "POPOPX_VAULT_KEY is not configured; refusing to store secret runtime configuration in plaintext"
            )
        if text.startswith(RC_PREFIX):
            raise RuntimeConfigError("the value is already a runtime-config envelope")
        key = self._key_for(self.key_id)
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:  # pragma: no cover - deployment state
            raise RuntimeConfigUnavailable(
                "POPOPX_VAULT_KEY is configured but the 'cryptography' wheel is not installed"
            ) from exc
        nonce = os.urandom(_NONCE_BYTES)
        sealed = AESGCM(key).encrypt(nonce, text.encode("utf-8"), _aad(scope, name))
        return RC_PREFIX + self.key_id + ":" + _b64_url(nonce + sealed)

    def open(self, stored: str, *, scope: str, name: str) -> str:
        text = str(stored or "")
        if not text.startswith(RC_PREFIX):
            raise RuntimeConfigError("the runtime config row is not an rc1 envelope")
        kid, separator, payload = text[len(RC_PREFIX) :].partition(":")
        if not separator or not kid:
            raise RuntimeConfigError("the runtime config envelope is missing its key id")
        key = self._key_for(kid)
        try:
            blob = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        except (binascii.Error, ValueError) as exc:
            raise RuntimeConfigError("the runtime config envelope is not valid base64") from exc
        if len(blob) <= _NONCE_BYTES:
            raise RuntimeConfigError("the runtime config envelope is too short")
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:  # pragma: no cover - deployment state
            raise RuntimeConfigUnavailable(
                "POPOPX_VAULT_KEY is configured but the 'cryptography' wheel is not installed"
            ) from exc
        try:
            plain = AESGCM(key).decrypt(blob[:_NONCE_BYTES], blob[_NONCE_BYTES:], _aad(scope, name))
        except InvalidTag as exc:
            raise RuntimeConfigError(
                "runtime config %s.%s does not decrypt: wrong key, a ciphertext moved between rows, "
                "or the owning key was removed from the ring" % (scope, name)
            ) from exc
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeConfigError("runtime config %s.%s did not decrypt to text" % (scope, name)) from exc


# ───────────────────────────── field registry ───────────────────────────────


@dataclass(frozen=True)
class FieldSpec:
    scope: str
    name: str
    kind: str
    min_bytes: int = 0
    max_chars: int = 4096


FIELDS: Tuple[FieldSpec, ...] = (
    FieldSpec("connectors", "PAYMENT_WEBHOOK_SECRET", "secret", min_bytes=16, max_chars=512),
    FieldSpec("connectors", "COMMERCE_WEBHOOK_SECRET", "secret", min_bytes=16, max_chars=512),
    FieldSpec("connectors", "BOOKING_WEBHOOK_URL", "url", max_chars=2048),
    FieldSpec("connectors", "BOOKING_WEBHOOK_SECRET", "secret", min_bytes=16, max_chars=512),
    FieldSpec("connectors", "CONNECTOR_ALLOWED_DOMAINS", "host_list", max_chars=4096),
    FieldSpec("alerts", "ALERT_WEBHOOK_TOKEN", "secret", min_bytes=8, max_chars=512),
    FieldSpec("alerts", "ALERT_WEBHOOK_SECRET", "secret", min_bytes=16, max_chars=512),
    FieldSpec("alerts", "ALERT_MIN_SEVERITY", "severity", max_chars=16),
    FieldSpec("alerts", "ALERT_RESOLVE_KEYWORDS", "keyword_list", max_chars=1024),
    FieldSpec("node_pool", "NODE_SMP_SERVERS", "node_pool", max_chars=32768),
    FieldSpec("node_pool", "NODE_XFTP_SERVERS", "node_pool", max_chars=32768),
)
FIELD_BY_NAME: Dict[str, FieldSpec] = {spec.name: spec for spec in FIELDS}
SCOPES: Tuple[str, ...] = ("connectors", "alerts", "node_pool")

_HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_SEVERITIES = ("debug", "info", "warning", "critical")


def _check_text(name: str, text: str, spec: FieldSpec) -> str:
    if len(text.encode("utf-8")) > spec.max_chars:
        raise RuntimeConfigError("%s is longer than %d bytes" % (name, spec.max_chars))
    if any(character in "\r\n\t\x00" for character in text):
        raise RuntimeConfigError("%s contains a control character; paste the value without a newline" % name)
    return text


def _normalise_url(name: str, text: str) -> Tuple[str, Dict[str, Any]]:
    if " " in text:
        raise RuntimeConfigError("%s contains a space" % name)
    try:
        parsed = urllib.parse.urlsplit(text)
        port = parsed.port
    except ValueError:
        raise RuntimeConfigError("%s has an invalid port" % name) from None
    if parsed.scheme.lower() != "https":
        raise RuntimeConfigError("%s must be an https URL" % name)
    if not parsed.hostname:
        raise RuntimeConfigError("%s has no host" % name)
    if parsed.username is not None or parsed.password is not None:
        raise RuntimeConfigError("%s must not embed credentials" % name)
    if parsed.fragment:
        raise RuntimeConfigError("%s must not contain a fragment" % name)
    if port is not None and not (1 <= port <= 65535):
        raise RuntimeConfigError("%s has an invalid port" % name)
    return text, {"value_bytes": len(text.encode("utf-8"))}


def _normalise_host_list(name: str, text: str) -> Tuple[str, Dict[str, Any]]:
    hosts: List[str] = []
    for part in re.split(r"[,\s]+", text):
        host = part.strip().lower()
        if not host:
            continue
        if len(host) > 253 or not _HOSTNAME_RE.match(host):
            raise RuntimeConfigError(
                "%s entry %r is not a bare hostname (no scheme, port, path or wildcard)" % (name, host[:60])
            )
        if host not in hosts:
            hosts.append(host)
    if len(hosts) > 32:
        raise RuntimeConfigError("%s allows at most 32 hostnames" % name)
    if not hosts:
        raise RuntimeConfigError("%s must contain at least one hostname" % name)
    return ",".join(hosts), {"count": len(hosts)}


def _normalise_keywords(name: str, text: str) -> Tuple[str, Dict[str, Any]]:
    keywords: List[str] = []
    for part in text.split(","):
        keyword = part.strip().lower()
        if not keyword:
            continue
        if len(keyword) > 32:
            raise RuntimeConfigError("%s keyword %r is longer than 32 characters" % (name, keyword[:40]))
        if any(character in "\r\n\t\x00" for character in keyword):
            raise RuntimeConfigError("%s keyword contains a control character" % name)
        if keyword not in keywords:
            keywords.append(keyword)
    if len(keywords) > 16:
        raise RuntimeConfigError("%s allows at most 16 keywords" % name)
    return ",".join(keywords), {"count": len(keywords)}


def normalise_value(name: str, value: str) -> Tuple[str, Dict[str, Any]]:
    """Validate one field and return ``(normalised text, value-free metadata)``."""
    spec = FIELD_BY_NAME.get(name)
    if spec is None:
        raise RuntimeConfigError("unknown runtime config field %r" % name)
    text = _check_text(name, str(value or "").strip(), spec)
    if spec.kind == "secret":
        if len(text.encode("utf-8")) < spec.min_bytes:
            raise RuntimeConfigError("%s must be at least %d bytes" % (name, spec.min_bytes))
        return text, {"value_bytes": len(text.encode("utf-8"))}
    if spec.kind == "url":
        return _normalise_url(name, text)
    if spec.kind == "host_list":
        return _normalise_host_list(name, text)
    if spec.kind == "severity":
        lowered = text.lower()
        if lowered not in _SEVERITIES:
            raise RuntimeConfigError("%s must be one of %s" % (name, "|".join(_SEVERITIES)))
        return lowered, {"value_bytes": len(lowered)}
    if spec.kind == "keyword_list":
        return _normalise_keywords(name, text)
    if spec.kind == "node_pool":
        protocol = "smp" if name == "NODE_SMP_SERVERS" else "xftp"
        try:
            pool = parse_pool(text, protocol)
        except NodePoolError as exc:
            raise RuntimeConfigError("%s: %s" % (name, str(exc))) from None
        if pool.placeholder:
            raise RuntimeConfigError(
                "%s contains an example.invalid placeholder; store a real %s relay list" % (name, protocol)
            )
        return pool.raw, {
            "protocol": protocol,
            "node_count": len(pool.servers),
            "host_count": pool.host_count,
            "fingerprints": list(pool.masked_fingerprints()),
        }
    raise RuntimeConfigError("unknown runtime config field kind for %s" % name)


# ───────────────────────────────── store ────────────────────────────────────


class RuntimeConfigStore:
    """The two v6 tables.  A value leaves this class only as a sealed envelope."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def all_rows(self) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT scope, name, sealed, meta_json, updated_at_ms, updated_by"
            " FROM runtime_config ORDER BY scope, name"
        )
        return [
            {
                "scope": str(row["scope"]),
                "name": str(row["name"]),
                "sealed": str(row["sealed"]),
                "meta": _json_object(row["meta_json"]),
                "updated_at_ms": int(row["updated_at_ms"]),
                "updated_by": str(row["updated_by"]),
            }
            for row in rows
        ]

    def put_many(self, entries: Sequence[Mapping[str, Any]], actor: str) -> None:
        ts = now_ms()
        actor_text = str(actor or "root")[:120]
        with self.db.transaction() as conn:
            for entry in entries:
                scope = str(entry["scope"])
                name = str(entry["name"])
                meta = dict(entry.get("meta") or {})
                action = "clear" if entry.get("clear") else "set"
                if action == "clear":
                    conn.execute("DELETE FROM runtime_config WHERE scope = ? AND name = ?", (scope, name))
                else:
                    conn.execute(
                        "INSERT INTO runtime_config (scope, name, sealed, meta_json, updated_at_ms, updated_by)"
                        " VALUES (?,?,?,?,?,?)"
                        " ON CONFLICT(scope, name) DO UPDATE SET"
                        " sealed = excluded.sealed, meta_json = excluded.meta_json,"
                        " updated_at_ms = excluded.updated_at_ms, updated_by = excluded.updated_by",
                        (scope, name, str(entry["sealed"]), json.dumps(meta, ensure_ascii=False, separators=(",", ":")), ts, actor_text),
                    )
                conn.execute(
                    "INSERT INTO runtime_config_audit (ts_ms, actor, action, scope, name, detail_json)"
                    " VALUES (?,?,?,?,?,?)",
                    (ts, actor_text, action, scope, name, json.dumps(meta, ensure_ascii=False, separators=(",", ":"))),
                )

    def audit(self, actor: str, action: str, scope: str, name: str, detail: Mapping[str, Any]) -> None:
        self.db.execute(
            "INSERT INTO runtime_config_audit (ts_ms, actor, action, scope, name, detail_json)"
            " VALUES (?,?,?,?,?,?)",
            (now_ms(), str(actor or "root")[:120], str(action)[:40], str(scope)[:40], str(name)[:80],
             json.dumps(dict(detail), ensure_ascii=False, separators=(",", ":"))),
        )

    def recent_audit(self, limit: int = 20) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT ts_ms, actor, action, scope, name, detail_json"
            " FROM runtime_config_audit ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 100)),),
        )
        return [
            {
                "ts_ms": int(row["ts_ms"]),
                "actor": str(row["actor"]),
                "action": str(row["action"]),
                "scope": str(row["scope"]),
                "name": str(row["name"]),
                "detail": _json_object(row["detail_json"]),
            }
            for row in rows
        ]


def _json_object(raw: Any) -> Dict[str, Any]:
    try:
        value = json.loads(str(raw or "{}"))
    except (TypeError, ValueError):
        return {}
    return dict(value) if isinstance(value, dict) else {}


# ───────────────────────────── effective view ───────────────────────────────


@dataclass(frozen=True)
class AlertSettings:
    webhook_token: str = field(repr=False)
    webhook_secret: str = field(repr=False)
    min_severity: str
    resolve_keywords: Tuple[str, ...]
    sources: Mapping[str, str] = field(default_factory=dict, repr=False)
    error: str = ""


@dataclass(frozen=True)
class ConnectorSettings:
    payment_webhook_secret: str = field(repr=False)
    commerce_webhook_secret: str = field(repr=False)
    booking_webhook_url: str = field(repr=False)
    booking_webhook_secret: str = field(repr=False)
    allowed_domains: Tuple[str, ...]
    sources: Mapping[str, str] = field(default_factory=dict, repr=False)
    error: str = ""


@dataclass(frozen=True)
class _Effective:
    name: str
    value: str = field(repr=False)
    source: str = "default"
    configured: bool = False
    stored: bool = False
    error: str = ""
    meta: Mapping[str, Any] = field(default_factory=dict, repr=False)


_ATTRS = {
    "PAYMENT_WEBHOOK_SECRET": "payment_webhook_secret",
    "COMMERCE_WEBHOOK_SECRET": "commerce_webhook_secret",
    "BOOKING_WEBHOOK_URL": "booking_webhook_url",
    "BOOKING_WEBHOOK_SECRET": "booking_webhook_secret",
    "CONNECTOR_ALLOWED_DOMAINS": "connector_allowed_domains",
    "ALERT_WEBHOOK_TOKEN": "alert_webhook_token",
    "ALERT_WEBHOOK_SECRET": "alert_webhook_secret",
    "ALERT_MIN_SEVERITY": "alert_min_severity",
    "ALERT_RESOLVE_KEYWORDS": "alert_resolve_keywords",
    "NODE_SMP_SERVERS": "node_smp_servers",
    "NODE_XFTP_SERVERS": "node_xftp_servers",
}


def _config_text(config: Any, name: str) -> str:
    value = getattr(config, _ATTRS[name], "")
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value)
    return str(value or "")


def _config_default(config: Any, name: str) -> str:
    if name == "ALERT_MIN_SEVERITY":
        return str(getattr(config, "alert_min_severity", "warning") or "warning")
    if name == "ALERT_RESOLVE_KEYWORDS":
        return ",".join(str(item) for item in getattr(config, "alert_resolve_keywords", ()) or ())
    if name == "CONNECTOR_ALLOWED_DOMAINS":
        return ",".join(str(item) for item in getattr(config, "connector_allowed_domains", ()) or ())
    return ""


# ───────────────────────────── service ──────────────────────────────────────


class RuntimeConfigService:
    """One process's view of the encrypted settings, plus the node apply state."""

    def __init__(
        self,
        db: Any,
        config: Any,
        *,
        cipher: Optional[RuntimeConfigCipher] = None,
        bridge: Any = None,
        preset: Optional[PresetResult] = None,
    ) -> None:
        self.db = db
        self.config = config
        self.cipher = cipher or RuntimeConfigCipher(
            getattr(config, "vault_key", ""), getattr(config, "vault_keys_old", ()) or ()
        )
        self.bridge = bridge
        self.store = RuntimeConfigStore(db)
        self.preset = preset if preset is not None else load_preset()
        self._lock = threading.RLock()
        self._fields: Dict[str, _Effective] = {}
        self._node_resolutions: Dict[str, PoolResolution] = {}
        self._node_apply: Dict[str, Dict[str, Any]] = {}
        self._alert_settings = AlertSettings("", "", "warning", ())
        self._connector_settings = ConnectorSettings("", "", "", "", ())
        self._vault_error = ""
        self._rows: Dict[str, Dict[str, Any]] = {}
        self.refresh()

    # ── loading ─────────────────────────────────────────────────────────────

    def refresh(self) -> None:
        with self._lock:
            values: Dict[str, Optional[str]] = {}
            present: Dict[str, bool] = {}
            meta: Dict[str, Dict[str, Any]] = {}
            rows: Dict[str, Dict[str, Any]] = {}
            self._vault_error = ""
            try:
                for row in self.store.all_rows():
                    name = row["name"]
                    if name not in FIELD_BY_NAME:
                        continue
                    rows[name] = row
                    present[name] = True
                    meta[name] = row["meta"]
                    if not self.cipher.enabled:
                        values[name] = None
                        self._vault_error = "the vault key is not configured"
                        continue
                    try:
                        values[name] = self.cipher.open(row["sealed"], scope=row["scope"], name=name)
                    except RuntimeConfigUnavailable as exc:
                        values[name] = None
                        self._vault_error = str(exc)
                    except (RuntimeConfigError, VaultError) as exc:
                        values[name] = None
                        self._vault_error = str(exc)
            except Exception as exc:  # noqa: BLE001 - a corrupt table must not take the gateway down
                self._vault_error = "runtime config could not be read: %s" % type(exc).__name__
            self._rows = rows
            self._values = values
            self._present = present
            self._stored_meta = meta
            self._recompute()

    def _env_name(self, name: str) -> str:
        return name if name.startswith("NODE_") else "POPOPX_" + name

    def _env_explicit(self, name: str) -> bool:
        # A hand-built Config (self-tests, embedded callers) predates
        # `explicit_keys`; there, a non-empty value is the only signal available.
        if not hasattr(self.config, "explicit_keys"):
            return bool(_config_text(self.config, name).strip())
        explicit = getattr(self.config, "explicit_keys", frozenset()) or frozenset()
        return self._env_name(name) in explicit

    def _effective(self, name: str) -> _Effective:
        spec = FIELD_BY_NAME[name]
        env_text = _config_text(self.config, name)
        stored = name in self._present
        if self._env_explicit(name) and env_text.strip():
            raw = env_text
            source = "env"
        elif stored:
            raw = self._values.get(name)
            source = "vault"
            if raw is None:
                return _Effective(name, "", source, False, stored, self._vault_error or "the row could not be decrypted")
        else:
            raw = _config_default(self.config, name)
            source = "default"
        if str(raw or "").strip() == "":
            return _Effective(name, "", source, False, stored)
        try:
            text, meta = normalise_value(name, str(raw))
        except RuntimeConfigError as exc:
            return _Effective(name, "", source, False, stored, str(exc))
        return _Effective(name, text, source, True, stored, "", meta)

    def _recompute(self) -> None:
        fields: Dict[str, _Effective] = {}
        for spec in FIELDS:
            if spec.kind != "node_pool":
                fields[spec.name] = self._effective(spec.name)
        self._fields = fields

        alert_error = ""
        for name in ("ALERT_WEBHOOK_TOKEN", "ALERT_WEBHOOK_SECRET", "ALERT_MIN_SEVERITY", "ALERT_RESOLVE_KEYWORDS"):
            alert_error = alert_error or fields[name].error
        keywords = tuple(part for part in fields["ALERT_RESOLVE_KEYWORDS"].value.split(",") if part)
        self._alert_settings = AlertSettings(
            webhook_token=fields["ALERT_WEBHOOK_TOKEN"].value,
            webhook_secret=fields["ALERT_WEBHOOK_SECRET"].value,
            min_severity=fields["ALERT_MIN_SEVERITY"].value or "warning",
            resolve_keywords=keywords,
            sources={name: fields[name].source for name in fields if name.startswith("ALERT_")},
            error=alert_error,
        )

        connector_error = ""
        for name in ("PAYMENT_WEBHOOK_SECRET", "COMMERCE_WEBHOOK_SECRET", "BOOKING_WEBHOOK_URL",
                     "BOOKING_WEBHOOK_SECRET", "CONNECTOR_ALLOWED_DOMAINS"):
            connector_error = connector_error or fields[name].error
        booking_url = fields["BOOKING_WEBHOOK_URL"].value
        booking_secret = fields["BOOKING_WEBHOOK_SECRET"].value
        if bool(booking_url) != bool(booking_secret) and not connector_error:
            connector_error = (
                "BOOKING_WEBHOOK_URL and BOOKING_WEBHOOK_SECRET must be set together or both empty"
            )
        domains = tuple(part for part in fields["CONNECTOR_ALLOWED_DOMAINS"].value.split(",") if part)
        self._connector_settings = ConnectorSettings(
            payment_webhook_secret=fields["PAYMENT_WEBHOOK_SECRET"].value,
            commerce_webhook_secret=fields["COMMERCE_WEBHOOK_SECRET"].value,
            booking_webhook_url=booking_url,
            booking_webhook_secret=booking_secret,
            allowed_domains=domains,
            sources={name: fields[name].source for name in fields if name in (
                "PAYMENT_WEBHOOK_SECRET", "COMMERCE_WEBHOOK_SECRET", "BOOKING_WEBHOOK_URL",
                "BOOKING_WEBHOOK_SECRET", "CONNECTOR_ALLOWED_DOMAINS")},
            error=connector_error,
        )

        preset_error = self.preset.error if self.preset is not None else ""
        for protocol, name in (("smp", "NODE_SMP_SERVERS"), ("xftp", "NODE_XFTP_SERVERS")):
            stored = name in self._present
            resolution = resolve_pool(
                protocol,
                env_value=_config_text(self.config, name),
                env_explicit=self._env_explicit(name),
                vault_value=self._values.get(name),
                vault_stored=stored,
                preset_value=(self.preset.smp if protocol == "smp" else self.preset.xftp) if self.preset else None,
                preset_error=preset_error,
            )
            self._node_resolutions[protocol] = resolution

    # ── getters used by adapters and plugins (never by HTTP responses) ───────

    def alert_settings(self) -> AlertSettings:
        return self._alert_settings

    def connector_settings(self) -> ConnectorSettings:
        return self._connector_settings

    def payment_webhook_secret(self) -> str:
        return self._connector_settings.payment_webhook_secret

    def commerce_webhook_secret(self) -> str:
        return self._connector_settings.commerce_webhook_secret

    def connector_allowed_domains(self) -> Tuple[str, ...]:
        return self._connector_settings.allowed_domains

    def node_pool(self, protocol: str) -> PoolResolution:
        if protocol not in ("smp", "xftp"):
            raise RuntimeConfigError("protocol must be 'smp' or 'xftp'")
        return self._node_resolutions[protocol]

    @property
    def vault_error(self) -> str:
        return self._vault_error

    # ── write path ──────────────────────────────────────────────────────────

    def _project(self, name: str, changes: Mapping[str, Optional[Tuple[str, Dict[str, Any]]]]) -> str:
        if name in changes:
            change = changes[name]
            return "" if change is None else change[0]
        return self._fields[name].value if name in self._fields else self._effective(name).value

    def _validate_booking_pair(self, changes: Mapping[str, Optional[Tuple[str, Dict[str, Any]]]]) -> None:
        url = self._project("BOOKING_WEBHOOK_URL", changes)
        secret = self._project("BOOKING_WEBHOOK_SECRET", changes)
        if bool(url) != bool(secret):
            raise RuntimeConfigError(
                "BOOKING_WEBHOOK_URL and BOOKING_WEBHOOK_SECRET must be updated together: "
                "a URL without its secret cannot verify the merchant, and a secret without its URL "
                "leaves the demo adapter answering"
            )

    async def update(self, payload: Mapping[str, Any], actor: str = "root") -> Dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise RuntimeConfigError("the request body must be a JSON object")
        raw_values = payload.get("values")
        if raw_values is None:
            raw_values = {key: value for key, value in payload.items() if str(key).upper() in FIELD_BY_NAME}
        if not isinstance(raw_values, Mapping) or not raw_values:
            raise RuntimeConfigError("pass a non-empty values object")

        changes: Dict[str, Optional[Tuple[str, Dict[str, Any]]]] = {}
        for key, value in raw_values.items():
            name = str(key).upper()
            if name in SERVER_ONLY_KEYS or name.startswith("POPOPX_"):
                raise RuntimeConfigError("%s is server-only and is never accepted by the console" % name)
            if name not in FIELD_BY_NAME:
                raise RuntimeConfigError("unknown runtime config field %r" % name)
            if value is None:
                changes[name] = None
                continue
            if not isinstance(value, (str, int, float)):
                raise RuntimeConfigError("%s must be a string" % name)
            text = str(value).strip()
            if text == "":
                changes[name] = None
                continue
            try:
                changes[name] = normalise_value(name, text)
            except RuntimeConfigError as exc:
                raise RuntimeConfigError(str(exc)) from None

        self._validate_booking_pair(changes)
        if any(change is not None for change in changes.values()) and not self.cipher.enabled:
            raise RuntimeConfigUnavailable(
                "POPOPX_VAULT_KEY is not configured; refusing to store secret runtime configuration in plaintext"
            )
        if any(change is not None for change in changes.values()) and not self.cipher.available:
            raise RuntimeConfigUnavailable(
                "POPOPX_VAULT_KEY is configured but the 'cryptography' wheel is not installed"
            )

        entries: List[Dict[str, Any]] = []
        for name, change in changes.items():
            spec = FIELD_BY_NAME[name]
            if change is None:
                entries.append({"scope": spec.scope, "name": name, "clear": True, "meta": {"cleared": True}})
            else:
                text, meta = change
                entries.append(
                    {
                        "scope": spec.scope,
                        "name": name,
                        "sealed": self.cipher.seal(text, scope=spec.scope, name=name),
                        "meta": meta,
                    }
                )
        self.store.put_many(entries, actor)
        self.refresh()
        node_changed = [name for name in changes if name in ("NODE_SMP_SERVERS", "NODE_XFTP_SERVERS")]
        if node_changed:
            protocols = ["smp" if name == "NODE_SMP_SERVERS" else "xftp" for name in node_changed]
            await self.apply_node_pools(actor=actor, protocols=protocols)
        return self.status()

    # ── public, value-free status ───────────────────────────────────────────

    def status(self) -> Dict[str, Any]:
        entries: List[Dict[str, Any]] = []
        for spec in FIELDS:
            if spec.kind == "node_pool":
                protocol = "smp" if spec.name == "NODE_SMP_SERVERS" else "xftp"
                resolution = self._node_resolutions[protocol]
                entry: Dict[str, Any] = {
                    "name": spec.name,
                    "scope": spec.scope,
                    "source": resolution.source,
                    "configured": resolution.configured,
                    "usable": resolution.usable,
                    "placeholder": resolution.placeholder,
                    "explicit_empty": resolution.explicit_empty,
                    "stored": resolution.vault_stored,
                    "env_override": resolution.source == "env",
                    "node_count": len(resolution.pool.servers) if resolution.pool else 0,
                    "host_count": resolution.pool.host_count if resolution.pool else 0,
                    "fingerprints": list(resolution.masked_fingerprints()),
                    "apply": dict(self._node_apply.get(protocol, {"state": "unknown", "detail": ""})),
                }
                if resolution.error:
                    entry["error"] = redact_node_uris(resolution.error)
                entries.append(entry)
                continue
            effective = self._fields[spec.name]
            entry = {
                "name": spec.name,
                "scope": spec.scope,
                "source": effective.source,
                "configured": effective.configured,
                "stored": effective.stored,
                "env_override": effective.source == "env",
            }
            if effective.error:
                entry["error"] = effective.error
            if spec.kind in ("host_list", "keyword_list"):
                entry["count"] = int(effective.meta.get("count") or 0)
            entries.append(entry)

        return {
            "ok": True,
            "environment": str(getattr(self.config, "environment", "")),
            "vault": {
                "enabled": self.cipher.enabled,
                "available": self.cipher.available,
                "key_id": self.cipher.key_id if self.cipher.enabled else "",
                "error": self._vault_error,
            },
            "server_only_keys": list(SERVER_ONLY_KEYS),
            "write_enabled": bool(self.cipher.enabled and self.cipher.available),
            "fields": entries,
            "apply": self._apply_summary(),
            "recent": self.store.recent_audit(20),
        }

    # ── node hot switch ─────────────────────────────────────────────────────

    @staticmethod
    def _response_body(resp: Mapping[str, Any]) -> Mapping[str, Any]:
        body = resp.get("userServers") if isinstance(resp, Mapping) else None
        return body if isinstance(body, Mapping) else resp

    @staticmethod
    def _operator_present(body: Mapping[str, Any]) -> bool:
        if "operator" in body:
            return body.get("operator") is not None
        return False

    @staticmethod
    def _user_id(body: Mapping[str, Any]) -> Optional[int]:
        raw = body.get("userId")
        if raw is None and isinstance(body.get("user"), Mapping):
            raw = body["user"].get("userId")
        try:
            return int(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _entries(body: Mapping[str, Any], protocol: str) -> Optional[List[Dict[str, Any]]]:
        key = "smpServers" if protocol == "smp" else "xftpServers"
        raw = body.get(key)
        if raw is None:
            return None
        if not isinstance(raw, list):
            return None
        out: List[Dict[str, Any]] = []
        for item in raw:
            if isinstance(item, str):
                out.append({"server": item, "preset": False, "enabled": True, "deleted": False})
            elif isinstance(item, Mapping):
                server = item.get("server") or item.get("uri") or ""
                if not isinstance(server, str) or not server:
                    raise RuntimeConfigError("the node returned a server entry without a URI")
                out.append(
                    {
                        "server": server,
                        "preset": bool(item.get("preset")),
                        "enabled": bool(item.get("enabled", True)),
                        "deleted": bool(item.get("deleted")),
                    }
                )
            else:
                raise RuntimeConfigError("the node returned a server entry in an unknown shape")
        return out

    def _current_signatures(
        self, body: Mapping[str, Any], protocol: str
    ) -> Tuple[Optional[Tuple[Tuple[str, Tuple[str, ...], Optional[int], bool, str], ...]], bool]:
        entries = self._entries(body, protocol)
        if entries is None:
            raise RuntimeConfigError("the node did not return a %s server list" % protocol)
        user_entries = [entry for entry in entries if not entry["preset"] and not entry["deleted"]]
        if not user_entries:
            return (), True
        signatures = []
        for entry in user_entries:
            if not entry["enabled"]:
                continue
            try:
                pool = parse_pool(entry["server"], protocol)
            except NodePoolError:
                raise RuntimeConfigError(
                    "the node's current %s pool contains an entry the gateway cannot parse" % protocol
                ) from None
            if len(pool.servers) != 1:
                raise RuntimeConfigError(
                    "the node returned more than one %s server in a single entry" % protocol
                )
            signatures.append(pool.servers[0].signature())
        return tuple(sorted(signatures)), False

    @staticmethod
    def _unsupported(exc: Any) -> bool:
        text = str(exc)
        return "Failed reading" in text and "commandError" in text

    async def _probe_once(self, protocol: str) -> Mapping[str, Any]:
        getter = "/smp" if protocol == "smp" else "/xftp"
        response = await self.bridge.command(getter, timeout=_APPLY_TIMEOUT)
        if not isinstance(response, Mapping):
            raise RuntimeConfigError("the node returned a non-object response to %s" % getter)
        return response

    async def _apply_one(self, protocol: str, actor: str) -> Dict[str, Any]:
        resolution = self._node_resolutions[protocol]
        name = "NODE_SMP_SERVERS" if protocol == "smp" else "NODE_XFTP_SERVERS"
        previous = str(self._node_apply.get(protocol, {}).get("state") or "unknown")

        if resolution.explicit_empty:
            state, detail = "not_configured", "the environment explicitly disables gateway management of this protocol"
        elif resolution.error:
            state, detail = "failed", redact_node_uris(resolution.error)
        elif not resolution.usable:
            state, detail = "not_configured", "no usable pool (source=%s)" % resolution.source
        elif self.bridge is None or not bool(getattr(self.bridge, "connected", False)):
            state, detail = "pending", "the node link is not connected"
        else:
            getter = "/smp" if protocol == "smp" else "/xftp"
            setter = getter + " "
            try:
                body = self._response_body(await self._probe_once(protocol))
                if self._operator_present(body):
                    state, detail = "unsupported_operator_managed", "the node user is operator-managed; /%s is ignored" % protocol
                else:
                    node_user = self._user_id(body)
                    bridge_user = getattr(self.bridge, "user_id", None)
                    current, empty = self._current_signatures(body, protocol)
                    if node_user is not None and bridge_user is not None and int(node_user) != int(bridge_user):
                        state, detail = "unsupported_active_user_mismatch", "the node is acting as a different user"
                    elif empty:
                        state, detail = "unsupported_no_servers", "the node user has no existing %s servers to replace" % protocol
                    elif current == tuple(sorted(resolution.pool.signatures())):
                        state, detail = "applied", "read-back already matched"
                    else:
                        try:
                            await self.bridge.command(setter + resolution.pool.raw, timeout=_APPLY_TIMEOUT)
                        except Exception as exc:  # noqa: BLE001 - classified below
                            if isinstance(exc, asyncio.CancelledError):
                                raise
                            if self._unsupported(exc):
                                state, detail = "unsupported_protocol", "the node did not recognise /%s" % protocol
                            else:
                                state, detail = "failed", redact_node_uris(str(exc))[:400] or type(exc).__name__
                        else:
                            state, detail = "pending", "the node accepted the set; read-back still differs"
                            for _ in range(3):
                                await asyncio.sleep(0.2)
                                try:
                                    body = self._response_body(await self._probe_once(protocol))
                                    current, _empty = self._current_signatures(body, protocol)
                                except Exception:  # noqa: BLE001 - a read-back retry, not the set
                                    continue
                                if current == tuple(sorted(resolution.pool.signatures())):
                                    state, detail = "applied", "read-back matched after set"
                                    break
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - no URI may escape into the detail
                if self._unsupported(exc):
                    state, detail = "unsupported_protocol", "the node did not recognise /%s" % getter
                else:
                    state, detail = "failed", redact_node_uris(str(exc))[:400] or type(exc).__name__

        result = {
            "state": state,
            "detail": detail,
            "source": resolution.source,
            "node_count": len(resolution.pool.servers) if resolution.pool else 0,
            "at_ms": now_ms(),
        }
        if state != previous:
            try:
                self.store.audit(
                    actor, "apply", "node_pool", name,
                    {"protocol": protocol, "state": state, "source": resolution.source,
                     "node_count": result["node_count"]},
                )
            except Exception:  # noqa: BLE001 - an audit failure must not undo a good switch
                pass
        self._node_apply[protocol] = result
        return result

    async def apply_node_pools(self, *, actor: str = "runtime-config", protocols: Optional[Sequence[str]] = None) -> Dict[str, Any]:
        targets = list(protocols or ("smp", "xftp"))
        for protocol in targets:
            if protocol not in ("smp", "xftp"):
                raise RuntimeConfigError("protocol must be 'smp' or 'xftp'")
        for protocol in targets:
            await self._apply_one(protocol, actor)
        return self._apply_summary()

    def _apply_summary(self) -> Dict[str, Any]:
        smp = str(self._node_apply.get("smp", {}).get("state") or "unknown")
        xftp = str(self._node_apply.get("xftp", {}).get("state") or "unknown")
        active = [state for state in (smp, xftp) if state in ("applied", "pending", "failed", "partial",
                                                              "unsupported_protocol", "unsupported_operator_managed",
                                                              "unsupported_no_servers", "unsupported_active_user_mismatch")]
        failed = [state for state in active if state.startswith("unsupported") or state == "failed"]
        if not active:
            overall = "unknown"
        elif len(failed) == len(active):
            overall = failed[0]
        elif failed:
            overall = "partial"
        elif all(state == "applied" for state in active):
            overall = "applied"
        else:
            overall = "pending"
        return {"state": overall, "smp": smp, "xftp": xftp}


# ───────────────────────────────── self-test ────────────────────────────────


def _stub_config(**overrides: Any) -> Any:
    base = {
        "vault_key": "",
        "vault_keys_old": [],
        "explicit_keys": frozenset(),
        "environment": "test",
        "payment_webhook_secret": "",
        "commerce_webhook_secret": "",
        "booking_webhook_url": "",
        "booking_webhook_secret": "",
        "connector_allowed_domains": [],
        "alert_webhook_token": "",
        "alert_webhook_secret": "",
        "alert_min_severity": "warning",
        "alert_resolve_keywords": ["确认", "已处理", "ack", "resolve"],
        "node_smp_servers": "",
        "node_xftp_servers": "",
    }
    base.update(overrides)
    from types import SimpleNamespace

    return SimpleNamespace(**base)


def _fixture_key(seed: int = 0) -> str:
    raw = bytes((seed + index) % 256 for index in range(32))
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _user_servers_body(protocol: str, servers: Sequence[str], *, user_id: int = 1, operator: Any = None,
                       preset: bool = False, enabled: bool = True) -> Dict[str, Any]:
    key = "smpServers" if protocol == "smp" else "xftpServers"
    return {
        "type": "userServers",
        "userServers": {
            "userId": user_id,
            "operator": operator,
            key: [{"server": server, "preset": preset, "enabled": enabled, "deleted": False} for server in servers],
        },
    }


class _FakeBridge:
    def __init__(self, protocol: str, initial: Sequence[str], *, user_id: int = 1, body_user_id: Optional[int] = None,
                 operator: Any = None, unsupported: bool = False) -> None:
        from .agent_bridge import NodeCommandError

        self._error = NodeCommandError
        self.protocol = protocol
        self.connected = True
        self.user_id = user_id
        self.body_user_id = user_id if body_user_id is None else body_user_id
        self.operator = operator
        self.unsupported = unsupported
        self.servers = list(initial)
        self.sent: List[str] = []

    async def command(self, command: str, *, timeout: Optional[float] = None) -> Dict[str, Any]:
        getter = "/smp" if self.protocol == "smp" else "/xftp"
        if self.unsupported:
            raise self._error(
                {"type": "error", "errorType": {"type": "commandError", "message": "Failed reading: empty"}},
                command,
            )
        if command == getter:
            return _user_servers_body(self.protocol, self.servers, user_id=self.body_user_id, operator=self.operator)
        if command.startswith(getter + " "):
            self.sent.append(command)
            self.servers = [command[len(getter) + 1 :]]
            return {"type": "ok"}
        raise AssertionError("unexpected command %r" % command)


def self_test() -> List[str]:
    """Envelope, registry, store and hot-switch state machine, without a network."""
    import importlib.util
    import tempfile
    from pathlib import Path

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("runtime_config self_test failed: %s" % name)
        checks.append(name)

    cipher = RuntimeConfigCipher("")
    check("the_cipher_is_disabled_without_a_key", not cipher.enabled and not cipher.available)
    try:
        cipher.seal("x", scope="s", name="n")
        check("a_disabled_cipher_refuses_a_write", False)
    except RuntimeConfigError:
        check("a_disabled_cipher_refuses_a_write", True)

    master = bytes(range(32)).hex()
    capable = importlib.util.find_spec("cryptography") is not None
    if not capable:
        check("the_wheel_less_cipher_reports_unavailable", RuntimeConfigCipher(master).enabled and not RuntimeConfigCipher(master).available)
        with tempfile.TemporaryDirectory(prefix="popopx-rc-") as tmp:
            from .database import Database

            db = Database(Path(tmp) / "rc.db")
            try:
                service = RuntimeConfigService(db, _stub_config(vault_key=master))
                check("the_wheel_less_service_cannot_write", not service.status()["write_enabled"])
                try:
                    asyncio.run(service.update({"values": {"PAYMENT_WEBHOOK_SECRET": "p" * 32}}, "tester"))
                    check("the_wheel_less_update_is_refused", False)
                except RuntimeConfigUnavailable:
                    check("the_wheel_less_update_is_refused", True)
            finally:
                db.close_all()
        return checks

    cipher = RuntimeConfigCipher(master)
    check("the_cipher_is_enabled_with_a_key", cipher.enabled and cipher.available)
    check("the_key_id_is_sixteen_hex", len(cipher.key_id) == 16)
    envelope = cipher.seal("s3cret-value", scope="connectors", name="PAYMENT_WEBHOOK_SECRET")
    check("the_envelope_has_the_rc1_prefix", envelope.startswith(RC_PREFIX))
    check("the_envelope_hides_the_plaintext", "s3cret-value" not in envelope)
    check("the_envelope_round_trips", cipher.open(envelope, scope="connectors", name="PAYMENT_WEBHOOK_SECRET") == "s3cret-value")
    try:
        cipher.open(envelope, scope="connectors", name="COMMERCE_WEBHOOK_SECRET")
        check("the_aad_binds_the_name", False)
    except RuntimeConfigError:
        check("the_aad_binds_the_name", True)
    try:
        cipher.open(envelope, scope="alerts", name="PAYMENT_WEBHOOK_SECRET")
        check("the_aad_binds_the_scope", False)
    except RuntimeConfigError:
        check("the_aad_binds_the_scope", True)
    other = RuntimeConfigCipher(bytes(range(1, 33)).hex())
    try:
        other.open(envelope, scope="connectors", name="PAYMENT_WEBHOOK_SECRET")
        check("a_foreign_key_cannot_open_the_envelope", False)
    except RuntimeConfigError:
        check("a_foreign_key_cannot_open_the_envelope", True)

    old_master = bytes(range(32))
    new_master = bytes(range(1, 33))
    old_envelope = RuntimeConfigCipher(old_master.hex()).seal("old", scope="alerts", name="ALERT_WEBHOOK_TOKEN")
    rotated = RuntimeConfigCipher(new_master.hex(), old_keys=[old_master.hex()])
    check("an_old_key_stays_readable", rotated.open(old_envelope, scope="alerts", name="ALERT_WEBHOOK_TOKEN") == "old")
    new_envelope = rotated.seal("new", scope="alerts", name="ALERT_WEBHOOK_TOKEN")
    check("new_writes_use_the_active_key", new_envelope[len(RC_PREFIX) :].split(":", 1)[0] == rotated.key_id)
    check("the_old_and_new_key_ids_differ", rotated.key_id != key_id_of(old_master))

    for name, bad in (
        ("an_unknown_field_is_refused", lambda: normalise_value("NO_SUCH_FIELD", "x")),
        ("a_short_secret_is_refused", lambda: normalise_value("PAYMENT_WEBHOOK_SECRET", "short")),
        ("a_plain_http_booking_url_is_refused", lambda: normalise_value("BOOKING_WEBHOOK_URL", "http://merchant.example.com/hook")),
        ("a_wildcard_domain_is_refused", lambda: normalise_value("CONNECTOR_ALLOWED_DOMAINS", "*.example.com")),
        ("a_bad_severity_is_refused", lambda: normalise_value("ALERT_MIN_SEVERITY", "loud")),
        ("a_placeholder_pool_is_refused", lambda: normalise_value("NODE_SMP_SERVERS", "smp://%s@example.invalid" % _fixture_key())),
    ):
        try:
            bad()
            check(name, False)
        except RuntimeConfigError:
            check(name, True)
    normalised, meta = normalise_value("CONNECTOR_ALLOWED_DOMAINS", "Shop.Example.com, docs.example.com")
    check("a_domain_list_is_lowercased", normalised == "shop.example.com,docs.example.com" and meta["count"] == 2)
    normalised, meta = normalise_value("ALERT_RESOLVE_KEYWORDS", "Ack , 已处理 , ,ACK")
    check("keywords_are_split_deduped_and_lowercased", normalised == "ack,已处理" and meta["count"] == 2)
    pool_text = "smp://%s@relay1.example.com" % _fixture_key()
    normalised, meta = normalise_value("NODE_SMP_SERVERS", pool_text)
    check("a_real_node_pool_passes_validation", normalised == pool_text and meta["node_count"] == 1)
    check("node_pool_metadata_masks_fingerprints", meta["fingerprints"] and "smp://" not in meta["fingerprints"][0])

    with tempfile.TemporaryDirectory(prefix="popopx-rc-") as tmp:
        from .database import Database

        db = Database(Path(tmp) / "rc.db")
        try:
            config = _stub_config(vault_key=master)
            service = RuntimeConfigService(db, config)
            status = service.status()
            check("a_fresh_service_reports_no_vault_rows", status["vault"]["enabled"] and status["write_enabled"])
            check("the_status_lists_every_field", len(status["fields"]) == len(FIELDS))
            check("the_status_never_carries_a_value", "values" not in status)
            check("the_six_server_only_keys_are_declared", len(status["server_only_keys"]) == 6)

            async def scenario() -> None:
                await service.update({"values": {"PAYMENT_WEBHOOK_SECRET": "p" * 32}}, "tester")
                assert service.payment_webhook_secret() == "p" * 32
                status = service.status()
                field = next(item for item in status["fields"] if item["name"] == "PAYMENT_WEBHOOK_SECRET")
                assert field["source"] == "vault" and field["configured"] and field["stored"]
                assert "p" * 32 not in json.dumps(status, ensure_ascii=False)

                rows = db.query("SELECT sealed, meta_json FROM runtime_config WHERE name = 'PAYMENT_WEBHOOK_SECRET'")
                assert rows and str(rows[0]["sealed"]).startswith(RC_PREFIX)
                assert "p" * 32 not in str(rows[0]["sealed"]) and "p" * 32 not in str(rows[0]["meta_json"])
                audit = db.query("SELECT detail_json FROM runtime_config_audit WHERE name = 'PAYMENT_WEBHOOK_SECRET'")
                assert audit and "p" * 32 not in str(audit[0]["detail_json"])

                reloaded = RuntimeConfigService(db, config)
                assert reloaded.payment_webhook_secret() == "p" * 32

                await service.update({"values": {"PAYMENT_WEBHOOK_SECRET": ""}}, "tester")
                assert service.payment_webhook_secret() == ""
                assert not db.query("SELECT 1 FROM runtime_config WHERE name = 'PAYMENT_WEBHOOK_SECRET'")

                try:
                    await service.update({"values": {"BOOKING_WEBHOOK_URL": "https://merchant.example.com/hook"}}, "tester")
                    raise AssertionError("a booking URL without its secret was accepted")
                except RuntimeConfigError:
                    pass
                await service.update({"values": {
                    "BOOKING_WEBHOOK_URL": "https://merchant.example.com/hook",
                    "BOOKING_WEBHOOK_SECRET": "b" * 32,
                }}, "tester")
                assert service.connector_settings().booking_webhook_url.endswith("/hook")
                assert service.connector_settings().error == ""

                env_config = _stub_config(
                    vault_key=master,
                    explicit_keys=frozenset({"POPOPX_PAYMENT_WEBHOOK_SECRET"}),
                    payment_webhook_secret="e" * 32,
                )
                env_service = RuntimeConfigService(db, env_config)
                assert env_service.payment_webhook_secret() == "e" * 32
                env_status = env_service.status()
                env_field = next(item for item in env_status["fields"] if item["name"] == "PAYMENT_WEBHOOK_SECRET")
                assert env_field["source"] == "env" and env_field["env_override"]

                empty_config = _stub_config(
                    vault_key=master,
                    explicit_keys=frozenset({"POPOPX_PAYMENT_WEBHOOK_SECRET"}),
                    payment_webhook_secret="",
                )
                empty_service = RuntimeConfigService(db, empty_config)
                assert empty_service.payment_webhook_secret() == ""

            asyncio.run(scenario())

            # Node hot switch: applied, unsupported and operator-managed states.
            sample = "smp://%s@relay.example.com" % _fixture_key()
            bad = "smp://%s@old.example.com" % _fixture_key(64)
            node_config = _stub_config(
                vault_key=master, explicit_keys=frozenset({"NODE_SMP_SERVERS"}), node_smp_servers=sample
            )
            node_service = RuntimeConfigService(db, node_config)
            bridge = _FakeBridge("smp", [bad])
            node_service.bridge = bridge
            applied = asyncio.run(node_service.apply_node_pools(protocols=["smp"]))
            check("a_node_pool_switch_reaches_applied", applied["smp"] == "applied")
            check("the_set_command_carries_the_pool", bool(bridge.sent) and bridge.sent[0].startswith("/smp smp://"))
            check("the_apply_detail_has_no_uri", "smp://" not in json.dumps(node_service.status()["apply"]))

            unsupported_service = RuntimeConfigService(db, node_config)
            unsupported_service.bridge = _FakeBridge("smp", [bad], unsupported=True)
            unsupported = asyncio.run(unsupported_service.apply_node_pools(protocols=["smp"]))
            check("an_unsupported_getter_is_named", unsupported["smp"] == "unsupported_protocol")
            check("the_unsupported_detail_has_no_uri", "smp://" not in json.dumps(unsupported_service.status()["apply"]))

            operator_service = RuntimeConfigService(db, node_config)
            operator_service.bridge = _FakeBridge("smp", [bad], operator={"operatorId": 1})
            managed = asyncio.run(operator_service.apply_node_pools(protocols=["smp"]))
            check("an_operator_managed_user_is_named", managed["smp"] == "unsupported_operator_managed")

            empty_service = RuntimeConfigService(db, node_config)
            empty_service.bridge = _FakeBridge("smp", [])
            no_servers = asyncio.run(empty_service.apply_node_pools(protocols=["smp"]))
            check("a_user_with_no_servers_is_named", no_servers["smp"] == "unsupported_no_servers")

            mismatch_service = RuntimeConfigService(db, node_config)
            mismatch_service.bridge = _FakeBridge("smp", [bad], user_id=1, body_user_id=2)
            mismatch = asyncio.run(mismatch_service.apply_node_pools(protocols=["smp"]))
            check("an_active_user_mismatch_is_named", mismatch["smp"] == "unsupported_active_user_mismatch")

            preset_service = RuntimeConfigService(db, _stub_config(vault_key=master))
            preset_status = preset_service.status()
            preset_field = next(item for item in preset_status["fields"] if item["name"] == "NODE_SMP_SERVERS")
            check("the_public_preset_is_a_placeholder", preset_field["source"] == "preset" and preset_field["placeholder"])
            check("the_public_preset_is_not_applied", preset_field["apply"]["state"] == "unknown")
        finally:
            db.close_all()
    return checks
