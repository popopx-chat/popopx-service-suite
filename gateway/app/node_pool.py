# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Parse, validate and resolve the gateway service user's SMP/XFTP server pool.

The node's ``/smp`` and ``/xftp`` commands accept the same URI form the
installer writes into ``NODE_SMP_SERVERS``/``NODE_XFTP_SERVERS``:

    scheme://<key-hash>[:<basic-auth>]@<host>[,<host>...][:<port>]

Servers are separated by spaces; commas separate alternate hosts for one
server.  This module is the gateway's only parser: it never resolves DNS,
never connects, and never puts a server URI (or its basic-auth half) into an
error message.  A bad value fails the boot or the admin update instead of
silently becoming a smaller pool.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple

PROTOCOLS: Tuple[str, str] = ("smp", "xftp")
MAX_SERVERS = 16
MAX_HOSTS_PER_SERVER = 8
MAX_URI_CHARS = 4096
MAX_TOTAL_CHARS = 32768

_URI_PATTERN = re.compile(r"(?i)\b(?:smp|xftp|ntf)://\S+")
_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_\-+/=]+$")
_HOST_PATTERN = re.compile(r"^[a-z0-9-]+$")
_BRACKETED_HOST_PATTERN = re.compile(r"^\[[0-9A-Fa-f:.]+\]$")


class NodePoolError(ValueError):
    """A pool value was refused.  ``str()`` never contains the value itself."""

    def __init__(self, reason: str, index: Optional[int] = None) -> None:
        self.reason = reason
        self.index = index
        prefix = "server #%d: " % (index + 1) if index is not None else ""
        super().__init__(prefix + reason)


def redact_node_uris(value: str) -> str:
    """Replace every node URI with a fixed marker; safe for logs and HTTP details."""
    return _URI_PATTERN.sub("<redacted-node-uri>", value)


def _decode_key(text: str) -> bytes:
    if not text:
        raise NodePoolError("the key hash is empty")
    if len(text) > 128 or not _KEY_PATTERN.match(text):
        raise NodePoolError("the key hash is not base64url text")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise NodePoolError("the key hash is not valid base64url") from exc
    if len(raw) != 32:
        raise NodePoolError("the key hash must decode to 32 bytes")
    return raw


def fingerprint_of(raw_key: bytes) -> str:
    return hashlib.sha256(raw_key).hexdigest()


def mask_fingerprint(full: str) -> str:
    """``sha256:ab12…ef90`` — enough to compare two pool entries, not to use a key."""
    return "sha256:%s\u2026%s" % (full[:4], full[-4:])


def _validate_host(host: str) -> str:
    if not host:
        raise NodePoolError("a host is empty")
    if host.startswith("["):
        if not _BRACKETED_HOST_PATTERN.match(host) or ":" not in host:
            raise NodePoolError("a bracketed host is not an IPv6 literal")
        return host.lower()
    lowered = host.lower()
    if len(lowered) > 253:
        raise NodePoolError("a hostname is longer than 253 characters")
    labels = lowered.split(".")
    if any(not label for label in labels):
        raise NodePoolError("a hostname has an empty label")
    for label in labels:
        if len(label) > 63:
            raise NodePoolError("a hostname label is longer than 63 characters")
        if label[0] == "-" or label[-1] == "-":
            raise NodePoolError("a hostname label starts or ends with a hyphen")
        if not _HOST_PATTERN.match(label):
            raise NodePoolError("a hostname contains characters outside [a-z0-9-]")
    return lowered


def _parse_hosts_and_port(text: str) -> Tuple[Tuple[str, ...], Optional[int]]:
    if not text:
        raise NodePoolError("no host follows '@'")
    parts = text.split(",")
    if any(part == "" for part in parts):
        raise NodePoolError("a host list contains an empty element")
    if len(parts) > MAX_HOSTS_PER_SERVER:
        raise NodePoolError("more than %d alternate hosts on one server" % MAX_HOSTS_PER_SERVER)

    port: Optional[int] = None
    last = parts[-1]
    if last.startswith("["):
        closing = last.find("]")
        if closing < 0:
            raise NodePoolError("a bracketed IPv6 host has no closing ']'")
        host_last = last[: closing + 1]
        rest = last[closing + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:]:
                raise NodePoolError("text follows a bracketed host without a numeric port")
            port_text = rest[1:]
        else:
            port_text = ""
    elif last.count(":") > 1:
        raise NodePoolError("an IPv6 host must be bracketed")
    elif ":" in last:
        host_last, port_text = last.rsplit(":", 1)
    else:
        host_last, port_text = last, ""

    for part in parts[:-1]:
        _validate_host(part)
    hosts = tuple(_validate_host(part) for part in parts[:-1]) + (_validate_host(host_last),)

    if port_text:
        if not port_text.isdigit():
            raise NodePoolError("the port is not numeric")
        port = int(port_text)
        if port < 1 or port > 65535:
            raise NodePoolError("the port is outside 1-65535")
    return hosts, port


@dataclass(frozen=True)
class NodeServer:
    """One parsed server.  ``raw`` is excluded from repr on purpose."""

    scheme: str
    key: bytes = field(repr=False)
    hosts: Tuple[str, ...] = field(repr=False)
    port: Optional[int]
    auth_present: bool
    auth_sha256: str = field(repr=False)
    raw: str = field(repr=False)

    @property
    def fingerprint(self) -> str:
        return fingerprint_of(self.key)

    @property
    def masked_fingerprint(self) -> str:
        return mask_fingerprint(self.fingerprint)

    @property
    def is_placeholder(self) -> bool:
        return any(host.endswith(".invalid") for host in self.hosts)

    def signature(self) -> Tuple[str, Tuple[str, ...], Optional[int], bool, str]:
        """What the node must return after a set; no raw string comparison."""
        return (self.fingerprint, self.hosts, self.port, self.auth_present, self.auth_sha256)


@dataclass(frozen=True)
class NodePool:
    protocol: str
    servers: Tuple[NodeServer, ...]
    raw: str = field(repr=False)

    @property
    def placeholder(self) -> bool:
        return any(server.is_placeholder for server in self.servers)

    @property
    def host_count(self) -> int:
        return sum(len(server.hosts) for server in self.servers)

    def signatures(self) -> Tuple[Tuple[str, Tuple[str, ...], Optional[int], bool, str], ...]:
        return tuple(server.signature() for server in self.servers)

    def masked_fingerprints(self) -> Tuple[str, ...]:
        return tuple(server.masked_fingerprint for server in self.servers)


def parse_pool(raw: str, protocol: str) -> NodePool:
    """Parse a space-separated server list for ``smp`` or ``xftp``.

    Whitespace between servers is normalised to one space so the node's
    ``sepBy1 (char ' ')`` parser sees exactly the shape this module validated.
    """
    if protocol not in PROTOCOLS:
        raise NodePoolError("protocol must be 'smp' or 'xftp'")
    if not isinstance(raw, str):
        raise NodePoolError("the server list is not text")
    if len(raw) > MAX_TOTAL_CHARS:
        raise NodePoolError("the server list is longer than %d characters" % MAX_TOTAL_CHARS)
    tokens = raw.split()
    if not tokens:
        raise NodePoolError("the server list is empty")
    if len(tokens) > MAX_SERVERS:
        raise NodePoolError("more than %d servers" % MAX_SERVERS)

    servers: List[NodeServer] = []
    seen: set = set()
    for index, token in enumerate(tokens):
        if len(token) > MAX_URI_CHARS:
            raise NodePoolError("the URI is longer than %d characters" % MAX_URI_CHARS, index)
        prefix = protocol + "://"
        if not token.startswith(prefix):
            raise NodePoolError("the URI does not start with %s" % prefix, index)
        body = token[len(prefix) :]
        left, at, right = body.partition("@")
        if not at:
            raise NodePoolError("the URI has no '@' between key and host", index)
        key_text, colon, auth = left.partition(":")
        key = _decode_key(key_text)
        auth_present = bool(colon)
        if auth_present:
            if not auth:
                raise NodePoolError("the basic-auth half is empty", index)
            if any(character.isspace() for character in auth) or "/" in auth:
                raise NodePoolError("the basic-auth half contains whitespace or '/'", index)
            auth_sha256 = hashlib.sha256(auth.encode("utf-8")).hexdigest()
        else:
            auth_sha256 = ""
        hosts, port = _parse_hosts_and_port(right)
        if len(right) > MAX_URI_CHARS:
            raise NodePoolError("the URI is longer than %d characters" % MAX_URI_CHARS, index)
        server = NodeServer(
            scheme=protocol,
            key=key,
            hosts=hosts,
            port=port,
            auth_present=auth_present,
            auth_sha256=auth_sha256,
            raw=token,
        )
        signature = server.signature()
        if signature in seen:
            raise NodePoolError("the server is listed twice", index)
        seen.add(signature)
        servers.append(server)

    normalised = " ".join(server.raw for server in servers)
    return NodePool(protocol=protocol, servers=tuple(servers), raw=normalised)


@dataclass(frozen=True)
class PoolResolution:
    """Where a protocol's effective pool came from, and whether it is usable."""

    protocol: str
    source: str  # env | vault | preset | none
    configured: bool
    usable: bool
    placeholder: bool = False
    explicit_empty: bool = False
    vault_stored: bool = False
    pool: Optional[NodePool] = None
    error: str = ""

    def masked_fingerprints(self) -> Tuple[str, ...]:
        return self.pool.masked_fingerprints() if self.pool else ()

    def summary(self) -> dict:
        return {
            "protocol": self.protocol,
            "source": self.source,
            "configured": self.configured,
            "usable": self.usable,
            "placeholder": self.placeholder,
            "explicit_empty": self.explicit_empty,
            "node_count": len(self.pool.servers) if self.pool else 0,
            "host_count": self.pool.host_count if self.pool else 0,
            "fingerprints": list(self.masked_fingerprints()),
            "error": self.error,
        }


def resolve_pool(
    protocol: str,
    *,
    env_value: Optional[str],
    env_explicit: bool,
    vault_value: Optional[str],
    vault_stored: bool,
    preset_value: Optional[str],
    preset_error: str = "",
) -> PoolResolution:
    """Apply env > vault > preset > none for one protocol.

    An explicit empty environment value means the gateway must not manage this
    protocol at all.  An invalid explicit value, an unreadable vault row and an
    unparsable preset all fail closed: a lower layer is never consulted, because
    a typo in the top layer must not silently bring back an older pool.
    """

    if protocol not in PROTOCOLS:
        raise NodePoolError("protocol must be 'smp' or 'xftp'")

    if env_explicit:
        if env_value is None or env_value.strip() == "":
            return PoolResolution(
                protocol=protocol, source="env", configured=False, usable=False, explicit_empty=True
            )
        try:
            pool = parse_pool(env_value, protocol)
        except NodePoolError as exc:
            return PoolResolution(protocol=protocol, source="env", configured=False, usable=False, error=str(exc))
        return PoolResolution(
            protocol=protocol,
            source="env",
            configured=True,
            usable=not pool.placeholder,
            placeholder=pool.placeholder,
            pool=pool,
        )

    if vault_stored:
        if vault_value is None or vault_value.strip() == "":
            return PoolResolution(
                protocol=protocol,
                source="vault",
                configured=False,
                usable=False,
                vault_stored=True,
                error="the vault row exists but could not be decrypted",
            )
        try:
            pool = parse_pool(vault_value, protocol)
        except NodePoolError as exc:
            return PoolResolution(
                protocol=protocol,
                source="vault",
                configured=False,
                usable=False,
                vault_stored=True,
                error=str(exc),
            )
        return PoolResolution(
            protocol=protocol,
            source="vault",
            configured=True,
            usable=not pool.placeholder,
            placeholder=pool.placeholder,
            vault_stored=True,
            pool=pool,
        )

    if preset_error:
        return PoolResolution(
            protocol=protocol, source="preset", configured=False, usable=False, error=preset_error
        )

    if preset_value:
        try:
            pool = parse_pool(preset_value, protocol)
        except NodePoolError as exc:
            return PoolResolution(
                protocol=protocol, source="preset", configured=False, usable=False, error=str(exc)
            )
        return PoolResolution(
            protocol=protocol,
            source="preset",
            configured=not pool.placeholder,
            usable=not pool.placeholder,
            placeholder=pool.placeholder,
            pool=pool,
        )

    return PoolResolution(protocol=protocol, source="none", configured=False, usable=False)


def public_pool_summary(pool: Optional[NodePool]) -> dict:
    if pool is None:
        return {"node_count": 0, "host_count": 0, "fingerprints": []}
    return {
        "node_count": len(pool.servers),
        "host_count": pool.host_count,
        "fingerprints": list(pool.masked_fingerprints()),
    }


# ───────────────────────────────── self-test ────────────────────────────────


def _fixture_key(seed: int = 0) -> str:
    raw = bytes((seed + index) % 256 for index in range(32))
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def self_test() -> List[str]:
    """The parser's contract; no sockets, no DNS, no secrets."""
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("node_pool self_test failed: %s" % name)
        checks.append(name)

    def refused(name: str, call, needle: str) -> None:
        try:
            call()
        except NodePoolError as exc:
            if needle not in str(exc):
                raise AssertionError("%s raised %r, expected %r in the reason" % (name, str(exc), needle))
            checks.append(name)
            return
        raise AssertionError("%s did not raise NodePoolError" % name)

    key_one = _fixture_key(0)
    key_two = _fixture_key(64)
    secret = "user:pass"
    sample = "smp://%s:%s@relay1.example.com,relay2.example.com:5223" % (key_one, secret)

    pool = parse_pool(sample, "smp")
    check("one_server_parses", len(pool.servers) == 1)
    server = pool.servers[0]
    check("the_key_hash_decodes_to_thirty_two_bytes", len(server.key) == 32)
    check("alternate_hosts_split_on_commas", server.hosts == ("relay1.example.com", "relay2.example.com"))
    check("the_port_is_read_from_the_last_host", server.port == 5223)
    check("basic_auth_is_detected_but_not_stored", server.auth_present and server.auth_sha256)
    check("the_fingerprint_is_sixty_four_hex", len(server.fingerprint) == 64)
    check("the_fingerprint_is_masked_for_display", "\u2026" in server.masked_fingerprint and "smp://" not in server.masked_fingerprint)
    check("the_raw_uri_is_not_in_repr", secret not in repr(server) and "relay1" not in repr(server))
    check("the_pool_has_no_placeholder", not pool.placeholder)

    two = parse_pool("%s %s" % (sample, "smp://%s@relay3.example.com" % key_two), "smp")
    check("space_separates_servers", len(two.servers) == 2)
    refused(
        "the_same_server_twice_is_refused",
        lambda: parse_pool("%s %s" % (sample, sample), "smp"),
        "twice",
    )

    xftp = parse_pool("xftp://%s@files.example.com:5224" % key_two, "xftp")
    check("xftp_parses", xftp.protocol == "xftp" and xftp.servers[0].port == 5224)
    check("xftp_has_no_basic_auth", not xftp.servers[0].auth_present)

    refused("an_empty_pool_is_refused", lambda: parse_pool("   ", "smp"), "empty")
    refused("a_wrong_scheme_is_refused", lambda: parse_pool("xftp://%s@h.example.com" % key_one, "smp"), "does not start")
    refused("a_missing_at_sign_is_refused", lambda: parse_pool("smp://%s" % key_one, "smp"), "'@'")
    refused("a_short_key_is_refused", lambda: parse_pool("smp://abcd@h.example.com", "smp"), "32 bytes")
    refused("a_non_base64_key_is_refused", lambda: parse_pool("smp://not*base64@h.example.com", "smp"), "base64url")
    refused("an_empty_auth_is_refused", lambda: parse_pool("smp://%s:@h.example.com" % key_one, "smp"), "basic-auth")
    refused("an_empty_host_is_refused", lambda: parse_pool("smp://%s@" % key_one, "smp"), "host")
    refused("a_non_numeric_port_is_refused", lambda: parse_pool("smp://%s@h.example.com:x" % key_one, "smp"), "port")
    refused("a_port_above_65535_is_refused", lambda: parse_pool("smp://%s@h.example.com:70000" % key_one, "smp"), "1-65535")
    refused("an_unbracketed_ipv6_host_is_refused", lambda: parse_pool("smp://%s@::1" % key_one, "smp"), "bracketed")
    refused("an_empty_host_element_is_refused", lambda: parse_pool("smp://%s@a.example.com,,b.example.com" % key_one, "smp"), "empty element")
    refused("a_host_with_an_underscore_is_refused", lambda: parse_pool("smp://%s@bad_host.example.com" % key_one, "smp"), "outside")
    refused("too_many_servers_are_refused", lambda: parse_pool(" ".join(
        "smp://%s@h%d.example.com" % (_fixture_key(index), index) for index in range(MAX_SERVERS + 1)
    ), "smp"), "more than")

    bracketed = parse_pool("smp://%s@[2001:db8::1]:5223" % key_one, "smp")
    check("a_bracketed_ipv6_host_parses", bracketed.servers[0].hosts == ("[2001:db8::1]",))
    check("a_bracketed_ipv6_port_parses", bracketed.servers[0].port == 5223)

    placeholder = parse_pool("smp://%s@example.invalid" % key_one, "smp")
    check("an_invalid_tld_is_a_placeholder", placeholder.placeholder)

    redacted = redact_node_uris("failed %s now" % sample)
    check("redaction_removes_the_uri", "smp://" not in redacted and secret not in redacted)
    check("redaction_keeps_the_sentence", redacted.startswith("failed ") and redacted.endswith(" now"))

    resolution = resolve_pool(
        "smp",
        env_value=sample,
        env_explicit=True,
        vault_value="smp://%s@vault.example.com" % key_two,
        vault_stored=True,
        preset_value="smp://%s@preset.example.com" % key_two,
    )
    check("env_beats_vault_and_preset", resolution.source == "env" and resolution.usable)
    check("env_resolution_keeps_the_pool", len(resolution.pool.servers) == 1)

    disabled = resolve_pool(
        "smp",
        env_value="",
        env_explicit=True,
        vault_value=sample,
        vault_stored=True,
        preset_value="smp://%s@preset.example.com" % key_two,
    )
    check("explicit_empty_disables_the_protocol", disabled.source == "env" and disabled.explicit_empty and not disabled.configured)
    check("explicit_empty_does_not_fall_through", disabled.pool is None)

    broken = resolve_pool(
        "smp",
        env_value="smp://broken",
        env_explicit=True,
        vault_value=sample,
        vault_stored=True,
        preset_value="smp://%s@preset.example.com" % key_two,
    )
    check("invalid_env_does_not_fall_back", broken.source == "env" and not broken.configured and bool(broken.error))
    check("invalid_env_does_not_echo_the_value", "broken" not in broken.error)

    from_vault = resolve_pool(
        "smp",
        env_value=None,
        env_explicit=False,
        vault_value=sample,
        vault_stored=True,
        preset_value="smp://%s@preset.example.com" % key_two,
    )
    check("vault_is_used_when_env_is_absent", from_vault.source == "vault" and from_vault.usable)

    unreadable = resolve_pool(
        "smp",
        env_value=None,
        env_explicit=False,
        vault_value=None,
        vault_stored=True,
        preset_value=sample,
    )
    check("an_unreadable_vault_row_does_not_fall_back", unreadable.source == "vault" and not unreadable.configured)

    preset = resolve_pool(
        "xftp",
        env_value=None,
        env_explicit=False,
        vault_value=None,
        vault_stored=False,
        preset_value="xftp://%s@example.invalid" % key_two,
    )
    check("a_placeholder_preset_is_not_usable", preset.source == "preset" and preset.placeholder and not preset.usable)

    none = resolve_pool(
        "xftp",
        env_value=None,
        env_explicit=False,
        vault_value=None,
        vault_stored=False,
        preset_value=None,
    )
    check("no_layer_is_reported_as_none", none.source == "none" and not none.configured)

    corrupt_preset = resolve_pool(
        "smp",
        env_value=None,
        env_explicit=False,
        vault_value=None,
        vault_stored=False,
        preset_value=None,
        preset_error="the preset is corrupt",
    )
    check("a_corrupt_preset_is_an_error", corrupt_preset.source == "preset" and corrupt_preset.error)

    summary = resolution.summary()
    check("the_summary_has_counts_but_no_uris", summary["node_count"] == 1 and "smp://" not in str(summary))
    check("the_summary_masks_fingerprints", summary["fingerprints"] and "smp://" not in summary["fingerprints"][0])
    return checks
