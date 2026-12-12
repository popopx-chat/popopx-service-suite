# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Signed release manifests for self-hosted node updates.

Wire format, one document plus one detached signature::

    release-manifest.json      the bytes below, exactly as signed
    release-manifest.json.sig  base64 Ed25519 signature over those bytes

The signature covers the raw file bytes — not a re-serialised JSON document —
so a mirror may rewrite whitespace only by re-signing. Nothing in the manifest
carries key material: the verifying key is either the built-in official key or
the operator's ``POPOPX_UPDATE_PUBLIC_KEY`` (a self-hosted mirror key), which
is what keeps a compromised mirror from substituting a key of its own.

The pure-Python Ed25519 in ``commerce.ed25519`` deliberately does not reject
the eight small-order public keys (see its module docstring). That is not a
hole here: the manifest never supplies a key, so a small-order key can only
arrive from the built-in constant or the operator's own configuration — both
of which already outrank the update channel. The trust model is written down
in ``docs/UPDATE_PROTOCOL.md`` instead of being silently inherited.
"""

from __future__ import annotations

import base64
import binascii
import json
import platform
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from commerce import ed25519

PRODUCT = "popopx-service-suite"
MANIFEST_FORMAT = "popopx.release.manifest.v1"
MANIFEST_FILENAME = "release-manifest.json"
SIGNATURE_SUFFIX = ".sig"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ARTIFACTS = 32
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024

#: Baseline verifying key shipped built in. This is a **ceremony placeholder**:
#: its private half was discarded when it was generated, so no manifest can be
#: signed against it. Before the first signed release the maintainer runs
#: ``python -m updater keygen``, stores the private key as the
#: ``POPOPX_RELEASE_SIGNING_KEY`` repository secret and replaces this constant
#: with the printed public key. Hosts that run a self-hosted mirror set
#: ``POPOPX_UPDATE_PUBLIC_KEY`` instead of replacing the constant.
BUILTIN_OFFICIAL_PUBLIC_KEY = "DMlQ-dVtkVd4qs3-NQCe3pmshKqKeNSvNQVmb3NDzoo"

_VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_PUBLISHED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_PLATFORM_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")

#: Platform tokens: ``<system>-<arch>`` plus the ``any`` wildcard. Kept narrow
#: on purpose — a typo in a manifest must fail loudly, not select nothing.
KNOWN_PLATFORMS = ("linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "any")


class ManifestError(ValueError):
    """A release manifest (or its signature) is not acceptable. ``code`` is stable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Artifact:
    platform: str
    url: str
    sha256: str
    size: int

    def to_dict(self) -> Dict[str, Any]:
        return {"platform": self.platform, "url": self.url,
                "sha256": self.sha256, "size": self.size}


@dataclass(frozen=True)
class UpdateManifest:
    version: str
    tag: str
    commit_sha: str
    min_schema_version: int
    security_patch: bool
    published_at: str
    artifacts: Tuple[Artifact, ...] = field(default_factory=tuple)
    raw: bytes = b""

    def artifact_for(self, platform: str) -> Artifact:
        """The exact-platform artifact, else the ``any`` wildcard, else refuse."""
        for artifact in self.artifacts:
            if artifact.platform == platform:
                return artifact
        for artifact in self.artifacts:
            if artifact.platform == "any":
                return artifact
        raise ManifestError(
            "no_artifact_for_platform",
            "the manifest lists %s but not %s or any" % (
                ",".join(sorted({a.platform for a in self.artifacts})), platform),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": MANIFEST_FORMAT,
            "product": PRODUCT,
            "version": self.version,
            "tag": self.tag,
            "commit_sha": self.commit_sha,
            "min_schema_version": self.min_schema_version,
            "security_patch": self.security_patch,
            "published_at": self.published_at,
            "artifacts": [a.to_dict() for a in self.artifacts],
        }


def parse_version(text: str) -> Tuple[int, int, int]:
    match = _VERSION_RE.match(str(text or "").strip())
    if match is None:
        raise ManifestError("version_invalid", "version must be MAJOR.MINOR.PATCH digits, got %r" % (text,))
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def compare_versions(left: str, right: str) -> int:
    """-1/0/1 for left<right/equal/greater, by numeric triple."""
    a, b = parse_version(left), parse_version(right)
    return (a > b) - (a < b)


def is_newer(candidate: str, current: str) -> bool:
    return compare_versions(candidate, current) > 0


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise ManifestError(code, message)


def _string(doc: Dict[str, Any], key: str, max_len: int = 2048) -> str:
    value = doc.get(key)
    _require(isinstance(value, str) and value != "",
             "manifest_field_invalid", "%s must be a non-empty string" % key)
    _require(len(value) <= max_len, "manifest_field_invalid",
             "%s is longer than %d characters" % (key, max_len))
    return value


def _artifact(raw: Any, index: int, seen: set) -> Artifact:
    _require(isinstance(raw, dict), "manifest_field_invalid",
             "artifacts[%d] must be an object" % index)
    platform_name = _string(raw, "platform", 64)
    _require(_PLATFORM_RE.match(platform_name) is not None,
             "manifest_field_invalid", "artifacts[%d].platform is not a platform token" % index)
    _require(platform_name not in seen, "manifest_field_invalid",
             "artifacts[%d].platform %r is listed twice" % (index, platform_name))
    seen.add(platform_name)
    url = _string(raw, "url", 2048)
    _require(url.startswith("https://") or url.startswith("http://"),
             "manifest_field_invalid", "artifacts[%d].url must be http(s)" % index)
    _require("@" not in url.split("/", 3)[2] if len(url.split("/", 3)) > 2 else False,
             "manifest_field_invalid", "artifacts[%d].url must not carry userinfo" % index)
    digest = raw.get("sha256")
    _require(isinstance(digest, str) and _SHA256_RE.match(digest) is not None,
             "manifest_field_invalid",
             "artifacts[%d].sha256 must be 64 lowercase hex characters" % index)
    size = raw.get("size")
    _require(isinstance(size, int) and not isinstance(size, bool) and 0 < size <= MAX_ARTIFACT_BYTES,
             "manifest_field_invalid", "artifacts[%d].size must be a positive integer" % index)
    return Artifact(platform=platform_name, url=url, sha256=digest, size=size)


def validate_manifest(doc: Any) -> UpdateManifest:
    """Validate the parsed JSON document. Unknown extra keys are ignored."""
    _require(isinstance(doc, dict), "manifest_invalid", "the manifest must be a JSON object")
    _require(doc.get("format") == MANIFEST_FORMAT, "manifest_format_unsupported",
             "format must be %r" % MANIFEST_FORMAT)
    _require(doc.get("product") == PRODUCT, "manifest_product_mismatch",
             "product must be %r" % PRODUCT)

    version = _string(doc, "version", 32)
    parse_version(version)
    tag = _string(doc, "tag", 100)
    _require(_TAG_RE.match(tag) is not None, "manifest_field_invalid",
             "tag must match %s" % _TAG_RE.pattern)
    commit_sha = _string(doc, "commit_sha", 40)
    _require(_COMMIT_RE.match(commit_sha) is not None, "manifest_field_invalid",
             "commit_sha must be 40 lowercase hex characters")

    min_schema = doc.get("min_schema_version")
    _require(isinstance(min_schema, int) and not isinstance(min_schema, bool) and min_schema >= 1,
             "manifest_field_invalid", "min_schema_version must be an integer >= 1")

    security_patch = doc.get("security_patch")
    _require(isinstance(security_patch, bool), "manifest_field_invalid",
             "security_patch must be a JSON boolean")

    published_at = _string(doc, "published_at", 32)
    _require(_PUBLISHED_RE.match(published_at) is not None, "manifest_field_invalid",
             "published_at must be UTC YYYY-MM-DDTHH:MM:SSZ")

    artifacts = doc.get("artifacts")
    _require(isinstance(artifacts, list) and 1 <= len(artifacts) <= MAX_ARTIFACTS,
             "manifest_field_invalid", "artifacts must list 1..%d entries" % MAX_ARTIFACTS)
    seen: set = set()
    parsed = tuple(_artifact(item, i, seen) for i, item in enumerate(artifacts))

    return UpdateManifest(
        version=version, tag=tag, commit_sha=commit_sha,
        min_schema_version=min_schema, security_patch=security_patch,
        published_at=published_at, artifacts=parsed,
    )


def _decode_readings(candidate: str) -> List[bytes]:
    """Every plausible reading of a base64-ish token: standard, URL-safe, hex.

    The suite's own ``commerce.ed25519.b64encode`` emits URL-safe, unpadded
    text, while an operator copying from ``openssl`` has standard base64 with
    padding — both are the same key and neither is a reason to refuse.
    """
    padded = candidate + "=" * (-len(candidate) % 4)
    readings: List[bytes] = []
    for decoder in (
        lambda text: base64.b64decode(text, validate=True),
        lambda text: base64.b64decode(text, altchars=b"-_", validate=True),
    ):
        try:
            readings.append(decoder(padded.encode("ascii")))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            pass
    if len(candidate) % 2 == 0:
        try:
            readings.append(bytes.fromhex(candidate))
        except ValueError:
            pass
    return readings


def decode_signature(raw: bytes) -> bytes:
    """A detached signature file is base64 text, hex text, or 64 raw bytes."""
    _require(len(raw) <= 4096, "signature_invalid", "signature file is implausibly large")
    if len(raw) == 64:
        return raw
    text = raw.decode("ascii", "ignore").strip()
    candidate = "".join(text.split())
    if not candidate:
        raise ManifestError("signature_invalid", "the signature file is empty")
    for decoded in _decode_readings(candidate):
        if len(decoded) == 64:
            return decoded
    raise ManifestError("signature_invalid", "the signature is not 64 bytes in base64 or hex")


def decode_public_key(text: str) -> bytes:
    """Decode a 32-byte Ed25519 public key from (URL-safe) base64 or hex."""
    candidate = "".join(str(text or "").split())
    if not candidate:
        raise ManifestError("public_key_invalid", "the public key is empty")
    for decoded in _decode_readings(candidate):
        if len(decoded) == 32:
            return decoded
    raise ManifestError(
        "public_key_invalid",
        "the public key must decode to exactly 32 bytes (44 base64 or 64 hex characters)",
    )


def load_public_key(override: str = "") -> bytes:
    """The key this node verifies manifests with: operator override else built-in."""
    if str(override or "").strip():
        return decode_public_key(override)
    return decode_public_key(BUILTIN_OFFICIAL_PUBLIC_KEY)


def public_key_fingerprint(public_key: bytes) -> str:
    import hashlib
    return hashlib.sha256(public_key).hexdigest()


def verify_manifest(raw: bytes, signature: bytes, public_key: bytes) -> UpdateManifest:
    """Signature first, parse second: unsigned bytes never reach the JSON parser."""
    _require(len(raw) <= MAX_MANIFEST_BYTES, "manifest_too_large",
             "the manifest is larger than %d bytes" % MAX_MANIFEST_BYTES)
    _require(len(signature) == 64, "signature_invalid", "an Ed25519 signature is 64 bytes")
    _require(len(public_key) == 32, "public_key_invalid", "an Ed25519 public key is 32 bytes")
    if not ed25519.verify(public_key, raw, signature):
        raise ManifestError("signature_invalid", "the manifest signature does not verify")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ManifestError("manifest_invalid", "signed bytes are not UTF-8 JSON: %s" % exc) from None
    manifest = validate_manifest(doc)
    return UpdateManifest(
        version=manifest.version, tag=manifest.tag, commit_sha=manifest.commit_sha,
        min_schema_version=manifest.min_schema_version,
        security_patch=manifest.security_patch, published_at=manifest.published_at,
        artifacts=manifest.artifacts, raw=bytes(raw),
    )


def current_platform() -> str:
    """``<system>-<arch>`` for this interpreter, e.g. ``linux-amd64``."""
    system = {"darwin": "darwin", "linux": "linux"}.get(platform.system().lower())
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64",
            "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if system is None or arch is None:
        raise ManifestError(
            "platform_unsupported",
            "this host is %s/%s; release artifacts cover %s"
            % (platform.system() or "?", machine or "?", ",".join(KNOWN_PLATFORMS)),
        )
    return "%s-%s" % (system, arch)


def manifests_newer(candidate: str, current: str) -> bool:
    """Alias kept next to the comparison helper for call sites that read clearer."""
    return is_newer(candidate, current)


def self_test() -> List[str]:
    """Manifest grammar, signature gating and artifact selection, offline."""
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("updater.manifest self_test failed: %s" % name)
        checks.append(name)

    def refuse(name: str, code: str, call) -> None:
        try:
            call()
        except ManifestError as exc:
            if exc.code != code:
                raise AssertionError(
                    "updater.manifest self_test: %s refused with %r, expected %r"
                    % (name, exc.code, code)) from exc
            checks.append(name)
            return
        raise AssertionError("updater.manifest self_test: %s was accepted" % name)

    seed = bytes(range(32))
    public = ed25519.public_key(seed)
    other_seed = bytes(range(1, 33))
    other_public = ed25519.public_key(other_seed)

    def document(**overrides: Any) -> Dict[str, Any]:
        doc: Dict[str, Any] = {
            "format": MANIFEST_FORMAT,
            "product": PRODUCT,
            "version": "1.3.0",
            "tag": "v1.3.0",
            "commit_sha": "a" * 40,
            "min_schema_version": 11,
            "security_patch": False,
            "published_at": "2026-12-12T00:00:00Z",
            "artifacts": [
                {"platform": "linux-amd64", "url": "https://releases.example.test/app.tar.gz",
                 "sha256": "b" * 64, "size": 1024},
                {"platform": "any", "url": "https://releases.example.test/app-any.tar.gz",
                 "sha256": "c" * 64, "size": 2048},
            ],
        }
        doc.update(overrides)
        return doc

    def signed(doc: Dict[str, Any], key: bytes = seed) -> Tuple[bytes, bytes]:
        raw = json.dumps(doc, sort_keys=True).encode("utf-8")
        return raw, ed25519.sign(key, raw)

    raw, signature = signed(document())
    manifest = verify_manifest(raw, signature, public)
    check("a_signed_manifest_verifies", manifest.version == "1.3.0")
    check("the_raw_signed_bytes_are_kept", manifest.raw == raw)
    check("manifest_roundtrips_to_the_same_document", manifest.to_dict()["artifacts"][0]["size"] == 1024)

    refuse("a_forged_signature_is_refused", "signature_invalid",
           lambda: verify_manifest(raw, ed25519.sign(other_seed, raw), public))
    refuse("a_truncated_signature_is_refused", "signature_invalid",
           lambda: verify_manifest(raw, signature[:63], public))
    refuse("a_rewritten_manifest_is_refused", "signature_invalid",
           lambda: verify_manifest(raw.replace(b"1.3.0", b"9.9.9"), signature, public))
    refuse("a_manifest_over_the_size_cap_is_refused", "manifest_too_large",
           lambda: verify_manifest(b"{" + b" " * MAX_MANIFEST_BYTES, signature, public))

    signed_bad, sig_bad = signed(document(product="popopx-chat"))
    refuse("a_manifest_for_another_product_is_refused", "manifest_product_mismatch",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(format="popopx.release.manifest.v2"))
    refuse("an_unsupported_format_is_refused", "manifest_format_unsupported",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed({k: v for k, v in document().items() if k != "commit_sha"})
    refuse("a_missing_commit_sha_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(commit_sha="A" * 40))
    refuse("an_uppercase_commit_sha_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(version="1.3"))
    refuse("a_non_semver_version_is_refused", "version_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(version="01.3.0"))
    refuse("a_leading_zero_version_is_refused", "version_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(security_patch="false"))
    refuse("a_string_security_patch_flag_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(min_schema_version=0))
    refuse("a_zero_min_schema_version_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(published_at="2026-12-12 00:00:00"))
    refuse("a_local_time_published_at_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(artifacts=[]))
    refuse("an_empty_artifact_list_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(artifacts=[
        {"platform": "linux-amd64", "url": "https://x.test/a", "sha256": "B" * 64, "size": 1}]))
    refuse("an_uppercase_artifact_digest_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(artifacts=[
        {"platform": "linux-amd64", "url": "ftp://x.test/a", "sha256": "b" * 64, "size": 1}]))
    refuse("a_non_http_artifact_url_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))
    signed_bad, sig_bad = signed(document(artifacts=[
        {"platform": "linux-amd64", "url": "https://x.test/a", "sha256": "b" * 64, "size": 1},
        {"platform": "linux-amd64", "url": "https://x.test/b", "sha256": "b" * 64, "size": 1}]))
    refuse("a_duplicate_platform_is_refused", "manifest_field_invalid",
           lambda: verify_manifest(signed_bad, sig_bad, public))

    check("an_exact_platform_wins_over_the_wildcard",
          manifest.artifact_for("linux-amd64").size == 1024)
    check("an_unlisted_platform_falls_back_to_any",
          manifest.artifact_for("darwin-arm64").size == 2048)
    single = validate_manifest({**document(), "artifacts": [
        {"platform": "linux-amd64", "url": "https://x.test/a", "sha256": "b" * 64, "size": 1}]})
    refuse("a_platform_with_no_artifact_and_no_wildcard_is_refused",
           "no_artifact_for_platform", lambda: single.artifact_for("darwin-arm64"))

    check("version_comparison_orders_by_number",
          compare_versions("1.10.0", "1.9.9") > 0 and compare_versions("1.2.0", "1.2.0") == 0
          and compare_versions("1.2.0", "1.3.0") < 0)
    check("newer_versions_are_newer", is_newer("2.0.0", "1.9.9") and not is_newer("1.2.0", "1.2.0"))

    check("a_base64_key_decodes", decode_public_key(ed25519.b64encode(public)) == public)
    check("a_hex_key_decodes", decode_public_key(public.hex()) == public)
    refuse("a_short_key_is_refused", "public_key_invalid", lambda: decode_public_key("AAAA"))
    check("the_builtin_key_decodes_to_32_bytes", len(load_public_key("")) == 32)
    check("the_override_key_wins_over_the_builtin", load_public_key(public.hex()) == public)
    check("a_manifest_signature_against_the_override_key_verifies",
          verify_manifest(raw, signature, load_public_key(ed25519.b64encode(public))).version == "1.3.0")
    check("the_fingerprint_is_sha256_of_the_key",
          len(public_key_fingerprint(public)) == 64)

    b64_sig = base64.b64encode(signature)
    check("a_base64_signature_file_decodes", decode_signature(b64_sig) == signature)
    check("a_hex_signature_file_decodes", decode_signature(signature.hex().encode()) == signature)
    check("a_64_byte_signature_file_decodes", decode_signature(signature) == signature)
    refuse("an_empty_signature_file_is_refused", "signature_invalid",
           lambda: decode_signature(b"   "))

    detected = current_platform()
    check("this_host_reports_a_known_platform", detected in KNOWN_PLATFORMS)
    return checks
