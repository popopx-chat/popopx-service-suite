# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""``popopx.service.manifest.v1`` — the document a service publishes to the catalog.

A manifest is deliberately *closed*: the eleven fields below are the whole
vocabulary, and any other key is refused (``field_unknown``) rather than
preserved. An open-ended document is where an integration smuggles a caller id,
a webhook body or a chat excerpt into the catalog table, and a closed schema
makes that unrepresentable instead of hoping nobody does it.

    schema          "popopx.service.manifest.v1" (defaulted, not guessed)
    service_id      lowercase machine id, ``[a-z0-9][a-z0-9._-]{1,63}``
    name            1..120 characters
    description     0..400 characters
    category        translation | media | booking | ai_tool | utility | other
    capabilities    up to 16 machine tags, ``[a-z0-9][a-z0-9_.:-]{0,63}``
    pricing         free | per_call | subscription
    price_per_call_cp   required >= 1 for per_call, forbidden otherwise
    api_version     v1 / v1.2 style, the interface version the endpoint serves
    endpoint        optional http(s) URL the merchant exposes
    public_key      optional Ed25519 public key (64 hex or 43/44-char base64url)
    key_algorithm   "ed25519" when, and only when, a key is present

The catalog identity of a manifest is its SHA-256 over canonical JSON
(``manifest_hash``). That hash is what a re-registration compares against, so
"same service, same bytes" is a no-op and "same id, different bytes" needs an
explicit ``replace``.

Signatures are optional but checked when present: ``signature`` (base64url,
64 bytes) must verify over the canonical bytes of the *normalised* manifest with
the key the manifest itself advertises. That proves key possession — the same
guarantee TLS gives for a self-signed certificate — and nothing more; it is
recorded, never required. Verification needs the ``cryptography`` wheel, and a
wheel-less host refuses a signed registration by name (``crypto_unavailable``)
instead of pretending it verified anything.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from .errors import MarketplaceError

SCHEMA = "popopx.service.manifest.v1"

CATEGORIES: Tuple[str, ...] = ("translation", "media", "booking", "ai_tool", "utility", "other")
PRICING_MODES: Tuple[str, ...] = ("free", "per_call", "subscription")

MANIFEST_FIELDS = frozenset(
    {
        "schema",
        "service_id",
        "name",
        "description",
        "category",
        "capabilities",
        "pricing",
        "price_per_call_cp",
        "api_version",
        "endpoint",
        "public_key",
        "key_algorithm",
    }
)

SERVICE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
API_VERSION_RE = re.compile(r"^v[0-9]{1,3}(?:\.[0-9]{1,3})?$")
CAPABILITY_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
MAX_CAPABILITIES = 16
NAME_CHARS = 120
DESCRIPTION_CHARS = 400
ENDPOINT_CHARS = 2048
SIGNATURE_BYTES = 64

__all__ = [
    "API_VERSION_RE",
    "CATEGORIES",
    "DESCRIPTION_CHARS",
    "MANIFEST_FIELDS",
    "MAX_CAPABILITIES",
    "NAME_CHARS",
    "PRICING_MODES",
    "SCHEMA",
    "canonical_bytes",
    "manifest_hash",
    "normalize",
    "self_test",
    "verify_signature",
]


def _text(raw: Any, field: str, limit: int, *, required: bool = True) -> str:
    if raw is None:
        if required:
            raise MarketplaceError("field_required", field)
        return ""
    if not isinstance(raw, str):
        raise MarketplaceError("field_type", "%s must be a string" % field)
    text = raw.strip()
    if required and not text:
        raise MarketplaceError("field_required", field)
    if len(text) > limit:
        raise MarketplaceError("field_too_long", "%s exceeds %d characters" % (field, limit))
    return text


def _normalize_key(raw: Any) -> str:
    """An Ed25519 public key as 64 lowercase hex characters, or ``""``."""

    text = _text(raw, "public_key", 96, required=False)
    if not text:
        return ""
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return text.lower()
    try:
        decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception:  # noqa: BLE001 — any decoding failure is the same refusal
        raise MarketplaceError(
            "public_key_malformed", "expected 64 hex or 43 base64url characters"
        ) from None
    if len(decoded) != 32:
        raise MarketplaceError(
            "public_key_malformed", "an Ed25519 public key is 32 bytes, got %d" % len(decoded)
        )
    return decoded.hex()


def _normalize_endpoint(raw: Any) -> str:
    text = _text(raw, "endpoint", ENDPOINT_CHARS, required=False)
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        raise MarketplaceError("endpoint_malformed", "not a parseable URL") from None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise MarketplaceError("endpoint_malformed", "expected an http(s) URL with a host")
    return text


def _normalize_capabilities(raw: Any) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise MarketplaceError("field_type", "capabilities must be a list")
    if len(raw) > MAX_CAPABILITIES:
        raise MarketplaceError(
            "capabilities_too_many", "at most %d capabilities" % MAX_CAPABILITIES
        )
    seen: List[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise MarketplaceError("field_type", "each capability must be a string")
        tag = item.strip().lower()
        if not CAPABILITY_RE.match(tag):
            raise MarketplaceError(
                "capability_malformed", "%r is not a lowercase machine tag" % item
            )
        if tag not in seen:
            seen.append(tag)
    return seen


def normalize(raw: Any) -> Dict[str, Any]:
    """Validate one manifest and return its canonical, defaulted form.

    Total over ``raw``: every refusal is a :class:`MarketplaceError`, so an HTTP
    route never has to translate a ``KeyError`` or a ``TypeError``.
    """

    if not isinstance(raw, Mapping):
        raise MarketplaceError("manifest_required", "expected a JSON object")

    unknown = sorted(str(key) for key in raw.keys() if str(key) not in MANIFEST_FIELDS)
    if unknown:
        # The closed-vocabulary rule: this is the exact place a caller id or a
        # message body would have entered the catalog row.
        raise MarketplaceError("field_unknown", ", ".join(unknown))

    schema = _text(raw.get("schema") or SCHEMA, "schema", 64)
    if schema != SCHEMA:
        raise MarketplaceError("schema_unknown", "expected %r, got %r" % (SCHEMA, schema))

    service_id = _text(raw.get("service_id"), "service_id", 64)
    if not SERVICE_ID_RE.match(service_id):
        raise MarketplaceError(
            "service_id_malformed", "lowercase [a-z0-9][a-z0-9._-]{1,63} expected"
        )

    category = _text(raw.get("category"), "category", 32).lower()
    if category not in CATEGORIES:
        raise MarketplaceError("category_unknown", "%r is not one of %s" % (category, list(CATEGORIES)))

    pricing = _text(raw.get("pricing"), "pricing", 32).lower()
    if pricing not in PRICING_MODES:
        raise MarketplaceError("pricing_unknown", "%r is not one of %s" % (pricing, list(PRICING_MODES)))

    if pricing == "per_call":
        price = raw.get("price_per_call_cp")
        if isinstance(price, bool) or not isinstance(price, int) or price < 1:
            raise MarketplaceError(
                "price_required", "per_call manifests need an integer price_per_call_cp >= 1"
            )
    else:
        price = None
        if raw.get("price_per_call_cp") not in (None, 0):
            raise MarketplaceError(
                "price_forbidden", "price_per_call_cp only applies to per_call pricing"
            )

    api_version = _text(raw.get("api_version"), "api_version", 16)
    if not API_VERSION_RE.match(api_version):
        raise MarketplaceError("api_version_malformed", "expected v1 / v1.2 style")

    public_key = _normalize_key(raw.get("public_key"))
    algorithm = _text(raw.get("key_algorithm"), "key_algorithm", 16, required=False).lower()
    if public_key and not algorithm:
        algorithm = "ed25519"
    if algorithm and algorithm != "ed25519":
        raise MarketplaceError("key_algorithm_unknown", "only ed25519 is supported")
    if algorithm and not public_key:
        raise MarketplaceError("public_key_required", "key_algorithm was set without a key")

    return {
        "schema": SCHEMA,
        "service_id": service_id,
        "name": _text(raw.get("name"), "name", NAME_CHARS),
        "description": _text(raw.get("description"), "description", DESCRIPTION_CHARS, required=False),
        "category": category,
        "capabilities": _normalize_capabilities(raw.get("capabilities")),
        "pricing": pricing,
        "price_per_call_cp": price,
        "api_version": api_version,
        "endpoint": _normalize_endpoint(raw.get("endpoint")),
        "public_key": public_key,
        "key_algorithm": algorithm,
    }


def canonical_bytes(manifest: Mapping[str, Any]) -> bytes:
    """The exact bytes a signature covers and a hash identifies."""

    return json.dumps(
        dict(manifest), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def manifest_hash(manifest: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(manifest)).hexdigest()


def verify_signature(manifest: Mapping[str, Any], signature: Any) -> bool:
    """Verify an Ed25519 signature over ``canonical_bytes(manifest)``.

    Returns ``True`` on a valid signature and raises on everything else:
    ``signature_malformed`` (wrong shape/length), ``public_key_required`` (the
    manifest advertises no key), ``crypto_unavailable`` (this interpreter has no
    ``cryptography``) and ``signature_invalid`` (the bytes do not verify).
    """

    key_hex = str(manifest.get("public_key") or "")
    if not key_hex:
        raise MarketplaceError("public_key_required", "a signature needs a manifest public_key")
    text = str(signature or "").strip()
    if not text:
        raise MarketplaceError("signature_malformed", "empty signature")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception:  # noqa: BLE001
        raise MarketplaceError("signature_malformed", "expected base64url") from None
    if len(raw) != SIGNATURE_BYTES:
        raise MarketplaceError(
            "signature_malformed", "an Ed25519 signature is 64 bytes, got %d" % len(raw)
        )
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise MarketplaceError(
            "crypto_unavailable",
            "signature verification needs the cryptography wheel (gateway/requirements.txt)",
        ) from None
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(
            raw, canonical_bytes(manifest)
        )
    except (InvalidSignature, ValueError):
        raise MarketplaceError("signature_invalid", "does not verify against the manifest") from None
    return True


def self_test() -> List[str]:
    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refusal(code: str, func: Any) -> MarketplaceError:
        try:
            func()
        except MarketplaceError as exc:
            check("refuses_with_%s" % code, exc.code == code)
            return exc
        raise AssertionError("expected %r, nothing was raised" % code)

    base = {
        "service_id": "demo.translation",
        "name": "示例翻译",
        "category": "translation",
        "capabilities": ["text.translate", "lang.detect"],
        "pricing": "free",
        "api_version": "v1",
    }
    parsed = normalize(base)
    check("the_schema_is_defaulted_and_recorded", parsed["schema"] == SCHEMA)
    check("the_capabilities_are_kept_in_order", parsed["capabilities"] == ["text.translate", "lang.detect"])
    check("a_free_manifest_has_no_price", parsed["price_per_call_cp"] is None)
    check("the_canonical_bytes_are_stable_and_sorted", canonical_bytes(parsed) == canonical_bytes(normalize(dict(reversed(list(base.items()))))))
    check("the_manifest_hash_is_sha256_over_the_canonical_bytes",
          manifest_hash(parsed) == hashlib.sha256(canonical_bytes(parsed)).hexdigest())
    check("capability_order_is_part_of_the_identity",
          manifest_hash(parsed) != manifest_hash(normalize(dict(base, capabilities=list(reversed(base["capabilities"]))))))
    changed = dict(base, name="示例翻译 2")
    check("a_changed_field_changes_the_hash", manifest_hash(normalize(changed)) != manifest_hash(parsed))

    refusal("manifest_required", lambda: normalize(["not", "a", "mapping"]))
    refusal("field_unknown", lambda: normalize(dict(base, contact_id=42)))
    refusal("field_unknown", lambda: normalize(dict(base, body="hello")))
    refusal("schema_unknown", lambda: normalize(dict(base, schema="popopx.service.manifest.v0")))
    refusal("field_required", lambda: normalize({k: v for k, v in base.items() if k != "service_id"}))
    refusal("service_id_malformed", lambda: normalize(dict(base, service_id="Demo Translation")))
    refusal("category_unknown", lambda: normalize(dict(base, category="gambling")))
    refusal("pricing_unknown", lambda: normalize(dict(base, pricing="tips")))
    refusal("price_required", lambda: normalize(dict(base, pricing="per_call")))
    refusal("price_required", lambda: normalize(dict(base, pricing="per_call", price_per_call_cp=0)))
    refusal("price_forbidden", lambda: normalize(dict(base, price_per_call_cp=5)))
    refusal("api_version_malformed", lambda: normalize(dict(base, api_version="1")))
    refusal("capabilities_too_many", lambda: normalize(dict(base, capabilities=["c%d" % i for i in range(17)])))
    refusal("capability_malformed", lambda: normalize(dict(base, capabilities=["Text Translate"])))
    refusal("endpoint_malformed", lambda: normalize(dict(base, endpoint="ftp://example.com/x")))
    refusal("public_key_malformed", lambda: normalize(dict(base, public_key="AAAA")))
    refusal("public_key_required", lambda: normalize(dict(base, key_algorithm="ed25519")))
    refusal("key_algorithm_unknown", lambda: normalize(dict(base, public_key="a" * 64, key_algorithm="rsa")))

    priced = normalize(dict(base, pricing="per_call", price_per_call_cp=3))
    check("a_per_call_manifest_keeps_its_price", priced["price_per_call_cp"] == 3)
    key_hex = "0123456789abcdef" * 4
    keyed = normalize(dict(base, public_key=key_hex.upper(), key_algorithm="ed25519"))
    check("a_hex_key_is_lowercased", keyed["public_key"] == key_hex)
    from base64 import urlsafe_b64encode

    b64_key = urlsafe_b64encode(bytes.fromhex(key_hex)).decode("ascii").rstrip("=")
    check("a_base64_key_normalises_to_the_same_hex", normalize(dict(base, public_key=b64_key))["public_key"] == key_hex)
    check("descriptions_are_optional", normalize(dict(base, description=""))["description"] == "")

    import importlib.util

    if importlib.util.find_spec("cryptography") is not None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private = Ed25519PrivateKey.generate()
        public_hex = private.public_key().public_bytes_raw().hex()
        signed = normalize(dict(base, public_key=public_hex))
        signature = urlsafe_b64encode(private.sign(canonical_bytes(signed))).decode("ascii").rstrip("=")
        check("a_real_ed25519_signature_verifies", verify_signature(signed, signature) is True)
        refusal("signature_invalid", lambda: verify_signature(dict(signed, name="tampered"), signature))
        bad_len = urlsafe_b64encode(b"short").decode("ascii")
        refusal("signature_malformed", lambda: verify_signature(signed, bad_len))
        refusal("signature_malformed", lambda: verify_signature(signed, "***"))
        refusal("public_key_required", lambda: verify_signature(parsed, signature))
    else:
        # Not skipped silently: without the wheel a signed registration must be a
        # named refusal, and the manifest half still proves the format rules above.
        try:
            verify_signature(dict(parsed, public_key="ab" * 32), "A" * 86)
        except MarketplaceError as exc:
            check("without_the_wheel_a_signature_is_a_named_refusal", exc.code == "crypto_unavailable")
        else:
            raise AssertionError("verify_signature accepted a signature without the wheel")

    return checks
