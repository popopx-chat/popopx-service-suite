# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""PAP v1 envelopes: one canonical byte string, one signature, one meaning.

The POPOPX Agent Protocol is the wire contract bot-studio, this service suite
and the macOS node share. Its unit is a *signed envelope*: a JSON object whose
``signature`` covers every other field through a canonical encoding, so a
receiver can decide "did this exact request come from the product it claims"
without trusting the transport.

Canonical form, and why it is specified rather than left to ``json.dumps``
-----------------------------------------------------------------------
A signature over JSON is only portable if both sides can reproduce the bytes.
:func:`canonical_json` therefore fixes four rules and the protocol document
(``docs/PAP-PROTOCOL-V1.md``) repeats them for the other two repositories:

* keys are sorted by Unicode code point (UTF-8 byte order is the same order for
  every scalar value);
* no insignificant whitespace (separators are ``,`` and ``:``);
* non-ASCII text is emitted literally as UTF-8, not ``\\uXXXX``;
* numbers are integers only — :func:`validate_envelope` refuses a float in the
  payload by name (``payload_float_refused``), because the shortest round-trip
  spelling of a float differs between language runtimes and a signature that
  depends on the runtime is not a signature.

The signing preimage is ``b"popopx.pap.v1\\n"`` followed by the canonical
envelope with ``signature`` removed. The domain prefix keeps a PAP signature
from being valid as any other Ed25519 signature this suite produces.

Replay protection is *not* in this file. The envelope carries ``nonce`` and
``expires_at``; :mod:`app.pap.scheduler` records accepted nonces and refuses a
nonce reused on a different envelope. An identical replay maps to the same
``task_id`` and is answered idempotently — replaying bytes that already had an
effect must not have a second one.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from typing import Any, Dict, Mapping, Optional

__all__ = [
    "CALLBACK_CAPABILITY",
    "ENVELOPE_FIELDS",
    "MAX_CLOCK_SKEW_MS",
    "MAX_ENVELOPE_LIFETIME_MS",
    "MAX_PAYLOAD_BYTES",
    "PAP_VERSION",
    "SOURCE_PRODUCTS",
    "PapCryptoUnavailable",
    "PapError",
    "canonical_json",
    "decode_public_key",
    "decode_signature",
    "encode_public_key",
    "encode_signature",
    "normalize_callback_payload",
    "public_key_fingerprint",
    "sign_envelope",
    "signing_preimage",
    "validate_envelope",
    "verify_signature",
]

PAP_VERSION = "1.0"

#: Every product allowed to sign a PAP envelope, in the order the protocol
#: document lists them. A closed vocabulary: an unknown product is refused by
#: name instead of being stored as free text, because routing and audit read it.
SOURCE_PRODUCTS = ("bot-studio", "service-suite", "mac-node", "client")

#: The reserved capability a result callback targets. It is not dispatchable.
CALLBACK_CAPABILITY = "pap.callback"

#: The exact top-level key set of a v1 envelope. Unknown keys are refused rather
#: than ignored: a field a receiver does not understand can carry intent the
#: signature protects but the receiver drops, which is worse than a refusal.
ENVELOPE_FIELDS = (
    "pap_version",
    "task_id",
    "source_product",
    "target_capability",
    "payload",
    "issued_at",
    "expires_at",
    "nonce",
    "signature",
)

#: A dispatch payload is bounded at 64 KiB in canonical form; the HTTP surface
#: already refuses bodies over 1 MiB, and a scheduler is not a file transfer.
MAX_PAYLOAD_BYTES = 64 * 1024

#: An envelope may not outlive this window, and it may not be issued more than
#: the skew ahead of the receiver's clock. Together they bound how long a stolen
#: signed envelope is useful and keep a skewed sender from being rejected.
MAX_ENVELOPE_LIFETIME_MS = 15 * 60 * 1000
MAX_CLOCK_SKEW_MS = 5 * 60 * 1000

#: Nested containers in a payload. The cap exists so validation is bounded
#: work, not to constrain real payloads.
MAX_PAYLOAD_DEPTH = 12

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*){1,7}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
SIGNATURE_BYTES = 64
PUBLIC_KEY_BYTES = 32


class PapError(Exception):
    """A PAP refusal that a route turns into a JSON error body with a status."""

    status_code = 400

    def __init__(self, code: str, detail: str = "", status_code: Optional[int] = None) -> None:
        self.code = str(code)
        self.detail = str(detail or code)
        self.status_code = int(status_code if status_code is not None else self.status_code)
        super().__init__("%s: %s" % (self.code, self.detail))

    def to_body(self) -> Dict[str, Any]:
        return {"ok": False, "error": self.code, "detail": self.detail}


class PapCryptoUnavailable(PapError):
    """Signature verification was asked for on an interpreter without the wheel."""

    status_code = 503

    def __init__(self, detail: str = "PAP signatures need the 'cryptography' wheel") -> None:
        super().__init__("pap_crypto_unavailable", detail)


def canonical_json(value: Any) -> bytes:
    """The one JSON encoding a PAP signature covers."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signing_preimage(envelope: Mapping[str, Any]) -> bytes:
    """Domain prefix plus the canonical envelope; ``signature`` is excluded."""
    unsigned = {str(key): value for key, value in envelope.items() if key != "signature"}
    return b"popopx.pap.v1\n" + canonical_json(unsigned)


def _decode_base64url(value: Any, field: str) -> bytes:
    text = str(value or "")
    if not text:
        raise PapError("signature_invalid" if field == "signature" else "%s_invalid" % field,
                       "%s is empty" % field)
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise PapError("%s_invalid" % field, "%s is not base64url" % field) from None


def _encode_base64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_public_key(value: Any) -> bytes:
    raw = _decode_base64url(value, "public_key")
    if len(raw) != PUBLIC_KEY_BYTES:
        raise PapError("public_key_invalid", "an Ed25519 public key is %d raw bytes" % PUBLIC_KEY_BYTES)
    return raw


def encode_public_key(raw: bytes) -> str:
    if len(raw) != PUBLIC_KEY_BYTES:
        raise PapError("public_key_invalid", "an Ed25519 public key is %d raw bytes" % PUBLIC_KEY_BYTES)
    return _encode_base64url(raw)


def decode_signature(value: Any) -> bytes:
    raw = _decode_base64url(value, "signature")
    if len(raw) != SIGNATURE_BYTES:
        raise PapError("signature_invalid", "an Ed25519 signature is %d raw bytes" % SIGNATURE_BYTES)
    return raw


def encode_signature(raw: bytes) -> str:
    if len(raw) != SIGNATURE_BYTES:
        raise PapError("signature_invalid", "an Ed25519 signature is %d raw bytes" % SIGNATURE_BYTES)
    return _encode_base64url(raw)


def public_key_fingerprint(value: Any) -> str:
    """A short, stable name for a key: ``sha256:<32 hex>``, never the key itself."""
    return "sha256:" + hashlib.sha256(decode_public_key(value)).hexdigest()[:32]


def _ed25519() -> Dict[str, Any]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:  # pragma: no cover — the wheel-less self-test path
        raise PapCryptoUnavailable() from exc
    return {
        "Ed25519PrivateKey": ed25519.Ed25519PrivateKey,
        "Ed25519PublicKey": ed25519.Ed25519PublicKey,
        "InvalidSignature": InvalidSignature,
    }


def check_public_key_parses(value: Any) -> None:
    """Reject a 32-byte string that is not a usable Ed25519 point.

    Shape validation runs without the wheel (registration must work on the
    wheel-less tier); when ``cryptography`` is present the point is also checked,
    because a stored key that can never verify is a registration typo the
    operator should hear about at registration time, not at the first dispatch.
    """
    raw = decode_public_key(value)
    try:
        lib = _ed25519()
    except PapCryptoUnavailable:
        return
    try:
        lib["Ed25519PublicKey"].from_public_bytes(raw)
    except ValueError:
        raise PapError("public_key_invalid", "the public key is not a valid Ed25519 point") from None


def verify_signature(envelope: Mapping[str, Any], public_key: Any) -> bool:
    """True only for a signature by the holder of ``public_key`` over this envelope."""
    lib = _ed25519()
    try:
        key = lib["Ed25519PublicKey"].from_public_bytes(decode_public_key(public_key))
        key.verify(decode_signature(envelope.get("signature")), signing_preimage(envelope))
        return True
    except lib["InvalidSignature"]:
        return False
    except ValueError:
        # A malformed point cannot verify anything; it is a refusal, not a crash.
        return False


def sign_envelope(fields: Mapping[str, Any], private_key: bytes) -> Dict[str, Any]:
    """Sign the envelope fields (without ``signature``) with a raw 32-byte key.

    Kept public because the protocol document's vector test and the two sibling
    repositories need one reference implementation of the byte rules; the
    gateway itself never holds a product's private key.
    """
    if "signature" in fields:
        raise PapError("envelope_signature_present", "sign the envelope without a signature field")
    if len(private_key) != 32:
        raise PapError("private_key_invalid", "an Ed25519 private key is 32 raw bytes")
    lib = _ed25519()
    participant = dict(fields)
    signature = lib["Ed25519PrivateKey"].from_private_bytes(private_key).sign(signing_preimage(participant))
    participant["signature"] = encode_signature(signature)
    return participant


def _refuse_json_value(value: Any, path: str, depth: int) -> None:
    if depth > MAX_PAYLOAD_DEPTH:
        raise PapError("payload_too_deep", "payload nesting exceeds %d levels at %s" % (MAX_PAYLOAD_DEPTH, path))
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise PapError(
            "payload_float_refused",
            "payload numbers must be integers (a float has no portable canonical spelling) at %s" % path,
        )
    if isinstance(value, list):
        for index, item in enumerate(value):
            _refuse_json_value(item, "%s[%d]" % (path, index), depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PapError("payload_key_invalid", "payload object keys must be strings at %s" % path)
            _refuse_json_value(item, "%s.%s" % (path, key), depth + 1)
        return
    raise PapError("payload_value_invalid", "value of type %s at %s is not JSON" % (type(value).__name__, path))


def _int_field(raw: Mapping[str, Any], name: str) -> int:
    value = raw.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise PapError("envelope_field_invalid", "%s must be an integer" % name)
    return int(value)


def validate_envelope(raw: Any, *, now_ms_value: int) -> Dict[str, Any]:
    """Validate one envelope and return it as a plain dict, unmodified.

    Every refusal names the field; none echoes a payload value. The time window
    is checked against ``now_ms_value`` so the caller (and every test) has one
    clock for one decision.
    """
    if not isinstance(raw, Mapping):
        raise PapError("envelope_not_object", "a PAP envelope is a JSON object")
    keys = set(raw)
    expected = set(ENVELOPE_FIELDS)
    missing = sorted(expected - keys)
    if missing:
        raise PapError("envelope_field_missing", "missing field(s): %s" % ", ".join(missing))
    unknown = sorted(keys - expected)
    if unknown:
        raise PapError("envelope_field_unknown", "unknown field(s): %s" % ", ".join(unknown))

    if raw.get("pap_version") != PAP_VERSION:
        raise PapError("pap_version_unsupported", "this gateway speaks PAP %s" % PAP_VERSION)

    task_id = raw.get("task_id")
    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        raise PapError("task_id_invalid", "task_id must match %s" % TASK_ID_RE.pattern)

    source_product = raw.get("source_product")
    if source_product not in SOURCE_PRODUCTS:
        raise PapError("source_product_unknown", "source_product must be one of %s" % ", ".join(SOURCE_PRODUCTS))

    capability = raw.get("target_capability")
    if not isinstance(capability, str) or not CAPABILITY_RE.match(capability):
        raise PapError("target_capability_invalid", "target_capability must match %s" % CAPABILITY_RE.pattern)

    payload = raw.get("payload")
    if not isinstance(payload, Mapping):
        raise PapError("payload_not_object", "payload must be a JSON object")
    _refuse_json_value(payload, "payload", 1)
    size = len(canonical_json(payload))
    if size > MAX_PAYLOAD_BYTES:
        raise PapError("payload_too_large", "canonical payload is %d bytes; the cap is %d" % (size, MAX_PAYLOAD_BYTES))

    issued_at = _int_field(raw, "issued_at")
    expires_at = _int_field(raw, "expires_at")
    if expires_at <= issued_at:
        raise PapError("envelope_lifetime_invalid", "expires_at must be after issued_at")
    if expires_at - issued_at > MAX_ENVELOPE_LIFETIME_MS:
        raise PapError(
            "envelope_lifetime_invalid",
            "an envelope may live at most %d ms" % MAX_ENVELOPE_LIFETIME_MS,
        )
    now = int(now_ms_value)
    if issued_at > now + MAX_CLOCK_SKEW_MS:
        raise PapError("envelope_issued_in_future", "issued_at is beyond the %d ms clock skew" % MAX_CLOCK_SKEW_MS)
    if now >= expires_at:
        raise PapError("envelope_expired", "the envelope expired at %d" % expires_at, status_code=409)

    nonce = raw.get("nonce")
    if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
        raise PapError("nonce_invalid", "nonce must match %s" % NONCE_RE.pattern)

    decode_signature(raw.get("signature"))

    return dict(raw)


def normalize_callback_payload(payload: Any) -> Dict[str, Any]:
    """Validate the reserved callback payload shape and return it unchanged.

    A callback says only whether the task succeeded and what came back. The task
    id travels in the envelope's own ``task_id`` so there is one spelling of it,
    and unknown keys are refused so a later protocol version cannot be silently
    half-understood.
    """
    if not isinstance(payload, Mapping):
        raise PapError("callback_payload_invalid", "callback payload must be a JSON object")
    allowed = {"status", "result", "error"}
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise PapError("callback_payload_invalid", "unknown callback field(s): %s" % ", ".join(unknown))
    status = payload.get("status")
    if status not in ("succeeded", "failed"):
        raise PapError("callback_status_invalid", "status must be 'succeeded' or 'failed'")
    normalized: Dict[str, Any] = {"status": status}
    if "result" in payload:
        result = payload.get("result")
        if not isinstance(result, Mapping):
            raise PapError("callback_payload_invalid", "result must be a JSON object")
        _refuse_json_value(result, "result", 1)
        normalized["result"] = dict(result)
    if "error" in payload:
        error = payload.get("error")
        if not isinstance(error, Mapping):
            raise PapError("callback_payload_invalid", "error must be a JSON object")
        code = error.get("code")
        detail = error.get("detail", "")
        unknown_error = sorted(set(error) - {"code", "detail"})
        if unknown_error:
            raise PapError("callback_payload_invalid", "unknown error field(s): %s" % ", ".join(unknown_error))
        if not isinstance(code, str) or not (1 <= len(code) <= 64):
            raise PapError("callback_payload_invalid", "error.code must be a 1..64 character string")
        if not isinstance(detail, str) or len(detail) > 1024:
            raise PapError("callback_payload_invalid", "error.detail must be a string of at most 1024 characters")
        _refuse_json_value(error, "error", 1)
        normalized["error"] = {"code": code, "detail": detail}
    if status == "failed" and "error" not in normalized:
        raise PapError("callback_payload_invalid", "a failed callback must carry an error object")
    return normalized
