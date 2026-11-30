# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""External commercial connectors: payment, commerce, docs/sheets.

The three adapters in this package are the merchant-facing half of the service
account. They differ in payloads but share one security story, which lives
here:

* **Signed inbound webhooks.** A webhook that decides "payment succeeded" or
  "order fulfilled" is a bearer capability. Every inbound call therefore has to
  carry an HMAC-SHA256 over the exact bytes received, and the timestamped forms
  (``Stripe-Signature`` / ``X-Popopx-Signature``) refuse a signature older than
  five minutes so a captured body cannot be replayed. Shopify and WooCommerce
  sign the body without a timestamp; those adapters compensate with a
  delivery-id ledger and a one-way status machine.
* **Allowlisted egress.** The docs adapter is the only one that makes outbound
  requests to operator-supplied URLs, and only to exact bare hostnames from
  ``POPOPX_CONNECTOR_ALLOWED_DOMAINS``. The actual request still goes through
  ``app.connectors.request_pinned`` so the SSRF guard and DNS pinning apply.
* **No card data, no contact content.** Nothing here stores a PAN, CVC,
  cardholder name, address, e-mail or phone number. Tables are deliberately
  narrow, webhook bodies are parsed into reason codes, and the audit helpers
  accept codes rather than text.

Module rule: standard library only at import time. FastAPI is not needed to
verify a signature or validate a SKU.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any, Dict, Mapping, Optional, Tuple

MAX_BODY_BYTES = 256 * 1024
MAX_TEXT_CHARS = 2048
SIGNATURE_WINDOW_MS = 300_000
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class AdapterError(Exception):
    """A refused connector operation with a stable code and an HTTP status.

    ``code`` is what reaches the HTTP body and the audit row. The message is for
    a human and is written by this package, never copied from a provider body:
    an upstream error string can contain a token, a phone number or a URL.
    """

    def __init__(self, code: str, message: str = "", *, http_status: int = 400) -> None:
        self.code = str(code)
        self.message = str(message or code)
        self.http_status = int(http_status)
        super().__init__("%s: %s" % (self.code, self.message))


def clean_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    if value is None:
        return ""
    return " ".join(str(value).replace("\x00", "").split())[:limit]


def headers_lower(headers: Optional[Mapping[str, Any]]) -> Dict[str, str]:
    return {str(key).lower(): str(value) for key, value in dict(headers or {}).items()}


def require_id(value: Any, label: str, *, code: str = "id_invalid") -> str:
    text = clean_text(value, 128)
    if not ID_RE.match(text):
        raise AdapterError(code, "%s must match %s" % (label, ID_RE.pattern))
    return text


def parse_json_object(raw: bytes, *, code: str = "body_malformed") -> Dict[str, Any]:
    if not raw:
        raise AdapterError(code, "request body is empty")
    if len(raw) > MAX_BODY_BYTES:
        raise AdapterError("body_too_large", "request body exceeds %d bytes" % MAX_BODY_BYTES, http_status=413)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AdapterError(code, "request body is not a JSON object") from None
    if not isinstance(parsed, dict):
        raise AdapterError(code, "request body must be a JSON object")
    return parsed


def _timestamp_ms(raw: str) -> int:
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise AdapterError("signature_malformed", "signature timestamp is not an integer") from None
    # Stripe sends seconds; the generic header sends milliseconds. A value this
    # large cannot be seconds this century, so the unit is unambiguous.
    return value if value >= 100_000_000_000 else value * 1000


def parse_api_signature(header: Any) -> Tuple[int, str]:
    """``t=<seconds-or-ms>,v1=<hex>`` → (timestamp_ms, hex). Order-insensitive."""

    text = clean_text(header, 1024)
    if not text:
        raise AdapterError("signature_missing", "a signed webhook must carry its signature header", http_status=401)
    timestamp = ""
    signature = ""
    seen_v1 = 0
    for part in text.split(","):
        key, separator, value = part.strip().partition("=")
        if not separator:
            raise AdapterError("signature_malformed", "signature header is not t=…,v1=…", http_status=401)
        key = key.strip().lower()
        value = value.strip()
        if key == "t":
            timestamp = value
        elif key == "v1":
            seen_v1 += 1
            signature = value
        # Unknown keys (Stripe's v0 test signatures, extra versions) are ignored
        # rather than refused: refusing one would make a provider's future
        # version break a deployment that only asked to verify v1.
    if not timestamp or seen_v1 != 1 or not HEX64_RE.match(signature):
        raise AdapterError("signature_malformed", "signature header needs one t= and one 64-hex v1=", http_status=401)
    return _timestamp_ms(timestamp), signature.lower()


def sign_api(body: bytes, secret: str, timestamp_ms: int) -> str:
    """The same spelling this package verifies, for tests and outbound docs pushes."""

    payload = ("%d." % int(timestamp_ms)).encode("ascii") + body
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return "t=%d,v1=%s" % (int(timestamp_ms), digest)


def verify_signed_body(
    raw: bytes,
    header: Any,
    secret: str,
    *,
    now_ms_value: int,
    window_ms: int = SIGNATURE_WINDOW_MS,
) -> int:
    """Verify the timestamped HMAC and return its timestamp in milliseconds.

    The timestamp is inside the signed payload, so an attacker cannot move it
    without invalidating the signature. The window is checked after the
    signature: a forged body with a fresh timestamp must fail as a bad
    signature, not as an expired one, or the timing tells the forger which half
    to fix first.
    """

    if not secret:
        raise AdapterError("webhook_not_configured", "no HMAC secret is configured for this webhook", http_status=503)
    timestamp_ms, signature = parse_api_signature(header)
    # Re-derive the exact bytes the sender signed. `sign_api` writes the value
    # it was given, so accept both unit spellings: a sender that wrote seconds
    # signed seconds, and one that wrote milliseconds signed milliseconds.
    candidates = {
        ("%d." % timestamp_ms).encode("ascii") + raw,
        ("%d." % (timestamp_ms // 1000)).encode("ascii") + raw,
    }
    matched = False
    for candidate in candidates:
        digest = hmac.new(secret.encode("utf-8"), candidate, hashlib.sha256).hexdigest()
        if hmac.compare_digest(digest, signature):
            matched = True
            break
    if not matched:
        raise AdapterError("signature_invalid", "webhook signature does not match the body", http_status=401)
    if abs(int(now_ms_value) - timestamp_ms) > int(window_ms):
        raise AdapterError("signature_stale", "webhook timestamp is outside the replay window", http_status=401)
    return timestamp_ms


def verify_base64_body(raw: bytes, signature: Any, secret: str) -> None:
    """Shopify/WooCommerce style: base64(HMAC-SHA256(secret, exact body))."""

    if not secret:
        raise AdapterError("webhook_not_configured", "no HMAC secret is configured for this webhook", http_status=503)
    text = clean_text(signature, 256)
    if not text:
        raise AdapterError("signature_missing", "a signed webhook must carry its signature header", http_status=401)
    try:
        provided = base64.b64decode(text, validate=True)
    except Exception:  # noqa: BLE001 — one code for every decode failure
        raise AdapterError("signature_malformed", "signature header is not base64", http_status=401) from None
    expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(provided, expected):
        raise AdapterError("signature_invalid", "webhook signature does not match the body", http_status=401)


__all__ = [
    "AdapterError",
    "ID_RE",
    "MAX_BODY_BYTES",
    "SIGNATURE_WINDOW_MS",
    "clean_text",
    "headers_lower",
    "parse_api_signature",
    "parse_json_object",
    "require_id",
    "sign_api",
    "verify_base64_body",
    "verify_signed_body",
]
