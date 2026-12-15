# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The merchant-side signer for business cards and receipts.

One Ed25519 seed per gateway, not one per merchant: a card names its merchant
in the signed body, so a second key would only create a second thing to
rotate. The seed comes from a 32-byte file created by zero-config bootstrap or
from ``POPOPX_BUSINESS_SIGNING_KEY``; the public half and its fingerprint are
published with every card so a client can verify offline.

The pure-Python implementation in ``commerce.ed25519`` is deliberate: the
business layer must answer and verify on an interpreter without
``cryptography`` installed, exactly like the rest of the suite's self-test.
"""

import base64
import binascii
import hashlib
import re
from typing import Any, List, Union

from commerce.ed25519 import b64decode, b64encode, canonical_json, public_key, sign, verify

__all__ = ["BusinessSigner", "decode_seed", "self_test"]

_HEX = re.compile(r"^[0-9a-fA-F]{64}$")


def decode_seed(value: Union[str, bytes, bytearray]) -> bytes:
    """Read a 32-byte Ed25519 seed from hex, urlsafe base64 or raw bytes."""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 32:
            raise ValueError("a business signing seed is exactly 32 bytes")
        return raw
    text = re.sub(r"\s+", "", str(value or ""))
    if not text:
        raise ValueError("the business signing seed is empty")
    if _HEX.match(text):
        return bytes.fromhex(text)
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError("the business signing seed is not hex or base64: %s" % exc) from None
    if len(raw) != 32:
        raise ValueError("a business signing seed is exactly 32 bytes")
    return raw


class BusinessSigner:
    """Sign canonical JSON and publish the verifying key's fingerprint."""

    def __init__(self, seed: Union[str, bytes, bytearray]) -> None:
        self.seed = decode_seed(seed)
        self._public = public_key(self.seed)
        self.public_key = b64encode(self._public)
        self.fingerprint = hashlib.sha256(self._public).hexdigest()

    def sign(self, value: Any) -> str:
        return b64encode(sign(self.seed, canonical_json(value)))

    def verify(self, value: Any, signature: str) -> bool:
        try:
            raw = b64decode(signature)
        except Exception:  # noqa: BLE001 - a malformed signature is a refusal, not a crash
            return False
        return verify(self._public, canonical_json(value), raw)

    def hmac_key(self, *, purpose: str) -> bytes:
        """A domain-separated HMAC key derived from the signing seed.

        Used for the pairwise-connection derivation and the merchant's ERP
        bridge key. Neither is stored in cleartext in the database: the ERP
        key is handed to the merchant once, and the pairwise id is derived
        from the client's nonce so the same client reconnects to the same
        relationship without the gateway keeping a global user row.
        """
        import hmac

        return hmac.new(self.seed, purpose.encode("utf-8"), hashlib.sha256).digest()


def self_test() -> List[str]:
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    seed_hex = "11" * 32
    seed_b64 = base64.urlsafe_b64encode(bytes.fromhex(seed_hex)).decode("ascii").rstrip("=")
    signer = BusinessSigner(seed_hex)
    check("seed_hex_and_base64_read_the_same_key", BusinessSigner(seed_b64).public_key == signer.public_key)
    check("seed_bytes_are_accepted", BusinessSigner(bytes.fromhex(seed_hex)).public_key == signer.public_key)
    check("the_public_key_is_published_as_base64", len(signer.public_key) == 43)
    check("the_fingerprint_is_a_sha256_hex", len(signer.fingerprint) == 64)

    payload = {"schema": "popopx.business.card.v1", "card_type": "merchant_profile", "n": 1}
    signature = signer.sign(payload)
    check("a_signature_verifies", signer.verify(payload, signature) is True)
    check("tampering_the_body_is_refused", signer.verify({"n": 2}, signature) is False)
    check("truncating_the_signature_is_refused", signer.verify(payload, signature[:-4]) is False)
    check("an_empty_signature_is_refused", signer.verify(payload, "") is False)

    try:
        BusinessSigner("ab" * 31)
    except ValueError as exc:
        check("a_short_seed_is_refused", "32 bytes" in str(exc))
    else:
        raise AssertionError("a 31-byte seed was accepted")

    check("hmac_keys_are_domain_separated",
          signer.hmac_key(purpose="pairwise") != signer.hmac_key(purpose="erp"))
    check("hmac_keys_are_stable", signer.hmac_key(purpose="pairwise") == BusinessSigner(seed_hex).hmac_key(purpose="pairwise"))
    return checks
