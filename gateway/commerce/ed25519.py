# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Pure-Python Ed25519 (RFC 8032), so store signatures work without wheels.

The merchant identity key, quote snapshots and store manifests are Ed25519
signatures. ``app.crypto_service`` verifies vouchers through the
``cryptography`` wheel, and the wheel-less tier skips that module by name —
which is fine for vouchers, whose producer is an offline tool, but not for
the store: a checkout that cannot verify its own quote on a bare interpreter
would make the ``store_quote_ttl_seconds`` gate untestable on exactly the
machines the gate exists for.

This module is not a general-purpose crypto library. It implements the RFC's
sign and verify on the twisted Edwards curve, refuses non-canonical inputs,
and deliberately keeps one honest limitation: it does not reject the eight
known small-order public keys (signatures under a small-order key are
public and forgeable by anyone). A store node only ever verifies against
keys it minted itself or pinned from a peer's first manifest, so the
small-order case is excluded by the trust model, not by the code — and it is
written down here instead of being silently inherited.
"""

import hashlib
import json
from typing import List, Optional, Tuple

__all__ = [
    "PublicKeyError",
    "b64decode",
    "b64encode",
    "canonical_json",
    "public_key",
    "sign",
    "verify",
]

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_B_Y = (4 * pow(5, _P - 2, _P)) % _P

Point = Tuple[int, int, int, int]  # extended homogeneous (X, Y, Z, T)


class PublicKeyError(ValueError):
    """A key or signature that cannot be represented at all."""


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _inv(value: int) -> int:
    return pow(value, _P - 2, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _I % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_add(a: Point, b: Point) -> Point:
    p1 = (b[1] - b[0]) * (a[1] - a[0]) % _P
    p2 = (b[1] + b[0]) * (a[1] + a[0]) % _P
    p3 = 2 * b[3] * a[3] * _D % _P
    p4 = 2 * b[2] * a[2] % _P
    e, f, g, h = p2 - p1, p4 - p3, p4 + p3, p2 + p1
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalar_mult(scalar: int, point: Point) -> Point:
    result: Point = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    return result


def _base_point() -> Point:
    x = _recover_x(_B_Y, 0)
    assert x is not None
    return (x, _B_Y, 1, x * _B_Y % _P)


def _encode_point(point: Point) -> bytes:
    zinv = _inv(point[2])
    x = point[0] * zinv % _P
    y = point[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decode_point(raw: bytes) -> Optional[Point]:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _clamp(h: bytes) -> int:
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(bytes(a), "little")


def public_key(secret_key: bytes) -> bytes:
    """The 32-byte public half of a 32-byte RFC 8032 secret key."""
    if len(secret_key) != 32:
        raise ValueError("an Ed25519 secret key is exactly 32 bytes")
    h = _sha512(secret_key)
    return _encode_point(_scalar_mult(_clamp(h), _base_point()))


def sign(secret_key: bytes, message: bytes) -> bytes:
    """The 64-byte RFC 8032 signature over ``message``."""
    if len(secret_key) != 32:
        raise ValueError("an Ed25519 secret key is exactly 32 bytes")
    h = _sha512(secret_key)
    a = _clamp(h)
    public = _encode_point(_scalar_mult(a, _base_point()))
    r = int.from_bytes(_sha512(h[32:] + message), "little") % _L
    r_encoded = _encode_point(_scalar_mult(r, _base_point()))
    k = int.from_bytes(_sha512(r_encoded + public + message), "little") % _L
    s = (r + k * a) % _L
    return r_encoded + int.to_bytes(s, 32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """RFC 8032 section 5.1.7 verification; ``False`` for every malformed input."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decode_point(public)
    r = _decode_point(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:  # rejects the S+L malleability variant
        return False
    k = int.from_bytes(_sha512(signature[:32] + public + message), "little") % _L
    k_a = _scalar_mult(k, a)
    neg_k_a = ((_P - k_a[0]) % _P, k_a[1], k_a[2], (_P - k_a[3]) % _P)
    candidate = _point_add(_scalar_mult(s, _base_point()), neg_k_a)
    return _encode_point(candidate) == signature[:32]


def canonical_json(value: object) -> bytes:
    """The one serialisation every signature in this package covers.

    Signed bytes are produced here and verified byte-for-byte later, so a
    dict that went through another language's JSON encoder (different
    separators, non-ASCII escaping) is a different message, not a match with
    a formatting difference. ``sort_keys`` and compact separators are the
    contract; keys are expected to be plain ASCII identifiers.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def b64encode(raw: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64decode(text: str, *, limit: int = 65536) -> bytes:
    import base64

    if not isinstance(text, str) or len(text) > limit:
        raise PublicKeyError("base64 field is missing or oversize")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise PublicKeyError("base64 field is not valid: %s" % exc) from None


def self_test() -> List[str]:
    """RFC 8032 vector 1, roundtrips, and every refusal in between."""
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("ed25519 self_test failed: %s" % name)
        checks.append(name)

    # RFC 8032, section 7.1, TEST 1 (empty message).
    secret = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    expected_public = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    expected_signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    check("the_rfc8032_public_key_matches", public_key(secret) == expected_public)
    check("the_rfc8032_signature_matches", sign(secret, b"") == expected_signature)
    check("the_rfc8032_signature_verifies", verify(expected_public, b"", expected_signature))

    other_secret = hashlib.sha256(b"popopx-ed25519-self-test").digest()
    other_public = public_key(other_secret)
    message = canonical_json({"b": 2, "a": "值", "nested": [1, 2, 3]})
    signature = sign(other_secret, message)
    check("a_store_style_message_roundtrips", verify(other_public, message, signature))
    check("the_signature_is_deterministic", sign(other_secret, message) == signature)
    check("canonical_json_sorts_keys", canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}')
    check("a_tampered_message_is_rejected", not verify(other_public, message + b" ", signature))
    tampered = bytearray(signature)
    tampered[0] ^= 1
    check("a_tampered_signature_is_rejected", not verify(other_public, message, bytes(tampered)))
    check("a_wrong_key_is_rejected", not verify(public_key(secret), message, signature))
    high_s = bytearray(signature)
    high_s[32:] = int.to_bytes(int.from_bytes(signature[32:], "little") + _L, 32, "little")
    check("an_s_plus_l_malleable_signature_is_rejected",
          not verify(other_public, message, bytes(high_s)))
    check("garbage_lengths_are_a_clean_false",
          not verify(b"", message, signature) and not verify(other_public, message, b"x" * 63))
    check("a_short_secret_key_is_refused", _raises(ValueError, lambda: public_key(b"short")))

    # The wheel, when present, is an independent oracle for both directions.
    wheel = _wheel_cross_check(secret, other_secret, message)
    if wheel is not None:
        check("the_cryptography_wheel_agrees_on_public_keys", wheel[0])
        check("the_cryptography_wheel_agrees_on_signatures", wheel[1])
        check("this_module_verifies_a_wheel_signature", wheel[2])
    return checks


def _raises(exc_type: type, call: object) -> bool:
    try:
        call()  # type: ignore[operator]
    except exc_type:
        return True
    except Exception:
        return False
    return False


def _wheel_cross_check(secret: bytes, other_secret: bytes, message: bytes) -> Optional[Tuple[bool, bool, bool]]:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives import serialization
    except Exception:
        return None
    wheel_key = Ed25519PrivateKey.from_private_bytes(other_secret)
    wheel_public = wheel_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    wheel_signature = wheel_key.sign(message)
    return (
        wheel_public == public_key(other_secret),
        wheel_signature == sign(other_secret, message),
        verify(wheel_public, message, wheel_signature),
    )
