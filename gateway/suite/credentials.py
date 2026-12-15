# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""SignedServiceCredential 2.0 (S8): a capability grant that travels.

A credential is a small signed JSON object — who (``client_id``), for which
service and capability, for which audience, for how long, against which
quota. Verification is deliberately split in two halves:

* stateless (fields, time bounds, audience, Ed25519 signature) — an offline
  verifier that pinned this gateway's public key can check it alone;
* stateful (was it revoked here, is the service still active) — the two
  facts a signature cannot carry, answered by this gateway's own tables.

One check is deliberately *not* on the wire: whether ``capability_id`` is
still listed in the service's current capabilities. Capability removal is
service-side policy applied when the service handles the call; folding the
registry's mutable list into verification would turn every capability edit
into a silent mass revocation, and would make an offline verifier's answer
depend on a registry read it may not be able to perform. That is a written
boundary, not an oversight — issuance still refuses a capability the service
does not offer today.

Revocation is immediate and wins over any still-valid signature, which is why
every issued credential keeps a row even though the object itself is
self-contained.
"""

import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from commerce.ed25519 import (
    PublicKeyError,
    b64decode,
    b64encode,
    canonical_json,
    public_key,
    sign,
    verify,
)
from suite.errors import SuiteError

__all__ = ["CredentialIssuer", "CREDENTIAL_SCHEMA"]

CREDENTIAL_SCHEMA = "popopx.service.credential.v1"

_PREIMAGE_PREFIX = CREDENTIAL_SCHEMA.encode("ascii") + b"\n"
_FIELDS = (
    "schema", "credential_id", "client_id", "service_id", "capability_id",
    "scope", "audience", "quota", "issued_at_ms", "expires_at_ms",
)
_CREDENTIAL_ID = re.compile(r"^pxsc_[0-9a-f]{24}$")
_AUDIENCE = re.compile(r"^[A-Za-z0-9_.:-]{3,128}$")

_TTL_MIN_MS = 60_000
_TTL_MAX_MS = 24 * 3600 * 1000
_CLOCK_SKEW_MS = 300_000
_SCOPE_MAX = 64
_DEFAULT_TTL_MS = 3600_000


def _text(value: Any, field: str, limit: int = 128) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SuiteError(400, "invalid_%s" % field,
                         "%s must be a non-empty string" % field)
    text = value.strip()
    if len(text) > limit:
        raise SuiteError(400, "invalid_%s" % field,
                         "%s exceeds %d chars" % (field, limit))
    return text


def _integer(value: Any, field: str, *, minimum: Optional[int] = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteError(400, "invalid_%s" % field, "%s must be an integer" % field)
    if minimum is not None and value < minimum:
        raise SuiteError(400, "invalid_%s" % field,
                         "%s must be >= %d" % (field, minimum))
    return value


def _signing_preimage(body: Dict[str, Any]) -> bytes:
    """The exact bytes a credential signature covers."""
    return _PREIMAGE_PREFIX + canonical_json(body)


def _sign_credential(seed: bytes, body: Dict[str, Any]) -> str:
    return b64encode(sign(seed, _signing_preimage(body)))


class CredentialIssuer:
    """Issues, verifies and revokes ``popopx.service.credential.v1`` objects."""

    def __init__(self, db: Database, identity: Any, signing_seed: bytes, *,
                 clock: Callable[[], int] = now_ms) -> None:
        if not isinstance(signing_seed, (bytes, bytearray, memoryview)):
            raise SuiteError(400, "invalid_signing_key",
                             "signing_seed must be 32 raw bytes")
        seed = bytes(signing_seed)
        if len(seed) != 32:
            raise SuiteError(400, "invalid_signing_key", "signing_seed must be 32 bytes")
        self.db = db
        self.identity = identity
        self.clock = clock
        self._seed = seed
        self._public_bytes = public_key(seed)
        self.public_key = b64encode(self._public_bytes)

    # ── issuance ────────────────────────────────────────────────────────────

    def issue(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """Validate a grant request against identity state and seal a credential."""
        if not isinstance(body, dict):
            raise SuiteError(400, "invalid_credential", "credential body must be an object")
        client_id = _text(body.get("client_id"), "client_id")
        service_id = _text(body.get("service_id"), "service_id")
        client = self.identity.get_client(client_id)  # 404 client_unknown
        if client.get("status") != "active":
            raise SuiteError(409, "client_not_active",
                             "client %r is %s" % (client_id, client.get("status")))
        service = self.identity.get_service(service_id)  # 404 service_unknown
        if service["lifecycle_state"] != "active":
            raise SuiteError(409, "service_not_active",
                             "service %r is %s" % (service_id, service["lifecycle_state"]))
        capability_id = _text(body.get("capability_id"), "capability_id", 128)
        if capability_id != "*" and capability_id not in service["capabilities"]:
            raise SuiteError(409, "capability_unknown",
                             "service %r does not offer capability %r"
                             % (service_id, capability_id))
        audience = _text(body.get("audience"), "audience", 128)
        if not _AUDIENCE.match(audience):
            raise SuiteError(400, "invalid_audience",
                             "audience must match [A-Za-z0-9_.:-]{3,128}")
        ttl_ms = _integer(body.get("ttl_ms", _DEFAULT_TTL_MS), "ttl")
        if ttl_ms < _TTL_MIN_MS or ttl_ms > _TTL_MAX_MS:
            raise SuiteError(400, "invalid_ttl",
                             "ttl_ms must be within %d..%d" % (_TTL_MIN_MS, _TTL_MAX_MS))
        quota = _integer(body.get("quota", 0), "quota", minimum=0)
        scope = body.get("scope", "*")
        if not isinstance(scope, str) or not scope.strip():
            raise SuiteError(400, "invalid_scope", "scope must be a non-empty string")
        scope = scope.strip()
        if len(scope) > _SCOPE_MAX:
            raise SuiteError(400, "invalid_scope",
                             "scope exceeds %d chars" % _SCOPE_MAX)

        ts = self.clock()
        credential: Dict[str, Any] = {
            "schema": CREDENTIAL_SCHEMA,
            "credential_id": "pxsc_%s" % secrets.token_hex(12),
            "client_id": client_id,
            "service_id": service_id,
            "capability_id": capability_id,
            "scope": scope,
            "audience": audience,
            "quota": quota,
            "issued_at_ms": ts,
            "expires_at_ms": ts + ttl_ms,
        }
        signature = _sign_credential(self._seed, credential)
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_service_credentials (credential_id, client_id,"
                " service_id, capability_id, scope, audience, quota, issued_at_ms,"
                " expires_at_ms, signature, status, revoked_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', NULL)",
                (credential["credential_id"], client_id, service_id, capability_id,
                 scope, audience, quota, ts, ts + ttl_ms, signature),
            )
        sealed = dict(credential)
        sealed["signature"] = signature
        return {
            "credential": sealed,
            "signature": signature,
            "credential_id": credential["credential_id"],
        }

    # ── verification ────────────────────────────────────────────────────────

    def verify(self, credential: Any, *, audience: Optional[str] = None) -> Dict[str, Any]:
        """Check a credential's signature, time bounds, revocation and service state.

        Capability membership is intentionally not re-checked here; see the
        module docstring for why capability removal is service-side policy.
        """
        sealed = self._sealed_credential(credential)
        body = {field: sealed[field] for field in _FIELDS}
        ts = self.clock()
        if int(body["issued_at_ms"]) > ts + _CLOCK_SKEW_MS:
            raise SuiteError(401, "credential_not_yet_valid",
                             "credential is issued in the future beyond clock skew")
        if int(body["expires_at_ms"]) <= ts:
            raise SuiteError(401, "credential_expired",
                             "credential expired at %d" % int(body["expires_at_ms"]))
        if audience is not None and audience != body["audience"]:
            raise SuiteError(401, "audience_mismatch",
                             "credential is for audience %r, not %r"
                             % (body["audience"], audience))
        try:
            raw = b64decode(sealed["signature"])
        except (PublicKeyError, ValueError):
            raise SuiteError(401, "signature_invalid",
                             "signature is not valid base64") from None
        if len(raw) != 64 or not verify(self._public_bytes, _signing_preimage(body), raw):
            raise SuiteError(401, "signature_invalid", "signature does not verify")

        row = self.db.query_one(
            "SELECT status FROM suite_service_credentials WHERE credential_id = ?",
            (body["credential_id"],),
        )
        if row is None:
            raise SuiteError(404, "credential_unknown",
                             "credential %r was not issued by this gateway"
                             % body["credential_id"])
        if row["status"] != "active":
            raise SuiteError(401, "credential_revoked",
                             "credential %r is revoked" % body["credential_id"])
        service = self.identity.get_service(body["service_id"])  # 404 service_unknown
        if service["lifecycle_state"] != "active":
            raise SuiteError(409, "service_not_active",
                             "service %r is %s"
                             % (body["service_id"], service["lifecycle_state"]))
        return {
            "ok": True,
            "credential_id": body["credential_id"],
            "client_id": body["client_id"],
            "service_id": body["service_id"],
            "capability_id": body["capability_id"],
            "audience": body["audience"],
            "expires_at_ms": int(body["expires_at_ms"]),
        }

    # ── revocation ──────────────────────────────────────────────────────────

    def revoke(self, credential_id: str) -> Dict[str, Any]:
        """Revoke now; revoking an already-revoked credential is not an error."""
        row = self.db.query_one(
            "SELECT * FROM suite_service_credentials WHERE credential_id = ?",
            (str(credential_id or ""),),
        )
        if row is None:
            raise SuiteError(404, "credential_unknown",
                             "credential %r is not known" % credential_id)
        current = dict(row)
        if current["status"] == "revoked":
            return current
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_service_credentials SET status = 'revoked', revoked_at_ms = ?"
                " WHERE credential_id = ? AND status = 'active'",
                (ts, current["credential_id"]),
            )
        row = self.db.query_one(
            "SELECT * FROM suite_service_credentials WHERE credential_id = ?",
            (current["credential_id"],),
        )
        return dict(row) if row is not None else current

    # ── internals ───────────────────────────────────────────────────────────

    @staticmethod
    def _sealed_credential(credential: Any) -> Dict[str, Any]:
        """Shape-check a sealed credential; anything off-contract is a 400."""
        if not isinstance(credential, dict):
            raise SuiteError(400, "invalid_credential", "credential must be an object")
        expected = set(_FIELDS) | {"signature"}
        if set(credential) != expected:
            raise SuiteError(
                400, "invalid_credential",
                "credential fields must be exactly %s" % ", ".join(sorted(expected)),
            )
        if credential["schema"] != CREDENTIAL_SCHEMA:
            raise SuiteError(400, "invalid_credential",
                             "schema must be %r" % CREDENTIAL_SCHEMA)
        for field in ("credential_id", "client_id", "service_id", "capability_id",
                      "scope", "audience", "signature"):
            if not isinstance(credential[field], str) or not credential[field].strip():
                raise SuiteError(400, "invalid_credential",
                                 "%s must be a non-empty string" % field)
        for field in ("quota", "issued_at_ms", "expires_at_ms"):
            value = credential[field]
            if isinstance(value, bool) or not isinstance(value, int):
                raise SuiteError(400, "invalid_credential",
                                 "%s must be an integer" % field)
        if credential["quota"] < 0:
            raise SuiteError(400, "invalid_credential", "quota must be >= 0")
        if not _CREDENTIAL_ID.match(credential["credential_id"]):
            raise SuiteError(400, "invalid_credential",
                             "credential_id must match pxsc_<24 hex>")
        return dict(credential)


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Credential 2.0: issue, time bounds, tampering, revocation, lifecycle."""
    import json
    import tempfile
    from pathlib import Path

    from suite.identity import IdentityService

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("credentials self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "credentials self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("credentials self_test failed: %s did not raise" % name)

    with tempfile.TemporaryDirectory(prefix="popopx-suite-credentials-") as tmp:
        db = Database(Path(tmp) / "credentials.db")
        clock = [1_800_000_000_000]
        identity = IdentityService(db, clock=lambda: clock[0])
        identity.register_builtin("chat.popopx", "Popopx Chat", ["user.sync"])
        identity.create_client("cl_acme_app", "Acme App")
        seed_a = bytes(range(32))
        seed_b = bytes(range(32, 64))
        issuer = CredentialIssuer(db, identity, seed_a, clock=lambda: clock[0])
        else_issuer = CredentialIssuer(db, identity, seed_b, clock=lambda: clock[0])

        def request(**overrides: Any) -> Dict[str, Any]:
            body = {
                "client_id": "cl_acme_app",
                "service_id": "chat.popopx",
                "capability_id": "user.sync",
                "audience": "svc.chat.node-1",
                "ttl_ms": 3_600_000,
                "quota": 5,
            }
            body.update(overrides)
            return body

        def craft(credential_id: str, issued_at: int, expires_at: int) -> Dict[str, Any]:
            body = {
                "schema": CREDENTIAL_SCHEMA,
                "credential_id": credential_id,
                "client_id": "cl_acme_app",
                "service_id": "chat.popopx",
                "capability_id": "*",
                "scope": "*",
                "audience": "svc.chat.node-1",
                "quota": 0,
                "issued_at_ms": issued_at,
                "expires_at_ms": expires_at,
            }
            sealed = dict(body)
            sealed["signature"] = _sign_credential(seed_a, body)
            return sealed

        try:
            issued = issuer.issue(request())
            credential = issued["credential"]
            check("credentials.fields_are_exact",
                  set(credential) == set(_FIELDS) | {"signature"})
            check("credentials.credential_id_shape",
                  credential["credential_id"].startswith("pxsc_")
                  and len(credential["credential_id"]) == 29)
            check("credentials.expiry_uses_ttl",
                  credential["expires_at_ms"] - credential["issued_at_ms"] == 3_600_000)
            check("credentials.signature_is_64_bytes",
                  len(b64decode(credential["signature"])) == 64)
            plain = {field: credential[field] for field in _FIELDS}
            check("credentials.body_roundtrips_canonical_json",
                  canonical_json(json.loads(canonical_json(plain))) == canonical_json(plain))

            verified = issuer.verify(credential)
            check("credentials.issue_then_verify", verified["ok"] is True)
            check("credentials.verify_returns_grant_identity",
                  verified["credential_id"] == credential["credential_id"]
                  and verified["client_id"] == "cl_acme_app"
                  and verified["service_id"] == "chat.popopx"
                  and verified["capability_id"] == "user.sync"
                  and verified["audience"] == "svc.chat.node-1"
                  and verified["expires_at_ms"] == credential["expires_at_ms"])
            check("credentials.verify_accepts_matching_audience",
                  issuer.verify(credential, audience="svc.chat.node-1")["ok"] is True)

            tampered = dict(credential)
            tampered["audience"] = "svc.chat.node-2"
            refuses("credentials.tampered_audience_refused", "signature_invalid",
                    lambda: issuer.verify(tampered))
            tampered = dict(credential)
            tampered["quota"] = 6
            refuses("credentials.tampered_quota_refused", "signature_invalid",
                    lambda: issuer.verify(tampered))
            refuses("credentials.audience_mismatch_refused", "audience_mismatch",
                    lambda: issuer.verify(credential, audience="svc.chat.node-2"))
            refuses("credentials.missing_schema_refused", "invalid_credential",
                    lambda: issuer.verify({"credential_id": "pxsc_x"}))
            refuses("credentials.foreign_signer_refused", "signature_invalid",
                    lambda: else_issuer.verify(credential))

            wildcard = issuer.issue(request(capability_id="*"))["credential"]
            check("credentials.wildcard_capability_accepted",
                  issuer.verify(wildcard)["capability_id"] == "*")

            refuses("credentials.unknown_client_refused", "client_unknown",
                    lambda: issuer.issue(request(client_id="cl_missing")))
            identity.create_service({"service_id": "draft.example", "service_name": "Draft"})
            refuses("credentials.inactive_service_refused", "service_not_active",
                    lambda: issuer.issue(request(service_id="draft.example")))
            refuses("credentials.capability_not_offered_refused", "capability_unknown",
                    lambda: issuer.issue(request(capability_id="calendar.write")))
            refuses("credentials.bad_ttl_refused", "invalid_ttl",
                    lambda: issuer.issue(request(ttl_ms=59_999)))
            refuses("credentials.bad_signing_seed_refused", "invalid_signing_key",
                    lambda: CredentialIssuer(db, identity, b"short"))

            short = issuer.issue(request(ttl_ms=60_000))["credential"]
            clock[0] += 60_001
            refuses("credentials.expired_refused", "credential_expired",
                    lambda: issuer.verify(short))
            future = craft("pxsc_%s" % ("0" * 24), clock[0] + 400_000, clock[0] + 460_000)
            refuses("credentials.future_dated_refused", "credential_not_yet_valid",
                    lambda: issuer.verify(future))
            unknown = craft("pxsc_%s" % ("a" * 24), clock[0], clock[0] + 60_000)
            refuses("credentials.unknown_credential_refused", "credential_unknown",
                    lambda: issuer.verify(unknown))

            identity.suspend("chat.popopx")
            refuses("credentials.suspended_service_refused", "service_not_active",
                    lambda: issuer.verify(wildcard))
            identity.activate("chat.popopx")
            check("credentials.verify_against_active_identity_service",
                  issuer.verify(wildcard)["ok"] is True)

            revoked = issuer.revoke(credential["credential_id"])
            check("credentials.revoke_marks_revoked",
                  revoked["status"] == "revoked"
                  and int(revoked["revoked_at_ms"]) == clock[0])
            again = issuer.revoke(credential["credential_id"])
            check("credentials.revoke_is_idempotent",
                  again["status"] == "revoked"
                  and int(again["revoked_at_ms"]) == int(revoked["revoked_at_ms"]))
            refuses("credentials.revoked_refused", "credential_revoked",
                    lambda: issuer.verify(credential))
            refuses("credentials.revoke_unknown_refused", "credential_unknown",
                    lambda: issuer.revoke("pxsc_%s" % ("b" * 24)))
        finally:
            db.close()

    return checks
