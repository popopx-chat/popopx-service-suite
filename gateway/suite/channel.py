# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""S7 secure channel — layered HKDF keyring (identity -> session -> epoch).

Three HKDF-SHA256 steps build the keyring: the gateway's master secret derives
a per-principal *identity key*; the initiator's identity key, salted with the
channel session id, derives a *session key*; the session key, salted with the
epoch number, derives an *epoch key*. Only SHA-256 fingerprints of those keys
are persisted (``suite_channel_epochs``); the raw bytes go back to the caller
and are never written down. Rotation retires the current epoch but keeps it
derivable, so a frame sealed just before a rotation still opens afterwards;
revocation is immediate and wins over that retired-epoch allowance; a closed,
revoked or expired session derives nothing at all.

Honest threat model: the *gateway process itself holds the master secret*, and
both endpoints derive the same material from it. This layer is therefore not a
claim that the server cannot decrypt — it cannot make that claim, because the
server can derive every key. What the keyring adds is rotation and revocation
discipline: per-principal, per-session and per-epoch separation, persisted
fingerprint commitments that detect a wrong master secret without storing any
key, bounded epoch lifetimes, and an immediate refusal after revocation. It is
layered in front of the endpoints; the shipped ``popopx.channel.enc.v1`` wire
envelope is untouched, and sealing/opening stays in ``app.crypto_service``.
"""

import hashlib
import hmac
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from suite.errors import SuiteError

__all__ = [
    "ChannelManager",
    "CHANNEL_KINDS",
    "EPOCH_STATES",
    "SESSION_STATES",
    "hkdf_sha256",
]

CHANNEL_KINDS = ("user_service", "service_service", "private")
EPOCH_STATES = ("active", "retired", "revoked")
SESSION_STATES = ("active", "closed", "revoked", "expired")

_IDENTITY_SALT = b"popopx.suite.channel.identity.v1"
_SESSION_INFO = b"session"
_EPOCH_INFO = b"epoch"
_HASH_BYTES = 32
_HKDF_MAX_BYTES = 255 * _HASH_BYTES
_MIN_MASTER_BYTES = 16
_TTL_MIN_MS = 60 * 1000
_TTL_MAX_MS = 30 * 24 * 3600 * 1000
_PRINCIPAL_ID = re.compile(r"^[A-Za-z0-9_.:-]{3,128}$")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256, hand-rolled on ``hmac``/``hashlib``.

    ``extract`` condenses the input keying material into a pseudorandom key;
    ``expand`` stretches it to ``length`` bytes (at most 255 SHA-256 blocks,
    i.e. 8160 bytes). An empty salt means the RFC's "HashLen zeros" default.
    """
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("length must be an integer")
    if length < 0 or length > _HKDF_MAX_BYTES:
        raise ValueError("length must be within 0..%d" % _HKDF_MAX_BYTES)
    for name, value in (("ikm", ikm), ("salt", salt), ("info", info)):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            raise TypeError("%s must be bytes" % name)
    ikm = bytes(ikm)
    salt = bytes(salt)
    info = bytes(info)
    if not salt:
        salt = b"\x00" * _HASH_BYTES
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = bytearray()
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes((counter,)), hashlib.sha256).digest()
        output += block
        counter += 1
    return bytes(output[:length])


def _fingerprint(key: bytes) -> str:
    """The only representation of a key that is ever persisted."""
    return hashlib.sha256(key).hexdigest()


def _principal(value: Any, field: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not _PRINCIPAL_ID.match(text):
        raise SuiteError(
            400, "invalid_%s" % field,
            "%s must match [A-Za-z0-9_.:-]{3,128}" % field,
        )
    return text


class ChannelManager:
    """Layered channel keys with persisted fingerprints, rotation and revocation."""

    def __init__(self, db: Database, master_secret: bytes, *,
                 clock: Callable[[], int] = now_ms) -> None:
        if not isinstance(master_secret, (bytes, bytearray, memoryview)):
            raise SuiteError(400, "invalid_master_secret", "master_secret must be bytes")
        if len(master_secret) < _MIN_MASTER_BYTES:
            raise SuiteError(
                400, "invalid_master_secret",
                "master_secret must be at least %d bytes" % _MIN_MASTER_BYTES,
            )
        self.db = db
        self.master_secret = bytes(master_secret)
        self.clock = clock

    # ── sessions ────────────────────────────────────────────────────────────

    def open_session(self, channel_kind: Any, initiator_id: Any, responder_id: Any, *,
                     ttl_ms: int = 3600_000) -> Dict[str, Any]:
        """Open a layered channel and return its ids and fingerprint commitments.

        Both endpoints can derive the same material because both hold the
        master secret; only the initiator's identity key feeds the session key,
        while the responder's identity fingerprint is recorded alongside so a
        responder handed a foreign channel id can be told apart. Raw keys never
        touch the database — only the three SHA-256 fingerprints do.
        """
        if not isinstance(channel_kind, str) or channel_kind.strip() not in CHANNEL_KINDS:
            raise SuiteError(
                400, "invalid_channel_kind",
                "channel_kind must be one of %s" % ", ".join(CHANNEL_KINDS),
            )
        kind = channel_kind.strip()
        initiator = _principal(initiator_id, "initiator_id")
        responder = _principal(responder_id, "responder_id")
        if isinstance(ttl_ms, bool) or not isinstance(ttl_ms, int):
            raise SuiteError(400, "invalid_ttl", "ttl_ms must be an integer")
        if ttl_ms < _TTL_MIN_MS or ttl_ms > _TTL_MAX_MS:
            raise SuiteError(
                400, "invalid_ttl",
                "ttl_ms must be within %d..%d" % (_TTL_MIN_MS, _TTL_MAX_MS),
            )
        ts = self.clock()
        channel_id = "sch_%s" % secrets.token_hex(12)
        channel_session_id = "scs_%s" % secrets.token_hex(12)
        identity_key = self._identity_key(initiator)
        session_key = self._session_key(initiator, channel_session_id)
        epoch_key = self._epoch_key(session_key, 1)
        identity_fp = _fingerprint(identity_key)
        session_fp = _fingerprint(session_key)
        epoch_fp = _fingerprint(epoch_key)
        responder_fp = _fingerprint(self._identity_key(responder))
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO suite_channel_sessions (channel_session_id, channel_kind,"
                " initiator_id, responder_id, channel_id, epoch, state, issued_at_ms,"
                " expires_at_ms) VALUES (?, ?, ?, ?, ?, 1, 'active', ?, ?)",
                (channel_session_id, kind, initiator, responder, channel_id,
                 ts, ts + ttl_ms),
            )
            conn.execute(
                "INSERT INTO suite_channel_epochs (channel_id, epoch, session_id,"
                " identity_fingerprint, session_fingerprint, epoch_fingerprint, status,"
                " created_at_ms, retired_at_ms)"
                " VALUES (?, 1, ?, ?, ?, ?, 'active', ?, NULL)",
                (channel_id, channel_session_id, identity_fp, session_fp, epoch_fp, ts),
            )
        return {
            "channel_id": channel_id,
            "channel_session_id": channel_session_id,
            "channel_kind": kind,
            "initiator_id": initiator,
            "responder_id": responder,
            "state": "active",
            "epoch": 1,
            "issued_at_ms": ts,
            "expires_at_ms": ts + ttl_ms,
            "fingerprints": {
                "identity": identity_fp,
                "session": session_fp,
                "epoch": epoch_fp,
            },
            "responder_fingerprint": responder_fp,
        }

    def get_session(self, channel_session_id: Any) -> Dict[str, Any]:
        """Row dict for one channel session; a lapsed session is marked expired."""
        return self._session_row(channel_session_id, require_active=False)

    def sessions(self, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        rows = self.db.query(
            "SELECT * FROM suite_channel_sessions ORDER BY issued_at_ms DESC,"
            " channel_session_id LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in rows]

    def close_session(self, channel_session_id: Any, *, revoke: bool = False) -> Dict[str, Any]:
        """Close (or revoke) a session; either way every epoch is revoked."""
        text = str(channel_session_id or "").strip()
        row = self.db.query_one(
            "SELECT * FROM suite_channel_sessions WHERE channel_session_id = ?", (text,)
        )
        if row is None:
            raise SuiteError(404, "session_unknown",
                             "channel session %r does not exist" % text)
        with self.db.transaction() as conn:
            if revoke:
                conn.execute(
                    "UPDATE suite_channel_sessions SET state = 'revoked'"
                    " WHERE channel_session_id = ?", (text,),
                )
            else:
                conn.execute(
                    "UPDATE suite_channel_sessions SET state = 'closed'"
                    " WHERE channel_session_id = ? AND state NOT IN ('closed','revoked')",
                    (text,),
                )
            conn.execute(
                "UPDATE suite_channel_epochs SET status = 'revoked'"
                " WHERE channel_id = ? AND status != 'revoked'",
                (row["channel_id"],),
            )
        return self.get_session(text)

    # ── derivation ──────────────────────────────────────────────────────────

    def derive_session_key(self, channel_session_id: Any) -> Dict[str, Any]:
        """Rederive the session key; the persisted fingerprint is the commitment."""
        session = self._session_row(channel_session_id)
        key = self._session_key(session["initiator_id"], session["channel_session_id"])
        fingerprint = _fingerprint(key)
        row = self.db.query_one(
            "SELECT session_fingerprint FROM suite_channel_epochs"
            " WHERE channel_id = ? ORDER BY epoch DESC LIMIT 1",
            (session["channel_id"],),
        )
        if row is not None and row["session_fingerprint"] != fingerprint:
            raise SuiteError(
                409, "master_secret_mismatch",
                "the master secret does not reproduce this channel's session commitment",
            )
        return {"session_key": key, "fingerprint": fingerprint}

    def derive_epoch_key(self, channel_session_id: Any, *,
                         epoch: Optional[int] = None) -> Dict[str, Any]:
        """Derive (or re-derive) an epoch key.

        ``retired`` epochs stay derivable on purpose: frames sealed under an
        old epoch must open after rotation, so callers use retired keys for
        decryption only and never for sealing new frames. ``revoked`` epochs
        are refused outright — revocation wins over the retired allowance —
        and so is every epoch of a closed, revoked or expired session.
        """
        session = self._session_row(channel_session_id)
        resolved = int(session["epoch"]) if epoch is None else self._epoch_number(epoch)
        row = self._epoch_row(session["channel_id"], resolved)
        if row["status"] == "revoked":
            raise SuiteError(409, "epoch_revoked",
                             "epoch %d of %r was revoked"
                             % (resolved, session["channel_id"]))
        session_key = self._session_key(session["initiator_id"],
                                        session["channel_session_id"])
        key = self._epoch_key(session_key, resolved)
        fingerprint = _fingerprint(key)
        if fingerprint != row["epoch_fingerprint"]:
            raise SuiteError(
                409, "master_secret_mismatch",
                "the master secret does not reproduce this channel's epoch commitment",
            )
        return {"epoch_key": key, "epoch": resolved, "fingerprint": fingerprint}

    def active_epoch(self, channel_session_id: Any) -> int:
        """The session's current epoch marker (moved forward by ``rotate_epoch``)."""
        session = self._session_row(channel_session_id)
        return int(session["epoch"])

    # ── rotation and revocation ─────────────────────────────────────────────

    def rotate_epoch(self, channel_session_id: Any) -> Dict[str, Any]:
        """Retire the active epoch and open the next one; old frames still open."""
        session = self._session_row(channel_session_id)
        channel_id = session["channel_id"]
        next_epoch = int(session["epoch"]) + 1
        ts = self.clock()
        identity_fp = _fingerprint(self._identity_key(session["initiator_id"]))
        session_key = self._session_key(session["initiator_id"],
                                        session["channel_session_id"])
        session_fp = _fingerprint(session_key)
        epoch_key = self._epoch_key(session_key, next_epoch)
        epoch_fp = _fingerprint(epoch_key)
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_channel_epochs SET status = 'retired', retired_at_ms = ?"
                " WHERE channel_id = ? AND status = 'active'",
                (ts, channel_id),
            )
            conn.execute(
                "INSERT INTO suite_channel_epochs (channel_id, epoch, session_id,"
                " identity_fingerprint, session_fingerprint, epoch_fingerprint, status,"
                " created_at_ms, retired_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NULL)",
                (channel_id, next_epoch, session["channel_session_id"], identity_fp,
                 session_fp, epoch_fp, ts),
            )
            conn.execute(
                "UPDATE suite_channel_sessions SET epoch = ? WHERE channel_session_id = ?",
                (next_epoch, session["channel_session_id"]),
            )
        return {"epoch": next_epoch, "fingerprint": epoch_fp}

    def revoke_epoch(self, channel_session_id: Any, epoch: Any) -> Dict[str, Any]:
        """Revoke one epoch; a revoked epoch can never derive again, even if retired."""
        session = self._session_row(channel_session_id, require_active=False)
        number = self._epoch_number(epoch)
        row = self._epoch_row(session["channel_id"], number)
        if row["status"] != "revoked":
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE suite_channel_epochs SET status = 'revoked'"
                    " WHERE channel_id = ? AND epoch = ?",
                    (session["channel_id"], number),
                )
        return {
            "channel_id": session["channel_id"],
            "channel_session_id": session["channel_session_id"],
            "epoch": number,
            "status": "revoked",
        }

    # ── internals ───────────────────────────────────────────────────────────

    def _identity_key(self, principal_id: str) -> bytes:
        return hkdf_sha256(
            self.master_secret, _IDENTITY_SALT, principal_id.encode("utf-8"), _HASH_BYTES
        )

    def _session_key(self, initiator_id: str, channel_session_id: str) -> bytes:
        return hkdf_sha256(
            self._identity_key(initiator_id),
            channel_session_id.encode("utf-8"),
            _SESSION_INFO,
            _HASH_BYTES,
        )

    def _epoch_key(self, session_key: bytes, epoch: int) -> bytes:
        return hkdf_sha256(
            session_key, ("%d" % epoch).encode("ascii"), _EPOCH_INFO, _HASH_BYTES
        )

    def _session_row(self, channel_session_id: Any, *,
                     require_active: bool = True) -> Dict[str, Any]:
        text = str(channel_session_id or "").strip()
        row = self.db.query_one(
            "SELECT * FROM suite_channel_sessions WHERE channel_session_id = ?", (text,)
        )
        if row is None:
            raise SuiteError(404, "session_unknown",
                             "channel session %r does not exist" % text)
        session = dict(row)
        expires = session.get("expires_at_ms")
        if session["state"] == "active" and expires is not None and int(expires) <= self.clock():
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE suite_channel_sessions SET state = 'expired'"
                    " WHERE channel_session_id = ? AND state = 'active'", (text,),
                )
            session["state"] = "expired"
        if require_active and session["state"] != "active":
            raise SuiteError(401, "session_inactive",
                             "channel session %r is %s" % (text, session["state"]))
        return session

    def _epoch_row(self, channel_id: str, epoch: int) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_channel_epochs WHERE channel_id = ? AND epoch = ?",
            (channel_id, epoch),
        )
        if row is None:
            raise SuiteError(404, "epoch_unknown",
                             "channel %r has no epoch %d" % (channel_id, epoch))
        return dict(row)

    def _epoch_number(self, epoch: Any) -> int:
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            raise SuiteError(400, "invalid_epoch", "epoch must be an integer")
        if epoch < 1:
            raise SuiteError(400, "invalid_epoch", "epoch must be >= 1")
        return epoch


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """S7 channel keyring: RFC vector, layering, rotation, revocation, expiry."""
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("channel self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "channel self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("channel self_test failed: %s did not raise" % name)

    # RFC 5869 Test Case 1, verbatim.
    okm = hkdf_sha256(
        bytes.fromhex("0b" * 22),
        bytes.fromhex("000102030405060708090a0b0c"),
        bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    check(
        "channel.rfc5869_vector",
        okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                     "34007208d5b887185865",
    )

    with tempfile.TemporaryDirectory(prefix="popopx-suite-channel-") as tmp:
        db = Database(Path(tmp) / "channel.db")
        clock = [1_800_000_000_000]
        refuses("channel.refuses_short_master", "invalid_master_secret",
                lambda: ChannelManager(db, b"0123456789abcde", clock=lambda: clock[0]))
        manager = ChannelManager(
            db, b"popopx-suite-channel-test-master-key", clock=lambda: clock[0]
        )
        try:
            refuses("channel.refuses_invalid_kind", "invalid_channel_kind",
                    lambda: manager.open_session("broadcast", "alice", "svc.alpha"))
            refuses("channel.refuses_invalid_ttl", "invalid_ttl",
                    lambda: manager.open_session("private", "alice", "svc.alpha",
                                                 ttl_ms=59_999))

            opened = manager.open_session("user_service", "alice", "svc.alpha")
            sid = opened["channel_session_id"]
            cid = opened["channel_id"]
            check("channel.session_opens_active",
                  opened["state"] == "active" and opened["epoch"] == 1
                  and sid.startswith("scs_") and cid.startswith("sch_"))

            identity = manager._identity_key("alice")
            check("channel.identity_key_deterministic",
                  identity == manager._identity_key("alice") and len(identity) == 32)
            check("channel.identity_key_principal_separated",
                  identity != manager._identity_key("svc.alpha"))

            session_key = manager._session_key("alice", sid)
            epoch_key = manager._epoch_key(session_key, 1)
            expected = {
                "identity": _fingerprint(identity),
                "session": _fingerprint(session_key),
                "epoch": _fingerprint(epoch_key),
            }
            check("channel.fingerprints_match_rederivation",
                  opened["fingerprints"] == expected)
            check("channel.responder_fingerprint_recorded",
                  opened["responder_fingerprint"]
                  == _fingerprint(manager._identity_key("svc.alpha"))
                  and opened["responder_fingerprint"] != expected["identity"])

            persisted = db.query_one(
                "SELECT * FROM suite_channel_epochs WHERE channel_id = ? AND epoch = 1",
                (cid,),
            )
            check("channel.persisted_fingerprints_match",
                  persisted is not None and persisted["status"] == "active"
                  and persisted["identity_fingerprint"] == expected["identity"]
                  and persisted["session_fingerprint"] == expected["session"]
                  and persisted["epoch_fingerprint"] == expected["epoch"])

            other = manager.open_session("service_service", "alice", "svc.beta")
            first_key = manager.derive_session_key(sid)
            second_key = manager.derive_session_key(other["channel_session_id"])
            check("channel.session_keys_differ_across_sessions",
                  first_key["session_key"] != second_key["session_key"])
            check("channel.session_key_yields_epoch_key",
                  manager._epoch_key(first_key["session_key"], 1) == epoch_key
                  and first_key["fingerprint"] == expected["session"])

            before = manager.active_epoch(sid)
            rotated = manager.rotate_epoch(sid)
            check("channel.active_epoch_moves_1_to_2",
                  before == 1 and manager.active_epoch(sid) == 2
                  and rotated["epoch"] == 2)
            retired_row = db.query_one(
                "SELECT * FROM suite_channel_epochs WHERE channel_id = ? AND epoch = 1",
                (cid,),
            )
            check("channel.rotation_retires_previous",
                  retired_row["status"] == "retired"
                  and retired_row["retired_at_ms"] == clock[0])

            stale = manager.derive_epoch_key(sid, epoch=1)
            check("channel.retired_epoch_still_derives",
                  stale["epoch"] == 1 and stale["epoch_key"] == epoch_key)
            current = manager.derive_epoch_key(sid)
            check("channel.epoch_key_changes_after_rotate",
                  current["epoch_key"] != stale["epoch_key"])
            check("channel.epoch2_fingerprints_differ",
                  current["fingerprint"] == rotated["fingerprint"]
                  and current["fingerprint"] != stale["fingerprint"])

            manager.revoke_epoch(sid, 1)
            refuses("channel.revocation_wins_over_retired", "epoch_revoked",
                    lambda: manager.derive_epoch_key(sid, epoch=1))
            manager.revoke_epoch(sid, 2)
            refuses("channel.revoked_active_epoch_blocks", "epoch_revoked",
                    lambda: manager.derive_epoch_key(sid))

            refuses("channel.unknown_epoch_404", "epoch_unknown",
                    lambda: manager.derive_epoch_key(other["channel_session_id"], epoch=9))

            closed = manager.close_session(sid)
            check("channel.close_marks_closed", closed["state"] == "closed")
            statuses = {
                row["status"]
                for row in db.query(
                    "SELECT status FROM suite_channel_epochs WHERE channel_id = ?", (cid,)
                )
            }
            check("channel.close_revokes_all_epochs", statuses == {"revoked"})
            refuses("channel.closed_session_blocks_derive", "session_inactive",
                    lambda: manager.derive_epoch_key(sid))
            killed = manager.close_session(other["channel_session_id"], revoke=True)
            check("channel.close_revoke_sets_revoked", killed["state"] == "revoked")

            refuses("channel.unknown_session_404", "session_unknown",
                    lambda: manager.derive_session_key("scs_%s" % ("0" * 24)))

            kinds = {}
            for kind in CHANNEL_KINDS:
                kinds[kind] = manager.open_session(kind, "alice", "svc.kinds")
            check("channel.kind_user_service",
                  kinds["user_service"]["channel_kind"] == "user_service"
                  and kinds["user_service"]["state"] == "active")
            check("channel.kind_service_service",
                  kinds["service_service"]["channel_kind"] == "service_service"
                  and kinds["service_service"]["state"] == "active")
            check("channel.kind_private",
                  kinds["private"]["channel_kind"] == "private"
                  and kinds["private"]["state"] == "active")

            foreign = ChannelManager(
                db, b"foreign-master-secret-0123456789", clock=lambda: clock[0]
            )
            refuses("channel.foreign_master_refused", "master_secret_mismatch",
                    lambda: foreign.derive_epoch_key(
                        kinds["private"]["channel_session_id"]))

            listed = manager.sessions(limit=100)
            check("channel.sessions_listed",
                  len(listed) >= 4
                  and all("channel_session_id" in row for row in listed))

            dying = manager.open_session("private", "alice", "svc.dying", ttl_ms=60_000)
            clock[0] += 60_001
            refuses("channel.session_expiry_blocks_derive", "session_inactive",
                    lambda: manager.derive_session_key(dying["channel_session_id"]))
            check("channel.expired_session_marked",
                  manager.get_session(dying["channel_session_id"])["state"] == "expired")
        finally:
            db.close()

    return checks
