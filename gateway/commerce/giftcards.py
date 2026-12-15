# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Bearer gift cards: single-merchant store credit, claimable without an account.

A card is bought like any other product; at fulfilment the merchant node mints
a card row, signs it with the same Ed25519 store identity that signs quotes,
and hands the buyer one plaintext ``claim_secret`` (``pxgc1.<card_id>.<token>``).
Only ``sha256(card_id + ":" + token)`` is stored, so the database alone can
never be replayed into a claim. Claiming atomically wipes the old hash and
binds ``holder_uid`` (a pairwise anonymous id): the giver's copy becomes dead
the instant the receiver's does.

The money never leaves the merchant's books. Every card mirrors its balance in
the POPX-CP ledger under wallet ``giftcard:<card_id>`` — issue, redeem and
restore are always written (merchant liability), independent of the quota
billing switch. Cards are scoped to one ``store_id``; a card presented to a
different merchant is refused, which is the whole compliance boundary: it is
prepaid consumption credit inside one shop, not a cross-merchant token and not
a currency.
"""

import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from commerce import ed25519
from commerce.errors import StoreError

__all__ = ["GiftCardEngine", "CLAIM_PREFIX", "CARD_SCHEMA"]

CLAIM_PREFIX = "pxgc1."
CARD_SCHEMA = "popopx.store.giftcard.v1"
_MAX_AMOUNT_MINOR = 100_000_000  # 1,000,000.00 units — a self-hosted shop, not a bank

_ACTIVE = ("claimed", "partially_redeemed")


def _canonical(value: Dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class GiftCardEngine:
    """Issue, claim, redeem and restore cards against the platform ledger."""

    def __init__(self, db: Database, config: Any = None, *, ledger: Any = None,
                 signer: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
                 verify_key: Optional[Callable[[], bytes]] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.config = config
        self.ledger = ledger
        self.signer = signer
        self.verify_key = verify_key
        self.clock = clock
        self.ttl_days = int(getattr(config, "store_gift_card_ttl_days", 365))

    # ── record & view ───────────────────────────────────────────────────────

    @staticmethod
    def _record(row: Any) -> Dict[str, Any]:
        return {
            "schema": CARD_SCHEMA,
            "card_id": row["card_id"],
            "store_id": row["store_id"],
            "initial_minor": int(row["initial_minor"]),
            "currency": row["currency"],
            "issued_at_ms": int(row["issued_at_ms"]),
            "expires_at_ms": int(row["expires_at_ms"]),
        }

    def signature_valid(self, row: Any) -> Optional[bool]:
        """True/False when a signature and key exist; None when nothing to check."""
        stored = str(row["signature_b64"] or "")
        if not stored:
            return None
        if self.verify_key is None:
            return None
        try:
            return ed25519.verify(
                bytes(self.verify_key()),
                ed25519.canonical_json(self._record(row)),
                ed25519.b64decode(stored),
            )
        except Exception:  # noqa: BLE001 — a malformed signature is simply invalid
            return False

    def card_view(self, row: Any) -> Dict[str, Any]:
        """Everything a bearer may see; never the holder id or the claim hash."""
        return {
            "card_id": row["card_id"],
            "store_id": row["store_id"],
            "denomination_minor": int(row["denomination_minor"]),
            "initial_minor": int(row["initial_minor"]),
            "balance_minor": int(row["balance_minor"]),
            "currency": row["currency"],
            "status": row["status"],
            "claimed": bool(str(row["holder_uid"] or "")),
            "issued_at_ms": int(row["issued_at_ms"]),
            "claimed_at_ms": int(row["claimed_at_ms"] or 0),
            "expires_at_ms": int(row["expires_at_ms"]),
            "signature_valid": self.signature_valid(row),
        }

    def _row(self, card_id: str) -> Optional[Dict[str, Any]]:
        row = self.db.query_one(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,))
        return dict(row) if row is not None else None

    # ── issuance (called inside the order's fulfil transaction) ────────────

    def issue(self, conn: Any, *, store_id: str, order_id: str, amount_minor: int,
              currency: str) -> Dict[str, Any]:
        if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) \
                or not (1 <= amount_minor <= _MAX_AMOUNT_MINOR):
            raise StoreError(400, "invalid_amount",
                             "amount_minor must be an integer 1..%d" % _MAX_AMOUNT_MINOR)
        now = self.clock()
        card_id = "gift_%s" % secrets.token_hex(10)
        token = secrets.token_urlsafe(32)
        claim_secret = "%s%s.%s" % (CLAIM_PREFIX, card_id, token)
        claim_hash = hashlib.sha256(("%s:%s" % (card_id, token)).encode("utf-8")).hexdigest()
        expires_at_ms = now + self.ttl_days * 86_400_000
        record = {
            "schema": CARD_SCHEMA, "card_id": card_id, "store_id": store_id,
            "initial_minor": amount_minor, "currency": currency,
            "issued_at_ms": now, "expires_at_ms": expires_at_ms,
        }
        signature_b64 = ""
        if self.signer is not None:
            signature_b64 = str(self.signer(record).get("signature_b64") or "")
        conn.execute(
            "INSERT INTO store_gift_cards (card_id, store_id, order_id, denomination_minor,"
            " initial_minor, balance_minor, currency, status, claim_hash, holder_uid,"
            " signature_b64, issued_at_ms, claimed_at_ms, expires_at_ms, updated_at_ms)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, 'issued', ?, '', ?, ?, 0, ?, ?)",
            (card_id, store_id, order_id, amount_minor, amount_minor, amount_minor,
             currency, claim_hash, signature_b64, now, expires_at_ms, now),
        )
        issued = self.ledger.gift_card_issue(
            card_id, amount_minor, currency=currency, order_id=order_id,
            detail={"store_id": store_id})
        conn.execute(
            "INSERT INTO store_gift_card_movements (card_id, order_id, kind, amount_minor,"
            " balance_after_minor, ledger_txn_id, created_at_ms)"
            " VALUES (?, ?, 'issue', ?, ?, ?, ?)",
            (card_id, order_id, amount_minor, amount_minor,
             issued["transaction"]["txn_id"], now),
        )
        row = conn.execute(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)).fetchone()
        return {"card": self.card_view(row), "claim_secret": claim_secret}

    # ── claim ───────────────────────────────────────────────────────────────

    def parse_claim_secret(self, claim_secret: Any) -> Any:
        text = str(claim_secret or "").strip()
        parts = text.split(".")
        if len(parts) != 3 or parts[0] != CLAIM_PREFIX[:-1] or len(parts[1]) < 8 \
                or len(parts[2]) < 16:
            raise StoreError(400, "invalid_claim_secret",
                             "claim_secret must look like pxgc1.<card_id>.<token>")
        return parts[1], parts[2]

    def claim(self, claim_secret: Any, pairwise_uid: Any) -> Dict[str, Any]:
        card_id, token = self.parse_claim_secret(claim_secret)
        holder = self._require_uid(pairwise_uid)
        presented = hashlib.sha256(("%s:%s" % (card_id, token)).encode("utf-8")).hexdigest()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)
            ).fetchone()
            if row is None:
                raise StoreError(404, "gift_card_unknown", "no such gift card")
            row = dict(row)
            if not hmac.compare_digest(str(row["claim_hash"] or ""), presented):
                raise StoreError(409, "claim_secret_invalid",
                                 "the claim secret does not match this card")
            if self.signature_valid(row) is False:
                raise StoreError(409, "gift_card_signature_invalid",
                                 "the stored card signature does not verify")
            if row["status"] != "issued":
                raise StoreError(409, "gift_card_not_claimable",
                                 "card is %r, not issued" % row["status"])
            now = self.clock()
            if now > int(row["expires_at_ms"]):
                conn.execute(
                    "UPDATE store_gift_cards SET status = 'expired', updated_at_ms = ?"
                    " WHERE card_id = ? AND status = 'issued'", (now, card_id))
                raise StoreError(409, "gift_card_expired", "the gift card expired")
            changed = conn.execute(
                "UPDATE store_gift_cards SET status = 'claimed', claim_hash = '',"
                " holder_uid = ?, claimed_at_ms = ?, updated_at_ms = ?"
                " WHERE card_id = ? AND status = 'issued' AND claim_hash = ?",
                (holder, now, now, card_id, presented),
            ).rowcount
            if changed != 1:
                raise StoreError(409, "gift_card_not_claimable",
                                 "the card was claimed concurrently")
            claimed = conn.execute(
                "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)).fetchone()
        return self.card_view(claimed)

    # ── redemption & restore (inside the order transaction) ────────────────

    @staticmethod
    def _require_uid(value: Any) -> str:
        text = str(value or "").strip()
        if not re.match(r"^[A-Za-z0-9_\-]{8,128}$", text):
            raise StoreError(400, "invalid_pairwise_uid",
                             "pairwise_uid must be 8..128 chars of [A-Za-z0-9_-]")
        return text

    def _require_holder(self, conn: Any, card_id: str, holder_uid: str,
                        store_id: str) -> Dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)
        ).fetchone()
        if row is None:
            raise StoreError(404, "gift_card_unknown", "no such gift card")
        row = dict(row)
        if str(row["store_id"]) != str(store_id):
            raise StoreError(409, "gift_card_store_mismatch",
                             "the card belongs to another store; store credit does not travel")
        if not hmac.compare_digest(str(row["holder_uid"] or ""), self._require_uid(holder_uid)):
            raise StoreError(403, "gift_card_not_holder",
                             "the card is claimed by another holder")
        return row

    def redeem(self, conn: Any, *, card_id: str, holder_uid: str, store_id: str,
               amount_minor: int, order_id: str) -> Dict[str, Any]:
        if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) \
                or amount_minor <= 0:
            raise StoreError(400, "invalid_amount", "amount_minor must be a positive integer")
        row = self._require_holder(conn, card_id, holder_uid, store_id)
        now = self.clock()
        if row["status"] == "revoked":
            raise StoreError(409, "gift_card_revoked", "the gift card was revoked")
        if row["status"] == "depleted":
            raise StoreError(409, "gift_card_depleted", "the gift card balance is zero")
        if now > int(row["expires_at_ms"]):
            if row["status"] in _ACTIVE:
                conn.execute(
                    "UPDATE store_gift_cards SET status = 'expired', updated_at_ms = ?"
                    " WHERE card_id = ?", (now, card_id))
            raise StoreError(409, "gift_card_expired", "the gift card expired")
        if row["status"] not in _ACTIVE:
            raise StoreError(409, "gift_card_not_claimed",
                             "claim the card before spending it")
        if int(row["balance_minor"]) < amount_minor:
            raise StoreError(409, "gift_card_insufficient",
                             "balance %d < %d requested"
                             % (int(row["balance_minor"]), amount_minor))
        try:
            redeemed = self.ledger.gift_card_redeem(
                card_id, amount_minor, order_id=order_id, currency=str(row["currency"]),
                detail={"store_id": row["store_id"]})
        except Exception as exc:  # LedgerError and friends become store refusals
            if getattr(exc, "code", "") == "insufficient_card_balance":
                raise StoreError(409, "gift_card_insufficient", str(exc)) from None
            if getattr(exc, "code", "") == "idempotency_conflict":
                raise StoreError(409, "gift_card_order_reused", str(exc)) from None
            raise
        balance = int(row["balance_minor"]) - amount_minor
        status = "depleted" if balance == 0 else "partially_redeemed"
        changed = conn.execute(
            "UPDATE store_gift_cards SET balance_minor = ?, status = ?, updated_at_ms = ?"
            " WHERE card_id = ? AND balance_minor >= ?",
            (balance, status, now, card_id, amount_minor),
        ).rowcount
        if changed != 1:
            raise StoreError(409, "gift_card_insufficient",
                             "the card balance moved under us")
        conn.execute(
            "INSERT INTO store_gift_card_movements (card_id, order_id, kind, amount_minor,"
            " balance_after_minor, ledger_txn_id, created_at_ms)"
            " VALUES (?, ?, 'redeem', ?, ?, ?, ?)",
            (card_id, order_id, amount_minor, balance,
             redeemed["transaction"]["txn_id"], now),
        )
        updated = conn.execute(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)).fetchone()
        return self.card_view(updated)

    def restore(self, conn: Any, *, card_id: str, order_id: str,
                amount_minor: Optional[int] = None) -> Dict[str, Any]:
        """Reverse this order's redemption onto the same card; idempotent."""
        row = conn.execute(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)
        ).fetchone()
        if row is None:
            raise StoreError(404, "gift_card_unknown", "no such gift card")
        row = dict(row)
        redeem_movement = conn.execute(
            "SELECT * FROM store_gift_card_movements WHERE order_id = ? AND kind = 'redeem'"
            " AND card_id = ?", (order_id, card_id),
        ).fetchone()
        if redeem_movement is None:
            raise StoreError(409, "gift_card_redeem_required",
                             "order %r never redeemed this card" % order_id)
        amount = int(redeem_movement["amount_minor"])
        if amount_minor is not None and int(amount_minor) != amount:
            raise StoreError(409, "gift_card_amount_mismatch",
                             "order %r redeemed %d, restore asked %d"
                             % (order_id, amount, int(amount_minor)))
        already = conn.execute(
            "SELECT COUNT(*) FROM store_gift_card_movements WHERE order_id = ?"
            " AND kind = 'refund' AND card_id = ?", (order_id, card_id),
        ).fetchone()[0]
        if int(already or 0):
            return {"card": self.card_view(row), "ledger_txn_id": ""}
        if row["status"] == "revoked":
            raise StoreError(409, "gift_card_revoked",
                             "the card was revoked; refund the order outside the card")
        refunded = self.ledger.gift_card_refund(
            card_id, amount, order_id=order_id, currency=str(row["currency"]),
            reason="order refunded")
        now = self.clock()
        balance = int(row["balance_minor"]) + amount
        if balance > int(row["initial_minor"]):
            raise StoreError(409, "gift_card_balance_overflow",
                             "restore would exceed the issued amount")
        if now > int(row["expires_at_ms"]):
            status = "expired"
        elif balance == int(row["initial_minor"]):
            status = "claimed"
        else:
            status = "partially_redeemed"
        conn.execute(
            "UPDATE store_gift_cards SET balance_minor = ?, status = ?, updated_at_ms = ?"
            " WHERE card_id = ?", (balance, status, now, card_id),
        )
        conn.execute(
            "INSERT INTO store_gift_card_movements (card_id, order_id, kind, amount_minor,"
            " balance_after_minor, ledger_txn_id, created_at_ms)"
            " VALUES (?, ?, 'refund', ?, ?, ?, ?)",
            (card_id, order_id, amount, balance, refunded["transaction"]["txn_id"], now),
        )
        updated = conn.execute(
            "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)).fetchone()
        return {"card": self.card_view(updated),
                "ledger_txn_id": str(refunded["transaction"]["txn_id"])}

    # ── admin ───────────────────────────────────────────────────────────────

    def list_cards(self, *, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 500))
        if status:
            rows = self.db.query(
                "SELECT * FROM store_gift_cards WHERE status = ?"
                " ORDER BY issued_at_ms DESC LIMIT ?", (str(status), limit))
        else:
            rows = self.db.query(
                "SELECT * FROM store_gift_cards ORDER BY issued_at_ms DESC LIMIT ?", (limit,))
        return [self.card_view(row) for row in rows]

    def revoke(self, card_id: str) -> Dict[str, Any]:
        """Kill a card. Only a zero balance may be revoked — no money may vanish."""
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)).fetchone()
            if row is None:
                raise StoreError(404, "gift_card_unknown", "no such gift card")
            if int(row["balance_minor"]) != 0:
                raise StoreError(409, "gift_card_balance_outstanding",
                                 "redeem or refund the %d remaining first"
                                 % int(row["balance_minor"]))
            conn.execute(
                "UPDATE store_gift_cards SET status = 'revoked', claim_hash = '',"
                " updated_at_ms = ? WHERE card_id = ?", (self.clock(), card_id))
            updated = conn.execute(
                "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,)).fetchone()
        return self.card_view(updated)

    def movements(self, card_id: str) -> List[Dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM store_gift_card_movements WHERE card_id = ? ORDER BY movement_id",
            (card_id,))
        return [dict(row) for row in rows]


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Issue → claim → partial redeem → restore, against the real ledger."""
    import tempfile
    from pathlib import Path

    from app.billing_service import PlatformLedger

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("giftcard self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except StoreError as exc:
            if exc.code != code:
                raise AssertionError(
                    "giftcard self_test: %s raised %r, expected %r" % (name, exc.code, code)
                ) from None
        else:
            raise AssertionError("giftcard self_test: %s was accepted" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-giftcard-") as tmp:
        db = Database(Path(tmp) / "giftcards.db")
        try:
            secret = bytes(range(32))
            public = ed25519.public_key(secret)

            def signer(payload: Dict[str, Any]) -> Dict[str, Any]:
                raw = ed25519.canonical_json(payload)
                return {"signature_b64": ed25519.b64encode(ed25519.sign(secret, raw))}

            ledger = PlatformLedger(db)
            engine = GiftCardEngine(db, None, ledger=ledger, signer=signer,
                                    verify_key=lambda: public)
            store = "store_selftest0000000000001"

            with db.transaction() as conn:
                issued = engine.issue(conn, store_id=store, order_id="ord_gift_1",
                                      amount_minor=20000, currency="USD")
            card = issued["card"]
            secret_text = issued["claim_secret"]
            check("issue_returns_the_card_and_a_one_time_secret",
                  card["balance_minor"] == 20000 and card["status"] == "issued"
                  and secret_text.startswith(CLAIM_PREFIX + card["card_id"] + "."))
            check("the_database_stores_only_the_hash",
                  db.scalar("SELECT claim_hash FROM store_gift_cards WHERE card_id = ?",
                            (card["card_id"],)) != secret_text.split(".")[-1])
            check("the_card_signature_verifies", card["signature_valid"] is True)
            check("the_issued_balance_mirrors_the_ledger_wallet",
                  ledger.wallet(ledger.gift_card_wallet_id(card["card_id"]))["available_minor"]
                  == 20000)

            refuses("a_tampered_secret_is_refused", "claim_secret_invalid",
                    lambda: engine.claim(secret_text[:-4] + "AAAA", "pw_holder_alpha"))
            claimed = engine.claim(secret_text, "pw_holder_alpha")
            check("claim_binds_the_holder",
                  claimed["status"] == "claimed" and claimed["claimed"]
                  and db.scalar("SELECT holder_uid FROM store_gift_cards WHERE card_id = ?",
                                (card["card_id"],)) == "pw_holder_alpha")
            refuses("the_secret_cannot_be_claimed_twice", "claim_secret_invalid",
                    lambda: engine.claim(secret_text, "pw_holder_beta"))
            refuses("a_non_holder_cannot_spend", "gift_card_not_holder",
                    lambda: _redeem(db, engine, card["card_id"], "pw_holder_beta",
                                    store, 100, "ord_gift_x"))

            with db.transaction() as conn:
                after = engine.redeem(conn, card_id=card["card_id"],
                                      holder_uid="pw_holder_alpha", store_id=store,
                                      amount_minor=12000, order_id="ord_gift_2")
            check("a_partial_redeem_leaves_the_remainder",
                  after["balance_minor"] == 8000 and after["status"] == "partially_redeemed")
            refuses("redemption_beyond_the_balance_is_refused", "gift_card_insufficient",
                    lambda: _redeem(db, engine, card["card_id"], "pw_holder_alpha",
                                    store, 8001, "ord_gift_x2"))
            refuses("a_foreign_store_cannot_take_the_card", "gift_card_store_mismatch",
                    lambda: _redeem(db, engine, card["card_id"], "pw_holder_alpha",
                                    "store_other00000000000000001", 1000, "ord_gift_x3"))

            with db.transaction() as conn:
                restored = engine.restore(conn, card_id=card["card_id"],
                                          order_id="ord_gift_2")
            check("a_restore_puts_the_money_back_exactly",
                  restored["card"]["balance_minor"] == 20000
                  and restored["card"]["status"] == "claimed"
                  and restored["ledger_txn_id"] != "")
            with db.transaction() as conn:
                engine.restore(conn, card_id=card["card_id"], order_id="ord_gift_2")
            check("a_second_restore_is_a_no_op",
                  db.scalar("SELECT balance_minor FROM store_gift_cards WHERE card_id = ?",
                            (card["card_id"],)) == 20000
                  and db.scalar("SELECT COUNT(*) FROM store_gift_card_movements"
                                " WHERE order_id = 'ord_gift_2' AND kind = 'refund'") == 1)

            with db.transaction() as conn:
                spent = engine.redeem(conn, card_id=card["card_id"],
                                      holder_uid="pw_holder_alpha", store_id=store,
                                      amount_minor=20000, order_id="ord_gift_3")
            check("a_full_redeem_depletes_the_card",
                  spent["balance_minor"] == 0 and spent["status"] == "depleted")
            check("the_ledger_wallet_tracks_the_card_to_zero",
                  ledger.wallet(ledger.gift_card_wallet_id(card["card_id"]))["available_minor"]
                  == 0)
            refuses("a_revoked_card_cannot_be_restored_into", "gift_card_revoked",
                    lambda: _revoke_then_restore(db, engine, card["card_id"]))
            check("the_ledger_chain_stays_valid_everywhere", ledger.verify_chain())
            debits = int(ledger.summary()["debits_minor"])
            credits = int(ledger.summary()["credits_minor"])
            check("every_card_movement_balanced_debits_against_credits",
                  debits == credits and debits > 0)
        finally:
            db.close()
    return checks


def _redeem(db: Any, engine: GiftCardEngine, card_id: str, uid: str, store: str,
            amount: int, order_id: str) -> None:
    with db.transaction() as conn:
        engine.redeem(conn, card_id=card_id, holder_uid=uid, store_id=store,
                      amount_minor=amount, order_id=order_id)


def _revoke_then_restore(db: Any, engine: GiftCardEngine, card_id: str) -> None:
    engine.revoke(card_id)
    with db.transaction() as conn:
        engine.restore(conn, card_id=card_id, order_id="ord_gift_3")
