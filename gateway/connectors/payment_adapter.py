# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Payment gateway adapter with POPX-CP settlement.

One checkout is five facts and no card data: the session id, the merchant's
amount and currency, how many POPX-CP it buys (or which plan it activates), the
merchant's hosted checkout link, and an expiry. The card the follower sees is
built from those facts; the phone opens the merchant's page and this gateway
never sees a PAN, a CVC, a cardholder name or a billing address — there is no
column to put one in.

``POST /api/v1/connectors/payment/webhook`` is a **public** route (a payment
provider cannot hold the operator's admin token), so its authentication *is*
the signature:

* ``Stripe-Signature: t=<unix-seconds>,v1=<hex>`` or
  ``X-Popopx-Signature: t=<ms>,v1=<hex>``, HMAC-SHA256 over
  ``"<t>." + exact body bytes``;
* the timestamp is inside the signed bytes and outside a five-minute window is
  refused, so a captured "payment succeeded" cannot be replayed later;
* the event id is a primary key in ``payment_events``, and the POPX-CP grant is
  keyed by the *session* id, so even a provider retrying with a fresh event id
  cannot credit twice.

Refunds are the reverse movement: ``POST /api/v1/admin/connectors/payment/refund``
is admin-authenticated **and** signed with ``POPOPX_PAYMENT_WEBHOOK_SECRET``;
the POPX-CP half is taken back through ``BillingService.clawback`` (a consume
clamped at the balance, not a negative grant), and the receipt records both the
proportional ask and what the balance could actually return.
"""

from __future__ import annotations

import sqlite3
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional

from app.connectors import new_id
from app.crypto_service import build_card, build_action
from connectors import (
    AdapterError,
    clean_text,
    headers_lower,
    parse_json_object,
    require_id,
    verify_signed_body,
    sign_api,
)

SUCCESS_TYPES = frozenset({"payment.succeeded", "checkout.session.completed", "payment_intent.succeeded"})
FAILURE_TYPES = frozenset({"payment.failed", "checkout.session.expired", "payment_intent.payment_failed"})
SESSION_STATUSES = ("pending", "paid", "failed", "refunded", "expired")
MAX_AMOUNT_CENTS = 100_000_000
MAX_CREDITS = 10_000_000
MAX_PLAN_CHARS = 32
DEFAULT_TTL_MS = 30 * 60 * 1000
MIN_TTL_MS = 60 * 1000
MAX_TTL_MS = 24 * 60 * 60 * 1000
REFUND_REASON_CHARS = 64

_PLAN_RE_LIKE = set("abcdefghijklmnopqrstuvwxyz0123456789._-")


def _now(now_ms_value: Optional[int] = None) -> int:
    return int(now_ms_value) if now_ms_value is not None else int(time.time() * 1000)


def _positive_int(value: Any, label: str, *, maximum: int, code: str = "invalid_amount") -> int:
    if isinstance(value, bool):
        raise AdapterError(code, "%s must be an integer" % label)
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise AdapterError(code, "%s must be an integer" % label) from None
    if isinstance(value, float) and not value.is_integer():
        raise AdapterError(code, "%s must be an integer" % label)
    if parsed < 1 or parsed > maximum:
        raise AdapterError(code, "%s must be 1..%d" % (label, maximum))
    return parsed


def _non_negative_int(value: Any, label: str, *, maximum: int) -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        raise AdapterError("invalid_amount", "%s must be an integer" % label)
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise AdapterError("invalid_amount", "%s must be an integer" % label) from None
    if isinstance(value, float) and not value.is_integer():
        raise AdapterError("invalid_amount", "%s must be an integer" % label)
    if parsed < 0 or parsed > maximum:
        raise AdapterError("invalid_amount", "%s must be 0..%d" % (label, maximum))
    return parsed


def _currency(value: Any) -> str:
    text = clean_text(value, 8).upper() or "CNY"
    if len(text) != 3 or not text.isalpha():
        raise AdapterError("currency_invalid", "currency must be a three-letter ISO code")
    return text


def _plan(value: Any) -> str:
    text = clean_text(value, MAX_PLAN_CHARS).lower()
    if not text:
        return ""
    if text[0] not in _PLAN_RE_LIKE or any(ch not in _PLAN_RE_LIKE for ch in text):
        raise AdapterError("plan_invalid", "plan names are lower-case letters, digits, dot, dash and underscore")
    return text


def _checkout_url(value: Any) -> str:
    text = clean_text(value, 2048)
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        raise AdapterError("checkout_url_invalid", "checkout URL could not be parsed") from None
    if parts.scheme.lower() != "https":
        raise AdapterError("checkout_url_invalid", "a checkout URL must be HTTPS")
    if parts.username is not None or parts.password is not None:
        raise AdapterError("checkout_url_invalid", "checkout URL must not carry credentials")
    if parts.fragment or not parts.hostname:
        raise AdapterError("checkout_url_invalid", "checkout URL needs a host and no fragment")
    return text


def _amount_text(amount_cents: int, currency: str) -> str:
    return "%d.%02d %s" % (amount_cents // 100, amount_cents % 100, currency)


def _iso_utc(ms_value: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ms_value) / 1000.0))


def _session_dict(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "session_id": row["session_id"],
        "service_id": row["service_id"],
        "amount_cents": int(row["amount_cents"]),
        "amount": _amount_text(int(row["amount_cents"]), str(row["currency"])),
        "currency": row["currency"],
        "credits": int(row["credits"]),
        "plan": row["plan"],
        "status": row["status"],
        "order_id": row["order_id"],
        "refunded_cents": int(row["refunded_cents"]),
        "credits_revoked": int(row["credits_revoked"]),
        "created_at_ms": int(row["created_at_ms"]),
        "expires_at_ms": int(row["expires_at_ms"]),
        "paid_at_ms": int(row["paid_at_ms"]) if row["paid_at_ms"] is not None else None,
    }


class PaymentAdapter:
    """Checkout sessions, signed settlement, and signed refunds for one gateway."""

    def __init__(
        self,
        db: Any,
        billing: Any,
        *,
        service_id: str = "",
        webhook_secret: str = "",
        refund_secret: str = "",
        secret_provider: Optional[Callable[[], str]] = None,
        now_fn: Optional[Callable[[], int]] = None,
    ) -> None:
        self.db = db
        self.billing = billing
        self.service_id = clean_text(service_id, 64)
        self._webhook_secret_static = str(webhook_secret or "")
        self._secret_provider = secret_provider
        self._refund_secret_static = str(refund_secret or "")
        self.now_fn = now_fn or (lambda: int(time.time() * 1000))
        self._order_reconciler: Optional[Callable[..., Any]] = None

    @property
    def webhook_secret(self) -> str:
        """The effective settlement secret: the vault-backed provider when one is
        wired, else the value passed at mount time. An unreadable vault row
        yields "", which fails signature verification closed."""
        if self._secret_provider is not None:
            return str(self._secret_provider() or "")
        return self._webhook_secret_static

    @property
    def refund_secret(self) -> str:
        return self._refund_secret_static or self.webhook_secret

    # ── checkout ────────────────────────────────────────────────────────────
    def create_session(
        self,
        *,
        amount_cents: Any,
        currency: Any = "CNY",
        credits: Any = 0,
        plan: Any = "",
        checkout_url: Any,
        order_id: Any = "",
        contact_id: Optional[int] = None,
        ttl_ms: Any = DEFAULT_TTL_MS,
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        amount = _positive_int(amount_cents, "amount_cents", maximum=MAX_AMOUNT_CENTS)
        currency_code = _currency(currency)
        grant = _non_negative_int(credits, "credits", maximum=MAX_CREDITS)
        plan_name = _plan(plan)
        if not grant and not plan_name:
            raise AdapterError(
                "settlement_required",
                "a checkout must grant POPX-CP or activate a plan; otherwise there is nothing to settle",
            )
        url = _checkout_url(checkout_url)
        order_ref = clean_text(order_id, 64)
        if order_ref and not (len(order_ref) <= 64 and all(ch.isalnum() or ch in "._:-" for ch in order_ref)):
            raise AdapterError("order_id_invalid", "order_id must be an opaque identifier")
        ttl = _positive_int(ttl_ms, "ttl_ms", maximum=MAX_TTL_MS)
        if ttl < MIN_TTL_MS:
            raise AdapterError("ttl_invalid", "a checkout must live at least %d ms" % MIN_TTL_MS)
        now = _now(now_ms_value or self.now_fn())
        session_id = new_id("pay")
        expires = now + ttl
        self.db.execute(
            "INSERT INTO payment_sessions"
            " (session_id, service_id, amount_cents, currency, credits, plan, checkout_url,"
            "  contact_id, status, order_id, created_at_ms, expires_at_ms)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                session_id,
                self.service_id,
                amount,
                currency_code,
                grant,
                plan_name,
                url,
                int(contact_id) if contact_id is not None else None,
                "pending",
                order_ref,
                now,
                expires,
            ),
        )
        card = self._checkout_card(
            session_id=session_id,
            amount=amount,
            currency_code=currency_code,
            credits=grant,
            plan_name=plan_name,
            checkout_url=url,
            expires=expires,
            now=now,
        )
        return {
            "ok": True,
            "session": self.session(session_id),
            "card": card,
            "webhook_signature_header": "Stripe-Signature or X-Popopx-Signature",
        }

    def _checkout_card(
        self,
        *,
        session_id: str,
        amount: int,
        currency_code: str,
        credits: int,
        plan_name: str,
        checkout_url: str,
        expires: int,
        now: int,
    ) -> Dict[str, Any]:
        fields = [
            {"k": "应付金额", "v": _amount_text(amount, currency_code)},
            {"k": "POPX-CP", "v": ("%d CP" % credits) if credits else "—"},
            {"k": "订阅套餐", "v": plan_name or "—"},
            {"k": "有效期至", "v": _iso_utc(expires)},
        ]
        return build_card(
            "pay_" + session_id,
            "支付确认",
            style="standard",
            body="点击前往商家收银台完成支付；本服务不保存银行卡号、有效期或 CVV。",
            fields=fields,
            actions=[
                build_action(
                    action_id="pay_open",
                    title="去支付",
                    kind="open_url",
                    url=checkout_url,
                    style="primary",
                )
            ],
            updated_at_ms=now,
            expires_at_ms=expires,
        )

    # ── reads ───────────────────────────────────────────────────────────────
    def session(self, session_id: Any) -> Dict[str, Any]:
        key = require_id(session_id, "session_id", code="session_id_invalid")
        row = self.db.query_one("SELECT * FROM payment_sessions WHERE session_id = ?", (key,))
        if row is None:
            raise AdapterError("payment_session_unknown", "no checkout session %r" % key, http_status=404)
        return _session_dict(row)

    def list_sessions(self, limit: Any = 50, status: str = "") -> List[Dict[str, Any]]:
        limit_value = max(1, min(int(limit or 50), 200))
        status_value = clean_text(status, 16)
        if status_value:
            if status_value not in SESSION_STATUSES:
                raise AdapterError("status_invalid", "status must be one of %s" % (SESSION_STATUSES,))
            rows = self.db.query(
                "SELECT * FROM payment_sessions WHERE status = ? ORDER BY created_at_ms DESC LIMIT ?",
                (status_value, limit_value),
            )
        else:
            rows = self.db.query(
                "SELECT * FROM payment_sessions ORDER BY created_at_ms DESC LIMIT ?", (limit_value,)
            )
        return [_session_dict(row) for row in rows]

    def refunds(self, session_id: Any = "", limit: Any = 50) -> List[Dict[str, Any]]:
        limit_value = max(1, min(int(limit or 50), 200))
        if session_id:
            key = require_id(session_id, "session_id", code="session_id_invalid")
            rows = self.db.query(
                "SELECT * FROM payment_refunds WHERE session_id = ? ORDER BY created_at_ms DESC LIMIT ?",
                (key, limit_value),
            )
        else:
            rows = self.db.query(
                "SELECT * FROM payment_refunds ORDER BY created_at_ms DESC LIMIT ?", (limit_value,)
            )
        return [dict(row) for row in rows]

    def subscriptions(self, limit: Any = 50) -> List[Dict[str, Any]]:
        limit_value = max(1, min(int(limit or 50), 200))
        rows = self.db.query(
            "SELECT * FROM payment_subscriptions ORDER BY activated_at_ms DESC LIMIT ?", (limit_value,)
        )
        return [dict(row) for row in rows]

    # ── settlement ──────────────────────────────────────────────────────────
    def attach_order_reconciler(self, callback: Callable[..., Any]) -> None:
        """Wire the commerce adapter's reconciliation without importing it here."""

        self._order_reconciler = callback

    def handle_webhook(
        self,
        raw: bytes,
        headers: Optional[Mapping[str, Any]],
        *,
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        now = _now(now_ms_value or self.now_fn())
        lowered = headers_lower(headers)
        signature = lowered.get("x-popopx-signature") or lowered.get("stripe-signature") or ""
        verify_signed_body(raw, signature, self.webhook_secret, now_ms_value=now)
        provider = "stripe" if "stripe-signature" in lowered else "popopx"
        body = parse_json_object(raw, code="event_malformed")
        event_id = require_id(body.get("id"), "event id", code="event_id_invalid")
        event_type = clean_text(body.get("type"), 64).lower()
        if event_type in SUCCESS_TYPES:
            kind = "succeeded"
        elif event_type in FAILURE_TYPES:
            kind = "failed"
        else:
            raise AdapterError("event_type_unsupported", "only payment succeeded/failed events are consumed")
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        session_id = require_id(data.get("session_id") or body.get("session_id"), "session_id", code="session_id_invalid")
        claimed_amount = data.get("amount_cents", body.get("amount_cents"))
        claimed_currency = clean_text(data.get("currency") or body.get("currency"), 8).upper()

        try:
            with self.db.transaction(immediate=True) as conn:
                existing = conn.execute(
                    "SELECT * FROM payment_events WHERE event_id = ?", (event_id,)
                ).fetchone()
                replayed = existing is not None
                if existing is None:
                    session = conn.execute(
                        "SELECT * FROM payment_sessions WHERE session_id = ?", (session_id,)
                    ).fetchone()
                    if session is None:
                        raise AdapterError(
                            "payment_session_unknown",
                            "no checkout session %r" % session_id,
                            http_status=404,
                        )
                    if claimed_amount is not None and int(claimed_amount) != int(session["amount_cents"]):
                        raise AdapterError(
                            "payment_mismatch",
                            "event amount does not match the checkout session",
                            http_status=409,
                        )
                    if claimed_currency and claimed_currency != str(session["currency"]):
                        raise AdapterError(
                            "payment_mismatch",
                            "event currency does not match the checkout session",
                            http_status=409,
                        )
                    if kind == "failed":
                        outcome = "failed"
                        conn.execute(
                            "UPDATE payment_sessions SET status = 'failed' WHERE session_id = ? AND status = 'pending'",
                            (session_id,),
                        )
                    elif str(session["status"]) == "paid":
                        outcome = "already_paid"
                    elif str(session["status"]) not in ("pending", "failed"):
                        # A success for a refunded/expired session is not a new
                        # sale: the money already went back, so it must not be
                        # credited again under a fresh event id.
                        outcome = "already_settled"
                    else:
                        outcome = "accepted"
                        conn.execute(
                            "UPDATE payment_sessions SET status = 'paid', paid_at_ms = ?, event_id = ?"
                            " WHERE session_id = ? AND status IN ('pending','failed')",
                            (now, event_id, session_id),
                        )
                    conn.execute(
                        "INSERT INTO payment_events"
                        " (event_id, provider, kind, session_id, amount_cents, currency, credits, outcome, received_at_ms)"
                        " VALUES (?,?,?,?,?,?,?,?,?)",
                        (
                            event_id,
                            provider,
                            kind,
                            session_id,
                            int(session["amount_cents"]),
                            str(session["currency"]),
                            int(session["credits"]),
                            outcome,
                            now,
                        ),
                    )
        except sqlite3.IntegrityError:
            # A concurrent delivery of the same event id won the primary key;
            # its row is the answer.
            replayed = True
            existing = self.db.query_one("SELECT * FROM payment_events WHERE event_id = ?", (event_id,))
            if existing is None:
                raise
        event = self.db.query_one("SELECT * FROM payment_events WHERE event_id = ?", (event_id,))
        if event is None:
            raise AdapterError("event_lost", "the settlement event could not be read back", http_status=500)
        return self._settle(dict(event), replayed=replayed)

    def _settle(self, event: Dict[str, Any], *, replayed: bool) -> Dict[str, Any]:
        session = self.db.query_one(
            "SELECT * FROM payment_sessions WHERE session_id = ?", (event["session_id"],)
        )
        if session is None:
            raise AdapterError("payment_session_unknown", "the credited session disappeared", http_status=404)
        outcome = str(event["outcome"])
        if event["kind"] == "failed":
            return {
                "ok": True,
                "event_id": event["event_id"],
                "kind": "failed",
                "session": _session_dict(session),
                "duplicate": replayed,
            }
        if outcome in ("already_paid", "already_settled"):
            return {
                "ok": True,
                "event_id": event["event_id"],
                "kind": "succeeded",
                "duplicate": True,
                "session": _session_dict(session),
                "credits_granted": 0,
            }
        granted = 0
        if outcome != "granted":
            credits = int(session["credits"])
            if credits:
                try:
                    result = self.billing.grant(
                        credits=credits,
                        reason="payment settled for session %s" % session["session_id"],
                        idempotency_key="payment:%s" % session["session_id"],
                    )
                except Exception as exc:  # noqa: BLE001 — any grant failure is retryable by the provider
                    self.db.execute(
                        "UPDATE payment_events SET outcome = 'grant_failed' WHERE event_id = ?",
                        (event["event_id"],),
                    )
                    raise AdapterError(
                        "grant_failed",
                        "the payment was accepted but POPX-CP could not be credited: %s" % type(exc).__name__,
                        http_status=502,
                    ) from exc
                granted = credits if not getattr(result, "idempotent_replay", False) else 0
            plan_name = str(session["plan"])
            if plan_name:
                self.db.execute(
                    "INSERT OR IGNORE INTO payment_subscriptions"
                    " (subscription_id, session_id, plan, status, activated_at_ms, updated_at_ms)"
                    " VALUES (?,?,?,?,?,?)",
                    ("sub_" + str(session["session_id"]), session["session_id"], plan_name, "active", _now(self.now_fn()), _now(self.now_fn())),
                )
            outcome = "granted"
            order_synced = None
            if self._order_reconciler is not None and str(session["order_id"]):
                try:
                    self._order_reconciler(
                        str(session["order_id"]),
                        amount_cents=int(session["amount_cents"]),
                        currency=str(session["currency"]),
                        payment_session_id=str(session["session_id"]),
                        event_id=str(event["event_id"]),
                    )
                    order_synced = True
                except Exception:  # noqa: BLE001 — money already settled; the order can be retried
                    order_synced = False
                    outcome = "granted_order_pending"
            self.db.execute(
                "UPDATE payment_events SET outcome = ? WHERE event_id = ?", (outcome, event["event_id"])
            )
        else:
            order_synced = None
        fresh = self.db.query_one(
            "SELECT * FROM payment_sessions WHERE session_id = ?", (session["session_id"],)
        )
        result = {
            "ok": True,
            "event_id": event["event_id"],
            "kind": "succeeded",
            "duplicate": bool(replayed),
            "session": _session_dict(fresh),
            "credits_granted": granted,
        }
        if order_synced is not None:
            result["order_synced"] = order_synced
        return result

    # ── refunds ─────────────────────────────────────────────────────────────
    def handle_refund(
        self,
        raw: bytes,
        headers: Optional[Mapping[str, Any]],
        *,
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        now = _now(now_ms_value or self.now_fn())
        lowered = headers_lower(headers)
        signature = lowered.get("x-popopx-signature") or lowered.get("stripe-signature") or ""
        verify_signed_body(raw, signature, self.refund_secret, now_ms_value=now)
        body = parse_json_object(raw, code="refund_malformed")
        session_id = require_id(body.get("session_id"), "session_id", code="session_id_invalid")
        amount = _positive_int(body.get("amount_cents"), "amount_cents", maximum=MAX_AMOUNT_CENTS)
        reason = clean_text(body.get("reason"), REFUND_REASON_CHARS) or "merchant_refund"
        request_id = clean_text(body.get("request_id"), 96)
        if request_id and not all(ch.isalnum() or ch in "._:-" for ch in request_id):
            raise AdapterError("request_id_invalid", "request_id must be an opaque identifier")
        refund_id = ("prf_" + request_id) if request_id else new_id("prf")

        try:
            with self.db.transaction(immediate=True) as conn:
                existing = conn.execute(
                    "SELECT * FROM payment_refunds WHERE refund_id = ?", (refund_id,)
                ).fetchone()
                if existing is None:
                    session = conn.execute(
                        "SELECT * FROM payment_sessions WHERE session_id = ?", (session_id,)
                    ).fetchone()
                    if session is None:
                        raise AdapterError("payment_session_unknown", "no checkout session %r" % session_id, http_status=404)
                    if str(session["status"]) not in ("paid", "refunded"):
                        raise AdapterError(
                            "payment_not_settled",
                            "only a paid checkout can be refunded (status is %r)" % session["status"],
                            http_status=409,
                        )
                    remaining = int(session["amount_cents"]) - int(session["refunded_cents"])
                    if remaining <= 0:
                        raise AdapterError("already_fully_refunded", "this checkout has no refundable balance", http_status=409)
                    if amount > remaining:
                        raise AdapterError(
                            "refund_exceeds_remaining",
                            "refund of %d exceeds the remaining %d cents" % (amount, remaining),
                            http_status=409,
                        )
                    if amount == remaining:
                        requested = int(session["credits"])
                    else:
                        requested = int(session["credits"]) * amount // int(session["amount_cents"])
                    ceiling = int(session["credits"]) - int(session["credits_revoked"])
                    requested = max(0, min(requested, ceiling))
                    full = amount == remaining
                    conn.execute(
                        "INSERT INTO payment_refunds"
                        " (refund_id, session_id, amount_cents, credits_requested, credits_revoked,"
                        "  reason_code, status, created_at_ms)"
                        " VALUES (?,?,?,?,?,?,?,?)",
                        (refund_id, session_id, amount, requested, 0, reason, "applied", now),
                    )
                    conn.execute(
                        "UPDATE payment_sessions SET refunded_cents = refunded_cents + ?,"
                        " status = CASE WHEN ? = 1 THEN 'refunded' ELSE status END WHERE session_id = ?",
                        (amount, 1 if full else 0, session_id),
                    )
        except sqlite3.IntegrityError:
            pass
        row = self.db.query_one("SELECT * FROM payment_refunds WHERE refund_id = ?", (refund_id,))
        if row is None:
            raise AdapterError("refund_lost", "the refund row could not be read back", http_status=500)
        return self._settle_refund(dict(row))

    def _settle_refund(self, refund: Dict[str, Any]) -> Dict[str, Any]:
        if str(refund["status"]) == "settled":
            session = self.session(refund["session_id"])
            return self._refund_response(refund, session, replay=True)
        requested = int(refund["credits_requested"])
        revoked = 0
        if requested:
            try:
                result = self.billing.clawback(
                    amount=requested,
                    reason="payment refund %s" % refund["refund_id"],
                    idempotency_key="payment-refund:%s" % refund["refund_id"],
                    ref=str(refund["session_id"]),
                )
            except Exception as exc:  # noqa: BLE001 — retrying the same request_id retries this
                self.db.execute(
                    "UPDATE payment_refunds SET status = 'clawback_failed' WHERE refund_id = ?",
                    (refund["refund_id"],),
                )
                raise AdapterError(
                    "clawback_failed",
                    "the money was refunded but POPX-CP could not be taken back: %s" % type(exc).__name__,
                    http_status=502,
                ) from exc
            revoked = int(getattr(result, "charged", requested))
        with self.db.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE payment_refunds SET credits_revoked = ?, status = 'settled' WHERE refund_id = ?",
                (revoked, refund["refund_id"]),
            )
            if revoked:
                conn.execute(
                    "UPDATE payment_sessions SET credits_revoked = credits_revoked + ? WHERE session_id = ?",
                    (revoked, refund["session_id"]),
                )
        fresh = self.db.query_one(
            "SELECT * FROM payment_refunds WHERE refund_id = ?", (refund["refund_id"],)
        )
        session = self.session(refund["session_id"])
        return self._refund_response(dict(fresh), session, replay=False)

    def _refund_response(self, refund: Dict[str, Any], session: Dict[str, Any], *, replay: bool) -> Dict[str, Any]:
        receipt = build_card(
            "ref_" + str(refund["refund_id"]),
            "退款回执",
            style="receipt",
            body="款项退回原支付渠道；POPX-CP 按退款比例扣回，余额不足时以实际余额为限。",
            fields=[
                {"k": "退款单号", "v": str(refund["refund_id"]), "mono": True},
                {"k": "退款金额", "v": _amount_text(int(refund["amount_cents"]), session["currency"])},
                {"k": "POPX-CP 扣回", "v": "%d / %d CP" % (int(refund["credits_revoked"]), int(refund["credits_requested"]))},
                {"k": "会话状态", "v": session["status"]},
            ],
            updated_at_ms=_now(self.now_fn()),
        )
        return {
            "ok": True,
            "duplicate": replay,
            "refund": dict(refund),
            "session": session,
            "receipt": receipt,
        }


# ───────────────────────────────── self-test ────────────────────────────────


class _Ledger:
    """The billing seam, recorded: the real engine has its own suite."""

    def __init__(self) -> None:
        self.balance = 0
        self.grants: Dict[str, int] = {}
        self.clawbacks: Dict[str, int] = {}

    def grant(self, *, credits: int, reason: str, idempotency_key: Optional[str] = None) -> Any:
        import types

        replay = idempotency_key in self.grants if idempotency_key else False
        if not replay:
            self.balance += int(credits)
            if idempotency_key:
                self.grants[idempotency_key] = int(credits)
        return types.SimpleNamespace(
            charged=0, cost=int(credits), balance_after=self.balance, account_status="ONLINE",
            idempotent_replay=replay,
        )

    def clawback(self, *, amount: int, reason: str, idempotency_key: Optional[str] = None, ref: Optional[str] = None) -> Any:
        import types

        if idempotency_key and idempotency_key in self.clawbacks:
            taken = self.clawbacks[idempotency_key]
            return types.SimpleNamespace(
                charged=taken, cost=int(amount), balance_after=self.balance, account_status="ONLINE",
                idempotent_replay=True,
            )
        taken = min(int(amount), self.balance)
        self.balance -= taken
        if idempotency_key:
            self.clawbacks[idempotency_key] = taken
        return types.SimpleNamespace(
            charged=taken, cost=int(amount), balance_after=self.balance, account_status="ONLINE",
            idempotent_replay=False,
        )


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError("payment_adapter self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except AdapterError as exc:
            check(name, exc.code == code)
        else:
            check(name, False)

    now = 1_790_000_000_000
    secret = "payment-self-test-secret-0001"
    pii_sentinel = "4111111111111111-cvc-987-carding@example.test"
    root = Path(tempfile.mkdtemp(prefix="popopx-payment-selftest-"))
    db = Database(root / "payment.db")
    ledger = _Ledger()
    adapter = PaymentAdapter(
        db, ledger, service_id="svc_a", webhook_secret=secret, now_fn=lambda: now
    )
    try:
        made = adapter.create_session(
            amount_cents=9900, currency="cny", credits=500,
            checkout_url="https://pay.merchant.example.test/checkout/abc",
            contact_id=7, ttl_ms=600_000, now_ms_value=now,
        )
        session = made["session"]
        card = made["card"]
        check("a_checkout_is_pending_and_priced", session["status"] == "pending" and session["amount"] == "99.00 CNY")
        check("the_checkout_card_carries_the_amount_and_credits",
              [f["k"] for f in card["fields"]] == ["应付金额", "POPX-CP", "订阅套餐", "有效期至"]
              and card["fields"][1]["v"] == "500 CP")
        check("the_checkout_card_opens_the_merchant_page",
              card["actions"][0]["action"] == "open_url"
              and card["actions"][0]["url"].startswith("https://pay.merchant.example.test/"))
        check("the_checkout_card_expires_with_the_session", card["et"] == now + 600_000)
        check("no_card_field_is_stored_or_returned",
              not (set(session) & {"card_number", "cvv", "cvc", "pan", "cardholder"})
              and not (set(card) & {"card_number", "cvv", "cvc", "pan", "cardholder"})
              and all(field["k"] not in ("卡号", "CVV") for field in card["fields"]))
        refuses("a_checkout_with_nothing_to_settle_is_refused", "settlement_required",
                lambda: adapter.create_session(amount_cents=100, checkout_url="https://x.example.test/c"))
        refuses("a_checkout_url_must_be_https", "checkout_url_invalid",
                lambda: adapter.create_session(amount_cents=100, credits=10, checkout_url="http://x.example.test/c"))
        refuses("a_checkout_url_with_credentials_is_refused", "checkout_url_invalid",
                lambda: adapter.create_session(amount_cents=100, credits=10, checkout_url="https://u:p@x.example.test/c"))
        refuses("a_plan_name_is_lower_case_grammar", "plan_invalid",
                lambda: adapter.create_session(amount_cents=100, plan="PRO PLAN", checkout_url="https://x.example.test/c"))
        refuses("a_currency_is_three_letters", "currency_invalid",
                lambda: adapter.create_session(amount_cents=100, credits=1, currency="RMB1", checkout_url="https://x.example.test/c"))

        def _signed(payload: Dict[str, Any], timestamp: int = now, key: str = secret) -> tuple:
            import json

            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            return raw, {"Stripe-Signature": sign_api(raw, key, timestamp)}

        event = {
            "id": "evt_1001",
            "type": "payment.succeeded",
            "data": {"session_id": session["session_id"], "amount_cents": 9900, "currency": "CNY",
                     "customer": {"email": pii_sentinel, "card": {"number": pii_sentinel}}},
        }
        raw, headers = _signed(event)
        settled = adapter.handle_webhook(raw, headers, now_ms_value=now)
        check("a_signed_success_settles_the_session", settled["session"]["status"] == "paid" and settled["credits_granted"] == 500)
        check("the_grant_is_keyed_by_session", list(ledger.grants) == ["payment:" + session["session_id"]])
        duplicate = adapter.handle_webhook(raw, headers, now_ms_value=now)
        check("a_duplicate_event_is_acknowledged_without_crediting",
              duplicate["duplicate"] is True and duplicate["credits_granted"] == 0 and ledger.balance == 500)
        raw_retry, headers_retry = _signed(dict(event, id="evt_1002"))
        retried = adapter.handle_webhook(raw_retry, headers_retry, now_ms_value=now)
        check("a_fresh_event_id_cannot_credit_the_same_session_twice",
              retried["duplicate"] is True and ledger.balance == 500)
        refuses("a_forged_signature_is_refused", "signature_invalid",
                lambda: adapter.handle_webhook(raw, {"X-Popopx-Signature": sign_api(raw, "wrong-secret-0000000", now)}, now_ms_value=now))
        refuses("a_missing_signature_is_refused", "signature_missing",
                lambda: adapter.handle_webhook(raw, {}, now_ms_value=now))
        refuses("a_stale_timestamp_is_refused", "signature_stale",
                lambda: adapter.handle_webhook(raw, headers, now_ms_value=now + 301_000))
        refuses("a_second_session_claims_its_own_amount", "payment_mismatch",
                lambda: adapter.handle_webhook(
                    *_signed({"id": "evt_mismatch", "type": "payment.succeeded",
                              "data": {"session_id": session["session_id"], "amount_cents": 1}}),
                    now_ms_value=now))
        refuses("an_unknown_event_type_is_refused", "event_type_unsupported",
                lambda: adapter.handle_webhook(
                    *_signed({"id": "evt_unknown", "type": "customer.created",
                              "data": {"session_id": session["session_id"]}}),
                    now_ms_value=now))
        refuses("an_unknown_session_is_refused", "payment_session_unknown",
                lambda: adapter.handle_webhook(
                    *_signed({"id": "evt_ghost", "type": "payment.succeeded", "data": {"session_id": "pay_ghost"}}),
                    now_ms_value=now))
        check("a_refused_event_credits_nothing", ledger.balance == 500)

        plan_made = adapter.create_session(
            amount_cents=19900, plan="pro-monthly", checkout_url="https://pay.merchant.example.test/p",
            now_ms_value=now,
        )
        plan_raw, plan_headers = _signed({
            "id": "evt_plan", "type": "checkout.session.completed",
            "data": {"session_id": plan_made["session"]["session_id"]},
        })
        adapter.handle_webhook(plan_raw, plan_headers, now_ms_value=now)
        subs = adapter.subscriptions()
        check("a_paid_plan_activates_one_subscription",
              len(subs) == 1 and subs[0]["plan"] == "pro-monthly" and subs[0]["status"] == "active")

        refund_body = {"session_id": session["session_id"], "amount_cents": 4950,
                       "reason": "partial_return", "request_id": "req_1001"}
        import json

        refund_raw = json.dumps(refund_body, separators=(",", ":")).encode("utf-8")
        refunded = adapter.handle_refund(
            refund_raw, {"X-Popopx-Signature": sign_api(refund_raw, secret, now)}, now_ms_value=now
        )
        check("a_partial_refund_returns_the_money_and_takes_proportional_credits",
              refunded["refund"]["credits_requested"] == 250 and refunded["refund"]["credits_revoked"] == 250)
        check("the_partial_refund_leaves_the_session_paid",
              refunded["session"]["status"] == "paid" and refunded["session"]["refunded_cents"] == 4950)
        check("the_refund_receipt_is_a_receipt_card", refunded["receipt"]["v"] == "receipt")
        replay = adapter.handle_refund(
            refund_raw, {"X-Popopx-Signature": sign_api(refund_raw, secret, now)}, now_ms_value=now
        )
        check("a_replayed_refund_request_does_not_take_twice",
              replay["duplicate"] is True and ledger.balance == 250 and ledger.clawbacks and
              list(ledger.clawbacks) == ["payment-refund:prf_req_1001"])
        refuses("a_refund_needs_the_refund_signature", "signature_invalid",
                lambda: adapter.handle_refund(
                    refund_raw, {"X-Popopx-Signature": sign_api(refund_raw, "other-secret-00000", now)}, now_ms_value=now))
        remaining_body = {"session_id": session["session_id"], "amount_cents": 4950, "request_id": "req_1002"}
        remaining_raw = json.dumps(remaining_body, separators=(",", ":")).encode("utf-8")
        final = adapter.handle_refund(
            remaining_raw, {"X-Popopx-Signature": sign_api(remaining_raw, secret, now)}, now_ms_value=now
        )
        check("the_last_refund_flips_the_session_to_refunded",
              final["session"]["status"] == "refunded" and final["refund"]["credits_revoked"] == 250)
        refuses("over_refunding_is_refused", "already_fully_refunded",
                lambda: adapter.handle_refund(
                    *_signed({"session_id": session["session_id"], "amount_cents": 1}), now_ms_value=now))
        refuses("an_unsigned_refund_is_impossible", "signature_missing",
                lambda: adapter.handle_refund(refund_raw, {}, now_ms_value=now))

        db.connection().execute("PRAGMA wal_checkpoint(FULL)")
        files = sorted(root.glob("payment.db*"))
        raw_bytes = b"".join(path.read_bytes() for path in files if path.is_file())
        check("no_webhook_pii_reaches_the_database", pii_sentinel.encode() not in raw_bytes)
        columns = {str(row[1]).lower() for row in db.query("PRAGMA table_info(payment_sessions)")}
        check("the_session_schema_has_no_card_columns",
              not columns & {"card_number", "cvv", "cvc", "pan", "cardholder", "address", "email"})
        db.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('payment_control', '\"ctl-7788\"', 1)")
        db.connection().execute("PRAGMA wal_checkpoint(FULL)")
        control = b"".join(path.read_bytes() for path in files if path.is_file())
        check("the_database_byte_scan_finds_a_written_control_string", b"ctl-7788" in control)
        check("the_refund_ledger_records_both_numbers",
              db.scalar("SELECT COUNT(*) FROM payment_refunds WHERE status = 'settled'") == 2)
        check("every_event_outcome_is_terminal",
              db.scalar("SELECT COUNT(*) FROM payment_events WHERE outcome IN ('granted','already_paid','failed')") >= 3)
    finally:
        db.close()


    return checks
