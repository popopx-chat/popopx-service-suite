# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Phase 2.5 booking + bearer gift card over the real HTTP surface.

Same deployment model as ``test_federated_store.py``: one merchant is one
``Gateway`` with one SQLite file and its own ledger. Node B runs with
``POPOPX_COMMERCIAL_BILLING=1`` so quota reservations, captures and refunds are
observable next to the gift-card rows; node A exists to prove the physical
cross-merchant isolation — a card minted on A is not a payment instrument on B.

* **E2E 1** — a weekly grid with capacity 1 admits exactly one of two anonymous
  buyers on the same slot, and an abandoned hold is lazily recycled: the public
  slots route resells the seat and the stale quote can never become an order.
* **E2E 2** — reschedule is all-or-nothing (moving onto an occupied slot is
  refused and the old hold survives), then a free-window cancel refunds the
  booking, frees the new seat and reverses the ledger; outside the window the
  same call is refused with ``cancel_window_closed``.
* **E2E 3** — a 200 gift card is issued at fulfilment, claimed by a second
  anonymous uid (the giver's copy of the secret dies at claim), and partially
  redeemed against a 120 booking: balance exactly 80, quota reservation
  released, ``gift_card_issue``/``gift_card_redeem`` on the chain.
* **E2E 4** — cancelling the card-paid booking restores the balance to 200
  (``gift_card_refund``), and forgeries are refused: a tampered card record
  fails its signature at claim, node A's card is unknown on B, and a card whose
  store id was rewritten is named ``gift_card_store_mismatch``.

No consumer account exists anywhere in this file: callers are just uids.
"""

from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("fastapi")

from commerce import ed25519

ADMIN_A = "pytest-booking-node-a-0123456789abcdef"
ADMIN_B = "pytest-booking-node-b-0123456789abcdef"

BOOKING_PRICE = 12000   # the "120" of the brief's 200 → 120 → 80 walk
CARD_AMOUNT = 20000     # the "200" gift card
GRANT_FLOOR = 50000     # quota wallet per buyer so billing-on orders submit

#: Every weekday, 08:00–20:00 UTC, one-hour slots. Seven identical windows keep
#: slot generation deterministic regardless of the wall-clock weekday.
WEEKLY = [{"weekday": day, "start": "08:00", "end": "20:00"} for day in range(7)]


def _env_file(path, db_path, token, service, billing):
    path.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=%s\n"
        "POPOPX_NODE_WS_URL=ws://127.0.0.1:1\n"
        "POPOPX_COMMERCIAL_BILLING=%s\n" % (db_path, token, service, billing),
        encoding="utf-8",
    )
    path.chmod(0o600)


def _build_node(tmp_path, name, token, service, billing):
    from app.config import load_config
    from app.main import Gateway, create_app
    from starlette.testclient import TestClient

    env_file = tmp_path / ("node-%s.env" % name)
    db_path = tmp_path / ("node-%s.db" % name)
    _env_file(env_file, db_path, token, service, billing)
    config = load_config(env_path=env_file)
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    return {
        "name": name,
        "client": TestClient(app, raise_server_exceptions=False),
        "gateway": gateway,
        "db_path": db_path,
        "root": {"X-Admin-Token": token},
    }


def _call(node, verb, path, *, body=None, params=None, headers=None):
    return node["client"].request(
        verb, path, json=body, params=params, headers=headers or {}
    )


def _ok(res):
    assert res.status_code == 200, (res.status_code, res.text)
    return res.json()


def _refused(res, status, code):
    assert res.status_code == status, (res.status_code, res.text)
    assert res.json().get("error") == code, res.json()
    return res.json()


def _configure(node):
    root = node["root"]
    _ok(_call(node, "PUT", "/api/v1/store/admin/profile", headers=root, body={
        "name": "Store %s" % node["name"],
        "currency": "USD",
        "public_base_url": "https://store-%s.example.com" % node["name"],
        "status": "open",
        "payment_methods": "sandbox",
        "fulfillment_methods": ["digital", "booking", "gift_card"],
    }))
    booking = _ok(_call(node, "POST", "/api/v1/store/admin/products", headers=root, body={
        "sku": "slot-1", "name": "Studio Hour", "price_minor": BOOKING_PRICE,
        "kind": "booking",
    }))["product"]
    gift = _ok(_call(node, "POST", "/api/v1/store/admin/products", headers=root, body={
        "sku": "gift-200", "name": "Gift Card 200", "price_minor": CARD_AMOUNT,
        "kind": "gift_card", "metadata": {"gift_denominations": [CARD_AMOUNT]},
    }))["product"]
    _ok(_call(node, "PUT",
              "/api/v1/store/admin/products/%s/schedule" % booking["product_id"],
              headers=root, body={
                  "duration_minutes": 60, "buffer_minutes": 0, "capacity": 1,
                  "cancel_cutoff_minutes": 0, "weekly": WEEKLY,
              }))
    return {"booking": booking["product_id"], "gift": gift["product_id"]}


def _grant(node, uid, amount=GRANT_FLOOR):
    root = node["root"]
    _ok(_call(node, "POST", "/api/v1/ledger/wallets", headers=root, body={
        "wallet_id": "quota:" + uid, "owner": uid, "currency": "USD",
    }))
    _ok(_call(node, "POST", "/api/v1/ledger/grants", headers=root, body={
        "wallet_id": "quota:" + uid, "amount_minor": amount,
        "idempotency_key": "grant:" + uid,
    }))


@pytest.fixture()
def nodes(tmp_path, monkeypatch):
    """Node A (voucher-compatible) beside node B (quota ledger), separate files."""
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)
    built = {}
    try:
        built["a"] = _build_node(tmp_path, "a", ADMIN_A, "svc-booking-a", "0")
        built["b"] = _build_node(tmp_path, "b", ADMIN_B, "svc-booking-b", "1")
        built["products"] = {"a": _configure(built["a"]), "b": _configure(built["b"])}
        for uid in ("pw_buyer_one", "pw_buyer_two", "pw_buyer_three", "pw_booking_01",
                    "pw_giver_01", "pw_holder_01", "pw_checkin_1"):
            _grant(built["b"], uid)
        yield built
    finally:
        for node in built.values():
            if isinstance(node, dict) and "gateway" in node:
                node["gateway"].db.close()


def _slots(node, product_id, days=3):
    return _ok(_call(node, "GET", "/api/v1/store/catalog/%s/slots" % product_id,
                     params={"days": days}))["slots"]


def _tail_slots(node, product_id, count):
    """The last few free slots of a three-day horizon.

    Anchoring on the tail keeps every scenario at least a day away from the
    current minute, so a cancel-cutoff or start-time boundary can never flip a
    result because the test happened to run at 07:59:59.
    """
    free = [slot for slot in _slots(node, product_id) if slot["remaining"] > 0]
    assert len(free) >= count, "not enough free slots on the grid"
    return free[-count:]


def _booking_quote(node, uid, start_at_ms, quantity=1):
    return _ok(_call(node, "POST", "/api/v1/store/quote", body={
        "sku": "slot-1", "quantity": quantity, "pairwise_uid": uid,
        "start_at_ms": start_at_ms,
    }))


def _gift_quote(node, uid):
    return _ok(_call(node, "POST", "/api/v1/store/quote", body={
        "sku": "gift-200", "quantity": 1, "pairwise_uid": uid,
        "amount_minor": CARD_AMOUNT,
    }))


def _submit(node, quote):
    return _call(node, "POST", "/api/v1/store/orders", body={
        "payload_b64": quote["payload_b64"],
        "signature_b64": quote["signature_b64"],
        "approval_token": quote["approval_token"],
    })


def _pay(node, order_id, ref="sandbox:pytest-1"):
    return _ok(_call(node, "POST", "/api/v1/store/admin/orders/%s/pay" % order_id,
                     headers=node["root"], body={"payment_ref": ref}))["order"]


def _wallet(node, wallet_id):
    rows = _ok(_call(node, "GET", "/api/v1/ledger/wallets",
                     headers=node["root"]))["wallets"]
    return [row for row in rows if row["wallet_id"] == wallet_id][0]


def _ledger_kinds(node):
    return [t["kind"] for t in _ok(_call(
        node, "GET", "/api/v1/ledger/transactions", headers=node["root"],
        params={"limit": 200}))["transactions"]]


def _issue_card(node, giver, ref):
    """Buy, pay and fulfil a CARD_AMOUNT gift card; return (card, claim_secret)."""
    quote = _gift_quote(node, giver)
    assert quote["gift_amount_minor"] == CARD_AMOUNT
    order = _ok(_submit(node, quote))["order"]
    assert order["fulfillment"] == "gift_card"
    _pay(node, order["order_id"], ref)
    fulfilled = _ok(_call(node, "POST",
                          "/api/v1/store/admin/orders/%s/fulfill" % order["order_id"],
                          headers=node["root"], body={}))
    delivery = _ok(_call(node, "GET",
                         "/api/v1/store/orders/%s/delivery" % order["order_id"],
                         params={"pairwise_uid": giver}))["delivery"]
    # The admin response is the one moment the merchant can copy the secret.
    assert fulfilled["delivery"]["claim_secret"] == delivery["claim_secret"]
    return delivery["gift_card"], delivery["claim_secret"]


# ── E2E 1: one seat, two anonymous buyers, one abandoned hold ───────────────


def test_e2e_1_capacity_one_admits_exactly_one_of_two_buyers(nodes):
    b = nodes["b"]
    product = nodes["products"]["b"]["booking"]
    seat = _tail_slots(b, product, 1)[0]

    first = _booking_quote(b, "pw_buyer_one", seat["start_at_ms"])
    assert first["slot"]["slot_id"] == seat["slot_id"]
    assert first["slot"]["start_at_ms"] == seat["start_at_ms"]
    assert 30 <= first["slot"]["hold_seconds"] <= 86400

    second = _call(b, "POST", "/api/v1/store/quote", body={
        "sku": "slot-1", "quantity": 1, "pairwise_uid": "pw_buyer_two",
        "start_at_ms": seat["start_at_ms"],
    })
    _refused(second, 409, "slot_unavailable")
    # The refusal rolled the whole quote transaction back: no orphan row, no hold.
    assert b["gateway"].db.scalar(
        "SELECT COUNT(*) FROM store_quotes WHERE pairwise_uid = 'pw_buyer_two'") == 0

    after = [slot for slot in _slots(b, product)
             if slot["start_at_ms"] == seat["start_at_ms"]][0]
    assert (after["booked"], after["remaining"]) == (1, 0)

    order = _ok(_submit(b, first))["order"]
    assert order["status"] == "authorized"
    assert order["fulfillment"] == "booking"
    assert b["gateway"].db.scalar(
        "SELECT status FROM store_booking_holds WHERE order_id = ?",
        (order["order_id"],)) == "confirmed"


def test_e2e_1b_an_abandoned_hold_is_recycled_and_resold(nodes):
    b = nodes["b"]
    product = nodes["products"]["b"]["booking"]
    seat = _tail_slots(b, product, 1)[0]

    stale = _booking_quote(b, "pw_buyer_two", seat["start_at_ms"])
    with b["gateway"].db.transaction():
        b["gateway"].db.execute(
            "UPDATE store_booking_holds SET expires_at_ms = 1 WHERE quote_id = ?",
            (stale["quote_id"],))
    # The quote is still valid by TTL; the *hold* is what expired. The refusal
    # itself rolls back — the expiry is committed by the next slot read, which
    # is exactly the lazy recycling the design promises.
    _refused(_submit(b, stale), 409, "hold_expired")
    resold = [slot for slot in _slots(b, product)
              if slot["start_at_ms"] == seat["start_at_ms"]][0]
    assert (resold["booked"], resold["remaining"]) == (0, 1)
    assert b["gateway"].db.scalar(
        "SELECT status FROM store_booking_holds WHERE quote_id = ?",
        (stale["quote_id"],)) == "expired"

    fresh = _booking_quote(b, "pw_buyer_three", seat["start_at_ms"])
    assert _ok(_submit(b, fresh))["order"]["status"] == "authorized"


# ── E2E 2: atomic reschedule, then a free-window cancel refunds ─────────────


def test_e2e_2_reschedule_is_all_or_nothing_then_cancel_refunds(nodes):
    b = nodes["b"]
    product = nodes["products"]["b"]["booking"]
    old_seat, blocked_seat, new_seat = _tail_slots(b, product, 3)

    first = _booking_quote(b, "pw_booking_01", old_seat["start_at_ms"])
    order = _ok(_submit(b, first))["order"]
    order_id = order["order_id"]
    _pay(b, order_id, "sandbox:resched-1")

    blocker = _booking_quote(b, "pw_buyer_two", blocked_seat["start_at_ms"])
    assert _ok(_submit(b, blocker))["order"]["status"] == "authorized"

    # Moving onto an occupied seat is refused and changes nothing.
    _refused(_call(b, "POST", "/api/v1/store/orders/%s/reschedule" % order_id, body={
        "pairwise_uid": "pw_booking_01", "start_at_ms": blocked_seat["start_at_ms"],
    }), 409, "slot_unavailable")
    holds = b["gateway"].db.query(
        "SELECT * FROM store_booking_holds WHERE order_id = ?", (order_id,))
    assert [hold["status"] for hold in holds] == ["confirmed"]
    assert holds[0]["start_at_ms"] == old_seat["start_at_ms"]

    # A free seat moves atomically and the receipt is merchant-signed.
    moved = _ok(_call(b, "POST", "/api/v1/store/orders/%s/reschedule" % order_id, body={
        "pairwise_uid": "pw_booking_01", "start_at_ms": new_seat["start_at_ms"],
    }))
    assert moved["slot"]["start_at_ms"] == new_seat["start_at_ms"]
    identity = _ok(_call(b, "GET", "/api/v1/store/identity"))["identity"]
    raw = ed25519.b64decode(moved["receipt"]["payload_b64"])
    assert ed25519.verify(bytes.fromhex(identity["public_key"]), raw,
                          ed25519.b64decode(moved["receipt"]["signature_b64"]))
    receipt = json.loads(raw.decode("utf-8"))
    assert receipt["schema"] == "popopx.store.reschedule.v1"
    assert receipt["order_id"] == order_id
    assert receipt["start_at_ms"] == new_seat["start_at_ms"]

    grid = {slot["start_at_ms"]: slot for slot in _slots(b, product)}
    assert grid[old_seat["start_at_ms"]]["remaining"] == 1
    assert grid[new_seat["start_at_ms"]]["booked"] == 1

    # The old check-in credential is gone; the new one arrives by notification.
    notes = _ok(_call(b, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": "pw_booking_01"}))["notifications"]
    by_kind = {note["kind"]: note["payload"] for note in notes}
    assert "booking_checkin" in by_kind and "booking_rescheduled" in by_kind
    assert by_kind["booking_rescheduled"]["checkin_token"].startswith("chk1.")
    _refused(_call(b, "POST", "/api/v1/store/admin/checkin", headers=b["root"],
                   body={"token": by_kind["booking_checkin"]["checkin_token"]}),
             404, "checkin_token_unknown")
    # ... and the pull really was one-shot.
    assert _ok(_call(b, "GET", "/api/v1/store/notifications",
                     params={"pairwise_uid": "pw_booking_01"}))["notifications"] == []

    # Outside the free window the same cancel is a named refusal, not a refund.
    _ok(_call(b, "PUT", "/api/v1/store/admin/products/%s/schedule" % product,
              headers=b["root"], body={
                  "duration_minutes": 60, "buffer_minutes": 0, "capacity": 1,
                  "cancel_cutoff_minutes": 10080, "weekly": WEEKLY,
              }))
    _refused(_call(b, "POST", "/api/v1/store/orders/%s/cancel" % order_id, body={
        "pairwise_uid": "pw_booking_01",
    }), 409, "cancel_window_closed")
    assert b["gateway"].db.scalar(
        "SELECT status FROM store_orders WHERE order_id = ?", (order_id,)) == "paid"

    # Inside it: refunded, seat restored, ledger reversed, quota whole again.
    _ok(_call(b, "PUT", "/api/v1/store/admin/products/%s/schedule" % product,
              headers=b["root"], body={
                  "duration_minutes": 60, "buffer_minutes": 0, "capacity": 1,
                  "cancel_cutoff_minutes": 0, "weekly": WEEKLY,
              }))
    cancelled = _ok(_call(b, "POST", "/api/v1/store/orders/%s/cancel" % order_id, body={
        "pairwise_uid": "pw_booking_01",
    }))
    assert cancelled["order"]["status"] == "refunded"
    grid = {slot["start_at_ms"]: slot for slot in _slots(b, product)}
    assert grid[new_seat["start_at_ms"]]["remaining"] == 1
    assert "refund" in _ledger_kinds(b)
    wallet = _wallet(b, "quota:pw_booking_01")
    assert (wallet["available_minor"], wallet["reserved_minor"]) == (GRANT_FLOOR, 0)
    summary = _ok(_call(b, "GET", "/api/v1/ledger/summary", headers=b["root"]))
    assert summary["balanced"] is True and summary["chain_valid"] is True


# ── E2E 3: gift card 200 → claim → 120 booking → balance 80 ────────────────


def test_e2e_3_gift_card_claims_and_partially_redeems(nodes):
    b = nodes["b"]
    card, secret = _issue_card(b, "pw_giver_01", "sandbox:gift-1")
    card_id = card["card_id"]
    assert secret.startswith("pxgc1.") and secret.startswith(
        "pxgc1.%s." % card_id)
    assert card["balance_minor"] == CARD_AMOUNT and card["status"] == "issued"
    assert card["signature_valid"] is True
    # The plaintext secret was delivered once and never stored.
    row = b["gateway"].db.query_one(
        "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,))
    assert row["holder_uid"] == "" and row["claim_hash"]
    assert secret.rsplit(".", 1)[1] not in json.dumps(dict(row))

    # B claims it with nothing but a uid. The giver's copy dies with the claim.
    claimed = _ok(_call(b, "POST", "/api/v1/store/gift-cards/claim", body={
        "claim_secret": secret, "pairwise_uid": "pw_holder_01"}))["card"]
    assert claimed["status"] == "claimed" and claimed["claimed"] is True
    _refused(_call(b, "POST", "/api/v1/store/gift-cards/claim", body={
        "claim_secret": secret, "pairwise_uid": "pw_giver_01"}),
             409, "claim_secret_invalid")
    view = _ok(_call(b, "GET", "/api/v1/store/gift-cards/%s" % card_id))["card"]
    assert "pw_holder_01" not in json.dumps(view)
    assert view["balance_minor"] == CARD_AMOUNT

    # B books the 120 session and pays with the card.
    seat = _tail_slots(b, nodes["products"]["b"]["booking"], 1)[0]
    quote = _booking_quote(b, "pw_holder_01", seat["start_at_ms"])
    order = _ok(_submit(b, quote))["order"]
    assert order["status"] == "authorized"      # the quota reservation is held
    paid = _ok(_call(b, "POST", "/api/v1/store/orders/%s/pay-gift-card" % order["order_id"],
                     body={"pairwise_uid": "pw_holder_01"}))
    assert paid["order"]["status"] == "paid"
    assert paid["order"]["payment_ref"] == "giftcard:" + card_id
    assert paid["card"]["balance_minor"] == CARD_AMOUNT - BOOKING_PRICE
    assert paid["card"]["status"] == "partially_redeemed"

    # The reservation the card replaced is released, and both wallets agree.
    wallet = _wallet(b, "quota:pw_holder_01")
    assert (wallet["available_minor"], wallet["reserved_minor"]) == (GRANT_FLOOR, 0)
    card_wallet = _wallet(b, "giftcard:" + card_id)
    assert card_wallet["available_minor"] == CARD_AMOUNT - BOOKING_PRICE
    kinds = _ledger_kinds(b)
    assert "gift_card_issue" in kinds and "gift_card_redeem" in kinds
    summary = _ok(_call(b, "GET", "/api/v1/ledger/summary", headers=b["root"]))
    assert summary["balanced"] is True and summary["chain_valid"] is True


# ── E2E 4: cancel restores the card; forgeries are refused ─────────────────


def test_e2e_4_cancel_restores_the_card_and_forgeries_are_refused(nodes):
    b = nodes["b"]

    card, secret = _issue_card(b, "pw_giver_01", "sandbox:gift-2")
    card_id = card["card_id"]
    _ok(_call(b, "POST", "/api/v1/store/gift-cards/claim", body={
        "claim_secret": secret, "pairwise_uid": "pw_holder_01"}))
    seat = _tail_slots(b, nodes["products"]["b"]["booking"], 1)[0]
    order = _ok(_submit(b, _booking_quote(b, "pw_holder_01", seat["start_at_ms"])))["order"]
    _ok(_call(b, "POST", "/api/v1/store/orders/%s/pay-gift-card" % order["order_id"],
              body={"pairwise_uid": "pw_holder_01"}))

    cancelled = _ok(_call(b, "POST", "/api/v1/store/orders/%s/cancel" % order["order_id"],
                          body={"pairwise_uid": "pw_holder_01"}))
    assert cancelled["order"]["status"] == "refunded"
    restored = b["gateway"].db.query_one(
        "SELECT * FROM store_gift_cards WHERE card_id = ?", (card_id,))
    assert restored["balance_minor"] == CARD_AMOUNT
    assert restored["status"] == "claimed"
    assert "gift_card_refund" in _ledger_kinds(b)
    assert _wallet(b, "giftcard:" + card_id)["available_minor"] == CARD_AMOUNT

    # A tampered card record fails its signature before ownership can move.
    # The signature covers the issue snapshot (initial amount, expiry, store),
    # so that is what forgery has to touch to be caught.
    forged, forged_secret = _issue_card(b, "pw_buyer_two", "sandbox:gift-3")
    with b["gateway"].db.transaction():
        b["gateway"].db.execute(
            "UPDATE store_gift_cards SET initial_minor = initial_minor + 1"
            " WHERE card_id = ?", (forged["card_id"],))
    _refused(_call(b, "POST", "/api/v1/store/gift-cards/claim", body={
        "claim_secret": forged_secret, "pairwise_uid": "pw_holder_01"}),
             409, "gift_card_signature_invalid")

    # Cross-merchant is physical: node A's card does not exist in B's file.
    card_a, secret_a = _issue_card(nodes["a"], "pw_giver_a01", "sandbox:gift-a")
    _refused(_call(b, "POST", "/api/v1/store/gift-cards/claim", body={
        "claim_secret": secret_a, "pairwise_uid": "pw_holder_01"}),
             404, "gift_card_unknown")
    _refused(_call(b, "GET", "/api/v1/store/gift-cards/%s" % card_a["card_id"]),
             404, "gift_card_unknown")

    # And the in-file guard is named, not incidental: a rewritten store id is
    # a mismatch, refused before a single minor unit moves.
    other, other_secret = _issue_card(b, "pw_buyer_three", "sandbox:gift-4")
    _ok(_call(b, "POST", "/api/v1/store/gift-cards/claim", body={
        "claim_secret": other_secret, "pairwise_uid": "pw_holder_01"}))
    with b["gateway"].db.transaction():
        b["gateway"].db.execute(
            "UPDATE store_gift_cards SET store_id = 'store_elsewhere' WHERE card_id = ?",
            (other["card_id"],))
    seat = _tail_slots(b, nodes["products"]["b"]["booking"], 1)[0]
    unpaid = _ok(_submit(b, _booking_quote(b, "pw_holder_01", seat["start_at_ms"])))["order"]
    _refused(_call(b, "POST",
                   "/api/v1/store/orders/%s/pay-gift-card" % unpaid["order_id"],
                   body={"pairwise_uid": "pw_holder_01", "card_id": other["card_id"]}),
             409, "gift_card_store_mismatch")
    assert unpaid["status"] == "authorized"


# ── check-in credential and the auth boundary ───────────────────────────────


def test_the_checkin_credential_is_one_shot_and_anonymous(nodes):
    b = nodes["b"]
    seat = _tail_slots(b, nodes["products"]["b"]["booking"], 1)[0]
    order = _ok(_submit(b, _booking_quote(b, "pw_checkin_1", seat["start_at_ms"])))["order"]
    _pay(b, order["order_id"], "sandbox:checkin-1")

    notes = _ok(_call(b, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": "pw_checkin_1"}))["notifications"]
    # Settlement speaks twice: the check-in credential for the venue, and the
    # structured order-progress row the merchant console now produces.
    assert sorted(note["kind"] for note in notes) == ["booking_checkin", "order_paid"]
    by_kind = {note["kind"]: note["payload"] for note in notes}
    token = by_kind["booking_checkin"]["checkin_token"]
    assert token.startswith("chk1.")
    assert _ok(_call(b, "GET", "/api/v1/store/notifications",
                     params={"pairwise_uid": "pw_checkin_1"}))["notifications"] == []

    done = _ok(_call(b, "POST", "/api/v1/store/admin/checkin", headers=b["root"],
                     body={"token": token}))
    assert done["order"]["status"] == "fulfilled"
    _refused(_call(b, "POST", "/api/v1/store/admin/checkin", headers=b["root"],
                   body={"token": token}), 409, "checkin_token_consumed")


def test_the_new_admin_routes_require_the_token(nodes):
    b = nodes["b"]
    product = nodes["products"]["b"]["booking"]
    assert _call(b, "GET", "/api/v1/store/admin/products/%s/schedule" % product).status_code == 401
    assert _call(b, "PUT", "/api/v1/store/admin/products/%s/schedule" % product,
                 body={"weekly": []}).status_code == 401
    assert _call(b, "POST", "/api/v1/store/admin/checkin", body={"token": "x"}).status_code == 401
    assert _call(b, "GET", "/api/v1/store/admin/gift-cards").status_code == 401
    # The public halves answer without any token.
    assert _ok(_call(b, "GET", "/api/v1/store/catalog/%s/slots" % product))["slots"]
    _refused(_call(b, "POST", "/api/v1/store/gift-cards/claim",
                   body={"claim_secret": "garbage", "pairwise_uid": "pw_buyer_one"}),
             400, "invalid_claim_secret")
    _refused(_call(b, "GET", "/api/v1/store/notifications"), 400, "pairwise_uid_required")
