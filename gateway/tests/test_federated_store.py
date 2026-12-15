# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Phase 2 self-hosted store node: two independent instances over real HTTP.

The deployment model this file proves is the product: one merchant is one
``Gateway`` with one SQLite file, one Ed25519 identity and its own ledger. The
tests build two of them side by side — node A in the default voucher-compatible
billing mode, node B with ``POPOPX_COMMERCIAL_BILLING=1`` — and every scenario
crosses the *real* HTTP surface, so a refusal proves the route, the signature
and the store engine at once.

* **E2E A** — each node signs its own manifest, each verifies the other's,
  tampering and store-id hijacking are refused, and the two databases share
  nothing: an order on one node is invisible on the other.
* **E2E B** — an anonymous buyer (a `pairwise_uid`, no registration anywhere)
  quotes the same sku on both nodes, verifies both signatures, submits to the
  cheaper one, and the stock reservation, one-shot delivery and the ledger
  reserve → capture run to completion. With billing off, the same flow books
  no ledger rows at all — the default is not cosmetic.
* **E2E C** — a tampered quote amount, an expired quote, a refund (inventory
  restored, ledger reversed, second refund idempotent) and a cancelled order
  that refuses settlement.
* **E2E D** — every merchant-side transition (settle, fulfil, refund, cancel)
  lands in the buyer's one-shot notification queue without delivery material,
  and when the buyer's uid carries a business chat binding the same progress
  also reaches that conversation through the outbox.

No consumer account exists to create: the only caller identity in this file is
the uid the caller itself picks.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest

pytest.importorskip("fastapi")

from commerce import ed25519
from commerce.storefront import MANIFEST_SCHEMA

ADMIN_A = "pytest-store-node-a-0123456789abcdef"
ADMIN_B = "pytest-store-node-b-0123456789abcdef"
PAIRWISE = "pw_buyer_0001"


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


def _configure_store(node, *, price_copy, price_box, currency="USD"):
    root = node["root"]
    profile = _ok(_call(node, "PUT", "/api/v1/store/admin/profile", headers=root, body={
        "name": "Store %s" % node["name"],
        "currency": currency,
        "public_base_url": "https://store-%s.example.com" % node["name"],
        "status": "open",
        "payment_methods": "sandbox",
        "fulfillment_methods": ["digital", "physical"],
    }))["profile"]
    copy = _ok(_call(node, "POST", "/api/v1/store/admin/products", headers=root, body={
        "sku": "copy-1", "name": "Copy Licence", "price_minor": price_copy,
        "kind": "digital", "stock": 5,
    }))["product"]
    box = _ok(_call(node, "POST", "/api/v1/store/admin/products", headers=root, body={
        "sku": "box-1", "name": "Boxed Edition", "price_minor": price_box,
        "kind": "physical", "stock": 3,
    }))["product"]
    return profile, copy, box


@pytest.fixture()
def nodes(tmp_path, monkeypatch):
    """Node A (voucher-compatible) and node B (quota ledger) over separate files."""
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)
    built = {}
    try:
        built["a"] = _build_node(tmp_path, "a", ADMIN_A, "svc-store-a", "0")
        built["b"] = _build_node(tmp_path, "b", ADMIN_B, "svc-store-b", "1")
        _configure_store(built["a"], price_copy=500, price_box=1200)
        _configure_store(built["b"], price_copy=450, price_box=1200)
        b_root = built["b"]["root"]
        _ok(_call(built["b"], "POST", "/api/v1/ledger/wallets", headers=b_root, body={
            "wallet_id": "quota:" + PAIRWISE, "owner": PAIRWISE, "currency": "USD",
        }))
        _ok(_call(built["b"], "POST", "/api/v1/ledger/grants", headers=b_root, body={
            "wallet_id": "quota:" + PAIRWISE, "amount_minor": 5000,
            "idempotency_key": "grant:pytest-buyer",
        }))
        yield built
    finally:
        for node in built.values():
            node["gateway"].db.close()


def _quote(node, *, sku="copy-1", quantity=1):
    return _ok(_call(node, "POST", "/api/v1/store/quote", body={
        "sku": sku, "quantity": quantity, "pairwise_uid": PAIRWISE,
    }))


def _submit(node, quote):
    return _call(node, "POST", "/api/v1/store/orders", body={
        "payload_b64": quote["payload_b64"],
        "signature_b64": quote["signature_b64"],
        "approval_token": quote["approval_token"],
    })


def _order_and_pay(node, *, sku="copy-1", payment_ref="sandbox:pytest-1"):
    quote = _quote(node, sku=sku)
    order = _ok(_submit(node, quote))["order"]
    paid = _ok(_call(node, "POST", "/api/v1/store/admin/orders/%s/pay" % order["order_id"],
                     headers=node["root"], body={"payment_ref": payment_ref}))
    return quote, paid["order"]


# ── E2E A: two nodes, signatures, physical isolation ────────────────────────


def test_e2e_a_each_node_signs_and_verifies_the_other_manifest(nodes):
    a, b = nodes["a"], nodes["b"]
    identity_a = _ok(_call(a, "GET", "/api/v1/store/identity"))["identity"]
    identity_b = _ok(_call(b, "GET", "/api/v1/store/identity"))["identity"]
    assert identity_a["store_id"] != identity_b["store_id"]
    assert identity_a["public_key"] != identity_b["public_key"]

    manifest_a = _ok(_call(a, "GET", "/api/v1/store/manifest"))
    raw = ed25519.b64decode(manifest_a["manifest_b64"])
    signature = ed25519.b64decode(manifest_a["signature_b64"])
    assert ed25519.verify(bytes.fromhex(identity_a["public_key"]), raw, signature)
    payload = json.loads(raw.decode("utf-8"))
    assert payload["schema"] == MANIFEST_SCHEMA
    assert payload["store_id"] == identity_a["store_id"]
    assert payload["product_count"] == 2

    ingested = _ok(_call(b, "POST", "/api/v1/directory/stores", body=manifest_a))
    assert ingested["store"]["store_id"] == identity_a["store_id"]
    listing = _ok(_call(b, "GET", "/api/v1/directory/stores"))["stores"]
    assert [row["store_id"] for row in listing] == [identity_a["store_id"]]
    assert "pairwise_uid" not in json.dumps(listing)

    # The same publisher refreshing its manifest is an update, not a second row.
    _ok(_call(b, "POST", "/api/v1/directory/stores", body=_ok(_call(a, "GET", "/api/v1/store/manifest"))))
    assert len(_ok(_call(b, "GET", "/api/v1/directory/stores"))["stores"]) == 1

    # Tampering with the signed bytes is refused before anything is stored.
    tampered = json.loads(raw.decode("utf-8"))
    tampered["name"] = "Evil Store"
    _refused(_call(b, "POST", "/api/v1/directory/stores", body=dict(
        manifest_a, manifest_b64=ed25519.b64encode(ed25519.canonical_json(tampered)),
    )), 400, "invalid_signature")

    # A node's own manifest cannot be ingested into itself.
    _refused(_call(a, "POST", "/api/v1/directory/stores", body=manifest_a),
             409, "self_ingest_refused")


def test_e2e_a_a_different_key_cannot_take_a_listed_store_id(nodes):
    a, b = nodes["a"], nodes["b"]
    manifest_a = _ok(_call(a, "GET", "/api/v1/store/manifest"))
    _ok(_call(b, "POST", "/api/v1/directory/stores", body=manifest_a))
    payload = json.loads(ed25519.b64decode(manifest_a["manifest_b64"]).decode("utf-8"))

    secret = b"\x07" * 32
    public = ed25519.public_key(secret)
    key_id = "ed25519:" + hashlib.sha256(public).hexdigest()[:16]
    forged = {
        "schema": MANIFEST_SCHEMA,
        "store_id": payload["store_id"],
        "key_id": key_id,
        "name": "Imposter",
        "public_base_url": "https://imposter.example.com",
        "currency": "USD",
        "product_count": 0,
    }
    raw = ed25519.canonical_json(forged)
    _refused(_call(b, "POST", "/api/v1/directory/stores", body={
        "manifest_b64": ed25519.b64encode(raw),
        "signature_b64": ed25519.b64encode(ed25519.sign(secret, raw)),
        "public_key": public.hex(),
        "key_id": key_id,
    }), 409, "key_pinned")


def test_e2e_a_orders_stay_inside_their_own_database(nodes):
    a, b = nodes["a"], nodes["b"]
    quote = _quote(a)
    order = _ok(_submit(a, quote))["order"]
    assert order["status"] == "authorized"

    assert a["db_path"] != b["db_path"]
    b_orders = _ok(_call(b, "GET", "/api/v1/store/admin/orders", headers=b["root"]))["orders"]
    assert b_orders == []
    assert _ok(_call(a, "GET", "/api/v1/store/admin/orders", headers=a["root"]))["orders"][0]["order_id"] \
        == order["order_id"]
    # The voucher-mode node booked nothing in the ledger at all.
    summary_a = _ok(_call(a, "GET", "/api/v1/ledger/summary", headers=a["root"]))
    assert summary_a["transactions"] == 0
    assert _ok(_call(a, "GET", "/api/v1/store/admin/summary", headers=a["root"]))[
        "summary"]["billing_mode"] == "voucher-compatible"
    # B's ledger knows only its own grant.
    summary_b = _ok(_call(b, "GET", "/api/v1/ledger/summary", headers=b["root"]))
    assert summary_b["transactions"] == 1


# ── E2E B: anonymous comparison → approval → order → delivery → ledger ─────


def test_e2e_b_an_anonymous_buyer_compares_two_signed_quotes(nodes):
    a, b = nodes["a"], nodes["b"]
    quote_a, quote_b = _quote(a), _quote(b)

    decoded = {}
    for node, quote in ((a, quote_a), (b, quote_b)):
        identity = _ok(_call(node, "GET", "/api/v1/store/identity"))["identity"]
        raw = ed25519.b64decode(quote["payload_b64"])
        assert ed25519.verify(bytes.fromhex(identity["public_key"]), raw,
                              ed25519.b64decode(quote["signature_b64"]))
        decoded[node["name"]] = json.loads(raw.decode("utf-8"))

    assert decoded["a"]["total_minor"] == 500
    assert decoded["b"]["total_minor"] == 450
    assert decoded["a"]["pairwise_uid"] == decoded["b"]["pairwise_uid"] == PAIRWISE
    assert decoded["a"]["store_id"] != decoded["b"]["store_id"]

    # A quote signed by another store does not verify here: cross-node replay
    # is a signature failure, not an accounting event.
    _refused(_submit(b, quote_a), 400, "invalid_signature")


def test_e2e_b_order_reserves_inventory_and_books_the_ledger(nodes):
    b = nodes["b"]
    quote = _quote(b)
    created = _ok(_submit(b, quote))
    assert created["created"] is True
    order = created["order"]
    assert order["status"] == "authorized"
    assert order["total_minor"] == 450

    product = _ok(_call(b, "GET", "/api/v1/store/admin/products", headers=b["root"]))["products"]
    copy = [p for p in product if p["sku"] == "copy-1"][0]
    assert (copy["on_hand"], copy["reserved"], copy["available"]) == (5, 1, 4)

    resubmitted = _ok(_submit(b, quote))
    assert resubmitted["created"] is False
    assert resubmitted["order"]["order_id"] == order["order_id"]

    events = _ok(_call(b, "GET", "/api/v1/store/admin/orders/%s/events" % order["order_id"],
                       headers=b["root"]))["events"]
    assert [e["to_status"] for e in events] == ["quoted", "pending_approval", "authorized"]

    wallet = [w for w in _ok(_call(b, "GET", "/api/v1/ledger/wallets",
                                   headers=b["root"]))["wallets"]
              if w["wallet_id"] == "quota:" + PAIRWISE][0]
    assert (wallet["available_minor"], wallet["reserved_minor"]) == (4550, 450)
    kinds = [t["kind"] for t in _ok(_call(b, "GET", "/api/v1/ledger/transactions",
                                          headers=b["root"]))["transactions"]]
    assert kinds == ["reserve", "grant"]


def test_e2e_b_settlement_fulfillment_and_one_shot_delivery(nodes):
    b = nodes["b"]
    _, order = _order_and_pay(b)
    order_id = order["order_id"]

    success = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/fulfill" % order_id,
                        headers=b["root"], body={"delivery": {"license_key": "POPX-E2E-0001"}}))
    assert success["order"]["status"] == "fulfilled"

    delivery = _ok(_call(b, "GET", "/api/v1/store/orders/%s/delivery" % order_id,
                         params={"pairwise_uid": PAIRWISE}))
    assert delivery["delivery"] == {"license_key": "POPX-E2E-0001"}
    assert delivery["delivery_sha256"] == hashlib.sha256(
        ed25519.canonical_json({"license_key": "POPX-E2E-0001"})).hexdigest()
    _refused(_call(b, "GET", "/api/v1/store/orders/%s/delivery" % order_id,
                   params={"pairwise_uid": PAIRWISE}), 409, "already_delivered")

    public = _ok(_call(b, "GET", "/api/v1/store/orders/%s" % order_id,
                       params={"pairwise_uid": PAIRWISE}))["order"]
    assert public["status"] == "fulfilled"
    assert "delivery_sealed" not in public and "address_sealed" not in public

    wallet = [w for w in _ok(_call(b, "GET", "/api/v1/ledger/wallets",
                                   headers=b["root"]))["wallets"]
              if w["wallet_id"] == "quota:" + PAIRWISE][0]
    assert (wallet["available_minor"], wallet["reserved_minor"]) == (4550, 0)
    kinds = sorted(t["kind"] for t in _ok(_call(b, "GET", "/api/v1/ledger/transactions",
                                                headers=b["root"]))["transactions"])
    assert kinds == ["capture", "grant", "reserve"]

    # The product count went down on fulfillment, and no consumer table exists.
    copy = [p for p in _ok(_call(b, "GET", "/api/v1/store/admin/products",
                                 headers=b["root"]))["products"] if p["sku"] == "copy-1"][0]
    assert copy["on_hand"] == 4
    assert b["gateway"].db.query_one(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='users'") is None


# ── E2E C: tamper, expiry, refund, cancel ─────────────────────────────────


def test_e2e_c_a_tampered_quote_amount_is_refused(nodes):
    b = nodes["b"]
    quote = _quote(b)
    payload = json.loads(ed25519.b64decode(quote["payload_b64"]).decode("utf-8"))
    payload["total_minor"] = 1
    forged = dict(quote, payload_b64=ed25519.b64encode(ed25519.canonical_json(payload)))
    _refused(_submit(b, forged), 400, "invalid_signature")


def test_e2e_c_an_expired_quote_is_refused_and_marked(nodes):
    b = nodes["b"]
    quote = _quote(b)
    quote_id = quote["quote_id"]
    with b["gateway"].db.transaction():
        b["gateway"].db.execute(
            "UPDATE store_quotes SET expires_at_ms = 1 WHERE quote_id = ?", (quote_id,))
    _refused(_submit(b, quote), 409, "quote_expired")
    status = b["gateway"].db.scalar(
        "SELECT status FROM store_quotes WHERE quote_id = ?", (quote_id,))
    assert status == "expired"


def test_e2e_c_refund_restores_inventory_and_reverses_the_ledger(nodes):
    b = nodes["b"]
    _, order = _order_and_pay(b)
    order_id = order["order_id"]
    _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/fulfill" % order_id,
              headers=b["root"], body={"delivery": {"license_key": "POPX-E2E-0002"}}))

    refunded = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/refund" % order_id,
                         headers=b["root"], body={"reason": "buyer_request"}))
    assert refunded["order"]["status"] == "refunded"
    assert refunded["refund"]["amount_minor"] == 450

    copy = [p for p in _ok(_call(b, "GET", "/api/v1/store/admin/products",
                                 headers=b["root"]))["products"] if p["sku"] == "copy-1"][0]
    assert copy["on_hand"] == 5

    wallet = [w for w in _ok(_call(b, "GET", "/api/v1/ledger/wallets",
                                   headers=b["root"]))["wallets"]
              if w["wallet_id"] == "quota:" + PAIRWISE][0]
    assert (wallet["available_minor"], wallet["reserved_minor"]) == (5000, 0)
    summary = _ok(_call(b, "GET", "/api/v1/ledger/summary", headers=b["root"]))
    assert summary["balanced"] is True and summary["chain_valid"] is True
    kinds = sorted(t["kind"] for t in _ok(_call(b, "GET", "/api/v1/ledger/transactions",
                                                headers=b["root"]))["transactions"])
    assert kinds == ["capture", "grant", "refund", "reserve"]

    again = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/refund" % order_id,
                      headers=b["root"], body={"reason": "retry"}))
    assert again["idempotent"] is True
    assert again["refund"]["refund_id"] == refunded["refund"]["refund_id"]


def test_e2e_c_cancel_releases_the_reservation_and_blocks_settlement(nodes):
    b = nodes["b"]
    order = _ok(_submit(b, _quote(b)))["order"]
    order_id = order["order_id"]
    cancelled = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/cancel" % order_id,
                          headers=b["root"]))
    assert cancelled["order"]["status"] == "cancelled"
    copy = [p for p in _ok(_call(b, "GET", "/api/v1/store/admin/products",
                                 headers=b["root"]))["products"] if p["sku"] == "copy-1"][0]
    assert copy["reserved"] == 0
    wallet = [w for w in _ok(_call(b, "GET", "/api/v1/ledger/wallets",
                                   headers=b["root"]))["wallets"]
              if w["wallet_id"] == "quota:" + PAIRWISE][0]
    assert (wallet["available_minor"], wallet["reserved_minor"]) == (5000, 0)
    kinds = sorted(t["kind"] for t in _ok(_call(b, "GET", "/api/v1/ledger/transactions",
                                                headers=b["root"]))["transactions"])
    assert kinds == ["grant", "release", "reserve"]
    _refused(_call(b, "POST", "/api/v1/store/admin/orders/%s/pay" % order_id,
                   headers=b["root"], body={"payment_ref": "sandbox:late"}),
             409, "invalid_state")


# ── the physical order, the MCP surface and the auth boundary ─────────────


def test_a_physical_address_is_sealed_and_revealed_exactly_once(nodes):
    b = nodes["b"]
    _, order = _order_and_pay(b, sku="box-1", payment_ref="sandbox:physical-1")
    order_id = order["order_id"]
    address = {"name": "Demo Buyer", "line1": "1 Demo Road", "city": "Demo",
               "country": "ZZ", "phone": "+1-555-0100"}
    _ok(_call(b, "POST", "/api/v1/store/orders/%s/address" % order_id,
              body={"pairwise_uid": PAIRWISE, "address": address}))
    public = _ok(_call(b, "GET", "/api/v1/store/orders/%s" % order_id,
                       params={"pairwise_uid": PAIRWISE}))["order"]
    assert public["address_received"] is True and public["address_revealed"] is False
    sealed_row = b["gateway"].db.query_one(
        "SELECT address_sealed FROM store_orders WHERE order_id = ?", (order_id,))
    assert sealed_row["address_sealed"]
    assert "Demo Road" not in sealed_row["address_sealed"]

    first = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/address/reveal" % order_id,
                      headers=b["root"]))
    assert first["address"] == address
    _refused(_call(b, "POST", "/api/v1/store/admin/orders/%s/address/reveal" % order_id,
                   headers=b["root"]), 409, "address_unavailable")


def test_mcp_tools_drive_the_same_engine_with_a_zero_plaintext_audit(nodes):
    a = nodes["a"]

    def rpc(payload):
        res = _call(a, "POST", "/api/v1/store/mcp", body=payload)
        return _ok(res)

    tools = rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert [t["name"] for t in tools["result"]["tools"]] == [
        "store.catalog.list", "store.quote.create", "store.order.create",
        "store.order.get", "store.order.delivery",
    ]
    quote_reply = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "store.quote.create",
        "arguments": {"sku": "copy-1", "quantity": 1, "pairwise_uid": PAIRWISE},
    }})
    quote = json.loads(quote_reply["result"]["content"][0]["text"])
    order_reply = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "store.order.create", "arguments": {
            "payload_b64": quote["payload_b64"],
            "signature_b64": quote["signature_b64"],
            "approval_token": quote["approval_token"],
        },
    }})
    created = json.loads(order_reply["result"]["content"][0]["text"])
    assert created["created"] is True
    order_id = created["order"]["order_id"]
    read_reply = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "name": "store.order.get",
        "arguments": {"order_id": order_id, "pairwise_uid": PAIRWISE},
    }})
    assert json.loads(read_reply["result"]["content"][0]["text"])["status"] == "authorized"
    not_ready = rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
        "name": "store.order.delivery",
        "arguments": {"order_id": order_id, "pairwise_uid": PAIRWISE},
    }})
    assert not_ready["result"]["isError"] is True

    rows = a["gateway"].db.query("SELECT * FROM store_mcp_audit ORDER BY audit_id")
    assert [row["tool"] for row in rows] == ["store.quote.create", "store.order.create",
                                            "store.order.get", "store.order.delivery"]
    assert int(rows[3]["ok"]) == 0 and rows[3]["error_code"] == "delivery_not_ready"
    assert "copy-1" not in json.dumps([dict(row) for row in rows])


def test_the_admin_store_routes_require_the_token_and_the_public_ones_do_not(nodes):
    a = nodes["a"]
    assert _call(a, "GET", "/api/v1/store/admin/profile").status_code == 401
    assert _call(a, "GET", "/api/v1/store/admin/orders").status_code == 401
    assert _call(a, "GET", "/api/v1/ledger/summary").status_code == 401
    assert _ok(_call(a, "GET", "/api/v1/store/catalog"))["store"]["status"] == "open"
    assert _ok(_call(a, "POST", "/api/v1/store/quote", body={
        "sku": "copy-1", "pairwise_uid": PAIRWISE}))["quote_id"].startswith("qte_")


# ── E2E D: buyer progress rows and the bound-follower chat push ────────────


def test_e2e_d_settle_fulfil_refund_lands_in_the_buyer_queue(nodes):
    b = nodes["b"]
    _, paid = _order_and_pay(b, payment_ref="sandbox:queue-1")
    order_id = paid["order_id"]

    notes = _ok(_call(b, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": PAIRWISE}))["notifications"]
    assert [note["kind"] for note in notes] == ["order_paid"]
    assert notes[0]["payload"]["status"] == "paid"
    assert notes[0]["payload"]["total_minor"] == 450

    # An idempotent replay (same payment_ref) enqueues nothing new.
    _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/pay" % order_id,
              headers=b["root"], body={"payment_ref": "sandbox:queue-1"}))
    assert _ok(_call(b, "GET", "/api/v1/store/notifications",
                     params={"pairwise_uid": PAIRWISE}))["notifications"] == []

    fulfilled = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/fulfill" % order_id,
                          headers=b["root"], body={"delivery": {"license_key": "POPX-Q-1"}}))
    assert fulfilled["delivery"] == {"license_key": "POPX-Q-1"}
    refunded = _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/refund" % order_id,
                         headers=b["root"], body={"reason": "buyer_request"}))
    assert refunded["order"]["status"] == "refunded"

    notes = _ok(_call(b, "GET", "/api/v1/store/notifications",
                      params={"pairwise_uid": PAIRWISE}))["notifications"]
    by_kind = {note["kind"]: note["payload"] for note in notes}
    assert sorted(by_kind) == ["order_fulfilled", "order_refunded"]
    assert by_kind["order_fulfilled"]["fulfillment"] == "digital"
    assert by_kind["order_refunded"]["amount_minor"] == 450
    # Progress rows never carry delivery material.
    assert "license_key" not in json.dumps(by_kind)
    assert "claim_secret" not in json.dumps(by_kind)


def test_e2e_d_only_a_bound_follower_hears_the_progress_over_chat(nodes):
    b = nodes["b"]
    gw = b["gateway"]

    # Unbound: the queue speaks, the chat stays silent.
    _order_and_pay(b, payment_ref="sandbox:unbound-1")
    assert (gw.db.scalar("SELECT COUNT(*) FROM outbox") or 0) == 0

    # Bind the buyer's pairwise uid the way the business redeem hook does.
    with gw.db.transaction():
        gw.db.execute(
            "INSERT INTO contacts (contact_id, pairwise_uid, local_display_name,"
            " first_seen_ms, last_seen_ms) VALUES (4242, ?, 'Store Buyer', 1, 1)",
            (PAIRWISE,))
    gw.notify.record_issued("tk_store_1", "mch_store", 4242)
    gw.notify.on_redeemed("tk_store_1", PAIRWISE, "mch_store")

    _, paid = _order_and_pay(b, payment_ref="sandbox:bound-1")
    order_id = paid["order_id"]
    _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/fulfill" % order_id,
              headers=b["root"], body={"delivery": {"license_key": "POPX-CHAT-1"}}))
    _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/refund" % order_id,
              headers=b["root"], body={}))
    pending = _ok(_submit(b, _quote(b)))["order"]
    _ok(_call(b, "POST", "/api/v1/store/admin/orders/%s/cancel" % pending["order_id"],
              headers=b["root"]))

    frames = gw.db.query("SELECT * FROM outbox WHERE contact_id = 4242 ORDER BY id")
    bodies = [str(frame["body"]) for frame in frames]
    assert len(bodies) == 4
    assert "支付已确认" in bodies[0] and order_id in bodies[0]
    assert "已交付" in bodies[1] and "POPX-CHAT-1" not in bodies[1]
    assert "已退款" in bodies[2]
    assert "已取消" in bodies[3] and pending["order_id"] in bodies[3]
