# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""服务号商城 + 视频号内容发布与双帧推送 — end to end over real stacks.

The tests drive HTTP routes against a temporary SQLite file and, for the push
legs, a real loopback WebSocket node (``FakeNode`` from
``test_node_autodeploy``). What each test pins:

* **Privacy** — ``POPOPX_PRIVACY_NO_IP_LOG=true`` redacts ``scope["client"]``
  to ``0.0.0.0:0`` and strips source IP headers before any handler runs; the
  real gateway reports the switch in diagnostics.
* **Onboarding** — ``creator`` / ``ecommerce`` templates seed items and the
  connect URI carries ``&gateway=`` percent-encoded.
* **Video channel** — admin create/publish, signed ``video_content`` cards
  (locked vs unlocked), sealed media refs, ``/h5/video/{id}`` player tickets,
  and paid unlock through an order entitlement.
* **Mall loop** — mixed physical + digital cart/order split, confirmation
  settlement, merchant fulfillment transitions, and self-service disconnect
  revoking the pairwise session (``/mine`` refuses afterwards).
* **Dual frame** — admin broadcast pins a signed video/product card; the
  worker sends text first and the card as the second frame to a real socket,
  and ``notify_events`` keeps one row per recipient with ``card: sent``.
* **Migration** — a v15 database gains ``biz_video_items`` and the broadcast
  card columns without losing a legacy campaign row.
"""

import asyncio
import base64
import hashlib
import json
import os
import sqlite3
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("fastapi")

from test_node_autodeploy import FakeNode, _wait_until

ADMIN_TOKEN = "pytest-video-mall-admin-0123456789abcdef"
GATEWAY_ORIGIN = "https://suite.popopx.chat"
CARD_SCHEMA = "popopx.business.card.v1"


def _clean_env(monkeypatch) -> None:
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)


def _write_node_env(tmp_path, node_url: str):
    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=svc-pytest-video-mall\n"
        "POPOPX_SERVICE_NAME=POPOPX Video Mall\n"
        "POPOPX_NODE_WS_URL=%s\n"
        "POPOPX_NODE_RECONNECT_SECONDS=0.2\n"
        "POPOPX_NODE_COMMAND_TIMEOUT_SECONDS=5\n"
        "POPOPX_PRIVACY_NO_IP_LOG=true\n"
        "POPOPX_ZERO_CONFIG=off\n"
        % (tmp_path / "gateway.db", ADMIN_TOKEN, node_url),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    return env_file


@pytest.fixture()
def video_gateway(tmp_path, monkeypatch):
    from starlette.testclient import TestClient

    from app.config import load_config
    from app.main import Gateway, create_app

    _clean_env(monkeypatch)
    env_file = _write_node_env(tmp_path, "ws://127.0.0.1:1")
    monkeypatch.setenv("POPOPX_ENV_FILE", str(env_file))
    config = load_config()
    gateway = Gateway(config)
    app = create_app(config=config, gateway=gateway)
    client = TestClient(app, raise_server_exceptions=False)
    try:
        yield {
            "client": client,
            "gateway": gateway,
            "config": config,
            "root": {"X-Admin-Token": ADMIN_TOKEN},
        }
    finally:
        gateway.db.close()


def _ok(response, expected: int = 200):
    assert response.status_code == expected, response.text
    return response.json()


def _refused(response, status_code: int, code: str):
    assert response.status_code == status_code, response.text
    payload = response.json()
    assert payload.get("ok") is False, payload
    assert payload.get("error") == code, payload
    return payload


def _verify(gateway, card):
    from business.cards import verify_card

    assert card["schema"] == CARD_SCHEMA
    assert verify_card(card, gateway.business.signer.public_key) is True
    for entry in card["actions"]:
        assert entry["endpoint"].startswith("/api/v1/business/"), entry
    return card


def _create_merchant(client, root, **body):
    payload = {"display_name": "Video Studio", "industry": "creator",
               "routing_mode": "bot_first", "apply_template": True}
    payload.update(body)
    return _ok(client.post("/api/v1/admin/business/merchants",
                           headers=root, json=payload))["merchant"]


def _complete(client, root, merchant_id, gateway=GATEWAY_ORIGIN):
    return _ok(client.post(
        "/api/v1/admin/business/merchants/%s/complete" % merchant_id,
        headers=root, json={"gateway": gateway}))


def _redeem(client, token, nonce):
    redeemed = _ok(client.post("/api/v1/business/connect/redeem",
                               json={"token": token, "client_nonce": nonce}))
    redeemed["headers"] = {
        "X-Business-Pairwise": redeemed["pairwise_connection_id"],
        "X-Business-Session": redeemed["session_token"],
    }
    return redeemed


def _items(client, root, merchant_id):
    return _ok(client.get(
        "/api/v1/admin/business/merchants/%s/catalog" % merchant_id,
        headers=root))["items"]


def _create_video(client, root, merchant_id, **body):
    payload = {"title": "Demo video", "duration_ms": 60000,
               "cover_url": "https://cdn.example.test/cover.jpg",
               "media_ref": "xftp://media/demo.mp4"}
    payload.update(body)
    return _ok(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json=payload))["video"]


# ── 1. zero-IP privacy ──────────────────────────────────────────────────────


def test_privacy_no_ip_middleware_and_gateway_switch(video_gateway):
    from fastapi import FastAPI, Request
    from starlette.testclient import TestClient

    from app.privacy_mode import REDACTED_CLIENT, PrivacyNoIpMiddleware

    app = FastAPI()

    @app.get("/__whoami")
    async def whoami(request: Request):
        return {
            "host": request.client.host if request.client else None,
            "port": request.client.port if request.client else None,
            "xff": request.headers.get("x-forwarded-for"),
            "cf": request.headers.get("cf-connecting-ip"),
            "real": request.headers.get("x-real-ip"),
            "proto": request.headers.get("x-forwarded-proto"),
            "host_header": request.headers.get("host"),
        }

    app.add_middleware(PrivacyNoIpMiddleware, enabled=True)
    probe = TestClient(app, client=("203.0.113.9", 44321))
    seen = _ok(probe.get(
        "/__whoami",
        headers={
            "x-forwarded-for": "6.6.6.6, 10.0.0.2",
            "cf-connecting-ip": "8.8.8.8",
            "x-real-ip": "9.9.9.9",
            "x-forwarded-proto": "https",
            "host": "shop.example.test",
        },
    ))
    assert REDACTED_CLIENT == ("0.0.0.0", 0)
    assert (seen["host"], seen["port"]) == ("0.0.0.0", 0)
    assert seen["xff"] is None and seen["cf"] is None and seen["real"] is None
    assert seen["proto"] == "https" and seen["host_header"] == "shop.example.test"

    gw = video_gateway["gateway"]
    assert gw.config.privacy_no_ip_log is True
    diagnostics = _ok(video_gateway["client"].get(
        "/api/v1/diagnostics", headers=video_gateway["root"]))
    assert diagnostics["config"]["privacy_no_ip_log"] is True


# ── 2. onboarding + connect URI ─────────────────────────────────────────────


def test_merchant_onboarding_creator_and_ecommerce_connect_uri(video_gateway):
    client, root = video_gateway["client"], video_gateway["root"]
    gateway = video_gateway["gateway"]

    creator = _create_merchant(client, root, display_name="Creator Studio",
                               industry="creator")
    assert creator["industry"] == "creator"
    assert creator["onboarding_state"] == "draft"
    creator_items = _items(client, root, creator["merchant_id"])
    assert [item["fulfillment_type"] for item in creator_items] == [
        "digital_entitlement", "digital_entitlement"]
    assert {item["external_item_id"] for item in creator_items} == {
        "seed.creator.membership", "seed.creator.pack"}

    done = _complete(client, root, creator["merchant_id"])
    assert done["merchant"]["onboarding_state"] == "ready"
    _verify(gateway, done["card"])
    uri = done["uri"]
    parts = urlsplit(uri)
    assert parts.scheme == "popopx" and parts.netloc == "service"
    assert parts.path == "/" + creator["service_id"]
    query = parse_qs(parts.query)
    public_raw = gateway.business.signer.public_key
    public_bytes = base64.urlsafe_b64decode(public_raw + "=" * (-len(public_raw) % 4))
    assert query["fp"] == [hashlib.sha256(public_bytes).hexdigest()]
    assert query["channel"][0] == done["token"]
    assert query["channel"][0].startswith("bct_")
    assert query["gateway"] == [GATEWAY_ORIGIN]
    assert "&gateway=https%3A%2F%2Fsuite.popopx.chat" in uri

    ecommerce = _create_merchant(client, root, display_name="Acme Shop",
                                 industry="ecommerce")
    ecommerce_items = _items(client, root, ecommerce["merchant_id"])
    assert {item["fulfillment_type"] for item in ecommerce_items} == {
        "physical_goods", "digital_entitlement"}
    ecommerce_done = _complete(client, root, ecommerce["merchant_id"])
    ecommerce_uri = urlsplit(ecommerce_done["uri"])
    assert ecommerce_uri.netloc == "service"
    assert parse_qs(ecommerce_uri.query)["gateway"] == [GATEWAY_ORIGIN]

    # A URI that turns the gateway parameter off carries no &gateway=.
    plain = _complete(client, root, creator["merchant_id"], gateway="")
    assert "&gateway=" not in plain["uri"]


# ── 3. video channel, paid unlock, H5 player ────────────────────────────────


def test_video_channel_create_feed_paid_unlock_and_h5_player(video_gateway):
    client, root = video_gateway["client"], video_gateway["root"]
    gateway = video_gateway["gateway"]

    merchant = _create_merchant(client, root, display_name="Creator Studio",
                                industry="creator")
    merchant_id = merchant["merchant_id"]
    done = _complete(client, root, merchant_id)
    items = _items(client, root, merchant_id)
    membership = next(item for item in items
                      if item["external_item_id"] == "seed.creator.membership")
    assert membership["fulfillment_type"] == "digital_entitlement"

    # A physical item exists only to prove the video entitlement gate refuses it.
    physical = _ok(client.post(
        "/api/v1/admin/business/merchants/%s/catalog" % merchant_id,
        headers=root, json={"external_item_id": "pytest.studio.mug",
                            "title": "Studio mug",
                            "fulfillment_type": "physical_goods",
                            "price_minor": 2500, "currency": "CNY",
                            "inventory": 5}))["item"]

    free = _create_video(
        client, root, merchant_id,
        title="预告 <b>春季</b> 新品", description="免费预告片",
        cover_url="https://cdn.example.test/free.jpg", duration_ms=90000,
        media_ref="xftp://media/spring-preview.mp4",
        external_video_id="spring-preview")
    assert free["video_id"].startswith("vid_")
    assert free["has_media_ref"] is True and free["requires_entitlement"] is False
    assert free["listing_state"] == "listed" and free["published_at_ms"] > 0
    assert "xftp://" not in json.dumps(free)
    assert "media_ref_sealed" not in json.dumps(free)

    paid = _create_video(
        client, root, merchant_id,
        title="会员专享花絮", description="订阅后解锁",
        cover_url="https://cdn.example.test/paid.jpg", duration_ms=125000,
        media_ref="xftp://media/members-only.mp4",
        required_item_id=membership["item_id"],
        external_video_id="members-only")
    assert paid["requires_entitlement"] is True
    assert paid["required_item_id"] == membership["item_id"]
    assert "xftp://" not in json.dumps(paid)

    draft = _create_video(
        client, root, merchant_id, title="草稿视频", listing_state="draft",
        media_ref="xftp://media/draft.mp4", external_video_id="draft-1")
    assert draft["listing_state"] == "draft" and draft["published_at_ms"] == 0

    # Validation negatives.
    _refused(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json={"title": "  ", "duration_ms": 1000}),
        400, "invalid_title")
    _refused(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json={"title": "bad cover", "cover_url": "ftp://x/y.jpg"}),
        400, "invalid_cover_url")
    _refused(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json={"title": "bad duration", "duration_ms": -1}),
        400, "invalid_duration")
    _refused(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json={"title": "physical gate",
                            "required_item_id": physical["item_id"]}),
        400, "required_item_not_digital")
    _refused(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json={"title": "external pay",
                            "metadata": {"checkout_url": "https://pay.example/x"}}),
        400, "external_payment_link_forbidden")
    _refused(client.post(
        "/api/v1/admin/business/merchants/%s/videos" % merchant_id,
        headers=root, json={"title": "dup", "external_video_id": "spring-preview"}),
        409, "duplicate_external_video_id")

    # Publishing a draft makes it visible in the feed.
    published = _ok(client.post(
        "/api/v1/admin/business/merchants/%s/videos/%s" % (
            merchant_id, draft["video_id"]),
        headers=root, json={"listing_state": "listed"}))["video"]
    assert published["listing_state"] == "listed"
    assert published["published_at_ms"] > 0
    hidden = _create_video(
        client, root, merchant_id, title="未公开草稿", listing_state="draft",
        media_ref="xftp://media/hidden.mp4", external_video_id="hidden-draft-1")
    assert hidden["listing_state"] == "draft" and hidden["published_at_ms"] == 0

    customer = _redeem(client, done["token"], "pytest-video-customer-0001")
    assert customer["pairwise_connection_id"].startswith("pw_")
    assert customer["session_token"].startswith("bcs_")
    headers = customer["headers"]
    pairwise = customer["pairwise_connection_id"]

    catalog = _ok(client.get("/api/v1/business/catalog", headers=headers))
    assert catalog["merchant"]["merchant_id"] == merchant_id
    assert {card["fields"]["fulfillment_type"] for card in catalog["cards"]} == {
        "physical_goods", "digital_entitlement"}
    for card in catalog["cards"]:
        _verify(gateway, card)
        assert card["card_type"] == "catalog_item"
    video_ids = [video["video_id"] for video in catalog["videos"]]
    assert set(video_ids) == {free["video_id"], paid["video_id"], draft["video_id"]}
    assert len(catalog["video_cards"]) == 3
    assert set(catalog["unlocked_video_ids"]) == {free["video_id"], draft["video_id"]}
    cards_by_id = {}
    for card in catalog["video_cards"]:
        _verify(gateway, card)
        assert card["card_type"] == "video_content"
        cards_by_id[card["fields"]["video_id"]] = card
    free_card = cards_by_id[free["video_id"]]
    assert free_card["fields"]["locked"] is False
    assert free_card["fields"]["media_access_ref"].startswith("vref_")
    assert free_card["fields"]["player_url"].startswith(
        "/h5/video/%s?ticket=vht1." % free["video_id"])
    assert free_card["actions"][0]["action_id"] == "watch_video"
    paid_card = cards_by_id[paid["video_id"]]
    assert paid_card["fields"]["locked"] is True
    assert paid_card["fields"]["media_access_ref"] == ""
    assert paid_card["fields"]["player_url"] == ""
    assert paid_card["actions"][0]["action_id"] == "add_to_cart"

    mine = _ok(client.get("/api/v1/business/mine", headers=headers))
    assert mine["pairwise_connection_id"] == pairwise
    assert len(mine["video_channels"]) == 1
    channel = mine["video_channels"][0]
    assert channel["merchant_id"] == merchant_id
    assert [video["video_id"] for video in channel["videos"]] == video_ids
    assert len(channel["catalog"]) == len(items) + 1
    assert len(mine["videos"]) == 3 and len(mine["video_cards"]) == 3
    assert len(mine["catalog"]) == len(items) + 1
    assert mine["entitlements"] == []

    opened = _ok(client.get("/api/v1/business/videos/%s" % free["video_id"],
                            headers=headers))
    assert opened["video"]["video_id"] == free["video_id"]
    assert opened["media_access_ref"].startswith("vref_")
    assert opened["player_url"].startswith("/h5/video/%s?ticket=vht1."
                                           % free["video_id"])
    assert opened["ticket_expires_at_ms"] > 0
    _verify(gateway, opened["card"])
    assert opened["card"]["fields"]["locked"] is False
    _refused(client.get("/api/v1/business/videos/%s" % paid["video_id"],
                        headers=headers), 403, "video_locked")
    _refused(client.get("/api/v1/business/videos/%s" % hidden["video_id"],
                        headers=headers), 404, "video_not_found")

    # H5 player: 200 with strict CSP and the sealed handle, never the raw ref.
    from app.http_security import H5_CSP

    h5 = client.get(opened["player_url"])
    assert h5.status_code == 200, h5.text
    assert h5.headers["content-security-policy"] == H5_CSP
    assert "script-src 'none'" in H5_CSP
    assert "&lt;b&gt;春季&lt;/b&gt;" in h5.text
    assert "<b>春季</b>" not in h5.text
    assert "1:30" in h5.text
    assert opened["media_access_ref"] in h5.text
    assert "xftp://" not in h5.text

    ticket = parse_qs(urlsplit(opened["player_url"]).query)["ticket"][0]
    ticket_head, ticket_sig = ticket.rsplit(".", 1)
    tampered = ticket_head + "." + ("A" if ticket_sig[0] != "A" else "B") + ticket_sig[1:]
    bad = client.get("/h5/video/%s" % free["video_id"],
                     params={"ticket": tampered})
    assert bad.status_code == 401 and "player_ticket_invalid" in bad.text
    mismatch = client.get("/h5/video/%s" % paid["video_id"],
                          params={"ticket": ticket})
    assert mismatch.status_code == 403
    assert "player_ticket_scope_mismatch" in mismatch.text
    expired_ticket = gateway.business.video.player_ticket(
        free["video_id"], pairwise, ttl_ms=-1000)
    expired = client.get("/h5/video/%s" % free["video_id"],
                         params={"ticket": expired_ticket})
    assert expired.status_code == 401 and "player_ticket_expired" in expired.text

    # Buying the membership item issues the entitlement that unlocks the video.
    cart = _ok(client.post("/api/v1/business/cart", headers=headers, json={
        "items": [{"item_id": membership["item_id"], "quantity": 1}]}))["cart"]
    order = _ok(client.post("/api/v1/business/orders", headers=headers,
                            json={"cart_id": cart["cart_id"]}))["order"]
    assert order["state"] == "pending_confirmation"
    confirmed = _ok(client.post("/api/v1/business/orders/confirm", headers=headers,
                                json={"order_id": order["order_id"]}))
    assert confirmed["order"]["state"] == "fulfilled"
    settlement = confirmed["order"]["metadata"]["settlement"]
    assert len(settlement["entitlement_ids"]) == 1
    _verify(gateway, confirmed["card"])
    assert confirmed["card"]["fields"]["state"] == "fulfilled"

    unlocked = _ok(client.get("/api/v1/business/videos/%s" % paid["video_id"],
                              headers=headers))
    assert unlocked["media_access_ref"].startswith("vref_")
    _verify(gateway, unlocked["card"])
    assert unlocked["card"]["fields"]["locked"] is False
    paid_h5 = client.get(unlocked["player_url"])
    assert paid_h5.status_code == 200 and "会员专享花絮" in paid_h5.text
    assert unlocked["media_access_ref"] in paid_h5.text
    assert "xftp://" not in paid_h5.text

    refreshed = _ok(client.get("/api/v1/business/catalog", headers=headers))
    assert set(refreshed["unlocked_video_ids"]) == {
        free["video_id"], paid["video_id"], draft["video_id"]}
    mine = _ok(client.get("/api/v1/business/mine", headers=headers))
    capabilities = [row["capability_id"] for row in mine["entitlements"]]
    assert "catalog." + membership["item_id"] in capabilities


# ── 4. mall order split, fulfillment, disconnect ────────────────────────────


def test_ecommerce_order_split_fulfillment_and_disconnect(video_gateway):
    client, root = video_gateway["client"], video_gateway["root"]
    gateway = video_gateway["gateway"]

    merchant = _create_merchant(client, root, display_name="Acme Shop",
                                industry="ecommerce")
    merchant_id = merchant["merchant_id"]
    done = _complete(client, root, merchant_id)
    gateway.db.execute(
        "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms, blocked, tags)"
        " VALUES (88, 1, 1, 0, '[]')")
    gateway.notify.record_issued(done["token_id"], merchant_id, 88)
    customer = _redeem(client, done["token"], "pytest-ecommerce-customer-0001")
    headers = customer["headers"]
    pairwise = customer["pairwise_connection_id"]

    items = _items(client, root, merchant_id)
    physical = next(item for item in items
                    if item["external_item_id"] == "seed.ecommerce.tshirt")
    digital = next(item for item in items
                   if item["external_item_id"] == "seed.ecommerce.giftcard")
    assert physical["fulfillment_type"] == "physical_goods"
    assert digital["fulfillment_type"] == "digital_entitlement"

    catalog = _ok(client.get("/api/v1/business/catalog", headers=headers))
    assert len(catalog["cards"]) == 3 and catalog["videos"] == []
    for card in catalog["cards"]:
        _verify(gateway, card)

    cart = _ok(client.post("/api/v1/business/cart", headers=headers, json={
        "items": [{"item_id": physical["item_id"], "quantity": 1},
                  {"item_id": digital["item_id"], "quantity": 1}]}))["cart"]
    assert cart["total_minor"] == 9900 + 10000
    assert {line["fulfillment_type"] for line in cart["items"]} == {
        "physical_goods", "digital_entitlement"}

    placed = _ok(client.post("/api/v1/business/orders", headers=headers,
                             json={"cart_id": cart["cart_id"]}))
    order = placed["order"]
    order_id = order["order_id"]
    assert order["state"] == "pending_confirmation"
    _verify(gateway, placed["card"])
    assert placed["card"]["fields"]["order_id"] == order_id

    confirmed = _ok(client.post("/api/v1/business/orders/confirm", headers=headers,
                                json={"order_id": order_id}))
    assert confirmed["order"]["state"] == "confirmed"
    settlement = confirmed["order"]["metadata"]["settlement"]
    assert len(settlement["entitlement_ids"]) == 1
    assert confirmed["order"]["metadata"]["stock_decremented_items"] == [
        physical["item_id"]]
    _verify(gateway, confirmed["card"])
    assert confirmed["card"]["fields"]["state"] == "confirmed"
    after_items = {item["item_id"]: item for item in _items(client, root, merchant_id)}
    assert after_items[physical["item_id"]]["inventory"] == 49
    assert after_items[digital["item_id"]]["inventory"] == 0

    processing = _ok(client.post(
        "/api/v1/admin/business/orders/%s/transition" % order_id,
        headers=root, json={"state": "processing"}))
    assert processing["order"]["state"] == "processing"
    _verify(gateway, processing["card"])
    assert processing["card"]["fields"]["state"] == "processing"

    fulfilled = _ok(client.post(
        "/api/v1/admin/business/orders/%s/transition" % order_id,
        headers=root, json={"state": "fulfilled"}))
    assert fulfilled["order"]["state"] == "fulfilled"
    _verify(gateway, fulfilled["card"])
    assert fulfilled["card"]["fields"]["state"] == "fulfilled"

    for event_key in ("order.confirmed:%s:confirmed" % order_id,
                      "order.processing:%s:processing" % order_id,
                      "order.fulfilled:%s:fulfilled" % order_id):
        row = gateway.db.query_one(
            "SELECT kind, contact_id, status FROM notify_events WHERE event_key = ?",
            (event_key,))
        assert row is not None, event_key
        assert row["contact_id"] == 88
        assert row["kind"] == event_key.split(":")[0]

    orders = _ok(client.get("/api/v1/business/orders", headers=headers))
    assert [item["order_id"] for item in orders["orders"]] == [order_id]
    for card in orders["cards"]:
        _verify(gateway, card)

    # Self-service disconnect revokes the pairwise session immediately.
    receipt = _ok(client.post("/api/v1/business/connect/disconnect",
                              headers=headers, json={"reason": "user_done"}))
    assert receipt["ok"] is True and receipt["status"] == "revoked"
    assert receipt["pairwise_connection_id"] == pairwise
    assert receipt["revoked_at"].endswith("Z")
    assert "bcs_" not in json.dumps(receipt)

    _refused(client.get("/api/v1/business/mine", headers=headers),
             401, "business_session_invalid")
    _refused(client.get("/api/v1/business/catalog", headers=headers),
             401, "business_session_invalid")
    _refused(client.post("/api/v1/business/cart", headers=headers, json={
        "items": [{"item_id": physical["item_id"], "quantity": 1}]}),
        401, "business_session_invalid")
    replay = _ok(client.post("/api/v1/business/connect/disconnect",
                             headers=headers, json={"reason": "user_done"}))
    assert replay["status"] == "revoked"
    assert replay["revoked_at"] == receipt["revoked_at"]
    consent = gateway.db.query_one(
        "SELECT status, revoked_reason FROM biz_customer_consents"
        " WHERE pairwise_connection_id = ?", (pairwise,))
    assert consent["status"] == "revoked"
    assert consent["revoked_reason"] == "user_done"


# ── 5. admin broadcast builds signed cards ──────────────────────────────────


def test_admin_broadcast_builds_signed_video_and_product_card(video_gateway):
    client, root = video_gateway["client"], video_gateway["root"]
    gateway = video_gateway["gateway"]

    merchant = _create_merchant(client, root, display_name="Creator Studio",
                                industry="creator")
    merchant_id = merchant["merchant_id"]
    _complete(client, root, merchant_id)
    video = _create_video(client, root, merchant_id, title="上新视频",
                          media_ref="xftp://media/new.mp4")
    item = _items(client, root, merchant_id)[0]
    draft = _create_video(client, root, merchant_id, title="草稿",
                          listing_state="draft", external_video_id="draft-card")
    other = _create_merchant(client, root, display_name="Other Shop",
                             industry="ecommerce")
    for contact_id in (301, 302):
        gateway.db.execute(
            "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms,"
            " blocked, tags) VALUES (?, 1, 1, 0, '[]')", (contact_id,))

    campaign = _ok(client.post("/api/v1/admin/broadcast", headers=root, json={
        "title": "视频号更新", "body_text": "新视频上线，点击卡片观看。",
        "rate_per_minute": 600, "contact_ids": [301, 302],
        "card_type": "video", "subject_id": video["video_id"]}))["campaign"]
    assert campaign["total"] == 2
    assert campaign["has_card"] is True
    assert campaign["card_type"] == "video_content"
    assert campaign["merchant_id"] == merchant_id
    assert campaign["delivery"]["queued"] == 2
    row = gateway.db.query_one(
        "SELECT card_json, merchant_id FROM broadcast_campaigns"
        " WHERE campaign_id = ?", (campaign["campaign_id"],))
    assert row["merchant_id"] == merchant_id
    card = json.loads(row["card_json"])
    _verify(gateway, card)
    assert card["card_type"] == "video_content"
    assert card["fields"]["video_id"] == video["video_id"]
    assert card["fields"]["locked"] is False
    assert card["fields"]["media_access_ref"].startswith("vref_")
    assert card["fields"]["player_url"] == ""
    events = gateway.db.query(
        "SELECT event_key, status, detail_json FROM notify_events"
        " WHERE kind = 'broadcast' ORDER BY event_key")
    assert [event["event_key"] for event in events] == [
        "broadcast:%s:301" % campaign["campaign_id"],
        "broadcast:%s:302" % campaign["campaign_id"]]
    for event in events:
        assert event["status"] == "queued"
        detail = json.loads(event["detail_json"])
        assert detail["has_card"] is True
        assert detail["title"] == "视频号更新"

    product_campaign = _ok(client.post("/api/v1/admin/broadcast", headers=root,
                                       json={
        "title": "商品上架", "body_text": "新品到店。",
        "rate_per_minute": 30, "contact_ids": [301],
        "card_type": "product", "subject_id": item["item_id"]}))["campaign"]
    assert product_campaign["has_card"] is True
    assert product_campaign["card_type"] == "catalog_item"
    assert product_campaign["merchant_id"] == merchant_id
    row = gateway.db.query_one(
        "SELECT card_json FROM broadcast_campaigns WHERE campaign_id = ?",
        (product_campaign["campaign_id"],))
    _verify(gateway, json.loads(row["card_json"]))

    for body in (
            {"title": "x", "body_text": "y", "rate_per_minute": 0,
             "contact_ids": [301]},
            {"title": "x", "body_text": "y", "rate_per_minute": 601,
             "contact_ids": [301]}):
        _refused(client.post("/api/v1/admin/broadcast", headers=root, json=body),
                 400, "invalid_rate")
    _refused(client.post("/api/v1/admin/broadcast", headers=root, json={
        "title": "x", "body_text": "y", "card_type": "widget",
        "subject_id": video["video_id"]}), 400, "invalid_card_type")
    _refused(client.post("/api/v1/admin/broadcast", headers=root, json={
        "title": "x", "body_text": "y", "card_type": "video",
        "subject_id": video["video_id"], "merchant_id": other["merchant_id"]}),
        403, "card_belongs_to_another_merchant")
    _refused(client.post("/api/v1/admin/broadcast", headers=root, json={
        "title": "x", "body_text": "y", "card_type": "video",
        "subject_id": draft["video_id"]}), 409, "video_not_listed")
    _refused(client.post("/api/v1/admin/broadcast", headers=root, json={
        "title": "x", "body_text": "y", "card_type": "video",
        "subject_id": "vid_does_not_exist"}), 404, "video_not_found")


# ── 6. real loopback WebSocket: dual frame + fulfillment push ───────────────


def test_dual_frame_broadcast_and_order_fulfillment_over_loopback_websocket(
        tmp_path, monkeypatch):
    from app.config import load_config
    from app.main import Gateway

    _clean_env(monkeypatch)

    async def scenario():
        node = FakeNode()
        await node.start()
        config = load_config(env_path=_write_node_env(tmp_path, node.url))
        gateway = Gateway(config)
        await gateway.start()
        try:
            assert await _wait_until(
                lambda: gateway.eco.bridge_connected()), "bridge never connected"
            for contact_id in (101, 102, 105):
                gateway.db.execute(
                    "INSERT INTO contacts (contact_id, first_seen_ms,"
                    " last_seen_ms, blocked, tags) VALUES (?, 1, 1, 0, '[]')",
                    (contact_id,))

            # ── broadcast: text summary + signed video card as second frame ─
            creator = gateway.business.create_merchant({
                "display_name": "Creator Studio", "industry": "creator",
                "routing_mode": "bot_first", "apply_template": True})
            creator_id = creator["merchant_id"]
            gateway.business.complete_merchant(creator_id, gateway=GATEWAY_ORIGIN)
            video = gateway.business.video.create(creator_id, {
                "title": "视频号上新", "description": "免费观看",
                "cover_url": "https://cdn.example.test/new.jpg",
                "duration_ms": 60000,
                "media_ref": "xftp://media/loopback-video.mp4"})
            merchant = gateway.business.merchants.get(creator_id)
            card = gateway.business.video.video_card(merchant, video)
            card_json = json.dumps(card, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":"))
            body_text = "新视频上线，点击卡片观看。"
            campaign = gateway.broadcast.create(
                "视频号更新", body_text, rate_per_minute=600,
                contact_ids=[101, 102], merchant_id=creator_id,
                card_json=card_json)
            campaign_id = campaign["campaign_id"]
            assert campaign["has_card"] is True
            assert campaign["card_type"] == "video_content"
            assert campaign["merchant_id"] == creator_id

            def broadcast_done():
                snapshot = gateway.broadcast.snapshot(campaign_id)
                return (snapshot["status"] == "done"
                        and snapshot["delivery"]["sent"] == 2
                        and snapshot["delivery"]["failed"] == 0)

            assert await _wait_until(broadcast_done, timeout=15.0), (
                gateway.broadcast.snapshot(campaign_id))

            texts = node.send_texts()
            assert sum(1 for text in texts if text == body_text) == 2
            card_frames = [text for text in texts
                           if text.startswith("{") and CARD_SCHEMA in text]
            assert len(card_frames) == 2
            for raw in card_frames:
                parsed = json.loads(raw)
                assert parsed["schema"] == CARD_SCHEMA
                assert parsed["card_type"] == "video_content"
                assert parsed["fields"]["video_id"] == video["video_id"]
                assert parsed["fields"]["locked"] is False
                assert parsed["fields"]["media_access_ref"].startswith("vref_")
                assert len(raw) <= 8192
                from business.cards import verify_card
                assert verify_card(parsed, gateway.business.signer.public_key) is True
            contacts = node.send_contacts()
            assert contacts.count(101) == 2 and contacts.count(102) == 2
            for index in range(0, len(contacts), 2):
                assert contacts[index] == contacts[index + 1]
            for contact_id in (101, 102):
                key = "broadcast:%s:%d" % (campaign_id, contact_id)
                row = gateway.db.query_one(
                    "SELECT status, detail_json FROM notify_events"
                    " WHERE event_key = ?", (key,))
                assert row is not None and row["status"] == "sent", key
                detail = json.loads(row["detail_json"])
                assert detail["card"] == "sent"
                assert detail["campaign_id"] == campaign_id
            assert gateway.db.scalar(
                "SELECT COUNT(*) FROM notify_events WHERE event_key LIKE ?",
                ("broadcast:%s:%%" % campaign_id,)) == 2
            assert gateway.db.query(
                "SELECT contact_id, status, error FROM broadcast_deliveries"
                " WHERE campaign_id = ? ORDER BY contact_id", (campaign_id,)
            )[0]["status"] == "sent"

            # ── order fulfillment: bound follower gets text + order card ────
            shop = gateway.business.create_merchant({
                "display_name": "Acme Shop", "industry": "ecommerce",
                "routing_mode": "bot_first", "apply_template": True})
            shop_id = shop["merchant_id"]
            done = gateway.business.complete_merchant(shop_id,
                                                      gateway=GATEWAY_ORIGIN)
            redeemed = gateway.business.merchants.redeem(
                done["token"], "pytest-loopback-order-0001")
            pairwise = redeemed["pairwise_connection_id"]
            gateway.notify.record_issued(done["token_id"], shop_id, 105)
            gateway.notify.on_redeemed(done["token_id"], pairwise, shop_id)
            assert gateway.notify.binding_for_pairwise(pairwise)["contact_id"] == 105

            shop_items = gateway.business.commerce.list_items(shop_id, listed_only=True)
            physical = next(item for item in shop_items
                            if item["external_item_id"] == "seed.ecommerce.tshirt")
            digital = next(item for item in shop_items
                           if item["external_item_id"] == "seed.ecommerce.giftcard")
            paid_video = gateway.business.video.create(shop_id, {
                "title": "权益解锁视频", "duration_ms": 30000,
                "media_ref": "xftp://media/entitled.mp4",
                "required_item_id": digital["item_id"]})
            from business.errors import BusinessError
            try:
                gateway.business.video.open_video(
                    pairwise, paid_video["video_id"], merchant_id=shop_id)
            except BusinessError as exc:
                assert exc.code == "video_locked"
            else:
                raise AssertionError("paid video opened before the order")

            cart = gateway.business.commerce.put_cart(
                pairwise,
                [{"item_id": physical["item_id"], "quantity": 1},
                 {"item_id": digital["item_id"], "quantity": 1}],
                merchant_id=shop_id)
            order = gateway.business.commerce.place_order(
                pairwise, cart_id=cart["cart_id"], merchant_id=shop_id)
            order_id = order["order_id"]
            confirmed = gateway.business.commerce.confirm_order(order_id, pairwise)
            assert confirmed["state"] == "confirmed"
            opened = gateway.business.video.open_video(
                pairwise, paid_video["video_id"], merchant_id=shop_id)
            assert opened["media_access_ref"].startswith("vref_")
            assert gateway.business.commerce.transition_order(
                order_id, "processing")["state"] == "processing"
            assert gateway.business.commerce.transition_order(
                order_id, "fulfilled")["state"] == "fulfilled"

            def fulfillment_delivered():
                row = gateway.db.query_one(
                    "SELECT status, detail_json FROM notify_events"
                    " WHERE event_key = ?",
                    ("order.fulfilled:%s:fulfilled" % order_id,))
                return row is not None and row["status"] == "sent"

            assert await _wait_until(fulfillment_delivered), \
                "fulfillment push never reached sent"
            row = gateway.db.query_one(
                "SELECT status, contact_id, detail_json FROM notify_events"
                " WHERE event_key = ?",
                ("order.fulfilled:%s:fulfilled" % order_id,))
            assert row["contact_id"] == 105
            assert json.loads(row["detail_json"])["card"] == "sent"

            texts = node.send_texts()
            assert any(order_id in text and "已完成" in text for text in texts)
            order_cards = [json.loads(text) for text in texts
                           if text.startswith("{")
                           and '"order_summary"' in text
                           and order_id in text]
            assert order_cards, "no order card frame reached the node"
            states = {card["fields"]["state"] for card in order_cards}
            assert {"confirmed", "processing", "fulfilled"}.issubset(states)
            for order_card in order_cards:
                from business.cards import verify_card
                assert verify_card(
                    order_card, gateway.business.signer.public_key) is True
            assert 105 in node.send_contacts()
        finally:
            await gateway.stop()
            await node.stop()

    asyncio.run(scenario())


# ── 7. schema v15 → v16 migration ───────────────────────────────────────────


def test_schema_v16_migrates_a_v15_database_without_loss(tmp_path):
    from app.broadcast import BroadcastService
    from app.database import Database, SCHEMA_VERSION

    path = tmp_path / "legacy-v15.db"
    fresh = Database(path)
    fresh.connection()
    fresh.close()

    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute(
            "CREATE TABLE broadcast_campaigns_v15 ("
            " campaign_id TEXT PRIMARY KEY,"
            " title TEXT NOT NULL,"
            " body_text TEXT NOT NULL,"
            " audience_tags_json TEXT NOT NULL DEFAULT '[]',"
            " rate_per_minute INTEGER NOT NULL DEFAULT 30,"
            " status TEXT NOT NULL DEFAULT 'running',"
            " pacing_anchor_ms INTEGER NOT NULL,"
            " pacing_sent INTEGER NOT NULL DEFAULT 0,"
            " total INTEGER NOT NULL DEFAULT 0,"
            " created_at_ms INTEGER NOT NULL,"
            " updated_at_ms INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO broadcast_campaigns_v15 (campaign_id, title, body_text,"
            " audience_tags_json, rate_per_minute, status, pacing_anchor_ms,"
            " pacing_sent, total, created_at_ms, updated_at_ms)"
            " VALUES ('bc_legacy', '旧活动', '旧文案', '[]', 30, 'done', 1, 0, 0, 1, 1)"
        )
        conn.execute("DROP TABLE broadcast_deliveries")
        conn.execute("DROP TABLE broadcast_campaigns")
        conn.execute(
            "ALTER TABLE broadcast_campaigns_v15 RENAME TO broadcast_campaigns")
        conn.execute("DROP TABLE biz_video_items")
        conn.execute("PRAGMA user_version=15")
        conn.commit()
    finally:
        conn.close()

    migrated = Database(path)
    try:
        assert SCHEMA_VERSION == 18
        assert migrated.connection().execute(
            "PRAGMA user_version").fetchone()[0] == 18
        row = migrated.query_one(
            "SELECT * FROM broadcast_campaigns WHERE campaign_id = 'bc_legacy'")
        assert row["title"] == "旧活动" and row["body_text"] == "旧文案"
        assert row["merchant_id"] == "" and row["card_json"] == ""
        snapshot = BroadcastService(migrated).snapshot("bc_legacy")
        assert snapshot["has_card"] is False and snapshot["card_type"] == ""
        assert snapshot["merchant_id"] == ""
        columns = {str(col[1]) for col in migrated.connection().execute(
            "PRAGMA table_info(biz_video_items)").fetchall()}
        assert {"video_id", "merchant_id", "media_ref_sealed",
                "required_item_id", "listing_state",
                "published_at_ms"} <= columns
        with migrated.transaction():
            migrated.execute(
                "UPDATE broadcast_campaigns SET merchant_id = 'mch_x',"
                " card_json = '{}' WHERE campaign_id = 'bc_legacy'")
        row = migrated.query_one(
            "SELECT merchant_id, card_json FROM broadcast_campaigns"
            " WHERE campaign_id = 'bc_legacy'")
        assert row["merchant_id"] == "mch_x" and row["card_json"] == "{}"
        assert migrated.connection().execute(
            "PRAGMA foreign_key_check").fetchall() == []
        assert migrated.connection().execute(
            "PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        migrated.close()
