# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The embedded CLI chat node — loopback WebSocket, no mocks in the middle.

Every test here dials a *real* TCP socket: a stand-in node speaks the
documented WebSocket command grammar (`bots/api/COMMANDS.md` — `{"corrId",
"cmd"}` in, `{"corrId", "resp"}` out) on an ephemeral 127.0.0.1 port, and the
production `AgentBridge` / `Gateway` talk to it exactly the way they talk to
`popopx-chat-cli` on 5225. What each test pins:

* **Round trip** — the bridge pulls a follower's message out of a pushed
  `newChatItems` event and pushes `/_send` back; both directions on one link.
* **Auto-reply** — a follower types 商城, the gateway matches the seeded rule,
  and the unbound-guidance sentence reaches the node as a `/_send @<cid>`.
* **Notify push** — a bound follower gets the order sentence plus the signed
  card as the second frame, and `notify_events` flips to `sent`.
* **Broadcast pacing** — a 1/min campaign of three contacts releases exactly
  one frame per pacing interval and holds the other two queued.
* **Reconnect** — kill the node, the bridge notices, comes back when the node
  returns, and delivers again.
"""

from __future__ import annotations

import asyncio
import json
import os
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("websockets")

ADMIN_TOKEN = "pytest-node-admin-0123456789abcdef"
NODE_USER_NAME = "POPOPX Test Node"


def _clean_env(monkeypatch) -> None:
    for key in [k for k in os.environ if k.startswith("POPOPX_")]:
        monkeypatch.delenv(key, raising=False)


def _serve_compatible(handler, host, port):
    """`serve` across the websockets 12..15 range requirements.txt allows."""
    try:
        from websockets.asyncio.server import serve  # websockets >= 13
    except ImportError:  # pragma: no cover - the 12.x tier
        from websockets import serve  # type: ignore[no-redef]
    return serve(handler, host, port)


class FakeNode:
    """One stand-in `popopx-chat-cli`: answers commands, records sends, pushes events."""

    def __init__(self, port: int = 0) -> None:
        self.requested_port = port
        self.port = 0
        self.url = ""
        self.commands = []
        self.connections = []
        self._server = None

    async def start(self) -> None:
        self._server = await _serve_compatible(self._handler, "127.0.0.1", self.requested_port)
        self.port = int(self._server.sockets[0].getsockname()[1])
        self.url = "ws://127.0.0.1:%d" % self.port

    async def stop(self) -> None:
        for ws in list(self.connections):
            try:
                await ws.close()
            except Exception:  # noqa: BLE001 - closing a dead socket is not an error
                pass
        self.connections.clear()
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            self._server = None

    async def _handler(self, ws) -> None:
        self.connections.append(ws)
        try:
            async for raw in ws:
                try:
                    message = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if not isinstance(message, dict):
                    continue
                command = str(message.get("cmd") or "")
                self.commands.append(command)
                await ws.send(json.dumps(
                    {"corrId": message.get("corrId"), "resp": self._respond(command)},
                    ensure_ascii=False,
                ))
        except Exception:  # noqa: BLE001 - the test asserts through records, not logs
            pass
        finally:
            if ws in self.connections:
                self.connections.remove(ws)

    def _respond(self, command: str) -> dict:
        if command.startswith("/users"):
            return {"type": "usersList", "users": [{"user": {
                "userId": 1, "localDisplayName": NODE_USER_NAME, "activeUser": True}}]}
        if command.startswith("/_start"):
            return {"type": "chatCmdSuccess"}
        return {"type": "chatCmdSuccess"}

    async def push_message(self, contact_id: int, text: str, item_id: int = 1) -> None:
        event = {"resp": {
            "type": "newChatItems",
            "user": {"userId": 1},
            "chatItems": [{
                "chatInfo": {"type": "direct",
                             "contact": {"contactId": contact_id,
                                         "localDisplayName": "cust%d" % contact_id}},
                "chatItem": {
                    "content": {"type": "rcvMsgContent",
                                "msgContent": {"type": "text", "text": text}},
                    "meta": {"itemId": item_id},
                    "chatDir": {"type": "directRcv"},
                },
            }],
        }}
        for ws in list(self.connections):
            await ws.send(json.dumps(event, ensure_ascii=False))

    def send_texts(self) -> list:
        """The `text` of every composed message this node was asked to send."""
        out = []
        for command in self.commands:
            if not command.startswith("/_send"):
                continue
            _, _, json_part = command.partition(" json ")
            try:
                messages = json.loads(json_part)
            except ValueError:
                continue
            for item in messages if isinstance(messages, list) else [messages]:
                text = ((item or {}).get("msgContent") or {}).get("text")
                if isinstance(text, str):
                    out.append(text)
        return out

    def send_contacts(self) -> list:
        """The `<contactId>` of every `/_send @<cid>` command, in order."""
        out = []
        for command in self.commands:
            if not command.startswith("/_send @"):
                continue
            head = command.split(" ", 2)[1]
            try:
                out.append(int(head[1:]))
            except ValueError:
                continue
        return out


async def _wait_until(predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(interval)
    return False


def _write_env(tmp_path, node_url: str):
    env_file = tmp_path / "gateway.env"
    env_file.write_text(
        "POPOPX_DB_PATH=%s\n"
        "POPOPX_ADMIN_TOKEN=%s\n"
        "POPOPX_PUBLIC_BASE_URL=http://127.0.0.1:8099\n"
        "POPOPX_SERVICE_ID=svc-pytest-node\n"
        "POPOPX_SERVICE_NAME=%s\n"
        "POPOPX_NODE_WS_URL=%s\n"
        "POPOPX_NODE_RECONNECT_SECONDS=0.2\n"
        "POPOPX_NODE_COMMAND_TIMEOUT_SECONDS=5\n"
        "POPOPX_ZERO_CONFIG=off\n"
        % (tmp_path / "gateway.db", ADMIN_TOKEN, NODE_USER_NAME, node_url),
        encoding="utf-8",
    )
    env_file.chmod(0o600)
    return env_file


# ───────────────────────────── 1. bridge round trip ─────────────────────────


def test_bridge_round_trip_over_loopback_websocket(tmp_path):
    """Pull a follower's message and push a reply on one real WebSocket link."""
    from app.agent_bridge import AgentBridge

    async def scenario():
        node = FakeNode()
        await node.start()
        received = []

        async def on_message(item):
            received.append(item)

        bridge = AgentBridge(
            node.url,
            service_display_name=NODE_USER_NAME,
            command_timeout=5.0,
            reconnect_seconds=0.2,
            on_message=on_message,
        )
        try:
            await bridge.start()
            assert await _wait_until(lambda: bridge.connected), "bridge never connected"
            assert bridge.user_id == 1

            # pull: a pushed event reaches the message handler
            await node.push_message(7, "你好，请问营业时间？", item_id=101)
            assert await _wait_until(lambda: bool(received)), "no inbound message"
            assert received[0].contact_id == 7 and received[0].text.startswith("你好")

            # push: a send reaches the node addressed to the same contact
            await bridge.send_text(7, "每日 9:00–21:00。")
            assert await _wait_until(lambda: "每日 9:00–21:00。" in node.send_texts())
            assert node.send_contacts() == [7]
        finally:
            await bridge.stop()
            await node.stop()

    asyncio.run(scenario())


# ─────────────────── 1b. loopback node bypasses system proxies ──────────────


def test_bridge_bypasses_proxy_for_loopback_node(tmp_path, monkeypatch):
    """A configured proxy must not hijack the loopback node WebSocket link.

    websockets 15 enables proxy discovery by default; with a proxy that does
    not exempt 127.0.0.1 the handshake lands on the proxy and fails, leaving
    node_connected false. The bridge has to pass proxy=None for loopback.
    """
    from app.agent_bridge import AgentBridge

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    for key in ("ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(key, raising=False)

    async def scenario():
        node = FakeNode()
        await node.start()
        bridge = AgentBridge(
            node.url,
            service_display_name=NODE_USER_NAME,
            command_timeout=5.0,
            reconnect_seconds=0.2,
        )
        try:
            await bridge.start()
            assert await _wait_until(lambda: bridge.connected, timeout=3.0), (
                "loopback bridge failed to connect with HTTP_PROXY set"
            )
            assert bridge.user_id == 1
        finally:
            await bridge.stop()
            await node.stop()

    asyncio.run(scenario())


# ─────────────────────────── 2. auto-reply round trip ───────────────────────


def test_gateway_auto_reply_answers_keyword_over_the_socket(tmp_path, monkeypatch):
    """商城 from an unbound follower gets the guidance sentence via `/_send`."""
    from app.config import load_config
    from app.main import Gateway
    from app import auto_reply as auto_reply_engine

    _clean_env(monkeypatch)

    async def scenario():
        node = FakeNode()
        await node.start()
        config = load_config(env_path=_write_env(tmp_path, node.url))
        gateway = Gateway(config)
        await gateway.start()
        try:
            assert await _wait_until(lambda: gateway.eco.bridge_connected()), "bridge never connected"
            # The seed ran during async_boot: the four keyword rules exist.
            assert [rule["business_target"] for rule in gateway.auto_reply.rules()][:3] == [
                "store", "booking", "orders"]
            # Production always creates the follower row on accept (accept_contact
            # touches it before any inbound can be routed); the callbacks insert
            # references contacts(contact_id), so the row must exist here too.
            gateway.eco.touch_contact(7, "cust7")

            await node.push_message(7, "商城", item_id=101)
            assert await _wait_until(
                lambda: auto_reply_engine.UNBOUND_GUIDANCE_TEXT in node.send_texts()), \
                "the guidance sentence never reached the node"
            assert 7 in node.send_contacts()

            row = gateway.db.query_one(
                "SELECT status, handler FROM callbacks WHERE contact_id = 7")
            assert row is not None and row["status"] == "handled"
            assert str(row["handler"] or "").startswith("auto_reply")
        finally:
            await gateway.stop()
            await node.stop()

    asyncio.run(scenario())


# ──────────────────────── 3. server-initiated notify push ───────────────────


def test_gateway_notify_push_reaches_the_follower(tmp_path, monkeypatch):
    """A bound follower gets the sentence plus the card as the second frame."""
    from app.config import load_config
    from app.main import Gateway

    _clean_env(monkeypatch)

    async def scenario():
        node = FakeNode()
        await node.start()
        config = load_config(env_path=_write_env(tmp_path, node.url))
        gateway = Gateway(config)
        await gateway.start()
        try:
            assert await _wait_until(lambda: gateway.eco.bridge_connected()), "bridge never connected"
            card = {"schema": "popopx.business.card.v1", "card_type": "order_summary",
                    "order_id": "ord_pytest1"}
            gateway.notify.card_builder = lambda kind, subject: dict(card)

            gateway.notify.record_issued("tk_1", "mch_test", 7)
            gateway.notify.on_redeemed("tk_1", "pw_test", "mch_test")
            job = gateway.notify.on_event("order.created", {
                "order_id": "ord_pytest1", "merchant_id": "mch_test", "state": "created",
                "pairwise_connection_id": "pw_test",
                "total_minor": 990, "currency": "CNY",
            })
            assert job is not None and job["contact_id"] == 7

            assert await _wait_until(
                lambda: any("order ord_pytest1" in text or "ord_pytest1" in text
                            for text in node.send_texts())), "the sentence never reached the node"
            texts = node.send_texts()
            assert any("9.90 CNY" in text for text in texts)
            assert any('"card_type":"order_summary"' in text for text in texts), \
                "the signed card did not travel as its own frame"

            def settled():
                row = gateway.db.query_one(
                    "SELECT status, detail_json FROM notify_events WHERE event_key = ?",
                    ("order.created:ord_pytest1:created",))
                return row is not None and row["status"] == "sent"

            assert await _wait_until(settled), "notify_events never reached sent"
            row = gateway.db.query_one(
                "SELECT detail_json FROM notify_events WHERE event_key = ?",
                ("order.created:ord_pytest1:created",))
            assert json.loads(row["detail_json"]).get("card") == "sent"
        finally:
            await gateway.stop()
            await node.stop()

    asyncio.run(scenario())


# ───────────────────────────── 4. broadcast pacing ──────────────────────────


def test_broadcast_pacing_releases_one_per_minute_over_the_socket(tmp_path, monkeypatch):
    """A 1/min campaign of three contacts releases exactly one frame, then holds."""
    from app.config import load_config
    from app.main import Gateway

    _clean_env(monkeypatch)

    async def scenario():
        node = FakeNode()
        await node.start()
        config = load_config(env_path=_write_env(tmp_path, node.url))
        gateway = Gateway(config)
        await gateway.start()
        try:
            assert await _wait_until(lambda: gateway.eco.bridge_connected()), "bridge never connected"
            for contact_id in (71, 72, 73):
                gateway.db.execute(
                    "INSERT INTO contacts (contact_id, first_seen_ms, last_seen_ms, blocked, tags)"
                    " VALUES (?, 1, 1, 0, '[]')", (contact_id,))
            campaign = gateway.broadcast.create(
                "到货通知", "本周五新款到店，欢迎选购。", rate_per_minute=1)
            assert campaign["total"] == 3

            def one_sent():
                snap = gateway.broadcast.snapshot(campaign["campaign_id"])
                return snap["delivery"]["sent"]

            assert await _wait_until(lambda: one_sent() == 1, timeout=8.0), \
                "the pacing worker never released the first message"
            # Several 2 s ticks later the pace (1/min) must still hold: the first
            # release consumes the whole first minute's allowance.
            await asyncio.sleep(2.5)
            snap = gateway.broadcast.snapshot(campaign["campaign_id"])
            assert snap["delivery"] == {"queued": 2, "sent": 1, "failed": 0, "skipped": 0}, snap
            assert node.send_texts() == ["本周五新款到店，欢迎选购。"]
            assert node.send_contacts() == [71]
        finally:
            await gateway.stop()
            await node.stop()

    asyncio.run(scenario())


# ──────────────────────────────── 5. reconnect ──────────────────────────────


def test_bridge_reconnects_after_the_node_restarts(tmp_path):
    """Kill the node, restart it on the same port, the link returns and delivers."""
    from app.agent_bridge import AgentBridge

    async def scenario():
        node = FakeNode()
        await node.start()
        port = node.port
        bridge = AgentBridge(
            node.url,
            service_display_name=NODE_USER_NAME,
            command_timeout=5.0,
            reconnect_seconds=0.2,
        )
        try:
            await bridge.start()
            assert await _wait_until(lambda: bridge.connected), "bridge never connected"
            await bridge.send_text(7, "第一帧")
            assert await _wait_until(lambda: "第一帧" in node.send_texts())

            await node.stop()
            assert await _wait_until(lambda: not bridge.connected, timeout=10.0), \
                "the bridge did not notice the node going away"

            restarted = FakeNode(port=port)
            await restarted.start()
            try:
                assert await _wait_until(lambda: bridge.connected, timeout=20.0), \
                    "the bridge never reconnected"
                assert bridge.stats.reconnects >= 1
                await bridge.send_text(7, "重连之后")
                assert await _wait_until(lambda: "重连之后" in restarted.send_texts())
            finally:
                await restarted.stop()
        finally:
            await bridge.stop()
            await node.stop()

    asyncio.run(scenario())
