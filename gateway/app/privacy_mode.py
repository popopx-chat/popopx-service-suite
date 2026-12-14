# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Zero-IP-Retention privacy mode (``POPOPX_PRIVACY_NO_IP_LOG``).

The guarantee is structural and sits *below* every consumer of the request:
:class:`PrivacyNoIpMiddleware` is added last to the Starlette application, so
it is the outermost ASGI layer — it runs before ``admin_gate``, the body
limits, any route, logger, rate limiter, audit write or exception handler in
this process. For every ``http`` and ``websocket`` scope it

* overwrites ``scope["client"]`` with :data:`REDACTED_CLIENT` (``0.0.0.0:0``),
  so ``request.client.host`` and any ASGI-level record reads the placeholder;
* removes every source-address header (``X-Forwarded-For``, ``X-Real-IP``,
  ``CF-Connecting-IP``, ``True-Client-IP``, ``Forwarded``, ``X-Client-IP`` …)
  from ``scope["headers"]``, so application code cannot recover the address
  even when a tunnel or nginx put it there;
* leaves protocol/host headers (``X-Forwarded-Proto``/``-Host``, ``Host``,
  ``Cookie``) untouched — Host validation and the H5 HMAC keep working.

Two facts are captured *before* the erasure and stored on the scope, because
a handful of decisions legitimately need them and none of them may see the
address itself:

* ``scope["popopx.peer_loopback"]`` — was the socket peer this machine? The
  catalog's default "local writes only" rule consults this instead of the
  erased placeholder (a placeholder of ``0.0.0.0`` would otherwise read as
  *not* loopback and break local registration the moment privacy mode is on).
* ``scope["popopx.client_redacted"]`` — tells such consumers which branch to
  take, so the disabled mode keeps the historical IP-based behavior exactly.

The layer is stdlib-only so ``--self-test`` covers it in a venv without any
wheel. The Setup-Mode application (``app.setup_app``) is deliberately *not*
wrapped: its loopback passwordless bypass is a real peer check and exists
only until the wizard has run once.
"""

from __future__ import annotations

import asyncio
from typing import Any, FrozenSet, Iterable, List, MutableMapping, Tuple

from marketplace import is_loopback_host

#: What every consumer sees in place of the peer address while the mode is on.
REDACTED_CLIENT: Tuple[str, int] = ("0.0.0.0", 0)

#: Request headers that can carry the visitor's source address. Compared
#: case-insensitively (ASGI says lowercase, but a hand-made scope in an old
#: test or a middleware that re-adds a header must not slip through).
SOURCE_IP_HEADERS: FrozenSet[bytes] = frozenset(
    {
        b"x-forwarded-for",
        b"x-real-ip",
        b"cf-connecting-ip",
        b"true-client-ip",
        b"forwarded",
        b"x-client-ip",
        b"x-cluster-client-ip",
        b"client-ip",
        b"x-originating-ip",
        b"cf-pseudo-ipv4",
    }
)

SCOPE_REDACTED_KEY = "popopx.client_redacted"
SCOPE_LOOPBACK_KEY = "popopx.peer_loopback"


def redact_scope(scope: MutableMapping[str, Any]) -> bool:
    """Erase the peer address from one ASGI scope. Returns True when applied.

    Idempotent: a second call sees ``("0.0.0.0", 0)`` as the peer, which is
    not loopback, so the original loopback fact is preserved from the first
    call only. That is fine — the middleware wraps once per request.
    """
    if scope.get("type") not in ("http", "websocket"):
        return False
    client = scope.get("client")
    host = ""
    if client is not None:
        try:
            host = str(client[0])
        except (TypeError, IndexError):
            host = ""
    scope[SCOPE_LOOPBACK_KEY] = is_loopback_host(host)
    scope[SCOPE_REDACTED_KEY] = True
    scope["client"] = REDACTED_CLIENT
    headers = scope.get("headers") or ()
    scope["headers"] = [
        (name, value) for name, value in headers if bytes(name).lower() not in SOURCE_IP_HEADERS
    ]
    return True


class PrivacyNoIpMiddleware:
    """Pure ASGI (HTTP + WebSocket), so it can wrap every other middleware.

    ``BaseHTTPMiddleware`` was not used on purpose: it does not see WebSocket
    scopes at all, and the privacy guarantee must hold for the node bridge's
    ``/ws`` endpoints too.
    """

    def __init__(self, app: Any, enabled: bool = True) -> None:
        self.app = app
        self.enabled = bool(enabled)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if self.enabled and scope.get("type") in ("http", "websocket"):
            redact_scope(scope)
        await self.app(scope, receive, send)


# ────────────────────────────────── self-test ───────────────────────────────


def _scope(
    kind: str = "http",
    client: Any = ("203.0.113.7", 4711),
    headers: Iterable[Tuple[bytes, bytes]] = (),
) -> MutableMapping[str, Any]:
    return {"type": kind, "client": client, "headers": list(headers)}


def _run_middleware(make: Any, scope: Any) -> Tuple[Any, List[dict]]:
    """Drive ``make(inner)`` over a capturing inner app; return (seen scope, sent)."""
    seen: List[Any] = []
    sent: List[dict] = []

    async def inner(app_scope: Any, receive: Any, send: Any) -> None:
        seen.append(app_scope)
        await receive()
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive() -> dict:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(make(inner)(scope, receive, send))
    return seen[0], sent


def self_test() -> List[str]:
    checks: List[str] = []

    scope = _scope(
        headers=[
            (b"host", b"shop.example.test"),
            (b"x-forwarded-for", b"6.6.6.6, 10.0.0.2"),
            (b"x-real-ip", b"6.6.6.6"),
            (b"cf-connecting-ip", b"6.6.6.6"),
            (b"true-client-ip", b"6.6.6.6"),
            (b"forwarded", b"for=6.6.6.6"),
            (b"x-client-ip", b"6.6.6.6"),
            (b"cookie", b"px=1"),
        ]
    )
    assert redact_scope(scope) is True
    checks.append("an_http_scope_is_redacted_to_the_placeholder_peer")
    assert scope["client"] == REDACTED_CLIENT == ("0.0.0.0", 0)
    assert scope[SCOPE_REDACTED_KEY] is True

    checks.append("every_source_address_header_is_stripped_and_the_rest_survives")
    names = [name for name, _value in scope["headers"]]
    assert b"x-forwarded-for" not in names and b"x-real-ip" not in names
    assert b"cf-connecting-ip" not in names and b"true-client-ip" not in names
    assert b"forwarded" not in names and b"x-client-ip" not in names
    assert names == [b"host", b"cookie"]

    checks.append("a_capitalised_header_name_is_also_stripped")
    mixed = _scope(headers=[(b"X-Forwarded-For", b"6.6.6.6"), (b"Cookie", b"a=b")])
    redact_scope(mixed)
    assert [name for name, _value in mixed["headers"]] == [b"Cookie"]

    checks.append("the_loopback_fact_is_captured_not_guessed")
    local = _scope(client=("127.0.0.1", 5000))
    redact_scope(local)
    assert local[SCOPE_LOOPBACK_KEY] is True and local["client"] == REDACTED_CLIENT
    distant = _scope(client=("198.51.100.9", 5000))
    redact_scope(distant)
    assert distant[SCOPE_LOOPBACK_KEY] is False
    unknown = _scope(client=None)
    redact_scope(unknown)
    assert unknown[SCOPE_LOOPBACK_KEY] is False and unknown["client"] == REDACTED_CLIENT

    checks.append("a_websocket_scope_is_redacted_too")
    ws = _scope(kind="websocket", headers=[(b"x-forwarded-for", b"6.6.6.6")])
    assert redact_scope(ws) is True
    assert ws["client"] == REDACTED_CLIENT and ws["headers"] == []

    checks.append("a_lifespan_scope_is_left_alone")
    lifespan = {"type": "lifespan"}
    assert redact_scope(lifespan) is False
    assert "client" not in lifespan and SCOPE_REDACTED_KEY not in lifespan

    checks.append("protocol_headers_survive_while_address_headers_do_not")
    proto = _scope(headers=[
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", b"shop.example.test"),
        (b"x-forwarded-for", b"6.6.6.6"),
    ])
    redact_scope(proto)
    assert [name for name, _value in proto["headers"]] == [b"x-forwarded-proto", b"x-forwarded-host"]

    checks.append("the_enabled_middleware_erases_before_the_inner_app_runs")
    inner_scope, sent = _run_middleware(
        PrivacyNoIpMiddleware, _scope(headers=[(b"x-forwarded-for", b"6.6.6.6")])
    )
    assert inner_scope["client"] == REDACTED_CLIENT
    assert inner_scope["headers"] == []
    assert inner_scope[SCOPE_REDACTED_KEY] is True
    assert [message["status"] for message in sent if "status" in message] == [204]

    checks.append("the_disabled_middleware_is_transparent")
    kept_scope, _sent = _run_middleware(
        lambda inner: PrivacyNoIpMiddleware(inner, enabled=False),
        _scope(client=("203.0.113.9", 44321), headers=[(b"x-forwarded-for", b"6.6.6.6")]),
    )
    assert kept_scope["client"] == ("203.0.113.9", 44321)
    assert kept_scope["headers"] == [(b"x-forwarded-for", b"6.6.6.6")]
    assert SCOPE_REDACTED_KEY not in kept_scope

    checks.append("a_websocket_through_the_middleware_is_redacted_before_the_app")
    ws_scope = _scope(kind="websocket", client=("10.2.3.4", 9000))
    ws_seen: List[Any] = []

    async def ws_inner(app_scope: Any, receive: Any, send: Any) -> None:
        ws_seen.append(app_scope)

    async def ws_receive() -> dict:
        return {"type": "websocket.connect"}

    async def ws_send(_message: dict) -> None:
        return None

    asyncio.run(PrivacyNoIpMiddleware(ws_inner)(ws_scope, ws_receive, ws_send))
    assert ws_seen[0]["client"] == REDACTED_CLIENT
    assert ws_seen[0][SCOPE_LOOPBACK_KEY] is False

    return checks
