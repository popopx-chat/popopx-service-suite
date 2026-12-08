# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Pin the TLS hostname each outbound path actually presents (CVE-2026-63374).

The vulnerability is a primitive, not a route: CPython's ``ssl`` encodes a str
``server_hostname`` with the IDNA-2003 codec (``faß.de`` -> ``fass.de``), and
anyio before 4.14.2 handed the operator's string to it verbatim, so a
certificate issued for the *different* 2003 name would pass verification. This
suite never delivers a raw Unicode host to that call, and these tests keep it
that way at every first-party egress seam:

* httpx (ai_agent chat, web3 RPC) pre-encodes the host to an IDNA-2008 A-label
  before httpcore hands it to anyio/ssl — captured at the real
  ``TLSStream.wrap`` call, not asserted from source;
* connectors refuse a non-ASCII host outright and accept its A-label;
* the node WebSocket URL is refused at config time (see
  ``test_security_hardening.py``), because ``websockets`` passes the name to
  ssl verbatim on both supported interpreters.

No test opens a socket: the anyio seam is intercepted before the handshake.
"""

from __future__ import annotations

import asyncio
import ssl
from types import SimpleNamespace

import pytest


def _capture_httpx_tls_hostname(monkeypatch, url: str) -> dict:
    """Run one httpx GET and record the host at both anyio seams.

    httpcore connects TCP through ``anyio.connect_tcp`` and then upgrades with
    ``TLSStream.wrap(hostname=...)``; both are replaced, so the captured values
    are exactly what anyio would pass to ``ssl`` — the handshake is never
    reached and no name is resolved.
    """
    anyio = pytest.importorskip("anyio")
    tls_module = pytest.importorskip("anyio.streams.tls")
    httpx = pytest.importorskip("httpx")

    seen: dict = {}

    async def fake_connect_tcp(*args, **kwargs):
        seen["connect_tcp_host"] = kwargs.get("remote_host", args[0] if args else None)

        class _FakeStream:
            async def aclose(self) -> None:
                pass

        return _FakeStream()

    async def fake_wrap(
        cls,
        transport_stream,
        *,
        server_side=None,
        hostname=None,
        ssl_context=None,
        standard_compatible=True,
    ):
        seen["tls_wrap_hostname"] = hostname
        raise ssl.SSLError("stop before the handshake")

    monkeypatch.setattr(anyio, "connect_tcp", fake_connect_tcp)
    monkeypatch.setattr(tls_module.TLSStream, "wrap", classmethod(fake_wrap))

    async def fetch() -> None:
        async with httpx.AsyncClient(trust_env=False) as client:
            with pytest.raises(Exception):
                await client.get(url)

    asyncio.run(fetch())
    return seen


def test_cpython_ssl_codec_and_the_idna_package_disagree_on_sharp_s():
    # The vulnerable primitive, pinned as a measurement: the codec ssl uses
    # (IDNA 2003) folds ß to ss, while the codec httpx uses (IDNA 2008) keeps
    # it as an A-label. These are different certificate names.
    assert "faß.de".encode("idna") == b"fass.de"
    idna = pytest.importorskip("idna")
    assert idna.encode("faß.de") == b"xn--fa-hia.de"


def test_httpx_url_stores_the_alabel_not_the_unicode_name():
    httpx = pytest.importorskip("httpx")
    url = httpx.URL("https://faß.de/v1")
    # ``host`` keeps the operator's display spelling, but the wire form httpcore
    # reads is ``raw_host``, and that is the IDNA-2008 A-label.
    assert url.host == "faß.de"
    assert url.raw_host == b"xn--fa-hia.de"


def test_httpx_tls_seam_receives_the_alabel_and_never_the_unicode_name(monkeypatch):
    seen = _capture_httpx_tls_hostname(monkeypatch, "https://faß.de/v1/chat/completions")
    assert seen["connect_tcp_host"] == "xn--fa-hia.de"
    assert seen["tls_wrap_hostname"] == "xn--fa-hia.de"
    # Control: an ASCII host reaches the same hooks unchanged, so the capture
    # above is a measurement of the URL, not of a dead monkeypatch.
    control = _capture_httpx_tls_hostname(monkeypatch, "https://example.test/")
    assert control["connect_tcp_host"] == "example.test"
    assert control["tls_wrap_hostname"] == "example.test"


def test_ai_agent_chat_endpoint_is_normalized_at_the_same_seam(monkeypatch):
    from app.plugins.ai_agent_plugin import normalize_chat_endpoint

    endpoint = normalize_chat_endpoint("https://faß.de/v1")
    # The plugin itself keeps what the operator typed...
    assert endpoint == "https://faß.de/v1/chat/completions"
    # ...and the egress library is what turns it into the A-label certificate
    # name, measured at the TLS seam rather than assumed from the URL string.
    seen = _capture_httpx_tls_hostname(monkeypatch, endpoint)
    assert seen["connect_tcp_host"] == "xn--fa-hia.de"
    assert seen["tls_wrap_hostname"] == "xn--fa-hia.de"


def test_web3_rpc_endpoint_is_normalized_at_the_same_seam(monkeypatch):
    from app.plugins.web3_bridge_plugin import CHAIN_EVM, configured_rpc_urls

    urls = configured_rpc_urls(
        SimpleNamespace(web3_evm_rpc_url="https://faß.de/rpc", web3_solana_rpc_url="")
    )
    assert urls[CHAIN_EVM] == "https://faß.de/rpc"
    seen = _capture_httpx_tls_hostname(monkeypatch, urls[CHAIN_EVM])
    assert seen["connect_tcp_host"] == "xn--fa-hia.de"
    assert seen["tls_wrap_hostname"] == "xn--fa-hia.de"


def test_connectors_refuse_a_unicode_host_and_accept_its_alabel():
    from app.connectors import ConnectorError, normalize_endpoint_url

    with pytest.raises(ConnectorError) as caught:
        normalize_endpoint_url("https://faß.de/hook", resolve=False)
    assert caught.value.code == "url_host"
    endpoint = normalize_endpoint_url("https://xn--fa-hia.de/hook", resolve=False)
    assert endpoint.host == "xn--fa-hia.de"
