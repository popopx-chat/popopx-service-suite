# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The PAP delivery transport: DNS-resolved, pinned, redirect-free.

The v1 scheduler used stdlib ``urllib`` directly. That follows redirects only
if a handler is installed (it was not), but it resolves the hostname twice and
never checks the address, so a registered endpoint could point at a private or
metadata address and the gateway would dial it. This module gives the same
``(method, url, headers, body) -> (status, body)`` seam over
:func:`app.connectors.request_pinned`, which:

* resolves every address once and refuses the endpoint if any answer is
  metadata/link-local/private (unless the operator opted in);
* dials the validated address with the original host kept for ``Host``/SNI;
* refuses redirects instead of following them;
* bounds the response body.

``POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS`` is the opt-in for a self-hosted LAN
agent: without it a private endpoint is a refusal, with it plain ``http`` is
still restricted to loopback/RFC1918 destinations and metadata stays blocked.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Tuple

from app.connectors import ConnectorError, request_pinned
from app.pap.envelope import MAX_PAYLOAD_BYTES

__all__ = ["PapTransportError", "pinned_fetcher"]


class PapTransportError(Exception):
    """A transport refusal with a stable, audit-safe code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = str(code)
        self.detail = str(detail or code)
        super().__init__("%s: %s" % (self.code, self.detail))


def pinned_fetcher(
    *,
    allow_private: bool = False,
    timeout: float = 4.0,
) -> Callable[[str, str, Mapping[str, str], bytes], Tuple[int, bytes]]:
    """The fetcher the scheduler calls; one closure per gateway process."""

    def fetch(
        method: str, url: str, headers: Mapping[str, str], body: bytes
    ) -> Tuple[int, bytes]:
        try:
            response = request_pinned(
                url,
                method=method,
                headers=headers,
                body=body,
                timeout=timeout,
                max_bytes=MAX_PAYLOAD_BYTES,
                allow_private=allow_private,
            )
        except ConnectorError as exc:
            raise PapTransportError(exc.code) from exc
        if 300 <= int(response.status) < 400:
            # request_pinned returns redirects rather than following them; the
            # delivery is a failure with a name, not a silent second request.
            raise PapTransportError("redirect_refused")
        return int(response.status), response.body

    return fetch
