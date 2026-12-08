# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded request-body reads shared by the gateway and its plugins.

``await request.body()`` reads whatever the peer sends before any route code
can apply a limit: a 2 GB JSON object is parsed into memory first and refused
second, if at all. These helpers refuse on the declared ``Content-Length``
before reading, and while streaming they abort as soon as the accumulated
length crosses the limit, so an attacker cannot win with a missing or lying
header.

The limits are deliberately different per surface: a JSON API body is small
and gets 1 MiB; a signed webhook body is raw provider payload and gets 512 KiB
(adapters keep their own, tighter limits where they have one).
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "BODY_LIMIT_JSON",
    "BODY_LIMIT_WEBHOOK",
    "BodyReadError",
    "BodyTooLarge",
    "read_bounded",
]

BODY_LIMIT_JSON = 1 << 20
BODY_LIMIT_WEBHOOK = 512 << 10


class BodyReadError(Exception):
    """The declared length or the stream itself could not be trusted."""


class BodyTooLarge(BodyReadError):
    """The request body crosses the surface's limit."""

    def __init__(self, limit: int) -> None:
        self.limit = int(limit)
        super().__init__("request body exceeds the %d byte limit" % self.limit)


async def read_bounded(request: Any, limit: int) -> bytes:
    """Read the whole body, refusing anything over ``limit`` bytes.

    ``request`` is duck-typed (``headers`` mapping + async ``stream()``) so this
    module stays stdlib-only: the wheel-less self-test imports the plugin
    modules that use it on an interpreter with no FastAPI installed.
    """
    limit = int(limit)
    header = request.headers.get("content-length")
    if header:
        try:
            declared = int(header)
        except (TypeError, ValueError):
            raise BodyReadError("Content-Length is not an integer") from None
        if declared < 0:
            raise BodyReadError("Content-Length is negative")
        if declared > limit:
            raise BodyTooLarge(limit)
    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise BodyTooLarge(limit)
        chunks.append(chunk)
    return b"".join(chunks)
