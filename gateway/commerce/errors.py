# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""One refusal type for the commerce package, mapped to HTTP by `main.py`."""


class StoreError(Exception):
    """A named refusal with the HTTP status the route should answer.

    ``status`` lives here rather than in the route because the same refusal
    (``quote_expired``, ``insufficient_stock``) is raised from the trading
    engine whether the caller arrived over REST or MCP.
    """

    def __init__(self, status: int, code: str, detail: str = "") -> None:
        self.status = int(status)
        self.code = code
        self.detail = detail or code
        super().__init__("%s: %s" % (code, self.detail))

    def to_body(self) -> dict:
        return {"ok": False, "error": self.code, "detail": self.detail}
