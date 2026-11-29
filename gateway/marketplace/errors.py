# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The one refusal type the marketplace package raises.

Every refusal carries a stable machine code, an optional operator-readable
detail and the HTTP status a route should answer with. The routes translate it
without a second decision table, which is what keeps the store, the metering
ledger and the API disagreeing about nothing.
"""

from __future__ import annotations

from typing import Any

__all__ = ["MarketplaceError"]


class MarketplaceError(ValueError):
    """A marketplace operation was refused, with a stable ``code``."""

    def __init__(self, code: Any, detail: Any = "", *, status: int = 400) -> None:
        super().__init__("%s: %s" % (code, detail) if detail else str(code))
        self.code = str(code)
        self.detail = str(detail)
        self.status = int(status)
