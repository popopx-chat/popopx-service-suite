# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The one error type the Service Suite modules raise.

``StoreError``-shaped on purpose: an explicit HTTP status, a stable machine
code and a detail string. The gateway's exception handler maps it straight to
``{"ok": false, "error": <code>, "detail": <detail>}``, so a module never
needs to know whether its caller is a route, a self-test or another engine.
"""

from typing import Any

__all__ = ["SuiteError"]


class SuiteError(Exception):
    def __init__(self, http_status: int, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.http_status = int(http_status)
        self.code = str(code)
        self.detail = str(detail)

    def as_dict(self) -> Any:
        return {"error": self.code, "detail": self.detail}
