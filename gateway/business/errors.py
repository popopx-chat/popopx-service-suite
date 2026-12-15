# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""One error type for the business suite.

The gateway already maps :class:`suite.errors.SuiteError` to the flat
``{"ok": False, "error": <code>, "detail": <detail>}`` body. Business is a
sibling layer, not a second error dialect, so it raises a subclass of the same
type and inherits that handler unchanged.
"""

from suite.errors import SuiteError

__all__ = ["BusinessError"]


class BusinessError(SuiteError):
    pass
