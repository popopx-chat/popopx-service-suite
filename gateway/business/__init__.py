# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Business Commerce & Workflow: cards, merchants, commerce, workflows, ERP.

Every module here is stdlib-only at import time, like the rest of the suite's
self-test tier. Each exposes ``self_test()`` returning the passed check names;
``engine.BusinessSuite`` is the only place that wires them together, and the
cross-engine hooks live there rather than in imports.
"""

__all__ = [
    "errors",
    "privacy",
    "signing",
    "cards",
    "consents",
    "merchants",
    "commerce",
    "workflows",
    "ai_services",
    "service_management",
    "erp_bridge",
    "engine",
]
