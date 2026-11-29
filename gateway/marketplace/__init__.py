# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Open service catalog, anonymous usage metering, and the booking adapter seam.

This package is the *baseplate* for third-party services, not a plugin: it owns
two tables (``catalog_services``, ``usage_meter``), one HTTP surface under
``/api/catalog`` and no background work. A merchant registers a
``popopx.service.manifest.v1`` document, the catalog lists it, and the metering
ledger counts calls per ``service_id`` and time window.

The privacy rule is structural, not a promise:

* ``catalog_services`` stores the manifest a merchant published — no follower,
  contact, queue address or request body has a column to live in.
* ``usage_meter`` has exactly five columns (``service_id``, ``window_start_ms``,
  ``status_code``, ``calls``, ``updated_at_ms``). Caller identity, the node's
  queue address and any payload are *unrepresentable*, and the write API refuses
  identity-shaped field names by name (``identity_field_refused``) instead of
  silently dropping them, so an integration that tries to report a caller finds
  out at once.

Modules: :mod:`marketplace.manifest` (the v1 document), :mod:`marketplace.store`
(registration and browsing) and :mod:`marketplace.metering` (the counters and
quotas). Each ships its own ``self_test()`` and none of them needs a wheel.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from .errors import MarketplaceError
from .manifest import SCHEMA

__all__ = ["MarketplaceError", "SCHEMA", "is_loopback_host"]


def is_loopback_host(host: Any) -> bool:
    """Is this ASGI client address on the machine itself?

    Used by the write routes' default "local developers only" rule. Only the
    socket peer is consulted; ``X-Forwarded-For`` is deliberately ignored because
    a header is caller-controlled and trusting it would turn every proxy into a
    loopback bypass. ``localhost`` is accepted for ASGI servers that report a
    hostname instead of an address.
    """

    text = str(host or "").strip().strip("[]").lower()
    if text == "localhost":
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False
