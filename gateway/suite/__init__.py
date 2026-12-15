# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Service Suite 2.0: identity, registry, subscriptions, entitlements, metering.

Each submodule owns one concern and exposes a ``self_test()`` returning the
list of passed check names, the same convention every other module in this
gateway follows. The modules talk to each other through explicit constructor
seams (an entitlement sink, a ledger, an identity resolver) so that a unit
test can hold one side still while the other moves; nothing here reaches for
a global. The package is pure standard library except for the Ed25519
implementation already shipped under ``commerce.ed25519``.
"""

__all__ = [
    "errors",
    "identity",
    "registry",
    "subscriptions",
    "entitlements",
    "metering",
    "channel",
    "adapters",
    "credentials",
]
