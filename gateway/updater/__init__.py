# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Signed release manifests, atomic self-hosted updates and automatic rollback.

Entry points:

* ``python -m updater`` / ``popopx-suite update`` — the CLI (see ``__main__``);
* :class:`updater.manager.UpdateManager` — the transaction used by the CLI and
  by the gateway's ``/api/v1/admin/update/*`` doors;
* ``GET /api/v1/admin/update/status`` shows the same audit trail the CLI writes.
"""

from updater.audit import UpdateAuditLog, verify_chain
from updater.manifest import (
    MANIFEST_FILENAME,
    MANIFEST_FORMAT,
    PRODUCT,
    SIGNATURE_SUFFIX,
    ManifestError,
    UpdateManifest,
    verify_manifest,
)
from updater.manager import (
    DEFAULT_CHECK_INTERVAL_SECONDS,
    UPDATE_MODES,
    UpdateError,
    UpdateManager,
    UpdateSettings,
    mode_allows,
    settings_from_config,
)

__all__ = [
    "DEFAULT_CHECK_INTERVAL_SECONDS",
    "MANIFEST_FILENAME",
    "MANIFEST_FORMAT",
    "PRODUCT",
    "SIGNATURE_SUFFIX",
    "UPDATE_MODES",
    "ManifestError",
    "UpdateAuditLog",
    "UpdateError",
    "UpdateManager",
    "UpdateManifest",
    "UpdateSettings",
    "mode_allows",
    "settings_from_config",
    "verify_chain",
    "verify_manifest",
]
