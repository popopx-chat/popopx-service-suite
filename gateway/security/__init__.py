# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Service-account security: per-service credentials with least-privilege scopes.

Deliberately a package, not a single module: the ACL engine lives in
``security.scoped_acl`` and later capabilities (capability attestation, key
rotation) will be siblings that import it, never the other way round.
"""
