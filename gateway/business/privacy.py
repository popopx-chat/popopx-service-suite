# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Customer privacy rules: one pairwise identifier, no global identity.

Every customer-facing call is scoped to one merchant by an opaque
``pairwise_connection_id``. The suite never asks for a phone number, an email
address, a real name or any cross-merchant identifier, and this module refuses
those keys *before* a handler can store them. The refusal is a stable error
code rather than a silent strip: a client that sends a phone number has a bug
and must see it.

Delivery addresses are the one apparent exception. A physical order needs
somewhere to go, so ``delivery_address`` is accepted — but only as an opaque
blob that the order service seals with the vault and never indexes. It is not
an identity and it is not a search key.
"""

from typing import Any, Dict, Iterable

from business.errors import BusinessError

__all__ = [
    "FORBIDDEN_CUSTOMER_KEYS",
    "PAIRWISE_PATTERN",
    "assert_no_global_identity",
    "validate_pairwise_id",
]

#: Keys that would turn a pairwise connection into a global customer graph.
#: Checked recursively, case-insensitively, at the boundary of every
#: customer-supplied body.
FORBIDDEN_CUSTOMER_KEYS = frozenset(
    {
        "phone",
        "phone_number",
        "mobile",
        "email",
        "email_address",
        "real_name",
        "full_name",
        "legal_name",
        "national_id",
        "ssn",
        "passport",
        "wechat_id",
        "telegram",
        "user_id",
        "global_user_id",
    }
)

PAIRWISE_PATTERN = r"^[A-Za-z0-9_.:-]{8,128}$"

_ALLOWED_DELIVERY_KEYS = frozenset({"delivery_address", "delivery_note"})


def _walk(value: Any, path: str) -> Iterable[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            name = str(key).strip().lower()
            if name in FORBIDDEN_CUSTOMER_KEYS:
                yield path + "." + name if path else name
            # A delivery address is opaque payload; its inner keys belong to
            # the customer's own parcel, not to this suite's identity graph,
            # so they are not inspected.
            if name in _ALLOWED_DELIVERY_KEYS:
                continue
            for hit in _walk(child, path + "." + name if path else name):
                yield hit
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            for hit in _walk(child, "%s[%d]" % (path, index)):
                yield hit


def assert_no_global_identity(body: Any) -> None:
    """Refuse a customer body that carries a global identity field."""
    hits = list(_walk(body, ""))
    if hits:
        raise BusinessError(
            400,
            "global_identity_forbidden",
            "customer fields must not include %s; use a per-merchant "
            "pairwise_connection_id instead" % ", ".join(sorted(set(hits))),
        )


def validate_pairwise_id(value: Any) -> str:
    import re

    if not isinstance(value, str) or not re.match(PAIRWISE_PATTERN, value):
        raise BusinessError(
            400,
            "invalid_pairwise_connection_id",
            "pairwise_connection_id must match %s" % PAIRWISE_PATTERN,
        )
    return value
