# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""``popopx.business.card.v1`` — the eight interactive commercial cards.

A card is a signed JSON object, not an image and not a link. It carries the
merchant identity, the structured fields a client renders, and the closed list
of actions the client may take. Everything a client should believe is inside
the signature; an action's ``endpoint`` is a *relative* gateway path, so a
card can never smuggle a payment page from another host into the chat.

The digital-goods rule is enforced here, at the last place before bytes leave
the gateway: a ``digital_entitlement`` or ``ai_compute`` item may not carry an
external payment/checkout URL. Those items are settled through the Service
Suite's entitlement and metering engines, and a card that offered an outside
checkout would be the bypass the compliance rule forbids.
"""

import secrets
from typing import Any, Dict, Iterable, List, Optional

from business.errors import BusinessError
from business.signing import BusinessSigner
from app.database import now_ms

__all__ = [
    "CARD_SCHEMA",
    "CARD_TYPES",
    "FULFILLMENT_TYPES",
    "DIGITAL_FULFILLMENT_TYPES",
    "build_card",
    "verify_card",
    "action",
    "assert_no_external_payment",
    "self_test",
]

CARD_SCHEMA = "popopx.business.card.v1"
CARD_TYPES = (
    "merchant_profile",
    "catalog_item",
    "order_summary",
    "booking_slot",
    "quote_approval",
    "ai_task_progress",
    "after_sales_ticket",
    "video_content",
)
FULFILLMENT_TYPES = ("physical_goods", "local_service", "digital_entitlement", "ai_compute")
DIGITAL_FULFILLMENT_TYPES = ("digital_entitlement", "ai_compute")

_EXTERNAL_PAYMENT_KEYS = frozenset(
    {"payment_url", "checkout_url", "buy_url", "external_payment_url", "stripe_url"}
)
_ACTION_ENDPOINT_PREFIXES = ("/api/v1/business/",)
_CARD_ID = "bcard_"


def _json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        raise BusinessError(400, "card_too_deep", "card fields nest deeper than 8 levels")
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, dict):
        return {str(key): _json_safe(child, depth + 1) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(child, depth + 1) for child in value]
    raise BusinessError(400, "card_field_not_json", "card fields must be JSON values")


def action(
    action_id: str,
    label: str,
    endpoint: str,
    *,
    payload_schema: Optional[Dict[str, Any]] = None,
    requires_confirmation: bool = False,
) -> Dict[str, Any]:
    if not action_id or not str(action_id).strip():
        raise BusinessError(400, "invalid_action_id", "action_id must not be empty")
    if not str(label or "").strip():
        raise BusinessError(400, "invalid_action_label", "action label must not be empty")
    endpoint = str(endpoint or "").strip()
    if not endpoint.startswith(_ACTION_ENDPOINT_PREFIXES):
        raise BusinessError(
            400,
            "action_endpoint_must_be_relative",
            "business card actions must target /api/v1/business/..., not an external URL",
        )
    return {
        "action_id": str(action_id).strip(),
        "label": str(label).strip(),
        "endpoint": endpoint,
        "payload_schema": _json_safe(payload_schema or {"type": "object", "properties": {}}),
        "requires_confirmation": bool(requires_confirmation),
    }


def _assert_no_external_payment(fields: Dict[str, Any]) -> None:
    def walk(value: Any) -> Iterable[str]:
        if isinstance(value, dict):
            for key, child in value.items():
                name = str(key).strip().lower()
                if name in _EXTERNAL_PAYMENT_KEYS:
                    yield name
                for hit in walk(child):
                    yield hit
        elif isinstance(value, (list, tuple)):
            for child in value:
                for hit in walk(child):
                    yield hit

    hits = sorted(set(walk(fields)))
    if hits:
        raise BusinessError(
            400,
            "external_payment_link_forbidden",
            "digital goods must settle through suite entitlements/metering; "
            "remove %s from the card" % ", ".join(hits),
        )


def assert_no_external_payment(fields: Dict[str, Any]) -> None:
    """Public guard so catalog writes refuse an external checkout before serving."""
    _assert_no_external_payment(fields)


def build_card(
    card_type: str,
    *,
    signer: BusinessSigner,
    merchant: Dict[str, Any],
    fields: Dict[str, Any],
    actions: Optional[List[Dict[str, Any]]] = None,
    card_id: Optional[str] = None,
    issued_at_ms: Optional[int] = None,
) -> Dict[str, Any]:
    if card_type not in CARD_TYPES:
        raise BusinessError(400, "invalid_card_type",
                            "card_type must be one of %s" % ", ".join(CARD_TYPES))
    if not isinstance(fields, dict):
        raise BusinessError(400, "invalid_card_fields", "card fields must be an object")
    fields = _json_safe(fields)
    if card_type == "video_content" or (
            card_type == "catalog_item"
            and str(fields.get("fulfillment_type")) in DIGITAL_FULFILLMENT_TYPES):
        _assert_no_external_payment(fields)
    actions = list(actions or [])
    action_ids = [str(entry.get("action_id") or "") for entry in actions]
    if len(action_ids) != len(set(action_ids)):
        raise BusinessError(400, "duplicate_action_id", "card actions must have unique action_ids")
    card = {
        "schema": CARD_SCHEMA,
        "card_id": card_id or (_CARD_ID + secrets.token_hex(10)),
        "card_type": card_type,
        "merchant": {
            "service_id": str(merchant.get("service_id") or ""),
            "display_name": str(merchant.get("display_name") or ""),
            "fingerprint": str(merchant.get("fingerprint") or signer.fingerprint),
        },
        "fields": fields,
        "actions": actions,
        "issued_at_ms": int(issued_at_ms if issued_at_ms is not None else now_ms()),
    }
    card["signature"] = signer.sign(card)
    return card


def verify_card(card: Any, public_key_b64: str) -> bool:
    import base64
    import binascii

    from commerce.ed25519 import canonical_json, verify

    if not isinstance(card, dict) or card.get("schema") != CARD_SCHEMA:
        return False
    if card.get("card_type") not in CARD_TYPES:
        return False
    signature = card.get("signature")
    if not isinstance(signature, str) or not signature:
        return False
    body = {key: value for key, value in card.items() if key != "signature"}
    try:
        padded = public_key_b64 + "=" * (-len(public_key_b64) % 4)
        public = base64.urlsafe_b64decode(padded.encode("ascii"))
        padded_sig = signature + "=" * (-len(signature) % 4)
        raw_sig = base64.urlsafe_b64decode(padded_sig.encode("ascii"))
    except (ValueError, UnicodeEncodeError, binascii.Error):
        return False
    return verify(public, canonical_json(body), raw_sig)


def self_test() -> List[str]:
    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except BusinessError as exc:
            if exc.code != code:
                raise AssertionError("%s raised %s, expected %s" % (name, exc.code, code))
            checks.append(name)
            return
        raise AssertionError(name + " did not raise")

    signer = BusinessSigner("22" * 32)
    merchant = {"service_id": "biz.demo", "display_name": "Demo Merchant"}
    one_action = [action("open_catalog", "Open catalog", "/api/v1/business/catalog")]
    for card_type in CARD_TYPES:
        card = build_card(card_type, signer=signer, merchant=merchant,
                          fields={"card_type": card_type, "n": 1}, actions=one_action)
        check("card_%s_is_signed_and_verifies" % card_type,
              card["schema"] == CARD_SCHEMA and verify_card(card, signer.public_key))
        check("card_%s_names_the_merchant" % card_type,
              card["merchant"]["service_id"] == "biz.demo")
    check("card_ids_are_unique",
          len({build_card("merchant_profile", signer=signer, merchant=merchant, fields={})["card_id"]
               for _ in range(5)}) == 5)
    check("the_fingerprint_is_the_signer_default",
          build_card("merchant_profile", signer=signer, merchant=merchant,
                     fields={})["merchant"]["fingerprint"] == signer.fingerprint)

    card = build_card("order_summary", signer=signer, merchant=merchant,
                      fields={"order_id": "ord_1", "total_minor": 100},
                      actions=one_action)
    tampered = dict(card)
    tampered["fields"] = {"order_id": "ord_1", "total_minor": 1}
    check("a_tampered_card_is_refused", verify_card(tampered, signer.public_key) is False)
    check("a_card_from_another_key_is_refused",
          verify_card(card, BusinessSigner("33" * 32).public_key) is False)
    check("a_card_without_a_schema_is_refused", verify_card({"card_type": "order_summary"}, signer.public_key) is False)

    refuses("an_unknown_card_type_is_refused", "invalid_card_type",
            lambda: build_card("receipt", signer=signer, merchant=merchant, fields={}))
    refuses("an_external_action_endpoint_is_refused", "action_endpoint_must_be_relative",
            lambda: action("pay", "Pay", "https://evil.example/pay"))
    refuses("duplicate_action_ids_are_refused", "duplicate_action_id",
            lambda: build_card("merchant_profile", signer=signer, merchant=merchant,
                               fields={}, actions=[one_action[0], one_action[0]]))
    digital = {"fulfillment_type": "digital_entitlement", "name": "Pro plan",
               "metadata": {"checkout_url": "https://evil.example/checkout"}}
    refuses("a_digital_goods_card_may_not_carry_an_external_checkout",
            "external_payment_link_forbidden",
            lambda: build_card("catalog_item", signer=signer, merchant=merchant, fields=digital))
    refuses("a_video_content_card_may_not_carry_an_external_checkout",
            "external_payment_link_forbidden",
            lambda: build_card("video_content", signer=signer, merchant=merchant, fields=digital))
    physical = {"fulfillment_type": "physical_goods", "name": "Mug"}
    check("a_physical_card_has_no_digital_gate",
          build_card("catalog_item", signer=signer, merchant=merchant,
                     fields=physical)["fields"]["name"] == "Mug")
    refuses("non_json_card_fields_are_refused", "card_field_not_json",
            lambda: build_card("merchant_profile", signer=signer, merchant=merchant,
                               fields={"bad": object()}))
    return checks
