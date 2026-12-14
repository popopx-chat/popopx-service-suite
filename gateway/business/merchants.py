# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Free self-serve merchant onboarding and the connect handshake.

A merchant is a row plus a signed identity card. There is no approval queue
and no fee: ``create`` writes a draft, the template seeds a first catalog and
welcome copy, and ``complete`` publishes the signed card together with a
connection token. The token is shown once; only its SHA-256 and a short prefix
are stored.

A customer redeems the token (or scans the QR that carries it) with a nonce
the client owns. The pairwise id is derived, not stored as a mapping:
``HMAC(pairwise_key, merchant_id | nonce)``. The same client that keeps its
nonce reconnects to the same relationship; two merchants never see the same
identifier, and the gateway keeps no table that joins them. Redeeming grants
the token's consent scopes, so the one-click disconnect in
:class:`business.consents.ConsentService` revokes the token as well.
"""

import hashlib
import hmac
import json
import re
import secrets
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.cards import action, build_card, verify_card
from business.consents import ConsentService, CONSENT_SCOPES
from business.errors import BusinessError
from business.privacy import PAIRWISE_PATTERN
from business.signing import BusinessSigner
from suite.errors import SuiteError

__all__ = ["MerchantService", "INDUSTRY_TEMPLATES", "INDUSTRIES", "self_test"]

INDUSTRIES = (
    "ecommerce",
    "retail",
    "service",
    "consulting",
    "ai_agent",
    "saas",
    "creator",
    "automation",
)

_TOKEN_PREFIX = "bct_"
_TOKEN_ID_PREFIX = "bcn_"
_MERCHANT_ID_PREFIX = "mch_"
_SERVICE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,127}$")
_SLUG = re.compile(r"[^a-z0-9]+")

#: Eight one-click templates. Each seeds a small, real first catalog, the
#: welcome copy and (for appointment-shaped industries) bookable slots, so a
#: merchant can complete onboarding without writing a single field twice.
INDUSTRY_TEMPLATES = {
    "ecommerce": {
        "label": "E-commerce",
        "welcome": "Welcome! Browse the store and ask me anything about an order.",
        "items": [
            {"external_item_id": "seed.ecommerce.tshirt", "title": "Classic T-shirt",
             "description": "100% cotton, unisex sizes.", "fulfillment_type": "physical_goods",
             "price_minor": 9900, "currency": "CNY", "inventory": 50},
            {"external_item_id": "seed.ecommerce.tote", "title": "Canvas tote",
             "description": "Heavy canvas, everyday size.", "fulfillment_type": "physical_goods",
             "price_minor": 5900, "currency": "CNY", "inventory": 30},
            {"external_item_id": "seed.ecommerce.giftcard", "title": "Digital gift card",
             "description": "Delivered as an entitlement in this chat.",
             "fulfillment_type": "digital_entitlement", "price_minor": 10000,
             "currency": "CNY", "inventory": 0},
        ],
        "slots": 0,
        "faq": [("Shipping", "Orders ship within 48 hours; tracking arrives as a chat card."),
                ("Returns", "Unused goods can be returned within 14 days from the order card.")],
    },
    "retail": {
        "label": "Retail store",
        "welcome": "Hi! Tell me what you are looking for and I will check stock.",
        "items": [
            {"external_item_id": "seed.retail.coffee", "title": "House coffee beans 250g",
             "description": "Roasted weekly.", "fulfillment_type": "physical_goods",
             "price_minor": 6800, "currency": "CNY", "inventory": 40},
            {"external_item_id": "seed.retail.mug", "title": "Ceramic mug",
             "description": "Dishwasher safe.", "fulfillment_type": "physical_goods",
             "price_minor": 4500, "currency": "CNY", "inventory": 25},
        ],
        "slots": 0,
        "faq": [("Pickup", "Choose the pickup action on any order card.")],
    },
    "service": {
        "label": "Appointment service",
        "welcome": "Book a time that suits you; you will get a signed receipt in chat.",
        "items": [
            {"external_item_id": "seed.service.visit", "title": "On-site service visit",
             "description": "A technician visits at the booked slot.",
             "fulfillment_type": "local_service", "price_minor": 19900,
             "currency": "CNY", "inventory": 0},
            {"external_item_id": "seed.service.consult", "title": "15-minute call",
             "description": "A short remote consultation.", "fulfillment_type": "local_service",
             "price_minor": 4900, "currency": "CNY", "inventory": 0},
        ],
        "slots": 6,
        "faq": [("Reschedule", "Reschedule or cancel from the booking receipt card.")],
    },
    "consulting": {
        "label": "Professional consulting",
        "welcome": "Describe your project; I will send a quote card for approval.",
        "items": [
            {"external_item_id": "seed.consulting.assessment", "title": "Discovery assessment",
             "description": "Two-hour structured assessment with a written summary.",
             "fulfillment_type": "local_service", "price_minor": 49900,
             "currency": "CNY", "inventory": 0},
            {"external_item_id": "seed.consulting.retainer", "title": "Monthly retainer",
             "description": "Quoted per engagement through a quote card.",
             "fulfillment_type": "local_service", "price_minor": 0,
             "currency": "CNY", "inventory": 0},
        ],
        "slots": 3,
        "faq": [("Quotes", "Every quote is a card you approve or decline in one tap.")],
    },
    "ai_agent": {
        "label": "AI agent",
        "welcome": "Ask me anything; heavy tasks run on approved compute credits.",
        "items": [
            {"external_item_id": "seed.ai_agent.credits", "title": "100 compute credits",
             "description": "Metered through the service suite; no external checkout.",
             "fulfillment_type": "ai_compute", "price_minor": 2900,
             "currency": "POPX-CP", "credit_unit": "credit", "inventory": 0},
            {"external_item_id": "seed.ai_agent.report", "title": "Research report",
             "description": "One long-form report, settled in credits.",
             "fulfillment_type": "ai_compute", "price_minor": 19900,
             "currency": "POPX-CP", "credit_unit": "credit", "inventory": 0},
        ],
        "slots": 0,
        "faq": [("Data", "Sessions are private; the agent stores only what you submit.")],
    },
    "saas": {
        "label": "SaaS software",
        "welcome": "Pick a plan; access is issued as an entitlement in this chat.",
        "items": [
            {"external_item_id": "seed.saas.pro", "title": "Pro plan (monthly)",
             "description": "Entitlement issued through the service suite.",
             "fulfillment_type": "digital_entitlement", "price_minor": 9900,
             "currency": "CNY", "inventory": 0},
            {"external_item_id": "seed.saas.team", "title": "Team plan (monthly)",
             "description": "Seats are entitlements; no external checkout links.",
             "fulfillment_type": "digital_entitlement", "price_minor": 29900,
             "currency": "CNY", "inventory": 0},
        ],
        "slots": 0,
        "faq": [("Billing", "Plans are settled through suite entitlements and metering.")],
    },
    "creator": {
        "label": "Content creator",
        "welcome": "Subscribe and the content unlocks here as an entitlement.",
        "items": [
            {"external_item_id": "seed.creator.membership", "title": "Monthly membership",
             "description": "Members-only posts delivered in chat.",
             "fulfillment_type": "digital_entitlement", "price_minor": 3900,
             "currency": "CNY", "inventory": 0},
            {"external_item_id": "seed.creator.pack", "title": "Digital art pack",
             "description": "A downloadable pack, unlocked as an entitlement.",
             "fulfillment_type": "digital_entitlement", "price_minor": 5900,
             "currency": "CNY", "inventory": 0},
        ],
        "slots": 0,
        "faq": [("Access", "Entitlements are verified in the card; nothing leaves chat.")],
    },
    "automation": {
        "label": "Business automation",
        "welcome": "Tell me the workflow; approved tasks run on the automation adapter.",
        "items": [
            {"external_item_id": "seed.automation.workflow", "title": "Workflow setup",
             "description": "A scoped automation workflow, approved before dispatch.",
             "fulfillment_type": "ai_compute", "price_minor": 99900,
             "currency": "POPX-CP", "credit_unit": "credit", "inventory": 0},
            {"external_item_id": "seed.automation.audit", "title": "Automation audit",
             "description": "Review of an existing workflow.", "fulfillment_type": "ai_compute",
             "price_minor": 29900, "currency": "POPX-CP", "credit_unit": "credit",
             "inventory": 0},
        ],
        "slots": 0,
        "faq": [("Approval", "Every automation run is human-approved before it leaves the gateway.")],
    },
}


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _token_id_of(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _slug(text: str) -> str:
    cleaned = _SLUG.sub("-", str(text or "").strip().lower()).strip("-")
    return cleaned[:24] or "merchant"


class MerchantService:
    def __init__(self, db: Database, *, signer: BusinessSigner,
                 consents: Optional[ConsentService] = None,
                 identity: Any = None,
                 clock=now_ms,
                 gateway_base_url: Optional[str] = None) -> None:
        self.db = db
        self.signer = signer
        self.consents = consents
        self.identity = identity
        self.clock = clock
        #: ``None`` = no gateway configured (a caller may derive one from the
        #: request); ``""`` = an operator switched the URI parameter off; a
        #: string = the origin published as ``&gateway=`` on every connect URI.
        self.gateway_base_url = gateway_base_url
        self.pairwise_key = signer.hmac_key(purpose="pairwise")
        #: Optional ``(token_id, pairwise_connection_id, merchant_id)`` hook the
        #: gateway sets to bind a minted connect card to the follower who tapped
        #: it — the redeem handshake itself never names a chat contact.
        self.on_redeemed: Optional[Callable[[str, str, str], None]] = None

    # ── onboarding ──────────────────────────────────────────────────────────

    def create(self, *, display_name: str, industry: str,
               routing_mode: str = "bot_first", description: str = "",
               apply_template: bool = True) -> Dict[str, Any]:
        name = str(display_name or "").strip()
        if not name or len(name) > 120:
            raise BusinessError(400, "invalid_display_name",
                                "display_name must be 1-120 characters")
        if industry not in INDUSTRIES:
            raise BusinessError(400, "invalid_industry",
                                "industry must be one of %s" % ", ".join(INDUSTRIES))
        if routing_mode not in ("bot_first", "human_only", "hybrid"):
            raise BusinessError(400, "invalid_routing_mode",
                                "routing_mode must be bot_first, human_only or hybrid")
        ts = self.clock()
        merchant_id = _MERCHANT_ID_PREFIX + secrets.token_hex(10)
        service_id = self._unique_service_id(industry, name)
        welcome = INDUSTRY_TEMPLATES[industry]["welcome"]
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_merchants (merchant_id, service_id, display_name,"
                " description, industry, routing_mode, availability, onboarding_state,"
                " certification_status, service_public_key, welcome_message,"
                " erp_webhook_url, erp_key_id, erp_enabled, metadata_json,"
                " created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, 'online',"
                " 'draft', 'self_declared', ?, ?, '', '', 0, '{}', ?, ?)",
                (merchant_id, service_id, name, str(description or ""), industry,
                 routing_mode, self.signer.public_key, welcome, ts, ts),
            )
        if apply_template:
            self.apply_template(merchant_id, industry)
        return self.get(merchant_id)

    def _unique_service_id(self, industry: str, name: str) -> str:
        for _ in range(6):
            candidate = "biz.%s.%s.%s" % (industry, _slug(name), secrets.token_hex(3))
            if self.db.query_one(
                "SELECT 1 FROM biz_merchants WHERE service_id = ?", (candidate,)
            ) is None:
                if _SERVICE_ID.match(candidate):
                    return candidate
        raise BusinessError(500, "service_id_exhausted", "could not allocate a service id")

    def apply_template(self, merchant_id: str, industry: Optional[str] = None) -> Dict[str, Any]:
        merchant = self.get(merchant_id)
        industry = industry or merchant["industry"]
        if industry not in INDUSTRY_TEMPLATES:
            raise BusinessError(400, "invalid_industry",
                                "industry must be one of %s" % ", ".join(INDUSTRIES))
        template = INDUSTRY_TEMPLATES[industry]
        ts = self.clock()
        with self.db.transaction() as conn:
            for item in template["items"]:
                existing = conn.execute(
                    "SELECT 1 FROM biz_catalog_items WHERE merchant_id = ?"
                    " AND external_item_id = ?",
                    (merchant_id, item["external_item_id"]),
                ).fetchone()
                if existing is not None:
                    continue
                conn.execute(
                    "INSERT INTO biz_catalog_items (item_id, merchant_id,"
                    " external_item_id, title, description, fulfillment_type,"
                    " price_minor, currency, credit_unit, inventory, sku,"
                    " listing_state, metadata_json, created_at_ms, updated_at_ms)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 'listed', '{}', ?, ?)",
                    ("item_%s" % secrets.token_hex(10), merchant_id,
                     item["external_item_id"], item["title"], item["description"],
                     item["fulfillment_type"], int(item["price_minor"]),
                     item["currency"], item.get("credit_unit", ""),
                     int(item["inventory"]), ts, ts),
                )
            for index in range(int(template["slots"])):
                starts = ts + (index // 2 + 1) * 86_400_000 + (index % 2) * 14_400_000
                conn.execute(
                    "INSERT INTO biz_booking_slots (slot_id, merchant_id, item_id,"
                    " starts_at_ms, ends_at_ms, capacity, booked, state, metadata_json,"
                    " created_at_ms, updated_at_ms) VALUES (?, ?, '', ?, ?, 1, 0,"
                    " 'open', '{}', ?, ?)",
                    ("slot_%s" % secrets.token_hex(10), merchant_id, starts,
                     starts + 3_600_000, ts, ts),
                )
            for title, body in template["faq"]:
                conn.execute(
                    "INSERT INTO biz_kb_docs (doc_id, merchant_id, title, body,"
                    " digest, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                    ("kb_%s" % secrets.token_hex(10), merchant_id, title, body,
                     hashlib.sha256(body.encode("utf-8")).hexdigest(), ts),
                )
            conn.execute(
                "UPDATE biz_merchants SET welcome_message = ?, updated_at_ms = ?"
                " WHERE merchant_id = ?",
                (template["welcome"], ts, merchant_id),
            )
        return self.get(merchant_id)

    def complete(self, merchant_id: str, *,
                 gateway: Optional[str] = None) -> Dict[str, Any]:
        """Step 3: publish the signed identity card and a connect token.

        The merchant also becomes an active suite service here. Digital lines
        settle through suite entitlements/metering, and both refuse a service
        that was never registered — so onboarding is the moment the merchant
        enters that ledger. A service an operator pre-created keeps its state;
        a suspended one is not silently reactivated.

        ``gateway`` follows :meth:`connection_uri`: ``None`` publishes the
        configured base, a string overrides it for this call, and ``""``
        turns the URI parameter off.
        """
        # Refuse a bad gateway before minting a token the caller never sees.
        self._gateway_suffix(gateway)
        merchant = self.get(merchant_id)
        self._ensure_service_identity(merchant)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_merchants SET onboarding_state = 'ready', updated_at_ms = ?"
                " WHERE merchant_id = ?",
                (ts, merchant_id),
            )
        merchant = self.get(merchant_id)
        card = self.identity_card(merchant_id)
        issued = self.issue_connection_token(merchant_id)
        uri = self.connection_uri(issued["token"], merchant=merchant, gateway=gateway)
        return {
            "merchant": merchant,
            "card": card,
            "token": issued["token"],
            "token_prefix": issued["token_prefix"],
            "token_id": issued["token_id"],
            "uri": uri,
            "qr_svg": self.qr_svg(uri),
        }

    # ── reads and updates ───────────────────────────────────────────────────

    def _ensure_service_identity(self, merchant: Dict[str, Any]) -> None:
        if self.identity is None:
            return
        try:
            service = self.identity.get_service(merchant["service_id"])
        except SuiteError as exc:
            if exc.code != "service_unknown":
                raise
            service = None
        if service is None:
            self.identity.create_service({
                "service_id": merchant["service_id"],
                "service_name": merchant["display_name"],
                "trust_level": "self_hosted",
                "capabilities": ["biz.catalog", "biz.orders", "biz.after_sales"],
                "public_key": self.signer.public_key,
                "issuer_id": "platform",
            })
            self.identity.set_state(merchant["service_id"], "active",
                                    note="business onboarding")
        elif service["lifecycle_state"] == "draft":
            self.identity.set_state(merchant["service_id"], "active",
                                    note="business onboarding")

    def get(self, merchant_id_or_service_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_merchants WHERE merchant_id = ? OR service_id = ?",
            (merchant_id_or_service_id, merchant_id_or_service_id),
        )
        if row is None:
            raise BusinessError(404, "merchant_not_found",
                                "no merchant %r" % merchant_id_or_service_id)
        return self._dict(row)

    def list(self, *, industry: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        if industry is not None and industry not in INDUSTRIES:
            raise BusinessError(400, "invalid_industry", "unknown industry %r" % industry)
        clauses: List[str] = []
        params: List[Any] = []
        if industry:
            clauses.append("industry = ?")
            params.append(industry)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        rows = self.db.query(
            "SELECT * FROM biz_merchants%s ORDER BY created_at_ms DESC, merchant_id LIMIT ?"
            % where, tuple(params),
        )
        return [self._dict(row) for row in rows]

    def update(self, merchant_id: str, *, display_name: Optional[str] = None,
               description: Optional[str] = None, routing_mode: Optional[str] = None,
               availability: Optional[str] = None,
               welcome_message: Optional[str] = None) -> Dict[str, Any]:
        merchant = self.get(merchant_id)
        sets = ["updated_at_ms = ?"]
        params: List[Any] = [self.clock()]
        if display_name is not None:
            name = str(display_name).strip()
            if not name or len(name) > 120:
                raise BusinessError(400, "invalid_display_name",
                                    "display_name must be 1-120 characters")
            sets.append("display_name = ?")
            params.append(name)
        if description is not None:
            sets.append("description = ?")
            params.append(str(description)[:2000])
        if routing_mode is not None:
            if routing_mode not in ("bot_first", "human_only", "hybrid"):
                raise BusinessError(400, "invalid_routing_mode",
                                    "routing_mode must be bot_first, human_only or hybrid")
            sets.append("routing_mode = ?")
            params.append(routing_mode)
        if availability is not None:
            if availability not in ("online", "offline"):
                raise BusinessError(400, "invalid_availability",
                                    "availability must be online or offline")
            sets.append("availability = ?")
            params.append(availability)
        if welcome_message is not None:
            sets.append("welcome_message = ?")
            params.append(str(welcome_message)[:500])
        params.append(merchant["merchant_id"])
        with self.db.transaction() as conn:
            conn.execute("UPDATE biz_merchants SET %s WHERE merchant_id = ?"
                         % ", ".join(sets), tuple(params))
        return self.get(merchant["merchant_id"])

    def identity_card(self, merchant_id: str) -> Dict[str, Any]:
        merchant = self.get(merchant_id)
        fields = {
            "merchant_id": merchant["merchant_id"],
            "industry": merchant["industry"],
            "description": merchant["description"],
            "routing_mode": merchant["routing_mode"],
            "availability": merchant["availability"],
            "certification_status": merchant["certification_status"],
            "welcome_message": merchant["welcome_message"],
        }
        return build_card(
            "merchant_profile",
            signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields=fields,
            actions=[
                action("open_catalog", "Browse catalog", "/api/v1/business/catalog"),
                action("my_services", "My services", "/api/v1/business/mine"),
                action("start_after_sales", "After-sales",
                       "/api/v1/business/after-sales"),
            ],
        )

    # ── connection tokens and the redeem handshake ──────────────────────────

    def issue_connection_token(self, merchant_id: str, *,
                               scopes: Optional[List[str]] = None) -> Dict[str, Any]:
        merchant = self.get(merchant_id)
        requested = list(scopes or CONSENT_SCOPES)
        unknown = sorted(set(requested) - set(CONSENT_SCOPES))
        if unknown:
            raise BusinessError(400, "invalid_consent_scope",
                                "unknown consent scope(s): %s" % ", ".join(unknown))
        token = _TOKEN_PREFIX + secrets.token_urlsafe(32)
        token_hash = _token_id_of(token)
        token_id = _TOKEN_ID_PREFIX + secrets.token_hex(10)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_connection_tokens (token_id, merchant_id, token_hash,"
                " token_prefix, kind, pairwise_connection_id, scopes_json, state,"
                " created_at_ms, revoked_at_ms) VALUES (?, ?, ?, ?, 'channel', '', ?,"
                " 'active', ?, NULL)",
                (token_id, merchant["merchant_id"], token_hash, token[:12],
                 _json(sorted(set(requested))), ts),
            )
        return {"token": token, "token_id": token_id, "token_prefix": token[:12],
                "scopes": sorted(set(requested)), "created_at_ms": ts}

    def revoke_sessions(self, pairwise_connection_id: str) -> int:
        """The one-click disconnect cascade: every session token of one pair."""
        pairwise = str(pairwise_connection_id)
        ts = self.clock()
        with self.db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE biz_connection_tokens SET state = 'revoked', revoked_at_ms = ?"
                " WHERE pairwise_connection_id = ? AND kind = 'session'"
                " AND state = 'active'",
                (ts, pairwise),
            )
            return int(cursor.rowcount or 0)

    def verify_session(self, pairwise_connection_id: str, session_token: str) -> bool:
        try:
            merchant = self.merchant_for_pairwise(pairwise_connection_id)
        except BusinessError:
            return False
        if self.consents is None or self.consents.active(
                merchant["merchant_id"], pairwise_connection_id) is None:
            return False
        row = self.db.query_one(
            "SELECT * FROM biz_connection_tokens WHERE token_hash = ?"
            " AND kind = 'session' AND pairwise_connection_id = ? AND state = 'active'",
            (_token_id_of(str(session_token or "")), str(pairwise_connection_id)),
        )
        return row is not None

    def resolve_session(self, pairwise_connection_id: str,
                        session_token: str) -> Dict[str, Any]:
        """The stored session-token row behind a pair, active *or* revoked.

        ``verify_session`` answers "may this request proceed?"; the customer
        disconnect needs the narrower question "was this token really issued
        for the pair it names?" — a retry after the first disconnect must
        still read its own revocation receipt. A token that was never issued
        is a 401; a token issued for another pair is a 403 and nothing is
        revoked, because the caller only ever acts on the row's own pair.
        """
        pairwise = str(pairwise_connection_id or "").strip()
        row = self.db.query_one(
            "SELECT * FROM biz_connection_tokens WHERE token_hash = ?"
            " AND kind = 'session'",
            (_token_id_of(str(session_token or "")),),
        )
        if row is None:
            raise BusinessError(401, "business_session_invalid",
                                "the pairwise session does not exist")
        if str(row["pairwise_connection_id"]) != pairwise:
            raise BusinessError(403, "business_session_scope_mismatch",
                                "the session token belongs to a different"
                                " pairwise connection")
        return {
            "token_id": row["token_id"],
            "merchant_id": row["merchant_id"],
            "pairwise_connection_id": row["pairwise_connection_id"],
            "state": row["state"],
            "created_at_ms": int(row["created_at_ms"]),
            "revoked_at_ms": (int(row["revoked_at_ms"])
                              if row["revoked_at_ms"] is not None else None),
        }

    def connection_uri(self, token: str, *, merchant: Optional[Dict[str, Any]] = None,
                       merchant_id: str = "",
                       gateway: Optional[str] = None) -> str:
        """The ``popopx://service/`` connect URI, with the gateway base baked in.

        A scanning client must know which gateway to redeem against — nothing
        production is compiled into it. ``gateway=None`` publishes the
        configured base (``gateway_base_url``, normally the public origin), a
        string overrides it for one call, and an empty string turns the
        parameter off. The base is trimmed of trailing slashes and
        percent-encoded whole (``https%3A%2F%2Fsuite.example``), so the client
        decodes exactly the configured origin; a non-http(s) value is a 400,
        never a silently dropped parameter.
        """
        if merchant is None:
            merchant = self.get(merchant_id)
        uri = "popopx://service/%s?fp=%s&channel=%s" % (
            merchant["service_id"], self.signer.fingerprint, str(token),
        )
        return uri + self._gateway_suffix(gateway)

    def _gateway_suffix(self, gateway: Optional[str]) -> str:
        """The validated, percent-encoded ``&gateway=`` suffix (or ``""``)."""
        base = self.gateway_base_url if gateway is None else gateway
        text = str(base or "").strip().rstrip("/")
        if not text:
            return ""
        if not text.lower().startswith(("http://", "https://")) or " " in text:
            raise BusinessError(400, "invalid_gateway_url",
                                "gateway must be an http(s) URL: %r" % (text,))
        return "&gateway=" + urllib.parse.quote(text, safe="")

    @staticmethod
    def qr_svg(text: str) -> Optional[str]:
        """An inline SVG QR, or ``None`` on an interpreter without the wheel.

        The console and the quickstart both carry the URI as text, so a
        missing optional dependency degrades to copy/paste instead of a 500.
        """
        try:
            import qrcode  # type: ignore
            import qrcode.image.svg  # type: ignore
        except Exception:  # noqa: BLE001 - optional dependency
            return None
        image = qrcode.make(str(text), image_factory=qrcode.image.svg.SvgPathImage)
        buffer = __import__("io").BytesIO()
        image.save(buffer)
        return buffer.getvalue().decode("utf-8")

    def redeem(self, token: str, client_nonce: str) -> Dict[str, Any]:
        raw = str(token or "").strip()
        if not raw.startswith(_TOKEN_PREFIX):
            raise BusinessError(403, "connection_token_invalid",
                                "the connection token is not valid")
        if not isinstance(client_nonce, str) or not re.match(PAIRWISE_PATTERN, client_nonce):
            raise BusinessError(400, "invalid_client_nonce",
                                "client_nonce must match %s" % PAIRWISE_PATTERN)
        row = self.db.query_one(
            "SELECT * FROM biz_connection_tokens WHERE token_hash = ?", (_token_id_of(raw),)
        )
        if row is None or row["state"] != "active" or row["kind"] != "channel":
            raise BusinessError(403, "connection_token_invalid",
                                "the connection token is not active")
        merchant = self.get(str(row["merchant_id"]))
        pairwise = "pw_" + hmac.new(
            self.pairwise_key,
            ("%s|%s" % (merchant["merchant_id"], client_nonce)).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:46]
        scopes = json.loads(row["scopes_json"] or "[]")
        if self.consents is None:
            raise BusinessError(500, "consents_unavailable",
                                "the consent service is not wired")
        session_token = "bcs_" + secrets.token_urlsafe(32)
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_connection_tokens (token_id, merchant_id, token_hash,"
                " token_prefix, kind, pairwise_connection_id, scopes_json, state,"
                " created_at_ms, revoked_at_ms) VALUES (?, ?, ?, ?, 'session', ?, ?,"
                " 'active', ?, NULL)",
                (_TOKEN_ID_PREFIX + secrets.token_hex(10), merchant["merchant_id"],
                 _token_id_of(session_token), session_token[:12], pairwise,
                 _json(sorted(set(scopes))), ts),
            )
        consent = self.consents.grant(
            merchant["merchant_id"], pairwise, scopes=scopes, refs={},
        )
        if self.on_redeemed is not None:
            try:
                self.on_redeemed(str(row["token_id"]), pairwise,
                                 str(merchant["merchant_id"]))
            except Exception:  # noqa: BLE001 — a binding miss must not fail redeem
                pass
        return {
            "pairwise_connection_id": pairwise,
            "session_token": session_token,
            "consent": consent,
            "merchant": merchant,
            "card": self.identity_card(merchant["merchant_id"]),
        }

    def merchant_for_pairwise(self, pairwise_connection_id: str,
                              merchant_id: Optional[str] = None) -> Dict[str, Any]:
        if merchant_id:
            merchant = self.get(merchant_id)
            if self.consents is None or self.consents.active(
                    merchant["merchant_id"], pairwise_connection_id) is None:
                raise BusinessError(403, "connection_revoked",
                                    "this pairwise connection is not active for the merchant")
            return merchant
        rows = self.db.query(
            "SELECT m.* FROM biz_customer_consents c JOIN biz_merchants m"
            " ON m.merchant_id = c.merchant_id"
            " WHERE c.pairwise_connection_id = ? AND c.status = 'active'"
            " ORDER BY c.created_at_ms DESC",
            (pairwise_connection_id,),
        )
        if not rows:
            raise BusinessError(403, "connection_revoked",
                                "this pairwise connection is not active")
        if len({row["merchant_id"] for row in rows}) > 1:
            raise BusinessError(400, "merchant_required",
                                "this pairwise id has connections to several merchants;"
                                " name the merchant")
        return self._dict(rows[0])

    # ── overview / helpers ──────────────────────────────────────────────────

    def overview(self) -> Dict[str, Any]:
        merchants = self.db.scalar("SELECT COUNT(*) FROM biz_merchants", default=0)
        ready = self.db.scalar(
            "SELECT COUNT(*) FROM biz_merchants WHERE onboarding_state = 'ready'", default=0)
        active_consents = self.db.scalar(
            "SELECT COUNT(*) FROM biz_customer_consents WHERE status = 'active'", default=0)
        orders_by_state: Dict[str, int] = {}
        for row in self.db.query(
            "SELECT state, COUNT(*) AS count FROM biz_orders GROUP BY state ORDER BY state"
        ):
            orders_by_state[str(row["state"])] = int(row["count"])
        open_after_sales = self.db.scalar(
            "SELECT COUNT(*) FROM biz_after_sales WHERE state = 'open'", default=0)
        dead_letters = self.db.scalar(
            "SELECT COUNT(*) FROM biz_webhook_deliveries WHERE status = 'dead_letter'",
            default=0)
        pending_tasks = self.db.scalar(
            "SELECT COUNT(*) FROM biz_ai_tasks WHERE state = 'proposed'", default=0)
        return {
            "merchants": int(merchants),
            "ready_merchants": int(ready),
            "active_connections": int(active_consents),
            "orders_by_state": orders_by_state,
            "open_after_sales": int(open_after_sales),
            "erp_dead_letters": int(dead_letters),
            "pending_ai_tasks": int(pending_tasks),
            "industries": list(INDUSTRIES),
        }

    @staticmethod
    def _dict(row: Any) -> Dict[str, Any]:
        return {
            "merchant_id": row["merchant_id"],
            "service_id": row["service_id"],
            "display_name": row["display_name"],
            "description": row["description"],
            "industry": row["industry"],
            "routing_mode": row["routing_mode"],
            "availability": row["availability"],
            "onboarding_state": row["onboarding_state"],
            "certification_status": row["certification_status"],
            "service_public_key": row["service_public_key"],
            "welcome_message": row["welcome_message"],
            "erp_enabled": bool(row["erp_enabled"]),
            "erp_webhook_url": row["erp_webhook_url"],
            "erp_key_id": row["erp_key_id"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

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

    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "merchants.db")
        signer = BusinessSigner("44" * 32)
        consents = ConsentService(db)
        service = MerchantService(db, signer=signer, consents=consents)
        consents.session_revoker = service.revoke_sessions

        check("all_eight_industry_templates_exist", len(INDUSTRY_TEMPLATES) == 8)
        check("the_template_vocabulary_matches_the_industry_list",
              set(INDUSTRY_TEMPLATES) == set(INDUSTRIES))

        shop = service.create(display_name="Corner Shop", industry="retail")
        check("onboarding_starts_in_draft", shop["onboarding_state"] == "draft")
        check("the_service_id_is_public_and_safe",
              shop["service_id"].startswith("biz.retail."))
        items = db.query(
            "SELECT * FROM biz_catalog_items WHERE merchant_id = ?", (shop["merchant_id"],))
        check("the_retail_template_seeds_a_catalog", len(items) == 2)
        check("seeded_items_are_listed",
              all(row["listing_state"] == "listed" for row in items))
        kb = db.query("SELECT * FROM biz_kb_docs WHERE merchant_id = ?",
                      (shop["merchant_id"],))
        check("the_template_seeds_welcome_faq", len(kb) >= 1)

        studio = service.create(display_name="Studio", industry="service")
        slots = db.query("SELECT * FROM biz_booking_slots WHERE merchant_id = ?",
                         (studio["merchant_id"],))
        check("the_service_template_seeds_bookable_slots", len(slots) == 6)

        done = service.complete(shop["merchant_id"])
        check("completing_onboarding_publishes_the_merchant",
              done["merchant"]["onboarding_state"] == "ready")
        check("the_identity_card_verifies",
              verify_card(done["card"], signer.public_key) is True)
        check("the_connection_uri_names_the_service_and_channel",
              done["uri"].startswith("popopx://service/%s?fp=" % shop["service_id"])
              and "channel=" + done["token"] in done["uri"])
        check("the_qr_is_svg_or_absent",
              done["qr_svg"] is None or "<svg" in done["qr_svg"])

        gated = MerchantService(db, signer=signer, consents=consents,
                                gateway_base_url="https://suite.popopx.chat/")
        live = service.get(shop["merchant_id"])
        gated_uri = gated.connection_uri(done["token"], merchant=live)
        check("the_default_gateway_is_appended_percent_encoded",
              gated_uri.endswith("&gateway=https%3A%2F%2Fsuite.popopx.chat"))
        override_uri = gated.connection_uri(done["token"], merchant=live,
                                            gateway="https://alt.example.test/")
        check("an_explicit_gateway_overrides_the_configured_base",
              override_uri.endswith("&gateway=https%3A%2F%2Falt.example.test")
              and "suite.popopx.chat" not in override_uri)
        off_uri = gated.connection_uri(done["token"], merchant=live, gateway="")
        check("an_empty_gateway_turns_the_parameter_off",
              "gateway=" not in off_uri and off_uri.endswith(done["token"]))
        check("an_unconfigured_gateway_adds_nothing",
              "gateway=" not in service.connection_uri(done["token"], merchant=live))
        refuses("a_non_http_gateway_is_refused", "invalid_gateway_url",
                lambda: gated.connection_uri(done["token"], merchant=live,
                                             gateway="ftp://suite.popopx.chat"))

        nonce = "client-nonce-0001"
        first = service.redeem(done["token"], nonce)
        again = service.redeem(done["token"], nonce)
        other = service.redeem(done["token"], "client-nonce-0002")
        check("redeeming_grants_the_consent", first["consent"]["status"] == "active")
        check("redeem_issues_a_per_connection_session_token",
              first["session_token"].startswith("bcs_"))
        check("the_session_token_verifies",
              service.verify_session(first["pairwise_connection_id"],
                                     first["session_token"]) is True)
        check("the_same_nonce_reconnects_the_same_pair",
              first["pairwise_connection_id"] == again["pairwise_connection_id"])
        check("another_nonce_is_another_pair",
              first["pairwise_connection_id"] != other["pairwise_connection_id"])
        check("the_pairwise_id_matches_the_documented_pattern",
              re.match(PAIRWISE_PATTERN, first["pairwise_connection_id"]) is not None)
        check("the_merchant_is_resolved_from_the_pair",
              service.merchant_for_pairwise(first["pairwise_connection_id"])["merchant_id"]
              == shop["merchant_id"])

        refuses("an_unknown_token_is_refused", "connection_token_invalid",
                lambda: service.redeem("bct_unknown", nonce))
        refuses("a_malformed_nonce_is_refused", "invalid_client_nonce",
                lambda: service.redeem(done["token"], "x"))
        refuses("an_unknown_industry_is_refused", "invalid_industry",
                lambda: service.create(display_name="X", industry="spaceship"))
        refuses("an_empty_name_is_refused", "invalid_display_name",
                lambda: service.create(display_name="  ", industry="retail"))

        revoked = consents.revoke(first["pairwise_connection_id"], reason="disconnect")
        check("disconnect_revokes_the_session_token", revoked["tokens_revoked"] >= 1)
        check("a_revoked_session_token_is_invalid",
              service.verify_session(first["pairwise_connection_id"],
                                     first["session_token"]) is False)
        refuses("the_revoked_pair_is_gone", "connection_revoked",
                lambda: service.merchant_for_pairwise(first["pairwise_connection_id"]))
        check("the_unrelated_pair_survives",
              service.merchant_for_pairwise(other["pairwise_connection_id"])["merchant_id"]
              == shop["merchant_id"])
        fresh = service.redeem(done["token"], "client-nonce-0003")
        check("the_merchant_channel_token_survives_a_customer_disconnect",
              fresh["consent"]["status"] == "active")

        revoked_row = service.resolve_session(first["pairwise_connection_id"],
                                              first["session_token"])
        check("resolve_session_reads_a_revoked_row_for_the_replay",
              revoked_row["state"] == "revoked"
              and revoked_row["pairwise_connection_id"] == first["pairwise_connection_id"])
        active_row = service.resolve_session(other["pairwise_connection_id"],
                                             other["session_token"])
        check("resolve_session_reads_an_active_row", active_row["state"] == "active")
        refuses("resolve_session_refuses_a_forged_token", "business_session_invalid",
                lambda: service.resolve_session(first["pairwise_connection_id"],
                                                "bcs_forged"))
        refuses("resolve_session_refuses_another_pairs_id",
                "business_session_scope_mismatch",
                lambda: service.resolve_session(other["pairwise_connection_id"],
                                                first["session_token"]))

        shop = service.update(shop["merchant_id"], availability="offline",
                              routing_mode="hybrid")
        check("availability_and_routing_update", shop["availability"] == "offline"
              and shop["routing_mode"] == "hybrid")

        overview = service.overview()
        check("the_overview_counts_merchants", overview["merchants"] == 2)
        check("the_overview_counts_active_connections",
              overview["active_connections"] == 2)

        db.close()
    return checks
