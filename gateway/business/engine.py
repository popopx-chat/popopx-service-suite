# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""``BusinessSuite`` — the one object the gateway, console and sandbox share.

It wires the signer, consents, merchants, commerce, workflows, AI support,
after-sales and the ERP bridge in the only order that has no import cycle:
each engine receives the ones it needs, and the cross-engine events (a quote
approval turning into an order, an order event going to the merchant's ERP)
are hooks installed here rather than direct imports.

The sandbox is deliberately stateless on the server: ``sandbox_start`` mints a
fresh channel token, redeems it with a random client nonce, and returns the
pairwise id; every later step names that pairwise id, so the simulator walks
the exact same consent checks a real customer would. ``reset`` is the
customer's one-click disconnect and cascades session tokens and entitlements.
"""

import secrets
from typing import Any, Callable, Dict, List, Optional

from app.database import Database, now_ms
from business.ai_services import AiService
from business.commerce import CommerceService
from business.consents import ConsentService
from business.erp_bridge import ErpBridge
from business.errors import BusinessError
from business.merchants import INDUSTRIES, MerchantService
from business.service_management import ServiceManagement
from business.signing import BusinessSigner
from business.video_channel import VideoChannelService
from business.workflows import WorkflowService

__all__ = ["BusinessSuite", "SANDBOX_STEPS", "self_test"]

SANDBOX_STEPS = ("connect", "catalog", "order", "booking", "quote",
                 "after_sales", "ai", "reset")

_DAY_MS = 24 * 60 * 60 * 1000


class BusinessSuite:
    def __init__(self, db: Database, *, signer: Optional[BusinessSigner] = None,
                 signing_seed: Any = None, entitlements: Any = None,
                 metering: Any = None, adapters: Any = None, vault: Any = None,
                 erp_sender: Optional[Callable[..., Any]] = None,
                 subscriptions: Any = None, identity: Any = None,
                 gateway_base_url: Optional[str] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        if signer is None:
            if signing_seed is None:
                raise ValueError("BusinessSuite needs a signer or a signing seed")
            signer = BusinessSigner(signing_seed)
        self.db = db
        self.signer = signer
        self.entitlements = entitlements
        self.metering = metering
        self.adapters = adapters
        self.vault = vault
        self.subscriptions = subscriptions
        self.clock = clock

        self.consents = ConsentService(
            db, entitlements=entitlements,
            session_revoker=lambda pairwise: self.merchants.revoke_sessions(pairwise),
            clock=clock)
        self.merchants = MerchantService(db, signer=signer,
                                         consents=self.consents,
                                         identity=identity, clock=clock,
                                         gateway_base_url=gateway_base_url)
        self.commerce = CommerceService(
            db, signer=signer, merchants=self.merchants,
            consents=self.consents, entitlements=entitlements,
            metering=metering, clock=clock)
        self.workflows = WorkflowService(
            db, signer=signer, merchants=self.merchants,
            consents=self.consents, on_quote_decided=self._on_quote_decided,
            clock=clock)
        self.ai = AiService(db, signer=signer, merchants=self.merchants,
                            consents=self.consents, adapters=adapters,
                            clock=clock)
        self.service_management = ServiceManagement(
            db, signer=signer, merchants=self.merchants,
            consents=self.consents, commerce=self.commerce, clock=clock)
        self.video = VideoChannelService(
            db, signer=signer, merchants=self.merchants,
            consents=self.consents, commerce=self.commerce,
            entitlements=entitlements, vault=vault, clock=clock)
        self.erp = ErpBridge(
            db, signer=signer, merchants=self.merchants,
            commerce=self.commerce, service_management=self.service_management,
            sender=erp_sender, clock=clock)
        self.commerce.on_order_event = self.erp.on_order_event
        self.workflows.on_booking_event = self.erp.on_booking_event
        self.service_management.on_after_sales_event = self.erp.on_after_sales_event

    # ── onboarding wizard ───────────────────────────────────────────────────

    def onboarding_status(self) -> Dict[str, Any]:
        merchants = self.merchants.list(limit=200)
        return {
            "merchants": merchants,
            "needs_onboarding": not any(m["onboarding_state"] == "ready"
                                        for m in merchants),
            "industries": list(INDUSTRIES),
        }

    def create_merchant(self, body: Dict[str, Any]) -> Dict[str, Any]:
        data = dict(body or {})
        return self.merchants.create(
            display_name=str(data.get("display_name") or ""),
            industry=str(data.get("industry") or ""),
            routing_mode=str(data.get("routing_mode") or "bot_first"),
            description=str(data.get("description") or ""),
            apply_template=bool(data.get("apply_template", True)),
        )

    def complete_merchant(self, merchant_id: str,
                          *, gateway: Optional[str] = None) -> Dict[str, Any]:
        return self.merchants.complete(merchant_id, gateway=gateway)

    def overview(self) -> Dict[str, Any]:
        overview = self.merchants.overview()
        overview["erp_deliveries"] = {
            "pending": len(self.erp.list_deliveries(status="pending", limit=500)),
            "failed": len(self.erp.list_deliveries(status="failed", limit=500)),
            "dead_letter": len(self.erp.list_deliveries(status="dead_letter",
                                                        limit=500)),
        }
        return overview

    # ── quote → order conversion ────────────────────────────────────────────

    def _on_quote_decided(self, workflow: Dict[str, Any], approved: bool) -> None:
        if not approved or workflow["kind"] != "quote":
            return
        item_id = str(workflow["detail"].get("item_id") or "")
        try:
            order = self.commerce.quick_order(
                workflow["pairwise_connection_id"], item_id,
                merchant_id=workflow["merchant_id"])
        except BusinessError as exc:
            self._record_conversion(workflow["workflow_id"],
                                    {"quote_order_error": exc.code})
            return
        self._record_conversion(workflow["workflow_id"],
                                {"order_id": order["order_id"]})

    def _record_conversion(self, workflow_id: str, detail: Dict[str, Any]) -> None:
        workflow = self.workflows.get_workflow(workflow_id)
        merged = dict(workflow["detail"])
        merged["conversion"] = detail
        import json

        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_workflows SET detail_json = ?, updated_at_ms = ?"
                " WHERE workflow_id = ?",
                (json.dumps(merged, sort_keys=True, separators=(",", ":")),
                 self.clock(), workflow_id),
            )

    # ── unified "my services" and disconnect ────────────────────────────────

    def my_services(self, pairwise_connection_id: str) -> Dict[str, Any]:
        mine = self.consents.mine(pairwise_connection_id,
                                  subscriptions=self.subscriptions)
        feed = self.video.my_feed(pairwise_connection_id)
        return {
            "pairwise_connection_id": mine["pairwise_connection_id"],
            "connections": mine["connections"],
            "scopes": mine["scopes"],
            "entitlements": mine["entitlements"],
            "subscriptions": mine["subscriptions"],
            "orders": self.commerce.orders_for_pairwise(pairwise_connection_id),
            "workflows": self.workflows.workflows_for_pairwise(pairwise_connection_id),
            "tickets": self.service_management.my_tickets(pairwise_connection_id),
            "ai_tasks": self.ai.tasks_for_pairwise(pairwise_connection_id),
            "video_channels": feed["video_channels"],
            "videos": feed["videos"],
            "video_cards": feed["video_cards"],
            "catalog": feed["catalog"],
        }

    def disconnect(self, pairwise_connection_id: str, *,
                   merchant_id: Optional[str] = None) -> Dict[str, Any]:
        return self.consents.revoke(pairwise_connection_id,
                                    merchant_id=merchant_id)

    def disconnect_connection(self, pairwise_connection_id: str, *,
                              reason: str = "") -> Dict[str, Any]:
        """The customer-facing disconnect: reason on the row, one chained event,
        and an idempotent receipt a retrying client can finish on."""
        return self.consents.disconnect(pairwise_connection_id, reason=reason)

    # ── interactive sandbox ─────────────────────────────────────────────────

    def sandbox_start(self, merchant_id: str) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        if merchant["onboarding_state"] != "ready":
            raise BusinessError(409, "merchant_not_ready",
                                "finish the onboarding wizard before opening the sandbox")
        issued = self.merchants.issue_connection_token(merchant["merchant_id"])
        nonce = "sandbox-%s" % secrets.token_hex(10)
        redeemed = self.merchants.redeem(issued["token"], nonce)
        return {
            "step": "connect",
            "merchant": redeemed["merchant"],
            "pairwise_connection_id": redeemed["pairwise_connection_id"],
            "session_token": redeemed["session_token"],
            "consent": redeemed["consent"],
            "card": redeemed["card"],
            "items": self.commerce.list_items(merchant["merchant_id"],
                                              listed_only=True),
            "slots": self.workflows.list_slots(merchant["merchant_id"]),
            "cards": [redeemed["card"]],
        }

    def sandbox_step(self, merchant_id: str, step: str, *,
                     pairwise_connection_id: str = "",
                     item_id: str = "", slot_id: str = "",
                     message: str = "") -> Dict[str, Any]:
        if step not in SANDBOX_STEPS:
            raise BusinessError(400, "invalid_sandbox_step",
                                "step must be one of %s" % ", ".join(SANDBOX_STEPS))
        if step == "connect":
            return self.sandbox_start(merchant_id)
        pairwise = str(pairwise_connection_id or "").strip()
        merchant = self.merchants.merchant_for_pairwise(pairwise, merchant_id)
        if step == "reset":
            revoked = self.disconnect(pairwise, merchant_id=merchant["merchant_id"])
            return {"step": step, "pairwise_connection_id": pairwise,
                    "revoked": revoked, "cards": []}
        cards: List[Dict[str, Any]] = []
        result: Dict[str, Any] = {}
        if step == "catalog":
            result = self.commerce.catalog_cards(pairwise,
                                                 merchant["merchant_id"])
            cards = result["cards"]
        elif step == "order":
            item = self._sandbox_item(merchant, item_id)
            order = self.commerce.quick_order(pairwise, item["item_id"],
                                              merchant_id=merchant["merchant_id"])
            result = {"order": order}
            cards = [self.commerce.order_card(order)]
        elif step == "booking":
            slots = self.workflows.list_slots(merchant["merchant_id"],
                                              open_only=True)
            chosen = str(slot_id or (slots[0]["slot_id"] if slots else ""))
            if not chosen:
                now = self.clock()
                slot = self.workflows.publish_slot(merchant["merchant_id"], {
                    "starts_at_ms": now + 60 * 60 * 1000,
                    "ends_at_ms": now + 90 * 60 * 1000,
                    "capacity": 2,
                    "item_id": self._sandbox_slot_item(merchant),
                })
                chosen = slot["slot_id"]
            booking = self.workflows.book(pairwise, chosen,
                                          merchant_id=merchant["merchant_id"])
            result = {"booking": booking}
            cards = [self.workflows.workflow_card(booking)]
        elif step == "quote":
            item = self._sandbox_item(merchant, item_id)
            quote = self.workflows.create_quote(
                pairwise, item["item_id"], merchant_id=merchant["merchant_id"],
                note="Sandbox quote request")
            self.workflows.decide(quote["workflow_id"], pairwise,
                                  approve=True, note="Sandbox approval")
            decided = self.workflows.get_workflow(quote["workflow_id"])
            orders = self.commerce.orders_for_pairwise(pairwise, limit=1)
            result = {"quote": decided,
                      "order": orders[0] if orders else None}
            cards = [self.workflows.workflow_card(decided)]
            if orders:
                cards.append(self.commerce.order_card(orders[0]))
        elif step == "after_sales":
            orders = self.commerce.orders_for_pairwise(pairwise, limit=1)
            if not orders:
                item = self._sandbox_item(merchant, item_id)
                orders = [self.commerce.quick_order(
                    pairwise, item["item_id"],
                    merchant_id=merchant["merchant_id"])]
            order = orders[0]
            ticket = self.service_management.create_ticket(
                pairwise, kind="refund",
                reason="Sandbox: the item arrived damaged",
                order_id=order["order_id"],
                merchant_id=merchant["merchant_id"])
            self.service_management.update_ticket(ticket["ticket_id"], "approved")
            done = self.service_management.complete_refund(order["order_id"])
            result = {"ticket_id": ticket["ticket_id"],
                      "order": done["order"], "tickets": done["tickets"]}
            cards = list(done["cards"])
            cards.append(self.commerce.order_card(done["order"]))
        elif step == "ai":
            support = self.ai.support(pairwise,
                                      message or "What do you sell?",
                                      merchant_id=merchant["merchant_id"])
            result = {"answer": support["answer"], "route": support["route"],
                      "task": support["task"]}
            if support["card"] is not None:
                cards.append(support["card"])
        return {"step": step, "pairwise_connection_id": pairwise,
                "result": result, "cards": cards}

    def _sandbox_item(self, merchant: Dict[str, Any],
                      item_id: str = "") -> Dict[str, Any]:
        if item_id:
            item = self.commerce.get_item(item_id)
            if item["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(403, "item_not_available",
                                    "the item belongs to another merchant")
            return item
        items = self.commerce.list_items(merchant["merchant_id"], listed_only=True)
        if not items:
            raise BusinessError(409, "catalog_empty",
                                "the merchant has no listed items")
        for item in items:
            if item["fulfillment_type"] in ("physical_goods", "local_service"):
                return item
        return items[0]

    def _sandbox_slot_item(self, merchant: Dict[str, Any]) -> str:
        for item in self.commerce.list_items(merchant["merchant_id"],
                                             listed_only=True):
            if item["fulfillment_type"] == "local_service":
                return item["item_id"]
        return ""


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database
    from business.cards import verify_card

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
        db = Database(Path(tmp) / "engine.db")
        suite = BusinessSuite(db, signing_seed="88" * 32)
        status = suite.onboarding_status()
        check("a_fresh_gateway_needs_onboarding", status["needs_onboarding"] is True)
        check("all_eight_industries_are_offered", len(status["industries"]) == 8)

        merchants = suite.merchants.list()
        check("the_suite_holds_no_merchant_before_the_wizard", merchants == [])
        draft = suite.create_merchant({"display_name": "Engine Shop",
                                       "industry": "ecommerce"})
        check("the_wizard_creates_a_draft", draft["onboarding_state"] == "draft")
        check("the_industry_template_seeds_items",
              len(suite.commerce.list_items(draft["merchant_id"])) > 0)
        refuses("the_sandbox_needs_a_ready_merchant", "merchant_not_ready",
                lambda: suite.sandbox_start(draft["merchant_id"]))

        done = suite.complete_merchant(draft["merchant_id"])
        check("completing_the_wizard_marks_the_merchant_ready",
              done["merchant"]["onboarding_state"] == "ready")
        check("the_identity_card_verifies",
              verify_card(done["card"], suite.signer.public_key))
        check("the_connect_uri_names_the_microservice",
              done["uri"].startswith("popopx://service/biz.ecommerce.")
              and "fp=" in done["uri"] and "channel=" in done["uri"])
        check("onboarding_no_longer_flagged",
              suite.onboarding_status()["needs_onboarding"] is False)
        check("the_connect_uri_omits_an_unconfigured_gateway",
              "gateway=" not in done["uri"])

        gated = BusinessSuite(db, signing_seed="88" * 32,
                              gateway_base_url="https://suite.popopx.chat")
        published = gated.complete_merchant(draft["merchant_id"])
        check("the_connect_uri_carries_the_configured_gateway",
              published["uri"].endswith(
                  "&gateway=https%3A%2F%2Fsuite.popopx.chat"))
        silenced = gated.complete_merchant(draft["merchant_id"], gateway="")
        check("complete_can_turn_the_gateway_parameter_off",
              "gateway=" not in silenced["uri"])

        started = suite.sandbox_start(draft["merchant_id"])
        pairwise = started["pairwise_connection_id"]
        check("the_sandbox_gets_a_pairwise_connection",
              pairwise.startswith("pw_") and len(pairwise) == 49)
        check("the_sandbox_lists_the_seeded_catalog", len(started["items"]) > 0)

        catalog = suite.sandbox_step(draft["merchant_id"], "catalog",
                                     pairwise_connection_id=pairwise)
        check("the_catalog_step_returns_signed_item_cards",
              catalog["cards"] and catalog["cards"][0]["card_type"] == "catalog_item")
        ordered = suite.sandbox_step(draft["merchant_id"], "order",
                                     pairwise_connection_id=pairwise)
        check("the_order_step_confirms_an_order",
              ordered["result"]["order"]["state"] == "confirmed")
        check("the_order_step_returns_an_order_card",
              ordered["cards"][0]["card_type"] == "order_summary")
        booked = suite.sandbox_step(draft["merchant_id"], "booking",
                                    pairwise_connection_id=pairwise)
        check("the_booking_step_produces_a_confirmed_booking",
              booked["result"]["booking"]["state"] == "approved")
        quoted = suite.sandbox_step(draft["merchant_id"], "quote",
                                    pairwise_connection_id=pairwise)
        check("an_approved_quote_converts_into_an_order",
              quoted["result"]["quote"]["state"] == "approved"
              and quoted["result"]["order"] is not None)
        check("the_quote_decision_is_recorded_in_the_detail",
              quoted["result"]["quote"]["detail"]["decision"]["approved"] is True
              and quoted["result"]["quote"]["detail"]["conversion"]["order_id"]
              != "")
        after = suite.sandbox_step(draft["merchant_id"], "after_sales",
                                   pairwise_connection_id=pairwise)
        check("the_after_sales_step_resolves_the_refund",
              after["result"]["order"]["state"] == "refunded"
              and after["result"]["tickets"]
              and after["result"]["tickets"][0]["state"] == "resolved")
        check("the_after_sales_cards_are_signed",
              after["cards"] and all("signature" in card for card in after["cards"]))
        ai = suite.sandbox_step(draft["merchant_id"], "ai",
                                pairwise_connection_id=pairwise,
                                message="Do you have ceramic mugs?")
        check("the_ai_step_answers_in_chat", bool(ai["result"]["answer"]))

        suite.video.create(draft["merchant_id"], {
            "title": "Engine demo", "duration_ms": 1000,
            "media_ref": "xftp://media/engine-demo.mp4"})
        mine = suite.my_services(pairwise)
        check("my_services_unifies_connections_orders_and_tickets",
              mine["connections"] and mine["orders"] and mine["tickets"])
        check("my_services_names_the_connection_scopes",
              "order:write" in mine["scopes"])
        check("my_services_carries_the_video_channel_and_catalog",
              len(mine["video_channels"]) == 1 and len(mine["videos"]) == 1
              and mine["videos"][0]["title"] == "Engine demo"
              and mine["video_cards"][0]["card_type"] == "video_content"
              and mine["video_cards"][0]["fields"]["locked"] is False
              and len(mine["catalog"]) > 0)
        reset = suite.sandbox_step(draft["merchant_id"], "reset",
                                   pairwise_connection_id=pairwise)
        check("disconnect_revokes_the_connection",
              reset["revoked"]["revoked"] == 1)
        refuses("a_revoked_pairwise_cannot_browse", "connection_revoked",
                lambda: suite.sandbox_step(draft["merchant_id"], "catalog",
                                           pairwise_connection_id=pairwise))
        refuses("a_revoked_pairwise_loses_the_video_feed", "connection_revoked",
                lambda: suite.video.catalog_feed(pairwise))
        refuses("an_unknown_sandbox_step_is_refused", "invalid_sandbox_step",
                lambda: suite.sandbox_step(draft["merchant_id"], "checkout",
                                           pairwise_connection_id=pairwise))
        overview = suite.overview()
        check("the_overview_counts_the_merchant",
              overview["merchants"] == 1 and overview["ready_merchants"] == 1)
        check("the_overview_reports_erp_deliveries",
              set(overview["erp_deliveries"]) == {"pending", "failed",
                                                  "dead_letter"})
        return checks
