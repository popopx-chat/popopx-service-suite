# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The catalog review lifecycle, asserted through the real routes.

``draft`` -> ``pending_review`` -> ``approved`` -> ``published``, with
``rejected`` (reason required) and ``suspended`` as the two ways out, and the
public browse returning ``published`` rows and nothing else. The backward
compatibility rule is asserted too: a root registration without a status still
lands published, exactly as it did before the lifecycle existed.
"""

from __future__ import annotations


def manifest(service_id: str, **overrides):
    document = {
        "schema": "popopx.service.manifest.v1",
        "service_id": service_id,
        "name": "演示 " + service_id,
        "category": "booking",
        "capabilities": ["room.book"],
        "pricing": "free",
        "api_version": "v1",
    }
    document.update(overrides)
    return document


def register(client, root, service_id, *, initial_status=None, **manifest_overrides):
    body = {"manifest": manifest(service_id, **manifest_overrides)}
    if initial_status:
        body["initial_status"] = initial_status
    response = client.post("/api/catalog/services", headers=root, json=body)
    assert response.status_code == 200, response.text
    return response.json()


def review(client, root, service_id, action, reason=""):
    return client.post("/api/catalog/services/%s/review" % service_id, headers=root,
                       json={"action": action, "reason": reason})


def submit(client, root, service_id):
    return client.post("/api/catalog/services/%s/lifecycle" % service_id, headers=root,
                       json={"action": "submit"})


def status_of(client, root, service_id):
    rows = client.get("/api/v1/admin/catalog/services", headers=root,
                      params={"status": "", "limit": 200}).json()["services"]
    return next(row["status"] for row in rows if row["service_id"] == service_id)


def test_an_operator_registration_still_lands_published(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    created = register(client, root, "demo.legacy")
    assert created["service"]["status"] == "published"
    assert [row["service_id"] for row in
            client.get("/api/catalog/services").json()["services"]] == ["demo.legacy"]


def test_draft_submit_approve_publish_is_the_only_public_path(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    register(client, root, "demo.flow", initial_status="draft")

    assert client.get("/api/catalog/services").json()["services"] == []
    assert client.get("/api/catalog/services/demo.flow").status_code == 404
    assert status_of(client, root, "demo.flow") == "draft"

    assert submit(client, root, "demo.flow").json()["status"] == "pending_review"
    # Rewriting the listing is refused while the review is open.
    blocked = client.post("/api/catalog/services", headers=root,
                          json={"manifest": manifest("demo.flow", name="改名"),
                                "replace": True})
    assert blocked.status_code == 409 and blocked.json()["error"] == "status_locked"

    assert review(client, root, "demo.flow", "approve").json()["status"] == "approved"
    assert client.get("/api/catalog/services").json()["services"] == []
    assert review(client, root, "demo.flow", "publish").json()["status"] == "published"
    assert [row["service_id"] for row in
            client.get("/api/catalog/services").json()["services"]] == ["demo.flow"]
    assert client.get("/api/catalog/services/demo.flow").status_code == 200


def test_rejection_needs_a_reason_and_the_draft_can_resubmit(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    register(client, root, "demo.reject", initial_status="draft")
    submit(client, root, "demo.reject")

    empty = review(client, root, "demo.reject", "reject")
    assert empty.status_code == 400 and empty.json()["error"] == "reason_required"

    rejected = review(client, root, "demo.reject", "reject", reason="端点不安全")
    assert rejected.json()["status"] == "rejected"
    assert rejected.json()["service"]["status_reason"] == "端点不安全"

    assert submit(client, root, "demo.reject").json()["status"] == "pending_review"
    assert review(client, root, "demo.reject", "reject", reason="再改") \
        .json()["service"]["status_reason"] == "再改"
    # A fresh submit clears the previous reason.
    submit(client, root, "demo.reject")
    rows = client.get("/api/v1/admin/catalog/services", headers=root,
                      params={"status": "pending_review"}).json()["services"]
    assert rows[0]["status_reason"] == ""


def test_suspension_hides_a_published_service_and_publish_is_the_only_way_back(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    register(client, root, "demo.suspend")
    suspended = review(client, root, "demo.suspend", "suspend", reason="客户投诉")
    assert suspended.json()["status"] == "suspended"
    assert client.get("/api/catalog/services").json()["services"] == []
    assert client.get("/api/catalog/services/demo.suspend").status_code == 404

    # suspended -> publish is not in the transition map; approval comes first.
    back = review(client, root, "demo.suspend", "publish")
    assert back.status_code == 409 and back.json()["error"] == "transition_invalid"


def test_out_of_order_verdicts_are_refused_with_the_transition_code(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    register(client, root, "demo.early", initial_status="draft")

    early = review(client, root, "demo.early", "publish")
    assert early.status_code == 409 and early.json()["error"] == "transition_invalid"
    unknown = review(client, root, "demo.early", "explode")
    assert unknown.status_code == 400 and unknown.json()["error"] == "action_invalid"

    lifecycle_wrong = client.post("/api/catalog/services/demo.early/lifecycle", headers=root,
                                  json={"action": "approve"})
    assert lifecycle_wrong.status_code == 400
    assert lifecycle_wrong.json()["error"] == "action_invalid"


def test_the_public_browse_only_ever_returns_published_rows(gateway_client):
    client, root = gateway_client["client"], gateway_client["root"]
    register(client, root, "demo.live", category="translation",
             **{"name": "实时", "pricing": "free"})
    register(client, root, "demo.waiting", initial_status="draft", category="translation")
    register(client, root, "demo.queue", initial_status="draft", category="translation")
    submit(client, root, "demo.queue")

    browse = client.get("/api/catalog/services").json()
    assert [row["service_id"] for row in browse["services"]] == ["demo.live"]

    admin_view = client.get("/api/v1/admin/catalog/services", headers=root).json()
    assert {row["service_id"] for row in admin_view["services"]} == {
        "demo.live", "demo.waiting", "demo.queue",
    }
