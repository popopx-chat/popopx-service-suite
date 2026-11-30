# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The catalog itself: registration, browsing, deregistration.

One table, one row per ``service_id``, soft-deleted on removal so the metering
ledger never refers to a service that no longer exists in the directory. The
stored columns are a projection of the manifest plus the fields the operator
owns (``quota_calls`` / ``quota_window_ms``, ``status``, timestamps); the full
normalised manifest travels as canonical JSON in ``manifest_json``, so a later
schema revision can re-derive every column from one source.

Deregistration is a status change, not a ``DELETE``: the usage windows for that
service are aggregate counts with no caller in them, and dropping them on a
deregistration would silently rewrite a month's statistics. Re-registering the
same id revives the row and keeps the counters.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional

from . import manifest as manifest_module
from .errors import MarketplaceError

DAY_MS = 86_400_000
MIN_WINDOW_MS = 60_000
MAX_WINDOW_MS = 31 * DAY_MS
MAX_QUOTA_CALLS = 1_000_000_000

#: The review lifecycle, in the order a self-submission walks it. `rejected`
#: and `suspended` are operator verdicts with a reason; `removed` is the soft
#: delete and is reachable from any live status, deliberately outside the flow.
STATUSES = ("draft", "pending_review", "approved", "published", "rejected", "suspended", "removed")

#: What a *registration* may ask for. `approved`/`published` are the operator's
#: call via the default or the lifecycle route; a caller cannot self-approve.
REGISTRATION_STATUSES = ("draft", "pending_review", "published")

#: Two synchronous operator verdicts need a reason; publish/submit clear it.
_REASON_REQUIRED = ("reject", "suspend")

#: action → (from-statuses, to-status)
TRANSITIONS = {
    "submit": (("draft", "rejected"), "pending_review"),
    "approve": (("pending_review",), "approved"),
    "reject": (("pending_review", "approved"), "rejected"),
    "publish": (("approved",), "published"),
    "suspend": (("published",), "suspended"),
}

MAX_REASON_LEN = 280

__all__ = [
    "DAY_MS",
    "MAX_QUOTA_CALLS",
    "MAX_WINDOW_MS",
    "MIN_WINDOW_MS",
    "REGISTRATION_STATUSES",
    "STATUSES",
    "TRANSITIONS",
    "get_service",
    "list_services",
    "register",
    "remove",
    "self_test",
    "transition",
]

_COLUMNS = (
    "service_id, schema, name, description, category, capabilities_json, pricing,"
    " price_per_call_cp, api_version, endpoint, public_key, key_algorithm,"
    " manifest_json, manifest_hash, signature, quota_calls, quota_window_ms,"
    " status, status_reason, created_at_ms, updated_at_ms"
)


def _row(row: Any) -> Dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def _public(row: Mapping[str, Any], *, include_manifest: bool = False) -> Dict[str, Any]:
    """One catalog entry as the API returns it. No signature bytes, no internals."""

    entry = {
        "schema": str(row.get("schema") or ""),
        "service_id": str(row.get("service_id") or ""),
        "name": str(row.get("name") or ""),
        "description": str(row.get("description") or ""),
        "category": str(row.get("category") or ""),
        "capabilities": json.loads(str(row.get("capabilities_json") or "[]")),
        "pricing": str(row.get("pricing") or ""),
        "price_per_call_cp": row.get("price_per_call_cp"),
        "api_version": str(row.get("api_version") or ""),
        "endpoint": str(row.get("endpoint") or ""),
        "public_key": str(row.get("public_key") or ""),
        "key_algorithm": str(row.get("key_algorithm") or ""),
        "manifest_hash": str(row.get("manifest_hash") or ""),
        "signed": bool(str(row.get("signature") or "")),
        "quota_calls": row.get("quota_calls"),
        "quota_window_ms": int(row.get("quota_window_ms") or DAY_MS),
        "status": str(row.get("status") or ""),
        "status_reason": str(row.get("status_reason") or ""),
        "created_at_ms": int(row.get("created_at_ms") or 0),
        "updated_at_ms": int(row.get("updated_at_ms") or 0),
    }
    if include_manifest:
        try:
            entry["manifest"] = json.loads(str(row.get("manifest_json") or "{}"))
        except ValueError:
            entry["manifest"] = {}
    return entry


def _normalize_quota(quota_calls: Any, quota_window_ms: Any) -> tuple:
    if quota_calls is None:
        return None, DAY_MS
    if isinstance(quota_calls, bool) or not isinstance(quota_calls, int):
        raise MarketplaceError("quota_invalid", "quota_calls must be an integer or null")
    if quota_calls < 1 or quota_calls > MAX_QUOTA_CALLS:
        raise MarketplaceError(
            "quota_invalid", "quota_calls must be between 1 and %d" % MAX_QUOTA_CALLS
        )
    window = DAY_MS if quota_window_ms is None else quota_window_ms
    if isinstance(window, bool) or not isinstance(window, int):
        raise MarketplaceError("quota_invalid", "quota_window_ms must be an integer")
    if window < MIN_WINDOW_MS or window > MAX_WINDOW_MS:
        raise MarketplaceError(
            "quota_invalid",
            "quota_window_ms must be between %d and %d" % (MIN_WINDOW_MS, MAX_WINDOW_MS),
        )
    return int(quota_calls), int(window)


def _now(now_ms_value: Optional[int]) -> int:
    from app.database import now_ms

    return int(now_ms_value) if now_ms_value is not None else now_ms()


def _registration_status(initial_status: Any) -> str:
    if initial_status is None:
        return "published"
    wanted = str(initial_status or "").strip().lower()
    if wanted not in REGISTRATION_STATUSES:
        raise MarketplaceError(
            "status_invalid",
            "%r is not a registration status; expected one of %s"
            % (wanted, list(REGISTRATION_STATUSES)),
        )
    return wanted


def register(
    db: Any,
    raw_manifest: Any,
    *,
    replace: bool = False,
    signature: Any = "",
    quota_calls: Any = None,
    quota_window_ms: Any = None,
    initial_status: Any = None,
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Register or refresh one manifest. Idempotent for identical bytes.

    Outcomes:
    * new id (or a previously removed one) → ``created`` true, at
      ``initial_status`` (default ``published``, so a pre-lifecycle caller sees
      the same directory it always did);
    * identical manifest + quota, no ``replace`` → no write, ``unchanged`` true;
    * different manifest for a live id without ``replace`` → 409
      ``service_exists`` (the deliberate anti-hijack rule: owning a name is not
      permission to overwrite it);
    * ``replace`` → the row is updated in place and keeps ``created_at_ms``.

    ``replace`` never changes the review status: a rejected or suspended row
    stays exactly that until the operator publishes it, so re-posting bytes is
    not a way to skip review. ``initial_status`` is therefore refused on a live
    row unless it names the status the row already has.
    """

    parsed = manifest_module.normalize(raw_manifest)
    signed = False
    if signature:
        manifest_module.verify_signature(parsed, signature)
        signed = True
    digest = manifest_module.manifest_hash(parsed)
    quota, window = _normalize_quota(quota_calls, quota_window_ms)
    now = _now(now_ms_value)
    signature_text = str(signature or "").strip()
    requested_status = _registration_status(initial_status)

    with db.transaction(immediate=True):
        row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (parsed["service_id"],))
        if row is not None:
            current = _row(row)
            current_status = str(current.get("status") or "")
            live = current_status != "removed"
            same_bytes = current.get("manifest_hash") == digest
            same_quota = current.get("quota_calls") == quota and int(current.get("quota_window_ms") or 0) == window
            if initial_status is not None and live and current_status != requested_status:
                raise MarketplaceError(
                    "status_via_lifecycle",
                    "%r is %r; move it with the lifecycle route, not a re-registration"
                    % (parsed["service_id"], current_status),
                    status=409,
                )
            if live and same_bytes and same_quota and not replace:
                return {
                    "created": False,
                    "updated": False,
                    "unchanged": True,
                    "signed": signed or bool(current.get("signature")),
                    "service": _public(current),
                }
            if live and not replace:
                raise MarketplaceError(
                    "service_exists",
                    "%r is already registered with different bytes; pass replace=true to overwrite"
                    % parsed["service_id"],
                    status=409,
                )
            new_status = current_status if live else requested_status
            db.execute(
                "UPDATE catalog_services SET schema = ?, name = ?, description = ?, category = ?,"
                " capabilities_json = ?, pricing = ?, price_per_call_cp = ?, api_version = ?,"
                " endpoint = ?, public_key = ?, key_algorithm = ?, manifest_json = ?,"
                " manifest_hash = ?, signature = ?, quota_calls = ?, quota_window_ms = ?,"
                " status = ?, status_reason = ?, updated_at_ms = ? WHERE service_id = ?",
                (
                    parsed["schema"], parsed["name"], parsed["description"], parsed["category"],
                    json.dumps(parsed["capabilities"], ensure_ascii=False, separators=(",", ":")),
                    parsed["pricing"], parsed["price_per_call_cp"], parsed["api_version"],
                    parsed["endpoint"], parsed["public_key"], parsed["key_algorithm"],
                    json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                    digest, signature_text, quota, window, new_status,
                    str(current.get("status_reason") or "") if live else "",
                    now, parsed["service_id"],
                ),
            )
            updated = _row(db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (parsed["service_id"],)))
            return {
                "created": False,
                "updated": True,
                "unchanged": False,
                "signed": signed,
                "service": _public(updated),
            }

        db.execute(
            "INSERT INTO catalog_services (%s) VALUES (%s)"
            % (_COLUMNS, ", ".join("?" for _ in range(len(_COLUMNS.split(","))))),
            (
                parsed["service_id"], parsed["schema"], parsed["name"], parsed["description"],
                parsed["category"],
                json.dumps(parsed["capabilities"], ensure_ascii=False, separators=(",", ":")),
                parsed["pricing"], parsed["price_per_call_cp"], parsed["api_version"],
                parsed["endpoint"], parsed["public_key"], parsed["key_algorithm"],
                json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                digest, signature_text, quota, window, requested_status, "", now, now,
            ),
        )
        created = _row(db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (parsed["service_id"],)))
        return {
            "created": True,
            "updated": False,
            "unchanged": False,
            "signed": signed,
            "service": _public(created),
        }


def transition(
    db: Any,
    service_id: Any,
    action: Any,
    *,
    reason: Any = "",
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Move one service through the review lifecycle, or refuse with a code.

    Legal edges are exactly ``TRANSITIONS``: submit (draft/rejected →
    pending_review), approve (pending_review → approved), reject (pending_review
    or approved → rejected, reason required), publish (approved → published) and
    suspend (published → suspended, reason required). Anything else — including
    an edge that would skip a step — is ``transition_invalid`` with 409, so an
    approval cannot be forged out of a draft by posting the right action name.
    """

    wanted = str(service_id or "").strip()
    if not wanted:
        raise MarketplaceError("service_id_required")
    verb = str(action or "").strip().lower()
    if verb not in TRANSITIONS:
        raise MarketplaceError(
            "action_invalid",
            "%r is not a lifecycle action; expected one of %s" % (verb, sorted(TRANSITIONS)),
        )
    note = " ".join(str(reason or "").split())
    if verb in _REASON_REQUIRED and not note:
        raise MarketplaceError("reason_required", "%s needs a non-empty reason" % verb)
    if len(note) > MAX_REASON_LEN:
        raise MarketplaceError("reason_invalid", "reason must be %d characters or fewer" % MAX_REASON_LEN)
    if verb not in _REASON_REQUIRED and note:
        raise MarketplaceError("reason_invalid", "%s does not take a reason (use reject or suspend)" % verb)
    now = _now(now_ms_value)
    with db.transaction(immediate=True):
        row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,))
        if row is None:
            raise MarketplaceError("service_not_found", wanted, status=404)
        current = _row(row)
        current_status = str(current.get("status") or "")
        allowed_from, target_status = TRANSITIONS[verb]
        if current_status not in allowed_from:
            raise MarketplaceError(
                "transition_invalid",
                "%s → %s is not a legal edge" % (current_status, target_status),
                status=409,
            )
        db.execute(
            "UPDATE catalog_services SET status = ?, status_reason = ?, updated_at_ms = ?"
            " WHERE service_id = ? AND status = ?",
            (target_status, note if verb in _REASON_REQUIRED else "", now, wanted, current_status),
        )
        updated = _row(db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,)))
        return {
            "ok": True,
            "previous": current_status,
            "status": target_status,
            "service": _public(updated),
        }


def remove(db: Any, service_id: Any, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
    """Soft-delete one service; its aggregate usage windows stay readable."""

    wanted = str(service_id or "").strip()
    if not wanted:
        raise MarketplaceError("service_id_required")
    now = _now(now_ms_value)
    with db.transaction(immediate=True):
        row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,))
        if row is None:
            raise MarketplaceError("service_not_found", wanted, status=404)
        current = _row(row)
        if current.get("status") == "removed":
            return {"ok": True, "removed": False, "service": _public(current)}
        db.execute(
            "UPDATE catalog_services SET status = 'removed', updated_at_ms = ? WHERE service_id = ?",
            (now, wanted),
        )
        updated = _row(db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,)))
        return {"ok": True, "removed": True, "service": _public(updated)}


def get_service(
    db: Any, service_id: Any, *, include_removed: bool = False, include_manifest: bool = False
) -> Optional[Dict[str, Any]]:
    """One entry; by default only a *published* row exists to the public.

    ``include_removed`` keeps its historical meaning for operators ("show me
    rows the public directory hides") and now covers every unpublished status.
    The detail route uses it for an owner or an admin; a draft is never visible
    without a credential.
    """

    wanted = str(service_id or "").strip()
    if not wanted:
        return None
    row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,))
    if row is None:
        return None
    current = _row(row)
    if current.get("status") != "published" and not include_removed:
        return None
    return _public(current, include_manifest=include_manifest)


def list_services(
    db: Any,
    *,
    category: Any = None,
    pricing: Any = None,
    query: Any = None,
    status: Any = None,
    include_removed: bool = False,
    limit: Any = 50,
) -> List[Dict[str, Any]]:
    """Browse the directory. Filters are validated, not silently ignored.

    Only ``published`` rows are listed unless the caller explicitly asks for a
    status (operator review queue) or for every row; the route restricts both
    to the root credential.
    """

    clauses: List[str] = []
    params: List[Any] = []
    if status is not None and str(status).strip():
        wanted_status = str(status).strip().lower()
        if wanted_status not in STATUSES:
            raise MarketplaceError("status_unknown", "%r is not one of %s" % (wanted_status, list(STATUSES)))
        clauses.append("status = ?")
        params.append(wanted_status)
    elif not include_removed:
        clauses.append("status = 'published'")
    if category:
        wanted = str(category).strip().lower()
        if wanted not in manifest_module.CATEGORIES:
            raise MarketplaceError("category_unknown", "%r is not one of %s" % (wanted, list(manifest_module.CATEGORIES)))
        clauses.append("category = ?")
        params.append(wanted)
    if pricing:
        wanted = str(pricing).strip().lower()
        if wanted not in manifest_module.PRICING_MODES:
            raise MarketplaceError("pricing_unknown", "%r is not one of %s" % (wanted, list(manifest_module.PRICING_MODES)))
        clauses.append("pricing = ?")
        params.append(wanted)
    if query:
        needle = str(query).strip()[:64]
        if needle:
            clauses.append(
                "(service_id LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\'"
                " OR description LIKE ? ESCAPE '\\')"
            )
            pattern = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            params.extend([pattern, pattern, pattern])
    if isinstance(limit, bool) or not isinstance(limit, int):
        limit = 50
    sql = "SELECT * FROM catalog_services"
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY service_id ASC LIMIT ?"
    params.append(max(1, min(int(limit), 200)))
    return [_public(_row(row)) for row in db.query(sql, params)]


def self_test() -> List[str]:
    # `importlib.util` is a submodule: another suite having imported it once is
    # not a guarantee, and a Group-A-only run must not fail on its absence.
    import importlib.util
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError(name)
        checks.append(name)

    def refusal(code: str, func: Any) -> MarketplaceError:
        try:
            func()
        except MarketplaceError as exc:
            check("refuses_with_%s" % code, exc.code == code)
            return exc
        raise AssertionError("expected %r, nothing was raised" % code)

    base = {
        "service_id": "demo.booking",
        "name": "示例会议室",
        "description": "demo",
        "category": "booking",
        "capabilities": ["room.availability", "room.confirm"],
        "pricing": "per_call",
        "price_per_call_cp": 2,
        "api_version": "v1",
    }
    unpriced = {key: value for key, value in base.items() if key != "price_per_call_cp"}
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(Path(tmp) / "catalog.db")
        try:
            first = register(db, base, quota_calls=5, quota_window_ms=3_600_000, now_ms_value=1_000)
            check("a_new_manifest_is_created", first["created"] is True and first["unchanged"] is False)
            check("the_catalog_row_carries_the_manifest_hash", len(first["service"]["manifest_hash"]) == 64)
            check("the_quota_is_stored_with_the_row",
                  first["service"]["quota_calls"] == 5 and first["service"]["quota_window_ms"] == 3_600_000)
            same = register(db, dict(reversed(list(base.items()))), quota_calls=5, quota_window_ms=3_600_000, now_ms_value=2_000)
            check("re_registering_identical_bytes_is_a_no_op", same["unchanged"] is True and same["created"] is False)
            check("the_no_op_keeps_its_original_timestamp", same["service"]["created_at_ms"] == 1_000)
            refusal("service_exists", lambda: register(db, dict(base, name="改名", description="other"), now_ms_value=3_000))
            replaced = register(db, dict(base, name="改名"), replace=True, now_ms_value=4_000)
            check("replace_updates_in_place", replaced["updated"] is True and replaced["service"]["name"] == "改名")
            check("replace_keeps_created_at", replaced["service"]["created_at_ms"] == 1_000)
            check("replace_moves_updated_at", replaced["service"]["updated_at_ms"] == 4_000)
            check("the_quota_defaults_off_when_replace_omits_it", replaced["service"]["quota_calls"] is None)

            register(db, dict(unpriced, service_id="demo.translate", name="翻译", category="translation", pricing="free"))
            register(db, dict(unpriced, service_id="demo.media", name="图片", category="media", pricing="subscription"))
            names = [entry["service_id"] for entry in list_services(db)]
            check("the_directory_lists_every_published_service_sorted", names == ["demo.booking", "demo.media", "demo.translate"])
            check("a_plain_registration_publishes_immediately", first["service"]["status"] == "published")
            check("the_category_filter_works",
                  [entry["service_id"] for entry in list_services(db, category="translation")] == ["demo.translate"])
            check("the_pricing_filter_works",
                  [entry["service_id"] for entry in list_services(db, pricing="subscription")] == ["demo.media"])
            check("the_text_filter_matches_the_name",
                  [entry["service_id"] for entry in list_services(db, query="图片")] == ["demo.media"])
            check("a_like_wildcard_in_the_query_is_escaped", list_services(db, query="%") == [])
            refusal("category_unknown", lambda: list_services(db, category="lottery"))
            refusal("pricing_unknown", lambda: list_services(db, pricing="tips"))

            got = get_service(db, "demo.booking")
            check("a_registered_service_is_readable", got is not None and got["pricing"] == "per_call")
            check("an_unknown_service_is_absent", get_service(db, "demo.missing") is None)

            removed = remove(db, "demo.media", now_ms_value=9_000)
            check("removal_is_a_status_change", removed["removed"] is True and removed["service"]["status"] == "removed")
            check("a_removed_service_leaves_the_directory", "demo.media" not in [e["service_id"] for e in list_services(db)])
            check("a_removed_service_can_be_read_when_named",
                  get_service(db, "demo.media", include_removed=True)["status"] == "removed")
            again = remove(db, "demo.media")
            check("removing_twice_is_idempotent", again["ok"] is True and again["removed"] is False)
            refusal("service_not_found", lambda: remove(db, "demo.missing"))
            revived = register(db, dict(unpriced, service_id="demo.media", name="图片", category="media", pricing="subscription"))
            check("re_registering_a_removed_id_revives_it", revived["created"] is False and revived["updated"] is True)
            check("the_revived_row_is_visible_again", "demo.media" in [e["service_id"] for e in list_services(db)])

            # ── the review lifecycle ─────────────────────────────────────────
            draft_manifest = dict(unpriced, service_id="demo.review", name="待审服务", category="translation", pricing="free")
            drafted = register(db, draft_manifest, initial_status="draft", now_ms_value=10_000)
            check("a_self_submission_starts_as_a_draft", drafted["service"]["status"] == "draft")
            check("a_draft_is_invisible_to_the_directory",
                  "demo.review" not in [e["service_id"] for e in list_services(db)]
                  and get_service(db, "demo.review") is None
                  and get_service(db, "demo.review", include_removed=True)["status"] == "draft")
            refusal("status_invalid", lambda: register(db, dict(draft_manifest, service_id="demo.selfpub"),
                                                       initial_status="approved"))
            refusal("transition_invalid", lambda: transition(db, "demo.review", "publish"))
            submitted = transition(db, "demo.review", "submit", now_ms_value=11_000)
            check("submit_moves_a_draft_into_review",
                  submitted["previous"] == "draft" and submitted["status"] == "pending_review")
            check("the_review_queue_is_a_status_filter",
                  [e["service_id"] for e in list_services(db, status="pending_review")] == ["demo.review"]
                  and list_services(db, query="待审") == [])
            refusal("reason_required", lambda: transition(db, "demo.review", "reject"))
            refused = transition(db, "demo.review", "reject", reason="缺少端点说明", now_ms_value=12_000)
            check("a_rejection_carries_its_reason",
                  refused["status"] == "rejected" and refused["service"]["status_reason"] == "缺少端点说明"
                  and get_service(db, "demo.review") is None)
            check("reason_is_cleared_on_resubmission",
                  transition(db, "demo.review", "submit")["service"]["status_reason"] == "")
            check("approve_then_publish_reaches_the_directory",
                  transition(db, "demo.review", "approve")["status"] == "approved"
                  and get_service(db, "demo.review") is None
                  and transition(db, "demo.review", "publish")["status"] == "published"
                  and "demo.review" in [e["service_id"] for e in list_services(db)])
            refusal("reason_required", lambda: transition(db, "demo.review", "suspend"))
            suspended = transition(db, "demo.review", "suspend", reason="合规复核", now_ms_value=13_000)
            check("suspend_takes_a_published_row_off_the_directory",
                  suspended["status"] == "suspended" and get_service(db, "demo.review") is None)
            kept = register(db, dict(draft_manifest, name="待审服务二"), replace=True, now_ms_value=14_000)
            check("replace_does_not_change_the_review_status",
                  kept["service"]["status"] == "suspended" and kept["service"]["status_reason"] == "合规复核")
            refusal("status_via_lifecycle", lambda: register(db, dict(draft_manifest, service_id="demo.review"),
                                                             initial_status="published", replace=True))
            removed_review = remove(db, "demo.review")
            try:
                transition(db, "demo.review", "submit")
            except MarketplaceError as exc:
                closed_code = exc.code
            else:
                closed_code = ""
            check("removal_closes_the_lifecycle",
                  removed_review["service"]["status"] == "removed" and closed_code == "transition_invalid")
            refusal("action_invalid", lambda: transition(db, "demo.review", "teleport"))
            refusal("status_unknown", lambda: list_services(db, status="nowhere"))

            refusal("quota_invalid", lambda: register(db, dict(base, service_id="q1"), quota_calls=0))
            refusal("quota_invalid", lambda: register(db, dict(base, service_id="q2"), quota_calls=5, quota_window_ms=1))
            refusal("service_id_required", lambda: remove(db, ""))

            # The schema itself is the privacy proof: five columns, none of which
            # can hold a caller, a queue address or a request body.
            table = {row[1] for row in db.query("PRAGMA table_info(catalog_services)")}
            check("the_catalog_schema_has_no_identity_column",
                  table.isdisjoint({"contact_id", "queue", "address", "text", "body", "payload", "uid"}))
            check("the_catalog_schema_keeps_the_manifest_as_one_json_column", "manifest_json" in table)

            if importlib.util.find_spec("cryptography") is not None:
                from base64 import urlsafe_b64encode

                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

                private = Ed25519PrivateKey.generate()
                signed_manifest = dict(base, service_id="demo.signed", public_key=private.public_key().public_bytes_raw().hex())
                parsed = manifest_module.normalize(signed_manifest)
                signature = urlsafe_b64encode(private.sign(manifest_module.canonical_bytes(parsed))).decode("ascii").rstrip("=")
                result = register(db, signed_manifest, signature=signature)
                check("a_signed_registration_is_recorded_as_signed", result["signed"] is True and result["service"]["signed"] is True)
                refusal("signature_invalid", lambda: register(db, dict(signed_manifest, name="tampered"), signature=signature))
                refusal("public_key_required",
                        lambda: register(db, dict(base, service_id="demo.unsigned"), signature=signature))
            else:
                try:
                    register(db, base, signature="A" * 86)
                except MarketplaceError as exc:
                    check("without_the_wheel_a_signed_registration_is_refused_by_name", exc.code in ("crypto_unavailable", "public_key_required"))
                else:
                    raise AssertionError("a signature was accepted without the wheel")
        finally:
            db.close()

    return checks
