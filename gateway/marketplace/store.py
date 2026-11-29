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

__all__ = [
    "DAY_MS",
    "MAX_QUOTA_CALLS",
    "MAX_WINDOW_MS",
    "MIN_WINDOW_MS",
    "get_service",
    "list_services",
    "register",
    "remove",
    "self_test",
]

_COLUMNS = (
    "service_id, schema, name, description, category, capabilities_json, pricing,"
    " price_per_call_cp, api_version, endpoint, public_key, key_algorithm,"
    " manifest_json, manifest_hash, signature, quota_calls, quota_window_ms,"
    " status, created_at_ms, updated_at_ms"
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


def register(
    db: Any,
    raw_manifest: Any,
    *,
    replace: bool = False,
    signature: Any = "",
    quota_calls: Any = None,
    quota_window_ms: Any = None,
    now_ms_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Register or refresh one manifest. Idempotent for identical bytes.

    Outcomes:
    * new id (or a previously removed one) → ``created`` true;
    * identical manifest + quota, no ``replace`` → no write, ``unchanged`` true;
    * different manifest for a live id without ``replace`` → 409
      ``service_exists`` (the deliberate anti-hijack rule: owning a name is not
      permission to overwrite it);
    * ``replace`` → the row is updated in place and keeps ``created_at_ms``.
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

    with db.transaction(immediate=True):
        row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (parsed["service_id"],))
        if row is not None:
            current = _row(row)
            same_bytes = current.get("manifest_hash") == digest
            same_quota = current.get("quota_calls") == quota and int(current.get("quota_window_ms") or 0) == window
            if current.get("status") == "active" and same_bytes and same_quota and not replace:
                return {
                    "created": False,
                    "updated": False,
                    "unchanged": True,
                    "signed": signed or bool(current.get("signature")),
                    "service": _public(current),
                }
            if current.get("status") == "active" and not replace:
                raise MarketplaceError(
                    "service_exists",
                    "%r is already registered with different bytes; pass replace=true to overwrite"
                    % parsed["service_id"],
                    status=409,
                )
            db.execute(
                "UPDATE catalog_services SET schema = ?, name = ?, description = ?, category = ?,"
                " capabilities_json = ?, pricing = ?, price_per_call_cp = ?, api_version = ?,"
                " endpoint = ?, public_key = ?, key_algorithm = ?, manifest_json = ?,"
                " manifest_hash = ?, signature = ?, quota_calls = ?, quota_window_ms = ?,"
                " status = 'active', updated_at_ms = ? WHERE service_id = ?",
                (
                    parsed["schema"], parsed["name"], parsed["description"], parsed["category"],
                    json.dumps(parsed["capabilities"], ensure_ascii=False, separators=(",", ":")),
                    parsed["pricing"], parsed["price_per_call_cp"], parsed["api_version"],
                    parsed["endpoint"], parsed["public_key"], parsed["key_algorithm"],
                    json.dumps(parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                    digest, signature_text, quota, window, now, parsed["service_id"],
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
                digest, signature_text, quota, window, "active", now, now,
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
    wanted = str(service_id or "").strip()
    if not wanted:
        return None
    row = db.query_one("SELECT * FROM catalog_services WHERE service_id = ?", (wanted,))
    if row is None:
        return None
    current = _row(row)
    if current.get("status") != "active" and not include_removed:
        return None
    return _public(current, include_manifest=include_manifest)


def list_services(
    db: Any,
    *,
    category: Any = None,
    pricing: Any = None,
    query: Any = None,
    include_removed: bool = False,
    limit: Any = 50,
) -> List[Dict[str, Any]]:
    """Browse the directory. Filters are validated, not silently ignored."""

    clauses: List[str] = []
    params: List[Any] = []
    if not include_removed:
        clauses.append("status = 'active'")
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
            check("the_directory_lists_every_active_service_sorted", names == ["demo.booking", "demo.media", "demo.translate"])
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

            refusal("quota_invalid", lambda: register(db, dict(base, service_id="q1"), quota_calls=0))
            refusal("quota_invalid", lambda: register(db, dict(base, service_id="q2"), quota_calls=5, quota_window_ms=1))
            refusal("service_id_required", lambda: remove(db, ""))

            # The schema itself is the privacy proof: five columns, none of which
            # can hold a caller, a queue address or a request body.
            table = {row[1] for row in db.query("PRAGMA table_info(catalog_services)")}
            check("the_catalog_schema_has_no_identity_column",
                  table.isdisjoint({"contact_id", "queue", "address", "text", "body", "payload", "uid"}))
            check("the_catalog_schema_keeps_the_manifest_as_one_json_column", "manifest_json" in table)

            if __import__("importlib").util.find_spec("cryptography") is not None:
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
