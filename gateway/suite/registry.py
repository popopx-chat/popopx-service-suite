# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""ServiceRegistry 2.0 — signed packages, a review lifecycle and a pointer.

A service identity says who a service is; the registry says what it ships and
which build is live. Three axes stay separate on purpose: the review and
publication lifecycle (``suite_packages.status``), runtime health
(``suite_packages.health_status``, written by probes and by nothing else), and
the service's own identity lifecycle (owned by ``suite.identity``). A health
report can make a published package ``unhealthy``; it can never publish a
draft, because ``set_health`` writes the two health columns and nothing else.

Publication is a pointer, not a flag. ``suite_registry`` names the current
package per service, so publishing a new version deprecates the previous one
and a rollback is itself a reviewable move: the target must already have
passed review (``approved``) or have been published before (``deprecated``).
Retiring the current package removes the pointer; package history and the
event trail stay.

Manifests are a closed schema: unknown fields are refused rather than stored,
because ``manifest_hash`` (sha256 over the canonical JSON without
``signature``) and the optional Ed25519 signature cover exactly the bytes
defined here. A signed package is only accepted after the identity service
verifies it as the named, active service — the signature binds the package to
the service key, not to whoever uploaded the bytes.
"""

import hashlib
import json
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.database import Database, now_ms
from commerce.ed25519 import PublicKeyError, b64decode, canonical_json
from suite.errors import SuiteError
from suite.identity import IdentityService

__all__ = [
    "RegistryService",
    "MANIFEST_SCHEMA",
    "PACKAGE_STATUSES",
    "HEALTH_STATES",
    "METERS",
]

MANIFEST_SCHEMA = "popopx.service.package.v1"
PACKAGE_STATUSES = (
    "draft", "pending_review", "approved", "published",
    "suspended", "deprecated", "retired",
)
HEALTH_STATES = ("unknown", "healthy", "degraded", "unhealthy")
METERS = ("requests", "tokens", "compute_ms", "storage_mb", "media")

_MANIFEST_FIELDS = (
    "schema", "service_id", "version", "description", "inputs", "outputs",
    "permissions", "privacy", "metering", "entitlements_required",
    "dependencies", "signature",
)

_SERVICE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+([-+.][A-Za-z0-9.]+)?$")

_JSON_LIMIT = 16 * 1024


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _string_list(value: Any, field: str, max_items: int, max_len: int) -> None:
    if not isinstance(value, (list, tuple)):
        raise SuiteError(400, "invalid_manifest", "%s must be a list" % field)
    if len(value) > max_items:
        raise SuiteError(400, "invalid_manifest",
                         "%s exceeds %d entries" % (field, max_items))
    for item in value:
        if not isinstance(item, str) or not item or len(item) > max_len:
            raise SuiteError(
                400, "invalid_manifest",
                "%s entries must be non-empty strings of at most %d chars"
                % (field, max_len),
            )


def _validated_manifest(manifest: Any) -> Tuple[Dict[str, Any], str]:
    """Return ``(manifest without signature, signature text)`` or refuse.

    Values are never rewritten: the canonical bytes hashed and verified here
    must be exactly the bytes the signer signed. Only the ``signature`` key is
    stripped before hashing.
    """
    if not isinstance(manifest, dict):
        raise SuiteError(400, "invalid_manifest", "manifest must be an object")
    unknown = set(manifest) - set(_MANIFEST_FIELDS)
    if unknown:
        raise SuiteError(
            400, "invalid_manifest",
            "manifest has unknown field(s): %s"
            % ", ".join(sorted(str(key) for key in unknown)),
        )
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise SuiteError(400, "invalid_manifest",
                         "schema must be %r" % MANIFEST_SCHEMA)
    service_id = manifest.get("service_id")
    if not isinstance(service_id, str) or not _SERVICE_ID.match(service_id):
        raise SuiteError(400, "invalid_manifest",
                         "service_id must match [a-z0-9][a-z0-9._-]{2,63}")
    version = manifest.get("version")
    if not isinstance(version, str) or not _VERSION.match(version):
        raise SuiteError(400, "invalid_manifest",
                         "version must look like 1.2.3 (semver-ish)")
    description = manifest.get("description")
    if description is not None and (
        not isinstance(description, str) or len(description) > 500
    ):
        raise SuiteError(400, "invalid_manifest",
                         "description must be a string of at most 500 chars")
    for field in ("inputs", "outputs"):
        value = manifest.get(field)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise SuiteError(400, "invalid_manifest", "%s must be an object" % field)
        try:
            encoded = canonical_json(value)
        except (TypeError, ValueError):
            raise SuiteError(400, "invalid_manifest",
                             "%s is not JSON-serializable" % field) from None
        if len(encoded) > _JSON_LIMIT:
            raise SuiteError(400, "invalid_manifest",
                             "%s exceeds 16 KB serialized" % field)
    permissions = manifest.get("permissions")
    if permissions is not None:
        _string_list(permissions, "permissions", 32, 64)
    privacy = manifest.get("privacy")
    if privacy is not None:
        if not isinstance(privacy, dict):
            raise SuiteError(400, "invalid_manifest", "privacy must be an object")
        unknown = set(privacy) - {"retention_days", "data_classes"}
        if unknown:
            raise SuiteError(400, "invalid_manifest",
                             "privacy has unknown field(s): %s"
                             % ", ".join(sorted(str(key) for key in unknown)))
        if "retention_days" in privacy:
            retention = privacy["retention_days"]
            if isinstance(retention, bool) or not isinstance(retention, int) \
                    or not 0 <= retention <= 3650:
                raise SuiteError(400, "invalid_manifest",
                                 "privacy.retention_days must be an integer within 0..3650")
        if "data_classes" in privacy:
            _string_list(privacy["data_classes"], "privacy.data_classes", 16, 64)
    metering = manifest.get("metering")
    if metering is not None:
        if not isinstance(metering, dict):
            raise SuiteError(400, "invalid_manifest", "metering must be an object")
        unknown = set(metering) - {"meter", "unit_price_minor"}
        if unknown:
            raise SuiteError(400, "invalid_manifest",
                             "metering has unknown field(s): %s"
                             % ", ".join(sorted(str(key) for key in unknown)))
        meter = metering.get("meter")
        if meter not in METERS:
            raise SuiteError(400, "invalid_manifest",
                             "metering.meter must be one of %s" % ", ".join(METERS))
        price = metering.get("unit_price_minor")
        if isinstance(price, bool) or not isinstance(price, int) or price < 0:
            raise SuiteError(400, "invalid_manifest",
                             "metering.unit_price_minor must be an integer >= 0")
    entitlements = manifest.get("entitlements_required")
    if entitlements is not None:
        _string_list(entitlements, "entitlements_required", 16, 128)
    dependencies = manifest.get("dependencies")
    if dependencies is not None:
        if not isinstance(dependencies, (list, tuple)):
            raise SuiteError(400, "invalid_manifest", "dependencies must be a list")
        if len(dependencies) > 16:
            raise SuiteError(400, "invalid_manifest",
                             "dependencies exceeds 16 entries")
        for entry in dependencies:
            if not isinstance(entry, dict):
                raise SuiteError(400, "invalid_manifest",
                                 "dependencies entries must be objects")
            unknown = set(entry) - {"service_id", "version_range"}
            if unknown:
                raise SuiteError(400, "invalid_manifest",
                                 "dependencies entry has unknown field(s): %s"
                                 % ", ".join(sorted(str(key) for key in unknown)))
            dependency_id = entry.get("service_id")
            if not isinstance(dependency_id, str) or not dependency_id.strip() \
                    or len(dependency_id) > 64:
                raise SuiteError(400, "invalid_manifest",
                                 "dependencies.service_id must be a non-empty string")
            version_range = entry.get("version_range")
            if not isinstance(version_range, str) or not version_range.strip() \
                    or len(version_range) > 32:
                raise SuiteError(
                    400, "invalid_manifest",
                    "dependencies.version_range must be a string of at most 32 chars",
                )
    raw_signature = manifest.get("signature")
    signature = ""
    if raw_signature is not None:
        if not isinstance(raw_signature, str):
            raise SuiteError(400, "invalid_manifest",
                             "signature must be a base64 string")
        signature = raw_signature.strip()
        if signature:
            try:
                decoded = b64decode(signature)
            except (PublicKeyError, ValueError):
                raise SuiteError(400, "invalid_signature",
                                 "signature is not valid base64") from None
            if len(decoded) != 64:
                raise SuiteError(400, "invalid_signature",
                                 "signature must decode to 64 bytes")
    clean = {key: value for key, value in manifest.items() if key != "signature"}
    return clean, signature


class RegistryService:
    """Package manifests, the review/publication lifecycle, health and audit."""

    def __init__(self, db: Database, *, identity: Optional[IdentityService] = None,
                 clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.identity = identity
        self.clock = clock

    # ── packages: creation ──────────────────────────────────────────────────

    def create_package(self, manifest: Dict[str, Any]) -> Dict[str, Any]:
        clean, signature = _validated_manifest(manifest)
        service_id = clean["service_id"]
        version = clean["version"]
        manifest_hash = hashlib.sha256(canonical_json(clean)).hexdigest()
        if self.identity is not None:
            self.identity.get_service(service_id)  # 404 service_unknown propagates
            if signature:
                # 401 signature_invalid / 409 service_not_active propagate as-is:
                # the registry has no opinion on keys beyond the identity's.
                self.identity.verify_action(service_id, canonical_json(clean), signature)
        ts = self.clock()
        package_id = "pkg_%s" % secrets.token_hex(12)
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO suite_packages (package_id, service_id, version,"
                    " manifest_hash, package_json, signature, status, health_status,"
                    " last_health_at_ms, review_note, created_at_ms, updated_at_ms)"
                    " VALUES (?, ?, ?, ?, ?, ?, 'draft', 'unknown', NULL, '', ?, ?)",
                    (package_id, service_id, version, manifest_hash,
                     _json(manifest), signature, ts, ts),
                )
                self._event_in(conn, package_id, "", "draft", "created")
        except Exception as exc:  # sqlite3.IntegrityError, kept sqlite-free here
            if "UNIQUE" in str(exc):
                raise SuiteError(
                    409, "package_exists",
                    "service %r already has version %s" % (service_id, version),
                ) from None
            raise
        return self.get_package(package_id)

    # ── lifecycle ───────────────────────────────────────────────────────────

    def submit(self, package_id: str) -> Dict[str, Any]:
        return self._transition(package_id, ("draft",), "pending_review")

    def review(self, package_id: str, *, approve: bool, note: str = "") -> Dict[str, Any]:
        target = "approved" if approve else "draft"
        return self._transition(
            package_id, ("pending_review",), target,
            note=note or ("approved" if approve else "rejected"),
            review_note=note,
        )

    def publish(self, package_id: str, note: str = "") -> Dict[str, Any]:
        """Make ``package_id`` the current build; resume is republishing.

        Allowed from ``approved`` (first publication) and from ``suspended``
        (a resumption). Every other package of the service that is currently
        ``published`` becomes ``deprecated`` in the same transaction.
        """
        package = self.get_package(package_id)
        source = package["status"]
        if source not in ("approved", "suspended"):
            raise SuiteError(
                409, "invalid_transition",
                "package %r cannot move %s -> published" % (package_id, source),
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            previous = conn.execute(
                "SELECT package_id FROM suite_packages WHERE service_id = ?"
                " AND status = 'published' AND package_id != ?",
                (package["service_id"], package_id),
            ).fetchall()
            for row in previous:
                conn.execute(
                    "UPDATE suite_packages SET status = 'deprecated', updated_at_ms = ?"
                    " WHERE package_id = ?", (ts, row[0]),
                )
                self._event_in(conn, row[0], "published", "deprecated",
                               "superseded by %s" % package_id)
            conn.execute(
                "UPDATE suite_packages SET status = 'published', updated_at_ms = ?"
                " WHERE package_id = ?", (ts, package_id),
            )
            conn.execute(
                "INSERT INTO suite_registry (service_id, current_package_id, updated_at_ms)"
                " VALUES (?, ?, ?) ON CONFLICT(service_id) DO UPDATE SET"
                " current_package_id = excluded.current_package_id,"
                " updated_at_ms = excluded.updated_at_ms",
                (package["service_id"], package_id, ts),
            )
            self._event_in(conn, package_id, source, "published", note)
        return self.get_package(package_id)

    def suspend(self, package_id: str, note: str = "") -> Dict[str, Any]:
        return self._transition(package_id, ("published",), "suspended", note=note)

    def deprecate(self, package_id: str, note: str = "") -> Dict[str, Any]:
        return self._transition(package_id, ("published", "suspended"),
                                "deprecated", note=note)

    def retire(self, package_id: str, note: str = "") -> Dict[str, Any]:
        package = self.get_package(package_id)
        source = package["status"]
        if source not in ("suspended", "deprecated"):
            raise SuiteError(
                409, "invalid_transition",
                "package %r cannot move %s -> retired" % (package_id, source),
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_packages SET status = 'retired', updated_at_ms = ?"
                " WHERE package_id = ?", (ts, package_id),
            )
            pointer = conn.execute(
                "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
                (package["service_id"],),
            ).fetchone()
            if pointer is not None and pointer[0] == package_id:
                conn.execute(
                    "DELETE FROM suite_registry WHERE service_id = ?",
                    (package["service_id"],),
                )
            self._event_in(conn, package_id, source, "retired", note)
        return self.get_package(package_id)

    def rollback(self, service_id: str, target_package_id: str) -> Dict[str, Any]:
        """Move the pointer back to an already-reviewed historical package."""
        row = self.db.query_one(
            "SELECT * FROM suite_packages WHERE package_id = ?", (target_package_id,)
        )
        if row is None or row["service_id"] != service_id:
            raise SuiteError(
                404, "package_unknown",
                "service %r has no package %r" % (service_id, target_package_id),
            )
        source = row["status"]
        if self._pointer(service_id) == target_package_id:
            raise SuiteError(
                409, "already_current",
                "package %r is already current for service %r"
                % (target_package_id, service_id),
            )
        if source not in ("approved", "deprecated"):
            raise SuiteError(
                409, "invalid_transition",
                "package %r is %s and cannot become current"
                % (target_package_id, source),
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            live = conn.execute(
                "SELECT package_id FROM suite_packages WHERE service_id = ?"
                " AND status = 'published' AND package_id != ?",
                (service_id, target_package_id),
            ).fetchall()
            for other in live:
                conn.execute(
                    "UPDATE suite_packages SET status = 'deprecated', updated_at_ms = ?"
                    " WHERE package_id = ?", (ts, other[0]),
                )
                self._event_in(conn, other[0], "published", "deprecated",
                               "rolled back to %s" % target_package_id)
            conn.execute(
                "UPDATE suite_packages SET status = 'published', updated_at_ms = ?"
                " WHERE package_id = ?", (ts, target_package_id),
            )
            conn.execute(
                "INSERT INTO suite_registry (service_id, current_package_id, updated_at_ms)"
                " VALUES (?, ?, ?) ON CONFLICT(service_id) DO UPDATE SET"
                " current_package_id = excluded.current_package_id,"
                " updated_at_ms = excluded.updated_at_ms",
                (service_id, target_package_id, ts),
            )
            self._event_in(conn, target_package_id, source, "published", "rollback")
        return self.get_package(target_package_id)

    # ── health (never touches status) ───────────────────────────────────────

    def set_health(self, package_id: str, health_status: str) -> Dict[str, Any]:
        """Record a probe result. Writes health columns ONLY — never ``status``."""
        if health_status not in HEALTH_STATES:
            raise SuiteError(
                400, "invalid_health_status",
                "health_status must be one of %s" % ", ".join(HEALTH_STATES),
            )
        self.get_package(package_id)  # 404 package_unknown
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE suite_packages SET health_status = ?, last_health_at_ms = ?"
                " WHERE package_id = ?", (health_status, ts, package_id),
            )
        return self.get_package(package_id)

    # ── reads ───────────────────────────────────────────────────────────────

    def get_package(self, package_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM suite_packages WHERE package_id = ?", (package_id,)
        )
        if row is None:
            raise SuiteError(404, "package_unknown",
                             "package %r is not known" % package_id)
        return self._package_dict(row)

    def list_packages(self, *, service_id: Optional[str] = None,
                      status: Optional[str] = None,
                      limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        if status is not None and status not in PACKAGE_STATUSES:
            raise SuiteError(400, "invalid_status",
                             "unknown package status %r" % status)
        clauses: List[str] = []
        params: List[Any] = []
        if service_id is not None:
            clauses.append("service_id = ?")
            params.append(service_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        rows = self.db.query(
            "SELECT * FROM suite_packages%s ORDER BY created_at_ms DESC,"
            " package_id LIMIT ?" % where, tuple(params),
        )
        return [self._package_dict(row) for row in rows]

    def public_directory(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Only ``published`` rows; suspended/deprecated/retired/draft are out.

        The pointer is deliberately not consulted here: the directory filters
        on status, so a suspended package disappears immediately even though
        ``suite_registry`` still names it until a resume or a rollback.
        """
        limit = max(1, min(int(limit), 500))
        rows = self.db.query(
            "SELECT * FROM suite_packages WHERE status = 'published'"
            " ORDER BY updated_at_ms DESC, package_id LIMIT ?", (limit,),
        )
        result: List[Dict[str, Any]] = []
        for row in rows:
            item = self._package_dict(row)
            if self.identity is not None:
                try:
                    service = self.identity.get_service(item["service_id"])
                    item["service_name"] = service["service_name"]
                    item["trust_level"] = service["trust_level"]
                    item["capabilities"] = service["capabilities"]
                except SuiteError as exc:
                    if exc.code != "service_unknown":
                        raise
                    # A published package whose identity vanished stays listed;
                    # an empty name is more honest than hiding the build.
                    item["service_name"] = ""
                    item["trust_level"] = ""
                    item["capabilities"] = []
            result.append(item)
        return result

    def events(self, package_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        rows = self.db.query(
            "SELECT * FROM suite_package_events WHERE package_id = ?"
            " ORDER BY created_at_ms DESC, event_id LIMIT ?", (package_id, limit),
        )
        return [dict(row) for row in rows]

    # ── internals ───────────────────────────────────────────────────────────

    def _pointer(self, service_id: str) -> Optional[str]:
        row = self.db.query_one(
            "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
            (service_id,),
        )
        return str(row["current_package_id"]) if row is not None else None

    @staticmethod
    def _package_dict(row: Any) -> Dict[str, Any]:
        item = dict(row)
        item["manifest"] = json.loads(item.pop("package_json") or "{}")
        return item

    def _transition(self, package_id: str, allowed_from: Tuple[str, ...],
                    target: str, *, note: str = "",
                    review_note: Optional[str] = None) -> Dict[str, Any]:
        package = self.get_package(package_id)
        source = package["status"]
        if source not in allowed_from:
            raise SuiteError(
                409, "invalid_transition",
                "package %r cannot move %s -> %s" % (package_id, source, target),
            )
        ts = self.clock()
        with self.db.transaction() as conn:
            if review_note is None:
                conn.execute(
                    "UPDATE suite_packages SET status = ?, updated_at_ms = ?"
                    " WHERE package_id = ?", (target, ts, package_id),
                )
            else:
                conn.execute(
                    "UPDATE suite_packages SET status = ?, review_note = ?,"
                    " updated_at_ms = ? WHERE package_id = ?",
                    (target, review_note, ts, package_id),
                )
            self._event_in(conn, package_id, source, target, note)
        return self.get_package(package_id)

    def _event_in(self, conn: Any, package_id: str, from_status: str,
                  to_status: str, note: str) -> None:
        conn.execute(
            "INSERT INTO suite_package_events (event_id, package_id, from_status,"
            " to_status, note, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
            ("pev_%s" % secrets.token_hex(12), package_id, from_status, to_status,
             str(note or ""), self.clock()),
        )


# ───────────────────────────── self-test ─────────────────────────────


def self_test() -> List[str]:
    """Registry 2.0: manifest schema, lifecycle, pointer moves, health, audit."""
    from commerce import ed25519

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("registry self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except SuiteError as exc:
            if exc.code != code:
                raise AssertionError(
                    "registry self_test failed: %s (got %s, wanted %s)"
                    % (name, exc.code, code)
                ) from None
            checks.append(name)
            return
        raise AssertionError("registry self_test failed: %s did not raise" % name)

    with tempfile.TemporaryDirectory(prefix="popopx-suite-registry-") as tmp:
        db = Database(Path(tmp) / "registry.db")
        clock = [1_800_000_000_000]
        registry = RegistryService(db, clock=lambda: clock[0])

        def manifest(version: str, **overrides: Any) -> Dict[str, Any]:
            body: Dict[str, Any] = {
                "schema": MANIFEST_SCHEMA,
                "service_id": "notes.example",
                "version": version,
                "description": "Notes",
                "inputs": {"type": "object"},
                "outputs": {"type": "object"},
                "permissions": ["notes.read", "notes.write"],
                "privacy": {"retention_days": 30, "data_classes": ["content"]},
                "metering": {"meter": "requests", "unit_price_minor": 1},
                "entitlements_required": ["notes.basic"],
                "dependencies": [{"service_id": "calendar.example",
                                  "version_range": ">=1.0.0 <2.0.0"}],
            }
            body.update(overrides)
            return body

        try:
            v1_manifest = manifest("1.0.0")
            v1 = registry.create_package(v1_manifest)
            check("registry.create_is_draft",
                  v1["status"] == "draft" and v1["package_id"].startswith("pkg_"))
            check("registry.create_starts_health_unknown",
                  v1["health_status"] == "unknown" and v1["last_health_at_ms"] is None)
            expected_hash = hashlib.sha256(
                ed25519.canonical_json(v1_manifest)).hexdigest()
            check("registry.stores_manifest_hash", v1["manifest_hash"] == expected_hash)
            check("registry.persists_manifest", v1["manifest"] == v1_manifest)
            check("registry.create_writes_audit",
                  [(e["from_status"], e["to_status"]) for e in registry.events(
                      v1["package_id"])] == [("", "draft")])

            refuses("registry.refuses_unknown_schema", "invalid_manifest",
                    lambda: registry.create_package(
                        manifest("7.0.0", schema="popopx.service.package.v0")))
            refuses("registry.refuses_unknown_field", "invalid_manifest",
                    lambda: registry.create_package(
                        manifest("9.9.9", extra_field=True)))
            refuses("registry.refuses_bad_version", "invalid_manifest",
                    lambda: registry.create_package(manifest("1.0")))
            refuses("registry.refuses_duplicate_version", "package_exists",
                    lambda: registry.create_package(manifest("1.0.0")))
            refuses("registry.refuses_unknown_meter", "invalid_manifest",
                    lambda: registry.create_package(manifest(
                        "1.0.1", metering={"meter": "gigs", "unit_price_minor": 1})))
            refuses("registry.refuses_negative_price", "invalid_manifest",
                    lambda: registry.create_package(manifest(
                        "1.0.2", metering={"meter": "requests", "unit_price_minor": -1})))
            refuses("registry.refuses_bad_retention", "invalid_manifest",
                    lambda: registry.create_package(manifest(
                        "1.0.3", privacy={"retention_days": 4000, "data_classes": []})))
            refuses("registry.refuses_oversize_inputs", "invalid_manifest",
                    lambda: registry.create_package(manifest(
                        "1.0.4", inputs={"blob": "x" * 20000})))

            drafts = registry.list_packages(status="draft")
            check("registry.list_filters_by_status",
                  [p["package_id"] for p in drafts] == [v1["package_id"]])
            refuses("registry.list_refuses_unknown_status", "invalid_status",
                    lambda: registry.list_packages(status="pending"))

            registry.submit(v1["package_id"])
            check("registry.submit_moves_to_pending_review",
                  registry.get_package(v1["package_id"])["status"] == "pending_review")
            registry.review(v1["package_id"], approve=False, note="needs work")
            reverted = registry.get_package(v1["package_id"])
            check("registry.reject_returns_to_draft",
                  reverted["status"] == "draft"
                  and reverted["review_note"] == "needs work")
            refuses("registry.approve_from_draft_refused", "invalid_transition",
                    lambda: registry.review(v1["package_id"], approve=True))
            registry.submit(v1["package_id"])
            registry.review(v1["package_id"], approve=True, note="ok")
            check("registry.approve_sets_approved",
                  registry.get_package(v1["package_id"])["status"] == "approved")
            registry.publish(v1["package_id"])
            check("registry.publish_sets_published",
                  registry.get_package(v1["package_id"])["status"] == "published")
            pointer = db.query_one(
                "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
                ("notes.example",),
            )
            check("registry.pointer_follows_publish",
                  pointer is not None
                  and pointer["current_package_id"] == v1["package_id"])

            clock[0] += 1
            sick = registry.set_health(v1["package_id"], "unhealthy")
            check("registry.health_does_not_touch_status",
                  sick["status"] == "published" and sick["health_status"] == "unhealthy")
            check("registry.health_stamps_time",
                  sick["last_health_at_ms"] == clock[0])
            refuses("registry.refuses_unknown_health", "invalid_health_status",
                    lambda: registry.set_health(v1["package_id"], "zombie"))

            v2 = registry.create_package(manifest("2.0.0", description="Notes 2"))
            registry.submit(v2["package_id"])
            registry.review(v2["package_id"], approve=True)
            registry.publish(v2["package_id"])
            check("registry.publish_v2_auto_deprecates_v1",
                  registry.get_package(v1["package_id"])["status"] == "deprecated")
            pointer2 = db.query_one(
                "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
                ("notes.example",),
            )
            check("registry.pointer_follows_v2",
                  pointer2 is not None
                  and pointer2["current_package_id"] == v2["package_id"])
            check("registry.directory_published_only",
                  {entry["package_id"] for entry in registry.public_directory()}
                  == {v2["package_id"]})

            rolled = registry.rollback("notes.example", v1["package_id"])
            check("registry.rollback_republishes_target",
                  rolled["status"] == "published")
            check("registry.rollback_deprecates_previous",
                  registry.get_package(v2["package_id"])["status"] == "deprecated")
            pointer3 = db.query_one(
                "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
                ("notes.example",),
            )
            check("registry.pointer_follows_rollback",
                  pointer3 is not None
                  and pointer3["current_package_id"] == v1["package_id"])
            refuses("registry.rollback_to_current_refused", "already_current",
                    lambda: registry.rollback("notes.example", v1["package_id"]))
            refuses("registry.rollback_unknown_package", "package_unknown",
                    lambda: registry.rollback("notes.example", "pkg_" + "0" * 24))

            v3 = registry.create_package(manifest("3.0.0", description="Notes 3"))
            refuses("registry.rollback_draft_target_refused", "invalid_transition",
                    lambda: registry.rollback("notes.example", v3["package_id"]))
            other = registry.create_package(
                manifest("1.0.0", service_id="calendar.example"))
            refuses("registry.rollback_foreign_package_unknown", "package_unknown",
                    lambda: registry.rollback("notes.example", other["package_id"]))

            registry.submit(v3["package_id"])
            registry.review(v3["package_id"], approve=True)
            registry.publish(v3["package_id"])
            check("registry.publish_v3_deprecates_v1",
                  registry.get_package(v1["package_id"])["status"] == "deprecated")
            suspended = registry.suspend(v3["package_id"], note="maintenance")
            check("registry.suspend_from_published",
                  suspended["status"] == "suspended")
            pointer4 = db.query_one(
                "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
                ("notes.example",),
            )
            check("registry.suspend_keeps_pointer",
                  pointer4 is not None
                  and pointer4["current_package_id"] == v3["package_id"])
            check("registry.directory_excludes_suspended",
                  v3["package_id"]
                  not in {entry["package_id"] for entry in registry.public_directory()})
            resumed = registry.publish(v3["package_id"])
            check("registry.publish_resumes_suspended",
                  resumed["status"] == "published")
            check("registry.directory_reincludes_resumed",
                  v3["package_id"]
                  in {entry["package_id"] for entry in registry.public_directory()})
            deprecated = registry.deprecate(v3["package_id"])
            check("registry.deprecate_from_published",
                  deprecated["status"] == "deprecated")
            retired = registry.retire(v3["package_id"])
            check("registry.retire_sets_retired", retired["status"] == "retired")
            gone = db.query_one(
                "SELECT current_package_id FROM suite_registry WHERE service_id = ?",
                ("notes.example",),
            )
            check("registry.retire_removes_pointer", gone is None)

            refuses("registry.unknown_package_is_404", "package_unknown",
                    lambda: registry.get_package("pkg_deadbeef"))

            trail = registry.events(v1["package_id"])
            transitions = {(e["from_status"], e["to_status"]) for e in trail}
            check("registry.audit_events_recorded",
                  {("", "draft"), ("draft", "pending_review"),
                   ("pending_review", "draft"), ("pending_review", "approved"),
                   ("approved", "published"),
                   ("published", "deprecated")} <= transitions
                  and all(e["event_id"].startswith("pev_") for e in trail))

            identity = IdentityService(db, clock=lambda: clock[0])
            seed = secrets.token_bytes(32)
            public = ed25519.b64encode(ed25519.public_key(seed))
            identity.create_service({
                "service_id": "secure.tools",
                "service_name": "Secure Tools",
                "trust_level": "community",
                "capabilities": ["secure.sign", "secure.verify"],
                "public_key": public,
            })
            identity.activate("secure.tools")
            signed_registry = RegistryService(db, identity=identity,
                                              clock=lambda: clock[0])

            base = {
                "schema": MANIFEST_SCHEMA,
                "service_id": "secure.tools",
                "version": "1.0.0",
                "description": "Signed tools",
                "permissions": ["secure.sign"],
            }
            signature = ed25519.b64encode(
                ed25519.sign(seed, ed25519.canonical_json(base)))
            check("registry.self_test_signature_is_real",
                  ed25519.verify(ed25519.public_key(seed),
                                 ed25519.canonical_json(base),
                                 ed25519.b64decode(signature)))
            signed = signed_registry.create_package(dict(base, signature=signature))
            check("registry.signed_package_accepted",
                  signed["status"] == "draft" and signed["signature"] == signature)
            check("registry.signed_hash_covers_unsigned_manifest",
                  signed["manifest_hash"]
                  == hashlib.sha256(ed25519.canonical_json(base)).hexdigest())
            refuses("registry.tampered_manifest_refused", "signature_invalid",
                    lambda: signed_registry.create_package(dict(
                        base, version="1.0.1", description="tampered",
                        signature=signature)))
            refuses("registry.malformed_signature_refused", "invalid_signature",
                    lambda: signed_registry.create_package(dict(
                        base, version="1.0.2", signature="not-base64!!")))
            identity.create_service({
                "service_id": "dormant.tools",
                "service_name": "Dormant",
            })
            dormant = {
                "schema": MANIFEST_SCHEMA,
                "service_id": "dormant.tools",
                "version": "1.0.0",
            }
            dormant_sig = ed25519.b64encode(
                ed25519.sign(seed, ed25519.canonical_json(dormant)))
            refuses("registry.signed_for_inactive_service_refused",
                    "service_not_active",
                    lambda: signed_registry.create_package(
                        dict(dormant, signature=dormant_sig)))
            refuses("registry.identity_unknown_service_refused", "service_unknown",
                    lambda: signed_registry.create_package(
                        dict(dormant, service_id="ghost.tools",
                             signature=dormant_sig)))
            unsigned = signed_registry.create_package({
                "schema": MANIFEST_SCHEMA,
                "service_id": "secure.tools",
                "version": "1.0.3",
            })
            check("registry.unsigned_package_allowed", unsigned["signature"] == "")
            secure_rows = signed_registry.list_packages(service_id="secure.tools")
            check("registry.list_filters_by_service",
                  len(secure_rows) == 2
                  and all(p["service_id"] == "secure.tools" for p in secure_rows))
            signed_registry.submit(signed["package_id"])
            signed_registry.review(signed["package_id"], approve=True)
            signed_registry.publish(signed["package_id"])
            joined = [entry for entry in signed_registry.public_directory()
                      if entry["package_id"] == signed["package_id"]]
            check("registry.directory_joins_identity",
                  len(joined) == 1
                  and joined[0]["service_name"] == "Secure Tools"
                  and joined[0]["trust_level"] == "community"
                  and joined[0]["capabilities"] == ["secure.sign", "secure.verify"]
                  and joined[0]["health_status"] == "unknown")
        finally:
            db.close()

    return checks
