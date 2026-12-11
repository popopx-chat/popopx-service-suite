# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""The optional federation directory: signed store summaries, nothing else.

A node that wants to be discoverable publishes its signed manifest; a node
that wants to compare peers calls them directly or ingests those manifests
here. What is stored is the *public* document — store id, name, currency, and
a product count — never an order, an amount paid, or a consumer identifier.
First ingest pins the public key for a store id: a later manifest claiming
the same id under a different key is refused, which is what stops a peer
from being silently replaced in every directory that trusted it.
"""

import hashlib
import json
import re
from typing import Any, Dict, List

from app.database import Database, now_ms
from commerce import ed25519
from commerce.errors import StoreError
from commerce.storefront import MANIFEST_SCHEMA

__all__ = ["DirectoryService"]

_STORE_ID = re.compile(r"^store_[0-9a-f]{24}$")
_KEY_ID = re.compile(r"^ed25519:[0-9a-f]{16}$")


class DirectoryService:
    """Ingest and list signed store manifests from other self-hosted nodes."""

    def __init__(self, db: Database, *, clock=now_ms) -> None:
        self.db = db
        self.clock = clock

    def ingest(self, body: Dict[str, Any], *, own_store_id: str = "") -> Dict[str, Any]:
        try:
            raw = ed25519.b64decode(str(body.get("manifest_b64") or ""))
            signature = ed25519.b64decode(str(body.get("signature_b64") or ""))
            public_key_hex = str(body.get("public_key") or "").strip().lower()
            public_key = bytes.fromhex(public_key_hex)
        except (ed25519.PublicKeyError, ValueError) as exc:
            raise StoreError(400, "invalid_manifest_envelope", str(exc)) from None
        if len(public_key) != 32:
            raise StoreError(400, "invalid_manifest_envelope", "public_key must be 32 bytes hex")
        key_id = str(body.get("key_id") or "").strip()
        if not _KEY_ID.match(key_id):
            raise StoreError(400, "invalid_manifest_envelope", "key_id must be ed25519:<16 hex>")
        if key_id != "ed25519:" + hashlib.sha256(public_key).hexdigest()[:16]:
            raise StoreError(400, "invalid_manifest_envelope", "key_id does not name this key")
        if not ed25519.verify(public_key, raw, signature):
            raise StoreError(400, "invalid_signature", "the manifest does not verify")
        try:
            manifest = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise StoreError(400, "invalid_manifest", "the manifest is not JSON") from None
        if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
            raise StoreError(400, "invalid_manifest", "the manifest schema is not %s" % MANIFEST_SCHEMA)
        store_id = str(manifest.get("store_id") or "")
        if not _STORE_ID.match(store_id):
            raise StoreError(400, "invalid_manifest", "store_id must look like store_<24 hex>")
        if own_store_id and store_id == own_store_id:
            raise StoreError(409, "self_ingest_refused",
                             "this node's own store is already listed locally")
        if manifest.get("key_id") != key_id:
            raise StoreError(400, "invalid_manifest", "manifest key_id does not match the envelope")
        name = str(manifest.get("name") or "").strip()
        if not name or len(name) > 120:
            raise StoreError(400, "invalid_manifest", "manifest name is required (max 120)")
        public_base_url = str(manifest.get("public_base_url") or "")
        if not public_base_url.startswith(("http://", "https://")):
            raise StoreError(400, "invalid_manifest", "public_base_url must be an http(s) URL")
        currency = str(manifest.get("currency") or "")
        if not re.match(r"^[A-Z]{3}$", currency):
            raise StoreError(400, "invalid_manifest", "manifest currency must be ISO-4217")
        try:
            product_count = int(manifest.get("product_count") or 0)
        except (TypeError, ValueError):
            product_count = -1
        if product_count < 0:
            raise StoreError(400, "invalid_manifest", "product_count must be a non-negative integer")
        description = str(manifest.get("description") or "")[:2000]
        manifest_sha256 = hashlib.sha256(raw).hexdigest()
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM directory_stores WHERE store_id = ?", (store_id,)
            ).fetchone()
            if existing is not None and existing["public_key"] != public_key_hex:
                raise StoreError(409, "key_pinned",
                                 "store %r is already published under a different key" % store_id)
            conn.execute(
                "INSERT INTO directory_stores (store_id, key_id, public_key, name,"
                " description, public_base_url, currency, product_count, manifest_b64,"
                " signature_b64, manifest_sha256, updated_at_ms)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(store_id) DO UPDATE SET key_id=excluded.key_id,"
                " name=excluded.name, description=excluded.description,"
                " public_base_url=excluded.public_base_url, currency=excluded.currency,"
                " product_count=excluded.product_count, manifest_b64=excluded.manifest_b64,"
                " signature_b64=excluded.signature_b64, manifest_sha256=excluded.manifest_sha256,"
                " updated_at_ms=excluded.updated_at_ms",
                (store_id, key_id, public_key_hex, name, description, public_base_url,
                 currency, product_count, str(body.get("manifest_b64")), str(body.get("signature_b64")),
                 manifest_sha256, self.clock()),
            )
        return {"store": self.get_store(store_id)}

    def get_store(self, store_id: str) -> Dict[str, Any]:
        row = self.db.query_one("SELECT * FROM directory_stores WHERE store_id = ?", (store_id,))
        if row is None:
            raise StoreError(404, "store_not_listed", "no directory entry for %r" % store_id)
        return dict(row)

    def list_stores(self, limit: int = 100) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit or 100), 500))
        rows = self.db.query(
            "SELECT * FROM directory_stores ORDER BY updated_at_ms DESC LIMIT ?", (limit,))
        return [dict(row) for row in rows]


def self_test() -> List[str]:
    """Signed ingest, key pinning, tamper refusal, and the zero-payload shape."""
    import tempfile
    from pathlib import Path

    from commerce.storefront import Storefront

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("directory self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Any) -> None:
        try:
            call()
        except StoreError as exc:
            if exc.code != code:
                raise AssertionError(
                    "directory self_test: %s raised %r, expected %r" % (name, exc.code, code)
                ) from None
        else:
            raise AssertionError("directory self_test: %s was accepted" % name)
        checks.append(name)

    with tempfile.TemporaryDirectory(prefix="popopx-directory-") as tmp:
        publisher_db = Database(Path(tmp) / "publisher.db")
        directory_db = Database(Path(tmp) / "directory.db")
        try:
            counter = [0]

            def secrets_for(size: int) -> bytes:
                counter[0] += 1
                return hashlib.sha256(b"directory-%d" % counter[0]).digest()[:size]

            publisher = Storefront(publisher_db, None, secret_factory=secrets_for)
            publisher.set_profile({"name": "Peer Store", "currency": "EUR",
                                   "public_base_url": "https://peer.example.com"})
            publisher.upsert_product({"sku": "peer-1", "name": "Peer Widget",
                                      "price_minor": 500, "stock": 1})
            manifest = publisher.manifest()
            directory = DirectoryService(directory_db)

            listed = directory.ingest(manifest)
            check("a_signed_manifest_is_ingested",
                  listed["store"]["store_id"] == manifest["store_id"]
                  and listed["store"]["product_count"] == 1)
            check("the_directory_stores_the_public_document_only",
                  set(directory.get_store(manifest["store_id"]))
                  >= {"store_id", "public_key", "manifest_b64", "signature_b64"}
                  and "pairwise_uid" not in json.dumps(directory.list_stores()))

            tampered = json.loads(ed25519.b64decode(manifest["manifest_b64"]))
            tampered["name"] = "Evil Store"
            refuses("a_tampered_manifest_is_refused", "invalid_signature",
                    lambda: directory.ingest(dict(
                        manifest,
                        manifest_b64=ed25519.b64encode(ed25519.canonical_json(tampered)),
                    )))
            refuses("a_manifest_for_this_node_is_refused", "self_ingest_refused",
                    lambda: directory.ingest(manifest, own_store_id=manifest["store_id"]))

            imposter_db = Database(Path(tmp) / "imposter.db")
            try:
                imposter = Storefront(imposter_db, None,
                                      secret_factory=lambda size: b"\x07" * size)
                imposter.set_profile({"name": "Imposter", "currency": "USD",
                                      "public_base_url": "https://imposter.example.com"})
                forged = imposter.manifest()
                forged = dict(forged, store_id=manifest["store_id"])
                # The manifest's store_id must equal the one the payload carries;
                # forge the payload under the imposter key with the victim's id.
                payload = json.loads(ed25519.b64decode(forged["manifest_b64"]))
                payload["store_id"] = manifest["store_id"]
                refuses("a_different_key_cannot_take_a_listed_store_id", "key_pinned",
                        lambda: directory.ingest({
                            "manifest_b64": ed25519.b64encode(ed25519.canonical_json(payload)),
                            "signature_b64": ed25519.b64encode(
                                ed25519.sign(b"\x07" * 32, ed25519.canonical_json(payload))),
                            "public_key": forged["public_key"],
                            "key_id": forged["key_id"],
                        }))
            finally:
                imposter_db.close()

            # The same publisher re-publishing (new timestamp) is an update, not a clash.
            updated = directory.ingest(publisher.manifest())
            check("the_same_key_may_refresh_its_manifest",
                  directory_db.scalar("SELECT COUNT(*) FROM directory_stores") == 1
                  and updated["store"]["store_id"] == manifest["store_id"])
        finally:
            publisher_db.close()
            directory_db.close()
    return checks
