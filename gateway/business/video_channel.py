# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""视频号内容托管 — merchant video items, signed cards and the /h5/ player.

A video is a merchant-owned content item stored in ``biz_video_items``. It can
be public or gated on a ``digital_entitlement`` catalog line
(``required_item_id``); the gate reuses the same active entitlement rows the
order confirmation issues, so buying the item in chat unlocks the video with no
second ledger.

* **Cards** — every listed video is served as a signed
  ``popopx.business.card.v1`` card of type ``video_content``. Locked cards
  offer ``add_to_cart``; unlocked cards offer ``watch_video``. A card never
  carries the raw media reference: only the sealed/opaque handle
  (``media_access_ref``) stored on the row.
* **Player page** — ``/h5/video/{video_id}?ticket=…`` is a script-free page
  opened with a short-lived HMAC ticket (``vht1.…``, purpose ``video-h5``) bound
  to one pairwise connection; the page re-checks the active consent, the listed
  state and the entitlement before showing anything.
* **Broadcast** — ``video_card`` is the same card with no pairwise id (locked
  paid videos stay locked), which is what the dual-frame broadcast pushes.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

from app.database import Database, now_ms
from business.cards import action, assert_no_external_payment, build_card
from business.errors import BusinessError
from business.privacy import validate_pairwise_id

__all__ = ["VideoChannelService", "verify_player_ticket", "PLAYER_TICKET_PREFIX", "self_test"]

MAX_TITLE_CHARS = 200
MAX_DESCRIPTION_CHARS = 4000
MAX_COVER_URL_CHARS = 500
MAX_MEDIA_REF_CHARS = 1024
MAX_METADATA_BYTES = 4000
MAX_DURATION_MS = 24 * 60 * 60 * 1000
PLAYER_TICKET_TTL_MS = 300_000
PLAYER_TICKET_PREFIX = "vht1."

_LISTING_STATES = ("draft", "listed", "unlisted", "archived")
_EXTERNAL_VIDEO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_MEDIA_TABLE = "biz_video_items"
_MEDIA_COLUMN = "media_ref_sealed"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _video_dict(row: Any) -> Dict[str, Any]:
    return {
        "video_id": str(row["video_id"]),
        "merchant_id": str(row["merchant_id"]),
        "external_video_id": str(row["external_video_id"]),
        "title": str(row["title"]),
        "description": str(row["description"]),
        "cover_url": str(row["cover_url"]),
        "duration_ms": int(row["duration_ms"]),
        "required_item_id": str(row["required_item_id"]),
        "listing_state": str(row["listing_state"]),
        "metadata": json.loads(row["metadata_json"] or "{}"),
        "has_media_ref": bool(str(row["media_ref_sealed"] or "")),
        "requires_entitlement": bool(str(row["required_item_id"] or "")),
        "created_at_ms": int(row["created_at_ms"]),
        "updated_at_ms": int(row["updated_at_ms"]),
        "published_at_ms": int(row["published_at_ms"]),
    }


def verify_player_ticket(ticket: str, key: bytes) -> Dict[str, Any]:
    """Decode and authenticity-check a ``vht1.`` ticket; shapes only here."""
    raw = str(ticket or "").strip()
    if not raw.startswith(PLAYER_TICKET_PREFIX):
        raise BusinessError(401, "player_ticket_invalid", "the player ticket is missing or malformed")
    parts = raw[len(PLAYER_TICKET_PREFIX):].split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise BusinessError(401, "player_ticket_invalid", "the player ticket is missing or malformed")
    body, signature = parts
    expected = hmac.new(key, body.encode("ascii"), hashlib.sha256).digest()
    try:
        presented = _b64url_decode(signature)
    except Exception:  # noqa: BLE001 - malformed base64 is a refusal
        raise BusinessError(401, "player_ticket_invalid", "the player ticket signature is malformed") from None
    if not hmac.compare_digest(expected, presented):
        raise BusinessError(401, "player_ticket_invalid", "the player ticket signature does not verify")
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:  # noqa: BLE001
        raise BusinessError(401, "player_ticket_invalid", "the player ticket body is malformed") from None
    if not isinstance(payload, dict):
        raise BusinessError(401, "player_ticket_invalid", "the player ticket body is not an object")
    return payload


class VideoChannelService:
    def __init__(self, db: Database, *, signer: Any, merchants: Any,
                 consents: Any, commerce: Any, entitlements: Any = None,
                 vault: Any = None, clock: Callable[[], int] = now_ms) -> None:
        self.db = db
        self.signer = signer
        self.merchants = merchants
        self.consents = consents
        self.commerce = commerce
        self.entitlements = entitlements
        self.vault = vault
        self.clock = clock

    # ── admin CRUD ──────────────────────────────────────────────────────────

    def _seal_media(self, video_id: str, raw: str) -> str:
        if not raw:
            return ""
        if self.vault is not None and getattr(self.vault, "enabled", False):
            return str(self.vault.seal(raw, table=_MEDIA_TABLE,
                                       column=_MEDIA_COLUMN, subject=video_id))
        # Without a vault the reference is stored as a one-way opaque token:
        # never the cleartext, still bound to this video id.
        key = self.signer.hmac_key(purpose="video-media")
        digest = hmac.new(key, ("%s\n%s" % (video_id, raw)).encode("utf-8"),
                          hashlib.sha256).hexdigest()
        return "vref_" + digest

    def _normalize(self, merchant: Dict[str, Any], video_id: str,
                   body: Dict[str, Any], existing: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not isinstance(body, dict):
            raise BusinessError(400, "invalid_video", "video body must be an object")

        def pick(key: str, default: Any) -> Any:
            if key in body:
                return body[key]
            if existing is not None and key in existing:
                return existing[key]
            return default

        title = str(pick("title", "") or "").strip()
        if not title or len(title) > MAX_TITLE_CHARS:
            raise BusinessError(400, "invalid_title",
                                "title must be 1..%d characters" % MAX_TITLE_CHARS)
        description = str(pick("description", "") or "")
        if len(description) > MAX_DESCRIPTION_CHARS:
            raise BusinessError(400, "invalid_description",
                                "description may not exceed %d characters" % MAX_DESCRIPTION_CHARS)
        cover_url = str(pick("cover_url", "") or "").strip()
        if cover_url:
            if len(cover_url) > MAX_COVER_URL_CHARS or any(ch.isspace() for ch in cover_url):
                raise BusinessError(400, "invalid_cover_url", "cover_url is malformed")
            parts = urlsplit(cover_url)
            if parts.scheme not in ("http", "https") or not parts.netloc:
                raise BusinessError(400, "invalid_cover_url",
                                    "cover_url must be an http(s) URL")
        duration = pick("duration_ms", 0)
        if isinstance(duration, bool) or not isinstance(duration, int) \
                or duration < 0 or duration > MAX_DURATION_MS:
            raise BusinessError(400, "invalid_duration",
                                "duration_ms must be an integer in 0..%d" % MAX_DURATION_MS)
        external = str(pick("external_video_id", "") or "").strip()
        if not external:
            external = "vid_" + secrets.token_hex(8)
        if not _EXTERNAL_VIDEO.match(external):
            raise BusinessError(400, "invalid_external_video_id",
                                "external_video_id %r has an invalid shape" % external)
        listing = str(pick("listing_state", "listed") or "listed").strip()
        if listing not in _LISTING_STATES:
            raise BusinessError(400, "invalid_listing_state",
                                "listing_state must be one of %s" % ", ".join(_LISTING_STATES))
        required_item_id = str(pick("required_item_id", "") or "").strip()
        if required_item_id:
            item = self.commerce.get_item(required_item_id)
            if item["merchant_id"] != merchant["merchant_id"]:
                raise BusinessError(400, "invalid_required_item",
                                    "required_item_id does not belong to this merchant")
            if item["fulfillment_type"] != "digital_entitlement":
                raise BusinessError(400, "required_item_not_digital",
                                    "a paid video must be gated on a digital_entitlement item")
            if item["listing_state"] == "archived":
                raise BusinessError(400, "required_item_archived",
                                    "the gating item is archived")
        metadata = pick("metadata", {})
        if not isinstance(metadata, dict):
            raise BusinessError(400, "invalid_metadata", "metadata must be an object")
        assert_no_external_payment(metadata)
        if len(_json(metadata).encode("utf-8")) > MAX_METADATA_BYTES:
            raise BusinessError(400, "invalid_metadata", "metadata exceeds its byte budget")
        sealed = (existing or {}).get("media_ref_sealed", "")
        if "media_ref" in body:
            raw_ref = body.get("media_ref")
            if raw_ref is not None and not isinstance(raw_ref, str):
                raise BusinessError(400, "invalid_media_ref", "media_ref must be a string")
            raw_ref = str(raw_ref or "").strip()
            if len(raw_ref) > MAX_MEDIA_REF_CHARS or any(ord(ch) < 32 for ch in raw_ref):
                raise BusinessError(400, "invalid_media_ref", "media_ref is malformed")
            sealed = self._seal_media(video_id, raw_ref)
        published = int((existing or {}).get("published_at_ms") or 0)
        if listing == "listed" and not published:
            published = self.clock()
        return {
            "external_video_id": external,
            "title": title,
            "description": description,
            "cover_url": cover_url,
            "duration_ms": duration,
            "media_ref_sealed": sealed,
            "required_item_id": required_item_id,
            "listing_state": listing,
            "metadata": metadata,
            "published_at_ms": published,
        }

    def create(self, merchant_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        video_id = "vid_%s" % secrets.token_hex(10)
        row = self._normalize(merchant, video_id, body, existing=None)
        if self.db.query_one(
            "SELECT 1 FROM biz_video_items WHERE merchant_id = ? AND external_video_id = ?",
            (merchant["merchant_id"], row["external_video_id"]),
        ) is not None:
            raise BusinessError(409, "duplicate_external_video_id",
                                "external_video_id %r already exists for this merchant"
                                % row["external_video_id"])
        ts = self.clock()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO biz_video_items (video_id, merchant_id, external_video_id,"
                " title, description, cover_url, duration_ms, media_ref_sealed,"
                " required_item_id, listing_state, metadata_json, created_at_ms,"
                " updated_at_ms, published_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (video_id, merchant["merchant_id"], row["external_video_id"], row["title"],
                 row["description"], row["cover_url"], row["duration_ms"],
                 row["media_ref_sealed"], row["required_item_id"], row["listing_state"],
                 _json(row["metadata"]), ts, ts, row["published_at_ms"]),
            )
        return self.get(video_id)

    def update(self, merchant_id: str, video_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        merchant = self.merchants.get(merchant_id)
        existing = self.get(video_id)
        if existing["merchant_id"] != merchant["merchant_id"]:
            raise BusinessError(403, "video_belongs_to_another_merchant",
                                "video %r does not belong to this merchant" % video_id)
        raw_row = self.db.query_one("SELECT * FROM biz_video_items WHERE video_id = ?", (video_id,))
        row = self._normalize(merchant, video_id, body if isinstance(body, dict) else {},
                              existing=raw_row and _video_dict(raw_row))
        # `_normalize` keeps the existing sealed ref when `media_ref` is absent;
        # feed it the stored column explicitly so a raw update never drops it.
        if "media_ref" not in (body if isinstance(body, dict) else {}):
            row["media_ref_sealed"] = str(raw_row["media_ref_sealed"] or "")
        if self.db.query_one(
            "SELECT 1 FROM biz_video_items WHERE merchant_id = ? AND external_video_id = ?"
            " AND video_id != ?",
            (merchant["merchant_id"], row["external_video_id"], video_id),
        ) is not None:
            raise BusinessError(409, "duplicate_external_video_id",
                                "external_video_id %r already exists for this merchant"
                                % row["external_video_id"])
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE biz_video_items SET external_video_id = ?, title = ?,"
                " description = ?, cover_url = ?, duration_ms = ?, media_ref_sealed = ?,"
                " required_item_id = ?, listing_state = ?, metadata_json = ?,"
                " updated_at_ms = ?, published_at_ms = ? WHERE video_id = ?",
                (row["external_video_id"], row["title"], row["description"],
                 row["cover_url"], row["duration_ms"], row["media_ref_sealed"],
                 row["required_item_id"], row["listing_state"], _json(row["metadata"]),
                 self.clock(), row["published_at_ms"], video_id),
            )
        return self.get(video_id)

    def get(self, video_id: str) -> Dict[str, Any]:
        row = self.db.query_one(
            "SELECT * FROM biz_video_items WHERE video_id = ?", (str(video_id),))
        if row is None:
            raise BusinessError(404, "video_not_found", "no video %r" % video_id)
        return _video_dict(row)

    def media_handle(self, video_id: str) -> str:
        row = self.db.query_one(
            "SELECT media_ref_sealed FROM biz_video_items WHERE video_id = ?", (str(video_id),))
        return str(row["media_ref_sealed"] or "") if row is not None else ""

    def list_videos(self, merchant_id: str, *, listed_only: bool = False,
                    limit: int = 200) -> List[Dict[str, Any]]:
        merchant = self.merchants.get(merchant_id)
        clause = " AND listing_state = 'listed'" if listed_only else ""
        rows = self.db.query(
            "SELECT * FROM biz_video_items WHERE merchant_id = ?%s"
            " ORDER BY created_at_ms DESC, video_id LIMIT ?" % clause,
            (merchant["merchant_id"], max(1, min(int(limit), 500))),
        )
        return [_video_dict(row) for row in rows]

    # ── entitlement gate ────────────────────────────────────────────────────

    def _entitled(self, pairwise: str, merchant: Dict[str, Any],
                  video: Dict[str, Any]) -> bool:
        item_id = str(video.get("required_item_id") or "")
        if not item_id:
            return True
        if self.entitlements is None:
            return False
        try:
            item = self.commerce.get_item(item_id)
        except BusinessError:
            return False
        if item["merchant_id"] != merchant["merchant_id"] \
                or item["fulfillment_type"] != "digital_entitlement":
            return False
        capability = (str(item["metadata"].get("capability_id") or "")
                      or ("catalog." + item_id))
        current = self.clock()
        try:
            rows = self.entitlements.list_entitlements(
                subject_id=pairwise, service_id=merchant["service_id"],
                status="active", limit=500)
        except Exception:  # noqa: BLE001 - a broken ledger must not crash the catalog
            return False
        for row in rows:
            if str(row.get("capability_id") or "") != capability:
                continue
            expires = row.get("expires_at_ms")
            if expires is not None and int(expires) <= current:
                continue
            return True
        return False

    # ── signed cards ────────────────────────────────────────────────────────

    def video_card(self, merchant: Dict[str, Any], video: Dict[str, Any], *,
                   pairwise: Optional[str] = None,
                   unlocked: Optional[bool] = None) -> Dict[str, Any]:
        requires = bool(video.get("required_item_id"))
        if unlocked is None:
            if not requires:
                unlocked = True
            elif pairwise:
                unlocked = self._entitled(pairwise, merchant, video)
            else:
                unlocked = False
        handle = self.media_handle(video["video_id"]) if unlocked else ""
        player_url = ""
        if unlocked and pairwise:
            player_url = "/h5/video/%s?ticket=%s" % (
                video["video_id"], self.player_ticket(video["video_id"], pairwise))
        fields = {
            "video_id": video["video_id"],
            "title": video["title"],
            "description": video["description"],
            "cover_url": video["cover_url"],
            "duration_ms": int(video["duration_ms"]),
            "requires_entitlement": requires,
            "required_item_id": str(video.get("required_item_id") or ""),
            "locked": not unlocked,
            "media_access_ref": handle,
            "player_url": player_url,
        }
        actions: List[Dict[str, Any]] = []
        if unlocked:
            actions.append(action("watch_video", "立即观看",
                                  "/api/v1/business/videos/%s" % video["video_id"]))
        else:
            actions.append(action(
                "add_to_cart", "购买解锁", "/api/v1/business/cart",
                requires_confirmation=True,
                payload_schema={"type": "object", "properties": {
                    "items": {"type": "array"}}}))
        return build_card(
            "video_content", signer=self.signer,
            merchant={"service_id": merchant["service_id"],
                      "display_name": merchant["display_name"],
                      "fingerprint": self.signer.fingerprint},
            fields=fields, actions=actions,
        )

    # ── customer feed ───────────────────────────────────────────────────────

    def catalog_feed(self, pairwise_connection_id: str,
                     merchant_id: Optional[str] = None) -> Dict[str, Any]:
        """The ``/business/catalog`` body: mall item cards plus video channel."""
        pairwise = validate_pairwise_id(pairwise_connection_id)
        base = self.commerce.catalog_cards(pairwise, merchant_id)
        merchant = base["merchant"]
        videos = self.list_videos(merchant["merchant_id"], listed_only=True)
        video_cards: List[Dict[str, Any]] = []
        unlocked_ids: List[str] = []
        for video in videos:
            unlocked = self._entitled(pairwise, merchant, video)
            if unlocked:
                unlocked_ids.append(video["video_id"])
            video_cards.append(self.video_card(merchant, video, pairwise=pairwise,
                                               unlocked=unlocked))
        return {
            "merchant": merchant,
            "cards": base["cards"],
            "videos": videos,
            "video_cards": video_cards,
            "unlocked_video_ids": unlocked_ids,
        }

    def my_feed(self, pairwise_connection_id: str) -> Dict[str, Any]:
        """Video channels + catalog for every active connection of a customer."""
        pairwise = validate_pairwise_id(pairwise_connection_id)
        mine = self.consents.mine(pairwise)
        channels: List[Dict[str, Any]] = []
        videos: List[Dict[str, Any]] = []
        video_cards: List[Dict[str, Any]] = []
        catalog: List[Dict[str, Any]] = []
        for connection in mine["connections"]:
            if connection["status"] != "active":
                continue
            if "catalog:read" not in (connection.get("scopes") or []):
                continue
            try:
                merchant = self.merchants.get(connection["merchant_id"])
            except BusinessError:
                continue
            channel_videos = self.list_videos(merchant["merchant_id"], listed_only=True)
            channel_cards: List[Dict[str, Any]] = []
            for video in channel_videos:
                channel_cards.append(self.video_card(
                    merchant, video, pairwise=pairwise,
                    unlocked=self._entitled(pairwise, merchant, video)))
            items = self.commerce.list_items(merchant["merchant_id"], listed_only=True)
            item_cards = [self.commerce.item_card(merchant, item) for item in items]
            channels.append({
                "merchant_id": merchant["merchant_id"],
                "service_id": merchant["service_id"],
                "display_name": merchant["display_name"],
                "videos": channel_videos,
                "video_cards": channel_cards,
                "catalog": item_cards,
            })
            videos.extend(channel_videos)
            video_cards.extend(channel_cards)
            catalog.extend(item_cards)
        return {
            "video_channels": channels,
            "videos": videos,
            "video_cards": video_cards,
            "catalog": catalog,
        }

    # ── customer video + signed player ticket ───────────────────────────────

    def player_ticket(self, video_id: str, pairwise_connection_id: str, *,
                      ttl_ms: int = PLAYER_TICKET_TTL_MS) -> str:
        payload = {
            "v": 1,
            "video_id": str(video_id),
            "pairwise_connection_id": str(pairwise_connection_id),
            "exp": self.clock() + int(ttl_ms),
        }
        body = _b64url(_json(payload).encode("utf-8"))
        signature = hmac.new(self.signer.hmac_key(purpose="video-h5"),
                             body.encode("ascii"), hashlib.sha256).digest()
        return PLAYER_TICKET_PREFIX + body + "." + _b64url(signature)

    def _claims(self, ticket: str) -> Dict[str, Any]:
        claims = verify_player_ticket(ticket, self.signer.hmac_key(purpose="video-h5"))
        if int(claims.get("exp") or 0) <= self.clock():
            raise BusinessError(401, "player_ticket_expired", "the player ticket has expired")
        if not claims.get("video_id") or not claims.get("pairwise_connection_id"):
            raise BusinessError(401, "player_ticket_invalid", "the player ticket is incomplete")
        return claims

    def open_video(self, pairwise_connection_id: str, video_id: str, *,
                   merchant_id: Optional[str] = None) -> Dict[str, Any]:
        pairwise = validate_pairwise_id(pairwise_connection_id)
        video = self.get(video_id)
        if video["listing_state"] != "listed":
            raise BusinessError(404, "video_not_found",
                                "video %r is not listed" % video_id)
        hint = merchant_id if merchant_id else video["merchant_id"]
        merchant = self.merchants.merchant_for_pairwise(pairwise, hint)
        if merchant["merchant_id"] != video["merchant_id"]:
            raise BusinessError(404, "video_not_found",
                                "video %r is not listed" % video_id)
        self.consents.require(merchant["merchant_id"], pairwise, "catalog:read")
        if not self._entitled(pairwise, merchant, video):
            raise BusinessError(403, "video_locked",
                                "buy item %s to unlock this video" % video["required_item_id"])
        ticket = self.player_ticket(video_id, pairwise)
        return {
            "video": video,
            "card": self.video_card(merchant, video, pairwise=pairwise, unlocked=True),
            "media_access_ref": self.media_handle(video_id),
            "player_url": "/h5/video/%s?ticket=%s" % (video_id, ticket),
            "ticket_expires_at_ms": self.clock() + PLAYER_TICKET_TTL_MS,
        }

    def player_context(self, video_id: str, ticket: str) -> Dict[str, Any]:
        """Re-check ticket, consent, listing and entitlement for the H5 player."""
        claims = self._claims(ticket)
        if str(claims.get("video_id")) != str(video_id):
            raise BusinessError(403, "player_ticket_scope_mismatch",
                                "the player ticket names another video")
        video = self.get(video_id)
        if video["listing_state"] != "listed":
            raise BusinessError(404, "video_not_found",
                                "video %r is not listed" % video_id)
        merchant = self.merchants.get(video["merchant_id"])
        pairwise = validate_pairwise_id(str(claims["pairwise_connection_id"]))
        self.consents.require(merchant["merchant_id"], pairwise, "catalog:read")
        if not self._entitled(pairwise, merchant, video):
            raise BusinessError(403, "video_locked",
                                "buy item %s to unlock this video" % video["required_item_id"])
        return {
            "video": video,
            "merchant": merchant,
            "pairwise_connection_id": pairwise,
            "media_access_ref": self.media_handle(video_id),
            "ticket_expires_at_ms": int(claims["exp"]),
        }


# ────────────────────────────────── self-test ───────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from business.cards import verify_card
    from business.commerce import CommerceService
    from business.consents import ConsentService
    from business.merchants import MerchantService
    from business.signing import BusinessSigner
    from suite.entitlements import EntitlementEngine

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
        db = Database(Path(tmp) / "video.db")
        signer = BusinessSigner("66" * 32)
        consents = ConsentService(db)
        merchants = MerchantService(db, signer=signer, consents=consents)
        entitlements = EntitlementEngine(db, signing_seed=b"v" * 32)
        commerce = CommerceService(db, signer=signer, merchants=merchants,
                                   consents=consents, entitlements=entitlements)
        clock = {"now": 1_700_000_000_000}
        service = VideoChannelService(
            db, signer=signer, merchants=merchants, consents=consents,
            commerce=commerce, entitlements=entitlements, clock=lambda: clock["now"])

        creator = merchants.create(display_name="Demo Creator", industry="creator",
                                   apply_template=True)
        merchant_id = creator["merchant_id"]
        pair = "pw_" + "a" * 46
        consents.grant(merchant_id, pair)
        items = commerce.list_items(merchant_id, listed_only=True)
        digital = next(item for item in items
                       if item["fulfillment_type"] == "digital_entitlement")
        physical = commerce.create_item(merchant_id, {
            "external_item_id": "vid.physical", "title": "Poster",
            "fulfillment_type": "physical_goods", "price_minor": 1200,
            "currency": "CNY", "inventory": 5})

        free = service.create(merchant_id, {
            "title": "Free trailer", "description": "A 30s teaser",
            "cover_url": "https://cdn.example.test/cover.jpg",
            "duration_ms": 30000, "media_ref": "xftp://media/trailer.mp4",
            "metadata": {"tags": ["trailer"]}})
        check("a_free_video_is_listed_without_gating",
              free["listing_state"] == "listed" and free["requires_entitlement"] is False
              and free["published_at_ms"] > 0)
        check("the_media_reference_is_not_echoed",
              free["has_media_ref"] is True and "xftp://media/trailer.mp4" not in _json(free)
              and service.media_handle(free["video_id"]).startswith("vref_"))

        paid = service.create(merchant_id, {
            "title": "Members episode", "duration_ms": 600000,
            "media_ref": "xftp://media/episode.mp4",
            "required_item_id": digital["item_id"]})
        check("a_paid_video_names_its_required_item",
              paid["required_item_id"] == digital["item_id"]
              and paid["requires_entitlement"] is True)

        refuses("an_empty_title_is_refused", "invalid_title",
                lambda: service.create(merchant_id, {"title": " "}))
        refuses("a_non_http_cover_is_refused", "invalid_cover_url",
                lambda: service.create(merchant_id, {
                    "title": "Bad cover", "cover_url": "javascript:alert(1)"}))
        refuses("a_negative_duration_is_refused", "invalid_duration",
                lambda: service.create(merchant_id, {
                    "title": "Bad duration", "duration_ms": -1}))
        refuses("a_physical_item_cannot_gate_a_video", "required_item_not_digital",
                lambda: service.create(merchant_id, {
                    "title": "Wrong gate", "required_item_id": physical["item_id"]}))
        refuses("an_external_payment_link_in_metadata_is_refused",
                "external_payment_link_forbidden",
                lambda: service.create(merchant_id, {
                    "title": "Bad meta",
                    "metadata": {"checkout_url": "https://evil.example/pay"}}))
        refuses("an_unknown_listing_state_is_refused", "invalid_listing_state",
                lambda: service.create(merchant_id, {
                    "title": "Bad state", "listing_state": "published"}))
        refuses("a_duplicate_external_video_id_is_refused", "duplicate_external_video_id",
                lambda: service.create(merchant_id, {
                    "title": "Dup", "external_video_id": free["external_video_id"]}))

        free_card = service.video_card(creator, free)
        check("the_free_video_card_is_signed_and_verifies",
              free_card["card_type"] == "video_content"
              and verify_card(free_card, signer.public_key) is True)
        check("the_free_card_offers_watch_and_carries_the_sealed_ref",
              free_card["fields"]["locked"] is False
              and free_card["actions"][0]["action_id"] == "watch_video"
              and free_card["fields"]["media_access_ref"] == service.media_handle(free["video_id"]))
        locked_card = service.video_card(creator, paid, pairwise=pair)
        check("the_paid_card_is_locked_before_purchase",
              locked_card["fields"]["locked"] is True
              and locked_card["fields"]["media_access_ref"] == ""
              and locked_card["actions"][0]["action_id"] == "add_to_cart")
        check("every_card_action_stays_under_the_business_api",
              all(entry["endpoint"].startswith("/api/v1/business/")
                  for entry in free_card["actions"] + locked_card["actions"]))

        feed = service.catalog_feed(pair)
        check("the_catalog_feed_carries_items_and_the_video_channel",
              len(feed["cards"]) >= 2 and len(feed["videos"]) == 2
              and len(feed["video_cards"]) == 2
              and feed["unlocked_video_ids"] == [free["video_id"]])
        check("the_paid_video_stays_locked_in_the_feed",
              next(card for card in feed["video_cards"]
                   if card["fields"]["video_id"] == paid["video_id"])["fields"]["locked"] is True)

        refuses("opening_a_locked_video_is_refused", "video_locked",
                lambda: service.open_video(pair, paid["video_id"]))
        opened = service.open_video(pair, free["video_id"])
        check("opening_a_free_video_returns_a_signed_player_url",
              opened["player_url"].startswith("/h5/video/%s?ticket=vht1." % free["video_id"])
              and opened["media_access_ref"] == service.media_handle(free["video_id"]))
        ticket = opened["player_url"].split("ticket=", 1)[1]
        context = service.player_context(free["video_id"], ticket)
        check("the_player_context_rechecks_consent_and_returns_the_video",
              context["video"]["video_id"] == free["video_id"]
              and context["pairwise_connection_id"] == pair)
        ticket_head, ticket_sig = ticket.rsplit(".", 1)
        tampered_ticket = ticket_head + "." + ("A" if ticket_sig[0] != "A" else "B") + ticket_sig[1:]
        refuses("a_tampered_player_ticket_is_refused", "player_ticket_invalid",
                lambda: service.player_context(free["video_id"], tampered_ticket))
        refuses("a_ticket_for_another_video_is_refused", "player_ticket_scope_mismatch",
                lambda: service.player_context(paid["video_id"], ticket))
        clock["now"] += PLAYER_TICKET_TTL_MS + 1
        refuses("an_expired_player_ticket_is_refused", "player_ticket_expired",
                lambda: service.player_context(free["video_id"], ticket))
        refuses("a_garbage_ticket_is_refused", "player_ticket_invalid",
                lambda: service.player_context(free["video_id"], "not-a-ticket"))

        capability = str(digital["metadata"].get("capability_id") or "") or ("catalog." + digital["item_id"])
        entitlements.issue({"subject_id": pair, "service_id": creator["service_id"],
                            "capability_id": capability, "quota_total": 1,
                            "source": "operator_grant", "scope": "business"})
        unlocked = service.open_video(pair, paid["video_id"])
        check("the_purchased_entitlement_unlocks_the_paid_video",
              unlocked["card"]["fields"]["locked"] is False
              and unlocked["media_access_ref"] != "")
        feed_after = service.catalog_feed(pair)
        check("the_unlocked_video_joins_the_feed_unlocked_ids",
              sorted(feed_after["unlocked_video_ids"])
              == sorted([free["video_id"], paid["video_id"]]))

        mine = service.my_feed(pair)
        check("my_services_carries_channels_videos_and_catalog",
              len(mine["video_channels"]) == 1 and len(mine["videos"]) == 2
              and len(mine["video_cards"]) == 2 and len(mine["catalog"]) >= 2)

        archived = service.update(merchant_id, free["video_id"],
                                  {"listing_state": "unlisted"})
        check("unlisting_hides_the_video_from_the_feed",
              archived["listing_state"] == "unlisted"
              and service.media_handle(free["video_id"]).startswith("vref_"))
        check("the_unlisted_video_drops_out_of_the_catalog_feed",
              [v["video_id"] for v in service.catalog_feed(pair)["videos"]]
              == [paid["video_id"]])
        refuses("opening_an_unlisted_video_is_refused", "video_not_found",
                lambda: service.open_video(pair, free["video_id"]))
        other = "pw_" + "b" * 46
        consents.grant(merchant_id, other)
        other_ticket = service.player_ticket(paid["video_id"], other)
        refuses("a_ticket_for_another_connection_stays_locked", "video_locked",
                lambda: service.player_context(paid["video_id"], other_ticket))
        consents.disconnect(other)
        refuses("a_disconnected_connection_ticket_is_refused", "connection_revoked",
                lambda: service.player_context(paid["video_id"], other_ticket))
    return checks
