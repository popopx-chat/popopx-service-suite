# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Docs / sheets adapter: allowlisted, HMAC-signed, PII-stripped sync.

Two directions, one rule each:

**Outbound.** A booking receipt, a form tally or a metering summary is useful
to a merchant's spreadsheet and is also the easiest place for a follower's name,
phone number or card number to leave the gateway. :func:`strip_pii` runs on
every push, unconditionally: keys are matched by name (``email``, ``phone``,
``card_number``, ``address``, ``cvv``, …) and values are scrubbed by shape
(e-mail, phone, 13–19 digit card runs, 18-character id numbers) even when the
key looks harmless. The push itself goes only to an exact bare hostname from
``POPOPX_CONNECTOR_ALLOWED_DOMAINS``, is signed ``t=…,v1=…`` over the exact
bytes, and is delivered through ``app.connectors.request_pinned`` (SSRF guard,
DNS pinning, no redirects).

**Inbound.** A pull reads a structured document from the same allowlist and
turns its entries into the service account's dynamic menu — the client's shape
is two levels and five sub-items, so this adapter refuses a document that asks
for more instead of sending a frame the phone drops. Entry titles and payloads
are scrubbed with the same filter as outbound data.

Receivers hold a URL and a signing secret; both are sealed through
``app.vault.SecretBox`` when ``POPOPX_VAULT_KEY`` is set, and neither is ever
returned by the list route. The push/pull log stores counts and a status word,
never the entries or the URL.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from app.connectors import new_id, record_audit
from app.crypto_service import build_menu
from app.vault import SecretBox, vault_for
from connectors import AdapterError, clean_text, sign_api

RECEIVER_KINDS = ("google_sheets", "notion", "generic")
MAX_RECEIVERS = 32
MAX_ENTRIES = 25
MAX_PUSH_BYTES = 64 * 1024
MAX_URL_CHARS = 2048
MAX_SECRET_CHARS = 256
MIN_SECRET_CHARS = 16
MAX_MENUS = 3
MAX_SUBITEMS = 5

#: Key names whose *value* never leaves the gateway, compared after removing
#: case and punctuation: ``X-Card-Number`` and ``card_number`` normalise alike.
_FORBIDDEN_KEYS = frozenset(
    {
        "name", "fullname", "firstname", "lastname", "displayname", "username", "nickname",
        "contact", "contactname", "customer", "customername", "guest", "guestname",
        "email", "emailaddress", "mail",
        "phone", "phonenumber", "mobile", "mobilephone", "tel", "telephone",
        "address", "street", "streetaddress", "postalcode", "zipcode", "zip",
        "idcard", "idnumber", "nationalid", "passport", "passportnumber", "taxid", "ssn",
        "bankaccount", "bankcard", "cardnumber", "cardno", "cardholdername", "pan",
        "cvc", "cvv", "cvn", "expiry", "cardexpiry", "iban", "swift",
        "wechat", "weixin", "wxid", "openid", "unionid", "whatsapp", "telegram", "qq",
        "ip", "ipaddress", "deviceid", "imei", "mac", "macaddress", "birthday", "dob",
        "password", "passwd", "secret", "token", "authorization", "cookie", "apikey",
    }
)
_FORBIDDEN_SUFFIXES = (
    "email", "phone", "mobile", "passport", "cardnumber", "idcard", "password", "secret", "token", "apikey",
)

_SCRUB_PATTERNS = (
    ("[redacted-email]", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("[redacted-phone]", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)|(?<!\d)\+\d{7,15}(?!\d)|(?<!\d)\d{3}[ -]\d{3,4}[ -]\d{4}(?!\d)")),
    ("[redacted-card]", re.compile(r"(?<!\d)\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}(?!\d)|(?<!\d)\d{13,19}(?!\d)")),
    ("[redacted-id]", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
)

Fetcher = Callable[[str, str, Mapping[str, str], bytes], Tuple[int, bytes]]


def _now(now_ms_value: Optional[int] = None) -> int:
    return int(now_ms_value) if now_ms_value is not None else int(time.time() * 1000)


def _normalized_key(key: Any) -> str:
    return "".join(ch for ch in str(key or "").lower() if ch.isalnum())


def _key_is_forbidden(key: Any) -> bool:
    normalized = _normalized_key(key)
    if normalized in _FORBIDDEN_KEYS:
        return True
    return any(normalized.endswith(suffix) for suffix in _FORBIDDEN_SUFFIXES)


def scrub_text(value: Any) -> str:
    """Clean one string and replace every PII-shaped run with a marker."""

    text = clean_text(value, 2048)
    for marker, pattern in _SCRUB_PATTERNS:
        text = pattern.sub(marker, text)
    return text


def strip_pii(value: Any, *, depth: int = 0) -> Any:
    """Return a copy of ``value`` with PII keys dropped and PII shapes masked.

    Structural types survive (numbers, booleans), because a metering summary is
    mostly numbers and a stripped payload that keeps none of them would make
    the connector useless. Everything that could carry an identity does not:
    a forbidden key is removed whole, and a forbidden *shape* inside a string is
    replaced even when its key says ``note``.
    """

    if depth > 6:
        return None
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for key, item in list(value.items())[:200]:
            if _key_is_forbidden(key):
                continue
            cleaned = strip_pii(item, depth=depth + 1)
            if cleaned is not None:
                out[str(key)[:80]] = cleaned
        return out
    if isinstance(value, (list, tuple)):
        cleaned_items = [strip_pii(item, depth=depth + 1) for item in list(value)[:100]]
        return [item for item in cleaned_items if item is not None]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return value
    return scrub_text(value)


def _host_for(url: Any, allowed: Sequence[str], *, allow_fragment: bool = False) -> str:
    text = clean_text(url, MAX_URL_CHARS)
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        raise AdapterError("docs_url_invalid", "receiver URL could not be parsed") from None
    if parts.scheme.lower() != "https":
        raise AdapterError("docs_url_invalid", "a docs endpoint must be an HTTPS endpoint")
    if parts.username is not None or parts.password is not None or (parts.fragment and not allow_fragment):
        raise AdapterError("docs_url_invalid", "receiver URL must not carry credentials or a fragment")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise AdapterError("docs_url_invalid", "receiver URL has no host")
    if host not in set(allowed):
        raise AdapterError(
            "docs_host_not_allowed",
            "%r is not in POPOPX_CONNECTOR_ALLOWED_DOMAINS" % host[:80],
            http_status=403,
        )
    return host


def _default_fetch(method: str, url: str, headers: Mapping[str, str], body: bytes) -> Tuple[int, bytes]:
    from app.connectors import request_pinned

    response = request_pinned(url, method=method, headers=dict(headers), body=body, timeout=10.0)
    return response.status, response.body


class DocsAdapter:
    """Receiver registry plus signed push and allowlisted pull, for one gateway."""

    def __init__(
        self,
        db: Any,
        *,
        allowed_domains: Sequence[str] = (),
        domains_provider: Optional[Callable[[], Sequence[str]]] = None,
        vault: Optional[SecretBox] = None,
        fetcher: Optional[Fetcher] = None,
        menu_sink: Optional[Callable[[Sequence[Mapping[str, Any]]], Any]] = None,
        now_fn: Optional[Callable[[], int]] = None,
    ) -> None:
        self.db = db
        self._static_domains = tuple(str(host).strip().lower() for host in allowed_domains if str(host).strip())
        self._domains_provider = domains_provider
        self.vault = vault if vault is not None else vault_for("")
        self.fetcher: Fetcher = fetcher or _default_fetch
        self.menu_sink = menu_sink
        self.now_fn = now_fn or (lambda: int(time.time() * 1000))

    @property
    def allowed_domains(self) -> Tuple[str, ...]:
        """The effective exact-host allowlist: vault-backed when wired. An empty
        result refuses every receiver instead of allowing every host."""
        if self._domains_provider is not None:
            return tuple(
                str(host).strip().lower() for host in (self._domains_provider() or ()) if str(host).strip()
            )
        return self._static_domains

    # ── receivers ───────────────────────────────────────────────────────────
    def register(
        self, *, kind: Any, url: Any, secret: Any, now_ms_value: Optional[int] = None
    ) -> Dict[str, Any]:
        kind_value = clean_text(kind, 32).lower()
        if kind_value not in RECEIVER_KINDS:
            raise AdapterError("receiver_kind_invalid", "kind must be one of %s" % (RECEIVER_KINDS,))
        host = _host_for(url, self.allowed_domains)
        secret_text = str(secret or "")
        if len(secret_text) < MIN_SECRET_CHARS or len(secret_text) > MAX_SECRET_CHARS:
            raise AdapterError(
                "receiver_secret_invalid",
                "the signing secret must be %d..%d characters" % (MIN_SECRET_CHARS, MAX_SECRET_CHARS),
            )
        if self.db.scalar("SELECT COUNT(*) FROM docs_receivers", (), default=0) >= MAX_RECEIVERS:
            raise AdapterError("receiver_limit", "at most %d docs receivers are supported" % MAX_RECEIVERS, http_status=409)
        receiver_id = new_id("drx")
        now = _now(now_ms_value or self.now_fn())
        url_sealed = self.vault.seal(clean_text(url, MAX_URL_CHARS), table="docs_receivers", column="url_sealed", subject=receiver_id)
        secret_sealed = self.vault.seal(secret_text, table="docs_receivers", column="secret_sealed", subject=receiver_id)
        self.db.execute(
            "INSERT INTO docs_receivers (receiver_id, kind, url_sealed, secret_sealed, active, created_at_ms, updated_at_ms)"
            " VALUES (?,?,?,?,?,?,?)",
            (receiver_id, kind_value, url_sealed, secret_sealed, 1, now, now),
        )
        return self.receiver(receiver_id)

    def _row(self, receiver_id: Any) -> Dict[str, Any]:
        key = clean_text(receiver_id, 64)
        if not key or not all(ch.isalnum() or ch in "._:-" for ch in key):
            raise AdapterError("receiver_id_invalid", "receiver_id must be an opaque identifier")
        row = self.db.query_one("SELECT * FROM docs_receivers WHERE receiver_id = ?", (key,))
        if row is None:
            raise AdapterError("receiver_unknown", "no docs receiver %r" % key, http_status=404)
        return dict(row)

    def _open(self, row: Mapping[str, Any]) -> Tuple[str, str]:
        try:
            url = self.vault.open(row["url_sealed"], table="docs_receivers", column="url_sealed", subject=row["receiver_id"])
            secret = self.vault.open(row["secret_sealed"], table="docs_receivers", column="secret_sealed", subject=row["receiver_id"])
        except Exception as exc:  # noqa: BLE001 — an unreadable seal is a configuration fact, not a crash
            raise AdapterError("receiver_unreadable", "the receiver could not be opened: %s" % type(exc).__name__, http_status=503) from exc
        if not url or not secret:
            raise AdapterError("receiver_unreadable", "the receiver has an empty URL or secret", http_status=503)
        return url, secret

    def receiver(self, receiver_id: Any) -> Dict[str, Any]:
        row = self._row(receiver_id)
        try:
            host = _host_for(self._open(row)[0], self.allowed_domains)
        except AdapterError:
            host = "unreadable"
        return {
            "receiver_id": row["receiver_id"],
            "kind": row["kind"],
            "host": host,
            "active": bool(row["active"]),
            "created_at_ms": int(row["created_at_ms"]),
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def list_receivers(self) -> List[Dict[str, Any]]:
        rows = self.db.query("SELECT * FROM docs_receivers ORDER BY created_at_ms DESC")
        return [self.receiver(row["receiver_id"]) for row in rows]

    def set_active(self, receiver_id: Any, active: Any, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        if not isinstance(active, bool):
            raise AdapterError("receiver_active_invalid", "active must be a boolean")
        row = self._row(receiver_id)
        self.db.execute(
            "UPDATE docs_receivers SET active = ?, updated_at_ms = ? WHERE receiver_id = ?",
            (1 if active else 0, _now(now_ms_value or self.now_fn()), row["receiver_id"]),
        )
        return self.receiver(row["receiver_id"])

    def sync_log(self, receiver_id: Any = "", limit: Any = 50) -> List[Dict[str, Any]]:
        limit_value = max(1, min(int(limit or 50), 200))
        if receiver_id:
            row = self._row(receiver_id)
            rows = self.db.query(
                "SELECT * FROM docs_sync_log WHERE receiver_id = ? ORDER BY id DESC LIMIT ?",
                (row["receiver_id"], limit_value),
            )
        else:
            rows = self.db.query("SELECT * FROM docs_sync_log ORDER BY id DESC LIMIT ?", (limit_value,))
        return [dict(row) for row in rows]

    # ── outbound ────────────────────────────────────────────────────────────
    def push(
        self,
        receiver_id: Any,
        payload: Any,
        *,
        event: Any = "summary",
        now_ms_value: Optional[int] = None,
    ) -> Dict[str, Any]:
        row = self._row(receiver_id)
        if not bool(row["active"]):
            raise AdapterError("receiver_inactive", "this docs receiver is switched off", http_status=409)
        url, secret = self._open(row)
        host = _host_for(url, self.allowed_domains)
        if not isinstance(payload, Mapping):
            raise AdapterError("docs_payload_invalid", "push payload must be an object")
        safe = strip_pii(payload)
        body = json.dumps(safe, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_PUSH_BYTES:
            raise AdapterError("docs_payload_too_large", "the scrubbed payload exceeds %d bytes" % MAX_PUSH_BYTES)
        now = _now(now_ms_value or self.now_fn())
        entries = safe.get("entries") if isinstance(safe.get("entries"), list) else None
        entry_count = len(entries) if entries is not None else (1 if safe else 0)
        headers = {
            "Content-Type": "application/json",
            "X-Popopx-Timestamp": str(now),
            "X-Popopx-Signature": sign_api(body, secret, now),
            "X-Popopx-Event": clean_text(event, 48) or "summary",
        }
        status_code, _response = self.fetcher("POST", url, headers, body)
        outcome = "delivered" if 200 <= int(status_code) < 300 else "http_%d" % int(status_code)
        self._log(row["receiver_id"], "push", entry_count, outcome, now)
        record_audit(
            self.db, connector="docs", direction="outbound", action="push",
            source=row["receiver_id"], status_code=int(status_code), outcome=outcome,
        )
        if outcome != "delivered":
            raise AdapterError("docs_push_rejected", "the receiver answered HTTP %d" % int(status_code), http_status=502)
        return {
            "ok": True,
            "receiver_id": row["receiver_id"],
            "host": host,
            "status_code": int(status_code),
            "entry_count": entry_count,
            "pushed_bytes": len(body),
        }

    # ── inbound ─────────────────────────────────────────────────────────────
    def pull(self, receiver_id: Any, *, now_ms_value: Optional[int] = None) -> Dict[str, Any]:
        row = self._row(receiver_id)
        if not bool(row["active"]):
            raise AdapterError("receiver_inactive", "this docs receiver is switched off", http_status=409)
        url, secret = self._open(row)
        host = _host_for(url, self.allowed_domains)
        now = _now(now_ms_value or self.now_fn())
        headers = {
            "Accept": "application/json",
            "X-Popopx-Timestamp": str(now),
            "X-Popopx-Signature": sign_api(b"", secret, now),
        }
        status_code, body = self.fetcher("GET", url, headers, b"")
        if not 200 <= int(status_code) < 300:
            outcome = "http_%d" % int(status_code)
            self._log(row["receiver_id"], "pull", 0, outcome, now)
            record_audit(
                self.db, connector="docs", direction="inbound", action="pull",
                source=row["receiver_id"], status_code=int(status_code), outcome=outcome,
            )
            raise AdapterError("docs_pull_rejected", "the document answered HTTP %d" % int(status_code), http_status=502)
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise AdapterError("docs_pull_invalid", "the document is not JSON") from None
        if not isinstance(document, dict):
            raise AdapterError("docs_pull_invalid", "the document must be a JSON object")
        items, count = self._menu_items(document)
        try:
            menu = build_menu(items)
        except Exception as exc:  # noqa: BLE001 — the client's rules are the validator
            raise AdapterError("docs_menu_invalid", "the document does not form a menu: %s" % type(exc).__name__) from exc
        stored: Any = None
        if self.menu_sink is not None:
            stored = self.menu_sink(items)
        self._log(row["receiver_id"], "pull", count, "ok", now)
        record_audit(
            self.db, connector="docs", direction="inbound", action="pull",
            source=row["receiver_id"], status_code=int(status_code), outcome="ok",
        )
        return {
            "ok": True,
            "receiver_id": row["receiver_id"],
            "host": host,
            "entry_count": count,
            "menu": menu,
            "stored": stored,
        }

    def _menu_items(self, document: Mapping[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
        menus = document.get("menus")
        if menus is not None:
            if not isinstance(menus, list) or not menus or len(menus) > MAX_MENUS:
                raise AdapterError("docs_menu_invalid", "menus must be a list of 1..%d groups" % MAX_MENUS)
            items = [self._parent(group) for group in menus]
            total = sum(len(self._entries_of(group)) for group in menus)
            if total > MAX_ENTRIES:
                raise AdapterError("docs_entries_too_many", "at most %d entries may cross in one pull" % MAX_ENTRIES)
            return items, total
        entries = document.get("entries")
        if entries is None:
            raise AdapterError("docs_menu_invalid", "the document must carry menus or entries")
        group = {"title": document.get("menu_title") or "文档菜单", "entries": entries}
        return [self._parent(group)], len(self._entries_of(group))

    @staticmethod
    def _entries_of(group: Any) -> List[Any]:
        if not isinstance(group, Mapping):
            raise AdapterError("docs_menu_invalid", "each menu group must be an object")
        entries = group.get("entries")
        if not isinstance(entries, list) or not entries:
            raise AdapterError("docs_menu_invalid", "each menu group needs a non-empty entries list")
        if len(entries) > MAX_SUBITEMS:
            raise AdapterError(
                "docs_menu_invalid",
                "a group carries at most %d entries (the phone draws two levels)" % MAX_SUBITEMS,
            )
        return entries

    def _leaf(self, entry: Any) -> Dict[str, Any]:
        if not isinstance(entry, Mapping):
            raise AdapterError("docs_entry_invalid", "each entry must be an object")
        title = scrub_text(entry.get("title"))[:80]
        if not title:
            raise AdapterError("docs_entry_invalid", "each entry needs a title")
        url = entry.get("url")
        payload = entry.get("payload")
        if url:
            _host_for(url, self.allowed_domains, allow_fragment=True)
            return {"title": title, "kind": "view", "url": clean_text(url, MAX_URL_CHARS)}
        if payload:
            return {
                "title": title,
                "kind": "click",
                "action": "send_cmd",
                "payload": scrub_text(payload)[:512],
            }
        raise AdapterError("docs_entry_invalid", "each entry needs a url or a payload")

    def _parent(self, group: Any) -> Dict[str, Any]:
        entries = self._entries_of(group)
        title = scrub_text(group.get("title") if isinstance(group, Mapping) else "")[:80] or "文档菜单"
        return {
            "title": title,
            "kind": "click",
            "action": "send_cmd",
            "payload": "docs.menu",
            "sub_items": [self._leaf(entry) for entry in entries],
        }

    def _log(self, receiver_id: str, direction: str, entry_count: int, status: str, now: int) -> None:
        self.db.execute(
            "INSERT INTO docs_sync_log (receiver_id, direction, entry_count, status, created_at_ms)"
            " VALUES (?,?,?,?,?)",
            (receiver_id, direction, int(entry_count), clean_text(status, 40) or "unknown", now),
        )


# ───────────────────────────────── self-test ────────────────────────────────


def self_test() -> List[str]:
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: Any) -> None:
        if not condition:
            raise AssertionError("docs_adapter self_test failed: %s" % name)
        checks.append(name)

    def refuses(name: str, code: str, call: Callable[[], Any]) -> None:
        try:
            call()
        except AdapterError as exc:
            check(name, exc.code == code)
        else:
            check(name, False)

    now = 1_790_000_000_000
    secret = "docs-self-test-secret-00001"
    allow = ["sheets.googleapis.com"]
    pii_sentinel = "客人张三 13800001111 guest@example.test 4111111111111111 北京市朝阳区"
    captured: List[Tuple[str, str, Dict[str, str], bytes]] = []
    responses: List[Tuple[int, bytes]] = []

    def fetcher(method: str, url: str, headers: Mapping[str, str], body: bytes) -> Tuple[int, bytes]:
        captured.append((method, url, dict(headers), body))
        return responses.pop(0)

    sinks: List[List[Mapping[str, Any]]] = []

    def menu_sink(items: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
        sinks.append(list(items))
        return {"menu": build_menu(items, 9)}

    root = Path(tempfile.mkdtemp(prefix="popopx-docs-selftest-"))
    db = Database(root / "docs.db")
    adapter = DocsAdapter(
        db,
        allowed_domains=allow,
        vault=SecretBox(""),
        fetcher=fetcher,
        menu_sink=menu_sink,
        now_fn=lambda: now,
    )
    try:
        receiver = adapter.register(
            kind="google_sheets", url="https://sheets.googleapis.com/v4/spreadsheets/x",
            secret=secret, now_ms_value=now,
        )
        check("a_receiver_reports_its_host_not_its_url", receiver["host"] == "sheets.googleapis.com")
        check("a_receiver_never_echoes_its_secret",
              secret not in json.dumps(receiver) and "sheets.googleapis.com/v4" not in json.dumps(receiver))
        refuses("an_off_allowlist_host_is_refused", "docs_host_not_allowed",
                lambda: adapter.register(kind="generic", url="https://evil.example.test/x", secret=secret))
        refuses("an_http_receiver_is_refused", "docs_url_invalid",
                lambda: adapter.register(kind="generic", url="http://sheets.googleapis.com/x", secret=secret))
        refuses("a_receiver_url_with_credentials_is_refused", "docs_url_invalid",
                lambda: adapter.register(kind="generic", url="https://u:p@sheets.googleapis.com/x", secret=secret))
        refuses("a_short_receiver_secret_is_refused", "receiver_secret_invalid",
                lambda: adapter.register(kind="generic", url="https://sheets.googleapis.com/x", secret="short"))
        refuses("an_unknown_receiver_kind_is_refused", "receiver_kind_invalid",
                lambda: adapter.register(kind="ftp", url="https://sheets.googleapis.com/x", secret=secret))

        payload = {
            "booking": {
                "slot_id": "slot_20261201_1", "start_ms": 1796000000000, "end_ms": 1796003600000,
                "guest_name": pii_sentinel, "phone": "13800001111", "email": "guest@example.test",
                "note": "call 13800001111 or guest@example.test; card 4111111111111111",
            },
            "amount_cents": 9900,
            "order_ref": "#1001",
            "entries": [{"card_number": "4111111111111111", "cvc": "123", "sku_id": "sku_1"}],
        }
        safe = strip_pii(payload)
        rendered = json.dumps(safe, ensure_ascii=False)
        check("pii_keys_are_dropped_whole", '"guest_name"' not in rendered and '"phone"' not in rendered and '"cvc"' not in rendered and '"card_number"' not in rendered)
        check("pii_shapes_are_masked_inside_free_text",
              "13800001111" not in rendered and "guest@example.test" not in rendered and "4111111111111111" not in rendered)
        check("useful_numbers_survive_the_filter", safe["amount_cents"] == 9900 and safe["order_ref"] == "#1001"
              and safe["booking"]["slot_id"] == "slot_20261201_1")
        check("a_15_digit_run_inside_a_harmless_key_is_masked",
              "411111111111111" not in json.dumps(strip_pii({"reference": "411111111111111"})))

        responses.append((200, b'{"ok":true}'))
        pushed = adapter.push(receiver["receiver_id"], payload, event="booking_receipt", now_ms_value=now)
        method, url, headers, body = captured[-1]
        check("the_push_is_a_signed_post", method == "POST" and headers["Content-Type"] == "application/json")
        check("the_push_signature_covers_the_exact_bytes",
              headers["X-Popopx-Timestamp"] == str(now) and headers["X-Popopx-Signature"].startswith("t=%d,v1=" % now))
        from connectors import verify_signed_body

        verify_signed_body(body, headers["X-Popopx-Signature"], secret, now_ms_value=now)
        check("the_outbound_body_carries_no_sentinel", pii_sentinel.encode() not in body and b"13800001111" not in body)
        check("the_outbound_body_keeps_the_amount", b'"amount_cents":9900' in body)
        check("the_push_reports_its_entry_count", pushed["entry_count"] == 1)

        db.execute("UPDATE docs_receivers SET url_sealed = ?, updated_at_ms = ? WHERE receiver_id = ?",
                   ("https://evil.example.test/x", now, receiver["receiver_id"]))
        refuses("the_allowlist_is_rechecked_at_push_time", "docs_host_not_allowed",
                lambda: adapter.push(receiver["receiver_id"], {"ok": True}))
        db.execute("UPDATE docs_receivers SET url_sealed = ?, updated_at_ms = ? WHERE receiver_id = ?",
                   ("https://sheets.googleapis.com/v4/spreadsheets/x", now, receiver["receiver_id"]))
        adapter.set_active(receiver["receiver_id"], False)
        refuses("an_inactive_receiver_does_not_push", "receiver_inactive",
                lambda: adapter.push(receiver["receiver_id"], {"ok": True}))
        adapter.set_active(receiver["receiver_id"], True)

        document = {
            "menus": [
                {"title": "客服文档", "entries": [
                    {"title": "退货政策", "payload": "docs.return"},
                    {"title": "门店地址", "url": "https://sheets.googleapis.com/v4/spreadsheets/x#store"},
                ]},
            ]
        }
        responses.append((200, json.dumps(document).encode()))
        pulled = adapter.pull(receiver["receiver_id"], now_ms_value=now)
        check("a_pull_updates_the_dynamic_menu_through_the_sink",
              pulled["entry_count"] == 2 and len(sinks) == 1 and len(sinks[0][0]["sub_items"]) == 2)
        check("the_menu_is_two_levels", sinks[0][0]["kind"] == "click" and sinks[0][0]["sub_items"][0]["action"] == "send_cmd")
        check("the_pull_records_its_count", adapter.sync_log(receiver["receiver_id"])[0]["direction"] == "pull")
        check("the_sync_log_holds_counts_not_entries",
              "entries" not in dict(db.query_one("SELECT * FROM docs_sync_log ORDER BY id DESC LIMIT 1"))
              and "payload" not in dict(db.query_one("SELECT * FROM docs_sync_log ORDER BY id DESC LIMIT 1")))

        responses.append((200, json.dumps({"entries": []}).encode()))
        refuses("an_empty_document_is_refused", "docs_menu_invalid",
                lambda: adapter.pull(receiver["receiver_id"], now_ms_value=now))
        responses.append((200, json.dumps({"entries": [{"title": "x%d" % i, "payload": "p"} for i in range(6)]}).encode()))
        refuses("more_than_five_subitems_is_refused", "docs_menu_invalid",
                lambda: adapter.pull(receiver["receiver_id"], now_ms_value=now))
        responses.append((200, b'{"entries":[{"title":"evil","url":"https://evil.example.test/x"}]}'))
        refuses("a_menu_view_url_is_allowlisted_too", "docs_host_not_allowed",
                lambda: adapter.pull(receiver["receiver_id"], now_ms_value=now))
        responses.append((500, b"nope"))
        refuses("a_failed_pull_is_a_refusal", "docs_pull_rejected",
                lambda: adapter.pull(receiver["receiver_id"], now_ms_value=now))
        check("a_failed_pull_is_logged_not_swallowed",
              adapter.sync_log(receiver["receiver_id"])[0]["status"] == "http_500")
        responses.append((503, b"down"))
        refuses("a_rejected_push_is_a_refusal", "docs_push_rejected",
                lambda: adapter.push(receiver["receiver_id"], {"ok": True}))
        check("the_rejected_push_is_in_the_audit_trail",
              db.scalar("SELECT COUNT(*) FROM connector_audit WHERE connector = 'docs' AND outcome = 'http_503'") == 1)

        db.connection().execute("PRAGMA wal_checkpoint(FULL)")
        files = sorted(root.glob("docs.db*"))
        raw_bytes = b"".join(path.read_bytes() for path in files if path.is_file())
        check("no_pushed_pii_is_written_to_the_database", pii_sentinel.encode() not in raw_bytes
              and "13800001111".encode() not in raw_bytes)
        columns = {str(row[1]).lower() for row in db.query("PRAGMA table_info(docs_sync_log)")}
        check("the_sync_log_schema_has_no_payload_columns",
              not columns & {"payload", "body", "url", "detail", "entries"})
        db.execute("INSERT INTO settings (key, value_json, updated_at_ms) VALUES ('docs_control', '\"ctl-9911\"', 1)")
        db.connection().execute("PRAGMA wal_checkpoint(FULL)")
        control = b"".join(path.read_bytes() for path in files if path.is_file())
        check("the_database_byte_scan_finds_a_written_control_string", b"ctl-9911" in control)
    finally:
        db.close()

    return checks
