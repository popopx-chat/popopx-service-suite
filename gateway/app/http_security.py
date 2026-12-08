# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""Host / Origin validation and baseline security headers.

Imported only from :func:`app.main.create_app` — never at module import time by
anything the wheel-less self-test loads — because it depends on Starlette.

Why both checks exist:

* **Host.** DNS rebinding lets a page on ``attacker.example`` resolve its own
  name to ``127.0.0.1`` and reach this gateway as if it were same-origin. A Host
  allowlist turns that into a refusal. In production an empty
  ``POPOPX_ALLOWED_HOSTS`` derives the public origin from
  ``POPOPX_PUBLIC_BASE_URL`` plus ``127.0.0.1``/``localhost`` on the gateway
  port; in development an empty list keeps the shipped behaviour (no check).
* **Origin.** Any request that carries an ``Origin`` header must be same-origin
  with the Host it targets (or the configured public origin). Non-browser
  clients never send the header and are unaffected; browsers attach it to every
  cross-origin POST, which is the CSRF surface this closes. ``Origin: null``
  cannot be same-origin and is refused.

The three response headers are the ones a console that can put a token in the
URL needs: ``no-referrer`` keeps that URL out of third-party logs,
``nosniff`` stops content-type confusion, and ``DENY`` refuses framing.
"""

from __future__ import annotations

import base64
import hashlib
import threading
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

__all__ = [
    "CONSOLE_CSP_TEMPLATE",
    "H5_CSP",
    "HostOriginMiddleware",
    "SECURITY_HEADERS",
    "console_csp",
]

SECURITY_HEADERS = {
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

#: The H5 shell is inline-styled and carries no script at all, so the strictest
#: possible policy is also the one the page already satisfies.
H5_CSP = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'; object-src 'none'"
)

#: The console is one self-hosted file whose JavaScript is inline, so the
#: scripts are allowed by *hash* — computed from the shipped bytes, never
#: `'unsafe-inline'`. `{hashes}` is filled by :func:`console_csp`.
CONSOLE_CSP_TEMPLATE = (
    "default-src 'none'; script-src 'self'{hashes}; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    "font-src 'self' data:; connect-src 'self'; media-src 'self'; "
    "manifest-src 'self'; worker-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'; object-src 'none'"
)


class _InlineScriptDigests(HTMLParser):
    """SHA-256 over the text of every ``<script>`` without a ``src`` attribute.

    Browser-faithful in the two ways that matter for CSP hashes: a script with a
    ``src`` is fetched, not hashed, and the hashed bytes are the element's text
    content exactly as it appears in the document (entities inside ``<script>``
    are raw text, and ``HTMLParser`` treats them that way).
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_script = False
        self._external = False
        self._chunks: List[str] = []
        self.digests: List[bytes] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Any]]) -> None:
        if tag == "script":
            self._in_script = True
            self._external = any(name == "src" for name, _value in attrs)
            self._chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._external:
            self._chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            if not self._external:
                self.digests.append(hashlib.sha256("".join(self._chunks).encode("utf-8")).digest())
            self._in_script = False
            self._external = False
            self._chunks = []


_CONSOLE_CSP_CACHE: Dict[Tuple[str, int, int], str] = {}
_CONSOLE_CSP_LOCK = threading.Lock()


def console_csp(index_path: Any) -> str:
    """The console CSP, recomputed whenever the file's mtime or size moves.

    Parsing 1.3 MB once per build is cheap; parsing it on every request is not.
    The cache key carries mtime *and* size so a rebuild is noticed even within
    the same filesystem timestamp tick.
    """
    path = Path(index_path)
    stat_result = path.stat()
    key = (str(path), stat_result.st_mtime_ns, stat_result.st_size)
    with _CONSOLE_CSP_LOCK:
        cached = _CONSOLE_CSP_CACHE.get(key)
    if cached is not None:
        return cached
    parser = _InlineScriptDigests()
    parser.feed(path.read_bytes().decode("utf-8"))
    parser.close()
    hashes = "".join(
        " 'sha256-%s'" % base64.b64encode(digest).decode("ascii") for digest in parser.digests
    )
    policy = CONSOLE_CSP_TEMPLATE.format(hashes=hashes)
    with _CONSOLE_CSP_LOCK:
        _CONSOLE_CSP_CACHE[key] = policy
    return policy

_DEFAULT_PORTS = {"http": "80", "https": "443"}


def _split(value: str) -> Tuple[str, str]:
    """``host[:port]`` → ``(name, port)``, lower-cased, IPv6-bracket aware."""
    text = str(value or "").strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if text.startswith("["):
        end = text.find("]")
        if end != -1:
            rest = text[end + 1:]
            return text[: end + 1], rest[1:] if rest.startswith(":") else ""
        return text, ""
    name, separator, port = text.rpartition(":")
    if separator and port.isdigit():
        return name, port
    return text, ""


def _matches(host: str, entries: Iterable[Tuple[str, str]]) -> bool:
    name, port = _split(host)
    for entry_name, entry_port in entries:
        if name != entry_name:
            continue
        if entry_port == port:
            return True
        # A browser may spell the scheme's default port explicitly; an entry
        # written without one still means "this host on its normal port".
        if entry_port == "" and port in ("80", "443"):
            return True
        if port == "" and entry_port in ("80", "443"):
            return True
    return False


def _parse_entries(values: Iterable[str]) -> List[Tuple[str, str]]:
    entries: List[Tuple[str, str]] = []
    for value in values:
        name, port = _split(value)
        if name:
            entries.append((name, port))
    return entries


def _production_default_entries(public_base_url: str, gateway_port: int) -> List[Tuple[str, str]]:
    entries: List[Tuple[str, str]] = []
    parsed = urllib.parse.urlsplit(str(public_base_url or ""))
    if parsed.hostname:
        name = parsed.hostname.lower()
        port = str(parsed.port or _DEFAULT_PORTS.get(parsed.scheme.lower(), ""))
        entries.append((name, port))
        entries.append((name, ""))
    for loop in ("127.0.0.1", "localhost"):
        entries.append((loop, str(int(gateway_port))))
        entries.append((loop, ""))
    return entries


class HostOriginMiddleware(BaseHTTPMiddleware):
    """Refuse hostile Host/Origin, then stamp baseline headers on every reply."""

    def __init__(self, app: Any, config: Any) -> None:
        super().__init__(app)
        self.environment = str(getattr(config, "environment", "development"))
        self.public_base_url = str(getattr(config, "public_base_url", "") or "")
        self.gateway_port = int(getattr(config, "gateway_port", 8080) or 8080)
        configured = list(getattr(config, "allowed_hosts", []) or [])
        if configured:
            self.host_entries = _parse_entries(configured)
            self.enforce_host = True
        else:
            self.enforce_host = self.environment == "production"
            self.host_entries = (
                _production_default_entries(self.public_base_url, self.gateway_port)
                if self.enforce_host
                else []
            )
        public = urllib.parse.urlsplit(self.public_base_url)
        self.public_origin = (
            (public.scheme.lower(), public.netloc.lower()) if public.netloc else ("", "")
        )

    def _origin_allowed(self, origin: str, host_header: str, request_scheme: str) -> bool:
        text = origin.strip()
        if not text or text.lower() == "null":
            return False
        parsed = urllib.parse.urlsplit(text)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.netloc:
            return False
        if self.public_origin[1]:
            if (scheme, parsed.netloc.lower()) == self.public_origin:
                return True
            if parsed.netloc.lower() == self.public_origin[1] and scheme != self.public_origin[0]:
                # Same host, downgraded scheme: the https→http CSRF shape.
                return False
        if not host_header:
            return False
        # Same-origin: the Origin's scheme and host:port must be the ones the
        # request arrived with.
        return scheme == str(request_scheme or "").lower() and _matches(
            parsed.netloc, [_split(host_header)]
        )

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        hosts = request.headers.getlist("host")
        if len(hosts) > 1:
            # RFC 7230 §5.4 allows exactly one Host. Two of them is the shape
            # used to make a cache and an origin disagree about the target, and
            # `Headers.get` would silently answer with the first one.
            return self._refuse(
                400, "host_duplicate", "a request must carry exactly one Host header"
            )
        host_header = hosts[0] if hosts else ""
        if self.enforce_host:
            if not host_header:
                return self._refuse(400, "host_required", "this gateway requires a Host header")
            if not _matches(host_header, self.host_entries):
                return self._refuse(
                    400,
                    "host_not_allowed",
                    "Host %r is not in POPOPX_ALLOWED_HOSTS (or the derived production set)"
                    % host_header,
                )
        origin = request.headers.get("origin")
        if origin is not None and not self._origin_allowed(
            origin, host_header, request.url.scheme
        ):
            return self._refuse(
                403,
                "origin_refused",
                "a request with Origin %r is not same-origin with Host %r" % (origin, host_header),
            )
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @staticmethod
    def _refuse(status: int, code: str, detail: str) -> JSONResponse:
        response = JSONResponse({"ok": False, "error": code, "detail": detail}, status_code=status)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response
