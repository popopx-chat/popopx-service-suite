# SPDX-License-Identifier: AGPL-3.0-or-later
"""The thin application served while the deployment is unconfigured.

It exists so first boot is survivable: the normal application refuses to
construct without an admin token and a public base URL, and this one answers
instead — the wizard page, the two wizard endpoints, the three health probes,
and a ``503 setup_required`` for every other path (the console, the business
API, an old bookmark). Nothing here touches the database, the plugins or the
admin-auth tables; the only writes are the wizard's own ``.env`` and state
file, both delegated to :mod:`app.setup_mode`.

FastAPI is imported inside :func:`create_setup_app` on purpose: the decision
matrix and the composition live in a stdlib module so ``--self-test`` covers
them on a machine where no wheel is installed yet.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional

from app import setup_mode
from app.http_security import console_csp

#: Module-level, exactly like `app.main`: with PEP-563 string annotations the
#: handler signatures are resolved against this module's globals, and a
#: `Request` imported only inside the factory stayed the literal string
#: "Request" — which FastAPI turned into a required *query* field (422 on
#: every apply). Measured, not inferred: the first wizard POST answered
#: `{"loc": ["query", "request"]}`.
try:
    from fastapi import Request
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
except ImportError:  # pragma: no cover — this module only loads when FastAPI exists
    Request = Any  # type: ignore[assignment,misc]
    FileResponse = HTMLResponse = JSONResponse = RedirectResponse = Any  # type: ignore[assignment]

STATIC_DIR = Path(__file__).resolve().parent / "static"

_FALLBACK_HTML = """<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><title>POPOPX 初始化向导</title></head>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>POPOPX 初始化向导</h1>
<p>控制台资源尚未构建（<code>gateway/app/static/index.html</code> 缺失）。请运行
<code>npm --prefix console run build</code> 后刷新本页。</p>
<p>The console bundle is missing; build it with
<code>npm --prefix console run build</code> and reload.</p>
</body></html>"""


def _peer_may_skip_token(request: Any) -> bool:
    """True only for a direct loopback client that no proxy has touched.

    A ``X-Forwarded-*`` header proves something upstream — a tunnel, nginx —
    wrote this request even when the peer socket is local, so the passwordless
    shortcut must not extend to it.
    """
    client = getattr(request, "client", None)
    host = getattr(client, "host", "") if client is not None else ""
    if host not in setup_mode.LOOPBACK_HOSTS:
        return False
    for header in ("x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-proto", "x-forwarded-host"):
        if request.headers.get(header):
            return False
    return True


async def _read_json_body(request: Any) -> Any:
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) > setup_mode.MAX_BODY_BYTES:
                return JSONResponse(
                    {"ok": False, "error": "body_too_large",
                     "detail": "the wizard body is larger than %d bytes" % setup_mode.MAX_BODY_BYTES},
                    status_code=413,
                )
        except ValueError:
            pass
    raw = await request.body()
    if len(raw) > setup_mode.MAX_BODY_BYTES:
        return JSONResponse(
            {"ok": False, "error": "body_too_large",
             "detail": "the wizard body is larger than %d bytes" % setup_mode.MAX_BODY_BYTES},
            status_code=413,
        )
    if not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        return JSONResponse(
            {"ok": False, "error": "invalid_body", "detail": "the request body is not valid JSON"},
            status_code=400,
        )


def create_setup_app(
    *,
    state: "setup_mode.SetupState",
    root: Path,
    env_target: Path,
    host: str,
    port: int,
    lan_address: Optional[str],
    version: str,
    on_complete: Callable[[], None],
    probes: Optional[Mapping[str, bool]] = None,
    static_dir: Path = STATIC_DIR,
) -> Any:
    """Build the setup-mode ASGI app. ``on_complete`` is scheduled after a
    successful apply; main.py uses it to stop this server so the same process
    can reload the newly written ``.env`` and serve the full gateway."""
    from fastapi import FastAPI

    probes = dict(probes) if probes is not None else setup_mode.detect_environment()
    example_path = Path(root) / ".env.example"
    index_path = Path(static_dir) / "index.html"

    app = FastAPI(title="POPOPX Service Suite — setup", version=version, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def setup_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        path = request.url.path
        if path == "/setup" or path.startswith("/api/v1/setup/") or path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    async def setup_root() -> Any:
        return RedirectResponse("/setup", status_code=302)

    @app.get("/setup")
    async def setup_page() -> Any:
        if index_path.is_file():
            response = FileResponse(index_path, media_type="text/html; charset=utf-8")
            response.headers["Content-Security-Policy"] = console_csp(index_path)
            return response
        return HTMLResponse(_FALLBACK_HTML, status_code=200)

    @app.get("/healthz")
    async def health() -> Dict[str, Any]:
        return {"ok": True, "setup_required": True, "setup_mode": True, "version": version}

    @app.get("/health/live")
    async def health_live() -> Dict[str, Any]:
        return {"ok": True, "setup_mode": True}

    @app.get("/health/ready")
    async def health_ready() -> Dict[str, Any]:
        # 200 with ready=false: the process answers, but the deployment is not
        # configured — a load balancer should not spread this state, a
        # supervisor should not restart it.
        return {"ok": True, "ready": False, "setup_required": True, "setup_mode": True, "version": version}

    @app.get("/api/v1/setup/status")
    async def setup_status() -> Dict[str, Any]:
        # `local_node` is re-probed per request (everything else in `probes`
        # is a host capability that cannot change while this process lives):
        # an operator who starts the node and clicks reload must see the
        # wizard agree, not a stale snapshot from process start.
        live = dict(probes)
        live["local_node"] = setup_mode.probe_local_node()
        return setup_mode.status_payload(
            state,
            version=version,
            listen_host=host,
            listen_port=port,
            lan_address=lan_address,
            probes=live,
        )

    @app.post("/api/v1/setup/apply")
    async def setup_apply(request: Request) -> Any:
        if state.completed:
            return JSONResponse(
                {"ok": False, "error": "setup_already_completed",
                 "detail": "this deployment is already initialized; the wizard is permanently locked. "
                           "Delete %s to run it again." % setup_mode.STATE_FILENAME},
                status_code=403,
            )
        payload = await _read_json_body(request)
        if isinstance(payload, JSONResponse):
            return payload
        loopback = _peer_may_skip_token(request)
        if not loopback and state.token is not None:
            presented = request.headers.get("x-setup-token") or ""
            if not presented and isinstance(payload, Mapping):
                body_token = payload.get("setup_token")
                presented = body_token if isinstance(body_token, str) else ""
            if not state.token_matches(presented):
                return JSONResponse(
                    {"ok": False, "error": "invalid_setup_token",
                     "detail": "the one-time setup code printed in the server console is required here; "
                               "it is also stored 0600 in %s" % setup_mode.STATE_FILENAME},
                    status_code=401,
                )
        if not isinstance(payload, Mapping):
            return JSONResponse(
                {"ok": False, "error": "invalid_body", "detail": "the request body must be a JSON object"},
                status_code=400,
            )
        if not example_path.is_file():
            return JSONResponse(
                {"ok": False, "error": "template_missing",
                 "detail": ".env.example is missing next to the checkout root; reinstall the suite"},
                status_code=500,
            )
        from app.config import parse_dotenv

        existing = parse_dotenv(env_target) if env_target.is_file() else {}
        try:
            plan = setup_mode.build_overrides(
                payload, existing=existing, lan_address=lan_address, gateway_port=port
            )
            text = setup_mode.compose_env_text(example_path, plan["overrides"], existing)
            setup_mode.probe_env_text(text, env_target.parent)
            backup = setup_mode.write_env(env_target, text)
            state.mark_completed()
        except setup_mode.SetupError as exc:
            return JSONResponse(
                {"ok": False, "error": exc.code, "detail": exc.detail}, status_code=exc.status
            )
        asyncio.get_running_loop().call_later(0.8, on_complete)
        return JSONResponse(
            {
                "ok": True,
                "mode": plan["mode"],
                "public_base_url": plan["public_base_url"],
                "privacy_no_ip_log": bool(plan.get("privacy_no_ip_log", True)),
                "console_url": plan["public_base_url"].rstrip("/") + "/",
                "admin_token": plan["admin_token"],
                "admin_token_generated": plan["generated_admin_token"],
                "env_file": env_target.name,
                "backup": backup.name if backup else None,
                "restart_in_seconds": 1,
                "message": "configuration written; the gateway is restarting into normal mode",
            }
        )

    @app.api_route(
        "/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
        include_in_schema=False,
    )
    async def setup_gate(path: str) -> Any:
        return JSONResponse(
            {
                "ok": False,
                "error": "setup_required",
                "detail": "this deployment is not configured yet; finish the browser wizard first",
                "setup_url": "/setup",
            },
            status_code=503,
        )

    return app
