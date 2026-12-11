# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""A JSON-RPC 2.0 MCP endpoint over the same storefront engine.

The tools are thin aliases of the REST surface — ``store.quote.create``
calls the same quote builder, so an agent gets the same signatures, the same
inventory lock, and the same refusals. The audit row records the tool name,
the caller's opaque uid and an outcome, never an argument and never a
delivery payload.
"""

import json
from typing import Any, Dict, List, Optional

from app.database import now_ms
from commerce.errors import StoreError

__all__ = ["TOOLS", "handle", "self_test"]

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "store.catalog.list",
        "description": "List this store's public catalogue with live availability.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "store.quote.create",
        "description": "Create a signed quote for a sku. Returns the signed snapshot, "
                       "the store public key and a one-shot approval token.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sku": {"type": "string"},
                "quantity": {"type": "integer", "minimum": 1, "maximum": 100},
                "pairwise_uid": {"type": "string", "minLength": 8, "maxLength": 128},
                "payment_method": {"type": "string"},
            },
            "required": ["sku", "pairwise_uid"],
            "additionalProperties": False,
        },
    },
    {
        "name": "store.order.create",
        "description": "Submit an order by echoing a signed quote back, with its approval token.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload_b64": {"type": "string"},
                "signature_b64": {"type": "string"},
                "approval_token": {"type": "string"},
            },
            "required": ["payload_b64", "signature_b64", "approval_token"],
            "additionalProperties": False,
        },
    },
    {
        "name": "store.order.get",
        "description": "Read an order by id, scoped to the caller's pairwise_uid.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "pairwise_uid": {"type": "string"},
            },
            "required": ["order_id", "pairwise_uid"],
            "additionalProperties": False,
        },
    },
    {
        "name": "store.order.delivery",
        "description": "Collect a fulfilled order's delivery exactly once.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "pairwise_uid": {"type": "string"},
            },
            "required": ["order_id", "pairwise_uid"],
            "additionalProperties": False,
        },
    },
]


def handle(payload: Any, *, storefront: Any, trading: Any, db: Any,
           clock=now_ms) -> Dict[str, Any]:
    """One JSON-RPC 2.0 request in, one response object out."""
    if not isinstance(payload, dict):
        return _error(None, -32600, "the request must be a JSON object")
    request_id = payload.get("id")
    if payload.get("jsonrpc") != "2.0" or not isinstance(payload.get("method"), str):
        return _error(request_id, -32600, "jsonrpc 2.0 and a method name are required")
    method = payload["method"]
    if method == "initialize":
        return _result(request_id, {
            "protocolVersion": "popopx-store-mcp-1",
            "serverInfo": {"name": "popopx-self-hosted-store", "version": "1.0.0"},
            "capabilities": {"tools": {}},
        })
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": TOOLS})
    if method != "tools/call":
        return _error(request_id, -32601, "method not found: %s" % method)
    params = payload.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        return _error(request_id, -32602, "params.name is required")
    tool = params["name"]
    arguments = params.get("arguments") or {}
    if not isinstance(arguments, dict):
        return _error(request_id, -32602, "params.arguments must be an object")
    pairwise = str(arguments.get("pairwise_uid") or "")[:128]
    try:
        result = _dispatch(tool, arguments, storefront=storefront, trading=trading)
    except StoreError as exc:
        _audit(db, clock, tool, pairwise, ok=False, code=exc.code)
        return _result(request_id, {
            "isError": True,
            "content": [{"type": "text", "text": json.dumps(
                {"error": exc.code, "detail": exc.detail},
                ensure_ascii=False, separators=(",", ":"))}],
        })
    except Exception as exc:  # noqa: BLE001 — an MCP caller gets a classified error
        _audit(db, clock, tool, pairwise, ok=False, code="internal_error")
        return _result(request_id, {
            "isError": True,
            "content": [{"type": "text", "text": json.dumps(
                {"error": "internal_error", "detail": type(exc).__name__},
                ensure_ascii=False, separators=(",", ":"))}],
        })
    _audit(db, clock, tool, pairwise, ok=True, code="")
    return _result(request_id, {
        "isError": False,
        "content": [{"type": "text", "text": json.dumps(
            result, ensure_ascii=False, separators=(",", ":"))}],
    })


def _dispatch(tool: str, arguments: Dict[str, Any], *, storefront: Any,
              trading: Any) -> Any:
    if tool == "store.catalog.list":
        return storefront.catalog()
    if tool == "store.quote.create":
        return trading.create_quote(arguments)
    if tool == "store.order.create":
        return trading.submit_order(arguments)
    if tool == "store.order.get":
        return trading.order_public(str(arguments.get("order_id") or ""),
                                    str(arguments.get("pairwise_uid") or ""))
    if tool == "store.order.delivery":
        return trading.pull_delivery(str(arguments.get("order_id") or ""),
                                     str(arguments.get("pairwise_uid") or ""))
    raise StoreError(404, "tool_unknown", "no such tool: %s" % tool)


def _audit(db: Any, clock, tool: str, pairwise: str, *, ok: bool, code: str) -> None:
    if db is None:
        return
    db.execute(
        "INSERT INTO store_mcp_audit (tool, pairwise_uid, ok, error_code, created_at_ms)"
        " VALUES (?, ?, ?, ?, ?)",
        (str(tool)[:64], pairwise, 1 if ok else 0, str(code)[:64], clock()),
    )


def _result(request_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def self_test() -> List[str]:
    """Protocol shape, dispatch, error mapping and the zero-plaintext audit."""
    import tempfile
    from pathlib import Path

    from app.database import Database

    checks: List[str] = []

    def check(name: str, condition: bool) -> None:
        if not condition:
            raise AssertionError("mcp self_test failed: %s" % name)
        checks.append(name)

    class _Front:
        def catalog(self) -> Dict[str, Any]:
            return {"store": {"name": "MCP Store"}, "products": []}

    class _Trading:
        def create_quote(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            if arguments.get("quantity", 1) < 1:
                raise StoreError(400, "invalid_quantity", "quantity must be positive")
            return {"quote_id": "qte_test", "approval_token": "pxst1.x.y"}

        def submit_order(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return {"created": True, "order": {"order_id": "ord_test"}}

        def order_public(self, order_id: str, pairwise_uid: str) -> Dict[str, Any]:
            if order_id != "ord_test":
                raise StoreError(404, "order_not_found", "no order")
            return {"order_id": order_id, "pairwise_uid": pairwise_uid}

        def pull_delivery(self, order_id: str, pairwise_uid: str) -> Dict[str, Any]:
            raise StoreError(409, "delivery_not_ready", "not ready")

    with tempfile.TemporaryDirectory(prefix="popopx-mcp-") as tmp:
        db = Database(Path(tmp) / "mcp.db")
        try:
            front, trading = _Front(), _Trading()
            ready = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                           storefront=front, trading=trading, db=db)
            check("initialize_names_the_store_server",
                  ready["result"]["serverInfo"]["name"] == "popopx-self-hosted-store")
            listing = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                             storefront=front, trading=trading, db=db)
            names = [tool["name"] for tool in listing["result"]["tools"]]
            check("the_tools_list_covers_the_store_surface",
                  names == ["store.catalog.list", "store.quote.create", "store.order.create",
                            "store.order.get", "store.order.delivery"])
            check("every_tool_declares_an_object_schema",
                  all(tool["inputSchema"]["type"] == "object" for tool in listing["result"]["tools"]))

            called = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                             "params": {"name": "store.catalog.list", "arguments": {}}},
                            storefront=front, trading=trading, db=db)
            check("a_tool_call_answers_content",
                  called["result"]["isError"] is False
                  and json.loads(called["result"]["content"][0]["text"])["store"]["name"] == "MCP Store")
            failed = handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                             "params": {"name": "store.quote.create",
                                        "arguments": {"sku": "x", "pairwise_uid": "pw_agent_1",
                                                      "quantity": 0}}},
                            storefront=front, trading=trading, db=db)
            check("a_store_refusal_becomes_a_tool_error",
                  failed["result"]["isError"] is True
                  and "invalid_quantity" in failed["result"]["content"][0]["text"])
            missing = handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                              "params": {"name": "store.nope", "arguments": {}}},
                             storefront=front, trading=trading, db=db)
            check("an_unknown_tool_is_a_tool_error",
                  missing["result"]["isError"] is True
                  and "tool_unknown" in missing["result"]["content"][0]["text"])
            check("an_unknown_method_is_a_protocol_error",
                  handle({"jsonrpc": "2.0", "id": 6, "method": "resources/list"},
                         storefront=front, trading=trading, db=db)["error"]["code"] == -32601)
            check("a_non_object_request_is_rejected",
                  handle([1, 2], storefront=front, trading=trading, db=db)["error"]["code"] == -32600)

            audit_rows = db.query("SELECT * FROM store_mcp_audit ORDER BY audit_id")
            check("every_dispatched_call_is_audited", len(audit_rows) == 3)
            check("the_audit_names_the_caller_but_keeps_no_arguments",
                  audit_rows[1]["pairwise_uid"] == "pw_agent_1"
                  and "sku" not in dict(audit_rows[1])
                  and "x" not in json.dumps([dict(row) for row in audit_rows]))
            check("the_failed_tool_recorded_its_outcome",
                  int(audit_rows[1]["ok"]) == 0 and audit_rows[1]["error_code"] == "invalid_quantity")
            check("a_bad_protocol_method_writes_no_tool_audit_row",
                  db.scalar("SELECT COUNT(*) FROM store_mcp_audit") == 3)
        finally:
            db.close()
    return checks
