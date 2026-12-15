<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->
# MCP developer guide — the self-hosted store node

Status: Phase 2 delivery (2026-12-12). Endpoint: `POST /api/v1/store/mcp`.

## Protocol

One JSON-RPC 2.0 request per HTTP POST, one response object per call (no
batching, no notifications). The body is capped at 1 MiB like every JSON route.
Methods: `initialize`, `ping`, `tools/list`, `tools/call`. An unknown method is
a JSON-RPC error `-32601`; malformed params are `-32602`; a non-object body is
`-32600`.

The endpoint is token-free on purpose: it exposes exactly the anonymous buyer
surface (quote → order → read → collect), with the same `pairwise_uid` checks
as the REST routes. It does not expose admin actions, and it never returns
another buyer's order.

Two error layers — do not confuse them:

- **Protocol errors** (`error` object): the *request* was wrong (bad JSON-RPC
  envelope, unknown method, malformed params).
- **Tool errors** (`result.isError: true`): the request was well-formed but the
  *store* refused — the `content[0].text` is a JSON object
  `{"error": "<code>", "detail": "…"}` with the same codes as the REST surface
  (`invalid_signature`, `quote_expired`, `insufficient_stock`,
  `already_delivered`, …). A client should branch on `isError`, not on HTTP
  status: tool refusals still answer HTTP 200.

Every `tools/call` writes one `store_mcp_audit` row: `tool`, `pairwise_uid`,
`ok` (0/1), `error_code`, `created_at_ms`. Nothing else — no arguments, no
SKUs, no prices, no payloads.

## Tools

### `store.catalog.list`
Arguments: none. Returns the public catalogue:
`{"store": {store_id, key_id, name, description, currency, payment_methods,
status}, "products": [{sku, name, price_minor, currency, kind, available,
status, …}]}`.

### `store.quote.create`
Arguments: `sku` (required), `pairwise_uid` (required, 8–128 of
`[A-Za-z0-9_-]`), `quantity` (1–100, default 1), `payment_method`
(optional; must be one this store offers). Returns exactly the REST quote
reply: `quote_id`, `payload_b64`, `signature_b64`, `public_key`,
`approval_token`, `expires_at_ms`, `store{store_id,name,public_base_url}`.

### `store.order.create`
Arguments: `payload_b64`, `signature_b64`, `approval_token` — the three
artifacts from the quote reply, echoed back unchanged. Returns
`{"created": true|false, "order": {…}}`; `created: false` means this quote was
already consumed and the same order is being returned.

### `store.order.get`
Arguments: `order_id`, `pairwise_uid`. Returns the buyer view of the order
(status, totals, delivery hash/state, address booleans — never seals).

### `store.order.delivery`
Arguments: `order_id`, `pairwise_uid`. Before fulfilment:
`isError` / `delivery_not_ready`. After: `{delivery, delivery_sha256,
order_id}` exactly once; a second call is `isError` / `already_delivered`.

## Worked session

```bash
BASE=https://store.example.com   # this node's own origin

# 1. Discover tools
curl -s "$BASE/api/v1/store/mcp" -H 'content-type: application/json' -d '{
  "jsonrpc": "2.0", "id": 1, "method": "tools/list"
}'

# 2. Quote — the store signs its offer
curl -s "$BASE/api/v1/store/mcp" -H 'content-type: application/json' -d '{
  "jsonrpc": "2.0", "id": 2, "method": "tools/call",
  "params": {"name": "store.quote.create",
             "arguments": {"sku": "copy-1", "quantity": 1,
                           "pairwise_uid": "agent-alpha-0001"}}
}'
# result.content[0].text = {"quote_id": "qte_…", "payload_b64": "…",
#   "signature_b64": "…", "public_key": "…", "approval_token": "pxst1.…", …}
# Optional: re-verify signature_b64 over payload_b64 with public_key (Ed25519,
# RFC 8032) before trusting the offer; canonical JSON, no re-serialization.

# 3. Order — echo the three artifacts back
curl -s "$BASE/api/v1/store/mcp" -H 'content-type: application/json' -d '{
  "jsonrpc": "2.0", "id": 3, "method": "tools/call",
  "params": {"name": "store.order.create", "arguments": {
    "payload_b64": "<from step 2>", "signature_b64": "<from step 2>",
    "approval_token": "<from step 2>"}}
}'
# result.content[0].text = {"created": true, "order": {"order_id": "ord_…",
#   "status": "authorized", …}}

# 4. Pay (operator side; not an MCP tool) — the merchant records settlement
#    POST /api/v1/store/admin/orders/<order_id>/pay {"payment_ref": "sandbox:1"}

# 5. Read
curl -s "$BASE/api/v1/store/mcp" -H 'content-type: application/json' -d '{
  "jsonrpc": "2.0", "id": 5, "method": "tools/call",
  "params": {"name": "store.order.get", "arguments": {
    "order_id": "<ord_id>", "pairwise_uid": "agent-alpha-0001"}}
}'

# 6. Collect the delivery (after fulfilment), once
curl -s "$BASE/api/v1/store/mcp" -H 'content-type: application/json' -d '{
  "jsonrpc": "2.0", "id": 6, "method": "tools/call",
  "params": {"name": "store.order.delivery", "arguments": {
    "order_id": "<ord_id>", "pairwise_uid": "agent-alpha-0001"}}
}'
# {"delivery": {…}, "delivery_sha256": "…", "order_id": "ord_…"}
# Verify: sha256(canonical_json(delivery)) == delivery_sha256
```

## Notes for agent authors

- Choose a fresh `pairwise_uid` per end buyer (or per relationship); the node
  correlates only within that string and never links it to anything else.
- Quotes expire (`POPOPX_STORE_QUOTE_TTL_SECONDS`, default 900 s); re-quote
  instead of retrying an expired payload — the retry is `quote_expired` by
  design and the quote row is persisted as `expired`.
- A quote is single-use. Persist the reply you intend to submit; the server
  compares payload bytes, so re-serializing JSON with different whitespace or
  key order will fail `quote_payload_mismatch`.
- Inventory is reserved at order creation, not at payment; cancel (`authorized`
  orders only) to release it.
- Tool errors are deterministic and stable-coded; treat `insufficient_stock`
  and `quota_exhausted` as retry-later, the rest as caller bugs.

## Audit and privacy

`store_mcp_audit(tool, pairwise_uid, ok, error_code, created_at_ms)`. The full
zero-plaintext property is asserted in `commerce.mcp`'s self-test and again in
`gateway/tests/test_federated_store.py`, which scans every audit row for the
SKU string used in the session and requires it to be absent.
