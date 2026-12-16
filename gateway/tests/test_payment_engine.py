# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
"""End-to-end check of the bundled loopback payment engine (stdlib subprocess).

Starts `deploy/payment-engine/engine.py` on 127.0.0.1 with a temporary state
file, drives quote/invoice/settlement/payout over real HTTP, and verifies the
HMAC-signed webhook callback byte-for-byte against the suite contract.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE_PATH = Path(__file__).resolve().parents[2] / "deploy" / "payment-engine" / "engine.py"
API_KEY = "engine-api-key-0001"
WEBHOOK_SECRET = "engine-webhook-secret-0001"
PAYOUT_SECRET = "engine-payout-secret-0001"
DESTINATION = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _request(port: int, method: str, path: str, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    payload = None
    hdrs = dict(headers or {})
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, raw


def _json(raw: bytes):
    return json.loads(raw.decode("utf-8"))


def test_bundled_payment_engine_loopback_contract(tmp_path):
    captured = []

    class CallbackHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            captured.append({"headers": dict(self.headers), "raw": raw})
            self.send_response(202)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format, *args):  # noqa: A002
            return

    callback_server = ThreadingHTTPServer(("127.0.0.1", 0), CallbackHandler)
    callback_port = callback_server.server_address[1]
    callback_thread = threading.Thread(target=callback_server.serve_forever, daemon=True)
    callback_thread.start()

    port = _free_port()
    state_path = tmp_path / "state.json"
    env = os.environ.copy()
    for key in list(env):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            env.pop(key, None)
    env.update({
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "ENGINE_BIND": "127.0.0.1",
        "ENGINE_PORT": str(port),
        "ENGINE_STATE_PATH": str(state_path),
        "ENGINE_API_KEY": API_KEY,
        "ENGINE_WEBHOOK_SECRET": WEBHOOK_SECRET,
        "ENGINE_PAYOUT_USER": "admin",
        "ENGINE_PAYOUT_SECRET": PAYOUT_SECRET,
    })
    process = subprocess.Popen(
        [sys.executable, str(ENGINE_PATH)], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    api_headers = {"X-Shkeeper-Api-Key": API_KEY}
    basic = "Basic " + base64.b64encode(
        ("admin:" + PAYOUT_SECRET).encode("utf-8")).decode("ascii")
    payout_headers = {"Authorization": basic}
    try:
        deadline = time.time() + 8
        healthy = False
        while time.time() < deadline:
            if process.poll() is not None:
                stderr = process.stderr.read().decode("utf-8", "replace")
                raise AssertionError("engine exited early: " + stderr)
            try:
                status, raw = _request(port, "GET", "/healthz")
                if status == 200 and _json(raw).get("status") == "ok":
                    healthy = True
                    break
            except OSError:
                pass
            time.sleep(0.1)
        assert healthy, "engine did not become healthy"

        assert _request(port, "GET", "/api/v1/USDT/balance")[0] == 401
        assert _request(port, "GET", "/api/v1/USDT/balance",
                       headers={"X-Shkeeper-Api-Key": "wrong-key"})[0] == 401
        status, raw = _request(port, "GET", "/api/v1/USDT/balance", headers=api_headers)
        assert status == 200
        bal = _json(raw)
        assert bal["server_status"] == "synced"
        assert Decimal(bal["amount_crypto"]) == 0

        status, raw = _request(port, "POST", "/api/v1/USDT/quote",
                               {"fiat": "USD", "amount": "5.00"}, api_headers)
        assert status == 200
        quote = _json(raw)
        assert Decimal(quote["amount_crypto"]) == Decimal("5")

        callback_url = "http://127.0.0.1:%d/callback" % callback_port
        invoice_body = {
            "external_id": "ord_engine:USDT-TRC20", "fiat": "USD",
            "amount": "5.00", "callback_url": callback_url,
        }
        status, raw = _request(port, "POST", "/api/v1/USDT/payment_request",
                               invoice_body, api_headers)
        assert status == 200
        invoice = _json(raw)
        assert invoice["wallet"].startswith("T") and len(invoice["wallet"]) == 34
        assert Decimal(invoice["amount"]) == Decimal("5")
        status, raw = _request(port, "POST", "/api/v1/USDT/payment_request",
                               invoice_body, api_headers)
        assert status == 200
        assert _json(raw)["wallet"] == invoice["wallet"]

        status, raw = _request(port, "POST", "/api/v1/USDT/payout", {
            "amount": "1", "destination": DESTINATION, "external_id": "premature",
        }, payout_headers)
        assert status == 409 and "insufficient" in _json(raw)["message"]

        settle_body = {
            "external_id": "ord_engine:USDT-TRC20", "amount": "5.00",
            "txid": "tx-engine-0001",
        }
        assert _request(port, "POST", "/api/v1/USDT/settle", settle_body)[0] == 401
        status, raw = _request(port, "POST", "/api/v1/USDT/settle",
                               settle_body, payout_headers)
        assert status == 200, raw
        settled = _json(raw)
        assert settled["callback_status"] == 202
        assert settled["txid"] == "tx-engine-0001"

        callback_deadline = time.time() + 5
        while not captured and time.time() < callback_deadline:
            time.sleep(0.05)
        assert len(captured) == 1
        event = captured[0]
        raw_body = event["raw"]
        headers = {k.lower(): v for k, v in event["headers"].items()}
        assert headers["x-shkeeper-api-key"] == API_KEY
        timestamp = headers["x-shkeeper-timestamp"]
        expected_sig = hmac.new(
            WEBHOOK_SECRET.encode("utf-8"),
            ("%s." % timestamp).encode("ascii") + raw_body, hashlib.sha256,
        ).hexdigest()
        assert headers["x-shkeeper-signature"] == expected_sig
        payload = _json(raw_body)
        assert payload["external_id"] == "ord_engine:USDT-TRC20"
        assert payload["crypto"] == "USDT" and payload["fiat"] == "USD"
        assert payload["paid"] is True and payload["status"] == "PAID"
        assert payload["transactions"][0]["txid"] == "tx-engine-0001"

        status, raw = _request(port, "GET", "/api/v1/USDT/balance", headers=api_headers)
        assert Decimal(_json(raw)["amount_crypto"]) == Decimal("5")
        status, raw = _request(port, "POST", "/api/v1/USDT/payout", {
            "amount": "5.00", "destination": DESTINATION,
            "external_id": "order:ord_engine:USDT-TRC20",
        }, payout_headers)
        assert status == 200, raw
        task = _json(raw)
        assert task["task_id"].startswith("task_")
        status, raw = _request(port, "GET", "/api/v1/USDT/balance", headers=api_headers)
        assert Decimal(_json(raw)["amount_crypto"]) == 0
        assert state_path.is_file()
        assert (state_path.stat().st_mode & 0o777) == 0o600
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        callback_server.shutdown()
        callback_server.server_close()

def test_local_installer_helper_provisions_and_supervises_loopback_engine(tmp_path):
    bash = shutil.which("bash")
    if not bash:
        return
    helper = ENGINE_PATH.parents[2] / "scripts" / "payment_engine_local.sh"
    assert helper.is_file()
    conf = tmp_path / "payment-engine" / "engine.env"
    state = tmp_path / "payment-engine" / "state.json"
    logfile = tmp_path / "payment-engine" / "engine.log"
    default_port = _free_port()
    script = """
set -eu
source "$1"
provision_local_payment_engine_env "$2" "$3" "$4" "$5" ""
start_local_payment_engine "$2" "$6" "$3" "$7" "$8"
"$2" - "$POPOPX_CRYPTO_ENGINE_PORT" <<'PY'
import http.client, json, sys
conn = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=5)
conn.request("GET", "/healthz")
resp = conn.getresponse()
body = json.loads(resp.read().decode("utf-8"))
assert resp.status == 200, body
assert body["status"] == "ok" and body["service"] == "payment-engine", body
conn.close()
PY
stop_local_payment_engine
"""
    args = [
        bash, "-c", script, "payment-engine-local-test",
        str(helper), sys.executable, str(conf), str(default_port), "1",
        str(ENGINE_PATH.parents[2]), str(state), str(logfile),
    ]
    first = subprocess.run(args, capture_output=True, text=True, timeout=40)
    assert first.returncode == 0, first.stderr
    assert conf.is_file() and state.is_file() and logfile.is_file()
    assert (conf.stat().st_mode & 0o777) == 0o600
    assert (conf.parent.stat().st_mode & 0o777) == 0o700
    values = {}
    for line in conf.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        key, raw = line.split("=", 1)
        parts = shlex.split("VALUE=" + raw, posix=True)
        values[key.strip()] = parts[0][6:]
    port = values["POPOPX_CRYPTO_ENGINE_PORT"]
    assert port.isdigit() and 1 <= int(port) <= 65535
    assert values["POPOPX_CRYPTO_GATEWAY_URL"] == "http://127.0.0.1:" + port
    assert len(values["POPOPX_CRYPTO_GATEWAY_API_KEY"]) == 64
    assert len(values["POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET"]) == 64
    assert len(values["POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET"]) == 48
    assert values["POPOPX_CRYPTO_GATEWAY_ADMIN_USER"] == "admin"
    assert values["POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS"] == "USDT-TRC20,USDT-POLYGON,BTC,LTC"
    combined = first.stdout + first.stderr
    for key in ("POPOPX_CRYPTO_GATEWAY_API_KEY", "POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET",
                "POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET"):
        assert values[key] not in combined
    assert "payment engine: up on http://127.0.0.1:%s/healthz" % port in first.stdout
    before = conf.read_bytes()
    second = subprocess.run(args, capture_output=True, text=True, timeout=40)
    assert second.returncode == 0, second.stderr
    assert conf.read_bytes() == before
    assert "0 credential(s) generated" in second.stdout
