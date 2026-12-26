#!/usr/bin/env bash
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
# Shared by install.sh and scripts/quickstart.sh: provision loopback-only payment
# engine credentials (0600, never printed) and supervise the bundled engine.
#
# Safe for /bin/bash 3.2 (macOS): no arrays, no ${var,,}, ${2:-} for optional args.

PAY_ENGINE_PID="${PAY_ENGINE_PID:-}"

payment_engine_port_listening() { # $1 = port
  (echo >/dev/tcp/127.0.0.1/"$1") 2>/dev/null
}

provision_local_payment_engine_env() {
  # $1 = venv python, $2 = conf path, $3 = default port, $4 = comma-separated avoid ports, $5 = optional gateway .env
  local venv_py="$1" conf="$2" default_port="$3" avoid_ports="$4" env_file="${5:-}"
  mkdir -p "$(dirname "$conf")"
  chmod 700 "$(dirname "$conf")"
  PAY_ENGINE_CONF="$conf" PAY_ENGINE_DEFAULT_PORT="$default_port" \
  PAY_ENGINE_AVOID_PORTS="$avoid_ports" GATEWAY_ENV_FILE="$env_file" \
  "$venv_py" - <<'PYEOF'
import os, re, secrets, shlex, socket

conf = os.environ["PAY_ENGINE_CONF"]
default_port = os.environ["PAY_ENGINE_DEFAULT_PORT"]
avoid_ports = {p for p in os.environ.get("PAY_ENGINE_AVOID_PORTS", "").split(",") if p}
env_file = os.environ.get("GATEWAY_ENV_FILE", "")

SECRET_KEYS = (
    "POPOPX_CRYPTO_GATEWAY_API_KEY",
    "POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET",
    "POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET",
)
KEYS = (
    "POPOPX_CRYPTO_ENGINE_PORT",
    "POPOPX_CRYPTO_GATEWAY_URL",
    "POPOPX_CRYPTO_GATEWAY_API_KEY",
    "POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET",
    "POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET",
    "POPOPX_CRYPTO_GATEWAY_ADMIN_USER",
    "POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS",
)


def _unquote_sh(raw):
    raw = raw.strip()
    if not raw:
        return ""
    try:
        parts = shlex.split("VALUE=" + raw, posix=True)
        if parts and parts[0].startswith("VALUE="):
            return parts[0][6:]
    except ValueError:
        pass
    return raw.strip("\"'")


def parse_conf(path):
    if not os.path.isfile(path):
        return {}
    out = {}
    for line in open(path, encoding="utf-8"):
        if line.strip().startswith("#") or "=" not in line:
            continue
        key, raw = line.split("=", 1)
        key = key.strip()
        if key in KEYS:
            out[key] = _unquote_sh(raw)
    return out


def parse_env(path):
    if not path or not os.path.isfile(path):
        return {}
    out = {}
    for line in open(path, encoding="utf-8"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, raw = stripped.split("=", 1)
        key = key.strip()
        if key not in KEYS:
            continue
        value = raw.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key] = value
    return out


def port_free(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


conf_vals = parse_conf(conf)
file_vals = parse_env(env_file)
had_credentials = any(conf_vals.get(k) for k in SECRET_KEYS)
file_complete = all(file_vals.get(k) for k in SECRET_KEYS)
if file_complete:
    had_credentials = True

values = dict(conf_vals)
if file_complete or (not conf_vals and any(file_vals.get(k) for k in SECRET_KEYS)):
    # The gateway's .env file is operator-editable and authoritative once it holds
    # a complete credential set; otherwise the generated conf is the source.
    for key in KEYS:
        if file_vals.get(key):
            values[key] = file_vals[key]

port = values.get("POPOPX_CRYPTO_ENGINE_PORT", "").strip() or default_port
if not re.match(r"^[0-9]+$", port) or not (1 <= int(port) <= 65535):
    port = default_port
if str(port) in avoid_ports:
    if had_credentials:
        raise SystemExit("[popopx] payment engine port %s collides with the gateway or node port; set POPOPX_CRYPTO_ENGINE_PORT to a free port" % port)
    port = ""
if not port:
    chosen = ""
    for candidate in range(int(default_port), int(default_port) + 200):
        if candidate > 65535:
            break
        if str(candidate) in avoid_ports:
            continue
        if port_free(candidate):
            chosen = str(candidate)
            break
    if not chosen:
        raise SystemExit("[popopx] no free loopback port found for the local payment engine; set POPOPX_CRYPTO_ENGINE_PORT")
    port = chosen
elif not had_credentials and not port_free(port):
    chosen = ""
    for candidate in range(int(port) + 1, min(int(port) + 200, 65536)):
        if str(candidate) in avoid_ports:
            continue
        if port_free(candidate):
            chosen = str(candidate)
            break
    if not chosen:
        raise SystemExit("[popopx] no free loopback port found for the local payment engine; set POPOPX_CRYPTO_ENGINE_PORT")
    port = chosen

values["POPOPX_CRYPTO_ENGINE_PORT"] = port
generated = 0
if not values.get("POPOPX_CRYPTO_GATEWAY_API_KEY"):
    values["POPOPX_CRYPTO_GATEWAY_API_KEY"] = secrets.token_hex(32)
    generated += 1
if not values.get("POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET"):
    values["POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET"] = secrets.token_hex(32)
    generated += 1
if not values.get("POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET"):
    values["POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET"] = secrets.token_hex(24)
    generated += 1
if not values.get("POPOPX_CRYPTO_GATEWAY_ADMIN_USER"):
    values["POPOPX_CRYPTO_GATEWAY_ADMIN_USER"] = "admin"
if not values.get("POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS"):
    values["POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS"] = "USDT-TRC20,USDT-POLYGON,BTC,LTC"
if file_complete and file_vals.get("POPOPX_CRYPTO_GATEWAY_URL"):
    values["POPOPX_CRYPTO_GATEWAY_URL"] = file_vals["POPOPX_CRYPTO_GATEWAY_URL"]
else:
    values["POPOPX_CRYPTO_GATEWAY_URL"] = "http://127.0.0.1:%s" % port

lines = [
    "# POPOPX local payment engine credentials - generated by the one-click installer.",
    "# Loopback only; sourced by the installer then exported to the gateway and engine (0600).",
]
for key in KEYS:
    lines.append("%s=%s" % (key, shlex.quote(values[key])))
new_text = "\n".join(lines) + "\n"
old_text = open(conf, encoding="utf-8").read() if os.path.isfile(conf) else ""
if old_text != new_text:
    handle = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as fh:
        fh.write(new_text)
os.chmod(conf, 0o600)
print("[popopx] payment engine configuration ready on 127.0.0.1:%s (%d credential(s) generated, values stored 0600 and not displayed)"
      % (port, generated))
PYEOF
}

start_local_payment_engine() {
  # $1 = venv python, $2 = source root, $3 = conf path, $4 = state path, $5 = engine log path
  local venv_py="$1" root="$2" conf="$3" state="$4" logfile="$5"
  [ -f "$conf" ] || { printf '[warn] %s\n' "payment engine: missing $conf; skipping local engine"; return 0; }
  set -a
  # shellcheck disable=SC1090
  . "$conf"
  set +a
  local port="${POPOPX_CRYPTO_ENGINE_PORT:-}"
  [ -n "$port" ] || { printf '[warn] %s\n' "payment engine: POPOPX_CRYPTO_ENGINE_PORT missing from $conf; skipping local engine"; return 0; }
  if payment_engine_port_listening "$port"; then
    printf '[popopx] %s\n' "payment engine: 127.0.0.1:$port already answers; reusing it"
    return 0
  fi
  local engine_py="$root/deploy/payment-engine/engine.py"
  if [ ! -f "$engine_py" ]; then
    printf '[warn] %s\n' "payment engine: bundled engine missing at $engine_py; skipping local engine"
    return 0
  fi
  mkdir -p "$(dirname "$state")" "$(dirname "$logfile")"
  chmod 700 "$(dirname "$state")"
  printf '[popopx] %s\n' "payment engine: starting loopback-only engine on 127.0.0.1:$port (state $state; credentials never printed)"
  (
    umask 077
    ENGINE_BIND=127.0.0.1 \
    ENGINE_PORT="$port" \
    ENGINE_STATE_PATH="$state" \
    ENGINE_PAYOUT_USER="${POPOPX_CRYPTO_GATEWAY_ADMIN_USER:-admin}" \
    ENGINE_API_KEY="$POPOPX_CRYPTO_GATEWAY_API_KEY" \
    ENGINE_WEBHOOK_SECRET="$POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET" \
    ENGINE_PAYOUT_SECRET="$POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET" \
    exec "$venv_py" "$engine_py" >>"$logfile" 2>&1 </dev/null
  ) &
  PAY_ENGINE_PID=$!
  local i=0
  while [ "$i" -lt 120 ] && ! payment_engine_port_listening "$port"; do
    i=$((i + 1))
    kill -0 "$PAY_ENGINE_PID" 2>/dev/null || break
    sleep 0.25
  done
  if payment_engine_port_listening "$port"; then
    printf '[popopx] %s\n' "payment engine: up on http://127.0.0.1:$port/healthz (loopback only; secure collection ready)"
  else
    printf '[warn] %s\n' "payment engine: did not answer on 127.0.0.1:$port within 30s; inspect $logfile"
  fi
}

stop_local_payment_engine() {
  if [ -n "${PAY_ENGINE_PID:-}" ]; then
    kill "$PAY_ENGINE_PID" 2>/dev/null || true
    wait "$PAY_ENGINE_PID" 2>/dev/null || true
    PAY_ENGINE_PID=""
  fi
}
