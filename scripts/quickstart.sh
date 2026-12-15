#!/usr/bin/env bash
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
# POPOPX Service Suite — 30-second zero-config launch.
#
# From a checkout:
#   ./scripts/quickstart.sh                  # http://127.0.0.1:8080/
#   ./scripts/quickstart.sh --port 18080     # a second instance on another port
#
# From anywhere, without a checkout (the script fetches the source tarball into
# ~/.popopx/quickstart-src and runs there). Production runs pin BOTH the script
# URL and the tarball to the same immutable commit/tag; README.md carries the
# current pin and its SHA-256:
#   PIN=<commit-or-tag>
#   curl -fsSL "https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/$PIN/scripts/quickstart.sh" -o /tmp/popopx-quickstart.sh
#   POPOPX_QUICKSTART_TARBALL="https://github.com/popopx-chat/popopx-service-suite/archive/$PIN.tar.gz" bash /tmp/popopx-quickstart.sh
#
# What it does, in order: pick a Python (3.11 preferred), create/reuse a venv,
# install gateway/requirements.txt, then exec `python -m app.main` with
# POPOPX_DATA_DIR pointing at ~/.popopx. No .env is written. The gateway's
# zero-config bootstrap mints the admin token, the vault key, the merchant
# signing seed and the v13 SQLite database on first boot (0600/0700, under the
# data dir) and prints the admin token exactly once in this terminal.
#
# Safe for /bin/bash 3.2 (macOS): no arrays, no ${var,,}, ${2:-} for every
# optional positional.

set -eu
set -o pipefail

REPO_TARBALL="${POPOPX_QUICKSTART_TARBALL:-https://github.com/popopx-chat/popopx-service-suite/archive/refs/heads/main.tar.gz}"
PORT="${POPOPX_GATEWAY_PORT:-8080}"
HOST="${POPOPX_GATEWAY_HOST:-127.0.0.1}"
DATA_DIR="${POPOPX_DATA_DIR:-$HOME/.popopx}"
PY="${POPOPX_PYTHON:-}"
SRC_DIR="${POPOPX_QUICKSTART_SRC:-$HOME/.popopx/quickstart-src}"

log()  { printf '\033[1;36m[popopx]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[fatal]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  # Print this file's leading comment block so the help never drifts from it.
  trap - ERR 2>/dev/null || true
  set +e
  awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"
  cat <<'USAGE'

Options:
  --port N              Gateway port (default 8080, or POPOPX_GATEWAY_PORT).
  --host IP             Bind address (default 127.0.0.1). Use 0.0.0.0 to let
                        an iPhone on the LAN reach the gateway.
  --data-dir PATH       Where secrets and the database live (default ~/.popopx).
  -h, --help            This text.

Environment:
  POPOPX_PYTHON         Interpreter to build the venv with (3.11 preferred).
  POPOPX_VENV           Venv path (default <checkout>/.venv).
  POPOPX_QUICKSTART_SRC Download cache when run outside a checkout.
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:-}"; [ -n "$PORT" ] || die "--port needs a value"; shift 2 ;;
    --host) HOST="${2:-}"; [ -n "$HOST" ] || die "--host needs a value"; shift 2 ;;
    --data-dir) DATA_DIR="${2:-}"; [ -n "$DATA_DIR" ] || die "--data-dir needs a value"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

# ── locate the source tree ──────────────────────────────────────────────────
ROOT=""
case "$0" in
  *quickstart.sh)
    candidate="$(cd "$(dirname "$0")/.." && pwd)"
    if [ -f "$candidate/gateway/app/main.py" ]; then ROOT="$candidate"; fi
    ;;
esac
if [ -z "$ROOT" ]; then
  command -v curl >/dev/null 2>&1 || die "curl is required to fetch the checkout"
  command -v tar >/dev/null 2>&1 || die "tar is required to unpack the checkout"
  log "no checkout here; fetching $REPO_TARBALL"
  mkdir -p "$SRC_DIR"
  curl -fsSL "$REPO_TARBALL" | tar -xz -C "$SRC_DIR" --strip-components=1
  ROOT="$SRC_DIR"
  [ -f "$ROOT/gateway/app/main.py" ] || die "the downloaded tree has no gateway/app/main.py"
fi
log "source: $ROOT"

# ── pick an interpreter (3.11 preferred, never older than 3.9) ─────────────
version_of() {
  "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true
}
if [ -z "$PY" ]; then
  for candidate in python3.11 python3.12 python3.13 python3; do
    if command -v "$candidate" >/dev/null 2>&1; then PY="$candidate"; break; fi
  done
fi
[ -n "$PY" ] || die "no python3 found; install Python 3.11"
PY_VERSION="$(version_of "$PY")"
[ -n "$PY_VERSION" ] || die "$PY does not report a Python version"
case "$PY_VERSION" in
  3.9|3.10|3.11|3.12|3.13) ;;
  *) die "Python $PY_VERSION is not supported (need 3.9-3.13, 3.11 preferred)" ;;
esac
if [ "$PY_VERSION" != "3.11" ]; then
  warn "Python $PY_VERSION works but 3.11 is the supported production runtime"
fi
log "python: $PY ($PY_VERSION)"

# ── venv + dependencies (first run only installs) ──────────────────────────
VENV="${POPOPX_VENV:-$ROOT/.venv}"
if [ ! -x "$VENV/bin/python" ]; then
  log "creating venv at $VENV"
  "$PY" -m venv "$VENV"
fi
log "installing gateway dependencies (no-op when already satisfied)"
"$VENV/bin/python" -m pip install --quiet --disable-pip-version-check \
  -r "$ROOT/gateway/requirements.txt"

# ── zero-config data dir, then hand over to the gateway ────────────────────
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"
export POPOPX_DATA_DIR="$DATA_DIR"

if [ "$HOST" = "0.0.0.0" ]; then SHOWN_HOST="127.0.0.1"; else SHOWN_HOST="$HOST"; fi
log "console:    http://$SHOWN_HOST:$PORT/"
log "first run:  http://$SHOWN_HOST:$PORT/#business  (3-step free onboarding)"
log "data dir:   $DATA_DIR (secrets are 0600 files; admin token prints once)"
log "stop:       Ctrl-C"
log ""

cd "$ROOT/gateway"
exec "$VENV/bin/python" -m app.main --host "$HOST" --port "$PORT"
