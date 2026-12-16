#!/usr/bin/env bash
# Copyright (c) 2026 POPOPX (popopx.chat)
# SPDX-License-Identifier: AGPL-3.0-only
# POPOPX Service Suite — one command, then everything happens in the browser.
#
# From a checkout:
#   ./install.sh                     # wizard at http://127.0.0.1:8787/setup
#   ./install.sh --port 18088        # another port
#   ./install.sh --host 0.0.0.0      # let phones on the LAN reach the wizard
#
# From anywhere, without a checkout:
#   curl -fsSL https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/main/install.sh | bash
#
# What it does, in order: locate the source tree (fetching the tarball into
# ~/.popopx/install-src when piped), pick Python 3.10+ (3.11 preferred),
# create/reuse .venv, install gateway/requirements.txt, provision the chat
# node when POPOPX_INSTALL_CLI_NODE is true (the default: the official
# popopx-chat CLI binary, SHA-256 verified, kept in ./bin and supervised on
# 127.0.0.1:5225 with its state in ./data/cli-node), provision and start the
# bundled loopback-only payment engine on 127.0.0.1:5005 with freshly
# generated credentials exported to the gateway (the setup wizard writes them
# into .env and the gateway seals them into its database), then run
# `python -m app.main` in the foreground — Ctrl-C stops the node and engine too.
# No .env is written here. An unconfigured boot starts Setup Mode: the browser wizard
# at /setup writes the 0600 .env (and a backup of any previous one), and the
# same process hot-switches into the full gateway — no second command, no
# manual restart. The one-time setup code prints in this terminal and lives
# 0600 in .setup-state.json.
#
# The node is what turns `node_connected` true in /api/v1/diagnostics: order
# pushes, broadcasts and the keyword bot all ride its local WebSocket. On a
# systemd host (Ubuntu production), install_ubuntu22.sh expresses the same
# link as two units instead — `popopx-node.service`, and the gateway unit
# gaining Wants=/After= on it.
#
# Safe for /bin/bash 3.2 (macOS): no arrays, no ${var,,}, ${2:-} for every
# optional positional.

set -eu
set -o pipefail

REPO_TARBALL="${POPOPX_INSTALL_TARBALL:-https://github.com/popopx-chat/popopx-service-suite/archive/refs/heads/main.tar.gz}"
PORT="${POPOPX_GATEWAY_PORT:-8787}"
HOST="${POPOPX_GATEWAY_HOST:-127.0.0.1}"
DATA_DIR="${POPOPX_DATA_DIR:-$HOME/.popopx}"
PY="${POPOPX_PYTHON:-}"
SRC_DIR="${POPOPX_INSTALL_SRC:-$HOME/.popopx/install-src}"

log()  { printf '\033[1;36m[popopx]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[fatal]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  trap - ERR 2>/dev/null || true
  set +e
  awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"
  cat <<'USAGE'

Options:
  --port N              Wizard port (default 8787, or POPOPX_GATEWAY_PORT).
  --host IP             Bind address (default 127.0.0.1). Use 0.0.0.0 to let
                        a phone on the LAN reach the wizard.
  --data-dir PATH       Zero-config data dir (default ~/.popopx).
  -h, --help            This text.

Environment:
  POPOPX_PYTHON         Interpreter to build the venv with (3.10+, 3.11 preferred).
  POPOPX_VENV           Venv path (default <checkout>/.venv).
  POPOPX_INSTALL_SRC    Download cache when run outside a checkout.
  POPOPX_INSTALL_TARBALL  Source tarball URL (pin it for production).

Chat node (on by default; this is what makes pushes work out of the box):
  POPOPX_INSTALL_CLI_NODE        true|false (default true). Downloads the
                        official popopx-chat CLI from GitHub Releases, verifies
                        its SHA-256, installs ./bin/popopx-chat-cli and runs it
                        on 127.0.0.1:5225 with state under ./data/cli-node.
  POPOPX_CLI_NODE_PORT           Node WebSocket port (default 5225).
  POPOPX_CLI_NODE_BIN            Use this binary instead of downloading.
  POPOPX_NODE_VERSION            Release tag to pin (default latest).
  POPOPX_CLI_NODE_DISPLAY_NAME   First-run node identity; defaults to
                        POPOPX_SERVICE_NAME from .env when present.

Local payment engine (on by default, loopback only):
  POPOPX_CRYPTO_ENGINE_PORT      Loopback port for the bundled engine (default
                        5005). Credentials are generated once, stored 0600 under
                        <data-dir>/payment-engine and exported to the gateway.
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
  *install.sh)
    candidate="$(cd "$(dirname "$0")" && pwd)"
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

# Shared with scripts/quickstart.sh: generates/loads the loopback payment-engine
# credentials and supervises the bundled stdlib engine.
PAY_ENGINE_HELPER="$ROOT/scripts/payment_engine_local.sh"
[ -f "$PAY_ENGINE_HELPER" ] || die "the downloaded tree has no scripts/payment_engine_local.sh"
# shellcheck disable=SC1090
. "$PAY_ENGINE_HELPER"

# ── pick an interpreter (3.10+, 3.11 preferred) ────────────────────────────
version_of() {
  "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true
}
if [ -z "$PY" ]; then
  for candidate in python3.11 python3.12 python3.13 python3.10 python3; do
    if command -v "$candidate" >/dev/null 2>&1; then PY="$candidate"; break; fi
  done
fi
[ -n "$PY" ] || die "no python3 found; install Python 3.10 or newer (3.11 preferred)"
PY_VERSION="$(version_of "$PY")"
[ -n "$PY_VERSION" ] || die "$PY does not report a Python version"
case "$PY_VERSION" in
  3.10|3.11|3.12|3.13) ;;
  *) die "Python $PY_VERSION is not supported (need 3.10-3.13, 3.11 preferred)" ;;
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

# ── chat node: official binary, SHA-256 verified, supervised ───────────────
# The node is fetched from the open-source `popopx-chat` releases rather than
# vendored, so the bytes run here are the ones that project signed. The
# digest comes from the release metadata, and a mismatch deletes the download
# instead of installing it. Everything the node writes lives in
# ./data/cli-node (0700): it mints an identity on first run that has to
# survive reinstalls exactly like the gateway's own database does.

CLI_NODE="${POPOPX_INSTALL_CLI_NODE:-true}"
CLI_NODE_PORT="${POPOPX_CLI_NODE_PORT:-5225}"
CLI_NODE_BIN_OVERRIDE="${POPOPX_CLI_NODE_BIN:-}"
CLI_NODE_VERSION="${POPOPX_NODE_VERSION:-latest}"
CLI_NODE_NAME="${POPOPX_CLI_NODE_DISPLAY_NAME:-}"
CLI_NODE_STATE="$ROOT/data/cli-node"
NODE_REPO="popopx-chat/popopx-chat"
NODE_PID=""
PAY_ENGINE_PID=""

cleanup_local_processes() {
  local status=$?
  trap - EXIT
  if [ -n "${PAY_ENGINE_PID:-}" ]; then
    kill "$PAY_ENGINE_PID" 2>/dev/null || true
  fi
  if [ -n "${NODE_PID:-}" ]; then
    kill "$NODE_PID" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup_local_processes EXIT

# port_listening: 0 when something answers on 127.0.0.1:$1.
port_listening() {
  (echo >/dev/tcp/127.0.0.1/"$1") 2>/dev/null
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -hex "$1" | awk '{print $NF}'
  else
    die "no SHA-256 tool found (need sha256sum, shasum or openssl)"
  fi
}

ubuntu_is_24() {
  [ -r /etc/os-release ] || return 1
  year="$(awk -F= '/^VERSION_ID=/{gsub(/"/, "", $2); print $2; exit}' /etc/os-release)"
  case "$year" in
    24*) return 0 ;;
    *) return 1 ;;
  esac
}

# node_asset_name: the release asset for this OS and CPU. Linux assets are
# built per Ubuntu release; a non-Ubuntu glibc Linux gets the 22.04 build,
# which runs on anything newer.
node_asset_name() {
  os_name="$(uname -s)"
  arch_name="$(uname -m)"
  case "$os_name:$arch_name" in
    Darwin:arm64)  printf '%s' 'popopx-chat-macos-aarch64' ;;
    Darwin:x86_64) printf '%s' 'popopx-chat-macos-x86-64' ;;
    Linux:x86_64|Linux:amd64)
      if ubuntu_is_24; then printf '%s' 'popopx-chat-ubuntu-24_04-x86_64'
      else printf '%s' 'popopx-chat-ubuntu-22_04-x86_64'; fi ;;
    Linux:aarch64|Linux:arm64)
      if ubuntu_is_24; then printf '%s' 'popopx-chat-ubuntu-24_04-aarch64'
      else printf '%s' 'popopx-chat-ubuntu-22_04-aarch64'; fi ;;
    *) die "no official node binary for $os_name/$arch_name; set POPOPX_CLI_NODE_BIN to a self-built popopx-chat, or POPOPX_INSTALL_CLI_NODE=false" ;;
  esac
}

# node_release_meta: four lines on stdout — tag, download URL, SHA-256, size.
# The digest is the asset's .digest ("sha256:<hex>") when GitHub reports one,
# otherwise the "SHA2-256(<asset>)= <hex>" line the release notes carry.
# The program rides as `-c` rather than a heredoc program: `python - <<EOF`
# attached to a pipe reads the HERE-DOC as its program and the API response
# is never seen by json.load — the download then fails with an empty-stdin
# traceback that reads like a GitHub outage.
node_release_meta() {
  asset="$(node_asset_name)"
  if [ "$CLI_NODE_VERSION" = "latest" ]; then
    api_url="https://api.github.com/repos/$NODE_REPO/releases/latest"
  else
    api_url="https://api.github.com/repos/$NODE_REPO/releases/tags/$CLI_NODE_VERSION"
  fi
  release_json="$(curl -fsSL --retry 3 --max-time 60 "$api_url")" || return 1
  printf '%s' "$release_json" | "$VENV/bin/python" -c '
import json, re, sys
asset = sys.argv[1]
data = json.load(sys.stdin)
tag = data.get("tag_name", "")
for candidate in data.get("assets", []):
    if candidate.get("name") != asset:
        continue
    url = candidate.get("browser_download_url", "")
    digest = str(candidate.get("digest") or "")
    if ":" in digest:
        digest = digest.split(":", 1)[1]
    if not digest:
        match = re.search(
            r"SHA2-256\(" + re.escape(asset) + r"\)=\s*([0-9a-fA-F]{64})",
            str(data.get("body") or ""))
        digest = match.group(1) if match else ""
    if url and digest:
        print(tag)
        print(url)
        print(digest.lower())
        print(candidate.get("size", ""))
        sys.exit(0)
sys.exit(1)
' "$asset"
}

# download_cli_node: fetch, verify, install to ./bin. Returns non-zero (with a
# warning, not a fatal) when the release cannot be reached, so an offline
# install still yields a running gateway in its documented degraded mode. A
# digest MISMATCH is fatal: unverifiable bytes are never installed.
download_cli_node() {
  asset="$(node_asset_name)"
  log "node: fetching $asset from github.com/$NODE_REPO (release $CLI_NODE_VERSION)"
  meta="$(node_release_meta)" || return 1
  tag="$(printf '%s\n' "$meta" | sed -n '1p')"
  url="$(printf '%s\n' "$meta" | sed -n '2p')"
  digest="$(printf '%s\n' "$meta" | sed -n '3p')"
  size="$(printf '%s\n' "$meta" | sed -n '4p')"
  [ -n "$url" ] && [ -n "$digest" ] || return 1
  log "node: release $tag, $size bytes; SHA-256 will be verified"
  tmp_file="$(mktemp "${TMPDIR:-/tmp}/popopx-chat-cli.XXXXXX")" || return 1
  if ! curl -fL --retry 3 --max-time 1800 -o "$tmp_file" "$url"; then
    rm -f "$tmp_file"
    return 1
  fi
  actual="$(sha256_of "$tmp_file")"
  if [ "$actual" != "$digest" ]; then
    rm -f "$tmp_file"
    die "SHA-256 mismatch for $asset: expected $digest, got $actual; the download was deleted and nothing was installed"
  fi
  mkdir -p "$ROOT/bin"
  install -m 0755 "$tmp_file" "$ROOT/bin/popopx-chat-cli"
  rm -f "$tmp_file"
  {
    printf 'release_tag=%s\n' "$tag"
    printf 'asset_name=%s\n' "$asset"
    printf 'sha256=%s\n' "$actual"
    printf 'size=%s\n' "$size"
    printf 'source_url=%s\n' "$url"
  } > "$ROOT/bin/popopx-chat-cli.provenance"
  chmod 0644 "$ROOT/bin/popopx-chat-cli.provenance"
  log "node: installed $ROOT/bin/popopx-chat-cli (SHA-256 $actual)"
}

CLI_NODE_OFF=0
case "$(printf '%s' "$CLI_NODE" | tr '[:upper:]' '[:lower:]')" in
  0|false|no|off) CLI_NODE_OFF=1 ;;
esac

if [ "$CLI_NODE_OFF" -eq 1 ]; then
  log "node: disabled (POPOPX_INSTALL_CLI_NODE=$CLI_NODE); the gateway runs with pushes queued in the outbox"
else
  node_bin_path=""
  if [ -n "$CLI_NODE_BIN_OVERRIDE" ]; then
    [ -x "$CLI_NODE_BIN_OVERRIDE" ] || die "POPOPX_CLI_NODE_BIN=$CLI_NODE_BIN_OVERRIDE is not executable"
    node_bin_path="$CLI_NODE_BIN_OVERRIDE"
    log "node: using $node_bin_path (POPOPX_CLI_NODE_BIN)"
  elif [ -x "$ROOT/bin/popopx-chat-cli" ]; then
    node_bin_path="$ROOT/bin/popopx-chat-cli"
    log "node: reusing $node_bin_path"
  elif download_cli_node && [ -x "$ROOT/bin/popopx-chat-cli" ]; then
    node_bin_path="$ROOT/bin/popopx-chat-cli"
  else
    warn "node: download failed (offline, or the release moved); the gateway runs"
    warn "      degraded: /api/v1/diagnostics reports node_connected=false and"
    warn "      pushes wait in the outbox. Re-run with network access, or point"
    warn "      POPOPX_CLI_NODE_BIN at a popopx-chat binary you built yourself."
  fi

  if [ -n "$node_bin_path" ]; then
    if port_listening "$CLI_NODE_PORT"; then
      log "node: 127.0.0.1:$CLI_NODE_PORT already answers; leaving that node in charge"
    else
      mkdir -p "$CLI_NODE_STATE"
      chmod 700 "$CLI_NODE_STATE"
      if [ -z "$CLI_NODE_NAME" ]; then
        for env_file in "$ROOT/.env" "$ROOT/gateway/.env" "$DATA_DIR/.env"; do
          [ -f "$env_file" ] || continue
          CLI_NODE_NAME="$(awk -F= '/^POPOPX_SERVICE_NAME=/{sub(/^[^=]*=/, ""); print; exit}' "$env_file")"
          if [ -n "$CLI_NODE_NAME" ]; then break; fi
        done
      fi
      [ -n "$CLI_NODE_NAME" ] || CLI_NODE_NAME="POPOPX 服务号"
      log "node: starting on 127.0.0.1:$CLI_NODE_PORT (identity: $CLI_NODE_NAME, state: $CLI_NODE_STATE)"
      # The first-run profile is created from --user-display-name with stdin
      # nulled: on a service there is no terminal to answer the prompt, and a
      # node that waits on one never binds its port. `exec` makes the subshell
      # BECOME the node, so the trap below signals the node itself.
      ( umask 077; exec "$node_bin_path" \
          --chat-server-port "$CLI_NODE_PORT" \
          --database "$CLI_NODE_STATE/popopx_v1" \
          --yes-migrate \
          --user-display-name "$CLI_NODE_NAME" \
          >>"$CLI_NODE_STATE/node.log" 2>&1 </dev/null ) &
      NODE_PID=$!
      i=0
      while [ "$i" -lt 60 ] && ! port_listening "$CLI_NODE_PORT"; do
        i=$((i + 1))
        kill -0 "$NODE_PID" 2>/dev/null || break
        sleep 0.5
      done
      if port_listening "$CLI_NODE_PORT"; then
        log "node: up; the gateway attaches to ws://127.0.0.1:$CLI_NODE_PORT"
      else
        warn "node: did not bind 127.0.0.1:$CLI_NODE_PORT within 30s (or exited early);"
        warn "      inspect $CLI_NODE_STATE/node.log. The gateway starts anyway and"
        warn "      reports node_connected=false until the node answers."
      fi
    fi
    export POPOPX_NODE_WS_URL="ws://127.0.0.1:$CLI_NODE_PORT"
  fi
fi

# ── local loopback payment engine: auto-provisioned, zero operator input ───
# The engine binds 127.0.0.1 only; its port is chosen to avoid the gateway and
# node ports. Credentials are generated in Python (never bash argv/stdout),
# persisted 0600, exported into this process so the gateway seals them into
# its database on boot, and the setup wizard writes them into .env.
PAY_ENGINE_PORT="${POPOPX_CRYPTO_ENGINE_PORT:-5005}"
provision_local_payment_engine_env \
  "$VENV/bin/python" "$DATA_DIR/payment-engine/engine.env" "$PAY_ENGINE_PORT" \
  "$PORT,$CLI_NODE_PORT" "$ROOT/.env"
start_local_payment_engine \
  "$VENV/bin/python" "$ROOT" "$DATA_DIR/payment-engine/engine.env" \
  "$DATA_DIR/payment-engine/state.json" "$DATA_DIR/payment-engine/engine.log"

# ── hand over to the gateway (an unconfigured boot IS the wizard) ──────────
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"
export POPOPX_DATA_DIR="$DATA_DIR"

if [ "$HOST" = "0.0.0.0" ]; then SHOWN_HOST="127.0.0.1"; else SHOWN_HOST="$HOST"; fi
log "wizard:     http://$SHOWN_HOST:$PORT/setup"
log "first run:  three browser steps write .env (0600) and hot-switch this"
log "            process into the full gateway — no second command"
log "setup code: printed below, once; also in .setup-state.json (0600)"
log "stop:       Ctrl-C"
log ""

cd "$ROOT/gateway"
# Foreground, not exec: the shell has to outlive the gateway so its EXIT trap
# can stop the node and payment engine. Ctrl-C reaches all of them anyway (one
# process group), but a crashed gateway must not leave orphans holding 5225 or
# the loopback payment port.
"$VENV/bin/python" -m app.main --host "$HOST" --port "$PORT"
