# popopx-service-suite
<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->

English · [简体中文](./README.cn.md)

The backend suite for POPOPX service accounts: a gateway (FastAPI), the POPX-CP credit
meter, channel envelope encryption with zero-knowledge key rotation, nine business plugins
and a browser admin console. The wire protocol is aligned byte-for-byte with the shipped
POPOPX iOS client. The open-source node is reached only over
`ws://127.0.0.1:5225`; this suite links against, patches and redistributes none of its code.

Four of those plugins face self-hosted office stacks: `workflow_webhook` signs every outbound
event with HMAC-SHA256 for Node-RED / Activepieces and forces inbound actions into a
human-confirmation card; `carddav_connector` and `caldav_connector` query on demand and strip
private contact fields and meeting titles before anything is returned; `slack_discord` treats
one workspace's incoming webhook as an independent outbound channel, keeps a per-workspace
signing secret and meters each delivery.

## 30-second quickstart

No `.env` and no configuration file. Pick one:

```bash
./install.sh                     # from a checkout: browser wizard at http://127.0.0.1:8787/setup
curl -fsSL https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/main/install.sh | bash   # same, no checkout
docker compose up -d && docker compose logs gateway | grep 'setup code'    # container; one-time setup code shown once
./scripts/quickstart.sh                                                    # from a git checkout (developers)

# anywhere else: run an immutable pin, never the moving main branch
PIN=v1.2.1   # annotated release tag; v1.1.0 predates this script
curl -fsSL "https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/$PIN/scripts/quickstart.sh" -o /tmp/popopx-quickstart.sh
echo "8501b0f5fc275706b94e5796c67b010c1262d974ab278414cbaae90d5e8bf9ca  /tmp/popopx-quickstart.sh" | shasum -a 256 -c -   # Linux: sha256sum -c -
POPOPX_QUICKSTART_TARBALL="https://github.com/popopx-chat/popopx-service-suite/archive/$PIN.tar.gz" bash /tmp/popopx-quickstart.sh
```

A digest mismatch is a stop sign: delete the file, do not run it. The `main` URL in older
instructions is for developers tracking the branch; production installs execute immutable
bytes. This pin is the annotated `v1.2.1` tag (released 2026-12-27); the digest above was
re-derived from `scripts/quickstart.sh` at that tag — never copy it forward to a later
tree. `v1.2.0` (2026-12-13, tag object `da51b11e`, peeled `894d387`) is the previous
Release; its own pin digest (`a49494de…`) applies only to that tag. `v1.1.0` (2026-12-05,
tag object `2b38c10`, peeled `e5c5395`) predates `scripts/quickstart.sh`; installs that
must match that older Release use its own `install_macos.sh` / `install_ubuntu22.sh` /
`docker-compose.yml`. R10 staging admission remains `BLOCKED_STAGING_PREREQUISITES`: the
Release publishes immutable install bytes, it is not a staging acceptance.

An unconfigured boot no longer mints keys silently. With the default `POPOPX_ZERO_CONFIG=auto`
and a missing or weak admin token / public base URL, the gateway enters **Setup Mode** and
serves only the browser wizard: every other path answers `503 setup_required` until the
wizard's three steps write a bootable `.env` (atomic, `0600`, every template key) and the
same process hot-switches into the full gateway. The one-time setup code prints once at
startup and lives `0600` in `.setup-state.json`; a direct-loopback browser may skip it, a
proxied request never may. The whole flow is described in
[Browser setup wizard](#browser-setup-wizard-setup).

The one-command paths (`install.sh`, `scripts/quickstart.sh`, `install_ubuntu22.sh` and
`install_macos.sh`) also auto-provision and start the bundled loopback-only payment engine on
`127.0.0.1:5005` (configurable with `POPOPX_CRYPTO_ENGINE_PORT` / `--crypto-engine-port`):
high-entropy API, callback and payout credentials are generated into a `0600` file (never
printed), exported to the gateway, and sealed into SQLite on boot, so a fresh merchant console
opens with 「安全收款通道已就绪」 and needs no manual intranet address or key entry.

The release-1.x zero-config bootstrap is unchanged and still one flag away: setting
`POPOPX_ZERO_CONFIG=on` explicitly mints the admin token, the vault master key, the business
signing seed and the v18 SQLite database under `POPOPX_DATA_DIR` (`~/.popopx` by default;
files `0600`, directory `0700`) and prints the admin token exactly once — that is what the
pinned `v1.2.0` quickstart script did, because that release predates the wizard. The
pinned `v1.2.1` quickstart script starts the gateway with the default
`POPOPX_ZERO_CONFIG=auto`, so an unconfigured boot opens the browser wizard and provisions
the bundled loopback payment engine at the same time. Whichever path configured the
deployment, open the console (`http://127.0.0.1:8080/#business`
on the defaults): the three-step free onboarding wizard there seeds one of eight industry
templates, publishes a signed identity card and a
`popopx://service/<id>?fp=<fingerprint>&channel=<token>` connect URI with an inline QR,
and the console's sandbox walks order, booking, quote, after-sales and AI support without a
second device.

**Zero-config is a bootstrap path, not a production mode.** It exists for local evaluation
and the one boot that mints bootstrap keys. Before going live set `POPOPX_ENV=production`
**and** `POPOPX_ZERO_CONFIG=off`, and supply `POPOPX_ADMIN_TOKEN` and `POPOPX_VAULT_KEY`
yourself: production refuses `ZERO_CONFIG=on` (`ZeroConfigError`), `auto` in production
serves the setup wizard instead of minting anything, and `off` keeps the loud `load_config`
refusal — a "let production mint its own keys" plan still fails closed rather than becoming
the deployment. Details: [`docs/BUSINESS_SUITE_GUIDE.md`](docs/BUSINESS_SUITE_GUIDE.md).

## Browser setup wizard (`/setup`)

The zero-terminal path: one command, then everything happens in the browser.

```bash
./install.sh                     # checkout → venv → deps → Setup Mode, wizard at http://127.0.0.1:8787/setup
./install.sh --port 18088        # another port
./install.sh --host 0.0.0.0      # let a phone on the LAN open the wizard
curl -fsSL https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/main/install.sh | bash
```

**How Setup Mode is decided.** Before any configuration is loaded, the gateway reads the
same source `load_config` would (the named `--env` file, `POPOPX_ENV_FILE`, or the checkout
root's `.env`, plus process environment) and asks one question: is the admin token ≥ 24
characters and not a known placeholder, and does the public base URL parse as http(s)? With
the default `POPOPX_ZERO_CONFIG=auto`, any gap enters Setup Mode; `POPOPX_ZERO_CONFIG=on`
keeps the legacy silent bootstrap and `off` keeps the legacy loud refusal — an explicit
flag is the operator saying they know what they are doing. A configured deployment (strong
token + production base URL) boots exactly as it did before this feature existed: `/setup`
redirects to `/`, `/api/v1/setup/status` answers `initialized: true`, and the wizard's
write endpoint stays locked.

**What Setup Mode serves.** The wizard page, the three health probes (readiness answers
`200` with `ready: false` — a supervisor should not restart an unconfigured process, a load
balancer should not spread it) and two API endpoints. Every other path — console, business
API, an old bookmark — answers `503 {"error": "setup_required", "setup_url": "/setup"}`, and
`/` redirects to `/setup`. The one-time setup code is minted on first boot, printed exactly
once, stored `0600` in `.setup-state.json` next to the target `.env`; a request may present
it as `x-setup-token` or in the body. A direct-loopback browser (peer socket on
`127.0.0.1`/`::1`, no `X-Forwarded-*` header of any kind) may skip it — a proxied request,
even one whose socket is local, never may. About 32 KiB is the body cap; larger requests
are `413 body_too_large`.

**The three wizard steps** (`/setup`, bilingual zh/en): security (enter the setup code, or
proceed from loopback without one), access mode, and optional integrations. The access mode
is one of three, validated server-side:

- `public_domain` — an `https://` origin with no path, credentials, query or fragment; the
  wizard writes `POPOPX_ENV=production`, `POPOPX_PUBLIC_BASE_URL` and
  `POPOPX_BUSINESS_GATEWAY_URL` set to that origin, `POPOPX_ALLOWED_HOSTS` to its host,
  `POPOPX_TRUSTED_PROXIES=127.0.0.1` and binds the gateway to loopback behind your nginx.
- `tunnel` — either a named Cloudflare tunnel (the token is recorded as
  `POPOPX_CLOUDFLARED_TOKEN` + `POPOPX_CLOUDFLARED_MODE=token` and an optional public URL
  makes the composed env production) or the credential-free quick tunnel
  (`CLOUDFLARED_MODE=quick`, development, loopback origin).
- `lan` — `http://<detected-LAN-IP>:<port>`, binds `0.0.0.0`; the page shows both the
  loopback and the LAN URL and a live preview of the customer QR entry
  (`popopx://service/<id>?fp=…&channel=…&gateway=<base>`) for the mode being configured.

Step three records the optional BTCPay store (URL, store id, API key) and a SimpleX node
address. All three BTCPay keys must come together (`btcpay_store_url` alone is refused),
and the node address must be a `ws(s)://` URL — production demands `wss://` for a remote
node and records the remote opt-in. Every one of these is optional: skipping them writes
the safe defaults and nothing degrades at boot.

**Apply is the only write.** `POST /api/v1/setup/apply` composes the *entire* 110-key
`.env` from the template (operator values and comments preserved, unknown non-POPOPX extras
never carried in), runs the text through the real `load_config` on a temporary file before
committing (a composed file the loader would refuse can never land as `.env`), then writes
atomically: previous `.env` → `.env.bak-<UTC>` (`0600`), new file via mkstemp + fchmod
`0600` + fsync + `os.replace`. The response carries the generated 64-hex admin token **once**
(the browser stores it and jumps to the console); an existing strong token in the previous
`.env` is preserved, not rotated. About a second later the wizard's own HTTP server stops on
the same PID, the process re-runs `load_config()` against the file it just wrote and serves
the full gateway — no supervisor, no second command, no restart. The completion bit is then
permanent: every later apply answers `403 setup_already_completed` without touching the
file. Deleting `.setup-state.json` re-arms the wizard; treat that as a full re-initialization.

**The container caveat.** `docker compose up -d` with no `.env` also lands in Setup Mode (the
code appears in `docker compose logs gateway | grep 'setup code'`, and under host networking
the wizard is at the published port). The `.env` the wizard writes lives *inside* the
container, so recreated containers start the wizard again; keep a host-side `.env` (compose
`env_file`) for anything you recreate, or set `POPOPX_ZERO_CONFIG=on` to keep the volume-backed
release-1.x bootstrap.

## Zero-IP-Retention privacy mode and the Cloudflare Tunnel double-blind layout

`POPOPX_PRIVACY_NO_IP_LOG` (default `true`) makes the gateway erase the visitor's source
address at the outermost ASGI layer, before anything else can observe it:

- `scope["client"]` is overwritten with `("0.0.0.0", 0)`, so `request.client.host` and
  every ASGI-level record read the placeholder, never a real address;
- every source-IP request header is stripped from the scope (`X-Forwarded-For`,
  `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, `Forwarded`, `X-Client-IP`,
  `X-Cluster-Client-IP`, `Client-IP`, `X-Originating-IP`, `CF-Pseudo-IPv4`), so
  application code cannot recover the address even when a tunnel or nginx put it there;
  protocol headers (`Host`, `X-Forwarded-Proto`/`-Host`, `Cookie`) stay intact, so Host
  validation and the H5 HMAC keep working;
- the layer is added last, so it runs *before* `admin_gate`, the body limits, the router,
  rate limiters, audit writes and exception handlers — a record that would have carried an
  address writes `0.0.0.0` / `redacted`. The posture is reported as
  `config.privacy_no_ip_log` on `/api/v1/diagnostics`;
- two facts are captured before the erasure and stored on the scope: the pre-redaction
  loopback flag (the catalog's default "local writes only" rule consults it, so local
  registration keeps working with the address gone) and a `client_redacted` marker.
  `POPOPX_PRIVACY_NO_IP_LOG=0` restores the historical IP-based behavior byte for byte.

The switch is the first-class 「零 IP 留存隐私模式（推荐）」 checkbox in the `/setup`
wizard (default checked, written as `POPOPX_PRIVACY_NO_IP_LOG=true`), is surfaced by
`GET /api/v1/setup/status`, echoed in the apply response, and shown in the console's
设置 → 网关与隐私 panel and the diagnostics table. Nothing about the storefront / booking
/ article-H5 surface changes: the pages still render and the pairing HMACs still verify —
only the visitor's source address is gone.

### Cloudflare Tunnel: zero public IP in both directions

Together with a Cloudflare Tunnel the deployment becomes invisible in both directions:
the host opens no inbound port and owns no public address, Cloudflare holds the public
hostname and TLS, and the gateway itself retains **zero** visitor IPs. No
`popopx-chat-cli` is needed for this layout.

1. **Quick trial (temporary hostname).** Run next to the gateway and paste the printed
   `https://<random>.trycloudflare.com` hostname back into the wizard's tunnel-hostname
   field:

   ```bash
   cloudflared tunnel --url http://127.0.0.1:8787        # macOS / Linux
   cloudflared.exe tunnel --url http://127.0.0.1:8787    # Windows
   ```

   The hostname changes on every restart — trial only.

2. **Fixed hostname (Cloudflare Zero Trust).** In the Zero Trust console → Networks →
   Tunnels → Create a tunnel → Cloudflared, name it (e.g. `popopx-store`); under
   "Install and run a connector" copy the `--token` command and run it on this host
   (`cloudflared tunnel run --token <YOUR_TUNNEL_TOKEN>`); add a Public Hostname
   `shop.yourdomain.com` with Service Type `HTTP` and URL `127.0.0.1:8787`; then enter
   the fixed hostname in the wizard (or the console panel), keep the privacy switch on,
   save, and enable.

The wizard and the console panel render this guide bilingually with one-click copy
buttons, and a built-in status line names the posture directly: 当前服务仅监听
`127.0.0.1:8787` 本地回环，所有外部流量均经 Cloudflare 加密出站隧道进入，且网关已自动剥离
访问者 IP 头——无需部署 `popopx-chat-cli`，即可兼顾完整商城 / 预约 / 文章 H5 与双向 IP 隐身。

**Proof in the suite.** `gateway/tests/test_privacy_no_ip.py` drives a real HTTP stack
whose transport reports a concrete peer and sends `X-Forwarded-For` / `CF-Connecting-IP`;
the handler sees `0.0.0.0:0`, cannot read either header, and still reads
`X-Forwarded-Proto`; websocket scopes are redacted too; the disabled mode preserves the
legacy view byte for byte; and the real gateway's loopback-only catalog rule keeps
accepting local writes with the address erased while refusing a remote peer.

## License and trademarks

The code is under **AGPL-3.0-only**; the full text is [`LICENSE`](LICENSE), the same licence as
the `popopx-chat` repository this suite interoperates with. The `Copyright` plus
`SPDX-License-Identifier: AGPL-3.0-only` pair at the top of every source file is the entry point
to that licence. You may use, modify and redistribute it freely; section 13 of AGPL-3.0 asks one
thing: if you run a modified version for other people over a network, ship them the modified
source too.

**The trademarks are not part of that grant.** The POPOPX name, the logo, the popopx.chat
domain and the "POPOPX Service Suite" product name belong to POPOPX — rename a modified
distribution, do not offer deployments, services or endorsements under the POPOPX name, and
do not present a fork as the official product. Sample keys in `official_tools/` and the sample
token in `.env.example` are placeholders; replace them before self-hosting. Security reports go
through the private channel in [`SECURITY.md`](SECURITY.md), never a public issue.

## Layout

```text
popopx-service-suite/
├── LICENSE
├── README.md                this document
├── README.cn.md             Chinese translation, section by section
├── install_ubuntu22.sh      production install (Ubuntu 22.04, docker by default; --mode native)
├── install_macos.sh         production install (macOS, launchd native, no docker mode)
├── install.sh               one-command launch → browser setup wizard at /setup (checkout or curl | bash)
├── start_macos.sh           one-command dev start (macOS, venv + local node)
├── docker-compose.yml       gateway + node + crypto-engine (payments profile, loopback only)
├── .env.example             every configuration key, commented; copy to .env
├── deploy/payment-engine/   bundled lightweight loopback payment engine (Dockerfile + stdlib engine.py)
├── scripts/
│   ├── popopx-suite         operator CLI: popopx-suite update status|check|apply|update|daemon
│   ├── payment_engine_local.sh  shared credential provisioning + engine supervisor (install.sh / quickstart.sh)
│   └── quickstart.sh        30-second zero-config launch (checkout, or pinned curl | bash)
├── official_tools/
│   ├── gen_voucher.py       offline POPX-CP voucher minting and verification
│   ├── sign_release_manifest.py   build / sign / verify release-manifest.json (keygen, self-test)
│   ├── swift_crypto_oracle.swift   cross-checks the bytes against iOS via CryptoKit
│   └── suite_channel_oracle.swift  CryptoKit cross-check of the suite channel key layering
└── gateway/
    ├── Dockerfile
    ├── requirements.txt     fastapi / uvicorn / pydantic / cryptography / httpx / qrcode / websockets
    ├── requirements-dev.txt the same runtime set plus pytest (test adapter only; no launcher reads it)
    ├── presets/             official presets: utility_service / official_channel / booking_concierge (python -m presets)
    ├── marketplace/         open service catalog: manifest / store / metering (popopx.service.manifest.v1)
    ├── connectors/          commercial connectors: payment_adapter / commerce_adapter / docs_adapter
    ├── suite/               Service Suite 2.0: identity, registry, subscriptions, entitlements, metering, channel, adapters, credentials
    ├── business/            commercial layer: merchants, signed cards, commerce, workflows, AI support, after-sales, ERP bridge
    ├── updater/             signed release updates: manifest / audit / manager (python -m updater)
    ├── tests/               pytest adapter over each module's self_test() + lifecycle/compute/preset/catalog/booking/payment/commerce/docs/PAP/updater unit tests
    └── app/                 config database admin_auth vault billing_service crypto_service agent_bridge setup_mode setup_app main
        ├── data_lifecycle/  policy retention audit policy_engine cleanup
        ├── compute/         registry authorizer
        ├── pap/             envelope (canonical JSON + Ed25519) and scheduler (registry, routing, replay ledger, callbacks)
        ├── plugins/         ai_agent alert_ops privacy_sso polls web3_bridge
        │                    workflow_webhook carddav_connector caldav_connector slack_discord
        └── static/          index.html admin console
```

## Requirements

- macOS 13+ (Apple Silicon or Intel) for development. Production runs on Ubuntu 22.04 LTS, or on
  macOS 13+ through the launchd-native path (`install_macos.sh`).
- Python 3.11 and the wheels in `gateway/requirements.txt` to serve traffic. There is no
  reduced server for a machine without them: `create_app()` raises `RuntimeError: FastAPI is
  not installed; run ./start_macos.sh, ./install_macos.sh or ./install_ubuntu22.sh first`, with
  the `ImportError`
  text appended (`gateway/app/main.py:3916`). What a standard-library-only machine *can* do is
  run 80 of the 83 self-test groups, because the runner names the three that need those wheels
  as `SKIPPED` — that is what the **4568 checks across 80 groups** figure below is, and it is
  not a gateway answering requests.
- Python 3.11 is the **only supported production interpreter** (decision D1,
  `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`). Python 3.9 remains in CI as a
  compatibility regression tier only: no production support, no security fixes, and its
  dependency tier keeps the recorded advisories (CVE-2026-63374 among them) until the tier
  is retired.
- A running `popopx-agent` / `popopx-chat` node exposing its WebSocket control API on
  `127.0.0.1:5225`.
- On Ubuntu, Docker Engine + the Compose plugin when using the default `--mode docker`; the
  installer installs `docker.io`, `containerd`, `runc` and `docker-compose-plugin` from the
  Ubuntu archive unless `--skip-apt` is given. The bundled payment engine runs under the
  `payments` Compose profile or as a native systemd/launchd service, and always binds loopback
  only (`127.0.0.1`).

## Quick start — macOS (development, iPhone debugging)

```bash
cp .env.example .env         # change at least POPOPX_ADMIN_TOKEN
./start_macos.sh             # gateway on http://127.0.0.1:8080/ , node on 127.0.0.1:5225
./start_macos.sh --check     # preflight only: report, start nothing
```

`start_macos.sh` uses the venv path by default and the compose path only when you pass
`--docker`. That path insists the interpreter be Python 3.11: if it cannot find one it prints
`brew install python@3.11` and exits 3 (point it somewhere else with
`POPOPX_PYTHON=/path/to/python3.11 ./start_macos.sh`). It creates `.venv` at the repository
root and installs `gateway/requirements.txt` only when the venv is new or that file is newer
than `.venv/.deps-ok`, so a warm start skips about 20 seconds of network. It generates a
64-character `POPOPX_ADMIN_TOKEN` (`openssl rand -hex 32`) when `.env` lacks one, then prints
the console URL, the H5 origin the phone must be able to reach, and the path of the file
holding the token. The value itself is never printed; read it on purpose
with `./start_macos.sh --show-token`. `--docker` needs docker on PATH and the daemon running,
and the script warns that a containerised gateway cannot reach a node running on macOS.

venv is the default rather than Docker for one concrete reason: the node binds its
WebSocket API to `127.0.0.1`, and inside Docker Desktop a container's "host" is the linuxvm
loopback, not this Mac's loopback — `network_mode: host` is a Linux kernel capability.
`docker-compose.yml` is a starting point for Linux production boxes. It is reviewed by the
same assertion as the three shell launchers (`every_launcher_probes_a_route_that_exists` turns
red when a route it names does not exist; the sibling
`every_shell_launcher_runs_the_module_entrypoint` counts `python -m app.main` in the three
scripts, and composes a container whose CMD is not that file's text, so it asserts 3 rather
than 4), but there is no Docker on this development
machine, so **compose has never been executed here** — `--check-routes` proves the URL in
the file exists, not that the two containers come up.

## Quick start — macOS (production)

```bash
sudo ./install_macos.sh                 # launchd native; binds 127.0.0.1 only by default
sudo ./install_macos.sh --lan           # explicit opt-in to 0.0.0.0 — see divergence 2 below
sudo ./install_macos.sh --with-node     # adds a second LaunchDaemon for the node (_popopx-node)
sudo ./install_macos.sh --crypto-engine-port 5005   # loopback payment engine port (default 5005)
./install_macos.sh --check              # read-only preflight: zero writes, needs no root
./install_macos.sh --dry-run            # renders both plists and the env file to a temp dir
sudo ./install_macos.sh --uninstall     # service, account, code and config go; the state dir stays
```

Both modes also set up the bundled loopback payment engine automatically. On macOS it is a
dedicated `com.popopx.payment-engine` LaunchDaemon under `_popopx-pay` (UID 452):
`install_payment_engine_unit` renders a `0600` `payment-engine.conf` (`ENGINE_BIND=127.0.0.1`,
loopback port, state under `/usr/local/var/popopx-service-suite-payments`), installs a wrapper
that refuses any non-loopback bind before `exec`, bootstraps the job and waits for `/healthz`.
`ensure_crypto_gateway_env` backfills the seven `POPOPX_CRYPTO_*` keys into the gateway env
file without printing values; `--check` and `--dry-run` validate the port and lint the wrapper
and plist; `--uninstall` removes the payment daemon and role account (state is kept unless
`--purge-state`).

`--with-node` on macOS now: detects the architecture (arm64/x86_64), downloads the matching
`popopx-chat-macos-{aarch64,x86-64}` binary from the official `popopx-chat/popopx-chat` GitHub Releases,
verifies its SHA2-256 (digest from the release's `.digest` field or the body's `SHA2-256(<name>)= <hex>`
line — both agree), installs it 0755 to `/usr/local/bin/popopx-chat`, and writes a `.provenance` file
recording release tag, asset name, digest, size, and source URL. It then generates a secure wrapper
`/usr/local/bin/popopx-node` (0750 root:wheel, `#!/bin/sh` + `set -eu` + `umask 077`, sources
`${CONF_DIR}/node.conf`, conditionally passes `--server`/`--xftp-server`/`--user-display-name` — only
when the corresponding env var is non-empty, otherwise inherits the binary's built-in `smp1..8.popopx.chat`
dual-stack cluster preset). `node.conf` leaves `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` empty by default,
with the canonical cluster addresses recorded in a comment as an optional override hook. Startup order
is now node-before-gateway: `install_node_unit` → `wait_for_node_ready` (40s ceiling, timeout warns but
does not die) → `install_plist gateway` → `bootstrap_job gateway`, so the gateway's first `/healthz` probe
sees a live node.

New flags: `--node-version TAG` (pin a release tag, default `latest`), `--no-node-download` (disable the
download; requires a local binary or `--node-bin`). `--check` now reports the target architecture and
asset name, and when no local binary exists performs a non-fatal egress probe (5s timeout, failure warns,
offline still exits 0). `--dry-run` renders node.conf, the wrapper, and the node plist to a temp dir and
lints them (`sh -n` + `plutil -lint`), without actually downloading.

This path is the peer of Ubuntu's `--mode native`: a dedicated service account, code,
configuration, state and logs all outside the working copy, start at boot, restart on crash,
reinstallable and uninstallable. The layout follows macOS conventions of its own — code in
`/usr/local/popopx-service-suite/{src,venv,requirements.lock}`, configuration in
`/usr/local/etc/popopx-service-suite/env`, state in `/usr/local/var/popopx-service-suite`,
logs in `/usr/local/var/log/popopx-service-suite/`. The service account is `_popopx` (UID/GID 450,
shell `/usr/bin/false`) created with `sysadminctl -roleAccount`. `-home` is asked for and **not
granted**: a role account's `NFSHomeDirectory` is pinned to `/var/empty` whatever is passed —
`dscl . -read /Users/_popopx NFSHomeDirectory` returns exactly that on the installed machine — so
the state directory's `_popopx` ownership and 0750 mode come from the installer's own `chown`, and
the uninstall therefore only ever uses `-keepHome`: with the record pointing at a system
directory, no flag that deletes a home is acceptable. `--with-node` adds `_popopx-node` (451).
The install order is the
one that is safest to interrupt: account → code → directories → venv → env → config gate →
plist → `launchctl bootstrap`, so a plist that never bootstrapped cannot disturb a running
deployment, and no path ever deletes the state directory.

Three choices **deliberately diverge from Ubuntu**, and the script prints all three:

1. There is no `--mode docker`. Same reason as `start_macos.sh:10-15` and
   `docker-compose.yml:19-20`: a container cannot reach this Mac's 127.0.0.1. Shipping a mode
   known not to start would make the installer a liar.
2. It binds `127.0.0.1` by default, not Ubuntu's `0.0.0.0`. The application firewall here is
   off by default, there is no reverse proxy, and the gateway trusts `X-Forwarded-*`
   unconditionally (uvicorn runs with `forwarded_allow_ips='*'`), so a default `0.0.0.0` means
   "reachable from the whole LAN the moment it installs". LAN exposure requires an explicit
   `--lan`, and the script then prints that you either put a reverse proxy in front and let
   only it set those headers, or you do not use `--lan`. The script never touches a firewall
   rule.
3. `src` is installed as `root:wheel 0755` and **deliberately not chowned to the service
   account** (diverging from `install_ubuntu22.sh:577`): a daemon should not be able to edit
   its own code. The price is that the logs are private too — launchd creates
   `gateway.err.log`/`gateway.out.log` under `Umask 077`, owner `_popopx`, mode 0600, so
   reading them takes sudo, which is the same posture as reading the journal on Ubuntu.

systemd to launchd is a key-by-key translation, not a copy: `User=` → `UserName`/`GroupName`
(effective only in the system domain, hence a LaunchDaemon and not an agent),
`WorkingDirectory=` → the same key (it is the only mechanism that makes `-m app.main`
importable, so no second `PYTHONPATH` is set), `EnvironmentFile=` → **one** entry in
`EnvironmentVariables`, `POPOPX_ENV_FILE` (process env outranks file values, so putting a port
or host in the plist would create the second source of truth), `Restart=on-failure` →
`KeepAlive{SuccessfulExit=false, Crashed=true}`, `RestartSec=3` → `ThrottleInterval=3` (a floor
on the interval, not a delay), `TimeoutStopSec=15` → `ExitTimeOut=15`. launchd has **no**
`StartLimitBurst` peer and retries forever, so this suite runs the gateway's own config gate
(`load_config()`) before `bootstrap`: a config that would refuse to start is caught there
instead of becoming a crash loop, and `cfg.warnings` get printed — otherwise only
`GET /api/v1/diagnostics` ever returns them.

Measured offline on this machine: `--help`, `--check` and `--dry-run` (including `--with-node`)
all exit 0, both plists pass `plutil -lint`, and the dry-run proves with `cksum` that a
pre-existing env file survives byte-identical with one `.bak.<utc>` added. `brew`'s Python 3.11.18
passes the interpreter gate, and a venv built from it with `gateway/requirements.txt` actually
installed measured **3033 checks across 31 groups, exit 0** on `--self-test` at the time (counts
grow with the suite; the current values and the per-tier breakdown are under **Self-test** below;
that run also caught
an HTTP instrument that goes blind only on the newer starlette).

The sudo install that really starts the service **was run on this Mac on 2026-11-22**:
`/Library/LaunchDaemons/com.popopx.gateway.plist` is on disk (root:wheel 0644), `_popopx` exists
(UID 450, shell `/usr/bin/false`), `/usr/local/etc/popopx-service-suite/env` is mode 0600 owned by
`_popopx`, the state and log directories are 0750, and
`curl http://127.0.0.1:8080/healthz` answers
`{"ok":true,"node_connected":false,"service_id":"popopx.official"}` — a degraded start with no
node, which is the path the documentation promises. That install also caught a crash no offline
run produces: when something on 5225 answers but is not HTTP, `websockets` raises `InvalidMessage`,
which is a `WebSocketException` and **not** an `OSError`, so it passed straight through the handler
in `AgentBridge.start()` and took the gateway down with it. After the fix the same situation logs
one warning, leaves `node_connected` false and retries in the background with capped backoff;
`strict=True` still raises, and that was verified too.

A reinstall can also hit launchd's own timing: `bootout` is asynchronous, so the label may still be
held when the command returns, and the `bootstrap` issued right after answers
`Bootstrap failed: 5: Input/output error` — which reads like a broken plist while the file on disk is
fine. `bootstrap_job` now polls `launchctl print` between those two commands until the job stops
being found, with a 5-second ceiling; when the ceiling expires it bootstraps anyway and says so, so
the wait is neither silent nor unbounded. The self-test pins that ordering as
`the_macos_installer_waits_for_bootout_before_bootstrapping`, and the instrument was shown to
discriminate: deleting the wait line, moving it after the bootstrap, and removing the ceiling each
make it fail.

Not measured yet: whether KeepAlive really pulls a `kill -9`ed process back, and whether `_popopx`
and `/usr/local/*` are genuinely gone after an uninstall. The bootout wait above carries the same
caveat — its evidence is a synthetic `launchctl` (teardown modelled as three further polls, plus the
ceiling path), and the window on real launchd cannot be summoned on demand, so "no more rc=5 on
reinstall" is only proven the next time you actually reinstall. The node unit likewise stops at
"generated and linted": what this repository has started on a Mac is the development node in
`start_macos.sh`; a node running as `_popopx-node` against its own database prefix has never been
started. The real download path of `--with-node` (fetching the binary from GitHub Releases, SHA2-256
verification, writing `.provenance`) and the node starting against the `smp1..8.popopx.chat` cluster
are also not verifiable on this sandbox (no SMP egress) — `--check`/`--dry-run` perform a non-fatal
egress probe, and offline still exits 0.

## Quick start — Ubuntu 22.04 (production)

```bash
git clone https://github.com/popopx-chat/popopx-service-suite
cd popopx-service-suite
sudo ./install_ubuntu22.sh                # default --mode docker: gateway (+ node) as containers
sudo ./install_ubuntu22.sh --mode native  # venv + systemd unit, no containers
./install_ubuntu22.sh --help              # --with-node / --port / --skip-apt / --crypto-engine-port
```

Both modes auto-provision the bundled loopback payment engine. Docker mode installs
`docker.io` and `docker-compose-plugin` from the Ubuntu archive unless `--skip-apt`, builds
`crypto-engine`, and starts it with `--profile payments` on an isolated bridge publishing only
`127.0.0.1:${POPOPX_CRYPTO_ENGINE_PORT:-5005}:8080`. Native mode writes
`popopx-payment-engine.service` (`ENGINE_BIND=127.0.0.1`, state under
`${STATE_DIR}/payment-engine/state.json`) and wires `Wants=`/`After=` into the gateway unit.
`ensure_crypto_gateway_env` idempotently writes the seven `POPOPX_CRYPTO_*` settings into the
`0600` env file (existing non-empty values always win; secrets are generated in Python and
never printed); the engine starts first and the gateway seals the credentials into SQLite on
boot.

`--with-node` in native mode now: detects the architecture (x86_64/aarch64), downloads the matching
`popopx-chat-ubuntu-22_04-{x86_64,aarch64}` binary from the official `popopx-chat/popopx-chat` GitHub
Releases, verifies its SHA2-256 (preferring `sha256sum`, falling back to `shasum -a 256` or `openssl`),
installs it 0755 to `/usr/local/bin/popopx-chat`, and writes a `.provenance` file. It then generates a
secure wrapper `/usr/local/bin/popopx-node` (0755 root:root, `#!/bin/sh` + `set -eu` + `umask 077`,
sources `/etc/default/popopx-node`, conditionally passes `--server`/`--xftp-server`/`--user-display-name`).
`/etc/default/popopx-node` leaves `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` empty by default, with the
canonical `smp1..8.popopx.chat` dual-stack cluster addresses recorded in a comment as an optional override
hook. The systemd unit's `ExecStart` is now `/usr/local/bin/popopx-node` (the wrapper), no longer inlining
`$NODE_PORT`/`$NODE_DB_PREFIX`. Startup order is node-before-gateway: `systemctl restart popopx-node` →
`wait_for_node_ready` (40s ceiling, timeout warns) → `systemctl restart popopx-gateway`.

New flags: `--node-port N` (node WebSocket port, default 5225), `--node-bin PATH` (skip the download),
`--node-version TAG` (pin a release tag), `--no-node-download` (disable the download). Docker mode's
`--with-node` still uses the container image and does not trigger a download.

Clone it wherever you like — `/opt/popopx-service-suite/src` is the installer's own copy, not
your checkout: docker mode copies the compose file, `gateway/`, `official_tools/` and
`LICENSE` into it, native mode copies the whole repo minus `.git` and keeps the previous copy
as `src.prev`. It needs root, `curl`, `systemctl`, `python3` and (unless `--skip-apt`) apt.
Both modes then write a per-host env file with the three bootstrap values
(`POPOPX_ADMIN_TOKEN`, `POPOPX_ALERT_WEBHOOK_TOKEN`, `POPOPX_GATEWAY_PORT`) plus the seven
loopback payment-engine settings (`POPOPX_CRYPTO_*`) at mode 0600, values never displayed. If that file already exists the installer keeps it (the pre-run copy
goes to `.env.bak.<utc>`) and refuses to let `--port` overwrite what is in it, because the
gateway reads its socket from that file and nothing else. Where the file lives is the one
thing the modes differ on operationally: `src/.env` for compose to read in docker mode,
`/etc/popopx-service-suite/env` in native mode, where it is the unit's `EnvironmentFile=`.

`--mode native` is the layout most people expect from a self-hosted service. It creates the
nologin system user `popopx` homed in `/var/lib/popopx-service-suite` (0750, owned by
`popopx`, alongside `/etc/popopx-service-suite`), installs `python3.11` + venv, builds the
venv at `/opt/popopx-service-suite/venv`, installs `src/gateway/requirements.txt` and pins
the resolved set to `/opt/popopx-service-suite/requirements.lock` from `pip freeze`, then
installs `/etc/systemd/system/popopx-gateway.service`. `--with-node` adds a second nologin
user `popopx-node` and `popopx-node.service`, which reads its own
`EnvironmentFile=/etc/default/popopx-node`. Docker mode does not create `popopx` — it chowns
`/var/lib/popopx-service-suite` to the image's uid 1001 instead, because a bind mount owned
by whoever ran `install` fails on the first ledger write with a `SQLITE_CANTOPEN` that looks
like a corrupt database.

Either way the last step prints the two verification commands (`--self-test` and
`--check-routes`) and a numbered NEXT STEPS block that is deliberately not done for you: set
`POPOPX_PUBLIC_BASE_URL` to the exact https origin the phone loads (`PopopxH5Launcher` signs
that URL); give the gateway the official voucher public key only if you turned admission mode
on; keep the node's unauthenticated WebSocket port on loopback and never proxy 5225 onto a
network; open only the gateway port and only after TLS is terminated; and back up
`/var/lib/popopx-service-suite` — `gateway.db` holds the channel identity private keys
alongside the ledger and every pairwise session secret, on purpose, because a rotation must
commit in the same transaction as the frame it delivers. Lose it and every existing
zero-knowledge channel goes silent for good.

## Startup behaviour and plugin switches

A node that is not up at launch is not fatal: the gateway serves anyway, `/healthz` reports
`node_connected: false`, and the bridge retries on a capped backoff, attaching by itself
once the node answers (`strict=True` is reserved for callers that want fail-fast).

`ai_agent`, `alert_ops`, `privacy_sso` and `polls` are on by default; `web3_bridge` and the four
connectors (`workflow_webhook`, `carddav_connector`, `caldav_connector`, `slack_discord`) are off
until their own `POPOPX_PLUGIN_*` flag is set. The connectors also require configuration before
use: without it `/status` reports `configured: false` and queries answer `409 not_configured`
rather than silently reaching out. Each plugin answers `GET <its own prefix>/status`, which is
what the nine console panels read.

### Official presets (Utility Service Account / Zero-Knowledge Channel / Booking Concierge)

`gateway/presets/` ships three out-of-the-box official presets, plus a fourth module that is
only called from service-account code: the high-risk action gate `action_approval` (see the
last subsection of "Secrets at rest, scoped tokens and signed alert intake"). It has nothing
to write into a database, so `python -m presets activate` does not offer it. None of the four
adds an HTTP route or changes an existing interface:

- `utility_service` (`popopx_utility_service`): a two-level bottom menu (3 top items with 3/2/3
  children — 8 leaves; Privacy tools / Security checkup / Ecosystem guides); any tap answers
  with a `standard`, `receipt` or
  `security` card. URL tracking-parameter stripping and SHA-256 digests are computed locally,
  the inbound argument is redacted before the `callbacks` row is written, and delivery runs
  under `zero_retention`, wiping the in-memory buffer afterwards — no plaintext lands in any
  database file.
- `official_channel` (`popopx_official_channel`): a read-only broadcast channel on
  `popopx.channel.enc.v1`, preloaded with 3 welcome broadcasts. A subscription sends only the
  channel card and sealed envelopes; there is no subscriber roster or membership table, and
  the subscription itself writes no subscription record (the gateway's generic inbound
  callback log is the same as for any text message). Key rotation uses `ku` frames, and a new
  subscriber picks up the handover sealed under the epoch-1 key.
- `booking_concierge` (`popopx_booking_concierge`, card title 「智能会议室与日程预约演示服务号」):
  a two-level menu (3 top items, 3/3/2 children — 8 leaves) driving the full
  `availability_query → slot_options card → booking_confirm → booking_receipt` flow. Every slot
  button carries a 15-minute HMAC-signed offer token; picking one returns a `receipt`-style
  signed receipt card (room, slot, merchant confirmation id, receipt fingerprint, validity),
  and the button on it hands the voucher to a `security` card for verification. The queried
  date, tokens and receipt fingerprints never touch disk, and delivery runs under
  `zero_retention`. A deterministic demo merchant is built in (weekday slots 09/11/14/16 at
  two rooms, plus 10/15 for a schedule coordinator); setting
  `POPOPX_BOOKING_WEBHOOK_URL` + `POPOPX_BOOKING_WEBHOOK_SECRET` switches to the standard
  Webhook Adapter — requests carry `X-Popopx-Timestamp` and `X-Popopx-Signature`
  (HMAC-SHA256(secret, timestamp + "." + body)), answers must be signed too, and an unsigned
  merchant answer is refused as `adapter_signature_invalid`. The phone client needs no change.

Manage and activate with `python -m presets` (from `gateway/`, reading the same `.env` /
`POPOPX_ENV_FILE`):

```bash
cd gateway
python -m presets list                                                # four entries (one not activatable) and their dependency status
python -m presets activate utility_service                            # store the menu only, push to nobody
python -m presets activate utility_service --push                     # optional: push to every follower with a session (billed per menu_push)
python -m presets activate official_channel --relay smp1.example.com  # create the channel and record a relay
python -m presets activate booking_concierge                          # the meeting-room booking demo menu
```

Activation is a database write and nothing else: it starts no node link, registers no worker
and binds no port, so running it while the service is up is safe. On an interpreter without
`cryptography`, `official_channel` refuses to activate with a named `CryptoUnavailable` rather
than degrading to plaintext broadcasts.

## Open service catalog and anonymous usage metering

`gateway/marketplace/` is the catalog layer between third-party services and the gateway. It
adds no plugin and touches no phone protocol:

- **Service descriptor**: `popopx.service.manifest.v1` is a closed vocabulary (`service_id`,
  name, `category` ∈ translation/media/booking/ai_tool/utility/other, capability tags,
  `pricing` ∈ free/per_call/subscription, `api_version`, optional `endpoint` and Ed25519
  public key). One extra key is refused as `field_unknown`, so a caller identity or a webhook
  body has nowhere to go. The catalog identity is the canonical-JSON SHA-256 of that manifest
  (`manifest_hash`); the optional signature verifies against the manifest's own key, which
  proves key possession only, and refuses by name as `crypto_unavailable` when `cryptography`
  is missing instead of pretending it verified.
- **Browsing is public and published-only**: `GET /api/catalog/services` (filtered by
  `category` / `pricing` / `query` / `limit`) and `GET /api/catalog/services/{service_id}`
  (manifest included) need no token, but return `published` rows only; drafts, pending
  reviews, rejects, suspensions and tombstones are 404/absent for an anonymous caller.
- **Review lifecycle**: `draft → pending_review → approved → published`, with `rejected`
  (reason required, resubmittable) and `suspended` off a published row. The owner calls
  `POST …/{service_id}/lifecycle` (`action=submit`); the operator calls `…/review` with the
  root token (`approve`/`reject`/`publish`/`suspend`), and `GET /api/v1/admin/catalog/services?status=`
  is the review queue. The lifecycle subsection under "Secrets at rest…" has the details.
- **Writes are loopback-only by default**: `POST /api/catalog/services` (register/replace),
  `DELETE …/{service_id}` (deregister, soft delete), `POST …/{service_id}/usage` (record one
  call) and `GET …/{service_id}/usage` (export the summary) each require a management
  credential (root, a `pxa_` token, or a `pxs_` token bound to the same `service_id`) *and*
  a loopback `request.client.host`, otherwise `403 local_writes_only`;
  `POPOPX_CATALOG_LOCAL_WRITES=0` is the documented relaxation for deployments behind a
  reverse proxy. A deregistered service leaves the public browse, but its historical usage
  summary stays readable.
- **Anonymous metering**: the `usage_meter` ledger has exactly five columns — `service_id`,
  window start, status code, call count, last update. The request body is a closed four-key
  table (`service_id` / `status_code` / `cost` / `enforce_quota`); identity-shaped fields
  (`contact_id`, `queue_address`, `pairwise_uid`, `prompt` and 15 more names — 19 in all) are
  refused by name as `identity_field_refused` before any write, instead of being silently
  dropped — "believed anonymised" is more dangerous than "refused". Each call sums the current
  window inside the same transaction; over quota answers `allowed:false` and records nothing;
  `cost` records several calls at once; the summary exports by window and status code, and
  stays readable after the service is deregistered.
- Beside the "service catalog & metering" panel (register, browse, detail, record a call,
  summary), this batch adds a "review & publish" panel (pull the queue by status, submit /
  approve / reject / publish / suspend) and a "service tokens" panel (mint, list, revoke,
  audit); their API table lines up with the catalog and token routes, and the route-drift
  checks stay green in both directions.

## Open workflow and DAV connectors

All four connectors ship disabled and need configuration first; the console's
"Workflows & DAV" panel is their management surface.

**`workflow_webhook` (Node-RED / Activepieces)**
- Outbound: each subscription gets its own signing key (shown once). Every delivery carries
  `X-PPX-Timestamp` and `X-PPX-Signature: sha256=<hex>` over `timestamp + "." + body`, and only
  the event scopes ticked on the subscription are sent. Public targets must be HTTPS, metadata
  addresses (`169.254.169.254` and friends) are always refused, private/loopback needs explicit
  `allow_private`, and repeated failures back off exponentially and open a 15-minute circuit
  after 8 failures.
- Inbound: `POST /api/v1/workflows/trigger` with `X-PPX-Workflow-Token`; tokens expire, can be
  revoked, and are scoped to `message.send` / `approval.request`. Any request carrying an
  `action` (or `approval.action`) is forced into a human-confirmation card regardless of
  `kind`; the action is only emitted back to subscribers as an `approval.decided` event after
  a person approves.
- Standalone semantics: with no node connected (`node_connected:false`) an inbound trigger no
  longer answers 502. It still authenticates the token, checks the scope, evaluates the
  plugin/billing gate, writes the text to the local `outbox` (or the approval card frame plus
  the `workflow_approvals` row), and answers HTTP 202 with `status:"queued_local"` (text) or
  `status:"pending_approval"` (approval), `delivery_mode:"standalone_gateway"` and
  `queued:true`. A connected node that accepted the frame yields HTTP 200,
  `delivery_mode:"popopx_node"` and `status:"delivered"` / `"pending_approval"`; only when
  neither sent nor queued does the gateway answer 502 and refund. Offline integration and
  standalone deployments therefore get an explicit state instead of a queue success reported
  as a delivery failure.
- Redacted audit: inbound/outbound calls and subscription/token operations write
  `connector_audit` rows containing time, direction, action, source, scope, status code,
  outcome and latency — never the URL, body or key.

**`carddav_connector` (address book)**
- `POST /api/v1/plugins/carddav/query` requires a keyword and returns at most 5 records; the
  address book is never cached. Fields are limited by an allowlist (default
  `FN,ORG,TITLE,TEL,EMAIL,CATEGORIES`); `NOTE`, `ADR`, `BDAY`, `PHOTO` and other private
  properties are stripped at parse time, and home phone/email are not exposed just because a
  property name was allowlisted.
- `PUT /api/v1/plugins/carddav/config` stores the endpoint and allowlist;
  `POST .../probe` performs one CardDAV `PROPFIND`.

**`caldav_connector` (calendar)**
- `POST /api/v1/plugins/caldav/freebusy` returns the busy/free intervals in a time window.
  `SUMMARY`, `DESCRIPTION`, `LOCATION`, `ATTENDEE` and `ORGANIZER` are dropped at parse time;
  the response only carries `busy`/`free` intervals and the `可预约` label. Windows are capped
  at 31 days and slots at 15–240 minutes.

**`slack_discord` (Slack / Discord outbound)**
- Seven admin routes: `GET /status`, `GET|POST /workspaces`, `PATCH|DELETE /workspaces/{id}`,
  `POST /send`, `GET /audit`. The gateway stores no message history and learns no Slack or
  Discord identity; the text exists only in the request body and the one outbound POST, and
  the durable trace is the action, outcome and HTTP status code.
- The webhook URL is itself a bearer credential (the path is the secret), so the console only
  ever sees the host. With `POPOPX_VAULT_KEY` set, both the URL and the per-workspace signing
  secret are stored as `vault1:` ciphertext. Each workspace receives its own HMAC-SHA256
  secret once at create/rotate time; every delivery carries `X-Popopx-Timestamp` and
  `X-Popopx-Signature: v1=<hex>`, the same shape as the alert intake.
- Delivery goes through `connectors.request_pinned`: no redirects, no proxy, DNS checked
  before connecting. Public targets must be HTTPS on a Slack/Discord webhook host;
  `allow_private` is only for an operator-run loopback receiver, and LAN addresses are refused
  because the webhook bearer token would leave in clear text.
- Metered as `slack_discord_event`; a failed delivery is refunded and audited. The offline test
  covers signing, charging/refund, workspace updates and audit against a local HTTP receiver,
  but **no real Slack or Discord workspace has been contacted**.

## Commercial connectors: payments, commerce orders, docs/sheets sync

The three adapters under `gateway/connectors/` add no plugin and change no phone protocol; the
console's "Commercial connectors" panel is their management surface. All three only write to
the database and sign locally; the one outbound path (docs push) goes through
`app.connectors.request_pinned` (no redirects, no proxy, DNS checked before connecting). The
two inbound webhooks are **public** routes — a payment provider or a shop does not hold the
operator's token, so the request signature *is* the authentication.

**Payments (`payment_adapter`)**
- `POST /api/v1/connectors/payment/checkout` builds a "支付确认" card: amount and currency,
  POPX-CP credits or a subscription plan, an expiry, and a button that opens the merchant's
  hosted checkout. A session holds only those facts plus an optional internal `contact_id` —
  there is no column for a name, PAN, expiry date, CVV or billing address, and the card body
  says so ("this service does not store card numbers, expiry dates or CVVs"). At least one of
  credits/plan is required (`settlement_required`).
- `POST /api/v1/connectors/payment/webhook` takes the provider's settlement event:
  `Stripe-Signature` (`t=<seconds>,v1=<hex>`) or `X-Popopx-Signature` (`t=<ms>,v1=<hex>`),
  HMAC-SHA256 over `timestamp + "." + exact bytes`. The timestamp is inside the signed bytes,
  so a delivery outside the five-minute window is `signature_stale`. The event id is the
  primary key of `payment_events`, and the POPX-CP grant is keyed by the **session** id, so a
  provider retrying with a fresh event id still gets `credits_granted: 0`. Success events grant
  credits or activate the plan; failure events only mark the session `failed`; an amount or
  currency mismatch is `payment_mismatch`.
- `POST /api/v1/admin/connectors/payment/refund` needs **two credentials**: the root admin
  token and an HMAC of the exact body under `POPOPX_PAYMENT_WEBHOOK_SECRET`
  (`X-Popopx-Signature`). Full and partial refunds return a "退款回执" card; POPX-CP comes back
  through `BillingService.clawback` — a consume clamped at the balance, not a negative grant —
  and the receipt records both the proportional ask and what the balance could actually
  return. Three read routes (session list/detail, refund list) feed the console.

**Commerce orders (`commerce_adapter`)**
- SKU registration/sync (id, name, price, stock status; re-registering replaces) and a standard
  product card; the list hides inactive SKUs unless `include_inactive=1`. Creating an order
  returns a `pending_payment` order, the product card and a `pxaa1.` receipt minted by
  `ActionApprovalGate`; the receipt is bound to this order's task id.
- `POST .../orders/{order_id}/confirm` must present that receipt: missing, forged or
  cross-order receipts are refused before anything is popped or executed
  (`approval_refused` over HTTP, with the gate's own `receipt_mismatch` in the detail), and a
  genuine one is consumed exactly once.
  Settlement arrives from two paths: the payment adapter's reconciliation hook (matched by
  `order_id`) or a signed Shopify/WooCommerce webhook; only then does the order move from
  `pending_payment` to `paid`. `fulfill`/`refund` follow the one-way machine
  `paid → fulfilled → refunded`, `pending_payment → cancelled`; an out-of-order move is
  `order_status_transition`.
- `POST /api/v1/connectors/commerce/webhook`: Shopify signs with `X-Shopify-Hmac-Sha256`,
  WooCommerce with `X-WC-Webhook-Signature`, both base64 HMAC-SHA256 over the exact body.
  Neither carries a timestamp, so deliveries are deduplicated by delivery id in
  `commerce_events`, and one-way transitions mean a replayed body cannot move an order twice.
  The parser reads only the order reference and the topic/status; names, addresses and phone
  numbers in the body never enter the parse path and have no column to land in.

**Docs/sheets sync (`docs_adapter`)**
- A receiver (`google_sheets` / `notion` / `generic`) is just a kind, a URL and a signing
  secret; with `POPOPX_VAULT_KEY` set both URL and secret are stored as `vault1:` ciphertext,
  and the list route never returns the secret. The host must appear **exactly** in
  `POPOPX_CONNECTOR_ALLOWED_DOMAINS` (bare hosts only — schemes, wildcards and credentials are
  refused when the config loads), and every push/pull re-checks the stored URL against the
  list.
- `POST .../receivers/{receiver_id}/push` strips PII **unconditionally** from booking receipts,
  form tallies and metering summaries: keys named `email`/`phone`/`card_number`/`address`/`cvc`
  are dropped whole, and values are scrubbed by shape (e-mail, phone, 13–19-digit card runs,
  18-character id numbers) before the payload is serialised, signed
  (`X-Popopx-Timestamp` + `X-Popopx-Signature` over `timestamp + "." + body`) and sent; a
  non-2xx answer is recorded as `docs_push_rejected`.
- `POST .../receivers/{receiver_id}/pull` reads a structured document
  (`{"menus":[{title, entries:[…]}]}` or a flat `{"entries":[…]}`), runs the same PII filter,
  and builds the two-level dynamic menu the client accepts (at most 3 top items, 5 sub-items
  each, 80-character titles); a larger shape is `docs_menu_invalid`, entry URLs face the same
  allowlist, and the menu is handed to `menu_sink`.
- `docs_sync_log` stores the receiver id, time, direction, entry count and a status word —
  never the entries, the body or the URL.

Only three keys are involved: `POPOPX_PAYMENT_WEBHOOK_SECRET`,
`POPOPX_COMMERCE_WEBHOOK_SECRET` (the matching webhook answers `webhook_not_configured` when
unset) and `POPOPX_CONNECTOR_ALLOWED_DOMAINS`. Of this batch's 19 routes, every one except the
two webhooks uses the unified admin credential, and the refund route additionally requires root.

## Secrets at rest, scoped tokens and signed alert intake

All three controls leave an existing deployment unchanged: the vault and the alert signature
switch on only when their environment key is set, and scoped tokens are a second credential
path beside the root token. The root token stays unstored and behaves exactly as before.

**Secrets at rest (`POPOPX_VAULT_KEY`, `gateway/app/vault.py`)**
- A 32-byte operator key (64 hex or 44 base64 characters, `openssl rand -hex 32`). When set,
  `eco_sessions.secret_hex`, `channels.identity_sec_b64url`, `channel_epochs.key_b64url`,
  `workflow_subscriptions.secret`, `dav_endpoints.password` and
  `slack_discord_workspaces.{webhook_url,secret}` are sealed with HKDF-SHA256 and
  ChaCha20-Poly1305 before they reach SQLite. The AAD binds `table|column|subject`, so moving
  a ciphertext to another row fails to decrypt. Sealed values carry a `vault1:` prefix;
  unprefixed values are read as plaintext, so enabling the key needs no downtime.
- `python3 -m app.main --migrate-secrets` seals existing plaintext idempotently and prints a
  `sealed/skipped/errors` report per table/column, exiting 1 on any error. **The key belongs
  to the operator**: losing it makes every sealed channel, session and connector credential
  unreadable; it is not derived from `POPOPX_ADMIN_TOKEN`, and it must not live in the same
  backup as the database directory. Without the `cryptography` wheel, an enabled key raises
  `VaultUnavailable` at the write/read boundary instead of falling back to plaintext.
- A placeholder key — one repeated byte, or a short repeated unit such as `passwordpassword…`
  — is refused when `POPOPX_ENV=production` and only appended to the boot warnings in
  development: every secret sealed under a guessable key is recoverable from the template that
  produced it. `POPOPX_VAULT_KEYS_OLD` entries are exempt, because they are read-only and
  refusing one would strand ciphertext mid-rotation.

**Scoped admin tokens (`gateway/app/admin_auth.py`, four `/api/v1/admin/tokens*` routes)**
- The root token still comes from `POPOPX_ADMIN_TOKEN` and is never stored. A minted `pxa_…`
  token stores only its SHA-256 and a 16-character prefix; the plaintext appears once in the
  `POST /api/v1/admin/tokens` response. The scope grammar has exactly three forms: `*`,
  `core:<resource>:ro|rw`, `plugin:<id>:ro|rw`. `core:admin` is not grantable, so a leaked
  scoped token cannot mint a wider one. `ro` allows only `GET`/`HEAD`; every other method
  needs `rw`. `expires_in_days` is optional and bounded to 1–3650.
- `GET /api/v1/admin/tokens` lists metadata (prefix, scopes, created/last-used/expiry, revoked),
  `DELETE /api/v1/admin/tokens/{token_id}` revokes, and
  `GET /api/v1/admin/tokens/audit?limit=` reads the audit. All four are root-only: a scoped
  token gets 403.
- Middleware maps plugin paths through `PLUGIN_SPEC.url_prefix` to `plugin:<id>`; an unknown
  plugin prefix is root-only. Core paths map from their first segment; `/api/v1/admin/*` is
  always root-only. Missing/unknown/revoked/expired credentials are 401, an insufficient scope
  is 403. Root-token requests are not audited; scoped requests record `used`/
  `scope_denied`/`revoked` with the status code, keeping the latest 5000 rows. The console's
  "API tokens" panel is the management surface for these four routes.

**Service-scoped tokens (`gateway/security/scoped_acl.py`, `pxs_…`, four `/api/v1/admin/service-tokens*` routes)**
- A second fine-grained credential beside `pxa_…`: each token serves **exactly one `service_id`**,
  and its scope is the closed six-tuple `catalog:read` / `catalog:write` / `plugin:invoke` /
  `channel:publish` / `booking:manage` / `metering:read`, with read and write fully separate
  (`catalog:read` never implies write and vice versa). `plugin:invoke` requires a non-empty
  `allowed_plugins` allowlist, which may only appear with it; `service_id` follows the catalog
  id rule (lowercase, 2–64 characters, address shapes refused). The admin-token `*` and
  `core:*` scopes do not exist here.
- The database holds only the SHA-256 and a 16-character prefix; the plaintext appears once in
  the `POST /api/v1/admin/service-tokens` response. `GET` (list), `GET …/audit?limit=` and
  `DELETE …/{token_id}` are root-only, and revocation is instant: the next request is 401,
  with no restart.
- The middleware decides before the route runs: plugin paths go through `allowed_plugins`
  (an unmounted prefix is `unknown_plugin`, never a wildcard); `/api/catalog/*` maps by method
  to the read or write scope, and a `service_id` in the path must equal the token's own
  (`foreign_service`); `POST /api/catalog/services` is re-checked in the handler, and a denial
  there is audited too; channel create / URI change / rotation need `channel:publish`; card
  settlement needs `booking:manage` (the settlement target is left empty in the audit because
  a card id can embed contact hints); `/review` is `operator_only` for every service token.
  An insufficient scope is uniformly `403 insufficient_scope`. The two public catalog `GET`s
  stay backward compatible: anonymous callers still get 200, and only a dead credential earns
  a 401.
- The `service_token_audit` table has exactly eight columns (`token_id`, `service_id`,
  `target`, `action`, `outcome`, `reason`, `created_at_ms` and an autoincrement `id`), records
  only allow/deny verdicts, sanitises targets by shape (address-shaped ones are dropped) and
  keeps the latest 5000 rows — no column can hold a caller, a request body or a raw path. The
  console's "service tokens" panel is the management surface for these four routes.

**Catalog review lifecycle (`marketplace/store.transition()`, the `/lifecycle` and `/review` catalog routes)**
- The state machine is closed: `draft → pending_review → approved → published`, plus
  `rejected` (a reason is mandatory, ≤280 characters, stored in `status_reason`, resubmittable)
  and `suspended` (from published; public browse and detail stop returning it at once). An
  action outside the transition table is `409 transition_invalid`, an unknown action is
  `400 action_invalid`, and a duplicate submit is refused by the same table.
- The public `GET /api/catalog/services` returns `published` only (that is the one visible
  behaviour change: before, there was no status concept and every row was browsable), and the
  detail route answers drafts/rejects/suspensions/tombstones with 404 — an anonymous caller
  cannot tell "never existed" from "not listed". The root token reads the review queue through
  `GET /api/v1/admin/catalog/services?status=` (without `status`: every non-removed row); a
  service token sees only its own row.
- Loopback + management-token registration is unchanged (no `initial_status` still means
  `published`); `initial_status=draft` creates a draft. Rows registered by a service token are
  **always `draft`**, quota fields are operator configuration (`quota_operator_only`), and
  while a row is pending review a replace from either side is `409 status_locked`. The
  `catalog_services` v2→v3 upgrade rebuilds in place: `active` reads as `published`, usage
  counters and manifest hashes survive (11 self-test checks pin that migration).

**High-risk action approval (`gateway/presets/action_approval.py`, no HTTP route)**
- Before an order confirmation, subscription change or sensitive outbound call, service-account
  code calls `ActionApprovalGate.request()` to build a `popopx.agent.task.v1` confirmation card
  (`::POPOPX_AGENT::v1::` + canonical JSON) and mint a `pxaa1.` receipt:
  b64url(canonical claims) + "." + b64url(HMAC-SHA256). The claims bind the task, the service,
  the action, a one-shot nonce and a 5-minute expiry; the receipt goes only to the requester,
  and pending state lives in process memory only.
- Only a receipt verified by this module releases the action: pop the pending entry, execute,
  then wipe, so one receipt releases exactly once. Replayed, expired and post-restart receipts
  are `receipt_not_pending` / `receipt_expired` and the action never runs. The client-side
  receipt is an Ed25519 device signature whose public key travels inside it, so the server
  cannot use it to authenticate the user; the gateway therefore verifies the HMAC receipt it
  minted itself — the module docstring says this outright instead of pretending to verify a
  device signature.
- Temporary payloads and nonces are wiped on confirm/deny/cancel/expiry, and the database gains
  exactly one settings row (the HMAC key); a whole-database byte scan proves the request body
  never reaches disk. It is a library, not a menu: `python -m presets list` shows the fourth
  entry, but `activate` does not offer it.

**Signed alert intake (`POPOPX_ALERT_WEBHOOK_SECRET`, `alert_ops_plugin.py`)**
- When set, `POST /api/v1/plugins/alerts/webhook` requires, after the shared
  `POPOPX_ALERT_WEBHOOK_TOKEN`, both `X-Popopx-Timestamp: <unix seconds>` and
  `X-Popopx-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>`. A timestamp
  outside ±300 seconds is refused, and so is a (timestamp, signature) pair already seen in the
  process-local replay cache. The HMAC is checked before the cache is written, so forged
  requests cannot evict a genuine signature; the comparison is constant-time.
- The cache is a 2048-entry OrderedDict **inside one process**; a multi-process or multi-instance
  deployment accepts a replay per process unless a shared deduplicator sits in front. The
  signature is mandatory: with the secret configured, an unsigned request is 401 and never
  falls back to "shared token only".

## Encrypted runtime config and the node pool

Operator-editable settings — the payment/commerce/booking webhook URL+secret, the connector
domain allowlist, the alert token/secret/severity/keywords and the SMP/XFTP relay pool — can
be sealed into the database and changed from the console without editing the env file or
restarting the process. Six keys are deliberately **not** in this surface and stay in the
`0600` env file only: `POPOPX_VAULT_KEY`, `POPOPX_ADMIN_TOKEN`, `POPOPX_DB_PATH`,
`POPOPX_PUBLIC_BASE_URL`, `POPOPX_ALLOWED_HOSTS` and `POPOPX_TRUSTED_PROXIES`; the writer
refuses them by name (`runtime_config_refused`).

**Storage (`gateway/app/runtime_config.py`, schema v6)**
- Values are sealed with AES-256-GCM in a separate `rc1:<key-id>:<b64url(nonce||ct||tag)>`
  envelope: its own HKDF salt/info, AAD bound to `scope|name` with length prefixes, and the
  same operator key. The field vault's `vault1:`/`vault2:` rows are untouched; old vault keys
  stay readable through `POPOPX_VAULT_KEYS_OLD`. Without the key the PUT route answers 503 and
  `write_enabled` is false — it never falls back to plaintext.
- `runtime_config_audit` records actor, action (`set`/`clear`), scope and name plus a
  count-shaped detail — never a value. Clearing a field deletes its row rather than storing an
  empty string.

**Precedence (`gateway/app/node_pool.py`)**
- Per protocol: an explicit `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` value in the `0600` env
  file wins, then the encrypted vault row, then the compile-time preset. An explicit **empty**
  value means "the gateway does not manage this protocol" and never falls through; an invalid
  explicit value fails the boot; a stored vault row that cannot be opened fails closed and
  never falls back to the preset (the status view then reports `source=vault` with an error).
- `smp://<key>=@host[:port]` entries are space-separated; commas within one entry list
  alternate hosts. Duplicates are refused, and no error message ever echoes a URI. Public
  status shows node/host counts and a masked `sha256:ab12…ef90` key fingerprint — never a
  host, key or auth token.

**Hot switch (`agent_bridge`)**
- `cmd_get/set_smp_servers` and `cmd_get/set_xftp_servers` run probe → set → read-back
  compare over the node's ws seam. The comparison is on parsed fields (key fingerprint, host
  tuple, port, auth presence/hash), not raw spelling, and the result is one of `applied`,
  `pending` (node not connected), `partial`, `failed` or an honest
  `unsupported_protocol` / `unsupported_operator_managed` / `unsupported_no_servers` /
  `unsupported_active_user_mismatch`. A connect event re-applies a pending pool.
- `NodeCommandError` messages pass through `redact_node_uris`, which replaces every
  `smp://`/`xftp://`/`ntf://` token with `<redacted-node-uri>` before it can reach a log,
  an HTTP error body or the console.

**Console (运维 → 加密配置) and API**
- `GET /api/v1/admin/runtime-config` describes fields by name with per-field `source`
  (`env`/`vault`/`preset`/`none`), `configured`/`stored` flags, node/host counts, masked
  fingerprints and the apply state; `PUT` accepts `{"values": {NAME: "…"}}`. Both are
  root-only; a scoped token gets 403.
- The panel is write-only: inputs are never populated from the server (a saved secret shows
  only a "stored" chip), saving trims the draft and sends `""` only for a field already
  stored (which clears it).

**Build preset (`scripts/build/inject_node_pool_preset.py`)**
- `--smp/--xftp` values render the XOR+base64 blob committed in
  `gateway/app/node_pool_preset.py` (`--format blob` or `python`). This is obfuscation, not
  secrecy; the public repository's default build carries only the
  `smp://AAAA…@example.invalid` placeholder, which is reported as `placeholder` and never
  dialed.

**Staging preflight**
- `scripts/staging/staging_preflight.py --require-node-pool` reads the vault read-only,
  applies the same three-layer precedence, and fails unless at least one protocol resolves to
  a usable pool; placeholder and invalid pools are errors and findings never quote a URI.

## Typical operations

Every `/api/v1/` call takes a credential: the root admin token in a header (a `?token=`
query parameter is also accepted), a scoped `pxa_…` token minted at
`POST /api/v1/admin/tokens`, or a `pxs_…` service token from
`POST /api/v1/admin/service-tokens`. Four spellings are accepted everywhere —
`x-admin-token`, `X-Popopx-Admin-Token`, `Authorization: Bearer` and `?token=` — and a scoped
token without the required scope gets 403 rather than 401 (`admin_auth.py:205`). The one
deployment-visible exception is `privacy_sso`'s device-facing route, whose device secret is
also read as a bearer credential (`privacy_sso_plugin.py:1522`); `alert_ops`' webhook keeps
its own shared token (`alert_ops_plugin.py:1216`). The console sends all three header spellings
at once (`gateway/app/static/index.html:18619`–`:18621`) so one token works whichever route it
lands on.
Field names below are the ones the handlers read.

```bash
TOKEN=$(grep '^POPOPX_ADMIN_TOKEN=' .env | cut -d= -f2-)
API=http://127.0.0.1:8080
CHANNEL_ID=ch_1a2b3c4d                                # replace with a real id from `GET /api/v1/channels`

curl -s $API/healthz | python3 -m json.tool     # public: ok, node_connected, service_id, version

# 1. Redeem a POPX-CP voucher code into the account balance
curl -s -X POST $API/api/v1/vouchers/redeem -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"code":"POPX-CP-...","redeemed_by":"operator-a"}'

# 2. Push the configured bottom menu to every follower, or to a subset
curl -s -X POST $API/api/v1/menu/push -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{}'
curl -s -X POST $API/api/v1/menu/push -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{"contact_ids":[3,7]}'

# 3. Send a plain, uncharged text to one follower (the escape hatch when a plugin is fused)
curl -s -X POST $API/api/v1/send/text -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{"contact_id":3,"text":"maintenance at 02:00 UTC"}'

# 4. Rotate a paid channel's key material (epoch increments; Ed25519-signed envelope)
curl -s -X POST "$API/api/v1/channels/$CHANNEL_ID/rotate" -H "X-Admin-Token: $TOKEN"

# 5. Plugin state
curl -s $API/api/v1/plugins -H "X-Admin-Token: $TOKEN"
curl -s $API/api/v1/plugins/alert_ops/status -H "X-Admin-Token: $TOKEN"

# 6. Opaque invite links: service-account card or zero-knowledge channel, QR by default
curl -s -X POST $API/api/v1/invite-links -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{}'
curl -s -X POST $API/api/v1/invite-links -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"kind":"channel","channel_id":"'"$CHANNEL_ID"'"}'
curl -s "$API/api/v1/invite-links/audit?limit=20" -H "X-Admin-Token: $TOKEN"
```

The fields to share are `contact_link` (service account) and `invite_link` (channel), shaped like
`https://popopx.chat/i/v1/<Base64URL>`: the raw connection URI is sealed in a
ChaCha20-Poly1305 envelope, and neither the link nor `qr_svg` contains the `smpN.popopx.chat` relay
host. `contact_address` / `public_uri` are kept verbatim and shown only under the console's
"高级诊断：查看原始协议地址" fold. The format key is a **published constant** (HKDF-SHA256 over
the published IKM), so what this protects is link previews, screenshots and casual forwarding, not
confidentiality against someone who reads the source. `POST /api/v1/invite-links` seals only URIs
the gateway owns — it ignores a `uri` in the body, which would otherwise make it a phishing
oracle signing somebody else's string under the `popopx.chat` domain; the response carries
`link`, `masked`, `created_at_ms`, `cached` and `qr_svg`. `GET /api/v1/invite-links/audit` lists
only generation time, kind, subject id and a 10-character prefix: the audit table has no column
able to hold a full ciphertext or a raw URI.

`POST /api/v1/channels/{channel_id}/rotate` takes `expires_at_ms`, `revoke_previous` (default
true) and `notify_members` (default true), and it is charged `key_rotation` **per member** —
rehearse on a small channel, not on 4 000 members. A send reports `queued` only when the node
accepted the command. A refusal is a 502 `node_refused` carrying the node's own reason under
`node_error`; a missing follower is a 400 `unknown_contact`, checked locally before the node is
asked at all.

## Privacy runtime: data lifecycle and compute authorization

`gateway/app/data_lifecycle/` turns "how long may a byte live" into three auditable policies;
`gateway/app/compute/` turns "which machine may compute" into a default-deny authorization chain.
Neither changes the zero-knowledge channel protocol or any existing service-account route.

Retention policies (`GET /api/v1/data-lifecycle/policies`; the built-ins are virtual constants,
so a read writes nothing):

| policy_id | behaviour | what reaches the database |
| --- | --- | --- |
| `zero_retention` | the body lives only in the gateway process; `ZeroRetentionBroker` pops the entry before calling the delivery sink and overwrites the buffer in `finally` | audit rows only: task id, principal, tool, mode, action, status code, timestamp |
| `ephemeral` | a task row plus a state row expiring after `temporary_ttl_seconds` (60–2592000, default 3600); `sweep_expired` deletes the state and its temporary attachment | task metadata, state JSON, attachment pointer, gone at expiry |
| `user_owned` | the content stays on the user's device; a payload handed to the call is dropped | a `device_only` metadata row |

`PUT /api/v1/data-lifecycle/policies/{policy_id}` can adjust TTLs but the **mode is immutable**:
`zero_retention` cannot be turned into a storing tier. Custom ids accept lowercase letters,
digits, `_` and `-`. `POST /api/v1/data-lifecycle/erase` takes `task_id`, `workspace_id` or
`scope: "expired"`, and erasure is idempotent; a zero-retention task has no row, so the erase
hits the in-memory buffer. Temporary attachments are removed only through `TempArea`: a 0700
directory, 0600 files, and a path that must resolve inside the root — a stored path cannot
direct a delete at `/etc`.

`app/data_lifecycle/audit.py` accepts a fixed field set: `payload=` or `detail=` is a
`TypeError`, and the table has no column that could hold a body, file content or key. pytest
scans every `*.db*` file byte-wise and plants an ephemeral state that *does* reach disk, proving
the scan finds what it should.

The compute registry (`GET /api/v1/compute/nodes`) distinguishes `personal_node` from
`dedicated_worker`: the capability profile accepts only `cpu_cores`, `memory_mb`, `gpu`,
`labels` and `max_concurrent_tasks`, and an unknown key is a validation error rather than being
silently dropped. Health is derived from `last_heartbeat_ms`: ≤90 s `healthy`, ≤300 s
`degraded`, then `offline`, and `unknown` before the first beat; registration is an operator
action, and `POST /api/v1/compute/nodes/{node_id}/heartbeat` **never** registers a new node.

`POST /api/v1/compute/allocate` refuses in a fixed order: malformed request 400 → unknown
workspace/node id 400 → unknown policy 400 → unregistered node 404 → node that never
heartbeat 409 → node `degraded`/`offline` 409 → undeclared capability 403 → bad task id 400 →
missing approval 403 → gateway without an approval key 503 → a token that is tampered,
expired, already consumed or bound to another task/workspace/node/capability 403/409 → at
capacity 409; only then is an `active` row written to `compute_allocations`. Approval is a
signed one-shot `pxca1.<payload>.<hmac>` token minted at `POST /api/v1/compute/approvals`:
HMAC-SHA256 over a domain separator and the canonical payload, bound to
task/workspace/node/capability with its own TTL, stored `pending` and consumed exactly once
with the allocating principal's name. The old `{"approved": true, "approval_id": "…"}` object
is not read at all — its every spelling lands on `approval_required`, like a missing token.
Every refusal lands in `compute_audit` with a named reason and the principal, without copying
the request body. `POST /api/v1/compute/workspaces/{workspace_id}/cleanup` releases
allocations by workspace.

Scoped tokens can now say `core:data-lifecycle:ro|rw` and `core:compute:ro|rw`: resource names
allow hyphens, matching the URL segment. There is no HTTP registration endpoint yet —
registration is the operator-side `registry.register_node` call; `allocate` records the
control-plane decision and does not dispatch a task to the node, whose execution path remains
the plugin/node layer.

## PAP: cross-product scheduler

The gateway is also the hub for **PAP v1** (POPOPX Agent Protocol), the signed-task
protocol shared with `bot-studio`, `mac-node` and `client`. The normative specification —
envelope fields, canonical JSON, the signing preimage, the replay/idempotency rules and a
pinned byte-exact test vector — lives in [`docs/PAP-PROTOCOL-V1.md`](docs/PAP-PROTOCOL-V1.md)
(中文版 [`docs/PAP-PROTOCOL-V1.zh-CN.md`](docs/PAP-PROTOCOL-V1.zh-CN.md)).

- **Envelope**: exactly nine top-level keys (`pap_version` `"1.0"`, `task_id`,
  `source_product`, `target_capability`, `payload`, `issued_at`, `expires_at`, `nonce`,
  `signature`); unknown fields are refused by name, floats are refused because they have no
  portable canonical spelling, and the payload is capped at 64 KiB canonical / depth 12.
- **Signature**: Ed25519 over `b"popopx.pap.v1\n"` + the canonical JSON of the envelope
  without `signature` (sorted keys, `,`/`:` separators, UTF-8, `ensure_ascii=False`). Public
  keys are 32 raw bytes in unpadded base64url, signatures 64; the registry stores the key
  and a `sha256:<32 hex>` fingerprint, never any other key material. A tampered dispatch is
  refused **before any row is written**.
- **Registry (`POST /api/v1/pap/register`)**: an agent publishes product, capabilities,
  endpoint and key; registering an existing `agent_id` again *is* the heartbeat and resets
  its failure counter, while product and key are immutable (`409 agent_identity_conflict` —
  rotate by registering a new id). Endpoints must be `https` (plain `http` only on loopback
  or private networks), carry no credentials and no fragment.
- **Capability view (`GET /api/v1/pap/agents`)**: health is derived, never stored —
  ≤90 s `healthy`, ≤300 s `degraded`, then `down`; the circuit opens after 3 consecutive
  delivery failures and closes on a success or a fresh registration. Routing is by
  capability, ordered fewest-failures → least-loaded → freshest-heartbeat → `agent_id`.
- **Dispatch (`POST /api/v1/pap/dispatch`)**: for push agents the scheduler tries up to 3
  capable agents and delivers the **complete signed envelope, unmodified** (headers
  `X-Popopx-Pap-Version` and `X-Popopx-Pap-Task`); one agent's fault falls through to the
  next. A `transport: "pull"` agent is never dialled: the task is parked `queued` for it.
  Idempotency is
  `task_id` + the SHA-256 of the request core (`source_product`, `target_capability`,
  `payload`); the nonce ledger is keyed `(source_agent_id, nonce)` so a captured envelope
  replays as a no-op and the same nonce on different bytes is `409 replayed_nonce`. A
  `delivery_failed` task accepts a fresh envelope as a retry (≤8 total attempts); tasks flip
  to `timed_out` lazily when read past `expires_at` — there is no sweeper and no timer.
- **Callbacks (`POST /api/v1/pap/callback`)**: the result is a second signed envelope
  targeting the reserved `pap.callback` capability, signed by **the task's target agent**;
  completion is once-only, an identical duplicate is idempotent (`duplicate: true`), a
  different verdict afterwards is `409 task_state_conflict`, and a verdict after expiry is
  `409 task_expired`.
- **Agent credentials (`pxag_…`)**: a fourth, deliberately narrow credential tier. The root
  token mints a credential for one registered agent with an explicit subset of the closed
  vocabulary `pap:register`/`pap:heartbeat`/`pap:dispatch`/`pap:callback`/`pap:status`/
  `pap:lease`; only the SHA-256 hash and an 8-character prefix are stored, the plaintext is
  shown by the mint reply and never again. The middleware resolves `pxag_` tokens on PAP
  routes only, and each route demands exactly its own scope — `pap:status` cannot lease,
  `pap:lease` cannot dispatch, and no spelling of an agent token reaches `/api/v1/admin/*`.
  Every dead presentation (revoked, unknown, insufficient scope) is a named 401/403 and an
  audit row without token material; mint, revoke and listing are root-only at
  `GET`/`POST /api/v1/pap/agent-credentials`, `POST …/{credential_id}/revoke` and
  `GET …/audit`. An agent credential may re-register *its own* facts; a new `agent_id` is
  still an operator action.
- **Pull transport (`transport: "pull"`)**: the queue for NAT-bound agents. `POST
  /api/v1/pap/lease` hands the caller one parked task under a `pls_…` lease bounded by both a
  60-second TTL and the envelope's own expiry, and moves the task to `leased`; `POST
  /api/v1/pap/tasks/{task_id}/ack` must carry that lease id — a replay of the same verdict is
  idempotent (`duplicate: true`), a different verdict is `409 task_state_conflict`, another
  agent's lease is `403 lease_foreign`, a stale id is `409 lease_superseded`, and an ack after
  the lease expired or the envelope expired is refused (`lease_invalid`/`task_expired`).
  Expiry is reclaimed lazily on the next lease or read: the task returns to the queue with
  `attempts + 1` and the new lease counts as evidence of liveness, resetting the agent's
  failure counter; taking the lease while the envelope is past expiry leaves the task
  `timed_out`, never `succeeded`.
- **Outbound delivery is SSRF-hardened**: every push resolves the endpoint host **once**,
  refuses the endpoint if *any* answer is a metadata link-local address, refuses RFC1918 /
  loopback answers unless `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS=1`, then dials the validated
  address with the host name kept for SNI/Host (no second DNS lookup, so no rebinding). A 3xx
  is `redirect_refused`, never followed. The failure is recorded on the task as a stable code
  (`ssrf_blocked`, `redirect_refused`, `connect_error`, …) inside its attempt list.
- **Storage**: `PRAGMA user_version` moves 7 → 8. PAP gains `pap_leases` plus `transport`,
  `org_id`, `display_name` and `status` on `pap_agents` and the `leased` state on
  `pap_tasks`; the credential tier adds `organizations`, `agent_credentials`, `agent_grants`
  and `agent_credential_audit`; signed compute approvals add `compute_approvals`. All
  additive; existing agent rows read as `push`/`active`. The task view carries no envelope
  and no payload bytes.
- **Console**: 开放生态 → 「PAP 调度」 registers agents, shows the capability view, posts
  dispatch/callback envelopes, records a bare heartbeat, leases and acknowledges pull work,
  and mints/lists/revokes agent credentials with their audit trail; the compute card mints a
  `pxca1.` approval before allocating. Every call is declared in the console API table so the
  drift gate covers them like every other route.
- **Tests**: `gateway/tests/test_pap.py` (32 cases) pins the envelope guarantees separately —
  signature/foreign-key/unregistered-source refusals, byte-identical vs nonce-only vs
  task-id conflicts, capability routing with the delivered body asserted, and the delivery
  fault → next-agent fallback, all-fail retry, circuit open/close and the timeout/late-
  callback path. `test_pap_pull.py` (6) and `test_pap_ssrf.py` (6) drive the lease/ack/reclaim
  state machine and the real pinned-address fetcher with resolver and socket fakes;
  `test_agent_identity.py` (12) pins hash-only storage, per-route scopes, revocation and the
  audit-without-token rule. The self-test groups `app.pap` (66 with the crypto wheel / 58
  without) and `security.agent_identity` (27, wheel-free) run on both 3.9.6 and 3.11.18.

## Self-hosted store node and the no-registration federation

- **The model**: one merchant is one independently deployed `popopx-service-suite` instance —
  its own SQLite file, its own Ed25519 merchant identity, its own payment configuration. Two
  merchants share nothing but signed manifests; there is no central marketplace database and
  no consumer account anywhere. A buyer is an opaque `pairwise_uid` the caller chooses, quoted,
  ordered against, and never registered — the schema has no `users` table and there is no
  email/phone/password route to create one. The full design, threat notes and refusal table
  live in [`docs/FEDERATED_STORE_COMMERCE.md`](docs/FEDERATED_STORE_COMMERCE.md).
- **Identity and manifest**: the first profile write mints a persistent Ed25519 identity
  (private half vault-sealed at rest, public half at `GET /api/v1/store/identity`).
  `GET /api/v1/store/manifest` returns canonical-JSON bytes, their signature and the public
  key; `store_id` is derived from the key (`store_<24 hex>`), so a different key cannot claim
  a listed id. The manifest carries name, URL, currency and product summaries only — no
  orders, no buyer data.
- **Products and inventory**: `POST/PUT /api/v1/store/admin/products*` upsert SKUs; stock
  changes go through `POST …/{product_id}/stock` and leave an append-only
  `store_inventory_movements` row. Order submission reserves stock with a single conditional
  `UPDATE … WHERE on_hand - reserved >= ?`, so oversell is a state machine refusal, not a
  race.
- **Quotes → approval → orders (Module 2)**: `POST /api/v1/store/quote` snapshots price,
  currency and terms into immutable signed bytes plus a one-shot `pxst1.` HMAC approval token
  bound to the same terms (30–86400 s TTL, `POPOPX_STORE_QUOTE_TTL_SECONDS`).
  `POST /api/v1/store/orders` verifies the merchant signature against the stored payload
  byte-for-byte, checks the approval token, then transition the order
  `quoted → pending_approval → authorized` with an event per step. A tampered amount is
  `invalid_signature`, an expired quote is persisted as `expired` and answers `409
  quote_expired`, a resubmission of the same quote returns `created: false` with the same
  order, and another store's quote never verifies here.
- **Zero-PII fulfilment**: digital deliveries are sealed through the vault; the buyer collects
  the payload exactly once via `GET /api/v1/store/orders/{order_id}/delivery` (the seal is
  wiped on read; a second pull is `409 already_delivered`, and `delivery_sha256` lets the
  caller verify what it received). A physical order accepts `POST …/address`, sealed and
  never echoed; the merchant reveals it exactly once
  (`POST /api/v1/store/admin/orders/{order_id}/address/reveal`), and the public order view only
  ever says `address_received` / `address_revealed`.
- **Booking (Phase 2.5)**: a `booking` product owns a weekly schedule
  (`GET/PUT …/admin/products/{product_id}/schedule`: weekday windows, duration, buffer,
  capacity, cancel cutoff). `GET /api/v1/store/catalog/{product_id}/slots` derives the slots
  and their remaining capacity; a booking quote carries `start_at_ms`, and the seat is held by
  an atomic capacity check plus hold insert (`store_booking_holds`, TTL
  `POPOPX_STORE_BOOKING_HOLD_SECONDS`, default 600 s) inside one `BEGIN IMMEDIATE`
  transaction, so two buyers can never both win the last seat. Expired holds are recycled
  lazily on the next slot read. Reschedule is all-or-nothing and reissues the check-in
  credential; a policy cancel (`cancel_window_closed` inside the cutoff) releases the seat and
  refunds (ledger `refund`; card restore when paid by gift card). Check-in stays zero-PII: the
  buyer pulls a one-shot credential via `GET /api/v1/store/notifications` and the merchant
  consumes it at `POST …/admin/checkin` — no phone, email or address anywhere.
- **Bearer gift cards (Phase 2.5)**: a `gift_card` product fulfils as single-merchant store
  credit. The merchant signs the card record (`popopx.store.giftcard.v1`), stores only the
  SHA-256 of the `pxgc1.` claim secret (the plaintext leaves once, in the sealed delivery), and
  claiming binds the card to a `pairwise_uid` while burning the secret.
  `POST …/orders/{order_id}/pay-gift-card` spends it with a strict balance ≥ total check; the
  card balance mirrors the `giftcard:<card_id>` ledger wallet (`gift_card_issue` /
  `gift_card_redeem` / `gift_card_refund`), cancelling restores it, and the card is valid only
  at the issuing store — not currency, no cash-out, no cross-store redemption.
- **Order progress notices**: every merchant transition (`pay`, `fulfil`, `refund`, `cancel`)
  appends a structured row to the buyer queue (`store_notifications`, kinds `order_paid` /
  `order_fulfilled` / `order_refunded` / `order_cancelled`) inside the same transaction, and
  when the order's `pairwise_uid` is bound to a chat contact (a redeemed connect card) the
  same progress line is also pushed into that conversation via the notify hub. Neither the
  queue row nor the pushed text ever carries delivery material — the sealed payload still
  opens only through `pull_delivery` — and an idempotent replay pushes nothing twice.
- **Payment**: provider configuration (`sandbox` / `btcpay` / `webhook` / `direct_address` / `selfhosted_crypto`)
  is written once through the admin route and secrets are vault-sealed, never echoed.
  `direct_address` is the zero-server option: the merchant saves a wallet or Lightning
  address, optional network/coin label (`BTC-CHAIN` / `LIGHTNING` / `CUSTOM`) and optional
  static instructions (≤ 500 characters, control characters stripped); no `endpoint_url`
  or `webhook_secret` is required. A buyer quote/order and its notifications/chat push carry
  the address, network and instructions, and the merchant confirms receipt with a transfer
  reference or the quick-confirm button (`payment_ref` `direct:<order_id>`), which settles
  the order to `paid` and pushes the buyer notice through the notify hub. `btcpay` can be
  provisioned in one click against `BTCPAY_PUBLIC_URL`: a read-only `xpub`/`ypub`/`zpub`/
  `tpub`/`vpub` is validated locally (private keys, WIF and mnemonics are refused before
  any network call), then five Greenfield calls create the user, store, BTC-CHAIN
  watch-only wallet, a store-scoped least-privilege API key (`cancreateinvoice` +
  `canviewinvoices` + `canviewstoresettings` + `canmodifystoresettings`) and an
  `InvoiceSettled` webhook; the callback URL lands in local store payment config, with
  the API key sealed and both credentials non-echoing. The same least-privilege key powers
  the embedded proxy routes `GET`/`PUT /api/v1/store/admin/payment/btcpay/wallet` (masked
  pubkey, first 3 derived addresses, hot wallet replacement) and
  `GET /api/v1/store/admin/payment/btcpay/invoices` (latest 20 invoices, sanitized, with
  relative checkout links). `POST /api/v1/store/payment/callback` authenticates either the
  legacy `X-Popopx-Signature: t=<ms>,v1=<hex>` HMAC over the exact body bytes (300 s window)
  or BTCPay's native `BTCPay-Sig: sha256=<hex>`; the `sandbox` provider is an explicitly
  unsigned simulation for local flows. Settlement is `POST …/pay` with the provider
  reference; replaying the same reference is idempotent and a different one is
  `already_paid`. `selfhosted_crypto` is the white-label self-hosted on-chain gateway: the
  merchant points `gateway_base_url` at an isolated loopback/intranet node (public hosts,
  userinfo, paths, queries and non-HTTP schemes are refused with
  `invalid_gateway_base_url`), saves an API key and webhook secret that the Vault seals
  (`vault2:`, masked in every response and preserved when a later save leaves the fields
  blank; rotation is a separate admin call), and picks enabled assets from `USDT-TRC20`,
  `USDT-POLYGON`, `BTC`, `LTC`, `USDT-ERC20`, `ETH`, `TRX`. An order on an enabled method
  receives `payment_channels` with per-coin `coin`/`network`/`address`/`amount_crypto`/
  `payment_uri` (`tron:`, `ethereum:`, `bitcoin:`, `litecoin:`), expiry and a suite-hosted
  `/checkout/{order_id}` page served script-free under `H5_CSP` — no upstream URL ever
  reaches the buyer. `POST /api/v1/store/payment/crypto-gateway/callback` authenticates the
  provider key and timestamp and checks `HMAC-SHA256("<timestamp>." + raw body)` against
  the Vault-decrypted secret (300 s window), validates the `paid` flag plus coin, fiat and
  amount claims, answers `202` for every acknowledged event, settles the order exactly once
  across duplicate callbacks and writes only sanitized reason codes to the audit table.
  Admin doors: `GET /api/v1/store/admin/payment/gateway/status` (per-coin neutral states
  节点就绪 / 区块同步中 / 节点离线 and recent invoices), `POST …/gateway/test`
  (connectivity, sync states, test-invoice capability) and `POST …/gateway/rotate`; a
  cold-wallet sweep policy is saved locally and reported as `manual_node_setup` because the
  upstream API offers no autopayout write. **No sandbox or internal event here is a fiat bank settlement** — see the
  honest ledger note below.
- **Ledger (Module 4, opt-in)**: with `POPOPX_COMMERCIAL_BILLING=1` an order also moves the
  caller's quota wallet through the double-entry `PlatformLedger`
  (`reserve → capture`, `release` on cancel, `refund` on refund), in integer minor units, with
  an append-only hash chain (UPDATE/DELETE are blocked by triggers) and a pricing snapshot per
  order. With the default `0` the same flow books **zero** ledger rows: the store runs in
  voucher-compatible mode. The ledger is internal quota bookkeeping, not a bank or PSP
  substitute — the exact guarantees and non-guarantees are in
  [`docs/BILLING_AND_LEDGER.md`](docs/BILLING_AND_LEDGER.md).
- **MCP (Module 1 surface)**: `POST /api/v1/store/mcp` speaks JSON-RPC 2.0
  (`initialize`/`ping`/`tools/list`/`tools/call`) over five tools — `store.catalog.list`,
  `store.quote.create`, `store.order.create`, `store.order.get`, `store.order.delivery` — so
  an external agent drives the same engine as the console. Tool failures are `isError` results
  with stable codes; `store_mcp_audit` records only tool name, the caller's pairwise uid,
  ok/error code — never SKUs, prices or payloads. Tool schemas and a worked session:
  [`docs/MCP_DEVELOPER_GUIDE.md`](docs/MCP_DEVELOPER_GUIDE.md).
- **Directory (Module 3)**: `POST /api/v1/directory/stores` ingests another merchant's
  *self-signed* manifest after verifying the envelope and signature; the entry pins the key
  (a different key for the same `store_id` is `409 key_pinned`), a node cannot list itself
  (`409 self_ingest_refused`), and same-key refreshes update in place.
  `GET /api/v1/directory/stores` / `…/{store_id}` serve only those signed summaries.
- **Storage**: `PRAGMA user_version` moves 8 → 10. v9 added seventeen tables: eleven
  `store_*` (identity, profile, products, inventory, inventory movements, quotes, orders,
  order events, refunds, payment config, MCP audit), `directory_stores`, and five `ledger_*`
  (wallets, transactions, entries, pricing snapshots, refund records). v10 adds six booking/
  gift-card tables (schedules, holds, cards, card movements, notifications, check-in tokens)
  and rebuilds the four tables whose CHECK vocabularies widen (product kind, quote/order
  fulfilment, ledger kinds) — the documented SQLite table-rebuild procedure, with
  `foreign_key_check` before COMMIT and the ledger hash chain untouched. Later steps add
  the `suite_*` (v11), `biz_*` (v12), consent/revoked-reason (v13) and embedded-node (v14)
  objects, and **v15** rebuilds the `store_payment_config` singleton to widen its provider
  CHECK to include `direct_address` and add `direct_address`, `direct_network`,
  `direct_instructions`, `btcpay_store_id`, `btcpay_api_key_sealed`, `btcpay_xpub`,
  `btcpay_webhook_id` and `btcpay_public_url`; existing rows are copied through
  `PRAGMA table_info` dynamically, `foreign_keys` is restored and `foreign_key_check` must
  be clean before COMMIT. **v16** adds the `biz_video_items` table and two guarded
  `ALTER TABLE` columns on `broadcast_campaigns` (`merchant_id`, `card_json`) for the
  video channel and dual-frame cards; existing rows kept. **v17** adds `store_crypto_channels` (per-order coin channels with unique
  `external_id` and `(order_id, asset)`) and `store_crypto_webhook_audit` (sanitized reason
  codes only), and widens the `store_payment_config` CHECK to `selfhosted_crypto` plus
  `gateway_base_url`, `gateway_api_key_sealed`, `gateway_webhook_secret_sealed`,
  `enabled_assets_json`, `gateway_status_json`, `gateway_checked_at_ms`,
  `gateway_sweep_json`, `gateway_wallets_json` and `gateway_payout_secret_sealed`. **v18**
  adds the last two columns through guarded additive `ALTER TABLE` statements (no table
  rebuild), storing each merchant coin's receiving wallet address and the Vault-sealed payout
  credential; the v17→v18 migration is idempotent and keeps legacy rows.
- **Console**: 开放生态 → 「线上店铺与账本」 is the merchant workbench over all 52 store and
  ledger routes: a top strip answers open/closed plus chat funnelling (a one-click
  「设为营业中」, copyable trigger phrases, and a jump to the connect-card sender — a
  customer must redeem that card before keyword replies or chat progress can reach them);
  product prices are typed in yuan and converted to integer minor units by digit-shift,
  never a truncated parse, with `status` (active/archived) row toggles that always save the
  full body; orders filter to the five reachable states and act per row (`pay` — including
  the direct-address quick confirm, `fulfil` via form or gift card with the one-time
  `claim_secret` highlighted, `refund`/`cancel`/address reveal behind second
  confirmations); profile payment methods use clear Chinese toggles (zero-server
  `direct_address` recommended by default) and the payment form switches to direct fields
  without `endpoint_url`/`webhook_secret`, or to a BTCPay one-click auto-provision card
  with the advanced manual endpoint/key fold; once BTCPay is configured, the 「我的 Store 与
  收款钱包（非托管只读）」 card shows the Store ID, masked pubkey, first three derived
  addresses with a verification prompt, a wallet-replacement dialog and the latest 20
  invoices. With `selfhosted_crypto`, the payment panel defaults to a commercial
  receiving-settings card: a top 「安全收款通道已就绪」 badge (or one-click
  「一键启用收款服务」 when not yet initialized), per-coin checkboxes for
  USDT-TRC20 / USDT-POLYGON / BTC / LTC with the merchant's own receiving-wallet address
  (one-click 一键粘贴, format-friendly validation, save-and-take-effect) and the plain-language
  note 「顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预」. Developer fields
  (intranet endpoint, webhook callback URL, access keys) are tucked into the folded
  「高级接入设置（一般无需修改）」. Below, the 「收款到账与自动转入」 card offers
  「立即转入我的钱包」 and a 「更新安全凭据」 dialog, alongside per-coin 就绪 / 同步中 / 离线
  badges and the recent invoice stream. The buyer drill, directory and ledger live under a folded developer-tools
  section. Every call is declared in the console API table, so the drift gate covers
  them like every other route.
- **Tests**: `gateway/tests/test_federated_store.py` (15 cases) builds **two independent
  Gateways over separate SQLite files** in one process (node A voucher-mode, node B
  billing-on) and walks E2E A/B/C over real HTTP: manifest signing/verification both ways,
  tamper/self-ingest/key-pinning refusals, physical database isolation; an anonymous buyer
  comparing both nodes' signed quotes, cross-node signature rejection, atomic reservation,
  ledger reserve→capture and one-shot delivery; tampered amount, expired quote persistence,
  refund (inventory restored, ledger reversed, second refund idempotent) and cancel.
  `gateway/tests/test_booking_gift_cards.py` (7 cases) adds the Phase 2.5 E2E set: the
  capacity-1 race and lazy hold recycling, atomic reschedule with policy cancel (seat
  restored, ledger `refund`), claim → partial redemption → restore across card and ledger,
  tampered and cross-store card refusals, the one-shot anonymous check-in credential and the
  admin auth boundary. E2E D adds the progress-queue walk: settle → fulfil → refund lands
  as ordered `store_notifications` rows carrying no delivery secret, idempotent replays
  push nothing, and the same progress reaches a chat conversation only when the buyer's
  `pairwise_uid` is bound to a contact. `gateway/tests/test_store_payments.py` (13 cases)
  drives the payment surface end to end over `TestClient` and a fake BTCPay transport:
  direct-address validation/echo and order/notification/chat-push/quick-confirm, private-key
  refusal before any request for `xprv`/`zprv`/WIF/hex/mnemonic, unconfigured-key 503, the
  five-step auto-provision, wallet preview/update, sanitized invoices, admin 401 boundaries,
  native `BTCPay-Sig` callback idempotency and a focused v14→v15 migration that keeps
  existing payment rows. The nine commerce groups (ed25519 15/12, storefront 30, btcpay 15,
  trading 41, booking 27, giftcards 18, directory 6, mcp 12, shkeeper_adapter 22) run on both tiers.

## Signed release updates

A self-hosted node updates from a **signed release manifest**, never a `git pull`:
`gateway/updater/` verifies a detached Ed25519 signature over the raw bytes of
`release-manifest.json` *before* the JSON parser sees them (unsigned bytes are never parsed),
streams the artifact against its signed `size` and SHA-256, takes an online SQLite backup
(`<db>.pre-update-<version>.bak`, `PRAGMA integrity_check` must say `ok`, mode 0600,
`O_EXCL` — an existing backup is never overwritten) and switches the tree atomically: the
managed layout stages into `releases/<version>` and swaps the `current` symlink with one
`os.replace`, legacy layouts rename the live tree aside and the staged tree in. A restarted
gateway must then answer `/healthz` with HTTP 200 **and** the version just installed inside
`POPOPX_UPDATE_HEALTH_TIMEOUT_SECONDS`; any failure after the switch reverts the tree,
restarts, restores the database from that backup, restarts again and probes the old version —
each rollback step that itself fails is audited as `rollback_failed` instead of being
pretended away. Every step lands in a hash-chained JSONL audit log
(`sha256(prev + "\n" + canonical body)`) that `popopx-suite update status` reports as
`verified` or `BROKEN`, and the manager refuses to append to a broken chain.

`POPOPX_AUTO_UPDATE_MODE` (`manual` by default; `security_only` auto-applies only manifests
marked `security_patch`; `auto` applies any newer verified release) governs unattended runs
only — a manual CLI or console trigger is never refused by it. An empty
`POPOPX_UPDATE_MANIFEST_URL` disables the channel entirely (no network call happens), and a
verifying key is trusted only if it is `POPOPX_UPDATE_PUBLIC_KEY` (self-hosted mirror) or the
built-in official key pinned in `gateway/updater/manifest.py` — the manifest can never supply
its own key. The console card 「版本与安全更新」 under *Integration / Privacy & Audit* drives
the same three admin doors (`GET /api/v1/admin/update/status`,
`POST /api/v1/admin/update/{check,apply}`; apply requires `{"confirm": true}` and answers 202
after spawning a detached child so the request survives the restart). The release workflow
(`.github/workflows/release.yml`) attaches the manifest, its `.sig`, the artifact and
`SHA256SUMS` to a release that already exists — it never creates a tag or a release — and
without the `POPOPX_RELEASE_SIGNING_KEY` secret it uploads the manifest **unsigned**, which
updating nodes refuse with `signature_invalid`: fail-closed by design. The manifest schema,
the exact transaction ordering, the modes table and the honest limits (trusted restart
command, legacy crash window, no downgrade path, the 2026-12-13 key ceremony) live in
[`docs/UPDATE_PROTOCOL.md`](docs/UPDATE_PROTOCOL.md); the operator entry point is
`scripts/popopx-suite` (`popopx-suite update status|check|apply|update|daemon`).

## API overview

386 routes. The 316 declared in this file's tree are printed by
`python3 -m app.main --print-routes`, which also asserts that every admin route is covered by
the token. The nine plugins add the other 70 (`workflow_webhook` 12, `alert_ops` 10,
`web3_bridge` 9, `polls` 8, `ai_agent` 6, `privacy_sso` 6, `carddav_connector` 6,
`caldav_connector` 6, `slack_discord` 7); they arrive through `include_router`, invisible to
`--print-routes`, so `every_plugin_*` plus a per-plugin
`plugin_<id>_answers_status_at_its_own_prefix` cover the second half in the self-test. Of the
declared routes, the three data-lifecycle routes (`GET`/`PUT` policies, `POST` erase), the
five compute routes (`POST` allocate, `POST` approvals, `GET` nodes, `POST` heartbeat, `POST`
workspace cleanup) and the six catalog routes (the two public read-only `GET /api/catalog/services*` and four
loopback-admin writes: register, deregister, record a call, export the summary) were the
previous batches. The previous batch added seven: the review view
`GET /api/v1/admin/catalog/services` (root-only, including drafts/rejects/suspensions/
tombstones), `POST /api/catalog/services/{service_id}/lifecycle` (owner submits for review)
and `…/review` (root-only verdict), plus the four `/api/v1/admin/service-tokens*` routes
(list, mint, audit, revoke). This batch adds nineteen: six payment (session create/list/detail,
refund list, the public signed webhook, the root-only two-credential refund), eight commerce
(SKU upsert/list, order create/list/confirm/fulfill/refund, the public shop webhook) and five
docs (receiver register/list/toggle, push, pull). The runtime-config batch added two: the
root-only `GET /api/v1/admin/runtime-config` status view (field names, per-source state,
node counts and masked fingerprints — never a value) and its `PUT` writer behind the same
root token. The PAP batch added five routes: register, the capability view, dispatch, task
lookup and the result callback. This batch adds eight: the bare heartbeat
`POST /api/v1/pap/heartbeat`, the pull pair `POST /api/v1/pap/lease` and `POST
/api/v1/pap/tasks/{task_id}/ack`, the four root-only agent-credential routes (list, mint,
revoke, audit) and the signed-approval mint `POST /api/v1/compute/approvals`. The store-node
batch adds forty-eight: twenty public routes (catalog, identity, signed manifest, quote,
order create/get, one-shot delivery, address submit, the provider callback, the MCP endpoint,
the three directory paths, and Phase 2.5's seven: slots, gift-card claim/get, reschedule,
buyer cancel, pay-gift-card and notifications), twenty-two admin routes (profile, products ×5,
schedules ×2, orders ×4 plus events/pay/fulfill/refund/cancel, address reveal, check-in,
gift cards, payment config ×2, summary) and the six
`/api/v1/ledger/*` routes. The Service Suite 2.0 batch adds sixty-eight: identity
services/clients/sessions/keys and operator doors, the package registry (submit, review,
publish, suspend, deprecate, retire, health, rollback) and the public directory, plans and
public subscriptions with the payment webhook, entitlements (issue, verify, delegate,
consume, revoke), meter prices/usage/reservations, settlement and reconciliation, channel
open/rotate/revoke/close and the adapter supervisor with signed service credentials.
The business batch adds fifty-two: twenty-four public customer routes (connect redeem,
merchant card, catalog, cart, orders create/confirm/cancel/list, the unified "my
services" view, bookings ×3 plus slots, quotes ×2, the workflow view, after-sales ×4, AI
support/task, file submission and the HMAC-signed ERP inbound) and twenty-eight admin
routes (onboarding, merchants and their completion/update/templates, catalog read/write
plus sync and item update, slots, knowledge base, orders read/transition/external id,
deliveries and ERP configure/flush, AI task list/approve/complete, after-sales list,
ticket update/refund, overview and the two sandbox doors). The customer-disconnect batch
adds one public customer route, `POST /api/v1/business/connect/disconnect`: the session
holder revokes its own consents, session tokens and entitlements in one step, a retry
answers an idempotent `200` receipt, and exactly one hash-chained
`business_customer_disconnected` event is appended. The health-probe batch adds two public
routes, `GET /health/live` (the process answers; a broken database does not fail it) and
`GET /health/ready` (SQLite `SELECT 1` plus the `user_version` this code expects, `503`
otherwise); the Compose healthcheck restarts on liveness only, and readiness is for load
balancers. The web-setup batch adds three, all public by necessity: `GET /setup` (the
wizard page; in a configured deployment it merely redirects to `/`), `GET
/api/v1/setup/status` (mode, LAN address, tunnel/proxy probes — never a secret) and `POST
/api/v1/setup/apply` (the atomic `.env` writer, which locks itself permanently once the
deployment is initialized). The embedded-node batch adds ten, all root-token:
the connect-card push `POST /api/v1/admin/business/connect-card` (mint a follower
connection token and send its URI as plain text into that chat — the token is never
echoed in the response), the auto-reply pair `GET`/`POST /api/v1/admin/auto-reply`
(the keyword table and the `gateway.auto_reply_enabled` toggle), the six broadcast
doors (`GET`/`POST /api/v1/admin/broadcast`, `GET …/{campaign_id}` with per-campaign
delivery counters, and `POST …/{campaign_id}/cancel|pause|resume`), and the notify log
`GET /api/v1/admin/notify/events` (recent follower pushes with `sent`/`queued`/`failed`/
`skipped`, pairwise ids kept out of the table). The store-payments batch adds four admin
routes: the one-click BTCPay orchestration `POST
/api/v1/store/admin/payment/btcpay/auto-provision`, the wallet manager pair `GET`/`PUT
/api/v1/store/admin/payment/btcpay/wallet` and the invoice proxy `GET
/api/v1/store/admin/payment/btcpay/invoices`. The video-channel batch adds five: two
public routes — `GET /api/v1/business/videos/{video_id}` (open one video for a bound,
entitled customer with a sealed reference, relative player URL and short-lived ticket) and
`GET /h5/video/{video_id}` (the script-free H5 player shell under `H5_CSP`) — and three
admin routes, `GET`/`POST /api/v1/admin/business/videos` and `POST
/api/v1/admin/business/videos/{video_id}`. The self-hosted crypto gateway batch adds five:
the script-free public checkout page `GET /checkout/{order_id}`, the public provider-
authenticated callback `POST /api/v1/store/payment/crypto-gateway/callback`, and three
admin routes — `GET /api/v1/store/admin/payment/gateway/status`, `POST
/api/v1/store/admin/payment/gateway/test` and `POST
/api/v1/store/admin/payment/gateway/rotate`. The bundled payment-engine batch adds two
root-token admin routes: `POST /api/v1/store/admin/payment/gateway/enable` (one-click enable
from installer-provisioned credentials) and `POST
/api/v1/store/admin/payment/gateway/payout` (immediate transfer of settled balance into the
merchant's wallet). Seventy-one routes are public: the two catalog
`GET`s, the twenty store/directory entries (anonymous pairwise trade, one-shot delivery,
provider HMAC and self-signed manifests), the two connector webhooks authenticate with the
provider's HMAC (no admin token), the eight Service Suite doors (three marketplace
reads — identity card, directory, plans — public subscribe, the payment webhook, and the
signature-verified entitlement verify, credential verify and credential public key), the
signed crypto-gateway callback, and the other ten are the five pages (`/`, `/setup`,
`/h5/{article_id}`, `/h5/video/{video_id}`, `/checkout/{order_id}`),
the three health probes, and the device-signed and workflow-token entries. The
twenty-six business customer routes replace the admin token with the pairwise/session
header pair minted at `/api/v1/business/connect/redeem` (the ERP inbound with the
merchant's HMAC key); the thirty-two business admin routes follow the usual token rule.

Authorisation is one rule: `/api/v1/*` requires a credential and also accepts `?token=`; a
missing or wrong credential is always `401 {"ok":false,"error":"unauthorized"}`, while a valid
credential with an insufficient scope is 403. The credential is the root token
(`POPOPX_ADMIN_TOKEN`), a scoped `pxa_…` token minted at `POST /api/v1/admin/tokens`, or a
`pxs_…` service token minted at `POST /api/v1/admin/service-tokens` and bound to a single
`service_id` (it covers catalog read/write, plugin invoke, channel publish, booking
settlement and metering read; every `/api/v1/admin/*` path answers it with
`insufficient_scope`); the three share four accepted spellings:
`x-admin-token`, `X-Popopx-Admin-Token`, `Authorization: Bearer` and
`?token=` (`admin_auth.presented_credential`, `gateway/app/admin_auth.py:205`). Core
`admin_required` and the plugin middleware `admin_gate` share that resolver
(`gateway/app/main.py:4026`, `:4253`) instead of each assembling its own header test;
`privacy_sso`'s device-facing route still reads only `Authorization`
(`privacy_sso_plugin.py:1522` `bearer_secret`), and `alert_ops`' console routes also accept
`X-Popopx-Admin-Token` (`alert_ops_plugin.py:1216`). The console sends all three at once
(`gateway/app/static/index.html:18618`–`:18620`) so one token works whichever route it lands on.
Six classes of exception: `/`, `/setup`, `/healthz`, `/health/live`, `/health/ready` and
`/h5/{article_id}` are public;
`POST /api/v1/verifyH5Auth` proves its caller with a device-side HMAC instead of a token;
`POST /api/v1/workflows/trigger` accepts only `X-PPX-Workflow-Token` (expiring, revocable,
scope-checked), for which the admin token is meaningless; plugin paths ending in `/webhook`,
`/verify` or `/callback` skip the token (they carry a per-source token or a back-to-back
caller); `GET /api/v1/plugins/sso/sessions/{id}` is exempt because the scan page has to
poll it before any login state exists; and the two `/api/v1/connectors/**/webhook` routes serve
the payment provider or the shop, which hold only their own webhook signing secret — a failed
verification is `signature_missing`/`signature_invalid`.

Errors are always `{"ok": false, "error": "<code>", "detail": "…"}`, and the HTTP code is
chosen by the operational action it implies:

| Situation | Code | Examples |
| --- | --- | --- |
| Bad argument / object does not exist | 400 / 404 | `unknown_contact`, `contact_ids_required` / `card_not_found` |
| Token missing or wrong | 401 | `unauthorized` |
| Wrong state — retrying cannot help | 409 | `voucher_used`, `account_draft`, `no_session` |
| Balance exhausted or account fused | 402 | `insufficient_credits`, `account_suspended` |
| Node is alive but refused this command | 502 | `node_refused`, plus `node_error` = the node's own reason name |
| The node link itself is down | 503 | `node_unreachable` |

The last two rows are the operator's split: `node_refused` means the link is fine and this
command was rejected (a typo, `userExists`, a broker timeout — `node_error` says which), while
only `node_unreachable` should send you to the process and the network.
`POST /api/v1/node/accept` is the single exception — the inbound handler also calls it as an
internal function, so a failure still answers 200 and the body's `error` is the difference.

## Configuration

Every key lives in the root [`.env.example`](.env.example) (110 keys, each commented — count
them with `grep -cE '^[A-Z0-9_]+=' .env.example`);
`cp .env.example .env` and edit that. Lookup order is `--env <path>` → `$POPOPX_ENV_FILE` →
`.env` at the repository root, and process environment overrides keys from the file (the
orchestrator wins). The PAP batch added two: `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS` (default `0`;
metadata/link-local destinations stay refused even when it is `1`) and
`POPOPX_COMPUTE_APPROVAL_KEY` (empty derives the approval HMAC key from the admin token, so
minted approvals stay verifiable across restarts and workers; set it only to decouple the
two). The store batch adds five: `POPOPX_COMMERCIAL_BILLING` (default `0` =
voucher-compatible mode), `POPOPX_STORE_QUOTE_TTL_SECONDS`,
`POPOPX_STORE_APPROVAL_KEY` (empty derives from the admin token), and Phase 2.5's
`POPOPX_STORE_BOOKING_HOLD_SECONDS` (default 600, range 30–86400) and
`POPOPX_STORE_GIFT_CARD_TTL_DAYS` (default 365, range 1–3650). The Service Suite 2.0 batch
adds five: `POPOPX_SUITE_CHANNEL_SECRET` and `POPOPX_SUITE_CREDENTIAL_SECRET` (both optional —
empty derives the channel master / signing seed from the admin token, so keys and signatures
stay stable across restarts; set them to decouple), `POPOPX_SUITE_PAYMENT_WEBHOOK_SECRET`
(empty keeps the payment webhook refusing with 503 `webhook_unconfigured`, the safe default),
`POPOPX_SUITE_PLATFORM_FEE_BPS` (default 500 = 5%) and
`POPOPX_SUITE_SUBSCRIPTION_GRACE_HOURS` (default 72, range 1–720). The signed-update batch
adds nine: `POPOPX_UPDATE_MANIFEST_URL` (empty disables the channel — no silent network
calls), `POPOPX_UPDATE_PUBLIC_KEY` (the self-hosted mirror's verifying key; empty trusts the
built-in official key only), `POPOPX_AUTO_UPDATE_MODE` (`manual` default; `security_only`
applies only manifests marked `security_patch`; `auto` applies any newer release),
`POPOPX_UPDATE_CHECK_INTERVAL_SECONDS` (default 21600, floor 300),
`POPOPX_UPDATE_INSTALL_ROOT` (empty auto-detects the layout), `POPOPX_UPDATE_RESTART_COMMAND`
(argv-style, no shell; empty detects the systemd unit or the launchd job),
`POPOPX_UPDATE_HEALTH_URL` (empty uses `http://127.0.0.1:<port>/healthz`),
`POPOPX_UPDATE_HEALTH_TIMEOUT_SECONDS` (default 30) and `POPOPX_UPDATE_AUDIT_LOG` (empty
keeps the hash-chained JSONL next to the database). The business batch adds three:
`POPOPX_ZERO_CONFIG` (`auto` by default — an unconfigured boot enters the browser setup
wizard; `on` forces the silent zero-config bootstrap and refuses to run under
`POPOPX_ENV=production`; `off` disables both and keeps the loud loader refusal),
`POPOPX_DATA_DIR` (default `~/.popopx`; where the zero-config admin token, vault key,
signing seed and database live, `0700`/`0600`) and `POPOPX_BUSINESS_SIGNING_KEY` (empty
derives the Ed25519 seed from the admin token, so cards stay verifiable across restarts).
The connect-gateway batch adds one: `POPOPX_BUSINESS_GATEWAY_URL` (empty follows
`POPOPX_PUBLIC_BASE_URL`; `off`/`none` switches the `&gateway=` parameter off; an http(s)
URL overrides it with trailing slashes trimmed, and a `complete` request may override per
call with `{"gateway": "…"}` or switch it off with `""`). The web-setup batch adds five:
`POPOPX_CLOUDFLARED_TOKEN` and `POPOPX_CLOUDFLARED_MODE` (the named-tunnel credentials the
wizard records for your own cloudflared service — the gateway itself never dials out),
`POPOPX_BTCPAY_STORE_URL`, `POPOPX_BTCPAY_STORE_ID` and `POPOPX_BTCPAY_API_KEY` (the optional
store connection step three records; the trio is all-or-nothing and an empty set keeps the
store payment surface DB-configured as before). The store-payments batch adds two:
`POPOPX_BTCPAY_PUBLIC_URL` (default `https://bpay.popopx.im`; the public BTCPay instance the
auto-provision pipeline and wallet manager call) and `POPOPX_BTCPAY_PROVISION_ADMIN_KEY`
(empty by default — auto-provision answers 503 `btcpay_provision_not_configured` with the
message 「当前节点未配置公共 BTCPay 自动开通密钥，请使用手动填写或个人直连地址模式」 while
manual and `direct_address` modes keep working; never echoed). The bundled payment-engine
batch adds seven: `POPOPX_CRYPTO_ENGINE_PORT` (default 5005, loopback only),
`POPOPX_CRYPTO_GATEWAY_URL` (default `http://127.0.0.1:5005`),
`POPOPX_CRYPTO_GATEWAY_API_KEY`, `POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET` and
`POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET` (installer-minted high-entropy secrets in the `0600`
env file, never displayed), `POPOPX_CRYPTO_GATEWAY_ADMIN_USER` (default `admin`) and
`POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS` (default `USDT-TRC20,USDT-POLYGON,BTC,LTC`). On boot
the gateway seals them into `store_payment_config`; when they are absent the console offers
the one-click enable button instead.

Both production paths keep that file outside the working copy and **readable only by its
owner**: Ubuntu's native mode at `/etc/popopx-service-suite/env` (the unit's `EnvironmentFile=`
line, `install_ubuntu22.sh:747`), macOS at `/usr/local/etc/popopx-service-suite/env`. launchd
has no `EnvironmentFile=` key, so the plist exports exactly one variable, `POPOPX_ENV_FILE`,
pointing at it (`config.py:826` honours it), and never a port or an address — process env
outranks the file's values (`config.py:833-836`), so a second copy in the plist would be a
source of truth that quietly wins. Both are 0600 owned by the service account, and that is a
code-level rule rather than documentation style: `_warn_if_world_readable()`
(`gateway/app/config.py:129-148`) counts **any** bit outside the owner, so a group-readable
`0640` earns the same warning as a world-readable `0644`, because any group that can read the
file can read the bearer token inside it — `config.py:1609`
(`a_group_readable_env_file_warns_too`) is the assertion that pins that.

`load_config()` refuses to start with a sentence rather than a traceback when
`POPOPX_ADMIN_TOKEN` is missing, shorter than 24 characters or still the example value
(generate with `openssl rand -hex 32`); when `POPOPX_PUBLIC_BASE_URL` is missing — the client
`PopopxH5Launcher` signs exactly that URL, so leaving it empty signs something the phone will
reject; when `POPOPX_OFFICIAL_ED25519_PUBLIC_KEY` does not parse to 32 bytes (44 base64
characters or 64 hex); and for any malformed `KEY=value` line, out-of-range number or
non-boolean switch. Unrecognised `POPOPX_*` keys are ignored, not an error.

## Self-test

Every module ships a `self_test()`; 83 groups in total, run in one command:

```bash
# both code blocks start from the repository root
cd gateway && python3 -m app.main --self-test
```

The startup path does not run the suite — `create_app()` only runs the route gate
`assert_routes_are_gated()` (a route the token does not cover should never start listening).
The full suite is the pre-release entry point, and the three commands it needs are printed for
copying as the last step by `start_macos.sh`, `install_macos.sh` and `install_ubuntu22.sh`.

The authoritative count is the last line that command prints. On this machine on 2026-12-15
a wheel-less venv (3.11.18, `python -m venv --without-pip`, no `cryptography`, no `fastapi`)
measured **4568 checks across 80 groups**: `app.crypto_service.crypto_self_test` (needs
`cryptography`), `app.opaque_invite_codec.opaque_invite_self_test` (also `cryptography`) and
`app.main.http_self_test` (needs `fastapi`) were named as `SKIPPED` by the runner, which prints
"those paths are NOT verified here" — those three groups ran zero checks here, which is not the
same as having run and not been counted. Re-running inside a venv that has
`gateway/requirements.txt` installed measures **4850 checks across 83 groups**, and the
difference is exactly those three groups, the vault's real-cryptography branch, the
runtime-config service's 32 AES-GCM checks, the official channel's 18 wheel-only checks, the
4+2 real-signature checks in `marketplace.manifest`/`marketplace.store`, the PAP group's
8 real-signature checks, and the commerce Ed25519 group's 3 wheel-only checks: the runner prints `crypto_self_test 11 checks`,
`http_self_test 123 checks` and `opaque_invite_codec.opaque_invite_self_test 50 checks` per
group, while `app.vault` reports 44 checks with `cryptography` present and only 13 without it
(31 real seal/open/rotation checks are replaced by named `VaultUnavailable` assertions),
`app.runtime_config` is 37-versus-5 (32 real encrypt/decrypt/AAD checks need the wheel),
`presets.official_channel` is 45-versus-27 (18 decrypt/tamper/rotation checks that only run
with the wheel), `marketplace.manifest` is 34-versus-30 while `marketplace.store` is
52-versus-50, and `app.pap` is 66-versus-58 (its pinned vector, verify/tamper/foreign-key and
e2e dispatch/callback/replay checks collapse into one named `pap_crypto_unavailable` 503
assertion without the wheel), while `commerce.ed25519` is 15-versus-12 (its DER-encoded
signature cross-check needs the wheel; the pure-Python RFC 8032 path itself runs both ways), so
`4357 + 11 + 50 + 123 + 31 + 32 + 18 + 4 + 2 + 8 + 3 = 4639` → re-measured this batch as
`4568 + 11 + 50 + 123 + 31 + 32 + 18 + 4 + 2 + 8 + 3 = 4850`. The Phase 2.5 batch adds the
same 48 checks to both tiers (config field parity 2, `presets.booking_concierge` 1 — the
tamper assertion now flips the signature's first character and proves it changed —,
`commerce.booking` 27, `commerce.giftcards` 18). The Service Suite 2.0 batch adds the same
319 checks to both tiers: eight `suite.*` groups — identity 40, registry 55, subscriptions
34, entitlements 41, metering 55, channel 32, adapters 32, credentials 28 (317) — plus 2
config checks; none need a wheel. The signed-update batch adds the same 75 checks to both
tiers: `updater.manifest` 37, `updater.audit` 9 and `updater.manager` 20 (66), plus 9
config checks — a floored check interval (2), the mode default and an unknown mode's
refusal, a URL-safe base64 key loading while a mistyped key is refused, the channel-off
default (5), and the two new documented numeric defaults; none need a wheel. The business
batch adds the same 260 checks to both tiers: `app.bootstrap` 21 and ten `business.*`
groups — signing 11, cards 25, consents 19, merchants 31, commerce 31, workflows 24,
ai_services 19, service_management 19, erp_bridge 28, engine 28 (235) — plus 4 config
checks; none need a wheel. The customer-disconnect batch adds the same 19 checks to both
tiers: `business.consents` 19→34 (revoked-reason persistence on the consent row, hash-chained
consent and disconnect events with a forged-link control, and an idempotent replay receipt)
and `business.merchants` 31→35 (`resolve_session` reads a revoked row for the replay, refuses
a forged token with 401 and a foreign pairwise with 403); none need a wheel. The
connect-gateway batch adds the same 15 checks to both tiers: `app.config` 250→255,
`business.merchants` 35→40 (the default/override/off suffix, an unconfigured base and the
non-http refusal), `business.engine` 28→31 and the protocol layer 317→319 (`request_origin`
keeps scheme/host/port and refuses non-http input); none need a wheel. The web-setup batch
adds the same 47 checks to both tiers in one new group, `app.setup_mode` 47: the decision
matrix over `POPOPX_ZERO_CONFIG`, the `0600` state file (one-time token, restart reuse,
constant-time compare, world-readable refusal, permanent completion lock), the three access
modes' override matrices (https-origin trimming and refusals, the tunnel XOR rules, the LAN
detection), the atomic `.env` composer (template order and comments preserved, token rendered
once, non-POPOPX extras never carried in, backup on rewrite) and the real-loader probe that
refuses a composed file the gateway could not boot; none need a wheel. The zero-IP privacy batch adds the same 18 checks to both tiers: a new stdlib group
`app.privacy_mode` (10 — http and websocket scopes redacted to `0.0.0.0:0`, the ten
stripped source-IP header spellings plus a capitalised name, protocol headers kept,
the pre-redaction loopback fact, lifespan untouched, transparent when disabled)
plus `app.config` 255→260 (default-on, explicit off/on, unreadable-value refusal,
banner posture) and `app.setup_mode` 47→50 (the wizard's default-on, opt-out and
non-boolean refusal); none need a wheel. The embedded-node batch adds the same 46
checks to both tiers: three new stdlib groups — `app.notify_hub` 17 (every templated
order state gets a sentence, an unknown event describes nothing, amounts render from
minor units, booking starts print in UTC; an unbound pair records `skipped` instead of
sending, a minted contact token becomes one binding at redeem while an unissued token
creates none, and a bound pair's job is text plus the canonical card) — `app.broadcast`
15 (empty titles, rates outside 1–600 and oversized bodies are refused, a campaign
targets every non-blocked contact and filters by audience tags, the persisted pacing
anchor releases the allowance over a frozen clock, and pause/resume/cancel move only
legal states while the delivery counters add up) and `app.auto_reply` 12 (nothing
matches before a rule exists, the first boot seeds four business-menu rules exactly
once, exact beats contains, and the replace validation refuses malformed tables) —
plus `app.setup_mode` 50→52 (the local-node probe: a live listener reads true, a
closed port reads false); none need a wheel. The store-payments batch adds the same 27
checks to both tiers: `commerce.storefront` 24→30 (direct-address configuration validation
and echo, refusal checks and the BTCPay binding/save helpers), `commerce.trading` 35→41
(direct instructions on quotes/orders, buyer notifications and chat push, quick-confirm
settlement) and the new `commerce.btcpay` 15 (xpub validation, private-key refusal before
any request, masking, the five-step provision pipeline, wallet preview/update and
sanitized invoices); none need a wheel. The video-channel batch adds the same 47 checks to
both tiers: the protocol layer 319→323 (four H5 player shell checks), `app.broadcast` 15→22
(dual-frame card validation at enqueue, per-delivery card state and notify outcome),
`business.cards` 25→28 (the eighth `video_content` type), `business.engine` 31→33 (video
feed merge) and the new `business.video_channel` 31 (validation, sealed media references,
paid gating, player tickets and H5 player context); none need a wheel. The
loopback-proxy batch adds the same 3 checks to both tiers in `app.agent_bridge` (now
151): loopback node WebSockets pass `proxy=None` when the installed `websockets`
advertises the parameter (15+ enables environment/system proxy discovery, and a macOS
system proxy that does not exempt `127.0.0.1` otherwise hijacks the handshake), remote
node URLs keep the default, and websockets 12–14 without the parameter still builds the
legacy options; none need a wheel. The self-hosted crypto gateway batch adds the same 22 checks to both tiers in
one new stdlib group, `commerce.shkeeper_adapter` 22 (asset catalogue mapping,
Synced/Syncing/Offline → neutral 节点就绪/区块同步中/节点离线 labels, payment URI
schemes per asset, sanitized health/quote/invoice shapes that never echo an
upstream error body); none need a wheel. The bundled payment-engine batch adds one
dynamic config check on both tiers (`app.config` 260→261) for the documented numeric
default of `POPOPX_CRYPTO_ENGINE_PORT=5005`. The protocol layer is the same 323 checks on both
interpreters: without `cryptography` the new invite assertions verify the named
`invite_crypto_unavailable` degradation instead of being skipped. Every figure above was
re-measured on 2026-12-15 in the repository `.venv`'s 3.9.6 (fastapi 0.128.8): **4850
checks across 83 groups, exit 0** with the wheels installed and **4568 / 80** in
wheel-less venvs (measured on both 3.9.6 and 3.11.18);
CI re-measures both 3.9 and 3.11 on every push.
The three updater groups are `updater.manifest` (37), `updater.audit` (9) and
`updater.manager` (20): signature-over-raw-bytes ordering (unsigned bytes never reach the
JSON parser), product/format/version/schema floors, the streamed size+SHA-256 download, the
hash-chained audit log (genesis, tamper detection, refusal to append to a broken chain), the
SQLite hot backup (`integrity_check`, 0600, `O_EXCL`), both layout switches, argv-style
restart parsing, the `/healthz` version gate, rollback ordering with `rollback_failed`
reporting and the single-node lock are executable assertions on both tiers.
The nine store-node groups are `commerce.ed25519` (15 wheeled / 12 wheel-less),
`commerce.storefront` (30), `commerce.btcpay` (15), `commerce.trading` (41),
`commerce.booking` (27), `commerce.giftcards` (18), `commerce.directory` (6) and
`commerce.mcp` (12) and `commerce.shkeeper_adapter` (22); manifest signing/verification, atomic reservation, the quote →
approval → order state machine, direct-address instructions and quick confirm, BTCPay
xpub validation/private-key refusal and the five-step provision pipeline, slot capacity
under one transaction, the gift-card claim/redeem/restore lifecycle, one-shot
delivery/address seals and the JSON-RPC tool surface are executable assertions on both
tiers.
The five connector groups are `app.connectors` (34), `workflow_webhook_plugin` (57),
`carddav_connector` (43), `caldav_connector` (48) and `slack_discord_plugin` (27); HMAC/SSRF
refusal, token expiry and revocation, vCard stripping, zero CalDAV title leakage, per-workspace
signing and failed-delivery refunds are executable assertions. The scoped-token group is
`app.admin_auth` (53; two new checks prove a hyphenated `core:data-lifecycle:ro|rw` resource
parses and that `ro` covers GET only); the agent-credential tier is `security.agent_identity`
(27, wheel-free — hash-only storage, per-route scopes, revocation, audit without token
material); encryption at rest is `app.vault` (44).
The five data-lifecycle groups are `app.data_lifecycle.policy` (26), `retention` (13), `audit`
(14), `policy_engine` (20) and `cleanup` (14); the three compute groups are
`app.compute.registry` (29), `app.compute.authorizer` (31) and `app.compute.approvals` (26).
Those eight groups hold 173 checks and cover the four required scenarios directly: in-memory pass-through never reaching
the database, policy-driven erasure, content-free auditing, and default-deny node permissions;
the HTTP group added 15 checks that drive the seven new routes from 401/403 to real bodies,
including read/write separation for a hyphenated scoped token; the catalog routes add 11 more:
anonymous browse, a token-less write at 401, register→filter→detail, quota 2 then refused on
the 3rd, identity fields refused by name (`identity_field_refused`), a summary that counts by
status code and carries no field that could name a caller, and deregistration removing the
service from the public browse.
The second run was not a formality: `requirements.txt` pins ranges, so the new venv resolved
fastapi 0.165.0 with starlette 1.10.0, and starlette 1.x no longer flattens an
`include_router()` into `app.routes` — it keeps one nested `_IncludedRouter` in their place.
Reading the flat list through `isinstance(r, APIRoute)` therefore lost 30 plugin routes and
reported 39 verb+path pairs as "declared but never mounted", while
`GET /api/v1/plugins/ai/status` still answered 200 and still appeared in the OpenAPI document.
The gateway was fine; the instrument was blind, and the routes it could not see were silently
dropping out of the GET sweep rather than failing it. That check now walks nested routers before
comparing, and both fastapi versions give the same answer. The falsification control is still
there: replace `include_router` with a no-op and both versions immediately report
`every_declared_route_is_actually_mounted`.

The node group (`app.agent_bridge`, now 151 checks) gained 3 in the same version, because the live
install hit a class the degraded boot did not cover: when something on 5225 answers with bytes that
are not HTTP, `websockets` raises `InvalidMessage` — a `WebSocketException`, **not** an `OSError` —
which passed straight through the handler in `AgentBridge.start()` and took the gateway down. Every
fake in that group raised `ConnectionRefusedError`, which *is* an `OSError`, so the hole survived a
fully green suite. Those 3 now open a real listener that replies with non-HTTP bytes and let the
library pick the exception class; the last one asserts that the classes `start()` catches match
whether or not `websockets` is installed — on a wheel-less machine it asserts the three-class
fallback rather than skipping, so it cannot quietly read true on the configuration it cannot test.

A later loopback-proxy batch adds 3 more checks to the same group. `websockets` 15 enables
proxy discovery by default (environment and, on macOS, the system proxy configuration), and
a system proxy that does not exempt `127.0.0.1` turned the loopback node handshake into an
invalid HTTP response from the proxy. The checks pin `proxy=None` for loopback node URLs
only, keep the default for remote URLs, and keep the legacy option shape when the installed
library has no `proxy` parameter.

Assertions cover the protocol layer, database, configuration, scoped tokens, encryption at
rest, billing, cryptography, the node bridge, data lifecycle, compute authorization, the nine
plugins, the service catalog, the high-risk action gate, the three commercial connectors,
cross-implementation cryptography, the three official presets, and the HTTP group
`app.main.http_self_test` — that last one issues real requests
against the ASGI app, so it can tell a mounted route from a route that merely exists in source.
The previous batch's two groups are `security.scoped_acl` (51, identical on both interpreters)
and `presets.action_approval` (44, identical on both interpreters): the first pins the closed
six scopes, "a `pxs_` token stores only the SHA-256 and a 16-character prefix", the
cross-service and cross-plugin denial matrix, and the audit table's exact 8 columns (no column
can hold a caller or a body); the second pins the canonical `popopx.agent.task.v1` JSON and the
`::POPOPX_AGENT::v1::` marker, byte-exact receipt verification, one-shot consumption, the
receipt-to-task binding (a receipt for another order is refused as `receipt_mismatch` before
anything is popped), failure-closed expiry/restart, and a byte-wise database scan proving
pending state stays in memory (with a control that must be found).
The three preset groups are `presets.utility_service` (46, identical on both interpreters),
`presets.official_channel` (45 with `cryptography`, 27 without) and `presets.booking_concierge`
(62, identical on both interpreters): the first pins the menu (3 top items with 3/2/3
children — 8 leaves), URL tracking-parameter stripping, all three card styles and a byte-wise
database scan with a control that must be found; the second pins decryption of the three
welcome broadcasts, tamper refusal, the rotation envelope and "a subscription writes no
table"; the third pins the full `availability_query → booking_confirm → booking_receipt`
chain, the signed slot and receipt tokens (tamper/expiry/wrong-kind refused one by one) and a
whole-database byte scan proving no booking token lands on disk.

The three catalog groups are `marketplace.manifest` (34 with `cryptography`, 30 without),
`marketplace.store` (52-versus-50) and `marketplace.metering` (38, identical on both
interpreters): the first pins the v1 closed vocabulary, the canonical SHA-256 and optional
Ed25519 verification; the second pins the idempotent register/replace/soft-delete semantics,
the five-state review machine's transition table and the mandatory reject reason (including 11
assertions on the in-place v2→v3 upgrade: `active` reads as `published`, usage counters and
manifest hashes survive, retired statuses are refused by the CHECK);
the third pins "the ledger has exactly five columns" — 19 identity-shaped field names are
refused by name before any write (the suite names five of them), and `PRAGMA table_info` plus
a byte-wise scan together prove caller identity, queue address and request body never land on
disk (the scan carries a visible control that must be found).

This batch's three groups are `connectors.payment_adapter` (35), `connectors.commerce_adapter`
(31) and `connectors.docs_adapter` (32), identical on both interpreters: the first pins both
signature headers, the five-minute replay window, the `event_id` primary-key and per-session
credit idempotency, amount/currency mismatch refusal, refund claw-back clamped at the balance,
and a whole-database byte scan proving there is no card column (with a control that must be
found); the second pins that a `pending_payment` order can only be confirmed by a `pxaa1.`
receipt bound to that order, the one-way machine refusing out-of-order moves, both base64
signatures and delivery-id dedupe, and that names/addresses/phone numbers in an order body
never enter the parse path and never land in a column; the third pins PII key dropping and
shape scrubbing (e-mail, phone, card, id number), the exact allowlist enforced both at config
load and on every request, byte-verifiable outbound signatures, the menu shape limits and
entry-URL re-check, and a sync log with counts but no body.

`--self-test` stays the only truth gate. The `gateway/tests/` adapter parametrises
`SELF_TEST_MODULES` and calls the same `self_test()`, uses `importorskip` for
`crypto_self_test`, `opaque_invite_self_test` and `http_self_test` to keep the runner's
SKIPPED semantics, then calls `assert_routes_are_gated()` once; it does not copy a single
assertion. Twelve dedicated files bypass `self_test()` and re-prove the four scenarios at the
API level: `test_data_lifecycle.py` (9 cases) scans every `*.db*` file byte-wise with an
ephemeral control that does reach disk, proves a failed delivery still wipes and audits
`reject`, and proves erasure is idempotent with a fixed audit column set;
`test_compute.py` (13 cases) refuses unregistered / never-beaten / undeclared-capability /
unapproved / over-capacity requests one by one, asserts a successful allocation writes exactly
one row, and asserts a denial never copies the request body into `compute_audit`;
`test_presets.py` (13 cases) re-proves both presets at the API level: tracking-parameter
stripping from a menu tap and from a typed command, all three card styles
(`standard`/`receipt`/`security`), a whole-database byte scan with a control sentinel, the
`callbacks` row already redacted before it is written, the three broadcasts decrypted with
real keys plus tamper/AAD refusal, and an unchanged database hash across a subscription — the
outer fake's `__getattr__` admits only the delivery and channel-material entry points, so
touching any other method turns it red.
`test_marketplace.py` (7 cases) re-proves the catalog and anonymous metering: a
register→filter→detail→soft-delete round trip, an identical manifest registered twice adding
no row, quota 2 then refused on the 3rd while a forced record still writes, exact `by_status`
counts, four identity-shaped fields (`contact_id`/`queue_address`/`pairwise_uid`/`prompt`)
refused by name plus an unknown field, and finally a `PRAGMA` column census (exactly five
columns) with a byte-wise scan carrying a visible control proving the caller sentinel is
absent from every `*.db*` file;
`test_booking.py` (6 cases) walks the booking loop at the API level: menu→slot card→button→
signed receipt card→voucher card, tampered/expired/wrong-kind tokens each returning a named
error code, a zero-retention tap writing no cards or outbox rows, and the Webhook adapter's
request to a fake merchant HMAC-signed with no contact, queue or UID in the body, while an
unsigned merchant answer is refused.
The previous batch adds three more: `test_scoped_acl.py` (7 cases) proves over real HTTP that a
read-only token gets 403 on a write and lands no row, that service A's token touching service B
is always `foreign_service`/`operator_only`, that a revoked token's next request is 401, that
the plugin allowlist is exact to the id (an unmounted prefix is `unknown_plugin`), that an
expired token is refused, and that the audit table has exactly 8 columns plus a byte-wise scan
with a visible control (the request-body sentinel is in no file); `test_catalog_lifecycle.py`
(6 cases) proves the old behaviour is unchanged (stateless registration still lands
`published`), that draft→pending_review→approved→published is the only public path, that a
reject needs a reason and can be resubmitted, that a suspension hides browse and detail, that
an out-of-order transition is `transition_invalid`, that a replace during review is
`status_locked`, and that public browse lists published rows only;
`test_action_approval.py` (8 cases) proves empty/forged/tampered/foreign receipts execute zero
times, that a genuine receipt releases exactly once and a replay is `receipt_not_pending`,
that deny/cancel/expiry execute nothing, that a restart fails closed, and that only the HMAC
key row persists while pending payloads stay in memory (another byte-wise scan with a control
that must be found).
This batch adds three more: `test_payment_adapter.py` (6 cases) drives real HTTP through both
signature headers, the three named refusals for forged/stale/missing signatures, replay and
per-session idempotency granting exactly once, and the root+HMAC refund with a balance-clamped
claw-back; `test_commerce_adapter.py` (4 cases) walks order→receipt confirm→settlement→
fulfilment→refund and proves a forged receipt and a replayed webhook change no state;
`test_docs_adapter.py` (6 cases) proves PII is stripped before egress and never stored, an
off-list URL is refused again at push time, an oversized menu is refused, and the sync log
carries no body or URL.
The signed-update batch adds one more: `test_updater_e2e.py` (7 cases) runs a real local HTTP
release server, a real restart subprocess and a real health endpoint — no mock sits on the
security path: a signed upgrade lands the new tree, swaps the symlink and leaves an
`integrity_check`-clean 0600 backup; a tampered artifact is refused by SHA-256 with no switch
and no backup; a forged signature is refused before the artifact URL is ever requested; a
failing `/healthz` rolls the tree and the database back (the `.bak` is retained) after the
new build's "migration" had already written to it; the checkout layout (install root == live
tree) switches in place; the mode table (`manual` refuses automatic runs, `security_only`
refuses a non-patch, a manual trigger is always allowed, a patch applies automatically) and
the console doors (anonymous 401, disabled-channel 503, unconfirmed apply 400, dispatched
apply 202) are exercised at the API level.
The web-setup batch adds one more: `test_setup_wizard.py` (13 cases) drives the real thin
setup app through Starlette's `TestClient` from a non-loopback peer (so the one-time code
gate is always exercised): cold start enters Setup Mode, a wrong setup code is refused
without writing anything, apply lands an atomic `0600` `.env` that the real `load_config`
boots, a second apply is permanently locked with the file byte-identical, the public-domain
mode composes a production env, and a configured deployment's `/setup` / `/api/v1/setup/*`
remnants answer without widening the normal gate.
The video-channel batch adds `test_video_mall_e2e.py` (7 cases): the zero-IP middleware
redacts a concrete client to `0.0.0.0:0` and strips source-IP headers, creator/ecommerce
onboarding mints the `&gateway=` connect URI, video creation/publication/catalog/mine
returns sealed references and locked/unlocked cards, the H5 player enforces CSP, ticket
tamper/scope/expiry refusals and entitlement unlock, the ecommerce mixed physical+digital
order splits settlement and pushes verified fulfillment cards, admin broadcast builds
signed video/product cards with validation refusals, a real loopback WebSocket fake node
receives dual-frame text+card deliveries and idempotent `notify_events` rows, and a v15
database migrates to v16 without losing legacy campaigns. The self-hosted crypto gateway batch adds `test_shkeeper_gateway.py` (8
cases): safe intranet URL validation, vault sealing/masking and rotation,
v16→v17 and v17→v18 migrations, multi-coin quote/order `payment_channels` over an injected
transport with a script-free CSP checkout shell, the webhook rejection matrix
(missing/wrong API key, missing/expired timestamp, bad signature, tampered raw
body, asset/currency/amount mismatch, unpaid, unknown invoice), idempotent
settlement with sanitized audit rows, per-coin wallet validation and automatic payout,
installer credential bootstrap and one-click enable, admin status/test/rotate/payout auth
boundaries, and zero upstream-brand leakage in the built console and API responses. The
bundled payment-engine batch adds `test_payment_engine.py` (2 cases): the stdlib engine over
real loopback HTTP (quote, invoice, HMAC-signed settlement callback, payout and insufficient
balance refusal) and `scripts/payment_engine_local.sh` provisioning/starting/stopping the
engine with `0600` credentials that never appear in output; `test_setup_wizard.py` grows to
14 cases with installer-exported `POPOPX_CRYPTO_*` values persisted verbatim into `.env`.

```bash
# Still from the repository root (cd .. if the block above left you in gateway/)
python3.11 -m venv .venv                      # 3.11 is the suite's target interpreter
.venv/bin/pip install -r gateway/requirements-dev.txt
cd gateway && ../.venv/bin/python -m app.main --self-test   # 83 groups green, no SKIPPED (4850 here)
../.venv/bin/python -m pytest                                # 420 passed across 33 files: lifecycle 9, compute 23, presets 13, catalog 7, booking 6, ACL 7, review 6, approval 8, payment 6, commerce 4, docs 6, security 38, outbound-IDNA 6, node pool 14, runtime config 11, PAP 32, PAP pull 6, PAP SSRF 6, agent identity 12, self-test gate 83, federated store E2E 15, booking+gift cards 7, Service Suite E2E 9, signed update E2E 7, business E2E 7, health probes 7, setup wizard 14, privacy no-IP 15, node autodeploy 6, store payments 13, video mall 7, crypto gateway 8, bundled payment engine 2
```

### Remote CI (GitHub Actions)

`.github/workflows/ci.yml` moves the gates above into the cloud. It runs on push / PR to
`main` and on `workflow_dispatch`; a newer push to the same ref cancels the older run. Five
jobs:

- `self-test` matrix on Python 3.9 and 3.11: installs `gateway/requirements-dev.txt`, then
  requires the self-test line `4850 checks passed across 83 groups` with no
  `group(s) skipped`, and pytest `420 passed`.
- `wheel-less`: on 3.11, creates an empty venv with `python -m venv --without-pip`, first
  asserts that `fastapi` and `cryptography` both fail to import, then requires
  `4568 checks passed across 80 groups` with exactly 3 named SKIPPED groups
  (`crypto_self_test`, `opaque_invite_self_test`, `http_self_test`).
- `compile-gate` matrix on 3.9 and 3.11: `python -m compileall -q gateway` over every `.py`
  file in the tree (refusing to pass on fewer than 50 files).
- `dependency-audit` matrix on 3.9 and 3.11: installs `gateway/requirements.txt` into a clean
  venv, runs `pip-audit` on it, and classifies the report against the recorded
  `scripts/ci/advisory-baseline-<python>.json`; only advisories that are NEW relative to the
  accepted baseline turn it red.
- **`CI Gate`**: the fixed-name aggregate job (`needs: [self-test, wheel-less, compile-gate,
  dependency-audit]`, `if: always()`), parses `toJSON(needs)` and requires every mandatory job
  to be exactly `success`, then downloads each leg's result artifact and re-checks the
  counts. A skipped matrix leg, a missing artifact or a drifted count turns it red instead of
  false-green.

Every job pins `runs-on: ubuntu-24.04` rather than `ubuntu-latest`: measured on 2026-11-28,
`ubuntu-latest` resolved to Ubuntu 26.04, and `actions/python-versions` has no CPython 3.9 x64
build for 26.04, so the 3.9 leg dies in setup-python (that is what the first run `46149466859`
did; 3.11 and wheel-less passed and `CI Gate` correctly went red). The `ubuntu-24.04` manifest
provides both 3.9.25 and 3.11.18; after the fix, run `46149623216` has all four jobs green.

Those three counts are **gates**, not descriptions: when the suite gains or loses assertions,
update the expected strings in ci.yml in the same commit — never loosen them to turn a red run
green. CI does not replace the local measurement; it re-runs the same numbers on a clean
machine.

## Cross-implementation crypto check

`crypto_self_test()` is a same-language round trip: it proves the module is self-consistent,
not that a phone can read these bytes. The other half is
`official_tools/swift_crypto_oracle.swift`, which uses CryptoKit — the same system framework
the client's `ChannelKeyRotationManager.swift` uses — to open and seal the counterpart
fixtures. No SPM, no network:

```bash
swiftc -O -o /tmp/oracle official_tools/swift_crypto_oracle.swift
/tmp/oracle selfcheck
cd gateway && python3 -m app.crypto_service emit /tmp/py.json && cd ..
/tmp/oracle verify /tmp/py.json                        # Python seals, CryptoKit opens
/tmp/oracle seal --out /tmp/sw.json
(cd gateway && python3 -m app.crypto_service open /tmp/sw.json)   # and the other direction
/tmp/oracle verify /tmp/py.json --tamper aad                      # all three forgeries must be refused
```

`--tamper aad` is the only forgery whose signature is still valid, so it is the only one that
tests whether the AAD is actually doing work. Fixture keys are generated per run; no envelope
private key touches disk.

Opaque invite links have the same kind of counterpart check.
`official_tools/swift_opaque_invite_oracle.swift` reads the HKDF parameters and the two published
vectors (service account, channel) from `gateway/app/opaque_invite_vectors.json`, recomputes the
key and the ChaCha20-Poly1305 ciphertext with CryptoKit, compares them byte for byte, then checks
decoding, absence of plaintext and rejection of a flipped tag; the 50 assertions in Python's
`opaque_invite_self_test` share that same JSON. The vector file lives under `gateway/app/` because
the Dockerfile copies only that directory:

```bash
swiftc -O -o /tmp/opaque_invite_oracle official_tools/swift_opaque_invite_oracle.swift
/tmp/opaque_invite_oracle gateway/app/opaque_invite_vectors.json
# PASS opaque invite v1: 2 vectors, 2 URI kinds, CryptoKit agrees
```

## Compute vouchers (POPX-CP)

```bash
cd gateway && python3 ../official_tools/gen_voucher.py --help
```

Lifecycle is `DRAFT → ONLINE → SUSPENDED`, and the default is `ONLINE`:
`POPOPX_BILLING_REQUIRE_VOUCHER=0` creates the account already usable, meters every action and
records every ledger row without anybody redeeming a code. Set it to `1` for admission mode —
the account then starts `DRAFT`, metered calls answer 409 `account_draft` until a signed voucher
is redeemed, and `POPOPX_OFFICIAL_ED25519_PUBLIC_KEY` becomes a boot requirement.
The Ed25519 private key only ever lives on the
minting box; the gateway verifies offline with the public key, which is why it cannot create
codes. When a balance runs out, plugins are fused (`GateDecision`), and that decision is the
same code path the console reads back.

## Boundaries

- The spelling of the silent intercept prefixes `::CB::`, `::popopx_sys::`, `::REF::`,
  `::SSO_SCAN::` and of the ECO envelope `::POPOPX_ECO::<compact JSON>` is dictated by the
  client source. Changing those bytes changes the protocol.
- `POST /api/v1/verifyH5Auth` is HMAC-SHA256 with a ±300 second window.
- Actually executed here: `uvicorn` starting the process, a real `websockets` handshake and
  reconnect, offline mint → HTTP redeem → `DRAFT→ONLINE`, the 402 fuse when the balance is
  gone, `node_unreachable` 503 when the node is absent, and the token-free SSO polling while
  writes still require the token. The node side was not a stub: commands went to a real
  `popopx-chat` node (7.1.2.0) started on this machine, which accepted and executed `/users`,
  `/_create user`, `/_contacts`, `/_profile`, `/_accept`, `/_send` and `/_address`, and
  `/healthz` reported `node_connected: true`. `/_address` got as far as the SMP broker before
  failing, and `detail` carried the node's own words, `errorAgent / BROKER / NETWORK /
  timeoutError` — this sandbox has no SMP egress, so grammar and wiring are not the suspects.
- What the launchd side **cannot** do (`install_macos.sh` does not pretend otherwise, and its
  plists carry no key for any of it): there is no peer for `KillSignal=SIGINT` — launchd sends
  SIGTERM on stop. Uvicorn's `HANDLED_SIGNALS` covers SIGINT and SIGTERM alike
  (`.venv/.../uvicorn/server.py:32-35`), so the graceful drain still happens; if you really want
  SIGINT, `sudo launchctl kill SIGINT system/com.popopx.gateway`. There is no peer for
  `ProtectSystem=strict`, `ReadWritePaths=`, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges` or
  `RestrictSUIDSGID`; the only substitutes are the dedicated account, `src` staying
  `root:wheel 0755` (so the service account cannot edit its own code), `Umask 077`, and `TMPDIR`
  pointed at a 0700 directory inside the state tree. There is no peer for `MemoryMax=768M`:
  `SoftResourceLimits.ResidentSetSize` exists as a key but Darwin does not enforce RLIMIT_RSS,
  and `NumberOfFiles` must **not** be set — `launchd.plist(5)` says it writes the global
  `kern.maxfiles`. There is no peer for `StartLimitBurst`/`StartLimitIntervalSec`: launchd never
  gives up retrying, and `ThrottleInterval` is only the floor on the gap between attempts, not a
  `RestartSec` delay — which is the entire reason the config gate runs before `bootstrap`. Do not
  use `KeepAlive.NetworkState` either; the man page states it is "no longer implemented". There is
  no journal, only the two `StandardOutPath`/`StandardErrorPath` files, and **this suite does not
  rotate them**: newsyslog would have to move a file descriptor launchd already holds, so the
  safe procedure is `mv` followed immediately by
  `sudo launchctl kickstart -k system/com.popopx.gateway` to make the service reopen its files —
  that is what the installer's NEXT STEPS prints, not a config that pretends to roll on its own.
- The zero-retention boundary is "no database write", not "no memory dump": the buffer is
  overwritten after delivery, but Python may already have copied the bytes, and swap, core dumps
  and an opponent allowed to read process memory are outside the guarantee. `TempArea` deletes
  only when the caller passes the same area to an erase or sweep — a path left in the database
  never deletes anything by itself.
- Compute registration has no HTTP endpoint; it is the operator-side `registry.register_node`
  call. `POST /api/v1/compute/allocate` records the control-plane decision and does not dispatch
  a task to the node. Live Personal Node / Dedicated Worker, GPU and public-network heartbeat
  behaviour is **unverified**; this machine only exercised the registry/authorizer unit
  semantics and the HTTP semantics. Audit rows can be deleted or rewritten by anyone with read
  and write access to the database — they are not WORM storage.
- Not done here: an end-to-end send/receive with a real iOS client (needs a reachable broker),
  and the shape of the successful `userContactLinkCreated` frame — only failure frames were
  available, so `show_contact_address()` treats exactly one case, `userContactLinkNotFound`, as
  "no address yet" and re-raises every other refusal verbatim. Everything green above is
  reproducible on this machine and assumes nothing about an operations server.
