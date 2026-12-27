# popopx-service-suite
<!--
  Copyright (c) 2026 POPOPX (popopx.chat)
  SPDX-License-Identifier: AGPL-3.0-only
-->

简体中文 · [English](./README.md)

POPOPX 服务号的后端套件：网关（FastAPI）、计费（POPX-CP）、频道信封加密、九个业务插件，
以及一个浏览器管理后台。协议与随包的 POPOPX iOS 客户端逐字节对齐；开源节点只通过
`ws://127.0.0.1:5225` 连接，本套件不链接、不修改、也不重新分发它的任何代码。

其中四个连接器面向自建办公栈：`workflow_webhook` 把事件以 HMAC-SHA256 签名推给
Node-RED / Activepieces，并把入站动作强制转成人工确认卡片；`carddav_connector` 与
`caldav_connector` 只按关键词/时间窗现场查询，返回前剥离私密联系字段与会议标题；
`slack_discord` 把一个工作区的入站 webhook 作为独立的出站通道，逐工作区保存密钥并按次计费。

## 30 秒开箱即用

不需要 `.env`，也不需要配置文件。四选一：

```bash
./install.sh                     # 在检出里：浏览器向导 http://127.0.0.1:8787/setup
curl -fsSL https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/main/install.sh | bash   # 同上，无需检出
docker compose up -d && docker compose logs gateway | grep 'setup code'    # 容器方式；一次性初始化码只打印一次
./scripts/quickstart.sh                                                    # 在 git 检出里直接跑（开发者）

# 其他任何位置：按不可变钉死源执行，不要跑移动的 main
PIN=v1.2.1   # annotated 发布 tag；v1.1.0 还没有这个脚本
curl -fsSL "https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/$PIN/scripts/quickstart.sh" -o /tmp/popopx-quickstart.sh
echo "8501b0f5fc275706b94e5796c67b010c1262d974ab278414cbaae90d5e8bf9ca  /tmp/popopx-quickstart.sh" | shasum -a 256 -c -   # Linux 用 sha256sum -c -
POPOPX_QUICKSTART_TARBALL="https://github.com/popopx-chat/popopx-service-suite/archive/$PIN.tar.gz" bash /tmp/popopx-quickstart.sh
```

摘要对不上就停：删掉文件，不执行。旧说明里指向 `main` 的 URL 只给跟分支的开发者用——生产
安装执行的是不可变字节。本钉是 annotated `v1.2.1` tag（2026-12-27 发布）；上面的摘要已按
该 tag 内的 `scripts/quickstart.sh` 重新取值——不要把它复制到更晚的树。`v1.2.0`
（2026-12-13，tag 对象 `da51b11e`，peeled `894d387`）是前一版 Release，其自身钉的摘要
（`a49494de…`）仅适用于那个 tag。`v1.1.0`（2026-12-05，tag 对象 `2b38c10`，peeled
`e5c5395`）早于 `scripts/quickstart.sh`；要与该旧 Release 对齐的安装用其自带的
`install_macos.sh` / `install_ubuntu22.sh` / `docker-compose.yml`。R10 staging 准入仍为
`BLOCKED_STAGING_PREREQUISITES`：本次 Release 发布的是不可变安装字节，不是 staging 验收。

未配置的启动不再静默铸钥。在默认 `POPOPX_ZERO_CONFIG=auto` 下，只要管理员令牌缺失/过弱或
公网基址缺失，网关就进入 **Setup Mode**，只提供浏览器向导：其余所有路径一律
`503 setup_required`，直到向导三步写入可启动的 `.env`（原子、`0600`、模板全部键）并由同一
进程热切换到完整网关。一次性初始化码只在启动时打印一次，并以 `0600` 存在
`.setup-state.json`；直连 loopback 的浏览器可免码，经代理的请求绝不免。完整流程见
[浏览器初始化向导](#浏览器初始化向导setup)。

一条命令路径（`install.sh`、`scripts/quickstart.sh`、`install_ubuntu22.sh` 与
`install_macos.sh`）也会自动预置并拉起内置的仅回环收款引擎（默认 `127.0.0.1:5005`，可用
`POPOPX_CRYPTO_ENGINE_PORT` / `--crypto-engine-port` 修改）：高强度 API、回调与出款凭据由
Python 生成到 `0600` 文件（永不打印），导出给网关并在启动时封存进 SQLite，因此全新商户
后台打开即显示「安全收款通道已就绪」，无需手工填写任何内网地址或密钥。

1.x 版的零配置引导原样保留、只差一个显式开关：设置 `POPOPX_ZERO_CONFIG=on` 即生成管理员
令牌、保险库主密钥、商户签名种子与 v18 SQLite 数据库，落在 `POPOPX_DATA_DIR`（默认
`~/.popopx`；目录 `0700`、文件 `0600`），并且只把管理员令牌打印一次——钉死的 `v1.2.0`
quickstart 脚本走的正是这条路，因为那个 Release 早于本向导；钉死的 `v1.2.1` quickstart
脚本以默认 `POPOPX_ZERO_CONFIG=auto` 启动网关，因此在未配置的启动中进入浏览器向导，并同时
预置内置的回环收款引擎。无论哪条路径完成配置，都打开控制台（默认
`http://127.0.0.1:8080/#business`）：三步免费开店向导会从 8 个行业模板里
播种示例商品/预约时段与欢迎语，签发企业身份卡片和
`popopx://service/<id>?fp=<指纹>&channel=<令牌>` 连接 URI 及内联二维码；控制台里的沙盒不用
第二台设备就能走完下单、预约、报价、售后与 AI 客服。

**零配置是引导路径，不是生产模式。** 它只用于本地评估和铸造引导密钥的那一次首启。上线前
必须设置 `POPOPX_ENV=production` **且** `POPOPX_ZERO_CONFIG=off`，并自行提供
`POPOPX_ADMIN_TOKEN` 与 `POPOPX_VAULT_KEY`：生产下 `ZERO_CONFIG=on` 直接拒启
（`ZeroConfigError`），`auto` 转入 Setup 向导而不铸任何钥，`off` 保持加载器的响亮拒启——
「让生产自己铸钥」依旧不是兜底，是 fail-closed。
细节见 [`docs/BUSINESS_SUITE_GUIDE.md`](docs/BUSINESS_SUITE_GUIDE.md)。

## 浏览器初始化向导（`/setup`）

零终端路径：一条命令，之后全部在浏览器里完成。

```bash
./install.sh                     # 检出 → venv → 依赖 → Setup Mode，向导在 http://127.0.0.1:8787/setup
./install.sh --port 18088        # 换端口
./install.sh --host 0.0.0.0      # 让局域网里的手机也能打开向导
curl -fsSL https://raw.githubusercontent.com/popopx-chat/popopx-service-suite/main/install.sh | bash
```

**Setup Mode 怎么判定。** 在加载任何配置之前，网关读取与 `load_config` 相同的来源（`--env`
指定的文件、`POPOPX_ENV_FILE`、检出根目录的 `.env`，再叠加进程环境），只问一个问题：
管理员令牌是否 ≥ 24 字符且不是已知占位值、公网基址是否能解析为 http(s)？默认
`POPOPX_ZERO_CONFIG=auto` 下任何缺口都进入 Setup Mode；`POPOPX_ZERO_CONFIG=on` 保留旧的
静默引导、`off` 保留旧的响亮拒启——显式开关代表操作者自己知道在做什么。已配置的部署
（强令牌 + 生产基址）与本功能出现之前逐字节同行为：`/setup` 302 到 `/`、
`/api/v1/setup/status` 回答 `initialized: true`、向导写入口保持锁定。

**Setup Mode 提供什么。** 向导页、三个健康探针（readiness 回答 `200` 且 `ready: false`——
监管进程不该重启未配置的进程，负载均衡也不该分流它）和两个 API 端点。其余所有路径——
控制台、业务 API、旧书签——一律
`503 {"error": "setup_required", "setup_url": "/setup"}`，`/` 重定向到 `/setup`。一次性
初始化码在首启时生成、只打印一次、以 `0600` 存在目标 `.env` 旁的 `.setup-state.json`；
请求可以用 `x-setup-token` 头或请求体提交它。直连 loopback 的浏览器（对端套接字是
`127.0.0.1`/`::1`，且没有任何 `X-Forwarded-*` 头）可以免码——经代理的请求即使套接字在
本机也绝不免。请求体上限约 32 KiB，超过即 `413 body_too_large`。

**向导三步**（`/setup`，中英双语）：安全（输入初始化码，或从 loopback 直接继续）、接入
方式、可选集成。接入方式三选一，全部服务端校验：

- `public_domain` —— 一个 `https://` 源，不允许路径、凭据、查询串或片段；向导写入
  `POPOPX_ENV=production`、`POPOPX_PUBLIC_BASE_URL` 与 `POPOPX_BUSINESS_GATEWAY_URL` 为该
  源、`POPOPX_ALLOWED_HOSTS` 为其主机名、`POPOPX_TRUSTED_PROXIES=127.0.0.1`，网关绑定
  loopback 藏在你的 nginx 后面。
- `tunnel` —— 命名 Cloudflare 隧道（令牌记录为 `POPOPX_CLOUDFLARED_TOKEN` +
  `POPOPX_CLOUDFLARED_MODE=token`，给了公网 URL 则组合出的 env 是生产档）或免凭据的
  quick tunnel（`CLOUDFLARED_MODE=quick`，开发档、loopback 源）。
- `lan` —— `http://<探测到的局域网 IP>:<端口>`，绑定 `0.0.0.0`；页面同时显示 loopback 与
  局域网两个 URL，并实时预览当前方式下的顾客扫码入口
  （`popopx://service/<id>?fp=…&channel=…&gateway=<基址>`）。

第三步记录可选的 BTCPay 门店（URL、store id、API key）与 SimpleX 节点地址。BTCPay 三键
必须同时给出（只给 `btcpay_store_url` 会被拒绝）；节点地址必须是 `ws(s)://` URL——生产档的
远程节点必须是 `wss://` 并记录远程放行。以上全部可跳过：不填就写安全默认值，启动时没有任何
降级。

**apply 是唯一的写。** `POST /api/v1/setup/apply` 用模板组合出完整的 110 键 `.env`
（保留操作者已有值与注释，绝不把非 POPOPX 杂项带进来），先让组合文本在临时文件上过一遍
真实的 `load_config`（loader 会拒的文件永远落不成 `.env`），然后原子写入：原 `.env` →
`.env.bak-<UTC>`（`0600`），新文件走 mkstemp + fchmod `0600` + fsync + `os.replace`。
响应把生成的 64 位十六进制管理员令牌**只返回一次**（浏览器存下它并跳到控制台）；旧
`.env` 里已有的强令牌会保留、不轮换。约一秒后向导自己的 HTTP 服务在同一 PID 上停下，
进程对刚写的文件重跑 `load_config()` 并服务完整网关——没有监管进程、不需要第二条命令、
不重启。完成位此后永久：之后任何 apply 都回 `403 setup_already_completed` 且不碰文件。
删掉 `.setup-state.json` 会重新武装向导；把那当作一次完整的重新初始化。

**容器注意。** 没有 `.env` 时 `docker compose up -d` 同样进入 Setup Mode（初始化码出现在
`docker compose logs gateway | grep 'setup code'`，host 网络下向导就在发布端口上）。向导写
出的 `.env` 在容器**内部**，容器重建后向导会再次启动；需要重建的部署请保留宿主侧 `.env`
（compose `env_file`），或设置 `POPOPX_ZERO_CONFIG=on` 走卷持久化的 1.x 引导路径。

## 零 IP 留存隐私模式与 Cloudflare Tunnel 双向隐身部署

`POPOPX_PRIVACY_NO_IP_LOG`（默认 `true`）让网关在最外层 ASGI 层抹除访问者来源地址，
早于任何其他观察者：

- `scope["client"]` 被改写为 `("0.0.0.0", 0)`：`request.client.host` 与一切 ASGI 级记录
  读到的都是占位符，而不是真实地址；
- 所有携带来源 IP 的请求头都从 scope 中剥离（`X-Forwarded-For`、`X-Real-IP`、
  `CF-Connecting-IP`、`True-Client-IP`、`Forwarded`、`X-Client-IP`、
  `X-Cluster-Client-IP`、`Client-IP`、`X-Originating-IP`、`CF-Pseudo-IPv4`）——即使隧道或
  nginx 把地址塞了进来，应用代码也无从取回；协议头（`Host`、`X-Forwarded-Proto`/`-Host`、
  `Cookie`）原样保留，Host 校验与 H5 HMAC 照常工作；
- 这一层最后挂载，因此先于 `admin_gate`、体积限制、路由、限流器、审计写入与异常处理器执行：
  本该携带地址的记录一律写 `0.0.0.0` / `redacted`；姿态由 `/api/v1/diagnostics` 的
  `config.privacy_no_ip_log` 报告；
- 剥除前先捕获两个事实放到 scope 上：剥除前的 loopback 布尔值（服务目录默认的「仅本机写」
  规则查它，所以地址被抹掉后本地注册照常可用）与 `client_redacted` 标记。
  `POPOPX_PRIVACY_NO_IP_LOG=0` 则逐字节恢复历史的 IP 行为。

开关就是 `/setup` 向导里一级的「零 IP 留存隐私模式（推荐）」复选框（默认已勾选，写入
`POPOPX_PRIVACY_NO_IP_LOG=true`），`GET /api/v1/setup/status` 会返回它、apply 响应会回显它，
控制台「设置 → 网关与隐私」面板与诊断表也都会显示。商城 / 预约 / 文章 H5 的功能完全不变：
页面照常渲染、配对 HMAC 照常验签——消失的只有访问者的来源地址。

### Cloudflare Tunnel：双向零公网 IP

配合 Cloudflare Tunnel，部署在两个方向上同时隐身：主机不开放任何入站端口、不持有公网
地址，Cloudflare 持有公网域名与 TLS，网关自身留存**零**个访问者 IP。此布局不需要部署
`popopx-chat-cli`。

1. **快速试用（临时域名）。** 在网关旁边运行下列命令，把终端打印的
   `https://<随机名>.trycloudflare.com` 填回向导的隧道域名字段：

   ```bash
   cloudflared tunnel --url http://127.0.0.1:8787        # macOS / Linux
   cloudflared.exe tunnel --url http://127.0.0.1:8787    # Windows
   ```

   临时域名每次重启都会变化，仅适合试用。

2. **固定域名（Cloudflare Zero Trust）。** 在 Zero Trust 控制台 → Networks → Tunnels →
   Create a tunnel → 选择 Cloudflared，命名为例如 `popopx-store`；在
   「Install and run a connector」复制带 `--token` 的命令并在本机运行
   （`cloudflared tunnel run --token <YOUR_TUNNEL_TOKEN>`）；在 Public Hostname 添加
   `shop.yourdomain.com`，Service Type 选 `HTTP`，URL 填 `127.0.0.1:8787`；然后把固定
   域名填进向导（或控制台面板），保持隐私开关开启，保存并启用。

向导与控制台面板以中/英双语内嵌这份分步说明并提供一键复制按钮，内置状态行直接点名姿态：
当前服务仅监听 `127.0.0.1:8787` 本地回环，所有外部流量均经 Cloudflare 加密出站隧道进入，
且网关已自动剥离访问者 IP 头——无需部署 `popopx-chat-cli`，即可兼顾完整商城 / 预约 / 文章
H5 与双向 IP 隐身。

**套件内的证明。** `gateway/tests/test_privacy_no_ip.py` 驱动一个传输层会报告具体 peer
并发送 `X-Forwarded-For` / `CF-Connecting-IP` 的真实 HTTP 栈：处理器看到的是 `0.0.0.0:0`，
两个头都读不到，而 `X-Forwarded-Proto` 仍可读；websocket scope 同样被抹除；关闭时逐字节
保留旧视图；真实网关的「仅本机写」目录规则在地址被抹掉后仍接受本地写入、仍拒绝远程对端。

## 协议与商标

代码以 **AGPL-3.0-only** 授权，全文见 [`LICENSE`](LICENSE)，与 `popopx-chat` 主仓库同源同协议；
每个源文件顶部的 `Copyright` + `SPDX-License-Identifier: AGPL-3.0-only` 两行就是这份许可的入口。
你可以自由使用、修改、再分发；AGPL-3.0 第 13 条的条件是：改了这个套件又通过网络给别人用，
修改版源码要一并提供。

**商标不在这份授权里。** `POPOPX` 名称、标识、`popopx.chat` 域名与“POPOPX Service Suite”产品名
归 POPOPX 所有——分发修改版请改名，不要以 POPOPX 的名义提供部署、服务或背书，也不要把分支
说成官方产品。`official_tools/` 里的示例密钥、`.env.example` 里的示例 token 都是占位值，
自托管前换成自己的。安全报告走 [`SECURITY.md`](SECURITY.md) 里的私密渠道，不要开公开 issue。

## 目录

```text
popopx-service-suite/
├── LICENSE
├── README.md                英文版（默认），内容与本文档逐节对应
├── README.cn.md             本文档（中文）
├── install_ubuntu22.sh      生产安装（Ubuntu 22.04，默认 docker；--mode native 走 systemd）
├── install_macos.sh         生产安装（macOS，launchd 原生，没有 docker 模式）
├── install.sh               一键启动 → 浏览器初始化向导 /setup（检出或 curl | bash）
├── start_macos.sh           开发一键启动（macOS，venv + 本机节点）
├── docker-compose.yml       网关 + 节点 + crypto-engine（payments profile，仅回环）
├── .env.example             全部配置项与注释；复制为 .env
├── deploy/payment-engine/   内置轻量仅回环收款引擎（Dockerfile + stdlib engine.py）
├── scripts/
│   ├── popopx-suite         运维入口：popopx-suite update status|check|apply|update|daemon
│   ├── payment_engine_local.sh  共享凭据预置与引擎守护（install.sh / quickstart.sh）
│   └── quickstart.sh        30 秒零配置启动（仓库内直跑，或钉死源 curl | bash）
├── official_tools/
│   ├── gen_voucher.py       POPX-CP 算力码离线铸造与校验
│   ├── sign_release_manifest.py   生成/签名/校验 release-manifest.json（keygen、self-test）
│   ├── swift_crypto_oracle.swift  用 CryptoKit 对照 iOS 端字节（见下）
│   └── suite_channel_oracle.swift 用 CryptoKit 对照 Service Suite 通道分层派生（见下）
└── gateway/
    ├── Dockerfile
    ├── requirements.txt     fastapi / uvicorn / pydantic / cryptography / httpx / qrcode / websockets
    ├── requirements-dev.txt 同一批运行时依赖 + pytest（生产启动器不读）
    ├── presets/             官方预设包：utility_service / official_channel / booking_concierge（python -m presets）
    ├── marketplace/         开放服务目录：manifest / store / metering（popopx.service.manifest.v1）
    ├── connectors/          商业连接器：payment_adapter / commerce_adapter / docs_adapter
    ├── suite/               Service Suite 2.0：身份、注册表、订阅、权益、计量、通道、适配器与签名凭证
    ├── business/            商业层：商户、签名卡片、交易、工作流、AI 客服、售后与 ERP 桥
    ├── updater/             签名发布更新：manifest / audit / manager（python -m updater）
    ├── tests/               pytest：self_test 适配器 + 生命周期/算力/预设/目录/预约/支付/电商/文档/PAP/更新器/setup 单元测试
    └── app/                 config database admin_auth vault billing_service crypto_service agent_bridge setup_mode setup_app main
        ├── data_lifecycle/  policy retention audit policy_engine cleanup
        ├── compute/         registry authorizer
        ├── pap/             envelope（规范化 JSON + Ed25519）与 scheduler（注册表、路由、重放台账、回调）
        ├── plugins/         ai_agent alert_ops privacy_sso polls web3_bridge
        │                    workflow_webhook carddav_connector caldav_connector slack_discord
        └── static/          index.html 管理后台
```

## 环境要求

- 开发：macOS 13+（Apple Silicon 或 Intel）；生产：Ubuntu 22.04 LTS，或 macOS 13+ 的 launchd
  原生路径（`install_macos.sh`）。
- 起服务要 Python 3.11 加 `gateway/requirements.txt` 里的 wheel。没装这些 wheel 的机器上并
  没有「降级 HTTP 路径」这回事：`create_app()` 直接抛 `RuntimeError: FastAPI is not installed;
  run ./start_macos.sh, ./install_macos.sh or ./install_ubuntu22.sh first`（后面拼 `ImportError` 原文，见
  `gateway/app/main.py:3916`）。这种机器能做的是跑 83 组自检里的 80 组——运行器会把依赖那两个
  wheel 的组点名 `SKIPPED`。下面「自检」里的 **4568 条 / 80 组** 就是这么来的，它不是一台正在
  应答的网关。
- Python 3.11 是**唯一受支持的生产解释器**（决策 D1，见
  `docs/audit/DECISION_D1_PYTHON39_AND_ANYIO_CVE.md`）。Python 3.9 仅保留为 CI 兼容性回归层：
  不提供生产支持、不出具安全修复，其依赖层保留已记录的 advisory（含 CVE-2026-63374），
  直至该层退役。
- 需要一个正在运行的 `popopx-agent` / `popopx-chat` 节点，它的 WebSocket 控制口在
  `127.0.0.1:5225`。没有节点也能起服务，见下面「启动行为与插件开关」。
- Ubuntu 默认 `--mode docker` 需要 Docker Engine 与 Compose 插件；未加 `--skip-apt` 时安装脚本会
  从 Ubuntu 源安装 `docker.io`、`containerd`、`runc` 与 `docker-compose-plugin`。内置收款引擎以
  `payments` Compose profile 或原生 systemd/launchd 服务运行，并且始终只绑定回环
  （`127.0.0.1`）。

## 快速开始 — macOS（开发、iPhone 调试）

```bash
cp .env.example .env         # 至少改掉 POPOPX_ADMIN_TOKEN
./start_macos.sh             # 网关 http://127.0.0.1:8080/ ，节点 127.0.0.1:5225
./start_macos.sh --check     # 只做预检并报告，不启动任何进程
```

`start_macos.sh` 默认走 venv，`--docker` 才走 compose。venv 路径要求解释器就是
Python 3.11：找不到会打印 `brew install python@3.11` 并退出 3（装在别处就
`POPOPX_PYTHON=/path/to/python3.11 ./start_macos.sh`）。虚拟环境建在仓库根的 `.venv`，
只有它不存在、或 `gateway/requirements.txt` 比 `.venv/.deps-ok` 新时才装依赖——venv 已就绪时
每次启动省掉约 20 秒的网络往返。`.env` 里缺 `POPOPX_ADMIN_TOKEN` 时现生成一个 64 字符的
（`openssl rand -hex 32`）写回文件、值不打印。`--docker` 需要 docker 在 PATH 且守护进程在跑，
脚本还会警告：容器问不到这台 Mac 上的节点。

启动后终端会打印控制台地址、手机侧 H5 来源，以及 token 所在的文件位置——值本身默认不打印，
要读出来用 `./start_macos.sh --show-token`。默认走 venv 而不是 Docker：节点的 WebSocket API
只绑 127.0.0.1，而 Docker Desktop 里容器的 "host" 是
linuxvm 的回环，不是这台 Mac 的回环——`network_mode: host` 是 Linux 才有的内核能力。
`docker-compose.yml` 是给 Linux 生产机的起点：它和三个 shell 启动脚本被同一条断言审着
（`every_launcher_probes_a_route_that_exists`，路由不存在就红；另一条
`every_shell_launcher_runs_the_module_entrypoint` 数的是三个脚本里的 `python -m app.main`，
compose 起的是容器、它的 CMD 不归脚本文本管，所以那条断言数到 3 而不是 4），但这台开发机上没有 docker，
**它本身从未被执行过**——`--check-routes` 证的是文件里那条 URL 存在，不是两个容器起得来。

## 快速开始 — macOS（生产）

```bash
sudo ./install_macos.sh                 # launchd 原生；默认只绑 127.0.0.1
sudo ./install_macos.sh --lan           # 明确改绑 0.0.0.0，暴露面见下面第三条
sudo ./install_macos.sh --with-node     # 再加一个节点 LaunchDaemon（_popopx-node）
sudo ./install_macos.sh --crypto-engine-port 5005   # 仅回环收款引擎端口（默认 5005）
./install_macos.sh --check              # 只读预检：零写入，不需要 root
./install_macos.sh --dry-run            # 把 plist 与 env 生成到临时目录并 plutil -lint
sudo ./install_macos.sh --uninstall     # 服务、账号、代码、配置都删；状态目录默认保留
```

两种模式也会自动配置内置仅回环收款引擎。macOS 上它是 `_popopx-pay`（UID 452）名下的独立
`com.popopx.payment-engine` LaunchDaemon：`install_payment_engine_unit` 渲染 `0600` 的
`payment-engine.conf`（`ENGINE_BIND=127.0.0.1`、回环端口、状态目录
`/usr/local/var/popopx-service-suite-payments`），安装一个在 `exec` 前拒绝任何非回环绑定的
包装脚本，引导任务并等待 `/healthz`。`ensure_crypto_gateway_env` 把七个 `POPOPX_CRYPTO_*`
键幂等写回网关 env 文件且不打印值；`--check` 与 `--dry-run` 校验端口并 lint 包装脚本与
plist；`--uninstall` 移除收款守护进程与角色账号（状态目录默认保留，`--purge-state` 才删）。

`--with-node` 在 macOS 上现在会：探测架构（arm64/x86_64），从 `popopx-chat/popopx-chat` 官方 GitHub Releases
动态下载对应的 `popopx-chat-macos-{aarch64,x86-64}` 二进制，SHA2-256 校验（digest 来自 release 的 `.digest` 字段
或 body 里的 `SHA2-256(<name>)= <hex>` 行，两者一致），0755 装到 `/usr/local/bin/popopx-chat`，写 `.provenance`
记录 release tag/asset/digest/size/source。然后生成安全包装脚本 `/usr/local/bin/popopx-node`（0750 root:wheel，
`#!/bin/sh` + `set -eu` + `umask 077`，从 `${CONF_DIR}/node.conf` 读配置，条件式传 `--server`/`--xftp-server`/
`--user-display-name`——仅当对应环境变量非空时才传，否则继承二进制内置的 `smp1..8.popopx.chat` 双栈集群预设）。
`node.conf` 里 `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` 默认留空，注释里记录官方集群地址作为可选覆写钩子。
启动顺序改成节点先于网关：`install_node_unit` → `wait_for_node_ready`（40 秒上限，超时只 warn 不 die）→
`install_plist gateway` → `bootstrap_job gateway`，这样网关的第一次 `/healthz` 探测能看到活节点。

新增的 flag：`--node-version TAG`（钉死 release tag，默认 `latest`）、`--no-node-download`（禁用下载，要求本地
有二进制或传 `--node-bin`）。`--check` 现在会报告目标架构和 asset 名，无本地二进制时做一次非致命的 egress
探测（5 秒超时，失败只 warn，离线仍 exit 0）。`--dry-run` 会把 node.conf、包装脚本、节点 plist 都渲染到临时
目录并 lint（`sh -n` + `plutil -lint`），不实际下载。

这条路径与 Ubuntu 的 `--mode native` 对等：专用服务账号、代码/配置/状态/日志全部离开工作副本、
开机自起、崩溃自拉、可重装可卸载。布局用 macOS 自己的惯例——代码在
`/usr/local/popopx-service-suite/{src,venv,requirements.lock}`，配置在
`/usr/local/etc/popopx-service-suite/env`，状态在 `/usr/local/var/popopx-service-suite`，日志在
`/usr/local/var/log/popopx-service-suite/`。服务账号是 `sysadminctl -roleAccount` 建的 `_popopx`
（UID/GID 450，shell `/usr/bin/false`）。`-home` 传了但**不生效**：role 账号的 `NFSHomeDirectory`
被系统固定成 `/var/empty`，实测 `dscl . -read /Users/_popopx NFSHomeDirectory` 就是这个值，所以
状态目录的 `_popopx:0750` 是脚本自己 chown 出来的，卸载也因此只走 `-keepHome`——记录既然指向系统
目录，任何会删家目录的 flag 都不能碰。`--with-node` 再加 `_popopx-node`
（451）。安装顺序按"中途被打断最安全"排：账号 → 代码 → 目录 → venv → env → 配置门 → plist →
`launchctl bootstrap`，所以一个没 bootstrap 成功的 plist 不会动到你的旧部署，状态目录任何路径都不删。

有三处**刻意不与 Ubuntu 一致**，脚本会把它们打印出来：

1. 没有 `--mode docker`。理由和 `start_macos.sh:10-15`、`docker-compose.yml:19-20` 是同一条：容器问不到
   这台 Mac 的 127.0.0.1。写一个已知起不来的模式就是做一个说谎的安装器。
2. 默认绑 `127.0.0.1`，不是 Ubuntu 那边的 `0.0.0.0`。这台机器上应用防火墙默认关、没有反代，而网关
   无条件信任 `X-Forwarded-*`（uvicorn 以 `forwarded_allow_ips='*'` 运行），默认 `0.0.0.0` 等于"装完即
   整局域网可打"。要局域网可达必须显式 `--lan`，脚本同时会打印"要么配反代并只让反代改这些头，要么别用
   `--lan`"。防火墙任何一条规则都不代你加。
3. `src` 装成 `root:wheel 0755`，**故意不 chown 给服务账号**（与 `install_ubuntu22.sh:577` 分歧）：
   守护进程不该能改自己的代码。代价是日志也得自己看——launchd 按 `Umask 077` 建
   `gateway.err.log`/`gateway.out.log`，属主 `_popopx`、0600，读它要 sudo，和 Ubuntu 上读 journal 同姿态。

systemd 到 launchd 是一一对应翻译，不是照抄：`User=`→`UserName`/`GroupName`（只在 system 域生效，所以
必须 LaunchDaemon）、`WorkingDirectory=`→ 同名键（它是 `-m app.main` 能 import 的唯一机制，不再另设
`PYTHONPATH`）、`EnvironmentFile=`→ `EnvironmentVariables` 里**只放一个** `POPOPX_ENV_FILE`（进程环境压过
文件值，端口/host 进 plist 就是第二个真相源）、`Restart=on-failure`→`KeepAlive{SuccessfulExit=false,
Crashed=true}`、`RestartSec=3`→`ThrottleInterval=3`（那是最短间隔的地板，不是延迟）、`TimeoutStopSec=15`→
`ExitTimeOut=15`。launchd **没有** `StartLimitBurst` 对等物、永不放弃重试，所以这套件在 `bootstrap` 之前先
跑一次网关自己的配置门（`load_config()`），把会拒启动的配置挡在崩溃循环之外，并打印 `cfg.warnings`——
那些 warning 平时只有 `GET /api/v1/diagnostics` 才返回。

本机离线实测到的：`--help`、`--check`、`--dry-run`（含 `--with-node`）全部退出 0，两个 plist
`plutil -lint` 通过，dry-run 里"已存在的 env 逐字节不变、只多一个 `.bak.<utc>`"这条由 cksum 现场
证明；`brew` 装的 Python 3.11.18 过了版本门，用它按 `gateway/requirements.txt` 实装依赖建一个 venv，
`--self-test` 当时实测 **3033 条 / 31 组、exit 0**（计数随套件增长，当前值与逐档明细见「自检」；
这一跑顺手揪出一个只在新版 starlette 上失明的 HTTP
量具，见「自检」）。

带 sudo 的真装真起 **2026-11-22 在这台 Mac 上跑过了**：`/Library/LaunchDaemons/com.popopx.gateway.plist`
落盘（root:wheel 0644）、`_popopx` 建出来（UID 450、shell `/usr/bin/false`）、
`/usr/local/etc/popopx-service-suite/env` 是 `_popopx` 的 0600、状态与日志目录 0750，
`curl http://127.0.0.1:8080/healthz` 回 `{"ok":true,"node_connected":false,"service_id":"popopx.official"}`
——没有节点就是降级启动，正是文档承诺的那条路径。这次真装还抓出一个离线跑不出来的崩溃：5225 上如果
有东西应答但不是 HTTP，`websockets` 抛 `InvalidMessage`，它是 `WebSocketException` 的子类、**不是**
`OSError`，于是穿过 `AgentBridge.start()` 的 except 把整个网关带下去。修完之后
同一场景下 `start()` 只记一条 warning、`node_connected` 保持 false、supervisor 后台退避重连；
`strict=True` 的 fail-fast 仍然抛，这条也现场验过。

重装时还会撞到 launchd 自己的时序：`bootout` 是异步的，命令返回那一刻标签未必已经释放，紧跟其后的
`bootstrap` 于是回 `Bootstrap failed: 5: Input/output error`——读起来像 plist 坏了，盘上那个文件其实没问题。
`bootstrap_job` 现在在两条命令之间轮询 `launchctl print`，直到任务查不到为止，上限 5 秒；到点还没消失就
照样 bootstrap 并明说"这是 launchd 还占着标签"，既不静默死等、也不假装成功。自检里
`the_macos_installer_waits_for_bootout_before_bootstrapping` 钉住这段顺序，量具用三种破坏做过对照（删掉等待行、
把等待挪到 bootstrap 之后、去掉上限），三种都判失败。

还没实测到的：`kill -9` 之后 KeepAlive 是否真把进程拉回来、卸载之后 `_popopx` 与 `/usr/local/*`
是否真没有了。上面那条 bootout 等待也一样——证据是合成 `launchctl`（异步拆解按 3 次轮询建模，加上
到上限那一路），真机 launchd 的这个窗口不能按需重现，所以"真装时不再报 5"要等你下一次重装才算验过。节点单元同样只到"生成并 lint"——本仓在 Mac 上起过的是 `start_macos.sh` 那个开发节点，
以 `_popopx-node` 身份、自己的数据库前缀跑起来的节点还没起过。`--with-node` 的真实下载路径（从 GitHub
Releases 拉二进制、SHA2-256 校验、写 `.provenance`）和本机沙箱没有 SMP 出站访问，所以"下载的二进制真能
起、起完真连上 `smp1..8.popopx.chat` 集群"这条也还没验过——`--check`/`--dry-run` 的 egress 探测是非致命的，
离线仍 exit 0。

## 快速开始 — Ubuntu 22.04（生产）

```bash
git clone https://github.com/popopx-chat/popopx-service-suite
cd popopx-service-suite
sudo ./install_ubuntu22.sh                # 默认 --mode docker：网关（+节点）跑容器
sudo ./install_ubuntu22.sh --mode native  # venv + systemd 单元，不用容器
./install_ubuntu22.sh --help              # --with-node / --port / --skip-apt / --crypto-engine-port
```

两种模式都会自动预置内置仅回环收款引擎。Docker 模式在未加 `--skip-apt` 时从 Ubuntu 源安装
`docker.io` 与 `docker-compose-plugin`，构建 `crypto-engine`，并用 `--profile payments` 在隔离
桥接网络上启动，只发布 `127.0.0.1:${POPOPX_CRYPTO_ENGINE_PORT:-5005}:8080`。原生模式写入
`popopx-payment-engine.service`（`ENGINE_BIND=127.0.0.1`、状态目录
`${STATE_DIR}/payment-engine/state.json`）并把 `Wants=`/`After=` 接进网关单元。
`ensure_crypto_gateway_env` 把七项 `POPOPX_CRYPTO_*` 设置幂等写入 `0600` env 文件（已有非空值
始终优先；密钥在 Python 中生成且永不打印）；引擎先启动，网关启动后把凭据封存进 SQLite。

`--with-node` 在 native 模式下现在会：探测架构（x86_64/aarch64），从 `popopx-chat/popopx-chat` 官方 GitHub
Releases 动态下载对应的 `popopx-chat-ubuntu-22_04-{x86_64,aarch64}` 二进制，SHA2-256 校验（优先用 `sha256sum`，
fallback 到 `shasum -a 256` 或 `openssl`），0755 装到 `/usr/local/bin/popopx-chat`，写 `.provenance`。然后生成安全
包装脚本 `/usr/local/bin/popopx-node`（0755 root:root，`#!/bin/sh` + `set -eu` + `umask 077`，从
`/etc/default/popopx-node` 读配置，条件式传 `--server`/`--xftp-server`/`--user-display-name`）。
`/etc/default/popopx-node` 里 `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` 默认留空，注释里记录官方 `smp1..8.popopx.chat`
双栈集群地址作为可选覆写钩子。systemd unit 的 `ExecStart` 改成 `/usr/local/bin/popopx-node`（包装脚本），不再内联
`$NODE_PORT`/`$NODE_DB_PREFIX`。启动顺序改成节点先于网关：`systemctl restart popopx-node` → `wait_for_node_ready`
（40 秒上限，超时只 warn）→ `systemctl restart popopx-gateway`。

新增的 flag：`--node-port N`（节点 WebSocket 端口，默认 5225）、`--node-bin PATH`（跳过下载）、`--node-version TAG`
（钉死 release tag）、`--no-node-download`（禁用下载）。docker 模式的 `--with-node` 仍然用容器镜像，不触发下载。

仓库克隆在哪儿都行——`/opt/popopx-service-suite/src` 是安装脚本自己复制出来的，不是你的工作副本：
docker 模式只复制 compose 文件、`gateway/`、`official_tools/` 和 `LICENSE`，native 模式复制整个
仓库并去掉 `.git`，上一份留成 `src.prev`。它只要 root、`curl`、`systemctl`、`python3`，
以及（没加 `--skip-apt` 时）apt。两种模式都会写一份
每主机独立的 env 文件，包含三个引导值（`POPOPX_ADMIN_TOKEN`、`POPOPX_ALERT_WEBHOOK_TOKEN`、
`POPOPX_GATEWAY_PORT`）加上七项仅回环收款引擎设置（`POPOPX_CRYPTO_*`），0600 权限、值不显示。
文件已存在时脚本保留它（改前副本存成
`.env.bak.<utc>`），并且**不让 `--port` 覆盖文件里已有的值**，因为网关只从这份文件读它监听的
端口。两种模式真正需要在运维上分清的是文件位置：docker 模式在 `src/.env` 交给 compose 读，
native 模式在 `/etc/popopx-service-suite/env`，也就是 unit 的 `EnvironmentFile=`。

`--mode native` 才是大家熟悉的那套自托管布局：建 nologin 系统用户 `popopx`（家目录
`/var/lib/popopx-service-suite`，与 `/etc/popopx-service-suite` 一起 0750、属主 `popopx`），
装 `python3.11` 与 venv 模块，在 `/opt/popopx-service-suite/venv` 建虚拟环境，装
`src/gateway/requirements.txt` 并把解析出来的版本用 `pip freeze` 钉成
`/opt/popopx-service-suite/requirements.lock`，最后装 `/etc/systemd/system/popopx-gateway.service`。
`--with-node` 再加一个 nologin 用户 `popopx-node` 和 `popopx-node.service`（它自己的
`EnvironmentFile=/etc/default/popopx-node`）。docker 模式不建 `popopx` 用户，而是把
`/var/lib/popopx-service-suite` chown 给镜像里的 uid 1001——换成谁运行谁拥有的 bind mount，
容器第一次写账本就会 `SQLITE_CANTOPEN`，看起来像数据库坏了。

两种模式的最后一步都打印两条验证命令（`--self-test`、`--check-routes`）和一段刻意不代你做完的
NEXT STEPS：把 `POPOPX_PUBLIC_BASE_URL` 设成手机真正加载的那个 https origin（`PopopxH5Launcher`
签的就是它）；只有开了准入模式才需要给网关官方算力码公钥；节点的 WebSocket 口没有鉴权、只绑
回环，不要把 5225 代理到网络上；只放行网关端口，且要等 TLS 就位；最后备份
`/var/lib/popopx-service-suite`——`gateway.db` 里除了账本和每个 pairwise 会话密钥，还存着频道
身份私钥，这是有意的：轮换必须和它投递的那一帧在同一个事务里提交。这个目录丢了，现有全部
零知识频道就永久哑掉。

## 启动行为与插件开关

节点在启动那一刻没起来不是致命错误：网关照常开始服务，`/healthz` 报
`node_connected: false`，桥接层按封顶的退避一直重试，节点起来后自己接上（`strict=True`
留给需要 fail-fast 的调用方）。`ai_agent`、`alert_ops`、`privacy_sso`、`polls` 默认开启；
`web3_bridge` 与四个连接器（`workflow_webhook`、`carddav_connector`、`caldav_connector`、
`slack_discord`）默认关闭，各自跟着自己的 `POPOPX_PLUGIN_*` 打开。四个连接器还要求先在
控制台配置好订阅/签名密钥、DAV 端点或 Slack/Discord webhook：未配置时 `/status` 报
`configured: false`、查询返回 `409 not_configured`，不会静默外联。每个插件在自己的挂载前缀下
答 `GET <prefix>/status`，控制台九个面板读的就是这一条。

### 官方预设包（实用工具服务号 / 零知识频道 / 预约演示服务号）

`gateway/presets/` 里是三个开箱即用的官方预设，外加一个只做库内调用的高风险动作确认门
（`action_approval`，见下面「静态加密、作用域令牌与签名告警」的最后一小节；它没有可激活的
数据库写入，所以 `python -m presets activate` 不提供它）。四个模块都不新增 HTTP 路由，也不改
任何既有接口：

- `utility_service`（`popopx_utility_service`）：两级底部菜单（3 个一级项、子项 3/2/3，共 8 个
  叶子项；隐私工具 / 安全体检 / 生态导航），点任意一项返回 `standard` / `receipt` / `security` 之一；URL 追踪参数剥离与
  SHA-256 摘要全部本地计算，入站参数在写 `callbacks` 行之前就被抹掉，投递走
  `zero_retention` 并在投递后清空内存缓冲，数据库文件里没有原文。
- `official_channel`（`popopx_official_channel`）：基于 `popopx.channel.enc.v1` 的只读广播
  频道，预置 3 条欢迎广播；订阅只发送频道卡片与密文信封，没有订阅者名单或成员表，订阅动作
  本身不写任何订阅记录（网关的通用入站回调日志与任何文本消息相同）。密钥轮换用 `ku` 帧，
  新订阅者从 epoch 1 的密钥封包接力。
- `booking_concierge`（`popopx_booking_concierge`，卡片标题「智能会议室与日程预约演示服务号」）：
  3×8 两级菜单，走 `availability_query → slot_options 卡片 → booking_confirm → booking_receipt
  凭证` 全链路。每个时段按钮携带一枚 15 分钟有效的 HMAC 签名 offer token，点选后返回
  `receipt` 样式的签名回执卡（会议室、时段、商家确认编号、回执指纹、有效期），回执上的按钮
  再把凭证交给 `security` 卡片校验；查询日期、token 与回执指纹都不落盘，投递同样走
  `zero_retention`。默认内置确定性的演示商家（工作日 09/11/14/16 四个会议室时段、10/15 两个
  行程时段）；配置 `POPOPX_BOOKING_WEBHOOK_URL` + `POPOPX_BOOKING_WEBHOOK_SECRET` 后改为
  标准 Webhook Adapter——请求带 `X-Popopx-Timestamp` 与 `X-Popopx-Signature`
  （HMAC-SHA256(secret, timestamp + "." + body)），响应也必须签名，未签名的商家答复按
  `adapter_signature_invalid` 拒绝，手机客户端零改动。

管理与激活走 `python -m presets`（在 `gateway/` 目录下，读同一份 `.env` / `POPOPX_ENV_FILE`）：

```bash
cd gateway
python -m presets list                                               # 四个条目（含不可激活的动作确认门）与依赖状态
python -m presets activate utility_service                           # 只写菜单，不推给联系人
python -m presets activate utility_service --push                    # 可选：推给所有有会话的关注者（按 menu_push 计费）
python -m presets activate official_channel --relay smp1.example.com # 建频道并记录中继
python -m presets activate booking_concierge                         # 会议室预约演示菜单
```

激活是纯数据库写入：不启动节点连接、不注册 worker、不占端口，服务运行中执行也安全。
缺少 `cryptography` 的解释器会让 `official_channel` 按具名 `CryptoUnavailable` 拒绝激活，
不会降级成明文广播。

## 开放服务目录与匿名用量计量

`gateway/marketplace/` 是第三方服务与网关之间的目录层，不新增插件、不碰手机协议：

- **服务描述符** `popopx.service.manifest.v1` 是封闭词汇表（`service_id`、名称、`category` ∈
  translation/media/booking/ai_tool/utility/other、能力标签、`pricing` ∈ free/per_call/
  subscription、`api_version`、可选 `endpoint` 与 Ed25519 公钥）。多一个键就按 `field_unknown`
  拒绝——调用者身份、webhook 正文之类的东西因此没有地方可塞。目录身份是该 manifest 的规范
  JSON SHA-256（`manifest_hash`）；可选签名用 manifest 自带公钥验签，只能证明持钥，且缺
  `cryptography` 时按 `crypto_unavailable` 具名拒绝，不会假装验过。
- **浏览是公开的、且只列已发布**：`GET /api/catalog/services`（`category`/`pricing`/`query`/`limit`
  过滤）与 `GET /api/catalog/services/{service_id}`（含 manifest）不需要令牌，但只返回
  `published` 行；草稿、待审、驳回、暂停与软删除的条目对匿名者一律 404/不列出。
- **审核生命周期**：`draft → pending_review → approved → published`，驳回必须带原因、可重提，
  已发布可暂停；上架方调 `POST …/{service_id}/lifecycle`（`action=submit`），运营商用
  root 令牌调 `…/review`（`approve`/`reject`/`publish`/`suspend`），`GET /api/v1/admin/catalog/services?status=`
  是审核队列。详见下面「静态加密、作用域令牌与签名告警」里的生命周期小节。
- **写入默认只收本机**：`POST /api/catalog/services`（上架/替换）、`DELETE …/{service_id}`
  （下架，软删除）、`POST …/{service_id}/usage`（记一次调用）、`GET …/{service_id}/usage`
  （汇总导出）四条既要管理凭据（根令牌、`pxa_`，或绑定同一 `service_id` 的 `pxs_`），又要
  求 `request.client.host` 是回环地址，否则
  `403 local_writes_only`；`POPOPX_CATALOG_LOCAL_WRITES=0` 是文档化的放宽开关（反向代理后面
  的部署才需要）。下架后的服务离开公开浏览，但历史用量汇总仍可读。
- **匿名计量**：`usage_meter` 只有五列——`service_id`、时间窗起点、状态码、调用次数、
  最后更新时间。请求体是四个键的封闭表（`service_id`/`status_code`/`cost`/`enforce_quota`）；
  身份形状的字段（`contact_id`、`queue_address`、`pairwise_uid`、`prompt` 等 19 个名字）在写库
  之前按名拒绝为 `identity_field_refused`，而不是悄悄丢掉——"以为被匿名化"比"被拒绝"更危险。
  每次调用先在同一事务里求和当前窗口，超配额返回 `allowed:false` 且不记；`cost` 支持一次记多
  次调用，汇总按窗口与状态码导出；服务被下架后汇总仍可读。
- 控制台「服务目录与计量」面板（上架、浏览、详情、记一次调用、汇总）之外，本批新增
  「审核与发布」面板（按状态拉审核队列，提交/通过/驳回/发布/暂停）与「服务令牌」面板
  （铸造、列表、吊销、审计），其 API 表与目录/令牌路由逐条对齐，路由漂移检查两个方向都
  仍然全绿。

## 开放工作流与 DAV 连接器

三个连接器都默认关闭，且都要求先配置再使用；控制台的「工作流与 DAV」面板是它们的管理入口。

**`workflow_webhook`（Node-RED / Activepieces）**
- 出站：控制台创建订阅时生成独立签名密钥（只显示一次）；每次投递带
  `X-PPX-Timestamp` 与 `X-PPX-Signature: sha256=<hex>`，签名串是
  `timestamp + "." + body`；只发送订阅勾选的事件 scope。公网目标必须 HTTPS，
  元数据地址（`169.254.169.254` 等）永远拒绝，私网/回环要显式 `allow_private`；
  连续失败按指数退避并在 8 次后熔断 15 分钟。
- 入站：`POST /api/v1/workflows/trigger`，请求头 `X-PPX-Workflow-Token`；令牌有有效期、
  可一键撤销、按 `message.send` / `approval.request` 分 scope。请求里只要带 `action`
  （或 `approval.action`），无论 `kind` 写什么都会强制变成人工确认卡片，审批通过后
  才把动作作为 `approval.decided` 事件发回订阅方。
- 独立网关语义：节点未连接（`node_connected:false`）时，入站触发不会 502。它仍会完成
  令牌鉴权、scope 校验、插件与计费策略评估，再把文本写入本地 `outbox`（审批则写
  `workflow_approvals` 与卡片帧），返回 HTTP 202、`status:"queued_local"`（文本）或
  `status:"pending_approval"`（审批）、`delivery_mode:"standalone_gateway"`、`queued:true`。
  节点在线且已投递时返回 HTTP 200、`delivery_mode:"popopx_node"` 与 `status:"delivered"` /
  `"pending_approval"`；只有既没发送也没排队时才回 502 并退款。独立部署与离线联调因此有
  明确状态，不会把“已排队”误报成“投递失败”。
- 脱敏审计：进出站、订阅/令牌操作都写 `connector_audit`，只有时间、方向、动作、
  来源、scope、状态码、结果与耗时，不存 URL、正文或密钥。

**`carddav_connector`（通讯录）**
- `POST /api/v1/plugins/carddav/query` 只接受关键词，单次最多 5 条；不做整本缓存。
  返回字段受白名单限制（默认 `FN,ORG,TITLE,TEL,EMAIL,CATEGORIES`），`NOTE`、`ADR`、
  `BDAY`、`PHOTO` 等私密字段在解析时剥离，家庭电话/邮箱不因白名单而泄漏。
- `PUT /api/v1/plugins/carddav/config` 保存端点与白名单；`POST .../probe` 做一次
  CardDAV `PROPFIND`。

**`caldav_connector`（日历）**
- `POST /api/v1/plugins/caldav/freebusy` 取时间窗内的忙闲；`SUMMARY`、`DESCRIPTION`、
  `LOCATION`、`ATTENDEE`、`ORGANIZER` 在解析时即丢弃，返回体只有 `busy`/`free` 区间
  与 `可预约` 标签；窗口最多 31 天、slot 15–240 分钟。

**`slack_discord`（Slack / Discord 出站）**
- 七个管理路由：`GET /status`、`GET|POST /workspaces`、
  `PATCH|DELETE /workspaces/{id}`、`POST /send`、`GET /audit`。网关不保存任何消息历史，
  也不学习 Slack/Discord 身份；正文只存在于请求体和那一次出站 POST 里，落盘的只有动作、
  结果和 HTTP 状态码。
- webhook URL 本身就是 bearer 凭据（路径即秘密），所以控制台只看得到主机名；
  设置了 `POPOPX_VAULT_KEY` 时 URL 与逐工作区签名密钥都以 `vault1:` 密文落库。每个
  工作区在创建/轮换时拿到一次独立的 HMAC-SHA256 密钥，投递带
  `X-Popopx-Timestamp` 与 `X-Popopx-Signature: v1=<hex>`，签名串与告警入口同形。
- 出站走 `connectors.request_pinned`：不跟随重定向、不走代理、DNS 解析结果先校验再连接。
  公网目标必须是 HTTPS 且主机属于 Slack/Discord 的 webhook 域；`allow_private` 只给运维
  自己起的回环接收器，局域网地址一律拒绝——否则 webhook bearer token 会明文出网。
- 按 `slack_discord_event` 计费，投递失败自动退款并写审计；离线测试用本地 HTTP 接收器
  验过签名、计费/退款、工作区更新和审计，但**没有连过真实的 Slack 或 Discord**。

## 商业连接器：支付、电商订单与文档/表格同步

`gateway/connectors/` 下三个适配器都不新增插件、不改手机协议；控制台「商业连接器」面板是它们
的管理入口。三个模块都只做数据库写入与本地签名，唯一的外呼路径（文档推送）走
`app.connectors.request_pinned`（不跟随重定向、不走代理、先解析并校验 DNS 再连接）。
两条入站 webhook 是**公开**路由——支付商与商城不持有运营商的令牌，鉴权就是请求签名本身。

**支付（`payment_adapter`）**
- `POST /api/v1/connectors/payment/checkout` 生成一张「支付确认」卡：应付金额与币种、POPX-CP
  数量或订阅套餐、有效期，以及打开商家托管收银台的按钮。结算会话只有金额、币种、CP 数、套餐、
  链接、过期时间与可选的内部 `contact_id`——数据库没有姓名、卡号、有效期、CVV 或账单地址的列，
  卡片正文也直接写明「本服务不保存银行卡号、有效期或 CVV」。CP 数量与套餐至少给一个，否则
  `settlement_required`。
- `POST /api/v1/connectors/payment/webhook` 收支付商的结算事件：`Stripe-Signature`
  （`t=<秒>,v1=<hex>`）或 `X-Popopx-Signature`（`t=<毫秒>,v1=<hex>`），HMAC-SHA256 盖
  `timestamp + "." + 原始字节`；时间戳在签名串里，超出 5 分钟窗口按 `signature_stale` 拒绝。
  `event_id` 是 `payment_events` 的主键，POPX-CP 入账又以**会话** id 为幂等键，所以换了事件 id
  的重投也只会得到 `credits_granted: 0`。成功事件按会话发放 POPX-CP 或激活订阅；失败事件只把
  会话记为 `failed`；金额或币种与结算会话不符按 `payment_mismatch` 拒绝。
- `POST /api/v1/admin/connectors/payment/refund` 需要**两把钥匙**：root 管理令牌 + 用
  `POPOPX_PAYMENT_WEBHOOK_SECRET` 对原始字节的 HMAC（`X-Popopx-Signature`）。全额/部分退款都
  返回「退款回执」卡；POPX-CP 通过 `BillingService.clawback` 回收——按余额封顶的消费，不是
  负数发放，回执同时记录按比例申请的数额与余额实际退回的数额。会话列表/详情与退款列表三条
  只读路由给控制台。

**电商订单（`commerce_adapter`）**
- SKU 注册/同步（ID、名称、价格、库存状态；重复注册即替换）与标准商品卡；列表默认只列在售，
  `include_inactive=1` 才带上已下架。下单返回 `pending_payment` 订单、商品卡与一张
  `ActionApprovalGate` 铸出的 `pxaa1.` 回执；回执绑定这张订单的 task id。
- `POST .../orders/{order_id}/confirm` 必须带这张回执：缺失、伪造或串单在弹栈与执行之前就被拒
  （HTTP 错误码 `approval_refused`，detail 里是门自己的 `receipt_mismatch` 等代号），真回执恰好
  消费一次。付款对账来自两条路：支付适配器
  的结算回调（按 `order_id` 关联），或 Shopify/WooCommerce 的签名 webhook；对账后订单才从
  `pending_payment` 变 `paid`。之后 `fulfill`/`refund` 走单向状态机：
  `paid → fulfilled → refunded`，`pending_payment → cancelled`；乱序转移是 `order_status_transition`。
- `POST /api/v1/connectors/commerce/webhook`：Shopify 带 `X-Shopify-Hmac-Sha256`、WooCommerce
  带 `X-WC-Webhook-Signature`，都是对原始字节的 base64 HMAC-SHA256。两者不带时间戳，所以按
  投递 id 在 `commerce_events` 去重，加上单向状态机，重放的正文动不了第二次。解析器只读订单
  引用与 topic/status，请求体里的姓名、地址、电话没有进入解析路径，也没有落库的列。

**文档/表格同步（`docs_adapter`）**
- 接收方（`google_sheets` / `notion` / `generic`）注册时只收 `kind`、URL 与签名密钥；URL 与
  密钥在设置 `POPOPX_VAULT_KEY` 时以 `vault1:` 密文落库，列表路由永不回显密钥。主机必须**精确**
  出现在 `POPOPX_CONNECTOR_ALLOWED_DOMAINS`（裸域名、通配符、带协议/凭据/端口的写法在加载配置
  时就拒绝），每次 push/pull 还会对库里那行 URL 再查一次白名单。
- `POST .../receivers/{receiver_id}/push` 对预约回执、表单汇总或计量摘要做**无条件** PII 剥离：
  键名命中 `email`/`phone`/`card_number`/`address`/`cvc` 等整键丢弃，值再按形状擦掉邮箱、电话、
  13–19 位卡号与 18 位证件号，之后才序列化、签名（`X-Popopx-Timestamp` +
  `X-Popopx-Signature`，盖 `timestamp + "." + body`）并出站；非 2xx 记 `docs_push_rejected`。
- `POST .../receivers/{receiver_id}/pull` 拉一份结构化文档（`{"menus":[{title, entries:[…]}]}`
  或扁平 `{"entries":[…]}`），逐项再过同一套 PII 过滤，构造成客户端认的两级动态菜单（最多
  3 个一级项、每项 5 个子项、标题 80 字符）；超出形状按 `docs_menu_invalid` 拒绝，条目 URL 也
  走同一白名单，然后经 `menu_sink` 更新服务号的动态菜单。
- `docs_sync_log` 只有接收方 id、时间、方向、条目数、状态词，绝不存正文、条目或 URL。

相关配置只有三个键：`POPOPX_PAYMENT_WEBHOOK_SECRET`、`POPOPX_COMMERCE_WEBHOOK_SECRET`
（未配置时对应 webhook 一律 `webhook_not_configured`）与 `POPOPX_CONNECTOR_ALLOWED_DOMAINS`。
本批 19 条路由里，除两条 webhook 外都走统一管理凭据，退款那条额外要求 root。

## 静态加密、作用域令牌与签名告警

这一节的三项控制都默认不改变既有部署：vault 与告警签名只在设置对应环境变量时启用，
作用域令牌是在根令牌之外新增的第二条凭据路径；根令牌本身不落库、行为不变。

**静态加密（`POPOPX_VAULT_KEY`，`gateway/app/vault.py`）**
- 64 hex 字符或 44 base64 字符的 32 字节操作者密钥（`openssl rand -hex 32`）。设置后，
  `eco_sessions.secret_hex`、`channels.identity_sec_b64url`、`channel_epochs.key_b64url`、
  `workflow_subscriptions.secret`、`dav_endpoints.password` 与
  `slack_discord_workspaces.{webhook_url,secret}` 在写入 SQLite 前用 HKDF-SHA256 派生密钥 +
  ChaCha20-Poly1305 封装，AAD 绑定 `表|列|主体`，行被搬到另一行会解密失败。密文带
  `vault1:` 前缀；不带前缀的值按明文读，所以开启密钥可以不停机。
- `python3 -m app.main --migrate-secrets` 把已有明文逐行封装，幂等、可重复跑；报告按
  `sealed/skipped/errors` 三列打印，有错误就退出 1。**这把密钥是运维自己的**：丢了，
  所有已封装的频道、会话和连接器凭据都不可恢复；它不从 `POPOPX_ADMIN_TOKEN` 派生，
  也不要和数据目录放在同一份备份里。没装 `cryptography` 时启用密钥会在写入/读取处抛
  `VaultUnavailable`，而不是退回明文。
- 占位密钥（全同字节，或 `passwordpassword…` 这类短单元重复）在 `POPOPX_ENV=production`
  下直接拒绝启动，开发模式只追加启动警告：用可猜的密钥封装，等于让模板本身就能恢复
  全部秘密。`POPOPX_VAULT_KEYS_OLD` 中的旧钥不检查——它们只读，拒绝会让轮换中途的
  密文永远打不开。

**作用域管理令牌（`gateway/app/admin_auth.py`，四条 `/api/v1/admin/tokens*` 路由）**
- 根令牌仍由 `POPOPX_ADMIN_TOKEN` 提供，不存数据库。新增的 `pxa_…` 令牌只存 SHA-256
  与 16 字符前缀，明文只在 `POST /api/v1/admin/tokens` 的响应里出现一次。
  scope 语法只有三种：`*`、`core:<resource>:ro|rw`、`plugin:<id>:ro|rw`；`core:admin`
  不是可授予的 scope，所以泄露的 scoped 令牌不能再造出更宽的令牌。`ro` 只允许
  `GET`/`HEAD`，其余方法要 `rw`；`expires_in_days` 可选，范围 1–3650。
- `GET /api/v1/admin/tokens` 列元数据（含前缀、scope、创建/最后使用/过期、是否撤销），
  `DELETE /api/v1/admin/tokens/{token_id}` 撤销，`GET /api/v1/admin/tokens/audit?limit=`
  读审计。四条都是 root-only：scoped 令牌访问它们得到 403。
- 插件路径由中间件按 `PLUGIN_SPEC.url_prefix` 映射为 `plugin:<id>`，未知插件前缀只认根
  令牌；核心路由按第一段路径映射为 `core:<resource>`，`/api/v1/admin/*` 只认根令牌。
  缺失/未知/已撤销/已过期一律 401，scope 不够 403；根令牌的请求不写审计，scoped 请求
  写 `used`/`scope_denied`/`revoked` 与状态码，最多保留 5000 行。控制台的「API 令牌」
  面板就是这四条路由的管理界面。

**服务作用域令牌（`gateway/security/scoped_acl.py`，`pxs_…`，四条 `/api/v1/admin/service-tokens*` 路由）**
- 这是与 `pxa_` 并列的第二层细粒度凭据：每条令牌**只服务一个 `service_id`**，scope 是
  封闭的六元组 `catalog:read` / `catalog:write` / `plugin:invoke` / `channel:publish` /
  `booking:manage` / `metering:read`，读写完全分离（`catalog:read` 不蕴含写，反之亦然）。
  `plugin:invoke` 必须同时给出非空的 `allowed_plugins` 白名单，白名单也只能随它出现；
  `service_id` 复用目录的 id 规则（小写、2–64 字符、地址形状直接拒绝）。作用域管理令牌的
  `*` 与 `core:*` 在这里都不存在。
- 库中只有 SHA-256 与 16 字符前缀，明文只在 `POST /api/v1/admin/service-tokens` 响应里
  出现一次；`GET` 列表、`GET …/audit?limit=`、`DELETE …/{token_id}` 三条都 root-only。
  吊销即时生效：下一个请求就是 401，不需要重启。
- 中间件在路由之前执行判定：插件路径按 `allowed_plugins` 白名单（未挂载的前缀是
  `unknown_plugin`，不是通配）；`/api/catalog/*` 按方法映射到读写 scope，路径里的
  service_id 必须等于令牌自己的（`foreign_service`）；`POST /api/catalog/services` 的
  body 也由 handler 再查一次归属，被拒的判定同样落审计；频道创建/改 URI/轮换要
  `channel:publish`，卡片结算要 `booking:manage`（审计里结算对象留空，因为卡 id 可能
  内嵌联系人线索），`/review` 对任何服务令牌都是 `operator_only`。scope 不够统一
  `403 insufficient_scope`。目录的两条公开 `GET` 保持向后兼容：无令牌匿名仍 200，
  只有"已失效的凭据"才有 401。
- 审计表 `service_token_audit` 恰好 8 列（`token_id`、`service_id`、`target`、`action`、
  `outcome`、`reason`、`created_at_ms` 与自增 `id`），只写 allow/deny 判定，目标字符串
  按形状消毒（地址形状丢弃），最多保留 5000 行——表里没有调用者、请求正文或原始路径的
  位置。控制台的「服务令牌」面板就是这四条路由的界面。

**目录审核生命周期（`marketplace/store.transition()`，`/lifecycle` 与 `/review` 两条目录路由）**
- 状态机是封闭的：`draft → pending_review → approved → published`，外加 `rejected`
  （必须带原因，≤280 字，写进 `status_reason`，可重新提交）与 `suspended`（从 published
  暂停，公开浏览与详情立刻不再返回）。不在转移表里的动作是 `409 transition_invalid`，
  未知动作是 `400 action_invalid`，重复提交也按转移表拒绝。
- 公开 `GET /api/catalog/services` 默认只返回 `published`（行为变化就是这一条：以前没有
  状态概念，所有行都可浏览），详情路由对草稿/驳回/暂停/墓碑一律 404——匿名者分不出
  "不存在"与"未上架"。root 令牌经 `GET /api/v1/admin/catalog/services?status=` 看审核
  队列（不给 `status` 时看全部非删除行），服务令牌只能看自己的行。
- 本机 + 管理令牌的注册规则不变（无 `initial_status` 时仍直接 `published`）；带
  `initial_status=draft` 可以建草稿。服务令牌注册的条目**一律落为 `draft`**，配额字段是
  运营商配置（`quota_operator_only`），待审期间任何一方替换 manifest 都是
  `409 status_locked`。`catalog_services` 的 v2→v3 升级是就地重建：`active` 读成
  `published`、用量计数与 manifest 哈希原样保留（自检 11 条钉住这条迁移）。

**高风险动作确认（`gateway/presets/action_approval.py`，无 HTTP 路由）**
- 服务号在执行订单确认、订阅变更、敏感外呼这类动作之前，调 `ActionApprovalGate.request()`
  生成一张 `popopx.agent.task.v1` 确认卡（`::POPOPX_AGENT::v1::` + 规范 JSON），并铸一枚
  `pxaa1.` 回执：b64url(规范 claims) + "." + b64url(HMAC-SHA256)。claims 绑定任务、
  服务、动作、一次性 nonce 与 5 分钟过期；回执只交给发起方，待确认状态只存进程内存。
- 只有本模块自己验过的回执才能放行：先弹出待确认项、再执行、最后清零，所以同一个回执
  恰好执行一次；重放、过期、重启后的旧回执全是 `receipt_not_pending` / `receipt_expired`，
  动作一次都不会跑。客户端回执是设备 Ed25519 签名、公钥就在回执里，服务端无法据此认证
  用户，所以网关校验的是自己铸的 HMAC 回执——这一点写在模块文档里，没有假装验过设备签名。
- 临时正文与 nonce 在确认/拒绝/取消/过期时全部清零，数据库里只多一行 settings 记录
  （HMAC 密钥）；整库字节扫描证明请求正文没有落盘。它是库，不是菜单：`python -m presets
  list` 能看到第四个条目，但 `activate` 不会提供它。

**告警入口签名（`POPOPX_ALERT_WEBHOOK_SECRET`，`alert_ops_plugin.py`）**
- 设置后，`POST /api/v1/plugins/alerts/webhook` 在共享 `POPOPX_ALERT_WEBHOOK_TOKEN`
  之后还要求 `X-Popopx-Timestamp: <unix 秒>` 与
  `X-Popopx-Signature: v1=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>`。
  时间戳偏离 ±300 秒拒绝；同一 (timestamp, signature) 在进程内重放缓存里出现过也拒绝。
  HMAC 先验、缓存后写，伪造请求不能靠刷缓存把真签名挤出去；签名比较是常数时间。
- 重放缓存是**进程内**的 2048 条 OrderedDict；多进程/多实例部署要各自接受一次窗口内的
  重放，或在外层反代上做去重。签名是强制项：配置了密钥而请求没签名就是 401，不会静默
  退回“只验共享令牌”。

## 加密运行时配置与节点池

可运维改动的配置——支付/电商/预约的 webhook URL 与密钥、连接器域名白名单、告警的
token/secret/级别/关键词，以及 SMP/XFTP relay 池——可以密封进数据库，从控制台修改，
不必改 env 文件、不必重启进程。有六个键刻意**不**进入这个面，只留在 `0600` 环境文件：
`POPOPX_VAULT_KEY`、`POPOPX_ADMIN_TOKEN`、`POPOPX_DB_PATH`、`POPOPX_PUBLIC_BASE_URL`、
`POPOPX_ALLOWED_HOSTS`、`POPOPX_TRUSTED_PROXIES`；写入端按名拒绝它们
（`runtime_config_refused`）。

**存储（`gateway/app/runtime_config.py`，schema v6）**
- 值用 AES-256-GCM 封在独立的 `rc1:<key-id>:<b64url(nonce||ct||tag)>` 信封里：独立
  HKDF salt/info、AAD 按长度前缀绑定 `scope|name`、同一把运营者密钥。字段 vault 的
  `vault1:`/`vault2:` 行不受影响；旧钥经 `POPOPX_VAULT_KEYS_OLD` 仍可读。没有密钥时
  PUT 路由返回 503、`write_enabled` 为 false——绝不退回明文。
- `runtime_config_audit` 记录操作者、动作（`set`/`clear`）、scope 与字段名，外加只记
  数量的 detail——绝不含值。清空一个字段是**删除该行**，不是存空串。

**优先级（`gateway/app/node_pool.py`）**
- 逐协议：`0600` env 文件里的显式 `NODE_SMP_SERVERS`/`NODE_XFTP_SERVERS` 优先，其次
  加密 vault 行，最后编译期预置。显式**空值**表示“网关不管理该协议”，永不穿透到下层；
  显式非法值让启动失败；vault 行打不开时 fail-closed，绝不回落到预置（状态视图会报
  `source=vault` 并带 error）。
- `smp://<key>=@host[:port]` 条目以空格分隔，同一条目内逗号列备用主机。重复项被拒，
  任何错误信息都不回显 URI。公开状态只给节点数量、主机数量和脱敏的
  `sha256:ab12…ef90` 公钥指纹——绝不含主机、密钥或 auth 令牌。

**热切换（`agent_bridge`）**
- `cmd_get/set_smp_servers` 与 `cmd_get/set_xftp_servers` 在节点 ws 缝上严格执行
  「探测 → set → 读回比对」。比对走解析后的字段（公钥指纹、主机元组、端口、auth
  存在性与哈希），不比对原始拼写；结果只会是 `applied`、`pending`（节点未连接）、
  `partial`、`failed`，或诚实的 `unsupported_protocol` / `unsupported_operator_managed` /
  `unsupported_no_servers` / `unsupported_active_user_mismatch`。连接事件会重放 pending 池。
- `NodeCommandError` 的文本先过 `redact_node_uris`，把每个 `smp://`/`xftp://`/`ntf://`
  令牌替换为 `<redacted-node-uri>`，之后才可能进入日志、HTTP 错误体或控制台。

**控制台（运维 → 加密配置）与 API**
- `GET /api/v1/admin/runtime-config` 按字段名给出 `source`（`env`/`vault`/`preset`/
  `none`）、`configured`/`stored` 标志、节点/主机数量、脱敏指纹与应用状态；`PUT` 接受
  `{"values": {NAME: "…"}}`。两条都是 root-only；scoped 令牌拿 403。
- 面板只写不回显：输入框永不由服务端填充（已保存的 secret 只显示一个 stored 徽标），
  保存时 trim 草稿，且只对已存字段发送 `""`（即清除）。

**构建期预置（`scripts/build/inject_node_pool_preset.py`）**
- `--smp/--xftp` 的值渲染成 `gateway/app/node_pool_preset.py` 里提交的 XOR+base64
  字节块（`--format blob` 或 `python`）。这是混淆，不是保密；公共仓库的默认构建只带
  `smp://AAAA…@example.invalid` 占位，它会被标为 `placeholder`，永不被拨号。

**预发预检**
- `scripts/staging/staging_preflight.py --require-node-pool` 只读打开 vault，按同一
  三层优先级解析，至少一个协议得到可用池才放行；占位池与非法池是 ERROR，且任何发现都
  不会引用 URI。

## 使用示例

下面的字段名就是 handler 实际读的字段（`/api/v1/` 全部要带令牌）：

```bash
TOKEN=$(grep '^POPOPX_ADMIN_TOKEN=' .env | cut -d= -f2-)
API=http://127.0.0.1:8080
CHANNEL_ID=ch_1a2b3c4d                                # 换成 `GET /api/v1/channels` 里的真实 id

curl -s $API/healthz | python3 -m json.tool     # 公开：ok、node_connected、service_id、version

# 1. 兑算力码：入账后 account 会随响应一起回来
curl -s -X POST $API/api/v1/vouchers/redeem -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"code":"POPX-CP-...","redeemed_by":"operator-a"}'

# 2. 下发底部菜单：空 body 推全部粉丝，带 contact_ids 推指定粉丝
curl -s -X POST $API/api/v1/menu/push -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{}'
curl -s -X POST $API/api/v1/menu/push -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{"contact_ids":[3,7]}'

# 3. 给单个粉丝发一条不计费的纯文本（插件熔断了、但仍要告知真人时的后门）
curl -s -X POST $API/api/v1/send/text -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{"contact_id":3,"text":"02:00 UTC 维护"}'

# 4. 轮换付费频道密钥：epoch 自增，信封用频道 Ed25519 私钥签名
curl -s -X POST "$API/api/v1/channels/$CHANNEL_ID/rotate" -H "X-Admin-Token: $TOKEN"

# 5. 插件状态（控制台九个面板读的就是这一条）
curl -s $API/api/v1/plugins -H "X-Admin-Token: $TOKEN"
curl -s $API/api/v1/plugins/alert_ops/status -H "X-Admin-Token: $TOKEN"

# 6. opaque 邀请链接：服务号名片 / 零知识频道，默认连同 SVG 二维码一起返回
curl -s -X POST $API/api/v1/invite-links -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' -d '{}'
curl -s -X POST $API/api/v1/invite-links -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"kind":"channel","channel_id":"'"$CHANNEL_ID"'"}'
curl -s "$API/api/v1/invite-links/audit?limit=20" -H "X-Admin-Token: $TOKEN"

# 7. 只读作用域令牌：明文只在响应里出现一次；之后 GET 可用、POST 403
curl -s -X POST $API/api/v1/admin/tokens -H "X-Admin-Token: $TOKEN" \
     -H 'content-type: application/json' \
     -d '{"label":"read-only-status","scopes":["core:status:ro"],"expires_in_days":30}'
curl -s $API/api/v1/status -H "X-Admin-Token: pxa_..."
curl -s $API/api/v1/admin/tokens/audit?limit=20 -H "X-Admin-Token: $TOKEN"
```

对外分享的字段是 `contact_link`（服务号）与 `invite_link`（频道），形如
`https://popopx.chat/i/v1/<Base64URL>`：原始连接 URI 被封进 ChaCha20-Poly1305 信封，链接与 `qr_svg`
都不含 `smpN.popopx.chat` 中继域名。`contact_address` / `public_uri` 原样保留，只有控制台的
「高级诊断：查看原始协议地址」才展示。格式密钥是**公开常量**（HKDF-SHA256 从公布的 IKM 派生），
所以这层保护的是链接预览、截图和随手转发，不是对读到源码者的机密性。`POST /api/v1/invite-links`
只封装网关自己持有的 URI——它忽略 body 里的 `uri`，否则就成了一个用 `popopx.chat` 域名替别人签字的
钓鱼工具；响应带 `link`、`masked`、`created_at_ms`、`cached` 与 `qr_svg`。`GET /api/v1/invite-links/audit`
只列生成时间、类型、对象 id 和 10 字符前缀：审计表里没有能装下完整密文或原始 URI 的列。

空 body 一律按 `{}` 处理（`json_body`），所以轮换那条可以不发 body；它的开关是
`expires_at_ms`、`revoke_previous`（默认 true）、`notify_members`（默认 true），
按**每位成员**计 `key_rotation`——先在小组上排练，别拿 4000 人的频道试手。发送类调用只有在节点
接受命令之后才报 `queued`；节点拒了是 502 `node_refused` 并在 `node_error` 里带节点自己给的原因；
粉丝不存在是 400 `unknown_contact`，本地先查完，根本不会去问节点。

## 隐私运行时：数据生命周期与算力授权

`gateway/app/data_lifecycle/` 把「数据能留多久」变成三档可审计策略，`gateway/app/compute/` 把
「哪台机器可以算」变成默认拒绝的授权链。两者都不改零知识频道协议，也不改既有服务号路由。

保留策略（`GET /api/v1/data-lifecycle/policies`；内置策略是虚拟常量，读取不写库）：

| policy_id | 行为 | 落库内容 |
| --- | --- | --- |
| `zero_retention` | 正文只存在于网关进程内存；`ZeroRetentionBroker` 在调用交付 sink 前先 pop，finally 覆写缓冲区 | 只有审计行：任务 id、授权主体、工具名、模式、动作、状态码、时间 |
| `ephemeral` | 任务行 + 状态行，按 `temporary_ttl_seconds`（60–2592000，默认 3600）过期；`sweep_expired` 连同临时附件一起删 | 任务元数据、状态 JSON、附件指针，到期即删 |
| `user_owned` | 内容留在用户设备；即使调用时带了 payload 也直接丢弃 | 只有 `device_only` 元数据行 |

`PUT /api/v1/data-lifecycle/policies/{policy_id}` 可以调整 TTL 等参数，但**模式不可变**：
`zero_retention` 不能被改成会落库的档位。自定义策略 id 允许小写字母、数字、`_` 与 `-`。
`POST /api/v1/data-lifecycle/erase` 接受 `task_id`、`workspace_id` 或 `scope: "expired"`，
擦除是幂等的；零留存任务没有任务行，擦除命中的是内存缓冲。临时附件只经 `TempArea` 删除：
0700 目录、0600 文件、路径必须解析在根目录内，数据库里的历史路径不能指挥删除 `/etc`。

审计（`app/data_lifecycle/audit.py`）只接受固定字段，`payload=` / `detail=` 这类关键字直接
`TypeError`；表结构里没有能装正文、文件内容或密钥的列。pytest 会把每个 `*.db*` 文件按字节扫一遍，
并用一条**故意会落库**的 ephemeral 状态做对照，证明扫描能找到该找到的文本。

算力注册表（`GET /api/v1/compute/nodes`）区分 `personal_node` 与 `dedicated_worker`：
能力画像只接受 `cpu_cores`、`memory_mb`、`gpu`、`labels`、`max_concurrent_tasks`，未知键是
校验错误而不是被悄悄丢掉。健康度由 `last_heartbeat_ms` 推导：≤90 秒 `healthy`，≤300 秒
`degraded`，再久 `offline`，从未心跳 `unknown`；注册是运营动作，`POST
/api/v1/compute/nodes/{node_id}/heartbeat` **永远不会**顺手注册一个新节点。

`POST /api/v1/compute/allocate` 的拒绝顺序固定：请求畸形 400 → 未知工作区/节点 id 400 →
未知策略 400 → 未注册节点 404 → 从未心跳 409 → 节点 `degraded`/`offline` 409 → 未声明能力
403 → 任务 id 非法 400 → 缺批准 403 → 网关未配置批准钥 503 → 令牌被篡改/过期/已消费/绑定
到别的 task/workspace/node/capability 403/409 → 并发已满 409；全部通过才写一行 `active` 的
`compute_allocations`。批准是 `POST /api/v1/compute/approvals` 铸出的签名一次性令牌
`pxca1.<payload>.<hmac>`：HMAC-SHA256 覆盖域分隔符与规范化载荷，绑定
task/workspace/node/capability 并带自己的 TTL，落库为 `pending`，只消费一次且记下执行分配的
主体。旧的 `{"approved": true, "approval_id": "…"}` 对象完全不再读取——它的任何写法都落在
`approval_required`，和根本没有令牌一样。每次拒绝都进 `compute_audit`，带具名原因与授权
主体，不复制请求正文。`POST /api/v1/compute/workspaces/{workspace_id}/cleanup` 按工作区
释放分配。

范围令牌现在能写 `core:data-lifecycle:ro|rw` 与 `core:compute:ro|rw`：资源名允许连字符，
与 URL 段一致。还没有 HTTP 注册端点——注册目前是运维侧调用 `registry.register_node`；
`allocate` 记录的是控制面决定，不负责把任务投递到节点，实际执行通道仍是插件/节点层。

## PAP：跨产品调度

网关同时是 **PAP v1**（POPOPX Agent Protocol）协议的枢纽：它把带签名的任务从一个 POPOPX
产品送达另一个产品注册的能力端点，`bot-studio`、`mac-node`、`client` 三仓共享同一份规范。
信封字段、规范化 JSON、签名前像、重放/幂等规则与逐字节钉死的测试向量都在
[`docs/PAP-PROTOCOL-V1.zh-CN.md`](docs/PAP-PROTOCOL-V1.zh-CN.md)（English
[`docs/PAP-PROTOCOL-V1.md`](docs/PAP-PROTOCOL-V1.md)）。

- **信封**：恰好九个顶层键（`pap_version` `"1.0"`、`task_id`、`source_product`、
  `target_capability`、`payload`、`issued_at`、`expires_at`、`nonce`、`signature`）；未知
  字段按名拒绝；浮点一律拒绝（没有可移植的规范拼写）；载荷规范化后 ≤64 KiB、嵌套 ≤12 层。
- **签名**：Ed25519，前像为 `b"popopx.pap.v1\n"` + 去掉 `signature` 后信封的规范化 JSON
  （键排序、`,`/`:` 分隔、UTF-8、`ensure_ascii=False`）。公钥是 32 原始字节的无填充
  base64url，签名 64 字节；注册表只存公钥与 `sha256:<32 hex>` 指纹，绝不存其他钥材料。
  被篡改的派发在**写任何行之前**就被拒绝。
- **注册（`POST /api/v1/pap/register`）**：agent 发布产品、能力清单、端点与公钥；对已存在
  的 `agent_id` 再次注册**就是心跳**并清零失败计数，而产品与公钥不可变
  （`409 agent_identity_conflict`——轮换请注册新 id）。端点必须 `https`（纯 `http` 仅限
  回环或私有网络），不得带凭证或片段。
- **能力视图（`GET /api/v1/pap/agents`）**：健康度是派生值，从不落库——≤90 秒 `healthy`、
  ≤300 秒 `degraded`、再久 `down`；连续 3 次投递失败熔断打开，一次成功或一次新注册即
  合上。路由按能力名，排序为连续失败最少 → 负载最小 → 心跳最新 → `agent_id`。
- **派发（`POST /api/v1/pap/dispatch`）**：对 push agent 最多尝试 3 个有能力的实例，投递的是
  **完整签名信封、一字不改**（带头 `X-Popopx-Pap-Version` 与 `X-Popopx-Pap-Task`）；单台
  故障顺延下一台。注册为 `transport: "pull"` 的 agent 永不被拨号：任务以 `queued` 停放等
  它来领。幂等键是 `task_id` + 请求核心（`source_product`、`target_capability`、
  `payload`）的 SHA-256；nonce 台账以 `(source_agent_id, nonce)` 为键，截获的信封重放只是
  空操作，同一 nonce 配不同字节是 `409 replayed_nonce`。`delivery_failed` 的任务接受新信封
  重试（累计 ≤8 次）；任务在读取时越过 `expires_at` 才惰性翻为 `timed_out`——没有清扫器、
  没有定时器。
- **回调（`POST /api/v1/pap/callback`）**：结果是第二个签名信封，`target_capability` 为保留
  值 `pap.callback`，由**该任务的目标 agent** 签名；完成只有一次，载荷相同的重复裁决幂等
  （`duplicate: true`），完成后的不同裁决是 `409 task_state_conflict`，过期之后的裁决是
  `409 task_expired`。
- **Agent 凭据（`pxag_…`）**：第四层、也是最窄的一层凭据。根令牌为一个已注册 agent 铸一条
  凭据，scope 必须是封闭词表 `pap:register`/`pap:heartbeat`/`pap:dispatch`/`pap:callback`/
  `pap:status`/`pap:lease` 的显式子集；只存 SHA-256 哈希与 8 字符前缀，明文只在铸发响应里
  出现一次。中间件只在 PAP 路由上解析 `pxag_` 令牌，每条路由只认自己那一个 scope——
  `pap:status` 不能领租约，`pap:lease` 不能派发，任何写法都到不了 `/api/v1/admin/*`。每次
  失效出示（已撤销、未知、scope 不足）都是具名 401/403 并落一条不含令牌材料的审计行；
  铸发、撤销与列示为 root-only：`GET`/`POST /api/v1/pap/agent-credentials`、
  `POST …/{credential_id}/revoke`、`GET …/audit`。agent 凭据可以重新注册**自己的**事实；
  新的 `agent_id` 仍是运营动作。
- **拉取通道（`transport: "pull"`）**：给 NAT 之后的 agent 用的队列。`POST
  /api/v1/pap/lease` 领走一个停放任务，租约 id 形如 `pls_…`，同时受 60 秒 TTL 与信封自身
  过期时间约束，任务转 `leased`；`POST /api/v1/pap/tasks/{task_id}/ack` 必须带上该租约 id
  ——同样的裁决重放幂等（`duplicate: true`），不同裁决 `409 task_state_conflict`，拿别人的
  租约 `403 lease_foreign`，用陈旧 id `409 lease_superseded`，租约过期或信封过期后的回执被
  拒（`lease_invalid`/`task_expired`）。过期是惰性回收：下一次领取或读取时任务回队列、
  `attempts + 1`，而新租约本身就是活着的证据，会把该 agent 的连续失败计数清零；信封已过期
  时领走的任务只会停在 `timed_out`，绝不会 `succeeded`。
- **出站投递做了 SSRF 加固**：每次 push 只解析一次端点主机，任一答案是元数据 link-local
  地址就整段拒绝；RFC1918/回环答案默认拒绝，除非 `POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS=1`；
  然后按校验过的 IP 拨号、保留 Host/SNI 用的主机名（没有第二次 DNS，也就没有 rebinding）。
  3xx 是 `redirect_refused`，绝不跟随。失败以稳定代码（`ssrf_blocked`、`redirect_refused`、
  `connect_error` 等）记进任务的 attempt 列表。
- **存储**：`PRAGMA user_version` 从 7 升到 8。PAP 增加 `pap_leases`，`pap_agents` 增加
  `transport`、`org_id`、`display_name`、`status`，`pap_tasks` 增加 `leased` 状态；凭据层
  增加 `organizations`、`agent_credentials`、`agent_grants`、`agent_credential_audit`；签名
  算力批准增加 `compute_approvals`。全部增量，既有 agent 行读作 `push`/`active`。任务视图
  不携带信封，也不携带载荷字节。
- **控制台**：开放生态 → 「PAP 调度」完成注册、能力视图、派发/回调信封粘贴，另可记录一次
  心跳、领取并回执拉取任务、铸发/列示/撤销 agent 凭据并查看审计；算力卡片则先铸 `pxca1.`
  批准再分配。每个调用都登记在控制台 API 表中，和其余路由一样被漂移闸覆盖。
- **测试**：`gateway/tests/test_pap.py` 共 32 个用例，把信封的几条保证分开钉住——签名/
  异钥/未注册来源三种拒绝，字节相同、只换 nonce、只换 task_id 三种冲突语义，按能力路由
  且投递体逐字断言，以及投递故障顺延、全败重试、熔断开合与超时/迟到回调路径。
  `test_pap_pull.py`（6）与 `test_pap_ssrf.py`（6）用假解析器与假 socket 驱动租约/回执/
  回收状态机与真实的定址 fetcher；`test_agent_identity.py`（12）钉住只存哈希、逐路由
  scope、撤销与「审计不含令牌」。自检组 `app.pap`（有 wheel 66 条 / 无 wheel 58 条）与
  `security.agent_identity`（27 条，无需 wheel）在 3.9.6 与 3.11.18 上一致。

## 自托管店铺节点与免注册联邦

- **模型**：一商户 = 一台独立部署的 `popopx-service-suite` 实例——自己的 SQLite 文件、自己的
  Ed25519 商户身份、自己的支付配置。两个商户之间除了签名清单不共享任何东西；没有中心商城
  数据库，也没有任何消费者账户。买家是调用方自选的透明 `pairwise_uid`，被报价、被下单、被
  校验都只用这个字符串，永不注册——库里没有 `users` 表，也没有任何邮箱/手机号/密码的注册
  接口。设计、威胁注记与拒绝码全表见
  [`docs/FEDERATED_STORE_COMMERCE.md`](docs/FEDERATED_STORE_COMMERCE.md)。
- **身份与清单**：第一次写资料时就地铸出持久 Ed25519 身份（私钥经 vault 静态加密，公钥在
  `GET /api/v1/store/identity`）。`GET /api/v1/store/manifest` 返回规范 JSON 字节、签名与
  公钥；`store_id` 由公钥派生（`store_<24 hex>`），换一把密钥无法冒领已列出的 id。清单只带
  店名、URL、币种与商品摘要——不含订单、不含买家数据。
- **商品与库存**：`POST/PUT /api/v1/store/admin/products*` 上架 SKU；库存改动走
  `POST …/{product_id}/stock`，并在只增不改的 `store_inventory_movements` 留一行流水。下单
  预留库存用一条 `UPDATE … WHERE on_hand - reserved >= ?` 条件更新完成，超卖是状态机拒绝，
  不是竞态。
- **报价 → 批准 → 订单（模块 2）**：`POST /api/v1/store/quote` 把价格、币种与条款快照成不
  可变签名字节，另发一个绑定同样条款的一次性 `pxst1.` HMAC 批准令牌（TTL 30–86400 秒，
  `POPOPX_STORE_QUOTE_TTL_SECONDS`）。`POST /api/v1/store/orders` 用商户公钥对存储载荷逐字
  节验签、核销批准令牌，然后把订单推进 `quoted → pending_approval → authorized`，每步一条
  事件。改动金额是 `invalid_signature`，过期报价被持久化为 `expired` 并回 `409
  quote_expired`，同报价重提返回 `created: false` 与同一订单，别家店的报价在这里永远验不过。
- **零 PII 履约**：数字交付经 vault 封印；买家通过 `GET /api/v1/store/orders/{order_id}/delivery`
  恰好领取一次（读取即抹掉封印；第二次拉取是 `409 already_delivered`，`delivery_sha256` 让
  调用方核对拿到的内容）。实物订单可 `POST …/address` 提交地址，封印后永不回显；商户通过
  `POST /api/v1/store/admin/orders/{order_id}/address/reveal` 恰好揭示一次；公开订单视图只会
  说 `address_received` / `address_revealed`。
- **支付**：支付配置（`sandbox` / `btcpay` / `webhook` / `direct_address` / `selfhosted_crypto`）只经管理路由
  写入，秘密经 vault 封印、永不回显。`direct_address` 是零服务器选项：商户保存钱包或闪电
  地址、可选网络/币种标签（`BTC-CHAIN` / `LIGHTNING` / `CUSTOM`）与可选静态收款说明
  （≤ 500 字，控制字符剥除），无需 `endpoint_url` 或 `webhook_secret`。买家报价/订单及其
  通知/聊天推送会带上地址、网络与说明；商户填转账流水号或点快捷确认（`payment_ref` 为
  `direct:<order_id>`）即把订单推进至 `paid` 并经通知中枢推送买家已收款。`btcpay` 可针对
  `BTCPAY_PUBLIC_URL` 一键自动开通：先在本地校验只读 `xpub`/`ypub`/`zpub`/`tpub`/`vpub`
  （私钥、WIF 与助记词在任何网络调用前拒绝），再经五步 Greenfield 调用创建隔离用户、
  Store、BTC-CHAIN 只读钱包、按 Store 限域的最小权限 API Key（`cancreateinvoice` +
  `canviewinvoices` + `canviewstoresettings` + `canmodifystoresettings`）与
  `InvoiceSettled` webhook；回调地址写入本店支付配置，API Key 封印且两枚凭据均不回显。
  同一把最小权限 Key 驱动内嵌代理路由 `GET`/`PUT
  /api/v1/store/admin/payment/btcpay/wallet`（掩码公钥、前 3 个派生地址、热更换钱包）与
  `GET /api/v1/store/admin/payment/btcpay/invoices`（最近 20 笔发票，脱敏且仅相对结账链接）。
  `POST /api/v1/store/payment/callback` 既认旧的
  `X-Popopx-Signature: t=<ms>,v1=<hex>` 对原始字节 HMAC（300 秒窗口），也认 BTCPay 原生
  `BTCPay-Sig: sha256=<hex>`；`sandbox` 提供方是明确不带签名的本地模拟。入账走
  `POST …/pay` 带厂商参考号；同一参考号重放幂等，换参考号是 `already_paid`。
  `selfhosted_crypto` 是白标自托管链上收款网关：商户把 `gateway_base_url` 指向独立
  回环/内网节点（公网主机、userinfo、路径、查询串与非 HTTP 方案一律以
  `invalid_gateway_base_url` 拒绝），保存经 Vault 封存的 API Key 与 webhook 密钥
  （`vault2:`，所有响应只回掩码，后续保存留空则保留原密文；轮换走独立管理调用），并从
  `USDT-TRC20`、`USDT-POLYGON`、`BTC`、`LTC`、`USDT-ERC20`、`ETH`、`TRX` 中勾选启用币种。
  启用该方式的订单会拿到 `payment_channels`（逐币种 `coin`/`network`/`address`/
  `amount_crypto`/`payment_uri`，方案为 `tron:`、`ethereum:`、`bitcoin:`、`litecoin:`）、
  到期时间以及套件自托管的 `/checkout/{order_id}` 无脚本 `H5_CSP` 结算页——买家侧
  永不可见上游地址。`POST /api/v1/store/payment/crypto-gateway/callback` 校验厂商密钥、
  时间戳与 `HMAC-SHA256("<timestamp>." + 原始字节)`（用 Vault 解封密钥，300 秒窗口），
  核对 `paid` 与币种、法币、金额声明，每个已应答事件都回 `202`，重复回调只结算一次，
  审计表只记脱敏原因码。管理入口为 `GET /api/v1/store/admin/payment/gateway/status`
  （逐币种中性状态「节点就绪 / 区块同步中 / 节点离线」与最近发票）、`POST …/gateway/test`
  （连通性、同步状态、测试发票能力）与 `POST …/gateway/rotate`；冷钱包归集策略仅在本端
  保存并回报 `manual_node_setup`，因为上游 API 没有自动归集写入端。**这里的
  sandbox 事件或内部账本都不是真实法币银行结算**——诚实的账本注记见下文与
  [`docs/BILLING_AND_LEDGER.md`](docs/BILLING_AND_LEDGER.md)。
- **账本（模块 4，可选）**：`POPOPX_COMMERCIAL_BILLING=1` 时订单还会把调用方的配额钱包
  推过复式 `PlatformLedger`（`reserve → capture`，取消 `release`，退款 `refund`），整数最小
  单位记账，交易链只增不改（UPDATE/DELETE 由触发器封死），每单留一条价格快照。默认 `0`
  时同样的流程**零**账本行：店铺运行在激活码兼容模式。该账本是内部算力记账，不是银行或
  PSP 的替代品——确切保证与非保证见
  [`docs/BILLING_AND_LEDGER.md`](docs/BILLING_AND_LEDGER.md)。
- **MCP（模块 1 表面）**：`POST /api/v1/store/mcp` 说 JSON-RPC 2.0
  （`initialize`/`ping`/`tools/list`/`tools/call`），五个工具——`store.catalog.list`、
  `store.quote.create`、`store.order.create`、`store.order.get`、`store.order.delivery`——外部
  agent 与控制台驱动同一台引擎。工具失败是带稳定码的 `isError` 结果；`store_mcp_audit` 只
  记工具名、调用方 pairwise uid、ok/错误码——绝不含 SKU、价格或载荷。工具 schema 与完整
  会话示例见 [`docs/MCP_DEVELOPER_GUIDE.md`](docs/MCP_DEVELOPER_GUIDE.md)。
- **联邦目录（模块 3）**：`POST /api/v1/directory/stores` 在验完信封与签名后收录另一商户的
  *自签名*清单；条目钉住公钥（同一 `store_id` 换钥是 `409 key_pinned`），节点不能收录自己
  （`409 self_ingest_refused`），同钥刷新就地更新。`GET /api/v1/directory/stores` /
  `…/{store_id}` 只提供这些签名摘要。
- **预约（Phase 2.5）**：`booking` 商品拥有自己的每周排期
  （`GET/PUT …/admin/products/{product_id}/schedule`：星期窗口、时长、缓冲、容量、取消
  截止）。`GET /api/v1/store/catalog/{product_id}/slots` 推导时段与剩余容量；预约报价携带
  `start_at_ms`，席位由同一条 `BEGIN IMMEDIATE` 事务里的容量检查加 hold 插入
  （`store_booking_holds`，TTL `POPOPX_STORE_BOOKING_HOLD_SECONDS`，默认 600 秒）占据，
  两个买家不可能同时抢到最后一个席位；过期 hold 在下一次读时段时惰性回收。改期是全有或
  全无，并重发签到凭证；策略内取消（截止后是 `cancel_window_closed`）释放席位并退款
  （账本 `refund`；礼品卡支付的恢复卡内余额）。签到保持零 PII：买家经
  `GET /api/v1/store/notifications` 领取一次性凭证，商户在 `POST …/admin/checkin` 核销——
  全程没有电话、邮箱或地址。
- **不记名礼品卡（Phase 2.5）**：`gift_card` 商品履约即单商户预付消费凭证。商户对卡记录
  签名（`popopx.store.giftcard.v1`），数据库只存 `pxgc1.` 领取密钥的 SHA-256（明文只在
  一次性封印交付里离开节点一次）；领取把卡绑定到接收者的 `pairwise_uid` 并作废该密钥。
  `POST …/orders/{order_id}/pay-gift-card` 以「余额 ≥ 应付」的严格检查扣款；卡内余额与
  账本钱包 `giftcard:<card_id>` 同步（`gift_card_issue` / `gift_card_redeem` /
  `gift_card_refund`），取消即恢复余额，且卡片只在发卡商户有效——不是货币、不可提现、
  不可跨商户流通。
- **订单进度通知**：商家的每次状态推进（`pay`、`fulfil`、`refund`、`cancel`）都在同一条
  事务里向买家队列（`store_notifications`，种类 `order_paid` / `order_fulfilled` /
  `order_refunded` / `order_cancelled`）追加结构化一行；当订单的 `pairwise_uid` 已绑定到
  聊天联系人（顾客兑换过连接卡）时，同一句进度还会经通知中枢推送到该会话。队列行与推送
  文案都不携带交付物料——封印内容仍只能经 `pull_delivery` 打开——幂等重放不会重复推送。
- **存储**：`PRAGMA user_version` 从 8 升到 10。v9 加了十七张表：十一张 `store_*`（身份、资料、
  商品、库存、库存流水、报价、订单、订单事件、退款、支付配置、MCP 审计）、
  `directory_stores`，以及五张 `ledger_*`（钱包、交易、分录、价格快照、退款记录）。v10
  再加六张预约/礼品卡表（排期、hold、卡、卡流水、通知、签到令牌），并重建四张 CHECK 词表
  扩宽的表（商品 kind、报价/订单 fulfillment、账本 kind）——按 SQLite 官方重建流程执行，
  COMMIT 前过 `foreign_key_check`，账本哈希链原样保留。后续步骤补上 `suite_*`（v11）、
  `biz_*`（v12）、同意吊销原因（v13）与内嵌节点（v14）对象；**v15** 重建
  `store_payment_config` 单例表，把 provider CHECK 扩宽为含 `direct_address`，并新增
  `direct_address`、`direct_network`、`direct_instructions`、`btcpay_store_id`、
  `btcpay_api_key_sealed`、`btcpay_xpub`、`btcpay_webhook_id` 与 `btcpay_public_url`；
  旧行按 `PRAGMA table_info` 动态复制迁移，恢复 `foreign_keys` 且 COMMIT 前
  `foreign_key_check` 必须干净。**v16** 新增 `biz_video_items` 表，并在
  `broadcast_campaigns` 上用带 `PRAGMA table_info` 守卫的 `ALTER TABLE` 补上
  `merchant_id` 与 `card_json` 两列（视频号与双帧卡片）；既有行零改动。**v17** 新增 `store_crypto_channels`（逐订单币种通道，唯一 `external_id` 与
  `(order_id, asset)`）与 `store_crypto_webhook_audit`（只存脱敏原因码），并把
  `store_payment_config` 的 CHECK 扩宽到含 `selfhosted_crypto`，补上 `gateway_base_url`、
  `gateway_api_key_sealed`、`gateway_webhook_secret_sealed`、`enabled_assets_json`、
  `gateway_status_json`、`gateway_checked_at_ms`、`gateway_sweep_json`、
  `gateway_wallets_json` 与 `gateway_payout_secret_sealed`。**v18** 通过带守卫的增量
  `ALTER TABLE`（不重建表）补上最后两列，保存每个商户币种的收款钱包地址与 Vault 封存的
  出款凭据；v17→v18 迁移幂等且保留既有行。
- **控制台**：开放生态 → 「线上店铺与账本」覆盖全部 52 条店铺/账本路由，是商户的实战工作台：
  顶部状态条回答营业与否与聊天引流（一键「设为营业中」、可复制触发口令、跳转「发送连接卡
  片」——顾客必须先兑换连接卡，关键词回复与聊天进度才能送达）；商品价格按「元」输入、
  逐位换算成整数分（绝不做截断式解析），行级 `status`（active/archived）上下架且保存时
  回传完整表单；订单只筛五个可达状态并按行操作（`pay`——含个人直连收款快捷确认、表单或
  礼品卡 `fulfil` 并高亮一次性 `claim_secret`、`refund`/`cancel`/揭示地址都需二次确认）；
  店铺资料收款方式用清晰中文勾选（默认推荐零门槛 `direct_address`），支付配置表单按
  provider 切换：`direct_address` 只显示收款地址、网络标签与静态说明（隐藏
  `endpoint_url`/`webhook_secret`），`btcpay` 顶部给出「一键自动开通」卡片并保留高级手动
  折叠区；BTCPay 配置后直接渲染「我的 Store 与收款钱包（非托管只读）」卡片——Store ID、
  掩码公钥、前 3 个派生地址与核对提示、更换钱包弹窗及最近 20 笔发票表格。选择
  `selfhosted_crypto` 时，支付面板默认展示商业化收款配置卡片：顶部「安全收款通道已就绪」徽章
  （尚未初始化时提供「一键启用收款服务」按钮），逐币种勾选 USDT-TRC20 / USDT-POLYGON /
  BTC / LTC 并填写商户自己的收款钱包地址（支持一键粘贴、格式友好校验、保存即生效），配通俗
  说明「顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预」；开发者字段（内网
  服务地址、Webhook 回调 URL、访问密钥）收进折叠的「高级接入设置（一般无需修改）」。下方
  「收款到账与自动转入」卡片提供「立即转入我的钱包」与「更新安全凭据」弹窗，并保留逐币种
  「就绪 / 同步中 / 离线」徽章与最近发票流水。买家演练、联邦目录与账本收进默认折叠的
  开发者工具区。每个调用都登记在控制台 API 表中，和其他路由一样被漂移闸覆盖。
- **测试**：`gateway/tests/test_federated_store.py`（15 个用例）在同一进程里用**两个独立
  Gateway、两个独立 SQLite 文件**（节点 A 激活码模式，节点 B 开账本）跑真实 HTTP 的
  E2E A/B/C：双向清单签名/验签、篡改/自收录/换钥三种拒绝、物理数据库隔离；匿名买家比较
  两个节点的签名报价、跨节点签名拒绝、原子预留、账本 reserve→capture 与一次性交付；篡改
  金额、过期报价持久化、退款（库存恢复、账本冲正、二次退款幂等）与取消。
  `gateway/tests/test_booking_gift_cards.py`（7 个用例）补上 Phase 2.5 E2E：容量 1 的双
  买家一胜一负与 hold 惰性回收、原子改期加策略取消（席位恢复、账本 `refund`）、领取 →
  部分核销 → 恢复且卡与账本同步、篡改卡与跨商户卡被拒、一次性匿名签到凭证、管理面鉴权
  边界。E2E D 补上进度队列链路：收款 → 交付 → 退款按序落成 `store_notifications` 行且
  不携带交付密钥，幂等重放不重复推送，同一进度只有买家 `pairwise_uid` 已绑定联系人时才
  进入聊天会话。`gateway/tests/test_store_payments.py`（13 个用例）用 `TestClient` 与假
  BTCPay 传输把支付面端到端钉住：direct_address 校验/回显与下单通知、聊天推送、快捷确认，
  私钥在发请求前拒绝（`xprv`/`zprv`/WIF/hex/助记词），未配编排钥的 503、五步自动开通、
  钱包预览/更换、脱敏发票、管理端 401 边界、原生 `BTCPay-Sig` 回调幂等，以及保留旧支付行
  的 v14→v15 定点迁移。commerce 自检组（ed25519 15/12、storefront 30、btcpay 15、
  trading 41、booking 27、giftcards 18、directory 6、mcp 12、shkeeper_adapter 22）两档解释器都跑。

## 签名发布更新

自托管节点从**签名 Release 清单**升级，绝不做 `git pull`：`gateway/updater/` 先在
JSON 解析器碰到字节之前验证 `release-manifest.json` 原始字节上的分离式 Ed25519 签名
（未签名的字节永远不会进解析器），再按清单签过的 `size` 与 SHA-256 流式下载归档，做一次
在线 SQLite 热备份（`<db>.pre-update-<version>.bak`，`PRAGMA integrity_check` 必须回 `ok`，
权限 0600，`O_EXCL`——已存在的备份绝不覆盖），最后原子切换目录树：managed 布局先暂存进
`releases/<version>`，再用一次 `os.replace` 换掉 `current` 符号链接；legacy 布局把活树改名让位、
把暂存树换进来。重启后的网关必须在 `POPOPX_UPDATE_HEALTH_TIMEOUT_SECONDS` 内以
HTTP 200 应答 `/healthz` **并且**报出刚装上的版本号；切换之后的任何失败都会回滚目录树、
重启、用那份备份恢复数据库、再重启、再探旧版本——回滚中自身失败的每一步都会以
`rollback_failed` 写入审计，而不是假装成功。每一步都进哈希链式 JSONL 审计日志
（`sha256(prev + "\n" + canonical body)`），`popopx-suite update status` 报 `verified` 或
`BROKEN`，链断之后管理器拒绝继续追加。

`POPOPX_AUTO_UPDATE_MODE`（默认 `manual`；`security_only` 只自动装标记了 `security_patch`
的清单；`auto` 装任何更新的已验签版本）只管无人值守的自动运行——手动 CLI/控制台触发永远
不被模式拒绝。`POPOPX_UPDATE_MANIFEST_URL` 为空即整条通道关闭（不会发生任何网络调用）；
验签公钥只认 `POPOPX_UPDATE_PUBLIC_KEY`（自托管镜像）或 `gateway/updater/manifest.py` 里
内置钉死的官方公钥——清单自己永远不能提供验签钥匙。控制台在 *Integration / Privacy & Audit*
下的「版本与安全更新」卡片驱动同样三个管理端点（`GET /api/v1/admin/update/status`、
`POST /api/v1/admin/update/{check,apply}`；apply 必须带 `{"confirm": true}`，先派生一个脱离
进程的子进程再回 202，让请求活过重启）。发布流水线（`.github/workflows/release.yml`）把清单、
其 `.sig`、归档与 `SHA256SUMS` 附加到**已存在**的 Release 上——它自己绝不创建 Tag 或
Release——缺少 `POPOPX_RELEASE_SIGNING_KEY` Secret 时它上传**未签名**清单，升级节点以
`signature_invalid` 拒绝：失败关闭是设计好的结局。清单 schema、事务的精确顺序、模式表与
诚实边界（重启命令按配置受信、legacy 布局的崩溃窗口、没有降级路径、2026-12-13 密钥仪式）都在
[`docs/UPDATE_PROTOCOL.md`](docs/UPDATE_PROTOCOL.md)；运维入口是 `scripts/popopx-suite`
（`popopx-suite update status|check|apply|update|daemon`）。

## 接口一览

386 条路由。本文件声明的 316 条由 `python3 -m app.main --print-routes` 打印，同一条命令顺手断言
"每条管理路由都被 token 盖住"；九个插件另贡献 70 条（`workflow_webhook` 12、`alert_ops` 10、
`web3_bridge` 9、`polls` 8、`ai_agent` 6、`privacy_sso` 6、`carddav_connector` 6、
`caldav_connector` 6、`slack_discord` 7），它们走 `include_router` 进来，`--print-routes` 看不见，
所以自检里有 `every_plugin_*` 与逐插件的 `plugin_<id>_answers_status_at_its_own_prefix` 补上另一半。
声明路由里，数据生命周期三条（`GET`/`PUT` 策略、`POST` 擦除）、算力五条
（`POST` 分配、`POST` 批准、`GET` 节点、`POST` 心跳、`POST` 工作区清理）与开放服务目录六条
（两条公开只读 `GET /api/catalog/services*`，四条本机管理员写路由：上架、下架、记一次调用、
汇总导出）是前几批新增；上一批加七条：目录审核视图 `GET /api/v1/admin/catalog/services`
（root-only，含草稿/驳回/暂停/墓碑）、`POST /api/catalog/services/{service_id}/lifecycle`
（上架方提交审核）与 `…/review`（root-only 裁决），以及四条 `/api/v1/admin/service-tokens*`
（服务令牌的列出/铸造/审计/吊销）。本批再添十九条：支付六条（结算会话创建/列表/详情、退款列表、
公开签名 webhook、root 双凭据退款）、电商八条（SKU 上/查、订单建/查/回执确认/履约/退款、公开
商城 webhook）与文档同步五条（接收方注册/列表/启停、推送、拉取）。运行时配置一批再加两条：
root-only 的 `GET /api/v1/admin/runtime-config` 状态视图（只列字段名、逐字段来源状态、
节点数量与脱敏指纹，绝不含值）与同一 root 令牌下的 `PUT` 写入端。PAP 批次另加五条路由：
注册、能力视图、派发、任务查询与结果回调。本批再加八条：裸心跳
`POST /api/v1/pap/heartbeat`，拉取对 `POST /api/v1/pap/lease` 与 `POST
/api/v1/pap/tasks/{task_id}/ack`，四条 root-only 的 agent 凭据路由（列出、铸造、吊销、
审计），以及签名批准铸造 `POST /api/v1/compute/approvals`。自托管店铺批次再加四十八条：
公开二十条（目录、身份、签名清单、报价、下单/查单、一次性交付、地址提交、厂商回调、MCP
端点、联邦目录三条，以及 Phase 2.5 的七条：时段余量、礼品卡领取/查询、改期、买家取消、
礼品卡支付与通知），管理二十二条（资料、商品 ×5、排期 ×2、订单 ×4 加事件/支付/履约/
退款/取消、地址揭示、核销签到、礼品卡列表、支付配置 ×2、汇总），以及六条
`/api/v1/ledger/*`。Service Suite 2.0 批次再加六十八条：身份（服务/客户端/会话/密钥与
运营者入口）、服务包注册表（提交、审核、发布、暂停、弃用、退役、健康、回滚）与公开目录、
套餐与公开订阅加支付 webhook、权益（签发、验签、委托、消费、吊销）、计量价格/用量/预留、
结算与对账、通道开启/轮换/吊销/关闭，以及适配器监管与签名服务凭证。Business 批次再加
五十二条：公开 24 条面向顾客（连接兑换、商户卡片、目录、购物车、下单/确认/取消/查单、
统一「我的服务」、预约 ×3 加时段、报价 ×2、工作流视图、售后 ×4、AI 客服/任务、文件提交，
以及 HMAC 签名的 ERP 入站），管理 28 条（开店引导、商户及其完成/更新/模板、目录读写与
同步/改品、时段、知识库、订单查看/状态迁移/外部单号、投递与 ERP 配置/冲刷、AI 任务
列出/批准/完成、售后列表、工单更新/退款、总览与两个沙盒入口）。顾客断开批次再加一条公开
路由 `POST /api/v1/business/connect/disconnect`：会话持有者一步吊销自己的同意、会话令牌与
权益，重放得到幂等的 `200` 回执，并恰好多出一条哈希链式 `business_customer_disconnected`
审计事件。健康探针批次再加两条公开路由：`GET /health/live`（只证明进程/事件循环在应答，
数据库坏了也不判失败）与 `GET /health/ready`（执行 SQLite `SELECT 1` 并核对代码期望的
`user_version`，否则回 `503`）；Compose healthcheck 只拿前者当重启判据，后者给负载均衡摘流。
web 初始化批次再加三条，全部因“必须在令牌存在之前应答”而公开：`GET /setup`（向导页；已配置
部署里它只重定向到 `/`）、`GET /api/v1/setup/status`（模式、局域网地址、隧道/代探测，
绝不含密钥）与 `POST /api/v1/setup/apply`（原子 `.env` 写入口，部署初始化完成后永久
自锁）。公开路由共 71 条：
两条目录
`GET`，二十条店铺/联邦入口（匿名 pairwise 交易、一次性交付、厂商 HMAC 与自签名清单），
两条 webhook 用厂商 HMAC 签名鉴权（不认管理令牌），
Service Suite 的 8 个公开门（三个市场读：身份卡、目录、套餐；公开订阅；支付 webhook；
以及签名校验的权益验签、凭证验签与凭证公钥）、签名校验的加密网关回调，
其余十条是五个页面（`/`、`/setup`、`/h5/{article_id}`、`/h5/video/{video_id}`、`/checkout/{order_id}`）、三个健康探针、设备签名与工作流
令牌入口。内嵌节点批次再加十条，全部走 root 令牌：连接卡片推送
`POST /api/v1/admin/business/connect-card`（为某会话铸造连接令牌并把 URI 以纯文本发进
该聊天——响应绝不回显令牌）、自动回复对 `GET`/`POST /api/v1/admin/auto-reply`（关键字表与
`gateway.auto_reply_enabled` 开关）、广播六条（`GET`/`POST /api/v1/admin/broadcast`、
带逐活动送达计数的 `GET …/{campaign_id}`，以及
`POST …/{campaign_id}/cancel|pause|resume`）与推送记录
`GET /api/v1/admin/notify/events`（最近的粉丝推送及 `sent`/`queued`/`failed`/`skipped`，
pairwise id 不进表格）。店铺支付批次再加四条管理路由：一键 BTCPay 编排
`POST /api/v1/store/admin/payment/btcpay/auto-provision`、钱包管理对 `GET`/`PUT
/api/v1/store/admin/payment/btcpay/wallet` 与发票代理 `GET
/api/v1/store/admin/payment/btcpay/invoices`。视频号批次再加五条：两条公开路由——
`GET /api/v1/business/videos/{video_id}`（已绑定且持有权益的顾客打开单条视频，返回密封
引用、相对播放地址与短时票据）与 `GET /h5/video/{video_id}`（`H5_CSP` 下的无脚本 H5
播放器壳）——以及三条管理路由：`GET`/`POST /api/v1/admin/business/videos` 与 `POST
/api/v1/admin/business/videos/{video_id}`。自托管链上收款网关批次再加五条：无脚本公开
结算页 `GET /checkout/{order_id}`、公开厂商鉴权回调
`POST /api/v1/store/payment/crypto-gateway/callback`，以及三条管理路由
`GET /api/v1/store/admin/payment/gateway/status`、`POST
/api/v1/store/admin/payment/gateway/test` 与 `POST
/api/v1/store/admin/payment/gateway/rotate`。内置收款引擎批次再加两条根令牌管理路由：
`POST /api/v1/store/admin/payment/gateway/enable`（用装机期预置凭据一键启用）与
`POST /api/v1/store/admin/payment/gateway/payout`（把已结算余额立即转入商户钱包）。另有
26 条业务顾客路由不用管理
令牌，改用 `/api/v1/business/connect/redeem` 铸出的 pairwise/session 头对（ERP 入站改用
商户 HMAC 密钥）；32 条业务管理路由照常走管理令牌。

鉴权只有一条规则：`/api/v1/*` 要管理凭据，也收 `?token=`；缺失或不对一律
`401 {"ok":false,"error":"unauthorized"}`，凭据有效但 scope 不够是 403。凭据可以是根令牌
（`POPOPX_ADMIN_TOKEN`），也可以是 `POST /api/v1/admin/tokens` 铸出的 `pxa_…` scoped 令牌，
或 `POST /api/v1/admin/service-tokens` 铸出的、只服务一个 `service_id` 的 `pxs_…` 服务令牌
（后者只覆盖目录读写、插件调用、频道发布、订单结算与计量读取，`/api/v1/admin/*` 对它
一律按 `insufficient_scope` 拒绝）；
三种凭据都接受 `x-admin-token`、`X-Popopx-Admin-Token`、`Authorization: Bearer` 与 `?token=`
这四种写法（`admin_auth.presented_credential`，`gateway/app/admin_auth.py:205`）。核心
`admin_required` 与插件中间件 `admin_gate` 都走同一个解析器
（`gateway/app/main.py:4026`、`:4253`），不再各自拼一套头名判断；`privacy_sso` 的设备侧
路由仍只认 `Authorization`（`privacy_sso_plugin.py:1522` `bearer_secret`），`alert_ops` 的
控制台路由也兼容 `X-Popopx-Admin-Token`（`alert_ops_plugin.py:1216`）。管理后台三个头
一起发（`gateway/app/static/index.html:18618`–`:18620`），一个令牌不用按路由切换。六类例外：
`/`、`/setup`、`/healthz`、`/health/live`、`/health/ready`、`/h5/{article_id}` 公开；
`POST /api/v1/verifyH5Auth` 靠手机侧的 HMAC 签名证明调用者；`POST /api/v1/workflows/trigger`
只认 `X-PPX-Workflow-Token`（带过期、可撤销、按 scope 拒绝），管理令牌对它是无意义的；插件路径以 `/webhook`、`/verify`、
`/callback` 结尾的不问 token（它们各自有 per-source token 或背靠背调用方）；
`GET /api/v1/plugins/sso/sessions/{id}` 也免 token——扫码页要能在拿到登录态之前轮询它；
两条 `/api/v1/connectors/**/webhook` 的调用方是支付商或商城，只持有各自的 webhook 签名密钥，
验签失败按 `signature_missing`/`signature_invalid` 拒绝。

出错一律 `{"ok": false, "error": "<code>", "detail": "…"}`，HTTP 码按运营动作分：

| 情况 | 码 | 例子 |
| --- | --- | --- |
| 参数不对、对象不存在 | 400 / 404 | `unknown_contact`、`contact_ids_required` / `card_not_found` |
| token 缺失或不对 | 401 | `unauthorized` |
| 状态不对，重试也没用 | 409 | `voucher_used`、`account_draft`、`no_session` |
| 余额不足或账户已熔断 | 402 | `insufficient_credits`、`account_suspended` |
| 节点还活着、但拒了这条命令 | 502 | `node_refused`，另带 `node_error`＝节点自己给的原因名 |
| 节点链路本身断了 | 503 | `node_unreachable` |

最后两行是给运维的分别是：`node_refused` 说明链路是通的、这条命令被拒（拼错、`userExists`、
broker 超时……`node_error` 里就是原因），只有 `node_unreachable` 才该去查进程和网络。
`POST /api/v1/node/accept` 是唯一的例外——它同时被入站处理器当内部函数调用，所以失败仍回 200，
靠 body 里的 `error` 区分。

## 配置

全部配置项在根目录的 [`.env.example`](.env.example)（110 个键，每个都有注释；用
`grep -cE '^[A-Z0-9_]+=' .env.example` 能数出同一个数），
`cp .env.example .env` 之后改它。查找顺序是 `--env <path>` → `$POPOPX_ENV_FILE` →
仓库根目录的 `.env`；进程环境覆盖文件里的同名键（编排器说的算）。PAP 批次新增两个键：
`POPOPX_PAP_ALLOW_PRIVATE_ENDPOINTS`（默认 `0`；置 `1` 也只放行私有/回环，元数据 link-local
仍然拒绝）与 `POPOPX_COMPUTE_APPROVAL_KEY`（留空则从管理令牌派生批准 HMAC 钥，铸出的批准
跨重启和多 worker 依然可验；只有想和管理令牌解耦时才显式设置）。店铺批次再加五个：
`POPOPX_COMMERCIAL_BILLING`（默认 `0`，即激活码兼容模式）、`POPOPX_STORE_QUOTE_TTL_SECONDS`、
`POPOPX_STORE_APPROVAL_KEY`（留空从管理令牌派生），以及 Phase 2.5 的
`POPOPX_STORE_BOOKING_HOLD_SECONDS`（默认 600，范围 30–86400）与
`POPOPX_STORE_GIFT_CARD_TTL_DAYS`（默认 365，范围 1–3650）。Service Suite 2.0 批次再加五个：
`POPOPX_SUITE_CHANNEL_SECRET` 与 `POPOPX_SUITE_CREDENTIAL_SECRET`（都可留空——空则从管理
令牌派生通道主钥/签名种子，重启后密钥与签名依旧稳定；要解耦才显式设置）、
`POPOPX_SUITE_PAYMENT_WEBHOOK_SECRET`（留空则支付 webhook 以 503 `webhook_unconfigured`
拒绝，这是安全默认）、`POPOPX_SUITE_PLATFORM_FEE_BPS`（默认 500，即 5%）与
`POPOPX_SUITE_SUBSCRIPTION_GRACE_HOURS`（默认 72，范围 1–720）。签名更新批次再加九个：
`POPOPX_UPDATE_MANIFEST_URL`（留空即整条通道关闭，不会静默发起网络调用）、
`POPOPX_UPDATE_PUBLIC_KEY`（自托管镜像的验签公钥；留空只信内置官方公钥）、
`POPOPX_AUTO_UPDATE_MODE`（默认 `manual`；`security_only` 只装标记 `security_patch` 的清单；
`auto` 装任何更新版本）、`POPOPX_UPDATE_CHECK_INTERVAL_SECONDS`（默认 21600，下限 300）、
`POPOPX_UPDATE_INSTALL_ROOT`（留空自动识别布局）、`POPOPX_UPDATE_RESTART_COMMAND`
（argv 形式、不经 shell；留空自动从 systemd unit 或 launchd 任务里探测）、
`POPOPX_UPDATE_HEALTH_URL`（留空用 `http://127.0.0.1:<端口>/healthz`）、
`POPOPX_UPDATE_HEALTH_TIMEOUT_SECONDS`（默认 30）与 `POPOPX_UPDATE_AUDIT_LOG`
（留空把哈希链 JSONL 放在数据库旁边）。Business 批次再加三个键：`POPOPX_ZERO_CONFIG`
（默认 `auto`，未配置的启动进入浏览器初始化向导；`on` 强制旧的静默自举，
`POPOPX_ENV=production` 下会被拒绝；`off` 两者都关、保持加载器的响亮拒启）、
`POPOPX_DATA_DIR`（默认 `~/.popopx`；零配置生成的令牌、保险库钥、签名种子与数据库都在这，
目录 `0700`、文件 `0600`）与 `POPOPX_BUSINESS_SIGNING_KEY`（留空从管理令牌派生 Ed25519
种子，卡片跨重启仍可验）。接网关批次再加一个：`POPOPX_BUSINESS_GATEWAY_URL`（留空跟随
`POPOPX_PUBLIC_BASE_URL`；`off`/`none` 关闭 `&gateway=` 参数；填 http(s) URL 则以它为准并
去掉末尾斜杠，`complete` 请求还可以按次覆写 `{"gateway": "…"}` 或用 `""` 临时关掉）。
web 初始化批次再加五个：`POPOPX_CLOUDFLARED_TOKEN` 与 `POPOPX_CLOUDFLARED_MODE`（向导记录的
命名隧道凭据，供你自己的 cloudflared 服务使用——网关自己绝不外拨）、
`POPOPX_BTCPAY_STORE_URL`、`POPOPX_BTCPAY_STORE_ID` 与 `POPOPX_BTCPAY_API_KEY`（第三步记录的
可选门店连接；三键要么齐全要么全空，全空时店铺支付面维持原来的数据库配置方式）。
店铺支付批次再加两个：`POPOPX_BTCPAY_PUBLIC_URL`（默认 `https://bpay.popopx.im`，自动
开通流水线与钱包管理调用的公共 BTCPay 实例）与 `POPOPX_BTCPAY_PROVISION_ADMIN_KEY`
（默认空——未配置时一键开通回 503 `btcpay_provision_not_configured` 与提示「当前节点未配置
公共 BTCPay 自动开通密钥，请使用手动填写或个人直连地址模式」，手动模式与 `direct_address`
照常工作；永不回显）。内置收款引擎批次再加七个：`POPOPX_CRYPTO_ENGINE_PORT`（默认 5005，
仅回环）、`POPOPX_CRYPTO_GATEWAY_URL`（默认 `http://127.0.0.1:5005`）、
`POPOPX_CRYPTO_GATEWAY_API_KEY`、`POPOPX_CRYPTO_GATEWAY_WEBHOOK_SECRET` 与
`POPOPX_CRYPTO_GATEWAY_PAYOUT_SECRET`（安装脚本铸入 `0600` env 文件的高熵密钥，永不显示）、
`POPOPX_CRYPTO_GATEWAY_ADMIN_USER`（默认 `admin`）与
`POPOPX_CRYPTO_GATEWAY_ENABLED_ASSETS`（默认 `USDT-TRC20,USDT-POLYGON,BTC,LTC`）。网关启动时
把它们封存进 `store_payment_config`；缺失时控制台提供一键启用按钮。

两条生产路径都把这份文件放到工作副本之外，并且**只让它的所有者读得到**：Ubuntu 的 native 模式在
`/etc/popopx-service-suite/env`（unit 里那一行 `EnvironmentFile=`，`install_ubuntu22.sh:747`），
macOS 在 `/usr/local/etc/popopx-service-suite/env`——launchd 没有 `EnvironmentFile=` 这个键，
所以 plist 的 `EnvironmentVariables` 里只导出一个 `POPOPX_ENV_FILE` 指过去（`config.py:826` 认它），
端口和地址绝不进 plist，因为进程环境压过文件里的值（`config.py:833-836`），进了就是第二份会悄悄赢的真相源。
两边都是 0600、属主为服务账号，这不是文档口径而是代码里的判定：`_warn_if_world_readable()`
（`gateway/app/config.py:129-148`）把 owner 之外**任何**一位都算一件事，`0640` 组可读和 `0644`
世界可读收到同一句警告，因为能读这个文件的组就能读里面的 bearer token——`config.py:1609` 的
`a_group_readable_env_file_warns_too` 就是钉住这一条的断言。

`load_config()` 拒绝启动的条件都会打成一句人话而不是 traceback：`POPOPX_ADMIN_TOKEN` 缺失、
短于 24 字符或还是示例值（`openssl rand -hex 32`）；`POPOPX_PUBLIC_BASE_URL` 缺失——客户端
`PopopxH5Launcher` 签的就是这个 URL，留空等于签一个手机验不过的签名；
`POPOPX_OFFICIAL_ED25519_PUBLIC_KEY` 解不出 32 字节（base64 44 字符或 hex 64 字符）；
以及任何 `KEY=value` 写坏的行、越界的数值、非布尔的开关。未识别的 `POPOPX_*` 键被忽略、不报错。

## 自检

每个模块都自带 `self_test()`，共 83 组，用下面这条命令一次性跑完：

```bash
# 两个代码块都从仓库根目录起跑
cd gateway && python3 -m app.main --self-test
```

启动路径上不跑这套件——`create_app()` 只跑路由门禁 `assert_routes_are_gated()`（一个没被
token 盖住的_admin 路由就不该开始监听），完整套件是开发/发布前的入口，三条命令分别由
`start_macos.sh`、`install_macos.sh` 与 `install_ubuntu22.sh` 在最后一步打印出来供复制。

权威计数是这条命令自己打出来的最后一行。本机 2026-12-15 用一个无 wheel 的 3.11.18 venv
（`python -m venv --without-pip`，`cryptography` 和 `fastapi` 都没装）实测是 **4568 条 / 80 组**：
`app.crypto_service.crypto_self_test`（缺 `cryptography`）、
`app.opaque_invite_codec.opaque_invite_self_test`（同样缺 `cryptography`）和 `app.main.http_self_test`（缺 `fastapi`）
三组被运行器点名 `SKIPPED`，并打印 "those paths are NOT verified here"——这三组在本机一条都没跑过，不是"跑过了没记上"。
换一个装了 `gateway/requirements.txt` 的 venv 再跑，实测 **4850 条 / 83 组**，多出来的
正是那三组、vault 的真实密码学分支、runtime_config 的 32 条 AES-GCM 检查、官方频道组里依赖
`cryptography` 的 18 条、
`marketplace.manifest`/`marketplace.store` 里需要真签名算法的 4+2 条、PAP 组里
8 条真签名检查，以及 commerce Ed25519 组的 3 条 wheel-only 检查：运行器逐组打印 `crypto_self_test 11 checks`、`http_self_test 123 checks` 与
`opaque_invite_codec.opaque_invite_self_test 50 checks`，而 `app.vault` 在有 `cryptography` 时是 44 条、
没有时只有 13 条（31 条真实封装/解封/轮换检查被换成具名的 `VaultUnavailable` 断言），
`app.runtime_config` 是 37 对 5（32 条真实加解密/AAD 检查需要 wheel），
`presets.official_channel` 是 45 对 27（18 条加解密/篡改/轮换检查只在有 wheel 时跑），
`marketplace.manifest` 是 34 对 30、`marketplace.store` 是 52 对 50，`app.pap` 是 66 对 58
（公布向量、验签/篡改/异钥与 e2e 派发/回调/重放检查在无 wheel 时折成一条具名的
`pap_crypto_unavailable` 503 断言），`commerce.ed25519` 是 15 对 12（需要 wheel 的 DER
签名交叉校验；纯 Python 的 RFC 8032 路径两档都跑），
所以 4357 + 11 + 50 + 123 + 31 + 32 + 18 + 4 + 2 + 8 + 3 = 4639；本批次重测后同一算式为
4568 + 11 + 50 + 123 + 31 + 32 + 18 + 4 + 2 + 8 + 3 = 4850。Phase 2.5 批次给两档
再加同样的 48 条（配置字段对齐 2 条、`presets.booking_concierge` 1 条——篡改断言改为翻
签名首字符并先证明确实变了——、`commerce.booking` 27 条、`commerce.giftcards` 18 条）。
Service Suite 2.0 批次给两档加同样的 319 条：八个 `suite.*` 组——identity 40、registry 55、
subscriptions 34、entitlements 41、metering 55、channel 32、adapters 32、credentials 28
（317 条）——再加 2 条配置检查；都不需要 wheel。签名更新批次给两档加同样的 75 条：
`updater.manifest` 37、`updater.audit` 9 与 `updater.manager` 20（66 条），再加 9 条配置
检查——间隔下限成对 2 条、模式默认值与未知模式拒绝、URL-safe base64 公钥可载入而拼错公钥
被拒、通道默认关闭（5 条），以及两个新增数值默认项的模板一致性；都不需要 wheel。
Business 批次给两档加同样的 260 条：`app.bootstrap` 21 条与十个 `business.*` 组——
signing 11、cards 25、consents 19、merchants 31、commerce 31、workflows 24、
ai_services 19、service_management 19、erp_bridge 28、engine 28（235 条）——再加 4 条
配置检查；都不需要 wheel。
顾客断开批次给两档加同样的 19 条：`business.consents` 19→34（同意行上的吊销原因持久化、
同意与断开事件的哈希链及伪造链节对照、幂等重放回执）与 `business.merchants` 31→35
（`resolve_session` 为幂等重放接受已吊销的令牌行、伪造令牌回 401、他人成对回 403）；
都不需要 wheel。
接网关批次给两档加同样的 15 条：`app.config` 250→255、`business.merchants` 35→40（默认/
覆写/关闭三种后缀、未配置基址与非 http 拒绝）、`business.engine` 28→31，协议层 317→319
（`request_origin` 保留 scheme/host/port 并拒绝非 http 输入）；都不需要 wheel。
web 初始化批次给两档加同样的 47 条，组成全新一组 `app.setup_mode` 47：`POPOPX_ZERO_CONFIG`
决策矩阵、`0600` 状态文件（一次性令牌、重启复用、恒时比较、世界可读拒启、永久完成锁）、
三种接入方式的覆写矩阵（https 源修剪与拒绝、隧道 XOR 规则、局域网探测）、原子 `.env`
组合器（模板顺序与注释保留、令牌只渲染一次、非 POPOPX 杂项不带入、重写先备份）以及用真实
loader 拒掉不可启动组合文件的探针；都不需要 wheel。零 IP 隐私批次给两档加同样的 18 条：
全新 stdlib 组 `app.privacy_mode`（10 条——http 与 websocket scope 一律改写为
`0.0.0.0:0`、十个来源 IP 头拼写外加一个大小写变体全部剥离、协议头保留、剥除前的
loopback 事实、lifespan 不动、关闭时完全透明），外加 `app.config` 255→260（默认开启、
显式 on/off、非法值拒绝、banner 姿态）与 `app.setup_mode` 47→50（向导的默认开启、
显式退出与非布尔拒绝）；都不需要 wheel。内嵌节点批次给两档加同样的 46 条：三个全新
stdlib 组——`app.notify_hub` 17（六种订单状态各有中文句子、未知事件不编话、金额由最小单位
渲染、预约开始按 UTC 打印；未绑定对只记 `skipped` 不发送、铸造的联系人令牌在兑换时变成
唯一绑定而未经铸造的令牌建不出绑定、已绑定的任务按「文本 + 规范卡片」两帧编码）——
`app.broadcast` 15（空标题、超出 1–600 的速率与超长正文被拒；活动面向全部未拉黑联系人并
按受众标签过滤；冻结时钟下持久化锚点按公式放行额度；pause/resume/cancel 只走合法状态、
送达计数能对上）与 `app.auto_reply` 12（无规则时不匹配、首启只播种四条业务菜单规则、
精确优先于包含、替换校验拒绝畸形表）——外加 `app.setup_mode` 50→52（本机节点探针：
有活监听读 true、端口关闭读 false）；都不需要 wheel。店铺支付批次给两档加同样的 27 条：
`commerce.storefront` 24→30（direct_address 配置校验与回显、拒绝用例及 BTCPay 绑定/保存
助手）、`commerce.trading` 35→41（报价/订单携带直连说明、买家通知与聊天推送、快捷确认
入账）与全新 `commerce.btcpay` 15（xpub 校验、发请求前拒绝私钥、掩码、五步开通流水线、
钱包预览/更换与脱敏发票）；都不需要 wheel。视频号批次给两档加同样的 47 条：
协议层 319→323（4 条 H5 播放器壳检查）、`app.broadcast` 15→22（入队时双帧卡片校验、
逐投递卡片状态与通知结果）、`business.cards` 25→28（第八种 `video_content` 类型）、
`business.engine` 31→33（视频 feed 合并）与全新 `business.video_channel` 31（校验、
密封媒体引用、付费门控、播放票据与 H5 播放上下文）；都不需要 wheel。环回代理批次给两档在
`app.agent_bridge` 再加同样的 3 条（现 151 条）：已安装的 `websockets` 声明 `proxy` 参数时，
指向环回地址的节点 WebSocket 显式传 `proxy=None`（15+ 默认开启环境/系统代理探测，macOS
系统代理若不豁免 `127.0.0.1` 会把节点握手劫持成代理的非法 HTTP 应答），远端节点 URL 保持默认，
12–14 没有该参数时仍构造旧选项；都不需要 wheel。自托管链上收款网关批次给两档各加同样的 22 条，落在全新 stdlib 组
`commerce.shkeeper_adapter`：资产目录映射、Synced/Syncing/Offline 到
「节点就绪 / 区块同步中 / 节点离线」的中性状态转换、逐资产支付 URI 方案、
不回显上游错误体的脱敏探活/报价/开票形状；不需要 wheel。内置收款引擎批次给两档加一条
动态配置检查（`app.config` 260→261），钉住 `POPOPX_CRYPTO_ENGINE_PORT=5005` 的文档化数值
默认值。协议层在两种解释器下都是同样的 323 条；缺少 `cryptography` 时新增的 invite 断言改为验证
`invite_crypto_unavailable` 这一具名降级答复，而不是悄悄跳过。上面每一档都在 2026-12-15 重测过：
仓库 `.venv` 的 3.9.6（fastapi 0.128.8）装了 wheel 时是 **4850 条 / 83 组、exit 0**；
无 wheel 的 venv（3.9.6 与 3.11.18 都测过）是 **4568 条 / 80 组**。CI 每次推送都会
同时重测 3.9 与 3.11。更新器那三组是 `updater.manifest`（37）、`updater.audit`（9）与
`updater.manager`（20）：先验签后解析（未签名字节不进 JSON 解析器）、product/format/version/
schema 四道门槛、按签名 size+SHA-256 的流式下载、哈希链审计（创世、篡改检测、链断拒绝追加）、
SQLite 热备份（`integrity_check`、0600、`O_EXCL`）、两种布局切换、argv 式重启命令解析、
`/healthz` 版本门、回滚顺序与 `rollback_failed` 上报、单机锁，在两档解释器上都是可执行断言。
自托管店铺那九组是 `commerce.ed25519`（15/12）、`commerce.storefront`（30）、
`commerce.btcpay`（15）、`commerce.trading`（41）、`commerce.booking`（27）、
`commerce.giftcards`（18）、`commerce.directory`（6）、`commerce.mcp`（12）与 `commerce.shkeeper_adapter`（22）；清单签名与
验签、原子库存预留、报价→批准→订单状态机、直连收款说明与快捷确认、BTCPay xpub 校验/
私钥拒绝与五步开通流水线、单事务内的时段容量、礼品卡领取/核销/恢复
生命周期、一次性交付/地址封印与 JSON-RPC 工具面
在两档解释器上都是可执行断言。连接器那五组是 `app.connectors`（34）、`workflow_webhook_plugin`
（57）、`carddav_connector`（43）、`caldav_connector`（48）与 `slack_discord_plugin`（27）；它们把
HMAC/SSRF、令牌过期与撤销、vCard 敏感字段剥离、CalDAV 标题零泄漏、逐工作区签名与失败退款
都放进了可执行断言。作用域令牌那组是 `app.admin_auth`（53，新增 2 条证明
`core:data-lifecycle:ro|rw` 这种带连字符的资源名可以通过解析、且 `ro` 只覆盖 GET），agent
凭据层是 `security.agent_identity`（27 条，无需 wheel——只存哈希、逐路由 scope、撤销、
审计不含令牌），静态加密是 `app.vault`（44）。
数据生命周期五组是 `app.data_lifecycle.policy`（26）、`retention`（13）、`audit`（14）、
`policy_engine`（20）与 `cleanup`（14）；算力授权三组是 `app.compute.registry`（29）、
`app.compute.authorizer`（31）与 `app.compute.approvals`（26）。八组合计 173 条，直接覆盖「内存直通不落库」「按策略擦除」
「审计无正文」与「节点权限默认拒绝」四个场景；HTTP 组新增的 15 条把七个新路由从 401/403
一路打到真实返回体，包括带连字符作用域令牌的读/写分离；目录路由这次再补 11 条：匿名可浏览、
无令牌写 401、注册→筛选→详情、配额 2 次后第 3 次被拒、身份字段具名拒绝
（`identity_field_refused`）、汇总按状态码计数且不含任何可指认调用者的字段、下架后离开公开浏览。
后一次不是重复劳动：`requirements.txt` 钉的是区间，新 venv 因此拿到 fastapi 0.165.0 + starlette 1.10.0，
而 starlette 1.x 的 `include_router` 不再把插件路由摊平进 `app.routes`（改成挂一个嵌套的
`_IncludedRouter`），HTTP 组按 `isinstance(r, APIRoute)` 读一遍就少了 30 条插件路由、报出
39 个 verb+path「声明了却没装上」。实际 `GET /api/v1/plugins/ai/status` 仍然返回 200，
OpenAPI 里也在——是量具瞎了，不是网关坏了。所以那条检查现在递归下钻嵌套路由再比，
两个 fastapi 版本给同一个答案；把它证伪的控制实验也还在：把 `include_router` 换成空操作，
两个版本都立刻报 `every_declared_route_is_actually_mounted`。

节点桥那组（`app.agent_bridge`，现 151 条）在同一版加了 3 条，起因是实机安装撞到的类别盲区：5225 上
如果有东西应答但不是 HTTP，`websockets` 抛 `InvalidMessage`——`WebSocketException` 的子类、**不是**
`OSError`——穿过 `AgentBridge.start()` 的 except 把网关整个带下去。此前那组的 fake 一律抛
`ConnectionRefusedError`（那正是 `OSError`），所以这个洞在满绿的自检里活了下来。现在这 3 条开一个真
监听口、回非 HTTP 字节，让库自己决定异常类；最后一条直接断言 `start()` 兜底的类清单和装没装
`websockets` 一致——缺 wheel 那档断言的是三元回退表，不是"跳过"，所以它不会在测不到的配置里悄悄为真。

随后环回代理批次在同一组又加 3 条：`websockets` 15 默认启用代理探测（环境变量与 macOS
系统代理配置），不豁免 `127.0.0.1` 的系统代理会把环回节点握手变成代理返回的非法 HTTP
应答。检查钉住：仅环回节点 URL 传 `proxy=None`，远端 URL 保持默认，安装的库没有 `proxy`
参数时保留旧选项形状。

断言分布在：协议层、数据库、配置、作用域令牌、服务作用域 ACL、静态加密、计费、密码学、节点桥、
数据生命周期、算力授权、九个插件、服务目录、高风险动作确认、三个商业连接器、跨实现密码学、
三个官方预设、以及 HTTP 组 `app.main.http_self_test`
——最后一组真的向 ASGI 应用发请求，所以它能证明一个路由是被装上了还是只是写在源码里。
上一批两组是 `security.scoped_acl`（51，两种解释器相同）与 `presets.action_approval`（44，两种
解释器相同）：前者钉住封闭的六个 scope、`pxs_` 令牌只存 SHA-256 与 16 字符前缀、跨服务与
跨插件拒绝矩阵、审计表恰好的 8 列（没有任何列能装下调用者或正文）；后者钉住
`popopx.agent.task.v1` 的规范 JSON 与 `::POPOPX_AGENT::v1::` 前置、回执必须逐字节验签、
一次性消费、回执与 task 的绑定校验（拿另一张订单的回执来确认本单会在弹栈前按
`receipt_mismatch` 拒绝）、过期/重启即失败关闭，以及待确认内容只存内存的逐字节数据库扫描
（带必中对照）。
官方预设三组是 `presets.utility_service`（46，两种解释器相同）、`presets.official_channel`
（有 `cryptography` 45、无则 27）与 `presets.booking_concierge`（62，两种解释器相同）：
第一组钉住 3 个一级菜单（子项 3/2/3、共 8 个叶子项）、URL 追踪参数剥离、三种卡片样式和
逐字节数据库扫描（扫描带一个必须命中的持久化对照），第二组钉住三条欢迎广播解密、篡改拒绝、
轮换信封与"订阅不写任何表"，第三组钉住 `availability_query → booking_confirm →
booking_receipt` 全链路、可签名的槽位与回执令牌（篡改/过期/错类型逐项拒绝）以及
预约令牌不落库的整库字节扫描。

目录底座三组是 `marketplace.manifest`（有 `cryptography` 34、无则 30）、`marketplace.store`
（52 对 50）与 `marketplace.metering`（38，两种解释器相同）：第一组钉住 v1 封闭词表、规范
SHA-256 与可选 Ed25519 验签，第二组钉住注册/替换/软删除的幂等语义、五态审核机的转移表与
驳回原因必填（含 v2→v3 就地升级的 11 条断言：`active` 读成 `published`、用量计数与 manifest
哈希原样保留、退役状态被 CHECK 拒绝），第三组钉住"计量账本只有
五列"——19 个身份形状的字段名在写入前按名拒绝（自检逐一点名其中 5 个），
`PRAGMA table_info` 的列清单与逐字节扫描共同证明
调用者身份、队列地址和请求正文都没有落库（扫描带一个必须命中的可见对照）。

本批三组是 `connectors.payment_adapter`（35）、`connectors.commerce_adapter`（31）与
`connectors.docs_adapter`（32），两种解释器下相同：第一组钉住两种签名头、
5 分钟重放窗、`event_id` 主键幂等与按会话发放的 CP 幂等、金额/币种不符拒绝、退款回收按余额
封顶，以及「数据库里没有卡号列」的整库字节扫描（带必中对照）；第二组钉住 `pending_payment`
订单只能被绑定本单的 `pxaa1.` 回执确认、单向状态机拒绝乱序、Shopify/WooCommerce 两种
base64 签名与投递 id 去重，以及订单正文里的姓名/地址/电话不进入解析路径也不落库；第三组
钉住 PII 键名整键丢弃与形状擦除（邮箱/电话/卡号/证件号）、精确域名白名单在配置加载与每次
请求两处生效、出站签名逐字节可验、拉取菜单的形状上限与条目 URL 复检，以及同步日志只有计数
没有正文。

`--self-test` 仍是唯一的真值门。`gateway/tests/` 的适配器参数化
`SELF_TEST_MODULES` 并调用同一个 `self_test()`，对 `crypto_self_test`、
`opaque_invite_self_test`、`http_self_test` 用 `importorskip` 保持与运行器相同的
SKIPPED 语义，再调一次 `assert_routes_are_gated()`；它没有复制任何一条断言。
另外十二个专用文件不经过 `self_test()`，从 API 语义层重证那四个场景：
`test_data_lifecycle.py`（9 条）把每个 `*.db*` 文件按字节扫一遍、并用一条会落库的
ephemeral 状态做对照证明扫描非空转，还证明失败投递仍擦除并记 `reject`、擦除幂等且审计列固定；
`test_compute.py`（13 条）逐一拒绝未注册/未心跳/未声明能力/未批准/超并发，断言一次成功分配
只写一行，且拒绝不把请求正文复制进 `compute_audit`；
`test_presets.py`（13 条）从 API 层重证两个预设：菜单点与文本命令的追踪参数清理、三种卡片
（`standard`/`receipt`/`security`）、带对照哨兵的整库字节扫描、回调行在落库前已被抹掉、
三条广播在真实密钥下的解密与篡改/AAD 拒绝，以及订阅前后数据库哈希不变——外层 fake 的
`__getattr__` 只放行投递与频道材料两个入口，多碰一个方法就红。
`test_marketplace.py`（7 条）重证目录与匿名计量：注册→筛选→详情→软删除往返、同样的
manifest 重复注册不新增行、配额 2 次后第 3 次被拒而强制记录仍可写、`by_status` 精确计数、
四个身份形状字段（`contact_id`/`queue_address`/`pairwise_uid`/`prompt`）逐一被具名拒绝
外加未知字段，最后用 `PRAGMA` 列清单（恰好五列）与带可见
对照的整库字节扫描证明调用者哨兵串不在任何 `*.db*` 文件里；
`test_booking.py`（6 条）从 API 层走完预约闭环：菜单→槽位卡片→按钮→签名回执卡→凭证卡，
令牌篡改/过期/错类型分别返回具名错误码，零留存点击不写卡片与发件箱，Webhook 适配器发给
假商户的请求带 HMAC 签名且请求体不含联系人、队列或 UID，未签名的商户答复被拒。
上一批新增三个专用文件：`test_scoped_acl.py`（7 条）用真实 HTTP 证明只读令牌写 403 且不落行、
A 服务令牌碰 B 服务一律 `foreign_service`/`operator_only`、吊销后的下一个请求即 401、
插件白名单精确到 id（未挂载前缀是 `unknown_plugin`）、过期令牌被拒，以及审计表恰好 8 列
加带可见对照的整库字节扫描（请求体里的哨兵串不在任何文件里）；`test_catalog_lifecycle.py`
（6 条）证明旧行为不变（无状态上架仍直接 published）、draft→pending_review→approved→published
是唯一的公开路径、驳回必须带原因且可重提、暂停后公开浏览与详情都不再返回、乱序转移是
`transition_invalid`、待审期间替换 manifest 是 `status_locked`、公开浏览只列 published；
`test_action_approval.py`（8 条）证明空/伪造/篡改/串卡回执执行次数始终为零、真回执恰好放行
一次且重放是 `receipt_not_pending`、拒绝/取消/过期都不执行、重启后旧回执失败关闭，
以及只有 HMAC 密钥一行落库、待确认正文只存内存（同样带必中对照的逐字节扫描）。
本批新增三个专用文件：`test_payment_adapter.py`（6 条）走真实 HTTP 验两种签名头、伪造/过期/
缺失签名的三种具名拒绝、重放与按会话幂等只入账一次、root+HMAC 双凭据退款与按余额回补；
`test_commerce_adapter.py`（4 条）走完下单→回执确认→支付对账→履约→退款，并证明伪造回执与
重放 webhook 都不改状态；`test_docs_adapter.py`（6 条）证明 PII 在出站前被剥离且不落库、
白名单外的 URL 在推送时被再次拒绝、拉取菜单超形状被拒，以及同步日志不含正文/URL。
签名更新批次再加一个：`test_updater_e2e.py`（7 条）跑真实本地 HTTP 发布服务器、真实重启
子进程与真实健康端点——安全路径上没有 mock：签名升级落下新树、换掉符号链接并留下
`integrity_check` 干净的 0600 备份；篡改归档被 SHA-256 拒绝，不切换也不备份；伪造签名在
归档 URL 被请求之前就被拒；`/healthz` 不过时把目录树和数据库一起回滚（`.bak` 保留），
尽管新版本的「迁移」已经写过库；checkout 布局（安装根即活树）原地切换；模式表（`manual`
拒绝自动运行、`security_only` 拒绝非补丁、手动触发永远放行、补丁自动安装）与控制台端点
（匿名 401、通道关闭 503、未确认 apply 400、派发 apply 202）都在 API 层逐一走通。
web 初始化批次再加一个：`test_setup_wizard.py`（13 条）用 Starlette 的 `TestClient` 以
非 loopback 对端（保证一次性码闸总被走过）驱动真实的薄壳 setup 应用：冷启动进入
Setup Mode、错误的初始化码被拒且不写任何东西、apply 落出真实 `load_config` 能启动的原子
`0600` `.env`、第二次 apply 永久锁定且文件逐字节不变、public_domain 模式组合出生产 env，
以及已配置部署的 `/setup` / `/api/v1/setup/*` 遗留端点作答但不放宽正常门禁。
视频号批次再加一个：`test_video_mall_e2e.py`（7 条）覆盖零 IP 中间件把具体客户端脱敏为
`0.0.0.0:0` 并剥离来源 IP 头、creator/ecommerce 开店签发带 `&gateway=` 的连接 URI、
视频创建/上架/目录与 `/mine` 返回密封引用及锁定/解锁卡片、H5 播放器强制 CSP 与票据
篡改/越权/过期拒绝及权益解锁、电商实物+数字混合订单分流结算并推送已验签履约卡片、
管理端广播构建签名视频/商品卡片与校验拒绝、真实回环 WebSocket 伪节点收到文本+卡片双帧
与幂等 `notify_events` 行，以及 v15 数据库无损迁移到 v16。自托管链上收款网关批次再加一个 `test_shkeeper_gateway.py`（8 条）：
内网安全 URL 校验、Vault 封存/掩码与轮换、v16→v17 与 v17→v18 迁移、经注入传输的多币种
报价/下单 `payment_channels` 与无脚本 CSP 结算页、Webhook 拒绝矩阵（缺失/错误
API Key、缺失/过期时间戳、错误签名、篡改原始字节、币种/法币/金额不符、未支付、
未知发票）、幂等结算与脱敏审计行、逐币种钱包校验与自动转入、装机期凭据预置与一键启用、
管理端状态/测试/轮换/出款鉴权边界，以及构建后控制台与 API 响应零上游品牌泄露扫描。
内置收款引擎批次再加一个 `test_payment_engine.py`（2 条）：stdlib 引擎经真实回环 HTTP
（报价、开票、HMAC 签名结算回调、出款与余额不足拒绝），以及 `scripts/payment_engine_local.sh`
以 `0600` 凭据预置/启动/停止引擎且输出永不泄露密钥；`test_setup_wizard.py` 增至 14 条，
覆盖安装脚本导出的 `POPOPX_CRYPTO_*` 值原样写入 `.env`。

```bash
# 同样从仓库根目录（跑过上一块就先 cd ..）
python3.11 -m venv .venv                      # 3.11 是这套件的目标解释器，见 requirements.txt 头几行
.venv/bin/pip install -r gateway/requirements-dev.txt
cd gateway && ../.venv/bin/python -m app.main --self-test   # 83 组全绿、无 SKIPPED（本机实测 4850 条）
../.venv/bin/python -m pytest                                # 420 passed，分布在 33 个文件：生命周期 9、算力 23、预设 13、目录 7、预约 6、ACL 7、审核 6、审批 8、支付 6、电商 4、文档 6、安全加固 38、出站 IDNA 6、节点池 14、运行时配置 11、PAP 32、PAP 拉取 6、PAP SSRF 6、agent 身份 12、自检闸 83、联邦店铺 E2E 15、预约+礼品卡 7、Service Suite E2E 9、签名更新 E2E 7、业务 E2E 7、健康探针 7、初始化向导 14、隐私零 IP 15、节点托管 6、店铺支付 13、视频号商城 7、自托管链上收款网关 8、内置收款引擎 2
```

### 远端 CI（GitHub Actions）

`.github/workflows/ci.yml` 把上面这套门禁搬到云端，触发条件是 push / PR 到 `main` 以及手动
`workflow_dispatch`；同一 ref 的新推送会取消旧运行。五个 job：

- `self-test` 矩阵 Python 3.9 与 3.11：装 `gateway/requirements-dev.txt`，然后要求自检输出
  `4850 checks passed across 83 groups` 且没有任何 `group(s) skipped`，pytest 要求 `420 passed`。
- `wheel-less`：3.11 下用 `python -m venv --without-pip` 建一个空 venv，先断言
  `fastapi` / `cryptography` 都导入失败，再要求自检 `4568 checks passed across 80 groups`
  且恰好 3 个具名 SKIPPED（`crypto_self_test`、`opaque_invite_self_test`、`http_self_test`）。
- `compile-gate` 矩阵 3.9 与 3.11：`python -m compileall -q gateway` 覆盖全树每个 `.py`
  文件（少于 50 个文件直接判可疑并拒绝通过）。
- `dependency-audit` 矩阵 3.9 与 3.11：把 `gateway/requirements.txt` 装进干净 venv，跑
  `pip-audit` 并按 `scripts/ci/advisory-baseline-<python>.json` 分类；只有相对既有接受基线
  **新增**的 advisory 才会让它变红。
- **`CI Gate`**：固定名称的聚合 job，`needs: [self-test, wheel-less, compile-gate,
  dependency-audit]` 且 `if: always()`，
  解析 `toJSON(needs)` 要求每个必选 job 的结果恰好是 `success`，再下载每条腿上传的结果
  artifact 复核计数——矩阵腿被跳过、artifact 缺失或计数漂移都会让它变红，而不是被跳过误绿。

所有 job 固定 `runs-on: ubuntu-24.04`，不用 `ubuntu-latest`：2026-11-28 实测 `ubuntu-latest`
解析到 Ubuntu 26.04，而 `actions/python-versions` 没有 26.04 的 CPython 3.9 x64 预编译包，
3.9 腿会在 setup-python 阶段直接失败（第一次运行 `46149466859` 就是这样；3.11 与 wheel-less
通过，`CI Gate` 正确变红）。`ubuntu-24.04` 的 manifest 同时提供 3.9.25 与 3.11.18，修复后的
运行 `46149623216` 四个 job 全绿。

这三个计数是**门禁**，不是描述：套件新增或删除断言时，必须在同一个提交里更新 ci.yml 的
期望字符串；不要为了把红跑改绿而放宽它们。CI 不替代本机测量，它只是把同一组数字放到干净
机器上再验一遍。

## 跨实现密码学校验

`crypto_self_test()` 是同语言往返，它能证明本模块自洽，证不了手机读得懂这些字节。
另一半在 `official_tools/swift_crypto_oracle.swift`：它用 CryptoKit——客户端
`ChannelKeyRotationManager.swift` 用的同一套系统框架——按对端的 fixture 收信并回信。
不需要 SPM、不需要联网：

```bash
swiftc -O -o /tmp/oracle official_tools/swift_crypto_oracle.swift
/tmp/oracle selfcheck
cd gateway && python3 -m app.crypto_service emit /tmp/py.json && cd ..
/tmp/oracle verify /tmp/py.json                        # Python 封装，CryptoKit 打开
/tmp/oracle seal --out /tmp/sw.json
(cd gateway && python3 -m app.crypto_service open /tmp/sw.json)   # 反方向
/tmp/oracle verify /tmp/py.json --tamper aad                      # 三种伪造都必须被拒
```

`--tamper aad` 是唯一签名有效的那条伪造，只有它会检验 AAD 是否真的在干活。fixture 里的
密钥每次现生成，信封私钥不落盘。

opaque invite 也有一条同样的对端校验。`official_tools/swift_opaque_invite_oracle.swift` 读取
`gateway/app/opaque_invite_vectors.json` 公布的 HKDF 参数与两条向量（服务号、频道），用 CryptoKit
重算密钥与 ChaCha20-Poly1305 密文并逐字节比对，再验证解码、无明文残留和翻转 tag 被拒；Python 侧
`opaque_invite_self_test` 的 50 条断言与它共用同一份 JSON。向量文件放在 `gateway/app/` 里，
因为 Dockerfile 只复制这个目录：

```bash
swiftc -O -o /tmp/opaque_invite_oracle official_tools/swift_opaque_invite_oracle.swift
/tmp/opaque_invite_oracle gateway/app/opaque_invite_vectors.json
# PASS opaque invite v1: 2 vectors, 2 URI kinds, CryptoKit agrees
```

## 算力码

```bash
cd gateway && python3 ../official_tools/gen_voucher.py --help
```

默认 `POPOPX_BILLING_REQUIRE_VOUCHER=0`：账户一建行就是 `ONLINE`，四个默认开启的插件开箱可用
（`web3_bridge` 与三个连接器默认关闭，见上文），不需要向任何一方兑换激活码；计量照记、流水照平、控制台照看，所以配额数据是真的。
把它设成 `1` 才回到准入模式：账户起始 `DRAFT`，未兑换的计量动作一律 409 `account_draft`，
此时 `POPOPX_OFFICIAL_ED25519_PUBLIC_KEY` 变成启动必需项。私钥只在铸造机上，
网关只用公钥离线验签，因此它无法造码。余额耗尽时插件会被熔断（`GateDecision`），
这条判定与控制台里读到的结果是同一份代码。

## 边界

- 静默拦截前缀 `::CB::`、`::popopx_sys::`、`::REF::`、`::SSO_SCAN::` 与 ECO 信封
  `::POPOPX_ECO::<compact JSON>` 的拼写以客户端源码为准，改动这些字节等于改协议。
- `POST /api/v1/verifyH5Auth` 是 HMAC-SHA256、±300 秒时间窗。
- 已经真跑过的：`uvicorn` 起进程、真实 `websockets` 握手与断线重连、离线铸码 → HTTP 兑换 →
  `DRAFT→ONLINE`、余额耗尽时的 402 熔断、节点缺席时 `node_unreachable` 503、扫码登录的免 token
  轮询与写操作仍需 token。节点这一侧不是替身：命令是对本机起的一个真实 `popopx-chat` 节点
  （7.1.2.0）发的，`/users`、`/_create user`、`/_contacts`、`/_profile`、`/_accept`、`/_send`、
  `/_address` 全部被它接受并执行，`/healthz` 报 `node_connected: true`。其中 `/_address` 一路走到
  SMP broker 才失败，`detail` 里带的是节点原话 `errorAgent / BROKER / NETWORK / timeoutError`——
  这台沙箱机没有 SMP 出网，语法与接线不是嫌疑。
- launchd 这一侧**做不到**的（`install_macos.sh` 不假装它们存在，plist 里一个相关键都没有）：
  `KillSignal=SIGINT` 没有对等键，launchd 停机只发 SIGTERM——好在 uvicorn 的 `HANDLED_SIGNALS`
  同时含 SIGINT 与 SIGTERM（`.venv/.../uvicorn/server.py:32-35`），优雅排空仍在，真要 SIGINT 得自己
  `sudo launchctl kill SIGINT system/com.popopx.gateway`；`ProtectSystem=strict`、`ReadWritePaths=`、
  `ProtectHome`、`PrivateTmp`、`NoNewPrivileges`、`RestrictSUIDSGID` 全无对等物，可用的替代只有
  专用账号 + `src` 保持 `root:wheel 0755`（服务账号写不动自己的代码）+ `Umask 077` + 把 `TMPDIR`
  指进状态树里那个 0700 目录；`MemoryMax=768M` 没有对等物，`SoftResourceLimits.ResidentSetSize` 这个
  键虽然存在但 Darwin 不执行 RLIMIT_RSS，而 `NumberOfFiles` **不要设**——`launchd.plist(5)` 明写它写的是
  全局 `kern.maxfiles`；`StartLimitBurst`/`StartLimitIntervalSec` 没有对等物，launchd 永不放弃重试，
  `ThrottleInterval` 只是"两次尝试之间的最短间隔"这块地板，不是 systemd 的 `RestartSec` 那种延迟，
  这就是配置门必须排在 `bootstrap` 之前的全部理由；`KeepAlive.NetworkState` 也别用，man 明写
  "no longer implemented"。日志没有 journal 对等物，只有 `StandardOutPath`/`StandardErrorPath` 两个
  文件，而且**这套件不做轮转**：newsyslog 要移动 launchd 已经握着的 fd，安全做法是 `mv` 之后立刻
  `sudo launchctl kickstart -k system/com.popopx.gateway` 让服务重新开文件，安装器的 NEXT STEPS 里
  写的就是这条，不是一个假装能自动滚动的配置。
- 零留存的边界是「不写数据库」而不是「防内存转储」：投递后缓冲区被原地覆写，但 Python 可能早已
  复制过字节，swap、核心转储与有权限读进程内存的对手不在防护内。`TempArea` 的删除也只在调用方
  把同一个 area 传给擦除/清扫时才会发生——库里残留的历史路径自己不会删任何东西。
- 算力注册没有 HTTP 端点，注册目前是运维侧调用 `registry.register_node`；`POST
  /api/v1/compute/allocate` 记录的是控制面分配决定，不负责把任务投递到节点。真实 Personal Node /
  Dedicated Worker、GPU 与公网心跳的行为**未验证**，本机只验证了注册表/授权器的单元语义与 HTTP
  语义。审计行可被有库读写权限的人删除或改写，它不是 WORM 存储。
- 还没做的：拿真实 iOS 客户端跑端到端收发（要一个能连上的 broker），以及
  `userContactLinkCreated` 成功帧的形状——手上只有失败帧，所以 `show_contact_address()` 只按
  `userContactLinkNotFound` 这一条判"还没有地址"，其他拒绝照原样抛出。上面所有绿色都是本机可复现
  的断言，不包含对运营服务器的任何假设。
