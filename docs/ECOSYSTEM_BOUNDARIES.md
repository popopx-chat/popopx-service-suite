# ECOSYSTEM BOUNDARIES — 该部署哪一个

- 适用版本：`main` @ `ff79fc09` + 本分支（2026-12-12）。
- 目的：POPOPX 生态里有多个可自托管的产品，名字相近、都能"接消息"，但职责不同。
  本文给出一张边界表 + 一张选择表，说明**谁必须和谁一起部署、谁可以完全独立**。
- 原则：本文只描述各仓库代码与门户已经写明的东西；没有实现的能力不写进表里。
  各产品的发布状态以其仓库/门户为准，本文不是发布公告。

## 1. 一张表看清边界

| 产品 | 仓库 | 它是什么 | 它不是什么 | 门户 |
|---|---|---|---|---|
| **POPOPX Service Suite**（本仓库） | `popopx-service-suite` | 服务号后端套件：FastAPI 网关、服务号卡片/频道、POPX-CP 计费、插件连接器、自托管控制台；含独立店铺（store）/商务（business）套件 | 不是中继/消息服务器（那是一个 node），不是机器人运行时，不是客户端，不包含 node 代码 | `https://mp.popopx.chat/` |
| **POPOPX Bot Studio** | `popopx-bot-studio` | 自托管 Bot 工厂：零代码自动回复、消息路由、Open API/插件网关；一个进程通过 loopback WebSocket 监管任意多个 `popopx-cli` Bot 实例 | 不是服务号/店铺后端；不替代本套件的卡片、频道、计费与商务能力 | `https://bot.popopx.chat/` |
| **POPOPX Mac Node** | `popopx-mac-node` | 跑在自己 Mac 上的设备端边缘计算与确定性执行节点，服务于 iOS 客户端 "Discover" 场景 | 不是消息中继/服务号后端；不托管服务号的数据库与账本 | `https://node.popopx.chat/` |
| **POPOPX Embedded（PECS）** | `popopx-embedded` | 面向嵌入式设备的通信标准与纯 C11 实现（Ed25519 身份、能力凭证、Noise XX、会话与多跳密文路由）；MIT | 不是服务器产品，不与本套件的 HTTP/WS 协议对接；本仓库不依赖、不链接它 | —（规范见该仓库 `docs/`） |
| **POPOPX 客户端** | `popopx-chat`（iOS 权威）、`popopx-chat-macos`、`popopx-chat-android` | 终端用户 App：无全局身份、端到端加密消息、扫码/卡片/频道交互；Service Suite 的卡片与 H5 页面最终由它们消费 | 不是服务端；不承担计费、账本、商户后台 | `https://popopx.chat/` |

补充两条容易混淆的：

- **node 与 Service Suite 的关系**：本套件只经 `ws://127.0.0.1:5225` 访问一个
  SimpleX 兼容 node，**不链接、不修改、不重新分发** node 代码。node 的 WS API
  无认证，因此只允许 loopback；远程必须 `wss://` + `POPOPX_NODE_ALLOW_REMOTE=1`。
- **套件注册表里的名字**：Service Suite 内置了 `chat.popopx`、`botstudio.popopx`、
  `macnode.popopx` 三条套件身份（用于 PAP 能力路由的协议层登记）。这只表示
  "协议里预留了这些 capability 名字"，**不表示** Bot Studio / Mac Node 的代码
  在本仓库里，也不表示它们已与本套件完成端到端联调。

## 2. 选择表：我要做什么，就部署什么

| 你的目标 | 需要部署 | 不需要部署 |
|---|---|---|
| 给客户一个"服务号"：名片式卡片、频道推送、按次计费、客服/工单 | **Service Suite**（+ 一个 node，本机或远程） | Bot Studio、Mac Node |
| 卖东西：独立店铺、报价/订单、预约、礼品卡、MCP 匿名买家 | **Service Suite**（store/commerce 在套件内） | 额外的电商 SaaS |
| 在自有服务器上跑自动回复机器人 / Bot 工厂 | **Bot Studio** | Service Suite（除非同时要服务号/店铺） |
| 把 Mac 算力接给 iOS 的 Discover 场景 | **Mac Node** | Service Suite |
| 给嵌入式设备做端到端加密通信 | **PECS / popopx-embedded**（另一套协议与信任模型） | Service Suite（协议不互通） |
| 只想要一个私密聊天 App | **POPOPX 客户端**（iOS/macOS/Android） | 任何自托管后端 |
| 服务号 + 机器人协作 | **Service Suite + Bot Studio**（各自独立部署，经各自协议对接；联调状态以两仓库发布说明为准） | — |

## 3. 数据与信任边界

| 边界 | Service Suite | Bot Studio | Mac Node | 客户端 |
|---|---|---|---|---|
| 账号体系 | 商户/服务号自有 DB；买家零注册，`pairwise_uid` 由商家/设备派生 | 自有 DB 与机器人配置 | 本机，无云端账号 | 无手机号/邮箱，本地身份 |
| 数据库 | 单文件 SQLite（WAL），**单实例**（见 `docs/PRODUCTION_CHECKLIST.md` §7） | 自带持久化 | 本机文件/钥匙串 | 设备本地 |
| 资金 | 平台不持有资金；账本是记账，不是支付牌照 | 不含资金 | 不含资金 | 支付由外部渠道完成 |
| 代码/许可 | AGPL-3.0-only；商标不随代码授权 | 见其仓库 | 见其仓库（AGPL-3.0 + 商业） | AGPL-3.0-only |
| 与 node 的路径 | 仅 `ws://127.0.0.1:5225`（或 wss + opt-in） | 经 `popopx-cli` 与 node | 自身即节点侧能力 | 经 SMP 中继 |

## 4. 常见误解（逐条澄清）

1. **"装了 Service Suite 就有了机器人"** —— 没有。Bot Studio 是独立产品；本套件
   只提供 `botstudio.popopx` 的能力登记与消息/卡片通道。
2. **"Service Suite 可以多副本共享一个 SQLite"** —— 不行。单写者语义（账本、
   outbox、nonce 消费）要求一个 DB 一个网关进程。
3. **"PECS 就是本套件的设备版"** —— 不是。PECS 是独立的嵌入式通信标准（MIT），
   与本套件的 HTTP/WS/卡片协议没有互操作承诺。
4. **"Mac Node 是消息中继"** —— 不是。它做本机算力/确定性执行；中继是 SMP node
   的职责。
5. **"卡片已签名、客户端可验证"** —— 当前不成立：card seal 未启用，客户端
   也没有签名校验字段（`docs/security/CARD_SEAL_DECISION.md`）。
6. **"Service Suite 已发布 1.2.1"** —— 是：`v1.2.1` 已于 2026-12-27 打 annotated
   tag 并发布 GitHub Release（`v1.2.0` 于 2026-12-13 发布）；但 R10 staging 仍为
   `BLOCKED_STAGING_PREREQUISITES`，发布不等于预发/生产验收。

## 5. 部署组合的最小路径

```text
仅服务号：        client(s) ── cards/channels ── Service Suite ── ws://127.0.0.1:5225 ── node
服务号 + 店铺：   同上（store/business 在 Service Suite 内，无需额外组件）
机器人：          client(s) ── SMP ── node ── popopx-cli ── Bot Studio
Mac 算力：        iOS client ── 签名二维码配对 ── Mac Node（本机）
嵌入式设备：      device ── PECS（独立协议栈）
```

每一列的安装入口、安装脚本与"未验证项"都在各仓库 README；本仓库的入口是
[`README.md`](../README.md) 的 Quick start 与
[`docs/PRODUCTION_CHECKLIST.md`](PRODUCTION_CHECKLIST.md)。
