# 插件沙箱隔离设计（评审稿）

状态：**设计文档，未实现**。本轮不引入容器/进程隔离（用户指令），也不改变
`create_router(deps)` / `handle_inbound(deps, message)` 的现有契约。本文给出可
评审的目标架构、边界、成本与分阶段落地路径。

## 1. 当前执行模型

- 插件是**同进程 Python 模块**：`gateway/app/plugins/<name>_plugin.py`，由
  `main.py::Gateway.mount_plugins` 通过 `importlib` 载入，`PluginSpec`
  （`gateway/app/plugins/__init__.py:70`）登记 toggle、meter、url_prefix 等。
- 每个插件暴露两个入口：
  - `create_router(deps: PluginDeps) -> APIRouter`：HTTP 面；
  - `handle_inbound(deps: PluginDeps, message) -> bool`：入站消息裁决
    （`main.py` 的 inbound 分发循环按顺序调用，第一个返回 True 的插件"认领"）。
- `PluginDeps`（`plugins/__init__.py:463`）把 `config/db/billing/eco/gate/plugspec`
  一并交给插件；插件直接持有 `Database` 句柄，直接 `deps.db.execute(...)`。
- 插件开关是配置级：禁用 = 404（`PluginGate`），不是进程级缺席；模块仍会被
  导入与驻留。
- 进程模型：单 uvicorn 进程、单 asyncio 事件循环；所有插件共享线程与 SQLite
  连接池（`Database.connection()` 每线程一个连接）。
- 结论：当前边界是**代码评审级**的："只安装可信插件"（`THREAT_MODEL.md` T10），
  不是运行时强制边界。

## 2. 权限边界（当前）

插件在进程内拥有的能力，等同于网关本身：

- 读/写整个 SQLite 文件（包括 `eco_sessions.secret_hex`、`service_tokens`、
  `payment_*`）；
- 读全部环境变量（`os.environ`，含 `POPOPX_VAULT_KEY`、`POPOPX_ADMIN_TOKEN`）；
- 任意文件系统访问（进程 uid 能到的地方）；
- 任意网络出口（`httpx`/socket 无网关层策略）；
- 任意 CPU/内存（无配额）；
- 调用其他插件、伪造事件、向 `deps.eco` 注入消息。

`scoped_acl.py` 的 token 授权约束的是**外部调用方**能看到哪个插件，不约束
插件代码本身的越权——这是本设计要解决的核心差距。

## 3. 攻击面

| # | 面 | 现状 | 沙箱后 |
|---|---|---|---|
| A1 | 恶意/被投毒插件读会话密钥 | 直接读 DB | 只能拿自己 schema 的句柄 |
| A2 | 插件读到 `POPOPX_VAULT_KEY` | `os.environ` | 子进程环境白名单，密钥不注入 |
| A3 | 插件外联任意主机（数据外泄/C2） | 无策略 | 出口代理仅允许声明主机 |
| A4 | 插件耗尽 CPU/内存拖死网关 | 无配额 | cgroup/limits 隔离 |
| A5 | 插件崩溃带崩整个网关 | 同进程 | 进程独立，重启隔离 |
| A6 | 插件伪造另一插件的入站消息 | 直接调用 | 仅经 IPC 总线 |
| A7 | 插件越过 PluginGate/计费 | 直接写 DB | DB 权限 + 计费 API 收口 |
| A8 | 插件升级引入后门 | 全量重启即生效 | 版本化装载与回滚 |
| A9 | 插件读文件系统（/etc、其他租户） | 无限制 | 只读 chroot/只挂载自己目录 |

## 4. 独立进程架构

目标模型（每插件一个子进程，网关为主进程 broker）：

```
┌──────────────────────────── gateway (asyncio) ───────────────────────────┐
│  FastAPI routes ──► PluginBroker ──(IPC)──► plugin-worker[ai_agent]      │
│  inbound dispatch ─► PluginBroker ──(IPC)──► plugin-worker[alert_ops]    │
│  billing / eco / vault  ◄── broker-owned, never handed to workers        │
└───────────────────────────────────────────────────────────────────────────┘
        each worker: separate process, own uid, own cgroup, own FS view
```

- 主进程持有：HTTP/ASGI、`Database`、`BillingService`、`EcoService`、vault、
  `PluginGate`、路由挂载表。
- worker 持有：插件代码、自己的配置子集（不含主密钥）、自己的 scoped DB 句柄
  （见 §6/§7）、自己的日志句柄。
- 生命周期：`mount_plugins` 从"import + create_router"变为"spawn worker +
  handshake + route 代理"；禁用插件 = worker 不启动（404 语义由 broker 保持）。

## 5. IPC 协议

推荐起点：**Unix domain socket + 长度前缀 JSON-RPC 2.0**（新依赖为零，stdlib
可实现；后续如需二进制/流式再加 msgpack/HTTP2）。

请求：`{jsonrpc:"2.0", id, method:"http|inbound|lifecycle", params:{…}}`

- `http`: `{method, path, query, headers(白名单子集), body_b64, principal}`
  → `{status, headers, body_b64}`；路由语义（前缀、鉴权）留在 broker，worker
  不自行决定"我是否启用"。
- `inbound`: 只发送该插件**已声明**认领的 payload 前缀（现有
  `claims_callback_payload` 语义），worker 返回 `{claimed: bool, actions:[…]}`。
- `lifecycle`: `hello/shutdown/health/config_update`，带协议版本号。
- 约束：单请求限 64 KiB（与现有插件 body 上限对齐）；超时按插件声明
  （默认 10 s，AI 插件另行声明）；每个 worker 的 in-flight 上限固定，满则
  broker 503，不无限排队。
- 幂等：broker 给每个请求生成 `request_id` 并记录；worker 重启后未完成请求
  返回合成错误而非重放副作用。

## 6. Token 授权

- 外部 token 体系不变：root token / `pxs_` scoped token / service token 三层
  （`admin_auth.py`、`security/scoped_acl.py`）。
- 新增的是 **worker 能力令牌**：broker 用每个插件的 `PluginSpec` 派生一份
  capability 集（允许的 HTTP 子前缀、允许的 inbound 前缀、计量名），写进
  worker 启动参数；worker 的 IPC 日志与数据库角色都以此为准。
- worker 不再接触 `X-Admin-Token` 等凭据字节；鉴权在 broker 完成后以
  `principal` 结构化声明传给 worker（只传 scope，不传 token 原文）。
- 与 `scoped_acl` 的关系：`pxs_` token 的 `allowed_plugins` 仍决定外部请求
  能否到达某插件；worker capability 决定插件代码内部能做什么。两者正交。

## 7. 文件访问限制

- worker 的 cwd 指向只读安装目录（插件包本身），可写目录只有
  `<data>/plugins/<id>/`（0600、属主为 worker uid）。
- DB 收口：每插件一个 SQLite **attachment 视图**或独立 schema 文件；worker
  拿到的连接串只打开自己的库，`eco_sessions/service_tokens/vault` 不可见。
  现有表若必须共享（如 `outbox`），以 broker 提供的受限 API 暴露，而非裸表。
- 不挂载 `/etc`、home、其他租户数据；`POPOPX_VAULT_KEY` 不进入 worker 环境
  （§2 A2）。
- 文件上传类功能（DAV 插件）以 broker 代理，worker 只见临时目录。

## 8. 网络出口控制

默认拒绝（与 `docs_adapter` 的 allowlist 同思路，但下沉到进程级）：

- worker 无直接 internet；出口经 broker/本地代理，按插件配置的 host allowlist
  放行（精确 host，禁止通配/裸 IP/重定向跟随，与
  `connectors/docs_adapter.py` 的规则一致）。
- DNS 先解析后连接、拒绝私网/链路本地（复用 `config._validate_rpc_endpoint`
  的拒绝集）。
- 需要 WebSocket 的插件（如 web3 RPC）在 allowlist 中单独声明 URL 前缀。
- 出站请求全部记录（host、状态、字节数；不记录正文），保留期与审计表一致。

## 9. CPU / 内存限制

Linux 生产宿主用 cgroup v2 每 worker 一份：`CPUQuota`、`MemoryMax`、
`TasksMax`；macOS 开发宿主退化为 `setrlimit`（RLIMIT_AS/CPU）+ 看门狗。

- 初始配额建议：AI 插件 0.5–1 core、512 MiB；其余插件 0.25 core、128 MiB；
  具体值按实测调整，不在本文写死为承诺。
- 超限行为：OOM killer 杀 worker → broker 标记该插件 `failed`，路由返回
  503 `plugin_unavailable`，**不重试副作用请求**；由 operator 重启或自动重启
  策略（§10）。
- 事件循环饥饿：worker 独立进程后，重 CPU 的插件不再阻塞 ASGI。

## 10. 崩溃隔离

- broker 对 worker 的死亡有状态机：`starting → ready → degraded → restarting
  → failed`；重启采用指数退避（1s→30s，上限 N 次），连续失败进入 `failed`
  并暴露到控制台与 `/healthz` 之外的诊断面板。
- 重启不清空插件自己的持久化（§7 的 `<data>/plugins/<id>/` + 自库）。
- 崩溃时的未完成 HTTP 请求返回 503；inbound 消息按现有"第一个认领者"语义
  在 broker 侧重放给下一个候选插件（或标记 `unmatched`），不重复已提交的
  计费与 outbox 写。
- 与现有 outbox 崩溃恢复（schema v4 `claimed_at_ms`）正交：worker 不直接写
  outbox。

## 11. 插件升级 / 回滚

- 版本化装载：每个插件包带 `manifest`（id、version、协议版本、capability）；
  broker 记录当前版本与上一版本。
- 升级：下载/校验（SHA-256）→ 新 worker 启动 → 健康握手 → 流量切换 →
  旧 worker 优雅退出。失败则继续用旧版本（原子切换）。
- 回滚：保留上一版本目录；`plugin rollback <id>` 把 broker 指针指回旧版本并
  重启对应 worker。
- 配置迁移：插件自库的 schema 迁移由插件在 worker 内执行，必须先 dry-run、
  必须可回滚；broker 不代跑迁移。
- 与网关主 schema 的关系：主 `Database` 迁移仍由网关独占（v5 起逐步书签），
  插件不可触达。

## 12. 与现有接口的兼容性

- `create_router(deps) -> APIRouter`：**保留**。broker 在装载时构造一个
  `PluginDeps` 的受限实现（`db` 为 scoped 句柄、`eco`/`billing` 为 RPC 代理、
  `config` 为子集），插件代码无需改签名。
- `handle_inbound(deps, message) -> bool`：**保留**。broker 在 broker 侧做前缀
  声明过滤，把认领候选串行转发；worker 的返回值仍是认领语义。
- 自检：每个插件的 `self_test()` 仍可在 broker 进程内直接调用（不经过 IPC），
  以保留现有 3xxx 项自检的覆盖面；路由/入站的**进程级**测试另建矩阵。
- 现有 9 个插件不需要一次性迁移：兼容层允许"in-process 插件"与"worker 插件"
  并存，逐个切换（§15）。

## 13. 迁移成本

粗略量级（按现有代码结构估计，不含具体人日承诺）：

- broker + IPC + 进程管理：一个独立子系统（约 1.5–2k 行 + 测试），是主要成本。
- `PluginDeps` 的 scoped 实现：把 `db/eco/billing` 拆出 RPC 面，触及所有插件的
  调用点（机械但量大）。
- 每插件数据拆分：需要为现有插件定义"自己的表"清单，并把共享写路径
  （outbox、menu）改成 broker API；这是最容易引入回归的部分。
- 部署：cgroup/uid 需要安装器改动（macOS LaunchDaemon 与 Ubuntu systemd 两套）。
- 测试：现 157 项 pytest 大多在进程内构造插件，需要一层"broker 测试替身"
  才能复用；同时新增并发/崩溃/IPC 专项。

## 14. 安全收益

- 把"插件可信"从**假设**变成**可验证边界**：A1/A2/A5/A6/A7 从"无防护"变为
  "需要突破进程/文件/DB 三重边界"。
- 与现有措施互补：`pxs_` 授权（谁能调用）、插件 allowlist（能调到谁）、
  body 上限（能送多大）、生产启动检查（配置安全）——沙箱补的是"插件代码
  本身"这一最后的大缺口。
- 降低供应链风险：第三方插件被投毒时，最坏后果从"网关全失守"降到"该插件
  自己的数据与允许的出口"。
- 使能更激进的功能演进（第三方市场插件）而不用每次全量评审网关核心。

## 15. 建议实施阶段

1. **P0（先做，成本低）**：能力声明 + broker 侧统一鉴权/限流/审计；插件仍
   同进程，但禁止绕过 `PluginDeps`（自检门禁：插件模块不得直接 `open/os.environ/
   socket`）。收益：为后续拆分定契约。
2. **P1：一个试点插件出进程**（建议 `web3_bridge`：出口需求清晰、无共享表写）。
   验证 IPC、崩溃隔离、出口 allowlist 三件事。
3. **P2：AI 插件出进程**（CPU/内存配额收益最大），引入 cgroup 与自动重启。
4. **P3：其余插件逐个迁移**，每迁一个删一批 in-process 测试并补 broker 矩阵；
   保持 `create_router/handle_inbound` 契约不变。
5. **P4：第三方插件准入**：版本化装载、签名校验、回滚与市场流程。

每阶段完成后更新 `THREAT_MODEL.md` 的 T10 状态与 `REMEDIATION_TRACKER.md`
的 P1-01-01 行；在 P1 完成前，生产部署的要求仍是"只安装可信插件"。
