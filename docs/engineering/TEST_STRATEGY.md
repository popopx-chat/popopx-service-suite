# TEST STRATEGY — POPOPX Service Suite

- 目标：每一次"安全修复完成"都能被一条命令重放；计数是门禁，不是装饰。
- 当前实测（2026-12-07，仓库 `.venv` = Python 3.9.6 / fastapi 0.128.8 / cryptography 50.0.2）：
  - `python -m app.main --self-test` → **3516 checks across 40 groups**，无 SKIPPED；
  - wheel-less（`python -m venv --without-pip`，3.9.6）→ **3307 / 37 组**，
    3 个具名 SKIPPED；
  - `python -m pytest -q` → **158 passed**。
- CI（`.github/workflows/ci.yml`）把三者钉成字符串门禁：`3516/40`（3.9 与 3.11 两条腿）、
  `158 passed`、`3307/37`；`CI Gate` 聚合 job 要求每个 job 恰好 `success` 并复核计数。

## 1. 分层

| 层 | 入口 | 规模 | 适用 |
|---|---|---|---|
| 协议自检（stdlib） | `python -m app.main --self-test` | 40 组 / 3516 项 | 无 ASGI、无网络；每个模块自带 `self_test()` |
| 轮少降级 | 无 wheel venv 跑同一命令 | 37 组 / 3307 项 | 证明"缺 wheel 时具名降级，而不是静默跳过" |
| HTTP/DB 集成 | `python -m pytest -q`（Starlette TestClient + 临时 SQLite） | 158 项 | 真实路由、真实 DB、真实签名 |
| CI | GitHub Actions | 3 腿 | 3.9/3.11 有 wheel + 3.11 无 wheel |

为什么保留 stdlib 自检：网关可以用 `--self-test` 在没有 FastAPI/cryptography 的机器上
验证协议层（`app.main` 317 项、billing、vault 非密码学分支等）；这使"能不能跑"与
"装没装 wheel"解耦。

## 2. 各层覆盖什么

**自检（按组，节选）**：

- `app.vault` 44 / wheel-less 13：key id、vault1 兼容、ring 读、未知 key 拒绝、
  轮换 dry-run 不落盘、移除旧钥 fail-closed；
- `app.crypto_service` 76：seal 转义（字段搬移负向用例）、新鲜度、epoch 范围/绑定、
  fixture 完整性、H5 V1/V2 preimage 与 nonce 形状；
- `app.database` 129：预迁移备份、integrity、0600、v4/v5 列与表、约束行为；
- `app.billing_service` 271：并发/幂等/退款钳制；
- `app.agent_bridge` 145、`app.admin_auth` 53、`security.scoped_acl` 51：协议与权限；
- 连接器/预设/市场/生命周期/算力各组的正向 + 负向断言。

**pytest（`gateway/tests/`）**：

- 适配器 40 项（payment 6 / commerce 4 / docs 6 等）与专用 118 项；
- `test_security_hardening.py`（33 项）：
  - `read_bounded` 的三条边界（声明超限、坏 Content-Length、无 Content-Length 流式累计）；
  - `production_findings` 的干净配置/缺 vault/key/明文 http/组可写 DB/开发静默/聚合错误；
  - `load_config` 的远端 `ws://` 拒绝、生产 wss 无 opt-in 拒绝、开发降级为警告、
    旧钥无 active 钥拒绝；
  - Host 白名单（正确 host 200 / 外来 host 400 / 错端口 400）与重复 `Host` 头 400；
  - Origin（同源 200 / 跨域 403 / `null` 403 / 无 Origin 200）；
  - 401 响应也带三枚安全头；
  - 1 MiB+ JSON → 413、600 KiB webhook → 413（`body_too_large`）；
  - `backup_to`：integrity、0600、拒绝覆盖；
  - outbox 崩溃恢复：过期声明重排、NULL 声明重排、新鲜声明不动、attempts 耗尽 abandoned；
  - CLI：`--migrate-secrets --migrate-dry-run` 不写库不产备份，真执行产出 `.bak` 且
    行变为 `vault2:`；乐观锁 0 行更新计为 `changed_during_migration`；
  - H5 V2：nonce 首次 200、重放 401 `nonce: replay`、开关打开后 V1 401
    `nonce: required`、开关关闭时 V1 照常通过；
  - CSP：控制台内联脚本逐个 sha256 命中、H5 页面拒绝一切脚本；
  - web3 插件：JSON POST 走到校验（非 `NameError`）、超限 body 先 413。

## 3. 负向测试原则

- 每个安全修复至少一条"应当被拒"的断言，并且拒绝原因是**具名错误码**，不是笼统失败。
- 拒绝路径与允许路径使用同一构造器，只差被测变量（Host/Origin/epoch/长度），
  防止"两边都错所以看起来对"。
- 计数门禁：任何新增/删除断言必须同步更新 `ci.yml` 与 README 双语计数；先本地两种
  解释器/无 wheel 档复测，再提交。**永远不要**为了变绿改计数。

## 4. 不覆盖 / 已知盲区

- 真实商户（Stripe/Shopify/Woo）回调、真实 node、真实反代：没有外部账号/网络，
  只有签名与状态机层面的测试替身。
- 浏览器交互（控制台按钮、H5 页面）与视觉回归：CI 无浏览器驱动；2026-12-07 只做过一次
  人工 headless-Chrome 冒烟（控制台 hash CSP 下正常渲染、H5 `script-src 'none'`、零 CSP
  拒绝），没有纳入自动门禁。
- 依赖漏洞扫描：2026-12-07 实测 `.venv/bin/python -m pip_audit -r gateway/requirements.txt`
  报告 **3 个包共 8 条已知告警**（starlette 0.49.3 ×5、anyio 4.12.1 ×2、
  python-dotenv 1.2.1 ×1）；cryptography 已升到 50.0.2 清零 7 条。剩余修复版本全部要求
  Python ≥3.10（starlette 1.x 还需新一代 FastAPI），属 `needs-decision`（见 RC 报告 §5），
  CI 尚未把 pip-audit 设为门禁（其对网络/代理敏感，避免把供应链查询变成随机红灯）。
- 性能/压力：没有 SLO 级压测；安全相关只验证了大小上限与 O(1) 拒绝路径。
- 多进程/多副本：设计是单进程网关；跨进程一致性不在测试范围。

## 5. 开发流程

```bash
cd gateway
../.venv/bin/python -m app.main --self-test      # 3516/40
../.venv/bin/python -m pytest -q                  # 158 passed
python3 -m venv --without-pip /tmp/wl && /tmp/wl/bin/python -m app.main --self-test  # 3307/37
```

- 新增模块：在模块内提供 `self_test() -> List[str]`，由 `app.main.self_test()` 汇总；
  需要 wheel 的断言用 `importlib.util.find_spec` 门控，并在无 wheel 时给出具名
  `SKIPPED` 或具名降级断言。
- 新增 pytest：优先放进职责匹配的既有文件；跨域安全行为放
  `test_security_hardening.py`。
- 测试失败先判断"机制还是环境"：本地缺 wheel 导致的失败不应被当作产品缺陷，
  也不应通过 `pytest.skip` 掩盖；在 CI 的 wheeled 腿上验证。
