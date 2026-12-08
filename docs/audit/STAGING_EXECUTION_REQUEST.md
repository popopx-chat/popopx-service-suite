# 预发执行申请（Staging Execution Request）

- 文档状态：**准备稿，未执行任何预发操作**
- 当前授权状态：**PENDING**
- 适用代码：RC 分支 `release/rc-2026-12-07` @ `898720e`（治理文档 tip 见最终审计报告）
- 本文件不构成预发授权；即使下文全部满足，仍须项目负责人单独书面授权。

## 1. 授权字段

| 字段 | 值 |
|---|---|
| 目标环境 | 待填写 |
| 目标主机 | 待填写 |
| 执行窗口 | 待填写 |
| 执行负责人 | 待填写 |
| 审批人 | 待填写 |
| 数据库备份负责人 | 待填写 |
| 回滚负责人 | 待填写 |
| 是否使用测试商户凭据 | 必须为是 |
| 是否触碰生产数据 | 必须为否 |
| 是否允许 schema migration | 单独审批 |
| 是否允许启用 nonce | 单独审批 |
| 是否允许启用 seal | 否，除非另行专项审批 |
| 当前授权状态 | **PENDING** |

（以上人员与窗口信息不得由 Qoder 代填；本轮未执行、未联系任何环境。）

## 2. 预发范围与边界

- 目标：在隔离的预发主机上以 **Python 3.11** 运行 gateway，验证 RC 的安全加固与连接器行为。
- 凭据：仅测试 sandbox（Stripe test mode、Shopify/WooCommerce 测试店、测试 relay/node）。
- 数据：仅预发自有测试数据；**不读取、不写入、不备份生产数据库**。
- 网络：node 走 loopback 或预发专用内网；不向生产 registry 推送镜像。
- 明确不在本轮范围：schema migration（单独审批）、H5 nonce 默认开启（单独审批）、card seal（不启用）、真实资金/订单/退款、生产密钥。

## 3. 预发前检查清单（A–H）

> 每项在执行时必须留下实测证据（命令 + 输出摘要）；本轮只定义检查项与通过标准，未执行。

### A. 环境与运行时

| 检查项 | 通过标准 |
|---|---|
| Python 版本 | 3.11.x（生产唯一支持档位；记录精确版本） |
| OS 与依赖 | 记录 `uname -a`、`pip freeze`（或 wheel 集）与 `requirements.txt` 一致性 |
| Docker 基础镜像 | `gateway/Dockerfile` 使用 `python:3.11-slim`；记录 digest |
| 配置来源 | 仅来自预发专用 `.env`（不入库）；记录键名清单，不记录值 |
| 运行账户 | 非 root（镜像内 `USER popopx`，uid/gid 1000）；宿主机 systemd/launchd 同理 |
| 端口与网络 | 监听地址与端口记录在案；`POPOPX_GATEWAY_HOST=127.0.0.1` 或仅 TLS 反代可达 |
| `POPOPX_ALLOWED_HOSTS` | 显式列出预发域名；为空时依赖 Host 校验默认行为需在记录中说明 |
| TLS 终止 | 反代/网关终止方式与证书来源；HTTP 入口不得暴露公网 |
| secrets 管理 | `POPOPX_VAULT_KEY` 等仅注入进程环境；文件权限 ≤600，属主为运行账户 |
| 日志与监控路径 | 日志落点、轮转、脱敏抽查（不得出现 token/密钥形状串） |

### B. 数据库

| 检查项 | 通过标准 |
|---|---|
| SQLite 文件位置 | 记录 `POPOPX_DB_PATH` 实际路径（预发独立路径） |
| 文件权限 | 仅运行账户可读写（≤600） |
| 一致性备份 | 使用 SQLite `.backup`（或 `VACUUM INTO`）生成备份，记录字节数与 SHA-256 |
| 完整性检查 | 备份与源库均 `PRAGMA integrity_check` = `ok` |
| schema version | 记录 `PRAGMA user_version`（当前代码 `SCHEMA_VERSION=5`） |
| 迁移前备份 | 任何迁移前自动/手动备份存在且已验证（`_backup_before_migration`） |
| 恢复演练 | 在预发副本上实际恢复一次并比对行数与 integrity_check |
| 回滚兼容 | 回滚到旧版本时旧 schema 的兼容性说明（升级自动、回滚靠备份） |

**本轮不访问真实生产数据库。**

### C. H5 nonce

| 检查项 | 通过标准 |
|---|---|
| 当前默认值 | `POPOPX_H5_REQUIRE_NONCE=0`（保持默认，不开启） |
| 预发配置值 | 与默认一致；如需测试开启，单列专项审批，不在本轮 |
| 生成与消费 | 一次性 nonce 由 `_consume_h5_nonce` 原子消费；测试仅用预发数据 |
| 并发重放 | 并发提交同一 nonce，恰一次成功，其余拒绝 |
| 过期行为 | 超过 TTL 的 nonce 被拒绝并留痕 |
| iOS/H5 兼容 | 客户端在 nonce 关闭态不受影响；开启态另行评估 |
| 回滚步骤 | 将开关恢复为 0 并重启即可；数据库表 `h5_auth_nonces` 可保留 |

**不得启用默认值或实际灰度。**

### D. Card seal

| 检查项 | 通过标准 |
|---|---|
| 当前状态 | 仍 disabled（`cards.sig_hex` 为 NULL；见 `docs/security/CARD_SEAL_DECISION.md`） |
| 数据格式 | 新旧记录均不受影响 |
| 客户端兼容 | 未启用，无客户端依赖 |
| 密钥轮换 | 不适用（未启用） |
| 回滚策略 | 不适用（未启用） |

**本轮不得启用。**

### E. 商户回调（仅测试 sandbox）

| 检查项 | 通过标准 |
|---|---|
| Stripe 测试事件 | 使用 test mode 事件，签名头 `Stripe-Signature` 校验通过/篡改被拒 |
| 签名校验 | 错误签名 400；时间窗超限拒绝（300 s） |
| 重放 | 同一事件重复投递不产生二次副作用 |
| 幂等键 | `payment_events` 主键冲突被吞并记录 |
| refund clamp | 退款金额被钳制在已支付范围内 |
| Shopify/Woo 测试 HMAC | base64 HMAC 双向校验，错误签名拒绝 |
| 重复事件 | 去重生效（幂等键/事件 id） |
| 错误响应与重试 | 4xx/5xx 语义正确，重试不破坏幂等 |

**不得使用生产密钥或真实资金。**

### F. Relay / Node

| 检查项 | 通过标准 |
|---|---|
| node loopback | 预发 node 仅本地/内网可达 |
| WebSocket URL | 来自 `POPOPX_NODE_*` 配置，经 `_validate_node_endpoint` |
| 非 ASCII hostname | 配置加载即拒绝（`ConfigError`） |
| A-label 接受 | `xn--` 形式通过并在 TLS SNI 使用 |
| TLS 验证 | 证书校验开启，无 `verify=False` |
| 断线重连 | 断网后按退避重连，日志无敏感数据 |
| 卡片投递 | 测试卡片可送达，回执记录 |
| 零保留 | 敏感 payload 不落盘（`zero_retention` 路径抽查） |
| 日志脱敏 | 抽查日志与审计表，无 token/密钥/明文 PII |

### G. Docker

| 检查项 | 通过标准 |
|---|---|
| Python 3.11 镜像 | 基础镜像 `python:3.11-slim`，记录 digest |
| 构建可重复 | 同一 commit 两次构建产物文件清单一致（字节级允许时间戳差异需说明） |
| 非 root | 容器内 `id` 为 `popopx`（uid 1000），非 root |
| 最小权限 | 只读根文件系统/仅必要挂载（可行时） |
| 依赖漏洞扫描 | 镜像内 `pip-audit` 无未解释 advisory |
| 镜像秘密扫描 | 镜像层内无 token/密钥形状串 |
| 健康检查 | 镜像按设计无 `HEALTHCHECK`；用 `/healthz`（或等价探针）在编排层检查 |
| SIGTERM | 发送 SIGTERM 后进程在超时内优雅退出（exit 0/143 记录） |
| 回滚镜像标识 | 记录上一可用镜像 tag 与 digest |

**不得推送镜像到生产 registry。**

### H. 监控与回滚

| 检查项 | 通过标准 |
|---|---|
| 服务健康 | 健康端点持续 200；记录采样周期 |
| 错误率 / 5xx | 阈值与看板路径明确（待填写具体阈值） |
| webhook 失败率 | 按连接器分列，异常告警 |
| 数据库异常 | `integrity_check`、锁等待、磁盘余量监控 |
| TLS 失败 | 握手失败计数与告警 |
| node WS 断连 | 断连次数/时长监控 |
| nonce 重放 | 拒绝计数与告警（启用后） |
| vault 解密失败 | 计数与告警；失败即视为事故 |
| 回滚版本 | 记录回滚目标 commit/镜像 digest |
| 回滚负责人 | 待填写 |
| 触发阈值 | 待填写（建议：5xx 比例、连续健康检查失败数、解密失败 ≥1） |
| 事后核查 | 回滚后数据库 integrity_check、关键表计数、日志复核 |

## 4. 执行顺序（获授权后）

1. 核验授权字段均已填写并签字。
2. 冻结代码版本：记录 gate commit SHA、镜像 digest。
3. 备份预发数据库并做恢复演练。
4. 部署 RC 到预发（不启用 nonce 默认值、不启用 seal、不迁移生产 schema）。
5. 执行 A–H 检查并逐项留证。
6. 观察窗口结束后出具预发报告；异常按 H 回滚。

## 5. 回滚

- 代码：回到上一可用镜像/commit（记录在 G/H）。
- 数据库：停止服务 → 用已验证备份恢复 → `PRAGMA integrity_check` → 启动。
- 配置：恢复预发 `.env` 上一版本；nonce/seal 保持关闭。

## 6. 签署

| 角色 | 姓名 | 日期 | 签字 |
|---|---|---|---|
| 项目负责人（授权） | 待填写 | 待填写 | 待填写 |
| 执行负责人 | 待填写 | 待填写 | 待填写 |
| 回滚负责人 | 待填写 | 待填写 | 待填写 |

本轮未获得任何签署。
