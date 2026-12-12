# SUITE CHANNEL PROTOCOL v1 — 分层密钥与吊销语义

- 实现：`gateway/suite/channel.py`（`ChannelManager`、`hkdf_sha256`）
- 交叉验证：`official_tools/suite_channel_oracle.swift`（Apple CryptoKit，与 Python 逐字节对齐）
- 状态：派生层 **DONE / 经 CryptoKit 实测**；真实 iOS 端接入 **NOT VERIFIED**
- 日期：2026-12-12

## 1. 目标与范围

为服务身份之间提供**可轮换、可吊销、可审计**的通道密钥分层。网关只做三件事：
登记会话、派生并返回密钥材料、执行轮换/吊销/过期状态机。密文加解密在客户端完成，
本协议不定义信封字节格式（既有 ECO / 频道信封保持不变）。

**本协议不是**零知识证明系统，也不承诺端点失守后的机密性（见 §6）。

## 2. 密钥分层（HKDF-SHA256，RFC 5869）

所有步骤均为 `HKDF-SHA256(ikm, salt, info) → 32 字节`：

```
identity_key(principal)   = HKDF(master, "popopx.suite.channel.identity.v1",
                                 principal_id, 32)
session_key(initiator,sid)= HKDF(identity_key(initiator), sid, "session", 32)
epoch_key(session_key,n)  = HKDF(session_key, str(n), "epoch", 32)
```

- `master`：`SUITE_CHANNEL_SECRET`，至少 16 字节，只存在于进程环境，**永不落库**。
- `principal_id`：`[A-Za-z0-9_.:-]{3,128}`，身份键按主体分离（同一 master 下
  alice 与 svc.alpha 的 identity_key 不同，自检 `channel.identity_key_principal_separated`）。
- `sid`：`channel_session_id`（`scs_` 前缀），使会话键彼此独立。
- `epoch`：从 1 起递增；轮换即新 epoch，旧 epoch 标记 `retired` 但**仍可派生**，
  供解密历史帧。

参考自检向量（`channel.self_test` 与 Swift oracle 双向钉死）：

| 项 | 值 |
|---|---|
| RFC 5869 Case 1 OKM | `3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865` |
| master | `popopx-suite-channel-test-master-key` |
| alice identity_fp | `597bba543b97bcfcb85126e355953205c5df38133cadf666ce65146fecf5f118` |
| session_fp（sid=`scs_deadbeefdeadbeef`） | `44c37033292719936e47001d4c45864260eb331dc864468edf2db154463aa2ac` |
| epoch_fp（epoch=1） | `92ea2413412fad563a17649a1415ef90c8f5108a2a74c3ed53fe0105654c3558` |

## 3. 承诺：库中只有指纹

持久化列只存 `sha256(key)` 的 64 位十六进制**指纹**（identity/session/epoch/responder 四类），
不存在任何 `*_key` 列（E2E 以 `PRAGMA table_info` 断言）。指纹用于：

- 双方不经明文交换即可核对派生结果一致（`master_secret_mismatch` 反例已测）；
- 审计与排障不接触密钥本体。

指纹是**不可逆承诺**，但它仍是密钥的低熵风险面——不要对指纹做字典攻击防护承诺。

## 4. 状态机

- 会话：`active → closed | revoked | expired`。TTL 60 秒至 30 天；到期在读取时惰性落库为
  `expired`，此后 `session_inactive`（401）。
- epoch：`active → retired → revoked`。`retired` 可派生；`revoked` 立即拒绝
  （`epoch_revoked`）。
- 关闭会话即吊销其全部 epoch（无论 `revoke` 标志）；`revoke=True` 额外把会话状态记为
  `revoked`（否则 `closed`）。此后派生得 `session_inactive`。（已关闭会话的 epoch 全为 revoked，
  E2E 以 `close revoke=True` 断言。）
- 吊销**优先于**退休：撤销态一旦写入不可回到可派生。

## 5. 轮换与吊销的诚实边界

- 轮换：`rotate` 生成 epoch n+1 并把它置 `active`，旧 epoch `retired`；调用方拿到新指纹。
- 吊销：网关拒绝为被吊销 epoch 再派生/返回密钥，并拒绝以其登记新会话状态。
- **网关无法回收已交付的密钥**：任何此前拿到 epoch_key 的一方仍能解密其持有的旧密文。
  吊销阻止的是"后续派生与状态推进"，不是"历史明文召回"。这是协议语义，不随实现改变。

## 6. 威胁模型

范围内（有测试/机制支撑）：

| 威胁 | 机制 |
|---|---|
| 数据库文件/备份被窃取 | 密钥不落库，仅指纹；master 在环境变量 |
| 跨主体密钥复用 | identity 层按 principal + 域盐分离 |
| 会话间密钥复用 | session 层以 sid 为盐 |
| 旧 epoch 无限期有效 | 轮换 + 吊销状态机，revoked 终态 |
| 派生实现漂移（跨语言） | CryptoKit oracle 与 Python 钉死同一组向量 |

范围外（明确不防护）：

- 运行时主机被控、`SUITE_CHANNEL_SECRET` 泄漏、端点恶意软件；
- 元数据与流量分析（会话元数据按设计持久化）；
- 已交付密钥持有者的历史解密（见 §5）；
- 任何"绝对零知识"性质的宣称。

## 7. 线缆兼容性

- 本协议只新增 `/api/v1/suite/channels*` 端点，不改动既有 ECO/频道信封的任何字节；
- iOS CryptoKit 侧可用 `HKDF<SHA256>.deriveKey` 直接复现 §2 公式；
- 复跑命令：

```bash
# Python 侧（RFC 向量 + 分层派生）
cd gateway && ../.venv/bin/python -m app.main --self-test   # suite.channel 组
# E2E：派生一致、轮换、吊销、指纹无密钥列
cd gateway && ../.venv/bin/python -m pytest tests/test_suite_e2e.py -q
# CryptoKit 侧（macOS + Xcode 工具链）
swift official_tools/suite_channel_oracle.swift
```

## 8. 版本化规则

- 域盐字面量含 `.v1`；任何盐或 info 变更都必须是 `.v2` 新命名空间，禁止原地改；
- epoch 编号语义、状态机词汇属于线缆契约，变更需人工评审；
- 新增通道种类（当前 `user_service`/`service_service`/`private`）不改变上述派生公式。
