# 卡片审计封（card seal）决策记录

状态：**未启用**（`cards.sig_hex` 在生产中始终为 NULL）。
范围：`gateway/app/crypto_service.py::seal_card / verify_card_seal / card_seal_preimage / _seal_field`。
本文回答七个问题，并明确一件事：**服务端审计封 ≠ 客户端真实性验证**；当前没有
任何一方提供后者。

## 1. 安全目标

审计封要证明的是：「这条卡片记录自网关写入后没有被**离线改写**」——例如 operator
直接改 `cards` 表里 `title/credits_amount` 再让排查者相信网关"当初发的是这样"。
它不证明：

- 卡片来自本服务号（那是 `service_id` + relay 身份层的事）；
- 卡片在传输中没有被节点/中继篡改（那是帧层加密与消息认证的事）；
- 手机端看到的卡片经过服务端签名验证（iOS 客户端目前没有签名校验字段，
  `docs/security/CRYPTOGRAPHY_REVIEW.md` §2 已如实记录）。

结论：seal 是**本机数据库的篡改证据**，不是端到端真实性。在未启用状态下，它
**不构成任何保护**，文档与卡片都不得把它描述为"已签名的卡片"。

## 2. 签名密钥来源

设计上（已实现但未启用）：HMAC-SHA256，密钥就是**该卡片的会话密钥**
（`eco_sessions.secret_hex`，即签发 H5 链接的同一份 1–32 字节十六进制秘密），
由 `seal_card(card, secret_hex, credits_amount)` 的调用方传入。`seal_card` 的
docstring 写明语义是"which card body was issued at which moment **under which
session**"。选择 HMAC 而非非对称签名的原因：验证方只有网关自己（审计/排查
工具），没有第三方需要独立验证。

未启用的阻碍：用会话密钥意味着 seal 的有效期绑定在会话上——这正是"under which
session"要表达的，但也意味着"验证历史封"必须先找到当年那只会话的密钥（轮换后
旧密钥不再可得）。需要先决定是否接受这种取证边界（见 §7）。

## 3. 密钥生命周期

若启用，设计如下（当前**未执行**）：

- 生成：随握手产生，`ensure_session()` 生成 `secret_hex`（`new_session_secret`
  → `validate_secret_hex`，1–32 字节）。
- 轮换：`ensure_session(rotate=True)` 换新密钥后，**旧会话签出的封全部不可再
  验证**；`revoke_session` 同理。当前代码里 seal 不带 kid，无法区分"哪个会话
  签的"。
- 销毁：无独立销毁路径；随会话密钥轮换即失效。

因此启用前必须先决定：给 `sig_hex` 绑定会话标识（或 kid），否则一次例行轮换会
把全部历史封变成"看起来被篡改"。

## 4. 客户端验证要求

若要让卡片获得**真实性**（而不只是审计），iOS 侧必须：

1. 卡片帧里携带 `sig` 字段；
2. 客户端用预置/握手获得的验证材料校验；
3. 校验失败时拒绝渲染或显著降级显示。

现状：`Popopx*` 客户端模型没有这个字段，`seal_card` 的代码注释也写明"iOS has
no signature field"。所以即使服务端开始写 `sig_hex`，**现有客户端既不验证也
不显示**，安全收益只存在于服务端排查场景。启用前需要客户端协议升级（破坏性，
需要与 iOS 仓库联动排期）。

## 5. 隐私影响

- `sig_hex` 是卡片敏感字段（id/title/credits）上的 HMAC：拿到数据库的人本来就能
  读到明文，seal 不增加泄露面；但它**固定了**这些字段的原文，妨碍"事后脱敏"式
  清理（改标题会使封失效）。对需要保留审计链的场景这是特性，对需要可擦除的场景
  这是负担。
- 不引入新的 PII 字段；`card_seal_preimage` 只覆盖 `card_id/title/credits_amount/
  timestamp_ms`。

## 6. 失败处理

已实现的语义（启用后生效）：

- 字段转义：`_seal_field` 先转义 `\` 再转义 `|`，`id="a|b",title="c"` 与
  `id="a",title="b|c"` 不再产生相同 preimage（此前可搬移封）。
- 新鲜度：`verify_card_seal(max_age_ms=…)` 双向窗口；`None` 表示不检查年龄。
- 失败即拒绝：`verify_card_seal` 返回 False 时不提供"部分可信"分支。

未决：验证失败后的**产品行为**（告警？隐藏？重建？）需要 operator 决策；本轮不
擅自启用。

## 7. 与现有 Ed25519 通道身份的关系

`make_channel_identity` / `public_key_from_private` 已经提供 Ed25519 非对称能力，
用于频道公钥（`channel_public_uri`）。两者**不要混用**：

| | 通道 Ed25519 | 卡片审计封（HMAC） |
|---|---|---|
| 验证方 | 任何拿到公钥的人（含中继/客户端） | 只有持有密钥的网关 |
| 目的 | 频道身份与密钥交换 | 本机数据防离线改写 |
| 轮换 | 换频道身份，公钥随 URI 分发 | 换密钥即历史封全失效 |

如果将来要做"客户端可验证的卡片签名"，正确方向是用 Ed25519（私钥在网关，
公钥经握手下发/预置），而不是把 HMAC 塞进客户端——那需要把 HMAC 密钥发给每个
客户端，等于没有密钥。

## 决策

**保持禁用**。启用前置条件（全部满足才重新评估）：

1. seal 增加密钥标识（kid）与轮换方案；
2. 明确验证失败的产品行为；
3. 若目标是客户端真实性：先完成 iOS 协议升级，且改用非对称签名；
4. operator 书面接受"历史卡片不可脱敏修改"的隐私含义。

在此之前，任何文档、控制台文案、销售材料都不得把卡片描述为"已签名/可验真"。
