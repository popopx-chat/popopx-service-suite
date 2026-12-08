# CRYPTOGRAPHY REVIEW — POPOPX Service Suite

- 范围：vault（静态加密）、渠道信封（Ed25519 + ChaCha20-Poly1305）、H5 签名、
  卡片审计 seal、opaque invite link 编解码、跨实现 fixture 校验。
- 方法：读源码 + 运行仓库内可执行断言（`python -m app.main --self-test`，2026-12-07
  实测 wheeled **3516 / 40 组**、wheel-less **3307 / 37 组**）+ pytest 158。
  没有真实密钥、生产数据库或外部服务参与。
- 本轮修改过的密码学相关代码：`gateway/app/vault.py`、`gateway/app/crypto_service.py`、
  `gateway/presets/official_channel/__init__.py`、`gateway/app/main.py`（migration CLI 与
  Gateway 接线）。

## 1. Vault（静态加密）

| 项 | 取值 | 说明 |
|---|---|---|
| 算法 | ChaCha20-Poly1305（AEAD，96-bit nonce，128-bit tag） | `cryptography` wheel 惰性导入 |
| 密钥派生 | HKDF-SHA256，salt `popopx.vault.hkdf.v1`，info `popopx.vault.chacha20poly1305.v1`，输出 32 B | 每把原始钥派生一次并缓存 |
| 原始钥 | 32 字节；hex（64 字符）或 base64 均可 | `parse_vault_key` 拒绝其他长度 |
| AAD | `popopx.vault.v1\|<table>\|<column>\|<subject>` | 绑定行/列/主题，密文搬行后解不开 |
| 密文格式 | `vault2:<key id>:<b64url(nonce‖ciphertext‖tag)>` | key id = SHA-256(原始钥) 前 16 hex（公开指纹，不是秘密） |
| 旧格式 | `vault1:<blob>`（无 key id） | 读侧按 active→old 顺序尝试 ring 中每把钥 |
| 空值 | 空串/`None` 原样保留 | 多列用 `''` 表示"未配置"，加密空串会改变语义 |
| 失败姿态 | fail-closed | 没有钥能打开 → `VaultError`；绝不以明文回退覆盖 |
| 未配置钥 | `SecretBox(enabled=False)` 读写直通 | 仅限开发；生产拒启（security_checks） |

轮换与迁移（`migrate_secrets`）：

- `vault1:` 或旧 key id 的密文被"开→重封"，计入 `rotated`；已由 active 钥封的计入
  `skipped`；打不开的计入 `errors` 且**不写回**（fail-closed），报告中最多列 20 条
  `table.column + reason`，不含秘密值。
- 写回使用 `_compare_and_set`（旧值相等才 UPDATE），避免与在线写入互相覆盖。
- `--migrate-dry-run` 执行全部解密/重封计算但不落盘；真执行前自动创建
  `<db>.pre-vault-migration-<UTC>.bak`（`backup_to`：`integrity_check` 必须 ok，`0600`，
  不覆盖已有文件）。
- 移除旧钥后无法打开的密文是**预期行为**：ring 只保留仍需要读的钥。

已知边界（如实记录）：

- key id 是公开指纹，作用仅是选钥；它不提供机密性。
- `vault1:` 无 key id，只能用"试开"判别；ring 越大尝试越多，但失败仍 fail-closed。
- `migrate_secrets` 不处理用户自定义列；`MIGRATION_TARGETS` 是闭集（7 个表/列对）。

## 2. 渠道信封（消息加密）

- 结构：`protocol=popopx.channel.enc.v1`、`epoch`、`nonce`(12 B)、`ciphertext`(含 16 B tag)、
  `signature`(Ed25519, 64 B)。
- 验签先于解密（`open_envelope` 与 `apply` 同序）：伪造信封在触碰密文前被拒。
- AAD/preimage 绑定 `channel_id + epoch + nonce + ciphertext`（`signing_preimage`）。
- 本轮修复：`open_envelope(..., expected_epoch=None)`。
  - `epoch` 必须为整数（`bool` 被拒绝）且位于 `1..2**31-1`，否则 `epoch_invalid`；
  - 传入 `expected_epoch` 时严格相等，否则 `epoch_mismatch`。
  - 不改变线格式；旧调用方不传该参数时行为不变。presets 的轮换/订阅路径已传当前 epoch。
- 残余风险：调用方若知道当前 epoch 却不传 `expected_epoch`，仍可接受旧 epoch 信封。
  这是 API 兼容性取舍，文档与 docstring 已注明"知道 epoch 的调用方应当传"。

## 3. H5 签名 URL

- `POST /api/v1/verifyH5Auth`：HMAC-SHA256（key = session secret 原始字节），
  `hmac.compare_digest` 比较，避免计时旁路；时间戳双向窗口 300 s
  （`H5_MAX_SKEW_SECONDS`），防止"时钟超前"变相扩大窗口。
- 链接格式由客户端 `PopopxH5Launcher` 定义；服务端 `sign_h5_url` 生成预览时先剥离调用方
  提供的 `popopx_uid/ts/sig` 再重签，卡片作者无法夹带 `sig=`。
- 残余风险（V1，`accepted`）：协议没有 nonce/一次性台账，签名 URL 在 ±300 s 内是 bearer
  语义，被截获即可重放。缓解：300 s 窗口、全站 `Referrer-Policy: no-referrer`、反代对
  `/api/v1/verifyH5Auth` 限流（见 PRODUCTION_SECURITY_CHECKLIST）。
- **V2 已实现（服务端、默认关闭）**：`popopx_nonce`（32 小写 hex）进入签名原文，schema v5
  `h5_auth_nonces` 主键 + `BEGIN IMMEDIATE` 原子消费，重放得 `nonce: replay`；不带 nonce
  时输出与 V1 逐字节相同。开关 `POPOPX_H5_REQUIRE_NONCE`（默认 0）与客户端退役计划见
  `docs/security/H5_AUTH_V2.md`。在 iOS 客户端升级并灰度打开之前，V1 重放风险不变。

## 4. 卡片审计 seal

- preimage：`cardId|title|creditsAmount|timestamp`，本轮对两个自由文本字段做
  `\` 与 `|` 转义（`_seal_field`），消除 `a|b,c` 与 `a,b|c` 同 preimage 的字段搬移。
  生产无写入方（`cards.sig_hex` 当前为 NULL），无兼容性代价。
- `verify_card_seal(..., max_age_ms=None)` 新增双向新鲜度窗口（未来时间戳同样可疑）。
- 诚实标注：该 seal 仅用于服务端审计，手机端不消费；是否启用写入（签名密钥来源、
  轮换后历史封失效、隐私含义）是 `needs-decision`。本轮**没有**偷偷启用；七个问题与
  决策前提见 `docs/security/CARD_SEAL_DECISION.md`。

## 5. Opaque invite link

- HKDF + ChaCha20-Poly1305 封装的 `https://popopx.chat/i/v1/<code>`；格式钥是**公开**的，
  作用是把 `smpN` relay 从预览中隐藏，而不是对有心解码者保密。文档与测试都按此表述。
- `POST /api/v1/invite-links` 忽略调用方 `uri`，只封服务端自己构造的 URI（反钓鱼）。
- 跨实现 fixture：`open_fixture` 在本轮改为 `aad`/`preimage` 缺失即
  `EcoError("fixture_incomplete")`，不再静默跳过比对（原先缺字段时只验证"能打开"）。

## 6. 测试证据

| 组 | wheeled | wheel-less | 覆盖 |
|---|---|---|---|
| `app.vault` | 44 | 13 | key id 格式、vault1 兼容、ring 读、拒绝未知 id、轮换 dry-run 不落盘、旧钥打不开新密文、fail-closed |
| `app.crypto_service` | 76 | 76 | seal 转义/字段搬移、新鲜度窗口、epoch 范围/绑定、fixture 完整性、H5 V1/V2 preimage |
| `app.crypto_service.crypto_self_test` | 11 | SKIPPED | 真实 Ed25519/AEAD 路径 + fixture 往返 |
| `app.opaque_invite_codec.opaque_invite_self_test` | 50 | SKIPPED | 跨语言向量 |
| `app.main.http_self_test` | 93 | SKIPPED | 路由级（含邀请 QR 不含 relay 名） |

wheel-less 的降级是**具名断言**（`VaultUnavailable` / `invite_crypto_unavailable`），不是静默跳过。

## 7. 结论与未决项

- 无发现"设计不可确认"的密码学缺陷；本轮修复（key 版本化/轮换、epoch 绑定、seal 转义、
  fixture 完整性）均有负向测试。
- 未决（需人工确认，未实施）：H5 V2 的客户端升级与开关灰度（服务端已就绪、默认关闭）、
  卡片 seal 启用与密钥来源（决策记录见 `CARD_SEAL_DECISION.md`）、`vault1:` 长期弃用
  时间表（需要先完成一次全量重封并确认无旧钥依赖）。
