# H5 鉴权 V2：一次性 nonce（服务端兼容实现）

状态：**服务端已实现并通过测试；默认关闭；现有 iOS 客户端无需升级。**
本轮只落地服务端兼容设计与测试，不要求任何客户端改动（用户指令）。

## 1. V1 的残余风险（已记录、已接受）

V1 的 URL 是 `?popopx_uid=…&ts=…&sig=…`，签名只覆盖
`uid=<uid>&ts=<ts>`（`crypto_service.h5_preimage`，镜像自
`PopopxH5Launcher.swift`）。验证只检查：

- `abs(now − ts) ≤ 300`（双向窗口，`H5_MAX_SKEW_SECONDS`）；
- HMAC-SHA256 与 `hmac.compare_digest` 相等。

因此**同一 URL 在 ±300 秒内可以被重放任意次**；日志、浏览器历史、Referer、
截图转发都会延长这条链的暴露面。缓解项（已在清单）：`Referrer-Policy:
no-referrer`、反代限流、H5 页面不加载任何第三方资源。这些都不改变"窗口内可
重放"这一事实，本文件也不把它描述为已解决——V2 是它的解决路径。

## 2. V2 协议

### 2.1 参数

| 参数 | 含义 | 约束 |
|---|---|---|
| `popopx_uid` | 既有 pairwise uid | 不变（`validate_pairwise_uid`） |
| `ts` | unix 秒 | 不变 |
| `sig` | HMAC-SHA256 十六进制 | 64 hex |
| `popopx_nonce` | **新增**，一次性随机数 | 恰好 32 个**小写** hex（16 随机字节） |

参数名用 `popopx_nonce` 而不是 `nonce`：商家页面自己的 `nonce` 查询参数很常见，
不能被误认为本协议的参数。签名 URL 生成器（`sign_h5_url`）会先剥掉已有的
`popopx_nonce`（与 `sig/ts/popopx_uid` 同样处理），防止卡片作者夹带。

### 2.2 签名原文

```
V1: uid=<uid>&ts=<seconds>
V2: uid=<uid>&ts=<seconds>&nonce=<32-hex>
```

V2 是 V1 的字节前缀扩展；**不带 nonce 时输出与 V1 逐字节相同**（自检
`h5_v1_url_is_byte_identical` 固定这一点）。

### 2.3 验证顺序（`EcoService.verify_h5_request`）

1. `POPOPX_H5_REQUIRE_NONCE=1` 且请求无 nonce → `{"valid": false, "reason":
   "nonce: required"}`。
2. 按 uid 查会话；revoked / unknown 的语义不变。
3. `verify_h5_auth(..., nonce=…)`：shape 校验失败 → `nonce: …`；签名不符 →
   `signature: mismatch`；窗口外 → `timestamp: …`。
4. 签名通过且带 nonce → **原子消费**（§3）；已用过 → `nonce: replay`。

响应体形状不变（`ok/valid/reason/service_id`，有效时附 `contact_id/
pairwise_uid/ts_seconds`），HTTP 200/401 不变。

### 2.4 绑定范围与未绑定项

nonce 绑定的是 `uid + ts + nonce` 三元组（由签名覆盖）。**路径仍然不在签名
内**——与 V1 相同，这是客户端协议的既有事实（`PopopxH5Launcher` 只签 uid/ts）。
需要按页授权的商家仍须在验证通过后自行检查页面 entitlement。V2 不改变这条
边界，文档也不假装改变。

## 3. 原子消费（并发重放）

存储：schema v5 新表

```sql
CREATE TABLE h5_auth_nonces (
    nonce        TEXT PRIMARY KEY,
    pairwise_uid TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_h5_auth_nonces_created ON h5_auth_nonces (created_at_ms);
```

消费（`EcoService._consume_h5_nonce`）：

```python
with self.db.transaction(immediate=True) as conn:
    conn.execute("INSERT INTO h5_auth_nonces ...")
    conn.execute("DELETE FROM h5_auth_nonces WHERE created_at_ms < ?", (now-3600_000,))
```

- 主键即并发闸门：`BEGIN IMMEDIATE` 串行化写者，第一个 INSERT 成功，第二个
  抛 `sqlite3.IntegrityError` → `False` → `nonce: replay`。不先查后写，因此没有
  TOCTOU 窗口。
- 保留 1 小时 = 12 × 签名窗口：窗口内不可能出现"库忘了但签名还有效"的 nonce。
- 裁剪与插入同事务：失败的消费不留痕。

测试：`test_h5_v2_nonce_is_accepted_once_and_then_refused`（路由级第一次 200、
第二次 401 replay）；`database` 自检的
`a_duplicate_nonce_is_refused_by_the_primary_key`（DB 级唯一约束）。

## 4. 下发（minting）

`EcoService.h5_url` 仅在 `POPOPX_H5_REQUIRE_NONCE=1` 时生成 nonce 并签名。因此：

- 默认（0）：网关发出的仍是 V1 URL，卡片行为与现状逐字节一致；
- 打开开关后：**新发出的** URL 一律带 nonce，且是**一次性链接**——同一张卡片
  反复点开会在第一次成功后变成 `nonce: replay`。开启前必须让 operator 知道
  这个产品语义变化。

`h5_params_from_url`/`h5_query_params` 保持返回 `(uid, ts, sig)` 三元组不变；
nonce 由调用方单独读取（路由与 H5 页面已各自读取 `popopx_nonce`）。

## 5. 配置与迁移

| 项 | 值 |
|---|---|
| 新环境键 | `POPOPX_H5_REQUIRE_NONCE`（默认 `0`）；`.env.example` 活动键 69→**70** |
| schema | v4 → **v5**：新表 + 索引；v4 步骤现在写 `PRAGMA user_version=4`（此前直接跳到 `SCHEMA_VERSION`，多级升级会跳步） |
| 旧库 | 打开时自动升级；`_backup_before_migration` 先备份（`0600`、integrity_check） |

## 6. 客户端升级与退役计划

**本轮不要求任何 iOS 改动。** 建议的退役顺序：

1. 现在：服务端已支持 V2；开关默认关；V1 行为不变。
2. iOS 升级：`PopopxH5Launcher` 生成 16 随机字节 hex 加入
   `popopx_nonce`，并纳入签名原文（本文 §2.2）。升级是"服务端已就绪、客户端
   择期"，不阻塞在网关。
3. 灰度：把 `POPOPX_H5_REQUIRE_NONCE=1` 打开在一个试点服务号；观察
   `nonce: required` 计数（401 的 reason 已在响应与日志里）。
4. 全量：所有客户端版本覆盖后全量打开；V1 URL 开始被拒绝。
5. V1 退役：保留"无 nonce → 401 nonce: required"至少一个大版本周期，再评估
   删除 V1 分支。

回滚：把开关设回 `0` 即恢复 V1 兼容；已消费的 nonce 行不影响关闭后的行为，
1 小时后自然裁剪。无破坏性数据库回滚（表保留无害）。

## 7. 未验证项（如实）

- iOS 端 V2 客户端尚不存在（本仓库没有客户端代码），因此**没有真实客户端
  端到端**；验证来自服务端测试与自检。
- 商家页面若自带 `popopx_nonce` 参数会被本协议占用（已用 `popopx_` 前缀降低
  撞名概率）；未对真实商家页面做兼容性普查。
- 反代限流与 V2 的关系：V2 使重复点击同链接变成 replay 拒绝，但**首击**的
  暴力猜测仍受限于 HMAC 强度与限流；限流仍属部署责任。
