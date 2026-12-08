# BACKUP AND RESTORE — POPOPX Service Suite

- 对象：`POPOPX_DB_PATH` 指向的单个 SQLite 文件（WAL 模式）及其备份。
- 本文的"备份"指**经过 `PRAGMA integrity_check` 验证的在线副本**；未验证的 `cp` 不算备份。
- 备份与主库同等敏感：包含 pairwise 会话秘钥密文、联系人、计费台账。备份文件权限
  必须 `0600`，备份目录 `0700`，跨主机传输前加密。

## 1. 代码提供的保证

`Database.backup_to(destination)`（`gateway/app/database.py`）：

- 使用 SQLite 在线 backup API（对运行中的 WAL 库一致）；
- 目标以 `O_CREAT|O_EXCL` 创建（**拒绝覆盖**已有文件），失败时删除半成品；
- 复制后执行 `PRAGMA integrity_check`，结果必须为 `ok`，否则抛错并删除目标；
- 最终 `chmod 0600`；
- 迁移路径上的 `_backup_before_migration()` 复用同一套逻辑，命名
  `<db>.pre-migration-v<N>-<UTC>.bak`。

已验证：`app.database` 自检（129 项）覆盖"升级写一个预迁移备份、备份 integrity ok、
权限 0600"；pytest `test_security_hardening.py` 覆盖 `backup_to` 的 0600/完整性/拒绝覆盖。

## 2. 每日备份（推荐）

环境：`POPOPX_ENV_FILE` 指向与生产相同的 env 文件；备份目录与数据库目录分离。

```bash
#!/bin/sh
set -eu
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="/var/backups/popopx-service-suite/gateway-${STAMP}.db"
export POPOPX_ENV_FILE=/etc/popopx-service-suite/env

cd /opt/popopx-service-suite/gateway
./venv/bin/python - "$DEST" <<'PY'
import sys
from pathlib import Path
from app.config import load_config
from app.database import Database

config = load_config()
Database(Path(config.db_path)).backup_to(Path(sys.argv[1]))
print("verified backup:", sys.argv[1])
PY

find /var/backups/popopx-service-suite -name 'gateway-*.db' -mtime +30 -delete
```

- 该脚本可在服务运行时执行；`integrity_check` 失败会非零退出（`set -e` 传播）。
- 保留期（示例 30 天）与异地副本策略由运维决定；至少保留"上一个已知良好版本 + 1"。
- 若必须用纯 `sqlite3` CLI：

```bash
sqlite3 /var/lib/popopx-service-suite/gateway.db \
  ".backup '/var/backups/popopx-service-suite/gateway-$(date -u +%Y%m%dT%H%M%SZ).db'"
chmod 600 /var/backups/popopx-service-suite/gateway-*.db
sqlite3 /var/backups/popopx-service-suite/gateway-<stamp>.db 'PRAGMA integrity_check;'
```

## 3. 恢复步骤（生产）

1. **停服务**：Ubuntu `systemctl stop popopx-gateway`；macOS
   `launchctl bootout gui/$(id -u)/com.popopx.gateway`（以安装器打印的标签为准）。
2. **留存现场**（不要直接删）：把现有 `gateway.db` 与 `gateway.db-wal`/`-shm`
   改名移走，保留一份用于事后分析。
3. **放回备份**：`cp <backup> /var/lib/popopx-service-suite/gateway.db`；
   确认没有残留的旧 `-wal`/`-shm`（它们属于旧库，会让 SQLite 回放错误日志）。
4. **权限**：`chown popopx:popopx gateway.db && chmod 600 gateway.db`。
5. **启动前验证**：
   `sqlite3 gateway.db 'PRAGMA integrity_check;'` → `ok`；
   `PRAGMA journal_mode;` → `wal`（首次打开后自动恢复）。
6. **启动服务**，然后跑 PRODUCTION_SECURITY_CHECKLIST 第 7 节的只读探针。
7. **确认数据**：抽一条联系人/一张卡片/一笔账单核对时间与数量；检查日志中
   `outbox: recovered N stale in_flight row(s)`（恢复点之前崩溃的领取会被重排）。

## 4. 恢复演练（每季度至少一次）

在**隔离环境**（另一台机/临时目录）执行：

```bash
cp gateway-<stamp>.db /tmp/restore-drill.db && chmod 600 /tmp/restore-drill.db
sqlite3 /tmp/restore-drill.db 'PRAGMA integrity_check; PRAGMA user_version;'
POPOPX_ENV_FILE=<staging env> POPOPX_DB_PATH=/tmp/restore-drill.db \
  ../venv/bin/python -m app.main --self-test   # 数据库组必须通过
```

恢复演练以"能用恢复点启动服务并回答 `/healthz`"为通过标准；只跑 integrity_check
不算演练。

## 5. RPO/RTO 与残余风险

- RPO = 备份间隔（示例每日 02:00 UTC；关键变更前加一次手动备份）。
- RTO ≈ 停服 + 拷贝 + 启动（分钟级，取决于备份大小与主机）。
- 残余风险：
  - 备份与主库同盘：磁盘故障同时丢失 → 必须异地/异盘。
  - 备份包含明文业务列（联系人等），泄露等价于数据库泄露 → 加密传输与存储。
  - 备份在迁移前生成，但**不是**数据库快照隔离：高写入场景下与"迁移起点"存在
    轻微时间差；迁移本身有事务保护，备份用于回滚到迁移前，不用于逐字节对照。
