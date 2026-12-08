# 生产基础设施接入清单

- 读取时间（UTC）：2026-12-07T18:14:03Z
- 仓库：`popopx-chat/popopx-service-suite`
- 审计分支：`audit/readiness-2026-12-08`（父提交 `da56a84`）
- 本文件只定义接入项与验收证据，不创建 Environment、不推送镜像、不部署。
- 当前结论：**`BLOCKED_PRODUCTION_PREREQUISITES`**

> **2026-12-08 更新：治理前置已完成；生产环境仍未就绪。**
> D1 已签署，PR #3/#2 已合并；但生产 Environments `total_count=0`、secrets/variables
> 均为空、仅 `.github/workflows/ci.yml`。本文件结论仍为
> `BLOCKED_PRODUCTION_PREREQUISITES`；以下基础设施缺口仍是当前有效清单。

## 1. 接入清单

| # | 接入项 | 当前实测 | 负责角色 | 配置位置（由所有者控制） | 验收证据 |
|---|---|---|---|---|---|
| 1 | 生产 GitHub Environment | 不存在（`total_count=0`） | 项目所有者 | 仓库 Settings → Environments | 回读 Environment 名称、保护规则、部署分支 |
| 2 | 生产 Environment 保护（必需审查者、等待时间、分支限制） | 不存在 | 所有者 / 安全 | 同上 | required reviewers、wait timer、deployment branches 回读 |
| 3 | 生产部署身份（最小权限） | 未提供 | 安全 / 运维 | 生产 IAM/账号体系 | 权限清单与最小权限证明；禁止复用管理员 |
| 4 | 生产 secrets 来源与隔离 | 无 repo/Environment secrets | 所有者 / 运维 | GitHub Environment secrets 或等价受控存储 | 仅回读名称与更新时间；证明与预发隔离 |
| 5 | 生产主机/集群、区域、服务标识 | 未提供 | 运维 | 所有者控制 | 主机/集群标识（脱敏）、区域、服务名与连通性记录 |
| 6 | 镜像仓库（registry）与发布权限 | 未提供；当前仅本地镜像 `popopx-service-suite-gateway:1` | 运维 / 安全 | 镜像仓库 | registry 地址（脱敏）、推送权限、镜像可见性 |
| 7 | 镜像 digest 固定与签名/校验 | 无流程 | 安全 / 运维 | CI/发布流程 | 以 digest 而非浮 tag 部署；签名或校验记录 |
| 8 | 生产部署 workflow 或受控流程 | 不存在（仅 `ci.yml`，无部署） | 运维 / 后端 | `.github/workflows` 或受控脚本 | 指向待部署 SHA 的运行记录与审批链 |
| 9 | 生产数据库与迁移方案 | 未提供 | 运维 / 后端 | 生产数据库 | 实例标识、迁移脚本、备份先行、回滚/前滚策略 |
| 10 | 数据库备份目标与计划 | 仅运行手册 | 运维 | 备份存储 | 备份目标、频率、保留期、最近成功记录 |
| 11 | 恢复演练（可执行、已通过） | 仅运行手册，无目标环境 | 运维 / 后端 | 生产等价环境 | `.backup` + `PRAGMA integrity_check` 演练记录 |
| 12 | 回滚目标与执行人 | 未提供 | 运维 / 后端 | 发布记录 | 回滚 commit + 镜像 digest、执行人、验证步骤 |
| 13 | 监控、日志、告警与值班 | 未提供 | 运维 | 监控系统 | 指标/日志/告警接入与责任人、值班表 |
| 14 | 生产支付/回调/外部依赖配置 | 未提供 | 后端 / 安全 | 生产配置/secrets | 生产商户与回调验证记录；禁止 sandbox 凭据 |
| 15 | Release 版本与发布审批记录 | 现有 `v1.1.0`；无新版本决策 | 所有者 | GitHub Releases/变更记录 | 版本号、tag、审批记录、发布说明 |
| 16 | 发布窗口与负责人 | 未提供 | 所有者 | 变更记录 | 窗口、负责人、变更单号 |
| 17 | 部署后健康检查与验收 | 未定义 | 后端 / 运维 | 部署流程 | 健康检查、关键 API、支付回调、监控基线记录 |
| 18 | 生产发布授权（覆盖本次版本与环境） | 任务书声明已授权，但仓库无环境/部署记录可核验 | 所有者 | 审批记录 | 可追溯的书面授权，明确版本、目标环境、执行人 |

## 2. 配置约束

- 生产凭据只能由所有者放入受控存储；仓库、文档、PR、聊天中不得出现明文。
- 生产与预发必须在凭据、网络、数据库上隔离；sandbox 凭据不得进入生产。
- 镜像必须可追溯到 commit，并以 digest 固定；不得直接部署本地构建的浮 tag。
- 不得创建空 Environment、占位 secrets 或虚假主机来“满足”门禁。
- 不得在 D1 未签署、PR 未合并、CI/审查未通过时创建 Release 或部署生产。
- Qoder 不探测、不访问、不修改任何生产主机或数据。

## 3. 验收顺序（全部满足才解除阻塞）

1. Environment 与保护规则可回读。
2. 生产部署身份、secrets 来源与隔离可证明。
3. 主机/集群、registry、digest 固定与签名流程可验证。
4. 部署 workflow 指向待部署 SHA，审批链完整。
5. 数据库迁移与备份先行，恢复演练已通过。
6. 回滚目标（commit + digest）与执行人明确，回滚演练通过。
7. 监控、日志、告警、值班与责任人可验证。
8. 生产支付/回调配置验证通过，且与 sandbox 隔离。
9. Release 版本、tag、发布说明与审批记录齐全。
10. 发布窗口、负责人、变更单与生产授权记录可追溯。

## 4. 仓库内已有但不等同于生产就绪的资产

- `docker-compose.yml`：Ubuntu 22.04 编排模板，本地镜像 `popopx-service-suite-gateway:1`；无主机、registry、digest。
- `gateway/Dockerfile`：镜像构建文件；无 CI 发布/签名/提升流程。
- `install_macos.sh`、`install_ubuntu22.sh`：宿主安装器；需要真实主机与所有者操作。
- `docs/operations/BACKUP_AND_RESTORE.md`、`DEPLOYMENT_SECURITY.md`：运行手册与安全边界，不是已部署能力。
- 现有 Release：`v1.1.0`（Latest，2026-12-05T00:34:31Z），tag 指向 `e5c5395`；本轮未创建新 tag/Release。

## 5. 本轮未执行

- 未创建生产 Environment，未生成/读取/输出任何生产密钥。
- 未创建 tag、未创建 GitHub Release、未构建/推送生产镜像、未部署生产。
- 未联系或探测任何生产主机；未修改生产数据。

## 6. 状态

**`BLOCKED_PRODUCTION_PREREQUISITES`**

D1 签署、非作者批准与 PR #3/#2 合并均已完成；当前阻塞仅剩生产基础设施、发布授权与验收证据，生产接入不得提前执行。
