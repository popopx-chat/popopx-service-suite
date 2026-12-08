# 预发基础设施就绪评估

- 读取时间（UTC）：2026-12-07T18:04:30Z
- 仓库：`popopx-chat/popopx-service-suite`
- 基线 HEAD：`5a06914f0dbe63f805d87eb254d4d26c7e9f5380`（PR #3 最终 head）
- 本文件位于独立审计分支 `audit/readiness-2026-12-08`，不改变 PR #3 head。
- 结论：**`BLOCKED_STAGING_PREREQUISITES`**（2026-12-08 更新；基础设施缺口仍有效）

> **2026-12-08 更新：治理前置已完成；预发基础设施仍未就绪。**
> D1 已签署，PR #3 合并为 `aeb4fda`，PR #2 合并为 `be15e0a`；但 GitHub Environments
> `total_count=0`、secrets/variables 均为空、仅 `.github/workflows/ci.yml`。因此结论仍为
> `BLOCKED_STAGING_PREREQUISITES`，阻塞原因仅为预发基础设施与验收项。

## 1. 只读检查结果

| 项目 | 实测 | 状态 |
|---|---|---|
| GitHub Environments | `[]` | 缺 |
| Actions secrets（仅存在性） | 无 | 缺 |
| Actions variables | 无 | 缺 |
| 部署 workflow | 仅 `.github/workflows/ci.yml`；无 staging 部署 workflow | 缺 |
| 预发主机/集群/区域/环境标识 | 无；`STAGING_EXECUTION_REQUEST.md` 对应字段仍“待填写” | 缺 |
| 部署负责人/窗口 | 无 | 缺 |
| 隔离的预发配置实例 | 无 | 缺 |
| 预发专用 secrets 来源 | 无（repo/Environment 均空） | 缺 |
| 测试商户 sandbox 凭据 | 未提供 | 缺 |
| relay/node 测试对象与连接配置 | 未提供 | 缺 |
| 预发数据库与备份目标 | 无 | 缺 |
| 备份恢复演练方式 | 有运行手册 `docs/operations/BACKUP_AND_RESTORE.md`，但无目标环境可执行 | 部分（仅文档） |
| 监控/日志/告警端点 | 无 | 缺 |
| 回滚版本/执行人/恢复流程 | 无具体版本与责任人；仅有通用升级/恢复文档 | 缺 |
| 预发与生产隔离证据 | 无（生产侧也未配置） | 缺 |

## 2. 仓库内已有但不等同于环境就绪的资产

- `docker-compose.yml`：面向 Ubuntu 22.04 的编排模板，`gateway` 镜像本地构建为 `popopx-service-suite-gateway:1`；未指定预发主机或镜像仓库。
- `gateway/Dockerfile`：构建文件；无 CI 镜像发布 workflow。
- `install_macos.sh` / `install_ubuntu22.sh`：宿主安装器（launchd / systemd），但未提供预发目标主机、账号或窗口。
- `docs/operations/BACKUP_AND_RESTORE.md`：备份与恢复步骤手册；无实际数据库、备份目录或凭据。
- `docs/operations/DEPLOYMENT_SECURITY.md`：部署安全边界说明；不是环境配置。

以上资产只能作为部署方式参考，不能证明存在真实、隔离的预发环境。

## 3. 解除阻塞所需的最小清单

1. 预发 GitHub Environment（或等价受控部署目标）及环境标识。
2. 预发主机/集群、区域、SSH/部署入口（由所有者控制，不在仓库中写明文）。
3. 预发专用 secrets（数据库、网关、测试商户 sandbox、relay/node 连接等）来源与最小权限说明。
4. 测试商户 sandbox 账号与支付回调配置（不得使用生产凭据）。
5. relay/node 测试对象、地址与测试方式。
6. 预发数据库位置、备份目标、`.backup` 与 `PRAGMA integrity_check` 执行方式。
7. 备份恢复演练的可执行步骤与验证标准。
8. 监控、日志、告警端点与责任人。
9. 回滚目标版本（含镜像 digest/commit）、执行人与步骤。
10. 预发与生产在凭据、网络、数据库上的隔离证据。

## 4. 本轮未执行

- 未创建 GitHub Environment，未生成任何假凭据或占位变量。
- 未把本地安装、GitHub Actions runner 或临时容器当作预发。
- 未构建/部署预发，未触碰数据库，未执行迁移。
- 未因任务书声明预发已获授权而跳过环境核验。

## 5. 状态

**`BLOCKED_STAGING_PREREQUISITES`**

D1 签署、非作者批准与 PR #3/#2 合并均已完成；当前阻塞仅剩预发基础设施与验收项，不能以本地环境或空配置替代。
