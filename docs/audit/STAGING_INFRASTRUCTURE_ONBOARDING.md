# 预发基础设施接入清单

- 读取时间（UTC）：2026-12-07T18:14:03Z
- 仓库：`popopx-chat/popopx-service-suite`
- 审计分支：`audit/readiness-2026-12-08`（父提交 `da56a84`）
- 本文件只定义接入项与验收证据，不创建 Environment、不生成凭据、不部署。
- 当前结论：**`BLOCKED_STAGING_PREREQUISITES`**

> **2026-12-08 更新：治理前置已完成；预发基础设施仍未就绪。**
> D1 已签署、PR #3/#2 已合并；但 GitHub Environments `total_count=0`、secrets/variables
> 均为空、仅 `.github/workflows/ci.yml`。因此本文件结论仍为
> `BLOCKED_STAGING_PREREQUISITES`，阻塞原因仅为预发基础设施与验收项。

## 1. 接入清单

| # | 接入项 | 当前实测 | 负责角色 | 配置位置（由所有者控制） | 验收证据 |
|---|---|---|---|---|---|
| 1 | GitHub 预发 Environment | 不存在（`total_count=0`） | 项目所有者 | 仓库 Settings → Environments | `gh api repos/.../environments` 回读 Environment 名称与保护规则 |
| 2 | Environment 保护规则（必需审查者、部署分支、等待时间） | 不存在 | 所有者 / 安全 | 同上 | 回读 required reviewers、deployment branches、wait timer |
| 3 | 预发主机/集群、区域、服务标识 | 未提供 | 运维 | 所有者控制的部署目标 | 主机标识、区域、服务名（脱敏）与连通性验证记录 |
| 4 | 受控部署入口（SSH/agent/API） | 未提供 | 运维 | 所有者控制 | 部署身份可登录/可调用的最小验证记录；不在仓库写明文 |
| 5 | 最小权限部署身份 | 未提供 | 安全 / 运维 | 预发 IAM/账号体系 | 权限清单与最小权限证明；禁止复用管理员 |
| 6 | 预发专用 secrets 来源 | 无 repo/Environment secrets | 所有者 / 运维 | GitHub Environment secrets 或等价受控存储 | 仅回读名称与更新时间，不输出值；证明预发与生产隔离 |
| 7 | 预发配置实例（独立 DB/网关配置） | 不存在 | 后端 / 运维 | 预发主机或配置中心 | 配置实例标识、与生产/本地隔离说明 |
| 8 | 预发数据库位置 | 未提供 | 运维 / 后端 | 所有者控制 | 实例标识（脱敏）、连接方式、权限最小化记录 |
| 9 | 备份目标与保留策略 | 仅运行手册 | 运维 | 备份存储 | 备份路径/桶、频率、保留期、最近一次成功记录 |
| 10 | 恢复演练与完整性检查 | 仅运行手册 | 运维 / 后端 | 预发数据库 | `.backup` + `PRAGMA integrity_check` 执行记录与结果摘要 |
| 11 | 应用回滚目标 | 未提供 | 运维 / 后端 | 版本仓库 / registry | 回滚 commit + 镜像 digest、执行人、回滚验证步骤 |
| 12 | 测试商户 sandbox 账号 | 未提供 | 所有者 / 后端 | 支付服务 sandbox 控制台 | sandbox 账号存在性（脱敏）与测试模式证明；禁止生产凭据 |
| 13 | 支付回调测试端点与密钥 | 未提供 | 后端 / 安全 | 预发配置/环境 secrets | 回调端点、签名验证通过记录；不输出密钥 |
| 14 | relay/node 测试对象与连接配置 | 未提供 | 后端 / 运维 | 预发配置 | 测试对象地址（脱敏）、连接成功与失败路径记录 |
| 15 | 监控、日志、告警端点 | 未提供 | 运维 | 监控系统 | 指标/日志接入证明、告警路由与责任人 |
| 16 | 部署负责人与时间窗口 | 未提供 | 所有者 | 变更记录 | 负责人、窗口、变更单号 |
| 17 | 预发部署 workflow 或受控流程 | 不存在（仅 `ci.yml`） | 运维 / 后端 | `.github/workflows` 或受控脚本 | 指向待部署 SHA 的部署运行记录；不得以本机/runner 冒充预发 |
| 18 | 部署后健康检查与验收 | 未定义 | 后端 | 部署流程 | 健康检查、关键 API/支付回调/备份恢复验收记录 |

## 2. 配置约束

- 所有密钥只进入 GitHub Environment secrets 或等价受控存储；仓库、文档、PR、聊天中不得出现明文。
- 预发凭据必须与生产隔离；不得复用生产 database、支付密钥、relay/node 凭据。
- 不得把本地安装、GitHub Actions runner、临时容器或本机 `docker-compose` 当作预发环境。
- 不得创建空 Environment、占位 secrets 或虚假主机构造“已验证”假象。
- 预发环境标识、主机与入口由所有者控制；Qoder 不探测、不猜测、不访问未知主机。

## 3. 验收顺序（全部满足才解除阻塞）

1. Environment 与保护规则可回读。
2. secrets 仅回读名称，预发/生产隔离可证明。
3. 预发主机、数据库、备份目标、测试商户、relay/node 测试对象齐备。
4. 指定 SHA 部署成功，健康检查通过。
5. 测试商户 sandbox 回调验证通过。
6. 备份与恢复演练通过，`PRAGMA integrity_check` 结果正常。
7. 回滚演练通过（commit + digest 可回退）。
8. 监控、日志、告警与责任人可验证。
9. 部署负责人、窗口与变更记录可追溯。

## 4. 本轮未执行

- 未创建 GitHub Environment，未生成任何假凭据或占位变量。
- 未把本地环境当作预发，未构建/部署预发，未触碰数据库，未执行迁移。
- 未联系或探测任何未知主机；未输出任何 secret 值。

## 5. 状态

**`BLOCKED_STAGING_PREREQUISITES`**

D1 签署、非作者批准与 PR #3/#2 合并均已完成；当前阻塞仅剩预发基础设施与验收项，不能以本地环境或空配置替代。
