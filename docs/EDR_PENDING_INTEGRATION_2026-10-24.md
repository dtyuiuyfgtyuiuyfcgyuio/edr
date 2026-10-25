# EDR 中断增量集成与验收（2026-10-24）

本轮先核对聊天交接、现有源码及交付记录。下午已验收的 TLS 与 VM 辅助脚本不重复实现；继续晚间中断的 NTLM 4776，并收口已有 IOC sweep 和只读 triage 增量。所有子代理使用 GPT 6 Luna，最多同时三路；主代理负责共享接线、复核和最终门禁。保留原脏工作区，没有提交、推送或发布。

## 实现

- **NTLM 4776**：严格校验 Security-Auditing provider、Security channel、Version 0、System/EventData 范围、字段冲突、原生时间及 uint64 RecordID。PackageName、TargetUserName、可选 Workstation 与 HexInt32 Status 映射为凭据验证事件；提供方 PID 只保留元数据。缺失原生时间的记录保留 collector-time provenance，但不进入此时间关联。
- **有界关联**：默认 `ntlm_validation.enable=false`；启用时还需 Security 采集。60 秒内 12 次失败、5 账户触发 EDR-542，首次达标后 120 秒内其中一个账户验证成功触发 EDR-543；均 medium/alert、T1110.003。失败每来源 300 秒最多一次、成功每账户每轮一次。来源按规范化日志计算机与工作站隔离；成功记录保留前次聚合的 ID、时间和计数快照。1024 来源、8192 失败观察及额外 8192 条记录去重缓存，容量淘汰在 heartbeat 中显式标记覆盖受限。
- **磁盘 IOC**：接入显式 `--ioc-scan <path>` CLI、正式构建及 CTest。SHA-256 复用 Windows BCrypt；按同一只读句柄核对文件身份、大小和时间，限制文件数、目录数、深度和文件大小。默认拒绝重解析祖先和条目；DFS 保持活动子树与根路径祖先句柄，拒绝并发写入/删除共享，防止检查后被替换为 junction。输出明确记录错误和容量截断，报告写入/flush/close 失败返回非零。
- **只读 triage**：正式接入 native 构建，补齐 admin-only 的进程与连接 GET、文件 POST 路由及客户端严格响应校验。只读调用不依赖破坏性动作开关，不自动重试；原生不可用或拒绝返回 503，审计失败保留 `audit_written:false`。控制台仅记录有界摘要，追加失败标记 `console_audit_written:false`。原生审计配对保持串行，不清除待完成的破坏性动作状态。

## 验证证据

本轮统一证据目录：`build-edr-pending-20261024/`。命令、时间和实际退出码分别保存在 `*-result.json`；原始失败与修复后的运行分开留存。

| 验证 | 已核对结果 | 证据 |
| --- | --- | --- |
| 隔离 Release 构建 | MSVC 14.44、SDK 10.0.22621.0、Ninja、EDR_IMONITOR=OFF，最终退出 0 | `build-final-ctest.log`、`build-final-ctest-result.json` |
| 完整 CTest | 90 项：89 通过、1 权限跳过、0 失败，退出 0；84.57 秒 | `ctest-final.log`、`ctest-final-result.json` |
| 八项功能门禁 | 8/8；包含解析、检测、XML→总线→生产规则→JSONL、负载快速回归、产品开关、IOC CLI/core、原生 triage | `targeted.log` |
| 控制台 | 252/252、0 失败、0 跳过；含 triage client 与路由正反例 | `console.log`、`console-result.json` |
| 只读 MCP | 29/29 | `mcp.log` |
| VM 辅助脚本 | 16/16，仅子进程边界与主机临时文件；没有 VM 执行 | `vm.log` |
| 既有凭据/网络产品矩阵 | disabled/security/defender/both 四组通过，旧 EDR-539/540/541 与原 EDR-001/004 保持 | `matrix-final.log`、`auth-network-product-results.json` |
| Agent 配置 | Cursor/Codex 各 38 个，差异为空；9 项回归通过 | `agents.log`、`agent-tests.log` |
| README 与空白 | 同步和 diff-check 退出 0；源码事实重新扫描为 536 规则、36 采集器、168 检测器、10 解析器、250 测试源 | `readme.log`、`whitespace.log` |
| 新增文件与源码稳定性 | 24 个新增实现/测试/文档的 no-index 空白检查通过；验证窗口内产品源码无变化，文档收尾独立记录 | `added-whitespace-results.json`、`source-stability.json` |

NTLM 产品测试另验证四组 Security/检测开关组合、非法配置拒绝、两条新规则恰好各一次，以及提供方 PID 和行为 PID 分离。IOC CLI 回归实际调用产品 exe，验证匹配/报告、相对及多根目录、数值范围、模式冲突、扫描上限、非法情报和报告输出失败。

最终机器可读汇总为 `build-edr-pending-20261024/validation-summary.json`。独立 Luna 代码复核确认两项 IOC 目录竞态修复闭环，没有新的重要发现；另一名 Luna 验收审计逐一复核最终构建、90 项 CTest、控制台/产品矩阵、文档门禁、源码快照与现场边界，结论为本地门禁通过、VM 现场仍未覆盖。复核记录保留在同目录 `review.md`。

### 60 秒负载与输出失败

`build-edr-ntlm-load-20261024/full-run.log` 记录真实 60 秒调度，6000 次 Push、速率 99.996/s，全部接受和消费；dropped/overflow/consumer_failed/abandoned 均为 0，结束时 pending/in-flight 为 0。生产规则产生 500 条 JSONL 告警，Push 到持久化 P95 为 **3.690ms**、最大 **10.778ms**。`ntlm_validation_load_results.json` 标记 `full_sixty_second_run=true`；延迟原始数据位于 `ntlm_validation_load_latency.csv`。

主代理用控制台真实验链实现独立读取负载账本，`load-chain-verification.json` 为 valid=true、total=500、legacyPrefix=0、issues=[]。AppendFunction=false 故障注入明确得到 writable=false、writeFailures=1、chainSequence=0、文件 0 字节。CTest 内负载门禁运行单独的 2 秒 `--quick`，不将其计作完整 60 秒测量。

### 首轮失败及修复

- `build.log`：首轮原生链接暴露 native 测试目标遗漏 `iphlpapi`，导致 GetExtendedTcpTable/GetExtendedUdpTable 未解析；补齐链接后最终构建通过。
- `ctest.log`：首轮 90 项为 88 通过、1 权限跳过、1 失败。失败是 Security 订阅期望集合漏列新增 4776；保持实际 26 项订阅，补齐测试期望，没有放宽解析或跳过测试。
- `auth-network-matrix.log`：复用旧矩阵时报告输出目录尚未创建而报 ENOENT；改为本轮证据目录后四组产品结果通过，未覆盖旧交付日志。
- 独立代码复核发现 IOC 目录标签检查后可能被变更为 junction，以及显式 root 的祖先可能包含重解析点；通过 DFS 子树 pin、祖先逐段 pin 与禁止写/删除共享修复。确定性回归在匹配回调里尝试写开祖先，确认 ERROR_SHARING_VIOLATION；不依赖符号链接权限。
- 原生 parser 和 detector 均保留 RED/GREEN 证据：前者 7 场景，后者 11 场景，日志位于各自 `build-edr-ntlm-parser-20261024/`、`build-edr-ntlm-detector-20261024/`。

## 现场与覆盖边界

`vm-preflight.json` 记录本轮实际执行 `Get-VM -Name sandbox-w11` 返回权限不足，当前令牌未提权。因此没有在 VM 中创建账户、调整审计策略、触发真实 NTLM 验证或部署驱动/服务；VM N1/N2 现场验收仍未验证。原生 XML 交付、HTTP 路由、平台采集和客户端边界分别有测试，但没有将它们描述为已跑通管理员命名管道与 VM 的现场端到端测试。

隔离目录里的 junction/symlink 创建在本机受限，测试明确打印 skip；常规重解析标签的运行分支不作为本轮已覆盖事实。祖先句柄共享竞态的确定性测试已实际执行。现有 quarantine 原生测试仍需权限，单独计为跳过。

本轮未增加外部依赖；采用已有 EventBus/RuleEngine/Alerter/jsonlite 及 Windows WinEvt/BCrypt/IP Helper。上下文恢复时 MemoraX 命令发生 UV_HANDLE_CLOSING 运行时崩溃，任务范围由聊天记录和当前交付/源码交叉核实，不据检索失败推断“没有剩余任务”。历史规则 ID 和评分提示仍为非阻断警告，未宣称零警告。

原生语义参考 [Microsoft 4776 文档](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776) 与 Context7 读取的 [Windows Server 审计配置](https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration.md)。凭据验证成功不等于完成登录，来源工作站不等于来源 IP。
