# 检测窗口、订阅交付与历史证据读取

日期：2026-10-25。本批是在已有能力上的增量修复，按当前源码和测试复现选题。保留进入任务时的 triage、响应通道、Sigma、事件轮转及其他未提交工作；未提交、推送或发布。

## 审查与优先级

先检查 AGENTS、dirty 状态、README、源码结构、TODO、近期交付和原有测试。原始磁盘读取、NTLM 4776、IOC 扫描与回溯狩猎已经存在，不重复实现。优先级和文件所有权见[计划](superpowers/plans/2026-10-25-edr-detection-delivery-history.md)。

最初三名代理的派发参数虽写 `gpt-6-luna`，默认角色实际覆盖成了 Astra。用户指出后停止旧代理，以允许模型设置的 worker 角色重建三名实现代理与一名只读审查代理；本地会话 `turn_context.model` 对这四名均核实为 `gpt-6-luna`，证据在 `model-verification.json`。Luna telemetry 拥有 Sysmon collector 与专属测试；Luna detection 拥有两个检测器及专属测试；Luna console 拥有历史读取模块及专属测试。主线程拥有 CMake、跨层集成测试、审查、文档和最终验收。

## 本批交付

- **Sysmon 交付与可观测性：** 区分 timeout 与 exhausted；重置后立即复查覆盖 drain/reset 竞态；wait/next/reset 的真实错误终止本次拉取并标记 degraded。持续批次可以停止，显式 restart 重置本次失败状态，累计计数保留。复用通用 collector health counters，不新增配置或公共事件字段。
- **端口扫描：** 每个端口独立记录最近时间；窗口内乱序不倒退水位、超过窗口的样本不复活旧证据。每个目的地址独立布防，低于阈值后可识别下一轮。进程键使用配置容量，每键最多 256 个目的地址、每地址最多 256 个端口，超限淘汰旧证据会影响覆盖。保留原有 PID/镜像键与 EDR-294（T1046）。
- **PowerShell 关联：** 可靠父进程身份隔离 PID 重用实例；精确 PID/创建时间允许同端点跨来源关联，不透明身份另按来源分组。弱 PPID/镜像只与弱分组关联，PID 重用仍是该分组的限制。保留 EDR-300、原有开关与告警动作。
- **历史摘要与一致性：** 持久化记录只返回 13 个经验证字段，外来 matches、嵌套数据及路径不会原样扩展到响应。修复窗口精确落在行首时丢失有效记录的问题。短读、并发追加、改写或同名路径替换显式失败，不以空或部分记录表示成功。只有首次打开 ENOENT 视为空历史。

没有新依赖、采集器、检测器、检测规则或破坏性动作；复用 Windows WinEvt、既有 EventBus/RuleEngine 和 Node 文件接口。详细字段和适用边界见 CODE_WIKI 对应章节。

## 基线与证据

统一证据目录：`.omo/evidence/edr-next-20261025/`；独立构建树：`build-edr-next-20261025/`。构建使用 MSVC 14.44、SDK 10.0.22621.0、UTF-8、Ninja、Release、EDR_IMONITOR=OFF。

进入任务时原二进制 unrestricted CTest 共 95 项，94 通过、1 跳过、0 失败；`edr_quarantine_restore_native_tests` 的权限跳过独立列明。受限令牌第一次运行的注册表、ACL、网络 API 失败保留在 `baseline-ctest.log`，恢复权限后 `baseline-ctest-unrestricted.log` 通过。并发开发期间的 `baseline-console-complete.log` 包含 console 代理新写出的真实 RED 测试，不当作未修改代码的基线或最终结果。

## 现场边界与下一阶段

本批不操作 VM、安装驱动、改变审计策略或执行真实响应。此前文档中的 Sysmon9 现场零交付观察与本次确定性 timeout 回归是不同证据；测试通过不证明已定位或修复原 VM 故障。现场复验需要对齐订阅启动、触发与读取窗口，并记录本批新增健康计数。

Windows pull subscription 的结果耗尽与超时处理依据 [Microsoft 订阅文档](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events)和 [EvtNext API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtnext)。

## 最终验收

| 检查 | 最终结果 | 证据 |
| --- | --- | --- |
| 独立 Release 构建 | 退出 0；初次全量及最终修改模块重编/链接均成功 | `initial-build-result.json`、`final-build.log`、`final-build-result.json` |
| 完整 CTest | **98 项：97 通过、1 权限跳过、0 失败**，39.97 秒 | `final-ctest.log`、`final-ctest-result.json` |
| 新增三项 native CTest | Sysmon collector、检测器窗口/身份、原生 XML→EventBus→生产规则均通过 | 完整 CTest 中 13 / 14 / 90 项 |
| Sysmon 独立专项 | **9 场景 failures=0**：timeout 后交付、超时停止、wait/next/reset 失败、reset 竞态、连续批次停止、多批次交付、失败后同对象重启 | `.omo/evidence/edr-next-20261025-luna-telemetry/run.log` |
| 历史摘要与快照 | **17/17**；含完整行边界、短读、并发追加、同长度同名路径替换 | `.omo/evidence/edr-next-20261025-luna-console/console-history.log` |
| 控制台 | **301 项：300 通过、1 跳过、0 失败** | `final-console.log`、`final-console-result.json` |
| 真实原生响应通道集成 | CTest 为该测试设置新构建的 EDR_BIN，正式运行通过；独立 Node 全量未设置该环境变量时跳过该项 | CTest `edr_response_channel_integration_tests` |
| 生产检测规则专项 | `edr_native_tests --detection-rules` 退出 0 | `final-detection-rules-corrected.log`、对应 result JSON |
| MCP / 角色配置 | MCP **29/29**；代理定义 **38/38**、无模型/解析差异，配置回归 **9/9** | `mcp.log`、`agents.log`、`agent-tests.log` |
| 独立代码审查 | 最终无阻断；采纳并修复 reset 竞态，核实精确进程身份跨提供方的契约 | `review-independent.md` |
| 文档 / 空白 / 源码稳定性 | README 同步、diff whitespace 通过；验证窗口 **1180** 文件哈希 `changes=[]` | `readme.log`、`whitespace-exit.txt`、`source-stability.json` |

`edr_quarantine_restore_native_tests` 的权限跳过不计入 97 项通过。原生响应通道集成使用只读 triage，不作为破坏性响应或真实 Sysmon 来源证明。README 重新扫描的当前事实为 537 条规则、249 项 ATT&CK 技术、36 个 collector、168 个 detector、10 个 parser、254 个测试套件源文件；测试源数量与 CTest 注册数量分开统计。

## 失败驱动的修正与复核

1. 旧端口集合在连续流量下跨窗口误累计，RED 定位到持续滑窗用例；逐端口时间与重新布防后通过。主审查要求补跨键窗口内乱序以及目的地址容量约束，已实现并验收。
2. 原生集成测试最初给不同子进程复用了同一 ProcessGuid，被 EventBus 正常按实例去重，导致正例只交付一条。修复测试为每个子进程分配唯一 GUID，保留生产去重行为。
3. 初版历史摘要校验错误地要求 missing_file 的 ioc_count 为 0，并约束固定 ID 前缀。按真实生成器和历史兼容契约修正；畸形记录仍整条拒绝，未补造默认值。
4. 独立审查复现 Sysmon 空结果到 ResetEvent 间的新通知竞态；旧实现该专项交付 0，修复后交付 1，覆盖重置后的立即复查。另补当前运行失败锁存与显式 restart 的区分。
5. 审查曾提出精确 `pid@creation` 需按来源分隔；对照现有身份契约后撤回，原因是同端点精确 PID/创建时间表示同一物理进程。主集成测试补跨提供方同实例正例，不透明身份仍分隔。
6. 主代理首次从仓库根运行旧检测专项，因该历史入口使用 `..\\rules\\rules.json` 而失败；从构建目录执行后通过。保留初次日志，未修改生产规则或测试来掩盖路径错误。

本批已识别且具备本地确定性复现的缺口均完成修复、独立审查和集成验收。下一阶段现场复验应对齐 Sysmon 订阅与触发时间，并使用新增计数定位真实等待、拉取、重置或队列环节；此前驱动/Verifier 与来源配置的现场验收沿原记录单独处理。本批未将新增事件家族、完整弱身份迁移或全仓库正确性当作已完成能力。
