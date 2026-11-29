# EDR 当前项目全面审查（2026-11-07）

本轮按用户要求先派发 GPT-6 Luna 专项调研，再由主代理交叉核对、复现和统一规划。结论针对当前未提交工作树，不代表已发布版本。产品功能未在本轮改动。

最终记录 **11 项问题/条件风险（3 项 P1、8 项 P2，其中 F07 的文档矛盾在本轮修正）及 7 类验收/交付缺口**，形成 19 项有依赖关系的任务。F01 强制卸载候选在交叉验证中被现有注册标志反证排除，不计为 P0 缺陷。源级确认、受控反例和现场证据分别标注；本轮不修复产品逻辑，其他问题维持后续待办。

## 审查基线与证据边界

- 工作目录 `C:\Users\111\edr`；分支 `codex`；HEAD `8888899787f3d7f6898d62e6becab263fd0c63b5`。初始 `git status --porcelain` 共 203 项，含 dirty `iMonitorSDK` 子模块；保留全部原有改动。
- 起始源码摘要 `01eb98625dc0a3901e2ceaed427c1f609a407032f6e662eaff2944b2c492ded8`；调研中途摘要相同。证据根目录 `.omo/evidence/20261107-comprehensive-review/`。
- 四个 Luna 专项：功能/代码结构/架构；原生可靠性/性能/数据完整性；控制台/测试/CI；驱动/安装/签名/自保护边界。主代理核对生产调用路径、错误出口及最小反例，合并相同根因。
- 覆盖关键生产链和相关测试、配置、构建、部署。没有逐函数形式化证明，没有新的真实 collector、内核 DDI、安装器运行、主机隔离或真实响应验收；没有变更 VM、驱动安装或系统防护配置。
- Codex Security 正式扫描启动失败，工具原文：`Dirty Git submodules are not supported for remediation integrity checks: iMonitorSDK`。未启动替代扫描，未清理子模块。本报告的安全结论来自本地专项源码审查和受控反例，不冒充完整安全扫描。
- MemoraX 查询返回历史线索后以 Node `UV_HANDLE_CLOSING` 断言退出（退出码 1），不据此认定任何当前事实。历史计划只用于定位；11/5 receipt 也只作为历史证据。本轮源码与实测为当前结论依据。

## 已具备能力：避免重复建设

1. 多来源 collector → EventBus → enrichment/detector/RuleEngine → Alerter/Reporter/incident 的生产链已在；`main.cpp` 包含 firewall-tamper、scheduled-task、task-abuse 等检测器的实例化及分派。539 条规则、36 个采集器源文件、170 个检测器源文件是静态数量，不等于现场覆盖率。
2. 三类原生账本已通过 `user/audit_ledger_segments.h` 接入分段 writer、轮转及启动重放；控制台 `audit_chain.js` 可验证分段清单。旧计划“尚未生产接线”在当前树已失效，剩余问题是长期留存、检查点及资源边界。
3. Reporter 已有持久 spool、恢复、稳定项 ID、ACK 之后删除及健康状态，见 `reporter.cpp`、`reporter_spool.*`。不重复规划“增加离线队列”。
4. `host_isolation.cpp` 已采用 WFP 持久 provider/filter、事务和状态读回；旧 netsh 全局阻断/仅内存状态不是当前主实现。保留进程崩溃/重启后隔离并恢复状态的既定要求，剩余是平台与故障现场验收。
5. NONE/WFP 驱动变体已关闭 WDM 热卸载；MINIFILTER/ALL 的 FilterUnload 路径单独评估。SET_POLICY 已为 `FILE_WRITE_ACCESS`；注册表兴趣过滤提前且复用 CM 管理键名，不再重复旧优化。
6. 安装维护已有持久事务、恢复入口、备份与来源校验；保活、自保护、默认 dry-run、响应身份校验、审计前置门控均有实现。真实平台行为另行验收。
7. 控制台已有角色鉴权、生产部署 TLS/密钥检查、同描述符验链快照、查询并发限制、进程索引上限、hunt 读取预算、CSV 公式转义；MCP 已用官方 SDK。CI 已接 Syslog、MCP、Sigma、agent、provenance、installer-maintenance 等门禁。

## 确认问题与条件风险

### F01 候选已排除：不能忽略禁止 service-stop 的注册标志

初审只看 `driver/minifilter_skeleton.c:539,549-554` 忽略 Flags、准备失败返回错误，曾提出强制卸载风险。交叉验证发现 `:574` 已设置 `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP`，安装器 `setup.ps1:242-255` 走显式 `fltmc unload`。

微软明确：该注册标志使 mandatory service-stop unload 请求失败且不会调用卸载回调；`fltmc unload` 是 non-mandatory，回调可拒绝。因此没有证据支持把当前普通 service-stop 路径列为可达的强制卸载缺陷或 P0。来源：[When the FilterUnloadCallback Routine Is Called](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/when-the-filterunloadcallback-routine-is-called)。

此候选保留编号以记录反证，**不计入确认的 11 项问题/条件风险**。真实 DDI、非强制卸载、注册回滚及 fail-stop 行为仍须现场验证；T01 调整为验证现有策略，先遇到新反例再修复，不盲目重写生命周期。

### F02：长期审计留存和可恢复检查点尚未闭环（实现缺口）

**P1。** `user/audit_ledger_segments.h:96-98` 要求 complete 历史并重放全部 sealed 段；`:238-241` manifest 超过 4 MiB 拒绝；`:255-277` 只追加段描述符，不存在 retention/checkpoint/归档裁剪生产入口。当前“不删除旧段”是明确策略，不是数据丢失漏洞，但不能解决长期增长。

`console/server.js:46-47` 及 `console/audit_chain.js:315-334` 对全段总量执行 256 MiB/200000 条验证预算，达到预算后 fail-closed 返回不可用。轮转不会重置这些总预算；因此足够长的历史会使查询不可用，元数据上限最终也会使后续轮转写入失败。尚未测定真实工作负载达到上限的时间，不能据此捏造吞吐或延迟。

应复用 v1 manifest/跨语言验证，先明确保留范围、响应去重/未完成请求检查点、原子归档和故障恢复，再联动 writer/reader；不得直接删旧段或调大无限预算。计划 T05/T06。

### F03：playbook 证据拒绝遗留没有 outcome 的 attempt（已复现）

**P2。** `console/server.js:3193-3199` 先写 planned attempt；`:3210-3214,3230-3235` 等证据拒绝分支直接返回 503，绕开 `:3419` 起 outcome 写入。受控 loopback 反例验证：real-capable 和 dry-run 两种 suspend 配置都留下单条 attempt、零 outcome，503 响应还缺 `runId`，原生调用数为零。

这是审计终态和关联问题，不是绕过可信证据门控执行动作。证据：`console-playbook-early-return-repro.json`；现有 trust-boundary tests 只断言 503/零原生调用，未断言终态。保留门控，在 attempt 之前完成拒绝或记录明确拒绝 outcome，并返回可关联身份。计划 T02。

### F04：证据分页前全量同步扫描（结构性性能问题）

**P2。** `console/server.js:4026-4050` 使用 `readdirSync`、逐项 `lstatSync/readFileSync`；`:4074` 才分页。受控 12 目录输入，`limit=1` 仍读取 12 份 manifest，证明 limit 只限制输出。单份 8 MiB 上限没有限制总工作量。尚未做大目录真实延迟测量，不宣称已造成某个 P99 故障。

复用 Node 异步目录/文件 API 和现有查询 admission/budget 契约，按实际读取量限制并显式报告未完成范围。计划 T03。

### F05：证据枚举失败被包装成正常空结果（已复现）

**P2。** `console/server.js:4049,4053` 空 catch 忽略目录/manifest 读取错误；`:4075` 返回没有完整性状态的 200。给该目录枚举注入 `EACCES`，结果为 `200 {total:0,evidence:[]}`。证据：`evidence-list-repro.cjs/json`。每项 manifest 异常还可能产生空 metadata 的条目并在按规则/时间过滤后消失。

必须区分无证据、部分可读及存储不可用；UI 应展示相同状态。与 F04 共用 T03，但保留两个独立反例和验收场景，不能只把同步函数替换成异步函数便关闭。这里的故障注入验证错误处理，未声称本机真实 ACL 当前损坏。

### F06：四个 min_score 接受后不生效（功能契约）

**P2。** `user/config.cpp:2710-2714,2765-2769,2882-2886,3432-3436` 明确接受并告知不消费 `golden_ticket/hidden_artifacts/input_simulation/wifi_cred_theft.min_score`。不是静默失败，但用户设置不影响 detector。相关 dedup/window/capacity 参数也需要按真实构造/消费路径盘点。

每个键应明确选择真实支持或兼容弃用/拒绝，不能把历史 `auto_response.enable_kill` 再接成第二套动作开关。测试必须证明相同生产输入改变配置后的行为，不能只做 JSON round-trip。计划 T04。

### F07：当前入口文档混杂互相矛盾的历史状态（维护问题）

**P2。** 调研前 README 顶部仍以 10/31 收口为当前入口，增量段称 audit segment 生产接线未开始，主机隔离段称仍为全局 block/仅内存；末尾 11/7 段与当前代码已描述生产接线和 WFP。同步检查验证数量/参数/日期，不能识别这种语义矛盾。

本轮只更新 README 的当前入口和上述失效描述，保留历史报告并标注其时间范围。此问题不应变成重新实现 audit/WFP 的依据。未来每批交付用状态台账统一 source/local/field/published 证据。计划 T12。

### F08：spool 最终文件先于持久提交可见（崩溃一致性风险）

**P1。** `user/reporter_spool.cpp:598-611` 以最终 `*.spool` 名 CREATE_NEW，再写 header/body/flush；中间没有未提交命名及原子发布。若进程或机器在该区间中断，残缺最终文件会留给 `Open:501-534`，启动校验拒绝后把该 Reporter spool 整体锁存为失败，原有完整 backlog 也不会投递。写失败清理 `:616` 还忽略删除结果。

该文件之后被拒绝校验是正确行为；根因是未完成 Store 已占据“可恢复提交记录”的命名空间。本轮由主代理交叉核读证实触发链，未实施真正进程崩溃/断电实验。已有 corruption/ACK failure tests 不能单独证明此 Store 提交边界。应复用成熟的同目录临时文件→完整写入/flush→无覆盖原子发布方式，保持 ACL/句柄身份/所有权检查，明确遗留未提交项处理，不能跳过损坏的已提交记录继续投递。计划 T14。

### F09：EventBus 只有条数上限，大事件下缺少内存预算（条件资源风险）

**P2。** `user/event_bus.h:1356,1398,1414-1422` 的 Event 含可变长字段，队列按默认 8192 条限制；`user/config.cpp:349-351` 允许 `powershell_max_script_chars` 配置到 1048576 字符。大事件来源持续快于同步 sink 时，条数上限并不形成小的内存上限：按每个字符仅占一字节的 ASCII 输入和满队列估算，仅文本载荷即为约 8 GiB 量级，尚不计编码、容器及增强字段开销。

这是配置上限组合推导，不是默认 8 GiB 内存、已实测 OOM 或所有 collector 都无单事件限制。应先测量大事件与慢 sink，再设计总字节/单事件预算、准入与显式丢弃计数，同时保留关键字段和来源归因。计划 T15，持续负载由 T11 复核。

### F10：WFP terminating callout 的非阻断路径没有保证合法最终动作（契约风险）

**P1。** `driver/wfp_skeleton.c:468,490` 将无条件 V4/V6 filter 注册为 `FWP_ACTION_CALLOUT_TERMINATING`；V4 仅规则命中时写 BLOCK（`:178-187`），未匹配路径只发遥测返回（`:191-201`）；V6 声称仅遥测，多个分支直接保留入参 actionType（`:228-270`）。queue 尚未安装的启动窗口和禁用 NET 路径也会提前返回。

微软规定 terminating callout 须返回 BLOCK/PERMIT，其他动作值会按 BLOCK 处理。因此当输入动作仍为 CONTINUE 等未决值时，这些路径的行为与“仅遥测/未匹配连接不额外阻断”的意图冲突。主代理核读代码并核对 [FWPS_ACTION0 官方契约](https://learn.microsoft.com/en-us/windows/win32/api/fwpstypes/ns-fwpstypes-fwps_action0)；未在真实 WFP 仲裁栈复现，不能宣称所有 IPv6 或所有安装环境必然断网。

修正必须尊重既有 BLOCK 和 ACTION_WRITE，不得以硬 PERMIT 绕过其他产品策略；明确 telemetry 与 enforcement 的 callout/filter 类型和返回动作。计划 T16，现场矩阵覆盖初始动作、rights、规则命中、IPv6、启动及既有策略。

### F11：policy generation 与 Queue.ConfigMask 更新不同步（并发风险）

**P2。** `driver/ioctl.c:178-182` 先替换 policy，再读取当前 mask 并直接写 `Queue.ConfigMask`；`driver/event_queue.c:149-156` 的 reader 使用队列 spinlock，但 writer 不使用相同同步。两个 SET_POLICY 可以在 replace/get/mirror 之间交错，先读出的旧 mask 晚写覆盖新代；单独给写赋值加锁也不足以保证 policy 与 mask 同代。

当前 `ConfigMask` 为普通 ULONG（`driver/edrdrv.h:34`）。这是源码可见的同步契约缺口，未通过内核并发现场复现；实际后果是事件/阻断启用位可能暂时或持续落后于已提交 policy，不声称已造成越权。应统一代际状态来源或序列化完整提交与 mirror，覆盖并发提交 interleaving。计划 T17。

### F12：卸载没有安装维护所具备的事务恢复（可靠性缺口）

**P2。** `packaging/windows/setup.ps1:375-395` 的 Uninstall 在停止服务后依次删除 agent service、guard、console task、driver service；`:381-386` 间任一步失败就抛错，没有卸载 journal/补偿恢复。`packaging/windows/edr.iss:192-199` 此时中止 Inno 卸载，却不能撤销已删系统对象，形成“包仍安装、服务已部分删除”的状态。

安装/升级 Preflight 已有持久事务，不应因此再建一套安装器；需要将卸载纳入同一事务/可恢复阶段模型。该结论由控制流确认，未真实删除服务验证。计划 T18；异常恢复不能自动删未知归属对象。

## 需要单列的验收缺口

- **G01 Sysmon ID 9：** parser、collector、规则 EDR-544、live probe/runner 和同 EventRecordID 检查已存在；仍缺当前制品在目标 Windows 上的来源→订阅→解析→EventBus→规则闭环证据。计划 T08。
- **G02 主机隔离：** 持久实现已有；管理通道、IPv4/IPv6、其他阻断策略、部分失败、EDR 崩溃和重启、解除隔离仍需可恢复 VM 实证。额外核对持久隔离后关闭配置开关的操作恢复路径；启动中 readiness 报 unavailable 的短窗本身是明确未就绪状态，不列为已证实 bug。计划 T07。
- **G03 驱动/安装/真实响应：** contract tests、编译和包生成不证明真实安装/升级/回滚、签名加载、权限、保护目标和真实处置/恢复。计划 T09。
- **G04 严格原生验收门禁：** `.gitlab-ci.yml:16` 默认没有 `-RequireNativeResponse`；脚本只有该开关才要求原生响应与恢复测试不能 skip。普通本地/CI 绿不等于严格发布验收。计划 T10。
- **G05 负载与检测质量：** 已有持续合成负载历史和 quick runner，不重复写工具；当前候选的真实 collector、慢盘、多段、离线重启恢复和误报/漏报质量仍需匹配证据。没有全仓行/分支覆盖率测量，测试数量不能替代覆盖率。计划 T11。
- **G06 可交付源码与远端：** 大量 dirty/未跟踪文件和本地子模块改动尚需归属、快照及可重现检出；本轮未验证远端 pipeline、发布签名和正式发布。计划 T00/T13。
- **G07 WDM 维护重启流程：** NONE/WFP 当前有意 `DriverUnload=NULL`，安装器正确拒绝活动 WDM 驱动的替换/删除；但尚无安装器管理的停用→重启→维护→恢复事务，原 INSTALL.txt “停消费者后重试”不足以完成这类维护。补可执行运维流程或现有 journal 上的重启编排，保留安全拒绝热卸载；计划 T18。生产包当前还被 `build_installer.ps1:18-20` 显式阻断，Test 签名不等于生产发布能力；正式签名/同源现场前置归 T09/T13。

## 去重与误报排除

- 不沿用旧的“没有 firewall/scheduled detector”“没有 spool”“审计分段尚未生产接线”“主机隔离仅内存”“SET_POLICY 为 ANY_ACCESS”“注册表回调先分配再过滤”“CI 未跑 MCP/Syslog”结论。
- legacy HTTP ingest 不自动构成可信告警，这是现行边界；F03 修复不能通过移除 verified 门控解决。
- 分段历史超预算时拒绝返回记录，是正确的完整性保护；F02 的问题是长期生命周期未完成，不是要求返回未经验证的数据。
- minifilter 强制卸载候选已被注册标志反证排除；原生测试 skip、生命周期现场验收缺失分别记账，不把它们当已经复现的崩溃或功能不存在。
- AutoResponder 满队列时在锁内同步写 follow-up 是可见的 P3 优化候选，尚无实测延迟/死锁，不计入 11 项核心问题；T11 先测量再决定调整。

## 规划决策

总体目标是让现有主链的状态、证据和长期运行契约闭合。先处理可证实错误及发布风险，再完成长期状态设计和现场验收，最后增加经过衡量的能力。暂不以规则数量为目标扩充检测器，也不进行全仓重写。

优先复用仓库既有 writer/manifest、verified ledger、查询 gate、健康计数、Windows WFP 事务和 Node/CTest 测试设施。CSV/MCP 保留成熟依赖。新的依赖选择须在对应任务开始时对照官方维护、许可证和成本；本轮没有发现需要引入新框架才能修正 F03–F06 的证据。测试覆盖采集可复用 [Node 内建 coverage](https://nodejs.org/learn/test-runner/collecting-code-coverage)；按实际 Node 版本选择支持参数，不手写覆盖率工具。

完整任务、依赖、成本、产出和验收见 `docs/superpowers/plans/2026-11-07-edr-review-development-plan.md`。

## 四组原始调查及整合说明

原始报告均位于本轮 evidence 根目录：`functional-architecture.md`、`native-reliability.md`、`console-tests.md`、`driver-install-security.md`。主代理没有将子代理结论照单合并：

- 对 FA-1 调用链补查注册参数和官方文档，撤回“当前 P0 mandatory unload 风险”，保留现场验证。
- 核对 ledger 三条生产接线，删除旧的“未接线”建议，合并为一个 writer/checkpoint/reader 长期生命周期任务。
- 核对 spool 文件跟踪状态和 PowerShell 字符/字节单位，修正专项初稿的错误表述。
- 运行 playbook 和 evidence-list 受控反例；WFP/ConfigMask/卸载问题由源码及平台契约确认，明确没有真实内核/系统对象故障复现。
- AutoResponder 锁内 I/O 作为先测量的 P3 优化候选，未因追求全面而虚构死锁或性能数值。

测试与最终源码稳定性证据单列于下节；子代理早前的 117 项定向测试不能替代本轮完整 CI。

## 本轮实际验证与结果

运行命令：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/ci_windows.ps1 -BuildDir build-review-20261107-current -IMonitor OFF
```

**实际退出码 0。** 独占干净构建完成 Release 用户态（iMonitor OFF）及 ALL 驱动变体链接，另构建 Sysmon live probe。编译/链接未安装或加载驱动，也不证明其他变体或 iMonitor ON 在本轮已重新验证。

- CTest 共 111 项：109 通过，0 失败，2 跳过，耗时 122.47 秒。跳过 `edr_response_channel_integration_tests` 与 `edr_quarantine_restore_native_tests`。
- 产品 selftest 和原生聚合测试通过；console/MCP 共 427 项：426 通过，0 失败，1 跳过。跳过项为真实原生响应 triage，日志记载响应 pipe 的 DACL 在本环境返回 `EPERM`；不是通过。
- Sigma、README、agent 配置/配置测试、Syslog、Sysmon runner、installer-maintenance、provenance tests 门禁通过；12 个 gate 退出码均为 0。普通 CI 允许上述 3 个环境相关 skip，严格原生验收并未执行。
- `npm.cmd audit --omit=dev --prefix console --json` 与 MCP 同类命令均退出 0，两个生产依赖树当时均报告 0 个已知漏洞。这不覆盖 devDependencies、原生第三方依赖、Windows/WDK 或未知漏洞，也不替代未能启动的正式安全扫描。
- 原生构建清单 `build-review-20261107-current/acceptance-c217949b7b02457ca8f9bd67f60f0a94/build-manifest.json` 绑定源码摘要 `01eb98625dc0a3901e2ceaed427c1f609a407032f6e662eaff2944b2c492ded8`，与调研起始和中途摘要一致。完整运行日志在本轮 evidence 的 `ci-current.log`，各 gate 日志、JUnit 和 source snapshot 在该 acceptance 目录。
- 正式审查/计划及 README 修正发生在 CI 完成后；不声称 CI 对新增文档后的整树摘要再次构建。文档收尾单独执行 README 同步、差异检查和前后源码对比，结果见 `validation-summary.json` 与 `source-change-check.json`。
- 两个最小反例均为临时 loopback 服务/受控输入，未触发真实响应；证据查询权限错误为故障注入。WFP、spool 崩溃、ConfigMask 交错及卸载部分失败仍需相应任务的专项故障/现场验证。

本轮未执行 VM、真实安装/卸载、驱动加载/Verifier、隔离/真实处置、持续负载、远端 pipeline 或发布签名；不将历史日志自动视为当前通过。没有以测试计数推断覆盖率百分比。
