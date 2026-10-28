# EDR 项目全面审查：当前缺口、问题与实施依据

审查日期：2026-10-28，Asia/Shanghai。对象：`C:\Users\111\edr` 的当前文件，包含原有未提交改动；不是相同 HEAD 下较干净的 Codex 工作树。

## 结论与基线

当前重点应是补齐持久化正确性、运行容量和现场验收，再扩展检测种类。清单共 13 项，其中 6 项有本轮复现证据；包括摄取确认、启动恢复、进程索引、搜索预算和可选 SDK 分发问题，另有驱动异常路径风险、交付流程缺口和现场验证任务。没有将本地测试通过解释为现场采集、真实响应或生产驱动已经验收。

- HEAD：`484ebf58ddc26265220961bf2fb097bbc1d0d1aa`。
- 开始审查时 `git status --short` 有 37 项，含 28 个顶层已跟踪文件修改、一个嵌套 SDK 工作区修改和未跟踪探针/记录等；精确原始清单保存在证据目录，不以该数量作为功能完成数量。
- 当前事实扫描：537 条规则、537 个唯一 ID、编号范围 EDR-001～EDR-544，含历史兼容 ID；249 个 ATT&CK 技术标记；36 个采集器文件、168 个检测器文件、10 个解析器文件、254 个测试套件源文件、58 条控制台路由。文件数、技术标记数和动态有效覆盖率分别统计。
- 本轮用户补充“不要开子代理”后，已停止先前启动的三个审查代理。以下结论和复现由主对话独立完成，不将派发或未完成调查当作审查证据。
- 不修改产品实现、不安装依赖、不操作 VM、不加载驱动、不执行真实处置、不提交或发布。交付物是此报告和[实施计划](superpowers/plans/2026-10-28-edr-project-remediation.md)。

## 审查方法与覆盖

1. 对照 AGENTS、当前 dirty 文件、历史缺口清单、近期交付和实际实现；旧问题只有在当前代码仍成立时才重新列入。
2. 顺着 collector → parser → EventBus → detector → RuleEngine → alert/incident → Reporter/控制台路径检查接线与语义，重点复核近期 Sysmon、端口时间窗、PowerShell 父实例及历史读取修复。
3. 检查响应身份、attempt/outcome、隔离恢复、账本启动验链、运行容量、驱动回滚/卸载和安装载荷来源。
4. 在临时目录、临时 loopback 端口运行实际控制台，并只对文件 API 边界做失败注入；不修改生产模块来制造复现。
5. 独立构建目录采用 MSVC 14.44、SDK 10.0.22621.0、Ninja、Release、`EDR_IMONITOR=OFF`、`BUILD_TESTING=ON`；验证结果见下文。

| 范围 | 已核对内容 | 尚不构成的证明 |
| --- | --- | --- |
| 遥测/检测/规则 | 文件与开关清单、接线、近期字段/窗口修复、生产规则 lint 和现有自动化测试 | 全部 537 条规则在真实来源中逐条可达、实际误报率 |
| 总线/上报 | 事件交付、稳定 in-flight、spool、失败健康与接收确认 | 生产网络中长期无丢失或跨重启恰好一次 |
| 响应/证据 | 进程实例/句柄绑定、dry-run 门控、attempt/outcome、恢复与全历史续链 | SYSTEM 权限、真实破坏性动作或所有文件系统竞态均已实测 |
| 控制台 | 实际 HTTP 摄取失败、恢复读取、索引、历史范围、鉴权/TLS/WS 回归、MCP | 大规模多机并发容量或真实浏览器全部人工流程 |
| 驱动 | 注册/注销、回滚、队列销毁、四变体历史证据 | 本轮加载、卸载、Verifier、生产签名或 Secure Boot 信任 |
| 构建/交付 | SDK 元数据、打包入口、载荷来源绑定、仓库 CI 定义与文档状态 | 远端 CI/Release 当前状态、管理员安装和 SYSTEM 开机启动 |

本报告是基于这些源码路径和验证的工程审查，不声称穷尽全部检测器输入、OS 版本、竞态或所有潜在漏洞。

## 判定与优先级

- **已复现**：本轮执行得到可重复结果。
- **源码确认**：代码或 Git 元数据直接确定行为；未据此声称现场故障已发生。
- **条件风险**：源码存在危险分支，触发条件仍需故障注入。
- **验证缺口**：已有功能或修复，缺相应环境的有效验收。
- **能力/交付缺口**：当前明确未覆盖的产品或工程范围；不自动认定为实现 bug。

P1：优先处理主要证据路径问题，或在相应组件发布前关闭的高影响门禁。P2：下一阶段的容量、恢复、构建和交付任务。P3：可选扩展。本轮没有足够证据列 P0。

## 发现清单

| ID | 优先级 / 类型 | 结论与影响 | 当前依据 |
| --- | --- | --- | --- |
| E28-01 | P1 / 已复现 | **摄取写盘失败污染去重状态，重试假成功。** 事件/告警先进入内存和去重缓存，再追加/fsync；首次写入失败后重试返回 200/dedup，磁盘仍无记录。Reporter 将 2xx 视为成功，可能随后删除 spool 项。 | `console/server.js:1069`、`:1096`、`:397`；`user/reporter.cpp:260`、`:317` |
| E28-02 | P1 / 条件风险 | **驱动未保留首次注销失败，仍继续释放队列和设备。** 注册表注销失败时仍保留 producer 指针，但上层覆盖状态/忽略回滚返回值，继续回收共享状态。风险成立于失败后 producer 仍有效的情形；本轮没有制造内核失败或确认崩溃。 | `driver/reg_notify.c:299`、`driver/driver_entry.c:184`、`:319`、`:405` |
| E28-03 | P1 / 验证缺口 | **Sysmon EventID 9 现场零交付尚未闭环。** 已有来源记录；旧生产探针 events/pushed/EDR-544 都为零。10/27 已增加生产观测和同 RecordID 对照工具，但文档明确原来宾复验仍待验。 | `docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md:23`、`docs/EDR_SYSMON_OBSERVABILITY_2026-10-27.md:60`；`user/collector_sysmon.cpp:513` |
| E28-04 | P2 / 已复现 + 源码确认 | **启动恢复没有按字节限制读取。** `readFileSync(...).split(...).slice(-maxLines)` 在限记录前已加载并拆分全文件。events 有轮转，但 alerts/triage 等可继续增大；启动耗时和内存随总历史增长。小夹具已验证读取全量；没有宣称完成 GB 级压测。 | `console/server.js:464`、`:871`、`:880`、`:1081` |
| E28-05 | P2 / 已复现 | **读取失败被当成空历史/文件不存在。** `readJsonLinesImpl` 捕获任意异常返回 `[]`；retro hunt 的 stat 失败也统一返回 missing_file。EACCES 不区分于 ENOENT，服务可初始化或返回空结果。 | `console/server.js:464`、`console/retro_hunt.js:552`；`console-state-result.json`、`retro-hunt-budget-result.json` |
| E28-06 | P2 / 已复现 + 源码确认 | **进程索引没有容量或过期策略。** events 环形数组会裁剪，`processes` Map 却只创建/更新；持续新进程实例将持续扩大内存和查询扫描量。夹具在事件保留降至 10000 后仍持有 20001 个进程实例。 | `console/server.js:874`、`:1021`、`:1074`；全目录搜索未见对该 Map 的 delete/clear 路径 |
| E28-07 | P2 / 已复现 | **iMonitorSDK 子模块元数据不完整。** Git 索引为 mode 160000，但没有 `.gitmodules`，`git submodule status` 退出 128。CMake AUTO 主要检查 ATL 后启用源码，不能保证干净检出包含 SDK。当前 OFF 构建不受影响。 | Git 索引、`CMakeLists.txt:28`、`:290`、`:313`；两份 collector 引用 `iMonitorSDK.h` |
| E28-08 | P2 / 源码确认的交付缺口 | **安装打包缺少源码与二进制验收绑定。** 默认读取 `build-edr-expansion-20261011/edr.exe`，同时复制当前规则/配置/控制台。manifest 校验成品文件哈希，却未要求该 exe 对应当前源码和本次测试结果；存在旧 exe 与新配置混装入口。本轮未重打包，也不推断已发布包有错。 | `packaging/windows/build_installer.ps1:6`、`:28`、`:50`、`:87` |
| E28-09 | P2 / 能力缺口 | **关键账本缺少长期保留/分段生命周期。** incident 到每实例 `max_records` 后显式停止持久化，已有 truncated/dropped/writable 健康；alerts/response/audit 的自动分段衔接未形成统一契约。控制台全历史验链还受 256MiB/200000 记录等预算约束。已有错误显式化，缺的是持续保留和跨段读取。 | `user/incident_store.cpp:417`、`:524`；`console/server.js:26`；README 当前查询预算说明 |
| E28-10 | P2 / 已知能力边界 | **回溯狩猎不扫描轮转文件。** events 已有默认 64MiB、保留两段的轮转，但 retro hunt 只读活动文件；历史 IOC 可能仍在磁盘却不在本次搜索范围。该范围已在实现注释中明确，不作为隐藏漏实现。若产品目标包含历史留存，则需要补齐。 | `console/server.js:1044`、`console/events_rotation.js:3`、`console/retro_hunt.js:569` |
| E28-11 | P2 / 验证与发布缺口 | **驱动及安装/权限验收矩阵未闭环。** 有四变体构建和测试签名历史，现场仅 none 的阶段 12/0 加载证据；Verifier 激活后运行、正常卸载、其他变体、生产信任/Secure Boot、管理员安装/SYSTEM 启动及严格权限恢复仍需独立验收。 | `docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md:11`、`:27`；`docs/EDR_INSTALLER_2026-10-18.md:45`；本轮权限跳过项见验证表 |
| E28-12 | P2 / 工程缺口 | **仓库没有可分发的持续集成门禁定义。** 已跟踪文件未见 `.github/workflows/*` 或 `.gitlab-ci.yml`，`.github/` 整体被忽略；已有脚本不等于提交时必跑的完整门禁。远端独立配置的 CI 未核实。 | `git ls-files`、`.gitignore`；`scripts/run_auto_validation.ps1` 是特定环境现场脚本，并非全仓库构建/测试流水线 |
| E28-13 | P2 / 已复现 | **回溯狩猎的字节/行长限制晚于实际读取。** createReadStream 未设置读取范围，readline 先累计完整长行，才检查 maxBytes、超时和行长。16MiB 无换行文件在 10MiB 预算下仍全部读取，结果 scanned_bytes=0；超大残行可突破预期内存/I/O 预算。正常 HTTP 产生的记录受体积限制，本项主要影响损坏、外部修改或迁移遗留账本。 | `console/retro_hunt.js:569`、`:578`、`:598`；`retro-hunt-budget-result.json` |

### E28-01：复现与首次错误保留

脚本：`.omo/evidence/project-audit-20261028/ingest-failure-probe.cjs`。每次创建新临时目录及真实 HTTP server，仅针对当前 ledger 的第一次 append-open 注入 EACCES，随后恢复文件 API 后重试同一请求。

| 路由 | 第一次 | 第二次 | 最终持久化行数 |
| --- | --- | --- | --- |
| `/ingest/events` | HTTP 500 | HTTP 200，accepted=0、dedup=1 | 0 |
| `/ingest` | HTTP 500 | HTTP 200，dedup=true | 0 |

这确认的是写盘前去重提交顺序错误。不是以某种网络失败猜测丢失。修复验收还应覆盖 write/fsync/close 失败和部分尾行；本轮只复现了 append-open 失败。不要用“吞掉磁盘异常、继续返回成功”处理该问题。

### E28-04/05/06：恢复与索引复现

脚本：`.omo/evidence/project-audit-20261028/console-state-probe.cjs`。

- 20001 条 events 的夹具为 2677915 字节，恢复确实读取全部 2677915 字节，然后才保留最后 20000 条。
- 追加一个新实例后，events 裁剪为 10000 条，但进程 Map 为 20001 项。结合无淘汰源码路径，确认存在持续增长问题；没有据该小样本估算精确耗尽时间。
- 针对已有 events 文件注入 EACCES，`createRuntime` 仍成功且 events=0；磁盘原文件仍存在。

### E28-02：风险边界

`CmUnRegisterCallback` 的失败返回值有意义；项目底层也仅在成功时清空 `g_RegQueue`。上层却覆盖该状态，回滚还显式丢弃返回值。不能把“进入 QUIESCING”当成所有外部 callback 已注销的证明。正常/强制卸载与 DriverEntry 失败返回的约束不同，修复必须先确定资源所有权和失败策略；简单返回错误或仅保留队列都不足以证明驱动代码仍能安全驻留。

Microsoft 对注销调用的要求见 [CmUnRegisterCallback](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmunregistercallback)。本项是基于当前错误处理顺序的风险推论，没有本轮内核故障注入结果。

### E28-13：搜索预算复现

`.omo/evidence/project-audit-20261028/retro-hunt-budget-probe.cjs` 使用 16MiB 的普通临时文件，内容没有换行。设置 maxBytes=10MiB（合法 HTTP 搜索预算范围），直接调用生产 runRetroHunt，记录真实 stream.bytesRead：结果为 16777216，大于 10485760 预算；返回 scanned_bytes=0、stopped_reason=byte_cap。行长和超时检查只能在 readline 产出行后执行，因而当前“单行 2MiB”的限制主要约束解析，而非此前的缓冲。

同脚本把该已有文件的 stat 边界注入 EACCES，返回 missing_file、scanned_bytes=0，文件仍然存在。此错误分类归 E28-05，避免另建重复条目。

## 已实现事项：从待开发清单中排除

| 历史项目 | 当前核对结果 |
| --- | --- |
| 实时注册表、ETW 进程、SCM 服务模式 | `collector_reg_watch.cpp`、`collector_proc_etw.cpp`、main 的安装/卸载/ServiceMain 路径均已存在；根目录早期 IMPLEMENTATION_PLAN 不应直接视为当前待办 |
| Sysmon timeout/reset 处理 | 当前只在 NO_MORE_ITEMS 后 reset，并立即复查；TIMEOUT 保留通知重试。已有生产 collector 边界回归；待补的是现场证据 |
| 端口扫描滑窗与重新布防 | 当前按端口最近时间清理，低于阈值恢复布防；不是未实现检测器 |
| PowerShell 父实例关联 | 已有强弱身份隔离与跨来源边界；不是仍只按父映像聚合 |
| NTLM 4776、RawAccessRead、目录/进程 IOC、远程只读 triage | 已有解析/检测、CLI/API/UI 与产品测试接线；不再分配同名新功能 |
| 规则重复 ID、lint、同元数据热重载 | 已有启动/正式目标/CTest 与内容指纹，不将旧 D06/F18 当作仍未开发 |
| Event Log bookmark、Reporter spool、collector health | 已有实现、配置、健康和回归；剩余现场、容量或交付确认问题分别列项 |
| 响应身份、文件句柄删除、隔离恢复、账本全历史恢复 | 已有实现；旧“只有 PID”“8MiB 总文件上限”“完全没有恢复”不再成立。权限跳过仍保留 |
| TLS/角色鉴权、incident 流式验链、查询并发准入 | 已有实现和本轮回归；E28-04 指启动普通账本恢复，不混淆为所有查询都同步全量读取 |
| Sigma `(a or b) and c` 同字段 OR 合并 | 当前 `tests/sigma_to_edr_tests.py:312` 和 `:495` 有正例，113 项回归已执行；10/24 能力记录中该条旧限制已过期，不再列为缺失 |
| 狩猎历史稳定尾读、白名单摘要、进程 triage 面板、事件轮转、导出 | 已有对应模块和回归。E28-10 专指轮转段没有进入狩猎输入 |
| 名称带 skeleton/stub 的驱动/采集文件 | WFP/minifilter 的启用变体含实际实现，关闭变体的 inert stub 和缺 ATL 时的工厂不可用状态是条件构建契约；不凭文件名判为未实现 |

## 可选改进与明确延后

1. **Sigma 扩展，P3。** 当前定位是扁平规则引擎子集；复杂布尔/计数/时间相关规则不能直接当成完整 Sigma 支持。`detection.timeframe` 当前会警告并丢弃，改变选择语义时要显式呈现给导入者。若扩展，应先复用 [SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma) 的解析/转换能力并做薄适配，不继续扩写自制 YAML/Sigma 解析层；它本身也不替代本项目引擎表达能力和生产门禁。没有安排本轮迁移。
2. **审计外部锚点，P3/外部依赖。** 内部 SHA-256 链不防具有文件写权者整体重算或截短，README 已声明。旧记录还保留“未提供外部服务/信任根”的决定，本轮未核实新的外部约定，不把它自动升级为必须建设的阻塞任务。
3. **文档状态索引，P2/低成本。** 历史计划/交付记录并存，名称含 pending 不代表尚未完成。建议维护一个当前状态索引，条目带实现、验证边界、最后核对日期和证据；历史报告保留日期语义，不改写历史验收数字。
4. **性能与误报基线。** 已有局部 60 秒负载证据，不足以代表全部检测器组合。后续长稳测试应固定端点数、启用集合、输入分布、P95/P99、丢弃及磁盘预算；不凭 detector/ATT&CK 数量声称有效覆盖提升。
5. **编译警告清理，P3。** 本轮 Release 构建有 99 次 warning 输出，包含重复编译同一源码的计数，不能解释为 99 个独立缺陷。多数为未使用项、宏重定义、测试中的非标准引用、常量条件及一项长度窄化；应先按源位置去重和核查影响，再分批清理，不直接通过关闭警告或全局开启 /WX 改变本期验收范围。

## 本轮实际验证

证据根：`.omo/evidence/project-audit-20261028/`。以下均为本轮实际执行结果，不沿用历史数字；本地证据目录被 Git 忽略，不随源码自动分发。

| 项目 | 本轮结果 | 证据 |
| --- | --- | --- |
| 控制台完整回归 | 301 项，300 通过、1 跳过、0 失败；跳过原生管道联调，因为此次 Node 独立运行未设置 EDR_BIN | `console.log` |
| 只读 MCP | 29 通过、0 失败 | `mcp.log` |
| Sigma 转换器 | 113 项，112 通过、1 跳过、0 失败；PyYAML 未安装，跳过对应 YAML 端到端项 | `sigma.log` |
| Sysmon runner 离线契约 | 六项 RecordID 关联契约、正例/畸形证据与 ready 超时通过；没有真实 WinEvt 现场操作 | `sysmon-runner.log` |
| 页面内联脚本检查 | 1 个内联脚本块检查通过；不等于浏览器人工验收 | `html.log` |
| 角色配置 | Cursor/Codex 各 38，差异/解析/模型配置问题均空；配置回归 9/9 | `agent-config.log`、`agent-tests.log` |
| npm audit | 本次 registry 返回已知漏洞总数 0；不据此保证不存在未知漏洞 | `npm-audit.json` |
| 摄取失败复现 | 两条实际 HTTP 路由均确认首次 500、重试 200/dedup、持久化为 0 | `ingest-failure-result.json` |
| 恢复/索引复现 | 全量读取、静默空历史、索引脱离环形窗口均确认 | `console-state-result.json` |
| 搜索实际读取预算/错误分类 | 16MiB 实际读取超过 10MiB 预算；stat EACCES 被误报 missing_file | `retro-hunt-budget-result.json` |
| SDK 元数据 | `git submodule status` 退出 128，缺映射 | `repository-baseline.json` |
| 独立 Release 默认目标 | 从当前源码独立配置/构建退出 0，MSVC 14.44/SDK 22621/Ninja，iMonitor OFF；99 次编译警告，不含驱动目标 | `toolchain.log`、`configure.log`、`build.log`、`build-result.json` |
| 完整 CTest | 98 项：97 通过、1 权限跳过、0 失败，退出 0；119.99 秒。跳过 edr_quarantine_restore_native_tests，不计入通过 | `ctest.log`、`ctest-result.json` |
| 原生管道联调子测试 | CTest 对应进程退出 0，但内部 Node 用例因管道 DACL/EPERM 跳过；不能把它计作真实管道动作通过。IOC 专项的 junction/file-symlink 子断言亦因本机环境不可用跳过 | `ctest-verbose.log`（后续复用构建树前保留的原始日志） |
| 产品 selftest | 退出 0，13 条可解析告警，含 EDR-001/EDR-004；使用本轮 exe 和独立告警文件，关闭外部上报、事件日志与真实响应 | `selftest.log`、`selftest-result.json` |
| README 同步、空白、源码边界 | README 与 git diff --check 通过；1121 个纳入初始快照的产品/测试/构建文件哈希未变化，HEAD 未变化；新增两份文档并局部更新 README，保留原 dirty 工作区 | `readme.log`、`whitespace.log`、`document-check.json`、`source-stability.json` |

原有的本地测试通过不会关闭 E28-01 等本轮新反例，也不会关闭 E28-03/E28-11 的环境验收。完整开发顺序、每项成本/依赖/验收条件见[实施计划](superpowers/plans/2026-10-28-edr-project-remediation.md)。
