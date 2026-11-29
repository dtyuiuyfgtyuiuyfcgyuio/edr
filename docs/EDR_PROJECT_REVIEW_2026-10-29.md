# EDR 当前项目审查与待办状态 — 2026-10-29

对象：`C:\Users\111\edr`；日期采用 Asia/Shanghai。审查起点 HEAD：`8888899787f3d7f6898d62e6becab263fd0c63b5`。本报告与[开发计划](superpowers/plans/2026-10-29-edr-review-followup.md)构成当前入口；10/28 审查、实施与验收记录保留为历史证据。

## 结论

当前首要目标是恢复证据链的跨语言一致性、给读取结果建立可信度边界，再处理容量、现场交付和可复现发布。**确认的功能回归通过，不足以关闭审计完整性阻塞。** 经同日二次复核，当前整理 18 个工作项：3 项 P1、15 项 P2；其中同时包含代码问题、条件风险、尚未验收和明确的能力/工程改进，不能把它们全部称为已发生的故障。没有发现足以列为 P0 的证据。

首轮调查的新价值集中在两处：响应/告警读取面未关联链验证状态；覆盖率缺口导出的格式及内容契约错接。AC28-01 则进一步确认涉及 alert 与 incident 的 FILETIME 数字，不应只修一个告警字段；二次复核增量见下文。

**同日二次复核范围：** 再次核对 HEAD 和 1130 个文件哈希均未变化，产品二进制 SHA-256 也与首轮一致，因此复用首轮完整构建/CTest/console 等结果，不声称本次再次运行全量。追加三路定点审查和主对话复现，新增 E29-17 CSV 公式文本边界、E29-18 前端恢复/摄取异常提示；健康计数和有界去重契约未形成新确认问题。详细新增证据存 `recheck/`，原始 `validation-summary.json` 的 16 项/15 任务是首轮快照，当前状态以本报告和 `recheck/summary.json` 为准。

审查前已有 `README.md` 和嵌套 `iMonitorSDK` 的 dirty 状态，均保留。本轮只新增审查/计划、复现材料及 README 入口，不实施产品修复，不操作 VM、加载驱动、执行真实响应、提交或发布。

## 方法、分工与边界

- 主代理：核对当前源码、旧计划进度、验收证据；独立重现关键反例；统筹去重、定级、依赖与验收计划。
- 遥测/检测审查：采集器、parser、EventBus、规则字段、config/main dispatch、driver 生命周期；未发现新的已确认漏接项。
- 响应/审计审查：alert/incident/response writer、恢复、Reporter、目标身份、读侧与人工核对流程。
- 控制台/工程审查：API/UI/MCP、查询范围、构建分发、installer、CI 与现有回归。
- 三个审查代理的实际 `turn_context.model` 均核实为 `gpt-6-luna`，effort 分别 high / xhigh / high；派发参数本身不作为证明。
- 源码审查按边界和高风险路径展开，结合现有全量回归；没有逐一执行全部检测器在所有 Windows 版本上的真实输入，没有声称穷尽竞态、误报率或潜在漏洞。远端 CI、仓库 issue/PR、当前发布资产没有在线核实。

本轮扫描：537 条规则/537 个唯一 ID，EDR-001～EDR-544（含历史兼容编号），249 个 ATT&CK 技术标记、13 个战术，36 个采集器、168 个检测器、10 个解析器、254 个测试套件源文件、58 条控制台路由。技术标记和文件数量不等于有效检测覆盖率。机器结果见 `.omo/evidence/edr-review-20261029/facts.json`。

## 当前任务状态与去重

- **旧 T1 / E28-01：已实现并有本地回归。** 摄取在 durable append 后提交去重/内存；不确定写入锁存错误；Reporter/spool 联调存在。本轮控制台全量再次执行该联调。
- **旧 T2 / E28-04、E28-05：已实现并有本地回归。** 启动恢复按字节有界，读取错误拒绝初始化；retro hunt 初始 stat 已区分 ENOENT 与 EACCES，不再把该旧问题列为待修。
- **旧 T3～T13：没有可据以整体关闭的验收记录。** 下列逐项重新核对源码，不仅依据未打勾的历史计划。
- **AC28-01：仍开放。** 最新原生 selftest 与 Node 验链重新执行，结论见验证节。
- 根目录早期实现计划、名称含 pending 的交付记录不是待办权威；SCM 服务、注册表实时采集、ETW、IOC 扫描、只读 triage、Sigma 同字段 OR 合并等已存在。

## 已确认问题与开放工作项

### E29-01 / P1：原生 alert、incident 与 Node 的数字规范化不一致

**分类：当前缺陷；原生告警实际复现，incident 为源码与确定性数值夹具交叉确认。**

`user/alerter.cpp:51` 把 double 整数转为 long long 十进制，`:456` 却把 `ts_100ns` 写为 JSON number；`console/audit_chain.js:25` 使用 `JSON.stringify(number)`。例如原始 FILETIME `134376660920188499` 解析为同一 double 后，C++ 整数文本为 `134376660920188496`，JS 最短往返文本为 `134376660920188500`，导致哈希输入不同。原生 `selftest` 正常退出、记录可解析，仍可能验链失败。

范围还包括 `user/correlation_engine.cpp:633`、`:668` 的 incident/stage `firstSeen100ns/lastSeen100ns`，以及 `user/incident_store.cpp:42`、`:432` 的同类规范化。响应 writer 当前把 FILETIME 写成字符串（`user/response_server.cpp:1112`），不能把同一数字问题泛化到所有响应记录。

**影响：** 新告警完整性检查失败；incident 读侧已有验链门控，相关文件可能因此被拒绝读取。现有原生内部续链测试与 JS 自己生成记录的测试没有覆盖真实跨语言 writer 边界。

**关闭条件：** 统一精确整数编码，优先复用 `EventToJsonLine` 的十进制字符串做法（`user/alerter.cpp:516`）；同时更新 `console/incidents.js:82` 的精确读值/排序契约，避免写成字符串后又经 parseInt 丢低位；chain_seq 仍为安全整数上限内的数字。真实原生 writer→JSONL→Node 均有效，单字符篡改仍被拒绝；明确旧日志协议/迁移状态，保留原件，禁止依次尝试多个哈希算法直到通过。另需评估原生支持的旧 outcome 缺 requestId 兼容分支与 JS 的差异，不以 synthetic 夹具推断现有用户账本必受影响。

### E29-02 / P2：响应历史和告警展示/导出未携带链验证结果

**分类：当前读取可信度缺口；两名审查者独立复现响应路由。**

`console/server.js:2747` 只做有界尾读，`:2775` 的 `integrity` 只有字节/坏行/残尾计数；独立验链接口在 `:2787`，两者未连接。把有效临时 `audit.jsonl` 中的 `not_found` 改成 `terminated`、保留原链哈希后，历史接口返回 HTTP 200 并展示 `terminated`，所有读取异常计数为零；独立 verifier 则返回 `broken`。前端 `console/public/index.html:1769` 只显示窗口/解析异常，不显示链状态。

同类读侧包括 `console/server.js:972` 恢复后的 alerts 列表（`:1289`）和 CSV 导出（`:3277`），合并为一个工作项。**范围限定：** 该反例需要账本内容已被改动；没有证明远程写文件能力、真实动作门控绕过或自动重试。UI reconcile 只是打开筛选历史（`index.html:1617`），手动 ACK 明确仅解除本地再次提交锁，不证明先前执行失败。

**关闭条件：** 查询与验证关联同一文件快照，返回明确 chain trust 与 completeness；损坏/不可读/超预算结果不再作为正常可信证据展示。若保留诊断查看入口，必须显式标为未验证并与已验证结果分开。复用现有 `verifyFileStream`、查询并发门禁及 incident 的模式，避免重写验链器。依赖 E29-01 的兼容契约。

### E29-03 / P1：驱动注销失败后仍释放可能被 producer 使用的资源

**分类：源码确认的条件风险，未做内核失败注入。**

`driver/reg_notify.c:299` 在 `CmUnRegisterCallback` 失败时保留 `g_RegQueue`；`driver/driver_entry.c:184`、`:405` 覆盖注销返回值，随后仍销毁队列/设备；Rollback 也忽略逆序注销结果。若失败后 callback 仍有效，则有资源生命周期风险，未据此宣称已发生崩溃。

**关闭条件：** 分别定义 DriverEntry 失败、WDM 卸载和 minifilter 强制卸载终态；每个注销失败点进行受控验证；活跃 producer 与资源回收之间有明确证明。单纯保留 queue 或返回错误不足以证明模块代码驻留。Microsoft 的 [CmUnRegisterCallback](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmunregistercallback) 与 [DRIVER_UNLOAD](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_unload) 文档支持此处约束：卸载回调本身返回 VOID，内部 NTSTATUS 不是拒绝卸载的通用机制。

### E29-04 / P1：Sysmon EventID 9 生产交付现场验收仍开放

**分类：验证缺口，不认定当前版本仍必然零交付。**

最近保存的现场失败证据为 10/25：原生日志有 EventID 9，而同窗口生产 pushed/EventID 9/EDR-544 为零（`docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md:23`）。10/27 已实现阶段计数、trace 和同 RecordID runner，文档 `docs/EDR_SYSMON_OBSERVABILITY_2026-10-27.md:60` 仍注明来宾复验待做。`user/collector_sysmon.cpp:513` 的 TIMEOUT/reset 边界已有修复，不重新立项实现 parser 或观测工具。

**关闭条件：** 用已有 runner 在 readiness 后触发，关联同 UTC 窗口、触发 PID 与源/query/callback/production bus 的 EventRecordID；交付与 EDR-544 命中分别判定。来源无事件为无效窗口，来源有事件但未交付则定位首个失败阶段。

### E29-05 / P2：进程索引缺容量/生命周期限制

**分类：当前缺陷，实际复现。** `console/server.js:1125` 的 `addProcessEvent` 持续创建 Map 项，事件环形窗口裁剪不会淘汰对应索引。临时 HTTP 夹具恢复 20000 个实例，再摄取一个新实例后，事件数为 10000，进程索引为 20001；`LIMITS.processes` 未定义。不是凭小样本估算精确内存耗尽时间。

**关闭条件：** O(1) 有界索引、可见的 retained/evicted/truncated；父实例被淘汰保持未知，不能按复用 PID 重连。100000 实例输入后索引不超过批准上限；记录内存/查询耗时。可复用 Map，无需引入缓存框架。

### E29-06 / P2：狩猎预算晚于真实读取和 readline 缓冲

**分类：当前缺陷，实际复现。** `console/retro_hunt.js:578` 创建无限定范围的 stream；预算、时间、行长检查均在完整行产出之后（`:582` 起）。16MiB 无换行文件、10MiB maxBytes，实际读入 16777216 字节，返回 `scanned_bytes=0`、`byte_cap`。损坏/外部修改或历史迁移账本尤其容易触发；不是所有正常摄取记录都会产生该长行。

**关闭条件：** 在分块读取期间执行真实字节、缓冲和 deadline 限制；`read_bytes` 与已扫描完整记录字节分列，最多额外一个边界判定字节。复用已有有界读取模式；继续保留事件循环让出和并发准入测试。

### E29-07 / P2：iMonitorSDK 子模块不可从干净检出复现

**分类：工程缺陷，Git 命令复现。** 索引为 mode 160000、gitlink `3f3d8774808c16bb066aea0201f4bed3fb71ae07`，未跟踪 `.gitmodules`；`git submodule status` 退出 128。`CMakeLists.txt:28` 的 AUTO 可用判定主要检查 ATL，缺少完整 SDK 契约。当前 `EDR_IMONITOR=OFF` 路径不受此问题影响。

**关闭条件：** 核对可信上游/许可证，选择标准 submodule 固定 revision 或显式外部依赖方案；干净检出验证 OFF/ON/AUTO 与缺 ATL/SDK 的错误。保留用户嵌套工作区修改。[Git 官方文档](https://git-scm.com/docs/gitmodules)给出标准映射契约。

### E29-08 / P2：打包输入缺源码、二进制与验收结果绑定

**分类：工程缺口，源码确认；不推断现有发行包已混装。** `packaging/windows/build_installer.ps1:6` 默认旧构建目录，`:28` 取 exe，`:50` 复制当前规则/配置，`:87` 的 manifest 仅列成品哈希。驱动 variant 还固定标为 ALL，未从本次构建清单证明。

**关闭条件：** 打包必须消费构建验收清单并校验源码快照、exe、规则/配置、variant、工具链、测试与跳过项；缺清单、旧构建、构建后输入变化或驱动标签不符均拒绝。既有 manifest/安装工具继续复用，不新增打包平台。

### E29-09 / P2：关键账本缺跨段保留生命周期

**分类：能力缺口。** `user/incident_store.cpp:417` 到每实例 max_records 后明确停止持久化，已有 dropped/truncated/writable 健康；alerts/response 的长期分段衔接未统一。`console/server.js:43` 的全历史验链有 256MiB/200000 条预算，超过预算已有显式失败，并非静默验证通过。

**关闭条件：** 明确 sealing、跨段链、manifest 提交点、磁盘预算、保留与恢复策略；跨段 writer 和 Node reader 使用同一版本化契约。缺旧段、残尾、断电和磁盘满均有显式结果。日志轮转库本身不替代审计链协议。依赖 E29-01/02。

一并补齐人工恢复流程：`user/response_server.cpp:1081` 遇残尾拒绝打开，现有 `tests/response_stream_replay_tests.cpp:283` 验证保留原件。拒绝本身正确；缺的是故障后的可审计处置说明/工具边界。规划必须先备份/哈希/核验完整前缀，再决定独立新段或明确修复步骤，不能自动截尾、补换行或重算旧链。

### E29-10 / P2：回溯狩猎只扫描活动事件文件

**分类：已知能力边界。** `console/events_rotation.js:3` 与 `console/retro_hunt.js:578` 表明轮转保留段不在狩猎输入集合；旧 IOC 即使仍在 `.1/.2` 也不会被此搜索命中。该限制已写明，不能称作轮转或狩猎完全未实现。

**关闭条件：** 在 E29-06 后增加受保护的稳定多段快照与共享总预算，返回扫描段、范围和不完整原因；IOC 仅在旧段也能命中，轮转/替换/缺段不伪装完整无命中。

### E29-11 / P2：本仓库缺可分发的 CI 门禁定义

**分类：工程缺口。** `git ls-files` 未见 `.github/workflows/*` 或 `.gitlab-ci.yml`；`.gitignore:98` 忽略整个 `.github/`。现有现场脚本不等于提交时必跑的用户态门禁。没有核实远端外置 CI，不能断言所有托管侧流水线都不存在。

**关闭条件：** 先核实实际提供方/现有外部 CI，再接入标准 runner 与当前 CMake/CTest/Node/Python/README/agent gates；纳入跨语言反例与 skip 清单。远端 job 未触发时仅报告配置/本地预检状态。

### E29-12 / P2：驱动、安装与权限验收矩阵尚未闭环

**分类：验证/发布缺口。** 四变体有历史构建/测试签名，现场证据主要为 none 的 stage12/0；完整卸载、Verifier 激活后运行、其余变体、生产信任/Secure Boot、管理员安装/SYSTEM 启动、严格隔离恢复/管道权限仍需验收。依据 `docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md:11`、`:27` 与 `docs/EDR_INSTALLER_2026-10-18.md:45`。

**关闭条件：** 按变体/OS/权限/签名模式分别记录通过、失败、跳过或待环境，并附二进制哈希、活动 Verifier 状态和回滚记录。先关闭 E29-03 的设计/本地门禁，再进行相应驱动现场验收；构建通过不代替现场。

### E29-13 / P2：覆盖率缺口导出的格式、内容契约错接

**分类：新增确认缺陷；前端函数调用与真实临时 HTTP 联合复现。**

1. `console/public/index.html:1994` 调用 `coverageQueryString(false)`，未请求 CSV；后端 `console/server.js:3673` 默认 JSON，前端仍命名 `coverage_gaps.csv`。观察到 HTTP 200、`application/json; charset=utf-8`、CSV 文件名。
2. `console/server.js:3733` 只将 referenceGaps 转为 CSV，`:3742` 的注释说会加入 neverFired，但没有相应代码。改变 since 后 JSON 的 neverFired 从 1 项变 2 项，CSV 字节不变。按钮位于 Never fired 区域（`index.html:505`），现有 `console/server.test.js:1992` 主要检查请求校验和 CSV 表头，未覆盖前后端完整内容。

**关闭条件：** CSV 请求/MIME/文件名一致，定义并实现 reference_gap 与 never_fired 两类导出及过滤语义；测试实际前端函数与后端联合结果。neverFired 只表示当前观察窗口没有命中，不能据此当成检测无效。本轮 VM 指 Node VM 函数执行，不是虚拟机/真实浏览器验收。

### E29-14 / P2：缺统一负载与检测效果验收基线

**分类：改进/验证任务。** `user/event_bus.h:1389` 默认容量 8192，`user/event_bus.cpp:304` 满队列时淘汰最旧事件，有明确计数；`tests/event_delivery_tests.cpp:20` 验证容量 1 的语义。局部短测不能代表全部采集器/检测器组合的持续资源与误报情况。

**关闭条件：** 固定启用集合、输入分布和环境，记录吞吐、P95/P99 交付延迟、RSS、磁盘、队列、丢弃/重试以及关键检测正反例；先给目标负载/丢失预算再调容量。超载可观测性不能自动等同于覆盖仍完整。

### E29-15 / P2：任务状态和最终验收入口需要持续维护

**分类：低成本工程改进。** `docs/EDR_CAPABILITIES_2026-10-24.md:35` 的旧 Sigma 限制已被后续实现关闭，旧 pending/plan 与新验收并存，容易重复派工。10/28 实施记录又明确 T3～T13 未验收，不能因当前 Git 已提交而当作完成。

**关闭条件：** 当前报告作为状态入口，每项关联实现快照、反例、测试、现场边界与最后核对日期；每批最终门禁同步更新。历史文档保留原日期和当时结果，通过状态入口说明替代关系。本轮完成了索引和计划，后续产品集成验收仍未完成。

### E29-16 / P2：旧 response outcome 的原生与 Node 兼容协议不同

**分类：同一 synthetic 夹具的原生/Node 实测兼容缺陷；尚未确认用户实际历史存在该格式。** `user/response_server.cpp:985` 存在从唯一 pending attempt 重建缺 requestId 的旧 chained outcome 哈希 payload 的分支；`console/audit_chain.js:299`～`:339` 按磁盘原 payload 验证，没有该协议。二次复核由主对话在独立临时 CMake 工程中编译未修改的产品响应/账本源码，probe 仅调用 Ledger Open/State/Contains/Close：原生 exit0，`open=true available=1 pending=0 writable=1 contains=1`；Node 对同一执行后字节在第2行报 mismatch。源夹具与执行副本 SHA-256 均为 `43f91fd4dcba20da041306520ea0eb231d6aecb356da2a4a49c5f57453f576f1`。没有启动响应通道或执行动作。现有 `tests/native_tests.cpp:1607` 的未链化 legacy 前缀测试没有覆盖此分支。

配对证据：`recheck/legacy-paired-result.json`、`native-verified-{toolchain,configure,build,run}.log`。子代理最初的独立构建环境尝试失败，主对话使用已验证的工具链初始化并补齐临时 harness 的链接源后完成；先前失败日志保留，不将临时工程配置错误列作产品缺陷。

**关闭条件：** 将已证实的配对差异纳入正式失败回归，再明确历史格式识别/只读支持/迁移策略；原生 replay 与 JS 的结论一致，缺少唯一 pending attempt、action 冲突、status/hash 篡改仍拒绝。该问题与 FILETIME 数值不同，单独保留发现编号，但与 E29-01 合为同一个审计协议实施任务。

### E29-17 / P2：CSV 未对电子表格公式起始文本建立边界

**分类：新增确认的条件风险，导出字节已复现，未运行电子表格。** `console/server.js:162` 的 boundedString 只限类型/长度；`:1022` 的 eventSummary 只选取/截断字段；alerts/events CSV 在 `:3321`、`:3362` 仅双引号引用和转义内部引号。通过实际临时 HTTP 摄取无副作用的 `=1+1`、`+1+1`、`@SUM(1,1)` 后，两个导出接口均返回 200，CSV 中对应单元格仍为原公式起始文本。

**条件和影响：** 需要可进入遥测/摄取的可控文本，并由操作员将导出文件用会解释公式的电子表格打开；CSV 语法引用本身不等于纯文本单元格。没有声称已在 Excel 执行、已外传数据或存在远程代码执行。原生 API/JSON 中的证据应保留原文，展示用 CSV 的文本化策略需明确。[OWASP CSV Injection](https://community.owasp.org/attacks/CSV_Injection) 解释这一输入边界及不同电子表格/保存重开行为的差异。

**关闭条件：** 使用成熟 CSV 编码库及明确的电子表格文本策略，实际目标应用中打开与保存重开后均不把这些单元格当公式；覆盖引号、分隔符、换行和 Unicode 前缀，不更改原始证据。[csv-stringify 的 escape_formulas](https://csv.js.org/stringify/options/escape_formulas/) 是可复用起点，但不能仅凭库开关就宣称覆盖所有应用。该项与 E29-13 的 MIME/内容错接不同，独立编号和验收。

### E29-18 / P2：前端忽略恢复不完整与摄取锁存状态

**分类：新增确认的前端可见性缺口；后端 T1/T2 的完成状态不撤销。** `console/public/index.html:1262` 的 updateStats 只渲染数量，`:1272` 的 refreshStats 与 `:1305` 的 refreshAll 只要 stats 请求成功就显示 connected；没有读取 `recovery` 和 `ingest_storage`。`console/server.js:1366` 已返回这两个状态。

主对话在临时账本制造坏记录和不完整尾行：实际摄取返回 503/ingest_storage_unavailable，实际 stats 返回 recovery.alerts=partial、ingest_storage.alerts=recovery_required；将该真实响应交给现有前端函数后，仍显示 `connected (0 open)` 和普通零计数，没有恢复/存储异常提示。证据为 `recheck/storage-ui-result.json`；这是 Node VM 前端函数检查，不等于产品浏览器全流程测试。

**影响与关闭条件：** 连接可用和摄取健康是两种状态，主界面应分别展示；partial 提示窗口/坏行，recovery_required 提示相应账本停止接收、错误代码和既有人工核验流程。缺少字段按未知处理，missing 新账本不应直接报损坏。增加真实 API→前端状态联合回归及空列表文案，不能增加运行时解锁/重试按钮掩盖写入错误。

## 排除误报及已有能力

- Sysmon pull 的 timeout/reset、常驻健康与按需 trace 已存在；留下的是现场验证。
- NTLM4776、RawAccessRead/EDR-544、Security/Defender 扩展、PowerShell4103、行为基线、磁盘/进程 IOC、只读 triage、SCM 服务、注册表/ETW、bookmark/replay 都有实现，不能以早期计划名称判断缺失。
- 目标进程实例、文件句柄身份、默认 dry-run、attempt/outcome、隔离恢复、未知结果不自动重试等机制已存在；本轮没有据剩余权限跳过断言它们完全未实现。
- incident 查询已经流式验链并对损坏/超预算拒绝；E29-02 指其他读取面，不重复声称所有查询都缺验证。
- 规则 lint、内容指纹热重载、Reporter 稳定 in-flight/spool、查询并发准入、事件轮转、历史摘要、导出、MCP 都存在。没有发现新的规则字段或默认开关未 dispatch 的确认项。
- 74 项参考技术中 73 项有精确规则标签，T1090.003 正确报告 gap；`technique_config_map` 和 UI 是相关检测器启用建议，不是该子技术已实现的承诺。
- 名为 skeleton 的 WFP/minifilter 在启用变体有实现；关闭变体 stub 和缺 ATL 工厂是构建契约。

## 可选改进，不并入当前阻塞修复

- **P3 Sigma 扩展：** 同字段 OR 合并已支持；timeframe/相关聚合仍有明确限制（`scripts/sigma_to_edr.py:1182`）。若目标扩为更完整 Sigma，先使用 [SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma) 的解析/转换接口和薄适配，不另造通用解析器；引擎的时间关联表达能力仍需另行设计。
- **P3 外部审计锚点：** 内部 SHA 链不防有写权限者整体重算/截短；没有确定的新外部信任根，暂不自动建设外部服务。
- **P3 警告清理/配置退役：** 按源位置去重后核对编译警告；`config.cpp` 明确 accepted but not consumed 的字段可在版本化配置治理中处理，不把警告路径直接当漏接。
- **P3 托盘分发集成：** C# 项目与启动脚本已存在，Windows installer 当前只打包控制台 JS/public，未发布桌面组件；PowerShell 备用启动分支还含开发机 server 路径（`console/tray/EdrTray.ps1:49`）。若选择交付托盘，另安排约 1～2 人日核对 .NET 版本、publish/安装载荷、安装位置、当前进程密钥语义与非开发机启动；依赖 R10 的同源载荷清单。`.cmd` 实际存在，不列为缺文件；未把未宣称发布的组件认作安装版已承诺却缺失的功能。

## 验证与证据

证据根：`.omo/evidence/edr-review-20261029/`；复现脚本/日志为忽略的本地证据，报告保留关键输入和结果。全部反例使用临时账本/loopback HTTP，不改现有产品记录。

下表是首轮在当前相同源码快照执行的完整验证；二次复核仅重跑源码稳定性、二进制一致性、Node 独立验链和新增定点反例/文档门禁。二次复核仍为 13/13 hash mismatch（`recheck/independent-chain.json`），没有把复用结果计作新一轮测试通过。

二次补充验收证据均位于 `recheck/`：`csv-export-result.json` 确认两个实际 HTTP 导出保留三个无副作用公式起始文本；`storage-ui-result.json` 使用真实 HTTP503/stats 响应验证当前前端遗漏；`legacy-paired-result.json` 确认同字节夹具 native Open 接受、Node 第2行拒绝。隔离 native probe 的构建和执行成功，不代表重跑全项目构建或响应/驱动现场。`review-artifact-check.json` 验证更新后的18项索引、3项P1筛选、搜索/页签、窄屏无溢出；最终 README/diff 门禁退出均为0。补充审查执行的2个新角色实际模型仍为gpt-6-luna（xhigh/high），console角色沿用首轮配置。

| 检查 | 本轮结果 | 证据及边界 |
| --- | --- | --- |
| Release 默认目标 | 退出 0；在既有独立构建树中实际重新编译/链接当前源码，MSVC 14.44、SDK 22621、Ninja、Release、iMonitor OFF、BUILD_TESTING ON | `toolchain.log`、`build.log`；不是本轮从空目录配置，未构建/加载内核驱动；编译警告保留 |
| 完整 CTest | 99 项：98 通过、1 跳过、0 失败，退出 0，122.29 秒 | `ctest.log`、`ctest-details.log` |
| 内部跳过 | quarantine native 整项跳过；管道 Node 子测试 DACL/EPERM；IOC junction/file-symlink 子断言环境不可用 | 这些现场/权限能力不计作通过；CTest 成功退出不覆盖内部跳过 |
| 控制台最终全量 | 新二进制路径显式传入，337 项：336 通过、1 管道权限跳过、0 失败，退出 0 | `console-final-all.log`，命令是在 console 目录运行 `node --test`；Reporter/WinHTTP/spool 联调执行 |
| 只读 MCP 专项 | 29/29 通过，退出 0 | `console-mcp.log`；全量发现与专项有重叠，不相加声称唯一用例数 |
| Sigma 转换器 | 113 项：112 通过、1 PyYAML 依赖项跳过、0 失败 | `sigma.log`；没有安装依赖来代填缺失环境 |
| 产品 selftest | 新 Release exe 退出 0，13 条可解析告警，含 EDR-001/004 | `selftest-final.log`、`selftest-final-result.json`；selftest 合成输入，关闭外部上报、真实响应与事件日志输出 |
| **原生→Node 独立验链** | **失败：新生成 13 条中 13 条 hash mismatch，首次第 1 行** | `selftest-final-result.json`；初次旧证据复验为 12/13 不匹配，结论一致；不认定原件被篡改，不用多算法兜底冒充通过 |
| 响应读取可信度 | 有效链负对照先通过；改 status 保留 hash 后，历史 HTTP200 展示 terminated，独立 verifier broken | `response-readback-main-repro.json`；与审计代理独立结果交叉验证 |
| 容量/预算 | 事件 10000、进程索引 20001；10MiB 预算实际读取 16MiB | `process-index.json`、`hunt-budget.json`、`audit-probes.cjs` |
| 导出联合反例 | 实际 UI 函数请求 JSON、命名 CSV；since 改变 neverFired 而 CSV 字节相同 | `coverage-export-contract-probe.log`；Node VM+真实 HTTP，非产品浏览器人工流程 |
| 角色/README/空白 | Cursor/Codex 各 38、无差异；实际派发三代理均 Luna；README 同步与 git diff --check 通过 | `agent-config.log`、`agent-runtime-models.json`、`readme-final.log`、`whitespace-final.log`；历史规则编号警告保留 |
| 源码稳定性 | 1130 个已跟踪产品/构建/测试等文件前后哈希一致 | `source-before.json`、`source-stability.json`；文档改动与已有 SDK dirty 单列，不冒充整个工作区无改动 |
| 审查索引 | 16 条、P1 筛选 3 条、搜索/展开/页签通过，390px 无横向溢出、无脚本错误 | `review-artifact-check.json`；仅验证本地审查 HTML，不等于产品 UI 全流程验收 |

最终 selftest 二进制 SHA-256：`0d1b6e6c861649361eb4fbe7cda65c26e5e2575b2bb5697822f28d103a37a060`。本轮所有正常回归和独立反例在同一产品源码快照内完成；**项目完整性验收仍被 E29-01 阻塞**，不将“审查完成”表述为“产品所有门禁通过”。

审查索引使用独立本地 HTML；当前安装没有 canvas SDK/托管目录，浏览器插件启动还缺少其服务模块，因此采用本机 Chrome/Playwright 验证该静态产物。没有修改或安装浏览器插件。MemoraX 返回历史线索后出现 `UV_HANDLE_CLOSING` 退出异常；历史仅用于定位，当前判断均由源码/文档/复现重验，不根据检索异常推断任务已完成或不存在。

## 实施排序依据

详见[开发计划](superpowers/plans/2026-10-29-edr-review-followup.md)。先做 E29-01 精度/协议与 E29-02 读取可信度；可并行修 E29-13 小范围导出。随后 E29-05/06 控制运行资源；驱动契约与 Sysmon 现场作为独立轨道。SDK→CI/同源打包→安装现场形成交付轨道；长期分段和多段狩猎分别依赖前述契约/预算，最后做组合容量与集成收口。新增检测器和可选 Sigma 扩展不挤占已确认的正确性任务。

二次复核将 E29-17、E29-18 分别交 R16、R17，可作为 A 阶段的独立小批次；CSV 共享编码改动与 R3 的 server.js 修改由主代理串行合并。来源身份方面，legacy `/ingest` 允许 body.sourceId，而 events 绑定摄取身份；在未确认该差异违反既有兼容契约前，仅作为 R15 的协议文档核对项，不断言鉴权绕过。轮转后跨重启对旧段事件重收符合当前 bounded dedup/不承诺 exactly-once 的边界，不新增缺陷编号。
