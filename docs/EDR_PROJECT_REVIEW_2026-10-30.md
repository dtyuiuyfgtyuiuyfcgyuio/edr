# EDR 当前项目全面审查与任务状态 — 2026-10-30

对象：`C:\Users\111\edr`；日期 Asia/Shanghai；当前 HEAD `8888899787f3d7f6898d62e6becab263fd0c63b5`，分支 `codex`，remote 为 GitLab。本报告与[统一开发计划](superpowers/plans/2026-10-30-edr-unified-remediation.md)构成当前入口，取代10/29报告的“当前状态”地位；旧审查、实施和验收记录保留原件与当时日期。

## 结论

当前应优先完成 incident 证据链的精确整数协议、响应/告警读侧的可信度边界，再解决资源预算与现场交付。告警范围的AC28-01已修复，本轮独立重验13/13 verified；不能再引用旧“全部新告警验链失败”作为当前结论。真实当前 IncidentStore writer 的记录仍被Node拒绝、API返回503，因此项目完整性验收尚未通过。

共整理 **22项工作项：21项待处理（3项P1、18项P2），1项持续维护**。其中有当前缺陷、条件风险、验证缺口、能力和工程改进，不能统称22个已发生故障。对应20个实施/维护任务；E30-01/02/03之后，本次在线核实新增E30-04源码分发缺口，其余沿用E29编号去重。没有本轮足以列P0的证据。P1为E29-01 incident协议、E29-03驱动条件风险、E29-04 Sysmon9现场验收，三者性质不同。

**本次追加复核（01a18c44）：** 三个独立只读角色分别核对审计/响应证据、采集/检测/驱动、控制台/MCP；主代理复验告警、incident读回与MCP错误分支，运行全量本地门禁并在线核实GitLab。产品/规则/构建/测试等1135个文件与同日首次审查快照完全一致，详见`.omo/evidence/edr-review-20261030-01a18c44/prior-source-comparison.json`。本报告及统一计划在原入口追加证据，不另建重复任务体系；本次仍未实施产品修复。

## 审查范围、职责与可验证性

- 主代理：核对HEAD/dirty/remotes、现有计划、源文件hash，独立重现核心反例、纠正子代理推导、统一优先级/成本/依赖/验收，撰写本报告与计划。
- 三路只读子代理：遥测/检测/规则/接线；响应/审计/Reporter/incident/driver；控制台/UI/MCP/分发。显式派发gpt-6-luna，effort为high/xhigh/high。角色配置检查38/38一致；派发设置不等于已独立核实运行时模型，未作该额外断言。
- 本地测试、HTTP临时账本、真正的原生writer/纯Enrich探针与stdio进程验证相结合。未逐个实测全部检测器在所有Windows版本上的真实事件、未穷尽竞态或漏洞、未开展独立多轮安全扫描。
- 当前产品/规则/构建/测试等1135个文件前后hash不变。既有alerter/audit_chain/CMake/fixture/README/CODE_WIKI/.gitignore/CLAUDE及SDK dirty全部保留；本轮只写审查/计划、README入口与工具状态/展示产物。对现有构建树执行增量检查，不冒充干净全量重编。
- 未加载驱动、操作VM、执行真实破坏性响应、修改系统策略、提交、推送或发布。权限子测试实际跳过，未记作现场通过。首次审查未在线核实远端；本次通过GitLab连接器读取项目全部分支、流水线及开放issue/MR，结果纳入E29-11/E30-04；其他独立CI服务、发布二进制资产未穷尽检查。
- 规则重扫537条/537唯一ID（EDR-001至EDR-544含历史兼容编号），36个collector源文件、168个detector源文件、10个parser、254个*_tests.cpp、58条控制台路由。collector文件数含stub/构建变体，不代表36个同时可用来源。规则249个技术标签、74项参考集73项精确命中是目录事实，不是现场有效覆盖率。

## 已完成与应避免重复实现的部分

1. 旧T1摄取持久化确认与Reporter/spool联调、旧T2有界启动恢复已有实现及回归；本轮全量仍通过，不再安排重新开发。
2. AC28-01告警新编码与安全旧链/unsafe旧链明确拒绝已有真实writer回归；本轮新selftest 13条均为字符串时间戳、有效链，1tick篡改Node/原生均拒绝。原历史文件未重算或改写。
3. SCM服务、ETW、注册表采集、NTLM验证、IOC扫描、只读triage、Sigma同字段OR、事件轮转、incident流式完整性门控、进程强身份、preaction/attempt/outcome、Reporter稳定队列/spool已有路径。名字含pending/skeleton/stub或旧计划未打勾不足以证明缺实现。
4. Sysmon9 parser、EDR-544规则、阶段trace和runner都存在；缺的是生产来源交付与规则命中的现场闭环。普通构建/合成XML不替代该验收。

## 统一工作项

### E29-01 / P1：incident/stage 精确时间戳协议仍不兼容

**状态：** 部分完成；当前缺陷；实施归R1。

**拥有代码/证据定位：** user/correlation_engine.cpp:633; user/correlation_engine.cpp:668; user/incident_store.cpp:432; console/incidents.js:82。

**本次核对与边界：** 当前真实 IncidentStore 写入 FILETIME 134376660920188499/500；Node 第1行因 unsafe integer 拒绝，HTTP /api/incidents=503。告警部分已修复并独立重验13/13，禁止重复开发。

**证据：** `.omo/evidence/edr-review-20261030/incident-readback.json; native-probe.log`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 关闭剩余 writer/reader/排序精度和历史编码协议，真实原生写入→Node→API→重启续链同判；相差1 tick仍保留、篡改拒绝。

### E29-02 / P2：响应历史及告警读取未绑定链信任

**状态：** 待处理；读取可信度缺口；实施归R2。

**拥有代码/证据定位：** console/server.js:2745; console/server.js:1289; console/server.js:3277。

**本次核对与边界：** 临时账本原先有效；仅把 status 改成 terminated，原哈希保留。历史接口HTTP200展示修改值，integrity坏行等计数全零；独立验链broken。本次独立角色另复现alerts原链只改rule后，列表HTTP200返回EDR-FORGED且无链可信度字段，独立验链broken@1。未证明远程写权限或动作门控绕过。

**证据：** `.omo/evidence/edr-review-20261030/response-readback-main-repro.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 读取记录与verify关联同一稳定快照；chain trust和window completeness分别返回；broken/unreadable/超预算不得作为正常可信证据。

### E29-03 / P1：驱动注销失败后资源仍进入销毁

**状态：** 条件风险；内核生命周期风险；实施归R6。

**拥有代码/证据定位：** driver/driver_entry.c:184; driver/driver_entry.c:319; driver/driver_entry.c:405; driver/reg_notify.c:299。

**本次核对与边界：** Rollback/teardown覆盖或忽略注销返回值，之后销毁queue/device；reg注销失败保留producer指针。只有失败后callback仍活动才构成释放后访问风险，未运行失败注入或证实崩溃。

**证据：** `.omo/evidence/edr-review-20261030/response-audit.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 逐注销点证明producer撤销与代码/资源驻留，区分DriverEntry失败、WDM unload和minifilter mandatory unload；四变体受控失败矩阵及Verifier现场。

### E29-04 / P1：Sysmon9 生产交付尚未闭环

**状态：** 现场待验；验证缺口；实施归R7。

**拥有代码/证据定位：** docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md:23; docs/EDR_SYSMON_OBSERVABILITY_2026-10-27.md:47; user/collector_sysmon.cpp:528。

**本次核对与边界：** 10/25来源有EventID9而生产pushed/EDR-544为零；10/27已有阶段观测和runner，未见新来宾验收。当前parser/字段/规则链存在，不重做采集器或parser。

**证据：** `.omo/evidence/edr-review-20261030/telemetry.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** readiness后有效来源窗口；对齐UTC、PID和EventRecordID，分别证明production bus交付与EDR-544命中；有来源无交付定位首断点。

### E29-05 / P2：进程索引无全局容量限制

**状态：** 待处理；资源缺陷；实施归R4。

**拥有代码/证据定位：** console/server.js:1126; console/server.js:1181; console/server.js:1627。

**本次核对与边界：** 事件窗口裁剪不删除process Map。恢复20001条并摄取新实例后events=10000，processes=20001，LIMITS.processes不存在；不是估算精确OOM时间。

**证据：** `.omo/evidence/edr-review-20261030/process-index.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 100000强身份实例后索引不超明确上限，报告淘汰与截断；PID复用/父淘汰不误连，记录内存和查询耗时。

### E29-06 / P2：狩猎预算在完整行产出后才检查

**状态：** 待处理；资源缺陷；实施归R5。

**拥有代码/证据定位：** console/retro_hunt.js:573; console/retro_hunt.js:577; console/retro_hunt.js:583; console/retro_hunt.js:600。

**本次核对与边界：** 16MiB无换行文件、10MiB maxBytes，实际读取16777216字节，scanned_bytes=0、byte_cap。readline缓冲与deadline同样晚于读边界；CRLF重构行还有字节少计。

**证据：** `.omo/evidence/edr-review-20261030/hunt-budget.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 分块读前/读中约束真实字节、缓冲、deadline和取消；分列read_bytes/scanned_bytes，最多一个显式边界字节，覆盖CRLF/UTF-8/慢输入。

### E29-07 / P2：SDK gitlink 缺分发映射

**状态：** 待处理；可复现构建缺口；实施归R8。

**拥有代码/证据定位：** CMakeLists.txt:28; CMakeLists.txt:314; iMonitorSDK (git index mode 160000)。

**本次核对与边界：** gitlink固定3f3d8774，但未跟踪.gitmodules；git submodule status退出128。当前SDK嵌套工作区dirty保留，OFF构建可通过；手工本地路径不能证明干净检出可复现。

**证据：** `.omo/evidence/edr-review-20261030/console-engineering.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 核实可信upstream/revision/license；标准submodule或唯一显式外部依赖机制；干净检出OFF/ON/AUTO及缺ATL/SDK矩阵通过。

### E29-08 / P2：安装载荷未绑定同一构建验收快照

**状态：** 待处理；发布来源缺口；实施归R10。

**拥有代码/证据定位：** packaging/windows/build_installer.ps1:6; packaging/windows/build_installer.ps1:28; packaging/windows/build_installer.ps1:86。

**本次核对与边界：** 默认旧build目录取exe并复制当前规则/配置；manifest只哈希组装结果，driver_variant固定ALL。未证明已发布包确实混装。

**证据：** `.omo/evidence/edr-review-20261030/console-engineering.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 强制消费source/build/test manifest，校验exe、规则配置、variant、工具链和skip；缺清单、旧exe/新规则、错variant、输入漂移明确拒绝。

### E29-09 / P2：关键账本缺统一分段保留与恢复生命周期

**状态：** 待处理；长期运行能力缺口；实施归R11。

**拥有代码/证据定位：** user/incident_store.cpp:417; user/response_server.cpp:949; console/server.js:43。

**本次核对与边界：** incident每实例max_records后显式停持久化，已有健康计数；response长期增长，全历史恢复与50k recent ID窗口需统一策略；Node验链预算256MiB/200k，超过已有拒绝。

**证据：** `.omo/evidence/edr-review-20261030/response-audit.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 先定封段/前驱/manifest提交点/磁盘与保留策略；缺段、断电、磁盘满有明确状态；保留原件，人工恢复先哈希核验，禁止自动截尾/补换行/重算链。

### E29-10 / P2：回溯狩猎未覆盖轮转保留段

**状态：** 待处理；能力边界；实施归R12。

**拥有代码/证据定位：** console/events_rotation.js:3; console/retro_hunt.js:573。

**本次核对与边界：** events已有轮转保留，狩猎只打开活动eventsPath；历史IOC在.1/.2未纳入。该边界已公开，非狩猎完全缺失。

**证据：** `.omo/evidence/edr-review-20261030/console-engineering.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 活动段与保留段稳定快照，共享R5总预算，返回段/范围/不完整原因；只在旧段的IOC可命中，轮转/缺段不得伪装完整无命中。

### E29-11 / P2：当前仓库没有可分发的CI配置

**状态：** 待处理；工程缺口；实施归R9。

**拥有代码/证据定位：**  .gitignore:101; repository tracked CI inventory。

**本次核对与边界：** git ls-files .github/workflows .gitlab-ci.yml为空；本地脚本不等于托管端必跑门禁。本次在线读取GitLab项目87456415：pipeline总数为0，ci_config_path为空，Auto DevOps关闭，合并未配置必须pipeline成功；开放issue/MR也为0。共享runner启用不等于已有可运行pipeline；未穷尽其他独立CI服务，不能据此声称全组织没有CI。

**证据：** `.omo/evidence/edr-review-20261030/console-engineering.md`及本次`.omo/evidence/edr-review-20261030-01a18c44/remote-state.json`。

**验收：** 在已查明GitLab状态的基础上复核所用runner/其他CI集成；复用标准runner接本地build/CTest/console/MCP/Python/README/agent gates；反例失败阻断，区分配置、源码分发和远端实跑。

### E29-12 / P2：驱动/安装/权限/签名矩阵未闭环

**状态：** 现场待验；验证与发布缺口；实施归R13。

**拥有代码/证据定位：** docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md:11; docs/EDR_INSTALLER_2026-10-18.md:45。

**本次核对与边界：** none现场启动与测试签名历史存在；四变体卸载/活动Verifier、管理员安装/SYSTEM、严格隔离恢复/pipe权限、生产信任/Secure Boot仍需分别验证。

**证据：** `.omo/evidence/edr-review-20261030/response-audit.md; ctest.log; console.log`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** variant×OS×权限×签名逐项附二进制哈希、活动Verifier、结果和回滚。权限skip不计通过，驱动现场在R6本地出口后执行。

### E29-13 / P2：覆盖率缺口导出格式与内容错接

**状态：** 待处理；当前功能缺陷；实施归R3。

**拥有代码/证据定位：** console/public/index.html:1994; console/server.js:3673; console/server.js:3733。

**本次核对与边界：** 真实前端函数请求未带format=csv，HTTP返回JSON却下载为coverage_gaps.csv；显式CSV又只含referenceGaps，since改变neverFired而CSV字节不变。

**证据：** `.omo/evidence/edr-review-20261030/coverage-export.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 请求/MIME/扩展名一致；reference_gap和never_fired来自同一过滤结果，since/severity/tactic与导出一致；never-fired不解释为检测失效。

### E29-14 / P2：缺统一持续负载与检测效果基线

**状态：** 待处理；效果验收改进；实施归R14。

**拥有代码/证据定位：** user/event_bus.h:1389; user/event_bus.cpp:304; tests/event_delivery_tests.cpp:20。

**本次核对与边界：** 总线默认8192且满时淘汰最旧，有健康指标与小容量测试；缺固定启用集和代表负载下吞吐/尾延迟/资源/丢弃及关键正反例的联合验收。

**证据：** `.omo/evidence/edr-review-20261030/telemetry.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 预先声明负载/丢失预算和环境，记录P95/P99、RSS、磁盘、重试/丢弃、检测正反例；按数据判断容量，短测不外推生产误报率。

### E29-15 / P2：建立当前状态及每批验收的唯一入口

**状态：** 持续维护；任务治理；实施归R15。

**拥有代码/证据定位：** docs/EDR_PROJECT_REVIEW_2026-10-29.md; docs/AC28_01_INTEGER_ENCODING_2026-10-30.md; README.md:9。

**本次核对与边界：** 本轮已新增10/30状态入口并取代旧报告作为当前索引；后续仍需逐批更新，旧13条全部失败不再代表当前告警。历史原件保留日期及当时结论。

**证据：** `.omo/evidence/edr-review-20261030/baseline.json; source-stability.json; review-summary.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 每任务关联实现快照/证据/现场边界/最后核对日期，批次门禁更新；审核完成与产品验收完成明确区分。

### E29-16 / P2：旧 response outcome 的双端协议不一致

**状态：** 待处理；历史兼容缺陷；实施归R1。

**拥有代码/证据定位：** user/response_server.cpp:985; console/audit_chain.js:299。

**本次核对与边界：** 同一旧chained outcome缺requestId夹具，native从唯一pending attempt重建payload后接受，Node按原payload验链拒绝第2行。属于synthetic兼容反例，未证明用户真实历史出现。

**证据：** `.omo/evidence/edr-review-20261030/response-audit.md; ../edr-review-20261029/recheck/native-verified-result.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 同字节两端结论一致，缺唯一pending/action冲突/篡改拒绝；选唯一可辨识历史规则，保全原件，不依次尝试不同哈希到通过。

### E29-17 / P2：CSV保留可被表格解释为公式的起始值

**状态：** 待处理；导出文本边界；实施归R16。

**拥有代码/证据定位：** console/server.js:3304; console/server.js:3354。

**本次核对与边界：** 临时HTTP摄取/导出=1+1、+1+1、@SUM(1,1)仍原样双引号字段。未打开Excel或证明执行；CSV语法引号本身不声明单元格纯文本。

**证据：** `.omo/evidence/edr-review-20261030/csv-export-result.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 复用成熟CSV编码器escape_formulas并定义目标表格文本策略，覆盖公式前缀/制表/CR/LF/引号/Unicode，实际应用打开保存重开仍为文本；JSON原证据保持。

### E29-18 / P2：前端未显示恢复不完整与摄取存储故障

**状态：** 待处理；可观测性缺口；实施归R17。

**拥有代码/证据定位：** console/public/index.html:1263; console/public/index.html:1272; console/server.js:1359。

**本次核对与边界：** 真实临时残尾触发ingest503，stats200且recovery=partial、ingest_storage=recovery_required；现有前端函数仍connected (0 open)且未显示故障。

**证据：** `.omo/evidence/edr-review-20261030/storage-ui-result.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 连接、各账本写入健康、历史完整性独立显示；complete/partial/missing/recovery_required/字段缺失均覆盖，不自动解锁或修复。

### E30-01 / P2：MCP工具错误处理丢失请求响应

**状态：** 待处理；新增确认缺陷；实施归R18。

**拥有代码/证据定位：** console/mcp/src/server.mjs:8; console/mcp/src/server.mjs:83; console/mcp/src/server.mjs:139。

**本次核对与边界：** ConsoleError未导入，catch再抛ReferenceError。真实stdio initialize id1→limit0工具id2→ping id3，仅返回1和3；stderr为ConsoleError is not defined。校验阶段即失败，无HTTP。

**证据：** `.omo/evidence/edr-review-20261030/mcp-probe.json; console-engineering.md`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 本地参数错误、401/503、网络/超时都有同id的有界错误响应，下一ping正常，保留敏感信息裁剪；测试真实stdio进程而非仅handler函数。

### E30-02 / P2：MCP初始化原样认可任意协议版本

**状态：** 待处理；新增确认协议缺陷；实施归R18。

**拥有代码/证据定位：** console/mcp/src/server.mjs:48; console/mcp/test/server.test.mjs。

**本次核对与边界：** 真实stdio请求2099-01-01，服务原样宣告支持该版本。官方生命周期要求不支持时返回实际支持版本；本地29项专项通过未覆盖此边界。

**证据：** `.omo/evidence/edr-review-20261030/mcp-probe.json`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 复用官方MCP SDK的协商与stdio生命周期；请求未知版本时仅返回实际支持版，保证现有只读工具/schema/错误结果兼容，未知参数和初始化顺序有回归。

### E30-03 / P2：ProcessHollowingDetector信任硬编码词法系统路径

**状态：** 条件风险；检测器路径分类缺陷；实施归R19。

**拥有代码/证据定位：** user/process_hollowing_detector.cpp:92; user/process_hollowing_detector.cpp:115; tests/process_hollowing_detector_tests.cpp:122。

**本次核对与边界：** 链接未修改生产detector的原生probe：C系统映像不stamp，D同后缀给55/75；system32内嵌Users/AppData与含..路径给25/45。确认分类按词面；未证明实际collector提交..或本机为非C系统。

**证据：** `.omo/evidence/edr-review-20261030/native-probe.log`（多个文件以分号分列；历史原生response接受性明确指向10/29证据，不冒充本轮重编）。

**验收：** 先核对所有来源路径形状及实际系统根，使用Windows API/已有路径策略，来源未知显式标注；实际根/非根、..、大小写、device路径矩阵及detector→rule正反例。


### E30-04 / P2：GitLab源码快照落后当前本地实现

**状态：** 待处理；已在线核实的源码分发缺口；实施归R20。

**拥有位置：** 本地`codex` HEAD `8888899787f3d7f6898d62e6becab263fd0c63b5`及dirty清单；[GitLab项目](https://gitlab.com/ftyguhjk-group/ftyguhjk-project)全部分支/API。

**本次核对与边界：** GitLab仅有默认分支`edr-phase1-correctness`，SHA `12e505bea4c25d4756cd1b4644996667890238f5`，提交日期2026-10-11；远端根快照与本地历史并非同一提交。标准远端检出并不包含当前本地实现及未提交告警修复。此项描述源码交付差异，不证明已发布安装包有问题，也不意味着用户已要求本轮自动发布。

**价值/成本/依赖：** P2；1–2工程人日。否则其他机器和评审者只能取到旧功能。本项复用标准Git，依赖R8的SDK分发决定和R9的验收清单契约；准备与其并行，发布状态另行核验。与E29-11的CI门禁、E29-08的安装载荷同源性分别验收。

**证据：** `.omo/evidence/edr-review-20261030-01a18c44/remote-state.json`、`baseline.json`。

**验收：** 先形成只含审查后源码/锁文件/测试/文档的可review快照，保留远端历史和本地dirty，不强推、不整目录盲拷贝运行数据；固定local/dirty-source/remote-tree/binary四类摘要。明确发布范围后，远端树与同源验收清单对应，独立干净clone/archive可复验。仅准备完成时记prepared；未交付远端时不关闭此项，源码分发也不冒充产品整体现场验收。

## 交叉验证排除项及未升级的候选

- **撤回EDR-242“死信”。** 最初子代理假设user_writable必然outside-system，漏掉75分和独立词法分支。主代理直接链接未修改detector的原生probe实际得到25/45/55/75/80/100；降低配置门槛后低分可stamp，因此不列不可达规则。路径分类风险归E30-03，尚未证明来源会传递未规范化路径。
- **排除AutoResponder RNG fallback无效ID。** 当前ValidRequestId只要求16–64字符、字母数字/连字符及至少一条连字符，并不要求UUID。真实Ledger::Attempt写auto-...后Close/Open均成功（response-id-negative.log）；“会导致重启拒绝”的推断撤回。低层库对故意非法ID的校验不对称保留为防御性契约建议，未发现正常wire/AutoResponder触发，不另列核心缺陷。
- dotnet_proxy_exec_score由专用detector头文件定义并写入，不因字段常量初始字面检索漏掉而认定缺producer。
- T1090.003为已知精确标签差集；tunnel-tool启用建议不是多跳识别承诺。未新增多跳遥测前不得只贴标签“补覆盖”。MITRE的[多跳代理定义](https://attack.mitre.org/techniques/T1090/003/)要求识别代理链语义。
- 当前鉴权角色、只读MCP工具集合未发现read→admin升级路径；有界dedup不承诺全历史exactly-once，事件轮转后旧段重收不另立重复缺陷。
- incident已有全文件验链与流式读门控；共享Node拒绝unsafe是明确协议失败，不解释为原件必被篡改，也不通过关闭验证恢复可用性。
- Node通用chain verifier只认证链字节/序号，不认证response的attempt/outcome语义配对。有效哈希但action/requestId不匹配的合成链，Node verified而原生replay拒绝；作为R1/R2的语义与链可信度区分验收，不单列成哈希算法缺陷。自动树处置的隔离回调先于快照，需先明确快照覆盖宿主状态还是进程证据；目前不推定违反产品定义。
- 旧`_deferred_snippets.md`的未应用草稿不代表当前缺实现；现有ResponseAuditLedger与独立验链接口均已有生产路径，不重复应用旧续链片段。

## 可选改进与未实现能力（不挤占本批阻塞修复）

- P3配置治理：golden_ticket、hidden_artifacts、input_simulation、wifi_cred_theft的min_score在config.cpp:2669/2724/2841/3391明确accepted-but-not-consumed；类似dedup字段也有提示。先决定退役配置键或真实门控，并同步CLI/UI/文档，非静默漏接，不另加P1。
- Sigma仍有timeframe/聚合边界；如产品范围扩展，优先复用[SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma)而非自制通用parser；引擎时间关联能力另定验收。既有同字段OR不能重复实现。
- 外部审计锚点尚无独立信任根；内部hash链不能证明有写权限者未整体重算/截短。确定部署/信任需求后单独设计，不擅自接外部服务。
- C# tray工程存在，当前installer主要交付控制台JS/public；桌面组件publish/安装载荷和开发机硬编码路径属于单独可选交付任务，非控制台缺失。
- 系统化producer→字段→规则score可达性分析值得做，但本次只逐点验证高风险边界，没有给全体168个detector的全部状态函数穷尽证明；先用真实producer正反例，避免把0..100正则枚举当真实可达性。
- Retro Hunt导出API及测试已存在，但`console/public/retro_hunt.js:268`的详情页没有导出操作入口；若纳入操作员工作流，复用现有鉴权下载并明确重启后仅summary。记为可选UI完善，不能重建已有API或挤占协议阻塞修复。
- `user/driver_event_parser.cpp:34`在TLV头不足的1–3字节残尾处结束循环后可返回success。正常producer只写完整TLV；尚无生产坏帧证据。先定义严格坏帧契约，再决定新增短尾/奇数字节负例，暂列P3边界候选。

## 同日首次审查的验证记录

- Release增量检查退出0：MSVC14.44/SDK22621/Ninja/Release/iMonitor OFF；ninja无工作可做。既有build不是本轮空目录重建；另外在独立.omo工程编译当前生产IncidentStore/CorrelationEngine/ProcessHollowingDetector及response ledger probe成功。
- CTest100项：99通过、1权限跳过、0失败，129.20秒；控制台344项：343通过、1pipe权限跳过、0失败，21.33秒。MCP专项29/29；与控制台自动发现的用例有重叠，不相加为唯一用例数。
- Sigma converter113项：112通过、1PyYAML项跳过；pipeline4/4且实际传入native lint。首次unittest discover把discover当lint argv、导致117项中2跳过的调用已保留sigma.log，但最终以两个正确独立入口为准；native pipeline已实际执行。
- 新产品selftest13/13 verified、1tick篡改Node第1行拒绝且native Open退出2。真实incident writer产生1条完整持久记录，Node unsafe拒绝、API503，原件字节保持。
- HTTP复现process索引20001、事件10000；10MiB hunt预算实际读16MiB；改response status后历史HTTP200而verifier broken；coverage导出JSON/CSV错接；CSV公式文本保留；UI仍connected。MCP真实stdio复现缺id2响应及未来版回显。
- 原生detector probe只构造Event调用Enrich，不启动进程、不生成实际注入或修改系统；D盘/..结果属于模块确定性输入，不等于本机生产collector已交付此形状。
- quarantine_restore整项因令牌条件跳过；真实pipe子测试因DACL/EPERM跳过；IOC junction/file-symlink子断言环境不可用。测试整体成功不将这些能力算现场验收。
- README/agent/空白/产物索引门禁和最终source稳定性见`.omo/evidence/edr-review-20261030/`；机器总览为review-summary.json，findings.json/tasks.json保留统一编号及验收内容。历史主要独立证据文件与用户审查/计划未重写；复用build的Testing/Temporary属于本次测试刷新状态，当前LastTest另存本轮ctest-details.log，不声称该构建内部日志仍是旧版本。
- 浏览审查索引的插件bootstrap缺少browser-service.mjs，本机也没有canvas SDK/托管目录；采用独立HTML与既有本机Chrome/Playwright验证搜索、优先级/状态筛选、展开、19任务和390px布局。未安装或修改浏览器插件，该验证不代表产品UI验收。
- MemoraX检索返回历史线索后以UV_HANDLE_CLOSING异常退出；不把非零退出当作成功记忆查询。历史只用于定位T1/T2及旧验收边界，所有当前行为以本轮源码/文档/反例重核。

## 本次追加复核的实际验证结果

证据根：`.omo/evidence/edr-review-20261030-01a18c44/`；独立角色交付在`.omo/audit-20261030-01a18c44/{audit_integrity,telemetry_driver,console_mcp}/`。同日首次审查证据保留，不覆盖旧日志。

- 当前Release增量检查退出0，ninja无工作可做；MSVC14.44/SDK22621/Ninja/Release/iMonitor OFF。当前1135个产品相关文件既与首次审查快照一致，也在本次复核前后hash不变；不是空目录重编，也不证明SDK ON或driver构建。
- CTest100项：99通过、1权限跳过、0失败，201.53秒。控制台344项：343通过、1权限跳过、0失败；本次设置EDR_BIN、EDR_REPORTER_PROBE和EDR_ALERT_CHAIN_PROBE。MCP专项已包含于控制台自动发现；角色84项专项与32+2项专项不额外相加为唯一用例数。
- Sigma converter113项：112通过、1PyYAML项跳过；独立pipeline4/4且使用当前native lint。Node/npm审计含生产和开发依赖两次均退出0、已知advisory为0；只代表此次registry advisory结果，不是无漏洞证明。
- 新产品selftest13/13 verified；1tick篡改Node第1行拒绝、native Open退出2。主代理重跑同源码既有native incident probe产生新账本，Node unsafe拒绝且API503；原件字节保留。该incident探针是复用同日构建，不冒充本次独立重编。
- 主代理独立MCP stdio复验：初始化2099-01-01仍原样回显，工具请求id2无响应、stderr为`ConsoleError is not defined`，后续ping id3正常。审计角色用独占临时HTTP账本复验response与alerts读侧链信任缺口；驱动角色离线Sysmon runner契约退出0，现场仍待验。
- GitLab在线结果：1个10/11源码快照分支、0 pipelines、0开放issues、0开放MR，新增E30-04/R20；未创建或发送issue/MR/消息，未触发pipeline或推送。未覆盖的权限、真实响应、driver/Verifier、VM和安装矩阵仍保持待验。
- 本机canvas SDK/托管目录缺失，Browser插件连接缺少`browser-service.mjs`；提供独立HTML审查索引并用既有本机Chrome/Playwright检查筛选/展开/任务映射及390px布局，不修改插件。该页面仅展示审查结果，不作为产品UI验收。

## 成熟方案复用与规划原则

优先沿现有BCrypt/Node crypto、精确字符串、verifyFileStream、bounded stream、Map和标准Git/CI能力。CSV使用[csv-stringify的escape_formulas](https://csv.js.org/stringify/options/escape_formulas/)，MCP生命周期优先复用[官方TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)；[官方协商规则](https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle)要求返回实际支持版本。实现时重新核实维护版本/许可证并锁依赖，不根据本报告预设未来包版本。

驱动注销/卸载先核对Microsoft [CmUnRegisterCallback](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-cmunregistercallback)及[DRIVER_UNLOAD](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_unload)的真实契约；内部NTSTATUS不替代VOID卸载回调的终态。SDK采用[Git标准映射](https://git-scm.com/docs/gitmodules)，CI采用实际提供方的[标准runner/pipeline](https://docs.gitlab.com/ci/quick_start/)。成熟库不替代本项目审计分段提交协议和进程身份语义。

推荐先R1→R2恢复证据正确性，同时可做R3/R16/R17及R18；随后R4/R5/R19有界化和路径契约；R6/R7作为独立驱动/现场轨道；R8→R9/R10形成可复现交付，R20并行准备可审查源码、实际分发单列验收；R11/R12建设长期能力；R13/R14关闭现场和负载证据，R15每批同步。本轮交付审查与计划，未进入产品实施。
