# EDR 统一整改与验收开发计划 — 2026-10-30

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 完成当前incident精确协议与读取可信度、资源边界和MCP修复，再验证可复现分发、长期账本和真实Windows交付。

**Architecture:** 保持collector→EventBus→detector/RuleEngine→alert/incident→Reporter/console及认证响应边界。复用告警精确字符串/BCrypt/Node crypto、现有流式验链和有界读取、Map、标准Git/CI/installer；CSV及MCP协议使用成熟开源库，审计segment提交状态由本项目明确契约。

**Tech Stack:** C++17/Windows API、MSVC/CMake/CTest、Node20+ ESM/Express、PowerShell、Python3.12；R16复用csv-stringify，R18复用官方MCP SDK，版本在实施时按维护状态和兼容性锁定。

**Spec:** [当前审查与问题证据](../../EDR_PROJECT_REVIEW_2026-10-30.md)。HEAD `8888899787f3d7f6898d62e6becab263fd0c63b5`，本次1135文件hash快照及与同日首次审查的同源对照位于`.omo/evidence/edr-review-20261030-01a18c44/`。实际工作区有未提交告警修复；执行前重新核对，禁止仅检出HEAD而丢失本计划依赖的修复。

> **状态台账（2026-10-31 收口）：** R1/R2/R3/R4/R5/R12/R16/R17/R18 与 R6 的代码+本地门禁子阶段已完成并通过全量门禁（CTest 104/104、console 407/0/1 跳过）；R6 现场余项留 R13；R8/R9/R10 本地配置层完成（干净检出矩阵/远端流水线/安装器清单正反例待验）；R19 detector 接线与 R11 实现层已由并发批次落地（`user/image_path_policy.h`、`console/audit_segments.js`——R11 生产写侧/读侧接线未开始，E29-09 open）；R22 六处中 E30-08/09/10-3/10-4 已修（reg_notify 热路径零分配化、IOCTL 访问位、auto_responder follow-up、listener 失败记账），policy.c/event_queue.c 计数在途；R14 四场景实测留证（quick 由 CTest 门禁 + baseline/overload/disconnect 证据 `.omo/evidence/r14-load-20261031/`）；R7/R13/R20 及 R21–R26 继续开放。分批提交被 Mimosa 预提交扫描的测试夹具 key 假阳性阻断（批次表见收口报告第七节）。逐项状态、证据与门禁结果见 [收口审查与执行报告](../../EDR_PROJECT_REVIEW_2026-10-31_CONVERGENCE.md)；下文 checkbox 保留为各执行会话的工作跟踪。

## 总体目标与实施边界

本轮仅审查与规划，以下产品任务均未由本轮实施。旧T1/T2、AC28-01告警分支已有实现；R1只做剩余incident及旧response，不重建已有告警probe。任务编号沿用10/29 R1–R17及同日新增R18/R19，本次在线证据新增R20源码分发，当前22工作项映射20任务（R1合并两项，R18合并两项），其中R15为持续维护。22项中21项待处理（P1三项/P2十八项），不是22个已发生故障。

方案选择：建议采用“按契约小批次修复→回归→现场/发布”的顺序；全量推倒重构会扩大已证实契约的回归面，继续只增加detector/规则又不能解决当前incident503和可信度问题，均不作为本轮实施方向。新能力P3（完整Sigma、多跳识别、托盘、外部锚点）单独立项，不混入当前出口。

## Global Constraints

- 工作区已有改动和嵌套SDK dirty全部保留；不reset/stash清理或覆盖历史日志。执行前保存产品源码与构建产物hash和dirty清单。
- 成熟GitHub/npm方案优先，先核实官方文档、Node floor、许可证、维护状态和lock；不自制替代通用MCP协议或CSV编码器。对审计提交/身份业务语义复用已有模块、定义最小扩展。
- 主流程失败必须显式；禁止静默吞错、全量读取兜底、多种哈希算法试到通过、旧链重算、自动截尾/补换行或身份降格。
- 响应默认dry-run、身份绑定、持久化attempt→证据钩子→动作→outcome、未知结果不自动重试继续有效。现场测试与本地回归分别记账。
- shared CMake/main/Event/config/rules接线由主代理串行集成；只读reviewer不修改产品、不执行真实响应。项目角色显式gpt-6-luna并区分派发参数与实际模型证据。
- 所有非噪声修改收尾同步README与当前日期；内部模块/协议变化同步CODE_WIKI，构建陷阱按仓库权威约定记录。实际运行README/agent/diff gates。
- 每个修复先以本轮反例形成RED，再最小实现、GREEN、独立复核。每任务结束形成可单独审查的diff与证据；提交/发布不在本轮授权动作内。
- 本计划的新字段、容量20000、负载30min/5min等为可审查规划决策，不宣称当前已实现；实施若被测量推翻，主代理先更新决定与验收再推进。

## 阶段目标与依赖

A：R1→R2恢复审计正确性；R3/R16/R17修导出和健康呈现，R18修MCP互通，独立小批次可并行。B：R4/R5/R19使资源和来源路径边界可解释。独立轨：R6定义driver失败终态，R7完成Sysmon9有效现场窗口。C：R8干净依赖→R9标准CI/验收清单→R10同源打包；R10可先消费本地清单，不等待远端权限；R20并行准备源码差异与同源快照，消费R8分发决定和R9清单契约，实际发布按明确范围执行。D：R1/R2→R11分段；R5→R12多段狩猎。E：R6本地出口/R10→R13现场矩阵，R4/R5及拟发布生命周期稳定→R14负载基线。R15每批贯穿。

阶段出口：A真实writer→Node→API兼容，坏链不正常展示；B输入和资源预算有正反例；C从干净输入重建并拒混装；D段界/故障回放一致；E现场和效果矩阵逐项通过或明确未验，不能把环境skip转成通过。

## Review Focus

1. 超2^53/uint64/相邻tick/Unicode/安全旧链与不可认证历史：R1必须真实writer、Node、重启同字节验证。
2. 验证后文件变化、窗前篡改、超预算/legacy/mixed：R2按同快照决策，不缓存旧信任给新内容。
3. PID复用、父淘汰、迟到以及长无LF/CRLF/UTF8/取消：R4/R5/R12约束实际对象与真实读取。
4. 注销失败producer驻留、断电残尾、错variant/旧exe新规则、权限skip：R6/R11/R10/R13分别提供失败矩阵。
5. MCP参数/HTTP/timeout错误丢响应、未知协议，以及CSV公式文本和UI存储异常：R18/R16/R17用真实边界联合测试。
6. 词法路径中的..、实际非C Windows根、设备路径和规则低分：R19不凭注释断言死信，也不把未知来源当系统可信路径。

## 任务清单（成本/风险/验收由主代理统一）

估算单位为工程人日，含定向回归与常规复核，不含等待来宾/证书/runner/上游确认；不作为日历承诺，跨模块设计和现场故障会改变成本。每任务有独立验收产物，可分批合入。

### R1 / A：完成incident及旧response剩余审计协议

**工作项：** E29-01、E29-16。**成本：** 2–4人日。**依赖：** 无；告警实现复用。**Owner：** audit/incident/response owner；共享协议主代理串行。

**Files：** user/correlation_engine.cpp; user/incident_store.cpp; console/incidents.js; user/response_server.cpp; console/audit_chain.js; tests/response_stream_replay_tests.cpp; 新tests/incident_chain_probe.cpp与console/incident_chain_native.integration.test.js; CMakeLists.txt。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** FILETIME统一规范uint64十进制字符串；内部比较BigInt、JSON输出仍字符串。必须同时替换incidents.js的asInt/Number排序路径，不能只改writer后再次丢精度。chain_seq维持safe number；现有告警fixture/probe不重建。旧outcome仅允许结构可辨识、唯一pending+action的协议；无法认证旧number保留原件且明确不兼容。哈希验证与attempt/outcome语义配对分别记账，有效哈希但action/requestId冲突不得被解释为合法响应。

- [ ] **1. 固化失败/边界证据：** 用真实IncidentStore::Open/OnIncidentOpened写确定性Incident/Stage（134376660920188499/500、2^53±1、uint64 max）形成RED；新增edr_incident_chain_probe目标及edr_incident_chain_cross_language_tests，CTest通过EDR_INCIDENT_CHAIN_PROBE注入Node集成。断言verify.status=verified、API200且body.integrity.status=verified、body.completeness.status=complete，精确字符串/相邻tick排序不丢失；再用当前时钟走端到端。旧response同字节两端同判，篡改与非唯一pending拒绝。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** ctest --test-dir <build> -C Release --output-on-failure -R "alert_chain_cross_language|incident|response_stream|audit_recovery"; node --test console/audit_chain.test.js console/incidents_stream.test.js。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 真实writer/reader兼容矩阵；关闭E29-01剩余及E29-16分别记账，项目审计协议出口。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 字段类型消费者漂移、历史低位已丢、Unicode和恢复差异；禁止重算旧链。

### R2 / A：把读侧信任绑定同一快照

**工作项：** E29-02。**成本：** 1–2人日。**依赖：** R1的协议决定；不要求等待所有现场验收。**Owner：** console/audit owner。

**Files：** console/server.js; console/audit_chain.js; console/public/index.html; console/server.test.js。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 复用verifyFileStream和incident stable-snapshot/concurrency模式；API新增chain_trust与completeness、snapshot状态（规划）。broken/unreadable/limit_exceeded正常查询503；legacy/mixed兼容只读呈现但必须返回原状态和legacyPrefix，UI持续标注未认证前缀，禁止转成verified或作为处置依据。只有整个返回范围认证才显示verified；复用256MiB/200k验证预算、共享并发门禁，response尾读仍受16MiB/20k及分页约束。

- [ ] **1. 固化失败/边界证据：** 用本轮status篡改夹具建立RED：正常历史可读，坏链不再HTTP200普通展示；窗前损坏、verify后追加/替换、legacy/mixed、超预算、并发都有明确状态；alerts列表/导出同策略。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/server.test.js console/audit_chain.test.js console/incidents_stream.test.js。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** response/alerts查询和UI共享可信度语义，关闭E29-02。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 全历史验证延迟与快照失效；有界并发，禁止缓存旧信任贴给新内容。

### R3 / A：修正coverage导出格式与两类内容

**工作项：** E29-13。**成本：** 0.5–1人日。**依赖：** 无；与R16在server.js串行集成。**Owner：** console owner。

**Files：** console/public/index.html; console/server.js; console/server.test.js; 新console/coverage_export_ui.test.js（提取实际UI函数并请求临时HTTP runtime）。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 导出显式format=csv；同一filtered snapshot输出kind=reference_gap|never_fired，列technique/rule_id/config_key/detector/reason；命名、MIME、列定义发布说明一致。

- [ ] **1. 固化失败/边界证据：** 保留本轮实际前端函数→HTTP反例为RED；since让never-fired由1变2时对应CSV行变化；严重度/战术/空技术/上限元信息同JSON，禁止仅验表头。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/server.test.js console/coverage_export_ui.test.js。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 可打开的正确CSV及准确过滤语义，关闭E29-13。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 新增列影响消费者；Never-fired只代表观察窗无命中。

### R4 / B：约束进程索引且保持父实例语义

**工作项：** E29-05。**成本：** 1–2人日。**依赖：** 无；R14依赖此出口。**Owner：** console/process identity owner。

**Files：** console/server.js; console/public/index.html; console/process_hunt.js; console/server.test.js; console/process_hunt.test.js; console/mcp/test/process_hunt.test.mjs。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 增加显式process容量，优先Map与现有实例键；淘汰最旧可用实例，父实例失去后报告unknown，不按PID误连。初始批准容量采用20000，与events上限同量级；变更阈值需负载证据。

- [ ] **1. 固化失败/边界证据：** 100000实例、同PID不同创建时间、迟到/父淘汰、恢复后新摄取均覆盖；Map<=20000、retained/evicted/truncated可见，查询耗时与RSS记录；路径不退为按PID关联。 进程树API和UI必须显示partial/truncated/淘汰计数，MCP保留相同元信息及已存在的客户端裁剪note。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/server.test.js console/process_hunt.test.js console/mcp/test/process_hunt.test.mjs。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 有界process索引、容量/性能报告，关闭E29-05。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 淘汰会降低历史完整度，必须随结果显式报告。

### R5 / B：把狩猎预算落实到实际读取边界

**工作项：** E29-06。**成本：** 1–2人日。**依赖：** 无；R12依赖此出口。**Owner：** console/query streaming owner。

**Files：** console/retro_hunt.js; console/retro_hunt.test.js; console/retro_hunt_route.test.js; console/server.js; console/server.test.js。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 复用已有bounded chunk模式；read_bytes是真实文件字节，scanned_bytes是完整处理记录字节；共享maxBytes截止，最多+1边界字节；在读中执行maxLine/maxScanMs/取消，释放描述符。

- [ ] **1. 固化失败/边界证据：** 本轮16MiB无LF/10MiB预算RED；CRLF/UTF8分片、行恰限/超限、慢stream、取消、并发测试；断言read_bytes<=maxBytes+1，deadline只容许声明的单次IO粒度。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/retro_hunt.test.js console/retro_hunt_route.test.js console/server.test.js。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 有界读取计量及事件循环响应证据，关闭E29-06。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 不能用提前停止统计但继续读完整文件来假通过。

### R6 / 独立驱动：定义并修复驱动异常终止状态

**工作项：** E29-03。**成本：** 3–5人日。**依赖：** 先完成Microsoft DDI资源状态设计。**Owner：** driver owner；target/wire reviewers只读。

**Files：** driver/driver_entry.c; driver/reg_notify.c; driver/proc_notify.c; driver/thread_notify.c; driver/image_notify.c; driver/ob_notify.c; driver/minifilter_skeleton.c; driver/wfp_skeleton.c; driver/event_queue.c; driver/device.c; 新tests/driver_lifecycle_contract_tests.cpp及可控DDI wrapper（仅测试注入）。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 先写DriverEntry失败、WDM卸载、minifilter mandatory unload三张注册/撤销/驻留/资源状态表。保留首错，纳入image/Ps及WFP runtime unregister的NTSTATUS；资源回收前证明producer全部撤销。ObUnRegisterCallbacks、FltUnregisterFilter及DriverUnload为VOID，不虚构返回状态；minifilter强制卸载也不因FilterUnloadCallback返回错误而停止。区分WDM无打开文件/IRP的卸载前提与minifilter控制设备的句柄生命周期，不能把不可达timeout分支当已复现故障。

- [ ] **1. 固化失败/边界证据：** 对有NTSTATUS结果的Cm/Ps/WFP注销API注入失败并保留首错；对VOID的FltUnregisterFilter/DRIVER_UNLOAD验证同步撤销、排空、回调和驻留契约，不能虚造失败返回。验证活跃producer不会访问已释放queue/device/image；四变体各自本地门禁。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** 四变体现有构建命令；本地失败注入测试；R13独立来宾Verifier日志。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 关闭R6代码/本地设计与失败注入子阶段；E29-03保留field_pending，R13在R6本地出口之后完成现场Verifier，才关闭现场余项。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 只有保留数据但代码卸载仍危险；不得sleep/无限重试代替终态证明。

### R7 / 独立现场：复验Sysmon9生产交付

**工作项：** E29-04。**成本：** 0.5–1.5人日。**依赖：** 可读取Sysmon频道的既有来宾；当前probe构建。**Owner：** telemetry owner。

**Files：** scripts/sysmon_live_probe.cpp; scripts/verify_sysmon_delivery.ps1; tests/sysmon_live_probe_contract_tests.py; tests/sysmon_live_runner_tests.ps1; docs/EDR_SYSMON_OBSERVABILITY_2026-10-27.md。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 复用已有runner/trace及既有触发器，readiness后触发；同UTC/PID/RecordID串联source/query/callback/queue/parser/bus，collection_ok与rule_ok分开。 默认不改产品；仅在新现场证据证明probe/runner契约不足时改其工具路径，生产修复另立关联反例。

- [ ] **1. 固化失败/边界证据：** 离线runner契约先过；有效现场来源有RecordID，生产bus相同ID且EDR-544如条件命中；无源视无效窗口，有源无交付记录首断点后另定最小修复。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** cmake --build <build> --target edr_sysmon_live_probe; py -3.12 tests/sysmon_live_probe_contract_tests.py; 按10/27指南运行PowerShell runner。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 提交有效现场窗口和通过证据才关闭E29-04；仅定位首断点属于诊断完成，E29-04保持open/partial并关联后续最小修复，不能以诊断失败关闭交付验收。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 不要并开另一个消费方改变生产队列；不调整Sysmon策略掩盖原链路问题。

### R8 / C：恢复SDK依赖干净检出

**工作项：** E29-07。**成本：** 1–2人日。**依赖：** 上游/revision/license核实。**Owner：** dependency owner；CMake主代理串行。

**Files：** 新.gitmodules或唯一外部依赖接口; CMakeLists.txt; README.md。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 默认标准git submodule固定当前可信revision；若分发不保留gitlink则选择单一显式外部依赖方案。ON需ATL+SDK头库，AUTO报告实际能力，OFF独立。

- [ ] **1. 固化失败/边界证据：** 独立干净检出OFF/ON/AUTO及缺ATL/缺SDK矩阵；映射能初始化固定rev，失败在配置阶段明确；用户嵌套SDK字节/hash/dirty不变。 同时验证GitLab常规clone+submodule init及source snapshot/archive：后者不带gitlink时明确执行同一已核实上游+固定revision的唯一外部获取步骤，不把缺依赖archive称为开箱完整。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** git submodule status; 三模式cmake configure/build；不用现有SDK副本充当干净检出。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 可复现SDK输入和配置矩阵，关闭E29-07。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 上游许可和当前dirty不可擅自替换；不发明静默下载/路径兜底。

### R9 / C：接入实际托管方CI门禁

**工作项：** E29-11。**成本：** 1–2人日。**依赖：** GitLab线上已查为0 pipeline、空ci_config_path、Auto DevOps关闭；实施前复核runner/其他独立CI；R1/R8稳定后绑定发布门禁。**Owner：** build owner。

**Files：** 实际提供方CI定义（当前remote为GitLab）; .gitignore; README.md。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 当前远端为GitLab，使用受跟踪的.gitlab-ci.yml与标准Windows runner，复用仓库现有门禁；只有明确迁移托管方才改用对应标准CI。Windows用户态与driver/admin现场分开。CI产物写source/binary/toolchain/test/skip验收清单，沿用现有工具；本地配置通过、远端实际job通过和源码已分发分别记账。共享runner enabled不作为可用WDK/ATL或已有pipeline证据。

- [ ] **1. 固化失败/边界证据：** 受控坏规则/失败回归/README漂移分别让job失败；正确快照通过；真实writer集成环境变量必设，缺probe不得悄悄跳过。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** 本地完整命令见全局门禁；远端pipeline实际job链接/状态另记。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 跟踪的CI配置和远端/本地分离证据，关闭E29-11。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 未触发远端时只能报告配置/本地预检；不要重复已有外置pipeline。

### R10 / C：强制同源构建验收清单打包

**工作项：** E29-08。**成本：** 1–2人日。**依赖：** 本地source/build/test清单；R9可后接。**Owner：** packaging/build owner。

**Files：** packaging/windows/build_installer.ps1; tests/installer_package_tests.ps1; tests/installer_smoke_test.js; README.md。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 清单须包含source树摘要、exe/规则配置/driver哈希、variant、toolchain、test/skip、生成时间；manifest对比本次输入后才打包，保留既有载荷逐文件hash。 本地清单只证明一致输入、防误混装，发布来源背书要求R9可信CI artifact或明确签名来源；组装后复核payload字节与输入清单，覆盖检查与copy间竞态。

- [ ] **1. 固化失败/边界证据：** 缺清单、旧exe+新规则、构建后文件修改、错variant和替换驱动分别RED；相同快照正常打包/安装器smoke通过。 先用现有StageOnly流程生成独立验证安装目录，再跑smoke；安装/修复/卸载生命周期与SCM/SYSTEM现场验收分开。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** powershell -File tests/installer_package_tests.ps1 -PayloadDir <验证载荷目录>; node tests/installer_smoke_test.js <StageOnly验证安装后的目录>; 新增清单正反例。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 可追溯安装包输入与拒混装证据，关闭E29-08。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 不把组装后hash等同于共同构建/测试；不强制等待远端CI才做本地验证。

### R11 / D：统一审计账本分段/保留/人工恢复

**工作项：** E29-09。**成本：** 4–7人日。**依赖：** R1→R2；独立协议设计与评审出口。**Owner：** audit/recovery owner。

**Files：** user/alerter.cpp; user/incident_store.cpp; user/response_server.cpp; console/audit_chain.js; console/incidents.js; 新版本化segment manifest与恢复指南; console/server.js响应audit/verify路由; 新console/audit_segments.test.js及native segment故障回归。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 保留现有chain公式，选择跨段chain_seq和chain_prev全局连续；manifest记录每段首尾seq/hash、前段末hash、封段状态和retainedStartSeq，新增版本化识别。先封段刷盘、再原子提交manifest、再启用新活动段，按各崩溃窗口明确恢复。有意保留淘汰后只声明retained_range认证，completeness=retention_pruned，不能称全历史完整；意外缺段broken。native/Node/HTTP同契约。跨50k ID仍明确有限去重窗口，不承诺全历史exactly-once。协议设计出口复估4–7人日。

- [ ] **1. 固化失败/边界证据：** 段界写入/manifest提交各断电点、缺旧段、partial尾、磁盘满、超预算、重启、篡改、跨50k ID正反例；人工恢复先备份原件+hash+验证完整前缀，输出独立新段及操作审计。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** ctest -R "audit|incident|response_replay" --output-on-failure; Node完整验链/incident/读侧专项；新增segment故障矩阵。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 长期生命周期协议、writer/reader统一回放与运维流程，关闭E29-09。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 标准轮转包不负责链提交；不自动截尾、补换行、重算旧链或遗忘后宣称全历史去重。

### R12 / D：扫描轮转事件段的统一狩猎窗口

**工作项：** E29-10。**成本：** 1.5–3人日。**依赖：** R5硬预算；无需等全部审计分段实现。**Owner：** console/hunt owner。

**Files：** console/retro_hunt.js; console/events_rotation.js; console/server.js; console/retro_hunt.test.js。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 仅扫描既有受保护events保留段，按固定快照集合/顺序扫描；共享bytes/time/matches预算，返回segments/range/completeness和首个停止原因。

- [ ] **1. 固化失败/边界证据：** IOC只在.1/.2仍命中；扫描中轮转/替换/缺段、重复边界、长行、总预算及取消均覆盖；不能将partial解释无命中。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/retro_hunt.test.js console/events_rotation.test.js console/server.test.js。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 可解释多段狩猎结果，关闭E29-10。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 保留段文件身份/轮转竞态和重复事件去重，禁止遍历任意路径。

### R13 / E：完成安装/driver/权限现场矩阵

**工作项：** E29-12。**成本：** 3–5人日。**依赖：** R6本地出口后跑driver；R10后跑安装；子矩阵可独立。**Owner：** build/driver/response owner。

**Files：** 现有VM/installer/driver验证脚本; docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md; 新现场验收记录。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 按NONE/MINIFILTER/WFP/ALL、支持OS、普通/管理员/SYSTEM、测试签名/生产信任分别记录；reuse现有sandbox工具和回滚基线，不默认更改Secure Boot。

- [ ] **1. 固化失败/边界证据：** 记录实际active Verifier、二进制hash、install/start/reboot/stop/unload/repair/uninstall、pipe DACL与quarantine restore；任何权限/环境skip单列未验，不计通过。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** 按已核实的现有现场指南执行；每变体独立结果与回滚记录。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 逐矩阵证据或明确外部阻塞，关闭E29-12；完成相应driver失败注入后关闭E29-03现场部分。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 有权服务/驱动真实行为影响系统，只在执行阶段依既有环境流程安排；本轮不执行。

### R14 / E：建立持续负载及检测效果基线

**工作项：** E29-14。**成本：** 1–2人日。**依赖：** R4/R5；计划纳入发布的R11/R12稳定后重测。**Owner：** telemetry/build owner。

**Files：** 复用tests/ntlm_validation_load_tests.cpp中Pipeline/latency/persist计量模式；新tests/edr_pipeline_load_test_main.cpp、tests/fixtures/load-baseline.json、scripts/measure_edr_load.ps1；CMakeLists.txt主代理接edr_pipeline_load_probe。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 已有NTLM 60秒/6000事件门禁继续复用，不重复建设。新增可参数化EventBus→NTLM/ProcessHollowing detector→生产RuleEngine→Alerter/Reporter→临时console场景：稳定100evt/s持续30min，另5min超载10000evt/s；输入按固定seed 80% PROCESS_START/20% Security4776，source RecordID/强进程身份可追踪。开启对应两检测器、仅本机Reporter/spool；其余检测器关闭并声明覆盖范围。PowerShell每1秒采CPU/RSS/IO字节及health。首批现有链路先出基线，拟发布R11/R12后按相同输入复测。

- [ ] **1. 固化失败/边界证据：** 新runner接--scenario/--output-dir，30min基线要求非预期总线丢弃=0、可关联告警push→persist P95<=2秒（沿已有NTLM基准）；P99和CPU/RSS/磁盘先完整测量并在后续发布批准预算。5min超载与临时console断开30秒分别记录dropped/retry/spool和恢复；支持2秒smoke但不作为持续验收。无真实Windows事件源，collector现场另由R7/R13负责。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** cmake --build <build> --target edr_pipeline_load_probe; powershell -File scripts/measure_edr_load.ps1 -ProbePath <build>/edr_pipeline_load_probe.exe -ScenarioPath tests/fixtures/load-baseline.json -OutputDir <独占证据目录>。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 可重放负载与检测效果基线，关闭E29-14。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 主机负载和启用集强影响结果；先测后调容量，不靠扩大队列掩盖交付阻塞。

### R15 / 持续：逐批更新任务与验收状态

**工作项：** E29-15。**成本：** 每批0.5以内人日。**依赖：** 所有任务出口；本轮当前入口已完成。**Owner：** 主代理；docs/build owners核验。

**Files：** README.md; docs/EDR_PROJECT_REVIEW_2026-10-30.md; 本计划; 每批验收记录。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 稳定沿用E29/E30、R编号，记录open/partial/closed及对应source hash、反例、测试、现场边界；历史原件不改，链接标明被当前入口替代。

- [ ] **1. 固化失败/边界证据：** 每项结论都能回到拥有代码/同快照证据；扫描数量重算，计划/JSON/HTML计数一致；没有证据的任务保持开放。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node scripts/readme_sync_check.js; py -3.12 scripts/agent_config_check.py; git diff --check。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 当前任务索引与每批证据一致，E29-15本轮入口完成、后续持续。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 未提交工作区与并发变更需重新快照；不把branch/commit存在当验收。

### R16 / A：统一CSV表格文本输出

**工作项：** E29-17。**成本：** 1–2人日。**依赖：** 无；R3共享server.js串行集成。**Owner：** console/export owner。

**Files：** console/package.json; console/package-lock.json; console/server.js; console/server.test.js; 导出UI契约测试。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 复用成熟csv-stringify，显式escape_formulas:true；统一alerts/events/coverage/gaps四条生产CSV出口。按列schema区分不可信字符串和可信数值：对不可信文本保全为表格文本，可信数值保留number含负数，不将任意遥测文本强制转数值。目标Excel等应用的Unicode/分隔/空白策略在验收前固定；原始JSON/哈希证据不变。
**实施决定（2026-10-31 收口）：** 生产四条出口全部经 `console/csv_export.js` 的 `csvText()` 先 String 化再交给 stringify——即全部单元格按表格文本输出（含负数加引号）。该实现比本节"可信数值保留 number"更保守（消除表格应用对任何单元格的公式/数值解释面），作为已验收实现保留；模块级测试仍验证 stringify 层对数值字段的 number 透传能力（`console/csv_export.test.js`）。目标表格应用（Excel）打开行为保持现场待验，不据此声明 R16 全部现场验收完成。

- [ ] **1. 固化失败/边界证据：** 本轮HTTP算术文本反例RED；= + - @ TAB CR LF、引号/逗号/Unicode/负数与普通文本正反例；声明目标表格应用中打开保存重开仍按文本，未实测则保留现场待验。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/server.test.js; 导出联合测试；目标表格应用验收。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 统一CSV文本策略与用户可用导出，关闭E29-17。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 锁文件/API/Node版本兼容，库选项不自动覆盖所有目标应用解释差异。

### R17 / A：展示恢复完整性与摄取存储状态

**工作项：** E29-18。**成本：** 0.5–1人日。**依赖：** 现有T1/T2 API已具备，不重做后端。**Owner：** console/UI owner。

**Files：** console/public/index.html; 新console/storage_health_ui.test.js（提取实际UI函数+临时HTTP）；必要浏览器断言。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 分开展示connection、per-ledger ingest_storage、history recovery。旧版本无字段=unknown；不增加自动修复/重试/解锁按钮。

- [ ] **1. 固化失败/边界证据：** 真实HTTP partial+recovery_required喂现有UI，断言不再显示单一健康状态；complete/missing/unknown/每账本单故障及stats失败覆盖，浏览器验证可见文案。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/storage_health_ui.test.js console/server.test.js; 浏览器验证实际产品状态。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 操作者能识别缺历史与停止摄取，关闭E29-18。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 连接成功不是采集/磁盘健康；保持T1/T2的明确失败语义。

### R18 / A：复用官方SDK修正MCP生命周期与错误响应

**工作项：** E30-01、E30-02。**成本：** 1–2人日。**依赖：** 独立；与R1/R2结果兼容。**Owner：** MCP owner。

**Files：** console/mcp/package.json; 新console/mcp/package-lock.json; console/mcp/src/server.mjs; console/mcp/src/tools.mjs; console/mcp/test/server.test.mjs。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 优先复用官方TypeScript SDK的Node ESM可用维护版本、stdio transport和版本协商；锁定兼容Node20+版本与许可证。官方当前已区分v2拆包与仍维护的v1.x，先核对当前tools schema/2025-06-18初始化兼容矩阵再锁包，不照旧示例盲装主分支。保留TOOLS/buildHandlers/ConsoleClient只读接口，不重写HTTP客户端；明确导入/映射ConsoleError，所有工具错误都返回相同request id的isError响应。若升级引入意外管理写面即拒绝该集成。

- [ ] **1. 固化失败/边界证据：** 先加入本轮两个实际stdio RED：limit0 id2必须收到isError响应，未知2099版不得宣告支持；补401/503/网络/超时、已知版本、坏JSON、大包、初始化顺序、后续ping及25+既有工具schema兼容。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** node --test console/mcp/test/server.test.mjs console/mcp/test/process_hunt.test.mjs; 真stdio独立probe。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 正式MCP生命周期与有界错误响应，分别关闭E30-01/E30-02；现有29项保持通过。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** SDK版本/最低Node/schema迁移与错误文本泄密；在实施时核实维护版本，不自制另一套RPC协议。

### R19 / B：明确检测器系统路径与来源契约

**工作项：** E30-03。**成本：** 0.5–1.5人日。**依赖：** 先采集来源路径形状与非C系统支持决策。**Owner：** detection/telemetry/system-path owners。

**Files：** user/process_hollowing_detector.cpp; user/process_hollowing_detector.h; tests/process_hollowing_detector_tests.cpp; producer契约核对user/collector_proc_etw.cpp、user/collector_proc_poll.cpp、user/driver_event_parser.cpp及driver/proc_notify.c；只在采集证据要求时修改其字段赋值。核查无现成共享实现时新增user/image_path_policy.h/.cpp与tests/image_path_policy_tests.cpp；Event字段/CMake由主代理串行。所有产品任务同时更新README；协议/内部结构变更更新CODE_WIKI。行号使用审查报告定位，执行时按符号重定位。

**Interfaces / 具体决定：** 先核对来源DOS/device/NT路径形状，核实散见response/quarantine的策略是否可共享；当前没有已证实的通用image canonicalizer。无可复用实现时定义唯一QueryWindowsImageRoots与ClassifyImagePath(input, roots, originFormat)→{canonical,kind:system|outside|unknown,reason} provider，复用Windows路径/系统目录API；涵盖System32/SysWOW64/WinSxS、非C root、WOW64重定向。未知格式/查询失败显式unknown，不回落C盘，词法user_writable不冒充ACL证明。

- [ ] **1. 固化失败/边界证据：** 将本轮生产detector实现上的native probe（合成路径输入）25/45/55/75/80/100作为行为基线；C/D root与..、大小写、分隔/device/未知路径正反例，规范化前后目标一致，实际producer→detector→rule验证误报/漏报边界；EDR-242不作为死信。
- [ ] **2. 确认RED有效：** 仅在独立输出目录运行上述反例，核对失败来自目标契约；本来已有能力或环境无效则修正测试/记录，不能盲改产品。
- [ ] **3. 最小实施：** 在上述拥有文件落实Interfaces；不修改无关主流程，不增加隐式兜底；共享文件串行接线。
- [ ] **4. 定向验证：** ctest --test-dir <build> -C Release -R "native|telemetry_contract|behavior_contract|rule_lint" --output-on-failure; 新专用路径契约测试。预期目标断言全部通过；环境依赖项需单列实际执行/跳过，skip不等于任务所有现场验收完成。
- [ ] **5. 复核与交付：** 来源/路径分类明确定义、真实root正反例，关闭E30-03的模块风险并单列现场限制。 同步当前任务索引和文档，执行全局门禁；保留可review diff、命令退出码、产物hash与限制。

**风险与控制：** 实际collector可能已规范化，禁止夸大为生产绕过；不把检测路径启发式当真实空洞注入证明。

### R20 / C：准备并交付可审查的当前源码快照

**工作项：** E30-04。**成本：** 1–2人日。**依赖：** R8的SDK分发决定、R9的source/build/test清单契约；差异梳理和快照准备可并行。**Owner：** 主代理/source distribution owner；build/docs reviewer只读核验。

**Files / 归属：** 标准Git分支和索引；`.gitignore`；`README.md`；`docs/EDR_PROJECT_REVIEW_2026-10-30.md`；已有source/build/test manifest。本任务不另造通用导出器，也不包含功能修复；R8/R9各自拥有依赖和CI实现。

**Interfaces / 具体决定：** 分别记录local commit、dirty source digest、remote commit/tree、binary digest；用标准`git diff/branch/archive/clone`准备可审查快照。当前GitLab是独立根快照，不能假定本地codex可直接fast-forward，更不能强推覆盖远端历史。只传递经审查的源码、锁文件、测试和文档；运行JSONL、密钥、机器状态和第三方SDK按各自边界处理。源码分发与整体验收为不同状态：当前缺陷可在review快照中如实标open，不能把有缺口的快照标成产品全验收通过。

- [ ] **1. 固定差异范围：** 保存本地dirty与远端branch/tree，列出远端缺少的当前实现、未提交修复、排除文件及对应状态；再次核对GitLab分支，不能使用本次只读快照替代执行时状态。
- [ ] **2. 准备可review快照：** 在独立checkout形成标准Git差异，包含当前已验证告警修复及必要测试/fixture/lock；保持本地原工作区和远端历史不变。产出source manifest，并分别标记prepared、published、field-accepted。
- [ ] **3. 复验分发输入：** 从候选源码的干净clone/archive构建，按R8选择的唯一SDK模式执行；跑本计划完整门禁，必需native probe不可省略；校验候选源码与验收清单一致、排除运行数据/凭据。此为标准Git交付验证，不额外编写镜像实现的单元测试。
- [ ] **4. 实际交付：** 在明确的发布目标和范围内推送可review分支/快照，使用连接器核对远端SHA/tree及实际pipeline。若本次任务仍限审查或只准备快照，则保持prepared、E30-04开放，不自动发布。
- [ ] **5. 独立接收验证：** 从远端新检出验证source manifest和README/构建/测试入口；记录接收端结果及权限/driver skip。远端树与清单一致且可复验才关闭源码分发项，安装/签名/现场余项继续由R10/R13分别验收。

**验收命令：** `git status --short`、`git diff --check`、`git ls-files`、`git ls-remote gitlab`；候选干净检出的完整build/CTest/Node/MCP/README/agent命令见下文；发布后GitLab连接器读取branch/pipeline核验。产物必须附候选tree/source/binary摘要与测试日志。

**风险与控制：** 独立历史合并、遗漏dirty修复、误带运行数据/第三方SDK以及远端并发更新。先完成具体可review结果，再执行明确要求的外部写入；不整目录盲拷贝、不重置本地、不强推远端。


## 全局门禁与验收记录

以下从仓库根运行；`<build>`为当前实施快照的独立构建树，不无条件使用旧.omo路径。

`cmake --build <build> --parallel 4`，随后`ctest --test-dir <build> -C Release --output-on-failure`。Node控制台全量在console目录执行`node --test`；必须设置EDR_BIN、EDR_REPORTER_PROBE、EDR_ALERT_CHAIN_PROBE为本次产物绝对路径，否则集成范围缺失必须显式阻断相应关闭声明。R1新增incident probe同样在CTest注入，不允许环境缺失悄悄跳过必需集成。

MCP独立`node --test console/mcp/test/server.test.mjs console/mcp/test/process_hunt.test.mjs`；Sigma用`py -3.12 tests/sigma_to_edr_tests.py`和`py -3.12 tests/sigma_pipeline_tests.py <build>/edr_rule_lint.exe`，避免unittest discover的位置参数干扰；README`node scripts/readme_sync_check.js`、agent`py -3.12 scripts/agent_config_check.py`、空白`git diff --check`均退出0。

每批真实产品selftest输出到新文件，独立verifyFileStream全部有效并有篡改负对照；不要只数告警条数。记录source/binary/fixture hash、工具链/配置、测试总数/通过/失败/skip及内部子断言skip、现场矩阵、未关闭项目。权限/驱动/安装现场未做则维持待验。普通全量通过不抹掉已复现功能缺陷（本轮MCP29项通过但真实错误分支仍失败即例）。

## 本计划的自审与预期成果

22工作项全部映射到R1–R20，逐项存在成本、拥有文件、依赖与验收；T1/T2与告警修复不重复，EDR-242死信/RNG fallback无效ID误报排除，T1090.003、hunt导出UI、短TLV尾部等P3保留为可选范围。链hash验证不冒充响应语义验证。共享协议/源码拥有文件、输入输出决定、RED/GREEN、现场与本地出口均明确；纯Git分发使用实际交付验证而不写无意义镜像测试。依赖R6本地设计→R13现场不存在相互等待环；R10本地清单不依赖远端CI实跑；R12只依赖真实预算不无谓依赖所有审计分段；R20可先prepared，远端验收另记，不形成R9必须先发布才可定义CI的循环。

预期产物依次为：精确审计协议与读侧信任、可用导出/健康UI/MCP、有界索引和狩猎、driver失败状态设计及Sysmon现场证据、可复现SDK/CI/同源包和可审查远端源码、长期账本/多段狩猎、完整现场及负载证据与持续任务索引。仅当每项验收实际满足时分别关闭，不以文档/任务已建立冒充产品完成。本次追加复核实际为CTest99通过/1跳过、控制台343通过/1跳过、告警13/13有效及1tick篡改拒绝；这些结果不关闭计划中尚未实施的产品任务。
