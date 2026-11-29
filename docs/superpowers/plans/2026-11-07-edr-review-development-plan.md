# EDR 全面审查后的开发计划（2026-11-07）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. 本轮仅完成调研和规划，下面复选框均代表后续工作，不能据本文件直接宣称已实施。

**Goal:** 修正已证实的状态/审计/配置错误，闭合长期审计生命周期及平台验收，形成可重现、可审查、状态真实的 EDR 候选交付。

**Architecture:** 保留现有 collector → EventBus → detector/RuleEngine → sinks 主架构；复用分段 manifest、verified ledger、Reporter spool、WFP 持久事务、安装维护事务和现有 CI。优先针对拥有者模块修正边界，跨语言协议和共享接线由主代理串行整合。

**Tech Stack:** C++17/Windows API、WDM/minifilter/WFP、CMake/CTest/MSVC/WDK、Node.js/Express/ws、官方 MCP SDK、csv-stringify、PowerShell、现有 Sigma 工具链。

**Spec:** [本轮审查及目标依据](../../EDR_PROJECT_REVIEW_2026-11-07.md)。基线 HEAD `8888899787f3d7f6898d62e6becab263fd0c63b5`，实际输入为 203 项 dirty 的当前工作树；源码起始摘要见审查报告。旧计划按当前结论承接，不全量重跑历史开发任务。

## 全局约束

- 用户要求先调查后规划。本轮不实施产品改动；后续以本计划的单项输入、产出及验收推进，不盲目增加检测器或重复现有功能。
- 优先成熟开源/平台设施；每项开始先核对现有实现和现有依赖。新依赖须检查维护状态、许可证、Windows 兼容、可重现分发与实际收益；禁止手写现成 SDK/CSV/coverage 等通用设施。
- 从触发输入、状态不变量和实际主流程定位根因。不用吞异常、假空历史、自动换路径或重复真实动作掩盖失败。
- 保留既有 dirty 文件、未跟踪文件、子模块改动及 staging。共享 `main.cpp/config/Event/CMake/native_tests` 和协议更新只由主代理串行整合。
- 默认 dry-run、明确的真实开关、目标身份、证据可信门、持久 attempt/outcome 顺序均保留。隔离须在 EDR 崩溃/重启后保留并读回，未知状态不报告成功。
- 各项状态分别记录 `source / local_automation / field / published`；skip、未执行、环境阻断不记为通过。性能和覆盖率数字仅适用于实际测量环境。
- 每次源码/测试/配置/构建/文档交付同步 README；内部结构变化同步 CODE_WIKI；构建坑位按仓库文档分工记录。运行 `node scripts/readme_sync_check.js`，非零不得收口。
- 所有后续子代理显式 GPT-6 Luna；角色独占所有权；只读复核角色不执行真实响应。拟议角色编制不意味着所有角色同时启动。
- 不在本轮提交、推送、发布、安装驱动、运行安装器、执行真实处置或修改 VM/防护设置；现场任务有独立执行与恢复前提。

## Review Focus

1. 提前返回、异常和存储失败后，每条已持久化 attempt 的终态及关联身份必须可解释；T02。
2. 证据目录缺失、不可读、坏 manifest 和大量条目下，不把部分结果说成完整，不阻塞全控制台；T03。
3. 轮转/归档/检查点每个持久提交点中断后，历史完整性、响应去重和未完成请求状态不丢失；T05/T06。
4. minifilter mandatory stop、在途回调和注销失败的真实语义；T01/T09。
5. 主机隔离规则仍存而 EDR 重启、系统查询失败或部分规则异常时，状态与网络行为一致；T07。

## 总体顺序、价值与工作量

建议以可验证的正确性和发布可控性为目标，随后完成长期运行和现场验收。暂缓全仓重构和为了规则数量增加新能力。人日为熟悉项目的一名工程师的粗估，不含环境准备、长时间测试等待与故障回溯，不是交付日期承诺。

阶段 0：T00 固定基线和任务归属；阶段 1：T16 WFP 契约、T14 spool 提交、T02 审计终态、T03 证据查询，并启动 T01 现有生命周期策略现场核实；阶段 2：T05/T06 长期审计及 T04 配置、T15 总线内存预算、T17 policy 同步、T18 卸载/维护事务；阶段 3：T07–T11 平台、严格门禁和负载；阶段 4：T12 文档台账、T13 候选交付。任务编号便于追踪，不代表执行顺序；T12 从阶段 0 开始随每项同步，不等最后补文档。

```mermaid
flowchart TD
  T00["T00 基线与归属"] --> T01["T01 驱动生命周期现场核实"]
  T00 --> T02["T02 审计终态"]
  T00 --> T03["T03 证据查询"]
  T00 --> T04["T04 配置契约"]
  T00 --> T05["T05 留存与检查点设计"]
  T00 --> T14["T14 spool原子提交"]
  T00 --> T15["T15 总线内存预算"]
  T00 --> T16["T16 WFP classify契约"]
  T00 --> T17["T17 policy代际一致性"]
  T00 --> T18["T18 卸载事务恢复"]
  T05 --> T06["T06 实现长期审计生命周期"]
  T00 --> T07["T07 隔离现场"]
  T00 --> T08["T08 Sysmon现场"]
  T01 --> T09["T09 安装驱动响应矩阵"]
  T02 --> T09
  T16 --> T09
  T17 --> T09
  T18 --> T09
  T00 --> T10["T10 严格验收与覆盖矩阵"]
  T06 --> T11["T11 长期负载与质量"]
  T03 --> T11
  T14 --> T11
  T15 --> T11
  T07 --> T13["T13 可复现候选交付"]
  T08 --> T13
  T09 --> T13
  T10 --> T13
  T11 --> T13
  T04 --> T13
  T12["T12 全程文档台账"] --> T13
```

## T00 / P0：固定实际源码基线及所有权（0.5–1 人日）

**价值与风险：** 所有后续结果可追溯；避免把本地未提交功能当缺失或把旧二进制当当前验收。没有产品行为改动。

**文件：** `scripts/build_provenance.js`、`AGENTS.md`、`.gitmodules`、当前 dirty/未跟踪清单及独占 evidence/build 目录；不为了清点重置它们。拟 owner：主代理；build-verifier 复核。

- [ ] 比较本轮 source-before、source-after 与新执行时文件摘要，逐文件/逐 hunk 标记既有改动、当前任务和其他会话归属；核对子模块 commit/dirty 和 fixture 追踪状态。
- [ ] 固定同一 candidate source，记录工具链、选项、规则/fixture 摘要，选择独占构建树。先运行既有 `build_provenance.js snapshot`，不改写摘要算法。
- [ ] 复用 `scripts/ci_windows.ps1 -BuildDir <独占目录> -IMonitor OFF` 基线门禁；输出实际失败/skip、各 gate 日志和 source stability。ON 和驱动变体按 T13 补矩阵。

**接口/产出：** `source-snapshot.json`、所有权清单、测试运行账本及日志路径；后续所有任务输入同一个摘要。**验收：** 任何二进制与结果能回指源码/选项/规则；原有改动完整保留。

## T01 / P1 验收：现有驱动生命周期策略现场核实（1–3 人日另加现场）

**依据：** F01；依赖 T00。**文件：** `driver/minifilter_skeleton.c` 的 `EdrMiniUnload`、`driver/driver_entry.c` 的公共 teardown、`driver/lifecycle_cleanup.h`、producer stop 接口、`tests/driver_lifecycle_contract_tests.cpp`、安装维护的变体策略。owner：driver-specialist；独立 wire/target 复核和 build-verifier。

- [ ] 对照官方 Filter Manager/DDI 契约核实 `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` 和显式 `fltmc unload`。F01 强制卸载候选已排除，不先以该候选改代码；列在途 handle、注销失败、DriverEntry 回滚、NONE/WFP 维护重启矩阵。
- [ ] 为首个可失败点补契约/并发测试并运行，保留失败证据。平台专属语义用 VM 故障注入证明，portable fake 只证明其模型内不变量。
- [ ] 现场发现新的可达失败反例后才修改对应 owner 模块；现有禁止 mandatory stop、允许拒绝 non-mandatory 卸载的策略不因历史报告重复重写。
- [ ] 在可回滚 VM 验证 service-stop 被拒绝、non-mandatory unload 成功/拒绝、启动失败、注销失败及并发 I/O；记录 verifier、事件日志、转储与制品哈希。

**接口/产出：** 每变体加载/维护/卸载允许矩阵和生命周期证明，交 T09/T13。**验收：** 没有回调/在途执行继续引用已卸载映像；明确失败行为；所有发布变体有现场证据。该任务不通过时其他无关功能可继续测试，但相关生产发布持续阻断。

## T02 / P2：playbook 拒绝也有完整审计终态（0.5–1 人日）

**依据：** F03；依赖 T00；与 T01 可并行。**文件：** `console/server.js` 的 `/api/playbooks/:id/run`、`console/response_statuses.js`（如需状态词）、`console/ledger_readback.test.js`、`console/alerts_trust_boundary.test.js`、`console/playbooks.test.js`。owner：playbook-specialist；audit-run-analyst/safety-reviewer 只读复核。

**接口：** 消费现有 `verifiedAlerts()` 的 `chain_trust/completeness/snapshot`；保持 503 `untrusted_alert_evidence` 和零原生调用。输出 `runId/caseId/step/action` 可关联的拒绝结果；不得引入自动重试。

- [ ] 把本轮真实/dry-run 反例加入正式回归：legacy/mixed 证据拒绝时，若 attempt 已写必须存在相同身份的拒绝 outcome，503 必须含 runId；拒绝后后续步骤与 case 不再派发。
- [ ] 运行该回归确认当前失败；复用现有审计 append/状态词，统一收敛各 early-return，而非散加漏记分支。
- [ ] 补审计 append 失败、证据读取失败、目标缺失和断连路径，验证不误报真实动作完成。
- [ ] 执行 `node --test console/ledger_readback.test.js console/alerts_trust_boundary.test.js console/playbooks.test.js`，再运行 console suite 和 README check。

**验收：** 允许拒绝发生在 attempt 前且没有伪动作记录；凡已写 attempt 都有可解释终态或显式存储不可用，runId 可追溯；verified 门控与默认 dry-run 保持。

## T03 / P2：有界且诚实的证据查询（2–3 人日）

**依据：** F04/F05；依赖 T00。**文件：** `console/server.js:4000` 起 `/api/evidence`、现有 `console/path_guard.js`、相关前端 evidence 展示代码、`console/server.test.js`；仅在路由职责需要时抽出一个 evidence-query 模块。owner：console-api-specialist；query-streaming 与 docs-sync 协作。

**接口：** 保留 requestId/rule/severity/time 过滤；响应明确 `availability/completeness` 和真实扫描范围，分页总量只有完整扫描才声明精确。沿用现有 query gate 的 busy/error 契约，具体新字段在第一步冻结并测试，不能实现与 UI 各用一套名字。

- [ ] 定义输出契约并用当前 12 manifest/limit=1、EACCES 反例写失败测试；加目录不存在、坏 JSON、部分读取失败与过滤条件场景。
- [ ] 复用 Node `fs.promises.opendir`/异步文件 I/O 和现有 path guard/query gate；确定有界索引或有界流式查询，根据实际读取工作量而非输出条数记预算。索引若新增，必须定义恢复/失效状态。
- [ ] 目录不可读返回不可用，部分异常明确 partial；前端显示状态；不把 200 空数组当存储错误兜底，也不把未扫描记录当不存在。
- [ ] 测试数千条、单项接近 8 MiB、慢 I/O 和并发健康查询，记录 event-loop delay、读取字节数和峰值内存。先实测再设环境适用预算。

**验收：** 小分页不触发无上限同步工作；严格执行所定义预算；可读范围和遗漏原因可见；权限故障不再返回完整空结果。预期产出为一个完整接口及 UI/测试变更集，不分头改互不兼容的分页和状态协议。

## T04 / P2：配置值与真实消费路径一致（1–3 人日）

**依据：** F06；依赖 T00。**文件：** `user/config.*`、`config/edr.config.json`、四个 detector 构造/处理实现、`user/main.cpp` 接线、配置与 detector 测试、README。owner：主代理接线，detection/rule-coverage 提交消费契约。

- [ ] 逐键建立“parse → Config → main → ctor/OnEvent → 行为 → 文档”表，包括四个 min_score、dedup/window/capacity 的不消费键及历史 auto_response.enable_kill。
- [ ] 四个 min_score 默认按兼容弃用处理：保留明确告知且从有效配置示例移出；若确需用户阈值，则先确定与已有 55+ 评分带及规则门槛的关系，单项设计后实现，不能直接把 parse 字段接成任意新门槛。
- [ ] 为每个决策补配置告知/拒绝测试；真实支持的键必须有相同生产输入在不同配置下改变结果的正反例，覆盖去重/状态不应被低阈值输入消耗。
- [ ] 运行相应原生配置/detector suite、生产 rule lint、文档同步；确认不会引入第二套真实响应开关。

**验收/产出：** 配置契约表；每个保留键有真实效果或清晰兼容弃用状态；README/schema/默认值/启动告知一致。不以新增 detector 为完成手段。

## T05 / P1：冻结长期审计留存与检查点设计（2–3 人日）

**依据：** F02；依赖 T00。**文件：** `user/audit_ledger_segments.h`、`user/audit_segment_manifest.h`、`user/response_server.cpp` 的请求重放状态、`console/audit_segments.js/audit_chain.js/verified_ledger.js/incidents.js`、现有 v1 fixtures。owner：audit-chain-recovery；主代理统筹，integrity/native-replay/ledger-scalability 只读评审。

- [ ] 测量当前多段重启和查询成本，记录 console 256 MiB/200000 条聚合预算、manifest 4 MiB 上限、响应已见请求窗口及未完成 attempt 恢复语义。
- [ ] 复用现有 v1 retained_range 形状，比较保留完整原始归档与热窗口/可信检查点两种方式的完整性、恢复和资源成本；按真实部署磁盘与审计要求冻结一套方案。不把删除旧段作为默认维护动作。
- [ ] 在设计中确定 checkpoint 内容/身份校验、响应去重与 pending 状态、归档所有权、留存边界、字节/段数/年龄预算、迁移及回滚；明确 `complete/retained_range/unavailable` 的全端契约。
- [ ] 用共享 fixtures 枚举 seal→pending→create→ready→checkpoint→archive 每个适用提交点中断、磁盘满、缺段/篡改/外部替换结果，并做设计复核。

**接口/产出：** 可由 T06 直接实现的状态机、字段规范、配置预算和共享 fixtures；签名/认证边界和历史完整性声明明确。**验收：** 既能有限资源继续运行又能恢复响应关键状态；尚未冻结的问题以设计阻塞项列出，T06 不先行猜写。

## T06 / P1：实现长期审计生命周期（5–10 人日，取决于 T05）

**依赖：** T05 产物。**文件：** 三账本 writer/恢复、分段 helper、console 分段 reader、相关原生/Node 契约及恢复测试、配置/健康/文档。owner：audit-chain-recovery 实现主路径，response/incident 各自拥有状态语义，主代理统一协议和接线。

- [ ] 按 T05 每个提交点写失败/恢复测试，先复现预算跨越后的不可用；复用既有跨语言 probes，不再写独立链算法。
- [ ] 联动完成 writer/checkpoint/归档与 reader；只在可验证归档和检查点提交后执行保留动作，未完成请求状态不能被淘汰。
- [ ] 原件保留迁移路径、旧 v1 兼容、缺段/损坏/短写/磁盘满与进程中断均显式失败；记录 health/只读查询状态，禁止换空账本续写假成功。
- [ ] 跑跨语言 shared fixtures、三账本 recovery tests、console trust/readback tests；跑超出原查询记录/字节预算的长历史与重启场景，度量磁盘/启动/查询上界。

**验收/产出：** 与 T05 精确一致的生产闭环；长期增长受已定预算约束；范围声明真实；已成功动作/未知动作不会因剪裁变成可重放请求；恢复与错误可观测。T11 复用其测量数据，避免重复跑同场景。

## T07 / P1：隔离持久策略现场验收（1–3 人日另加环境）

**依据：** G02；依赖 T00 与可恢复 Windows VM。**文件/入口：** `user/host_isolation.*`、`tests/host_isolation_tests.cpp`、原生响应状态/console reconciliation。owner：response-specialist；target-identity/system-path/reconciliation 只读核对各自边界。

- [ ] 先运行 `edr_host_isolation_tests`，核对当前 WFP 持久 provider/filter、事务、允许端点/端口语义和 unknown 状态；不重写成动态会话隔离。
- [ ] VM 验证 IPv4/IPv6、TCP/UDP、入站/出站、管理通道与非管理流量、其他既存阻断策略。
- [ ] 注入事务失败/查询失败/部分外部篡改/解除失败，终止再重启 EDR，并测试系统重启；关联原生 attempt/outcome 与系统规则读回。
- [ ] 隔离后关闭 native/console 开关，核对状态查询与管理员恢复路径；若需要重启并重新启用才能恢复，明确告知并验证流程，避免留给操作者无记录的手工删规则。

**验收/产出：** 进程崩溃/重启后隔离仍存在且正确恢复，状态 unknown 时不报 isolated/restored 成功；管理通道行为符合已定义策略；逐案例日志与哈希。没有 VM 权限时明确保持未验收，不能用 fake 关闭此任务。

## T08 / P1：Sysmon ID 9 同记录生产闭环（1–3 人日另加环境）

**依据：** G01；依赖 T00、Sysmon 版本/配置及日志权限。**文件/入口：** `scripts/verify_sysmon_delivery.ps1`、`scripts/sysmon_live_probe.cpp`、`user/collector_sysmon.cpp`、`tests/sysmon_live_runner_tests.ps1`。owner：telemetry-contract；detection 消费规则结果，build-verifier 记录现场状态。

- [ ] 使用现有 probe/runner，记录源码/制品/Sysmon config 摘要、readiness、UTC、PID/ProcessGuid、EventRecordID 和日志代际。
- [ ] 同一目标记录逐段核对 Windows 原生日志→subscription/pull→render/parser→EventBus trace→EDR-544，定位首个实际断点后再修改其 owner 模块。
- [ ] 正例、未产生来源事件、日志清空/代际变化和来源可读但投递失败分别出证据；修复后先回归对应 production test，再跑现场。

**验收/产出：** 同一 EventRecordID 交集真实非空，collector delivery 与规则命中分别可核对；零来源或零交付保持失败/未完成，不合成一条 XML 代替现场。

## T09 / P1：驱动、安装、签名与真实响应矩阵（3–6 人日另加环境）

**依据：** G03 及 F01 排除后保留的现场边界；依赖 T00、T01（相应变体）、T02/T16/T17/T18 和可回滚提权 VM。**文件/入口：** `packaging/windows/setup.ps1/maintenance.ps1/build_installer.ps1/edr.iss`、签名脚本、driver variants、preaction/response/quarantine 的生产 API。owner：build-verifier 统筹，driver/response/quarantine 分别实施场景。

- [ ] 每个准备交付变体验证新装、运行中升级、复制/注册/启动失败、取消和机器重启后的持久事务恢复，核对旧载荷/配置/恢复策略/任务/运行状态。
- [ ] 分开记录 Test 与 Production 包、用户态/内核/安装器签名及时间戳、SCM 类型和依赖；验证完整来源清单、篡改载荷拒绝及来源冲突停服前阻断。
- [ ] 验证默认 dry-run、权限不足、受保护目标拒绝、一次性进程真实动作、文件隔离/恢复及失败重连。核对“身份/策略→持久 attempt→证据→动作→outcome”，未知结果只读核对不自动重试。

**验收/产出：** 同一候选制品的矩阵与恢复证据；没有用安装脚本契约代替实际运行。未通过相关 mandatory unload 或正式签名条件的制品不标 production-ready。

## T10 / P2：严格验收分层及风险覆盖矩阵（2–4 人日）

**依据：** G04/G05；依赖 T00，可先行。**文件：** `.gitlab-ci.yml`、`scripts/ci_windows.ps1/ci_gate_helpers.ps1`、`CMakeLists.txt`、现有原生/Node/PowerShell suites。owner：build-verifier；各 owner 提供故障场景，主代理统一注册。

- [ ] 建立需求/输入/生产路径/测试名/真实执行/环境跳过对照表，优先 T02/T03/T06/T01/T07 的故障路径；对 canary、collector 壳层等仅在确认无生产覆盖后补测。
- [ ] 保留普通开发门禁允许环境 skip；增加隔离受控 Windows release acceptance lane，显式 `-RequireNativeResponse`，并用现有必需 case 校验让缺依赖/skip 非零。
- [ ] 复用 Node 内建 coverage 和适配 MSVC 的成熟覆盖工具，锁定版本/包含排除范围；先产可信行/分支报告再确定门槛。不宣称全仓测试覆盖率为“通过测试数/文件数”。
- [ ] 验证 gate 解析器能识别空报告、skip、失败、缺日志和错误制品；远端运行记录和本地记录分开归档。

**验收/产出：** 普通绿与严格验收绿可区分；所有必需原生 case 实跑且无 skip；风险场景有测试名/证据；覆盖仪器的范围与限制明确。缺少提权 runner 时发布验收保持未完成，不降低要求。

## T11 / P2：持续负载、恢复和检测质量（2–4 人日另加运行等待）

**依据：** G05；依赖 T03/T06/T14/T15，真实 collector 结果消费 T07–T09 的环境准备。**文件/入口：** `scripts/measure_edr_load.ps1`、`edr_pipeline_load_tests`、Reporter/EventBus/health/provenance 既有输出、生产 detector/规则正负例。owner：build-verifier；telemetry-loss/transport-health 分析。

- [ ] 固定硬件、启用集、规则集、seed、源码/制品摘要。已有 100evt/s×30min 等合成结果作为历史对照，当前版本实测另记。
- [ ] 常态、超载、慢盘/大段、网络断连、spool 重启恢复分别测吞吐、push/persist P95/P99、CPU/RSS/IO、dropped/retry/ACK/backlog；明确来源丢失与 sink 丢失。
- [ ] 用生产事件正负例评估误报、漏报、窗口和身份边界，优先修正有可重现影响的场景，禁止以新增规则数代替质量目标。
- [ ] 如确认同步持久化是瓶颈，先用数据确定预算，再评估成熟存储/批量设施；不在没有基线时改总线架构或降低 durable flush。

**验收/产出：** 可重放的常态/过载/恢复数据与质量样例；预算由实测冻结；掉数、重复及无法检测的时间窗可见。不把合成负载外推成真实 Windows采集器能力。

## T12 / P2：当前入口文档及状态台账（0.5–1 人日，贯穿全程）

**依据：** F07；T00 后随每项更新。**文件：** README、CODE_WIKI 的相应责任段、本轮审查/计划以及未来交付状态文件。owner：主代理汇总后 docs-sync 收口。

- [ ] 历史报告保留日期与适用 snapshot；README 当前入口只指向最新经核对状态，移除“未接线/仅内存”等已过时的当前断言。
- [ ] 每项分别维护 source/local/field/published 与证据，不用“已完成”一词覆盖四个维度；配置弃用、保留范围与默认 dry-run 清晰。
- [ ] 每批重新扫描数量、配置、CLI/路由/目标；执行 `node scripts/readme_sync_check.js` 和 `git diff --check`。人工检查语义一致性，不能只依赖计数脚本。

**验收：** 文档不再驱动重复开发，数量和含义都与当前 snapshot 一致。本轮将修正已确认的入口矛盾；后续维护不因此免除。

## T13 / P1：可复现的候选源码交付（1–3 人日另加远端等待）

**依赖：** T00 与对应候选纳入的任务/验收；T01 阻断的变体不能借本任务发布。**文件/入口：** build provenance、锁文件、子模块/fixture 分发、CI artifacts、安装来源清单。owner：主代理准备变更集，build-verifier 复核。

- [ ] 依 T00 所有权准备最小可审查变更集与只读候选检出，确认未跟踪源码/fixture/锁文件均进入候选；保护用户运行数据和秘密。
- [ ] 干净候选重建 iMonitor OFF/ON、各交付驱动变体，执行普通与可用的严格 lane；关联源码、二进制、测试日志、签名后摘要和安装包清单。
- [ ] 若用户后续要求提交/推送或发布，再核对远端分支、pipeline和目标制品；prepared/published/field-accepted 分别记账。本轮不执行这些外部写入。

**验收/产出：** 候选可独立检出、复建、复验；没有将 dirty 本机或历史日志冒充远端发布。所有延期项保留明确 gate 与 owner；无证据的状态写未验证。

## T14 / P1：spool 原子发布与崩溃边界（2–3 人日）

**依据：** F08；依赖 T00，可与 T01/T02 并行。**文件：** `user/reporter_spool.*`、`user/reporter.cpp`（仅状态消费若需要）、`tests/reporter_spool_tests.cpp`、相关健康/配置测试。owner：transport-reliability；audit-chain-recovery 与 build-verifier 复核持久边界。

**接口：** 保留 `ReporterSpool::Store(const std::string&, ReporterSpoolItem&)`、`Open(std::vector<ReporterSpoolItem>&)`、ACK 和现有目标 fingerprint；Store 成功意味着完整持久记录已发布，恢复枚举只消费已提交项。

- [ ] 为 CREATE_NEW 后、header/body 中间、flush 前后、原子发布前后设置确定性故障/子进程中止测试；加入一个旧完整 backlog 项，验证它仍可恢复投递。现有 corruption tests 保留用于已提交项损坏拒绝。
- [ ] 复用 Windows 同目录临时文件及无覆盖原子重命名设施，保留 owner-only ACL、父目录与句柄身份检查；完整记录持久后再占最终 `.spool` 名并进入内存队列。
- [ ] 明确未提交文件的所有权、恢复诊断与清理规则，清理失败必须可见；不删除未知文件、不忽略已提交记录损坏。ACK 失败仍保留未确认项。
- [ ] 运行 `ctest --test-dir <build> -C Release --output-on-failure -R "reporter_spool|reporter_metrics"`，再覆盖断连/重启与 ingest ACK 集成。

**验收/产出：** 未完成 Store 不再污染已提交记录枚举；新项未提交可明确报告失败，旧 backlog 不被未提交残片阻断；已发布损坏项仍 fail-closed；原子发布/清理失败有精确状态。真正断电及磁盘缓存保证需单独限定，不把子进程终止等同硬件断电。

## T15 / P2：EventBus 字节预算与大事件压力（2–3 人日）

**依据：** F09；依赖 T00，纳入 T11。**文件：** `user/event_bus.*`、`user/config.*`、`user/health_heartbeat.*`、大字段 collector/parser 的原有截断规则、EventBus/health/load 测试。owner：telemetry-contract/reporter-health；主代理串行接线字段及配置。

- [ ] 对默认配置与允许的 `powershell_max_script_chars=1048576` 配置测量队列、事件复制与增强后的峰值；冻结单事件/总队列内存预算及度量口径，明确包括哪些动态字段开销。
- [ ] 在既有队列中维护可核对的字节准入与退队计数；条数和字节预算同时生效；在 `Push` 入口决定拒绝/淘汰策略并用健康指标区分原因，不静默截断主流程证据字段。
- [ ] 用少量大事件、极多小事件、慢 sink、并发 push/pop、Stop/Start 场景验证预算不漂移/溢出；覆盖 `powershell_max_script_chars` 边界与必需字段可达性。
- [ ] 执行 EventBus/collector contract/health/quick load 回归，记录实际 RSS、吞吐与延迟；只有实测支持才能调整默认预算。

**验收/产出：** 队列具有可说明的字节上限，单事件超预算及按字节淘汰显式可见；检测所需字段与来源契约保持；不以“8192 条有界”声称内存已小量有界。

**当前实现（2026-11-08）：** 已完成双预算准入、字节淘汰/超限拒绝的独立计数、`event_bus_capacity`/`event_bus_max_bytes`/`event_bus_max_event_bytes` 配置、`Configure` 启动前约束和健康快照字段；`tests/event_delivery_tests.cpp` 覆盖条目/字节压力、超限拒绝、预算复位，以及慢 sink backlog、多生产者并发 push 和 Stop 后重配置：持续采样断言 `pendingBytes` 不超预算，每个入队/淘汰/拒绝事件恰好一次 `onConsumed` 终态回执。默认 8192 条 / 64 MiB / 单事件 4 MiB 仍来自设计值，真实 RSS 与吞吐的实测记录尚未补齐，故 T11 的负载结论继续待定。

## T16 / P1：WFP callout 类型与 classify 动作一致（2–4 人日另加现场）

**依据：** F10；依赖 T00；与 T01 同属 driver owner，避免同时写同一生命周期文件。**文件：** `driver/wfp_skeleton.c` 的 V4/V6 classify、filter 注册和 queue 发布；WFP/classify 专项契约测试、相关生产配置/文档。owner：driver-specialist；wire-contract 与 response-specialist 复核策略兼容。

- [ ] 先用契约 test harness 覆盖初始 BLOCK/PERMIT/CONTINUE、ACTION_WRITE 有/无、BLOCK开关、命中/未命中、V6遥测、queue-null、reauthorize 和异常字段；验证当前 terminating 非匹配路径没有合法终态的反例。
- [ ] 按官方 WFP 类型选择明确的遥测/执行语义：inspection 保持继续仲裁，enforcement 只在具备写权限且匹配时阻断；若采用 terminating，所有实际出口满足其合法动作要求。设计先说明与其他产品策略的仲裁，禁止无条件硬 permit。
- [ ] 核对 filter 事务 commit 与 `EdrWfpQueueSet` 的发布顺序，明确启动/停止窗口的动作和回调生命周期。
- [ ] 编译所有包含/不包含 WFP 的变体，VM 验证允许/拒绝 IPv4/IPv6、queue-null启动窗口、第三方/系统 hard block 与 permit，不以用户态模拟宣称平台已通过。

**验收/产出：** 注册类型与每个 classify 出口契约一致；仅遥测与未匹配流量不被意外 block；其他策略不能被覆盖；现场与契约证据分别给出。

## T17 / P2：policy 与采集 mask 代际一致（1–2 人日）

**依据：** F11；依赖 T00。**文件：** `driver/ioctl.c`、`driver/policy.c`、`driver/event_queue.c`、`driver/edrdrv.h`、policy/protocol 并发测试。owner：driver-specialist；主代理统一 common wire 变化（若需要）。

- [ ] 对两个 SET_POLICY 的 Replace/GetMask/镜像写入建立可控 interleaving 回归，断言读到的启用位与已提交 generation 一致；覆盖正在回调及无效新 policy。
- [ ] 优先复用单一已提交 snapshot 状态来源；若保留 Queue.ConfigMask 镜像，序列化整个提交/发布事务并使用匹配读写同步，不仅给单行赋值补锁。
- [ ] 校验 DISPATCH/PASSIVE_LEVEL 锁顺序、rundown 和失败回滚；运行 policy/wire/lifecycle 契约与 VM 并发更新 smoke。

**验收/产出：** 每次成功提交后 mask 和规则同代，旧提交不会覆盖新代启用位；错误 policy 不改变当前代；ABI 变更有兼容测试。

## T18 / P2：卸载及 WDM 维护重启事务（3–5 人日另加现场）

**依据：** F12/G07；依赖 T00；与现有 installer-maintenance 复用。**文件：** `packaging/windows/setup.ps1/maintenance.ps1/edr.iss/INSTALL.txt`、`tests/installer_maintenance_tests.ps1`、`tests/installer_package_tests.ps1`。owner：安装维护实现 owner/主代理；build-verifier 验证。

- [ ] 在服务、guard、console task、driver 删除每阶段注入失败，并模拟下次启动/重新卸载，写出目前出现的部分删除状态反例。
- [ ] 在已有事务中引入明确卸载阶段、归属校验、原服务配置备份和可恢复语义；按每个系统对象可恢复性决定补偿或可续卸载，冻结策略后再修改 Inno 错误处理。
- [ ] 错误/取消/重启后能恢复可用旧部署或明确继续同一卸载事务，不把“文件仍在”报成“系统集成原样保留”；保留配置、凭据与遥测的既定约定。
- [ ] 给 NONE/WFP 提供受支持的维护重启流程：保存原启动/依赖与事务、受控停用、重启确认旧映像不再加载、维护后恢复期望配置；先完成可执行操作说明，再决定是否纳入 journal 自动编排。活动 WDM 拒绝热卸载的策略保留。
- [ ] 执行 installer contract/maintenance suites，再由 T09 在可回滚 VM 跑真实部分卸载与恢复矩阵。

**验收/产出：** 已删服务/任务不会在没有诊断和恢复入口的情况下留下；未完成事务能被下一次启动识别；归属冲突仍在停止/删除前拒绝。

## 主代理自检与组织方式

- [ ] 每个确认 F/G 条目映射到任务，F01 排除但保留反证、F04/F05 同任务不同验收，F02 跨模块合并；已存在能力不再新建。
- [ ] 子代理提交源码依据、最小反例、建议和测试请求；主代理去重和验证后冻结输入；实现 owner 与只读 reviewer 分开。
- [ ] 共享文件、状态词和 wire/manifest 契约由主代理串行确认；单项通过定向回归后再整体门禁，失败先归因而非反复无目标重跑。
- [ ] T05 的预算/检查点设计尚需实测与设计决策，T06 不冒充已经具备可直接写代码的完整接口；此依赖是正式前置任务。
- [ ] 需要现场环境的任务与纯本地任务可并行，但相关发布门禁保持；最终验收由主代理核实同源证据，不以子代理口头“完成”为依据。

## 2026-11-09 执行状态台账（source / local / field / published 四维核对）

| 任务 | source（源码落地） | local（本机契约/单测/集成） | field（VM/现场环境） | published（远端发布） | 证据与落点 |
| --- | --- | --- | --- | --- | --- |
| T00 固定源码基线 | 已完成 | 已完成 | N/A | 未推送 | `build-review-20261107-current`、`scripts/build_provenance.js` |
| T01 驱动生命周期核实 | 已保持既有策略 | `edr_driver_lifecycle_contract_tests` 通过 | 待提权 VM/Verifier | 未发布 | `driver/lifecycle_cleanup.h`、`tests/driver_lifecycle_contract_tests.cpp` |
| T02 Playbook 拒绝终态 | 已完成 | `console/playbooks.test.js`、`ledger_readback.test.js` 通过 | N/A | 未推送 | `console/server.js` `/api/playbooks/:id/run` |
| T03 有界异步证据查询 | 已完成 | `console/evidence_query.test.js`、`server.test.js` 通过 | N/A | 未推送 | `console/evidence_query.js`、`console/server.js` |
| T04 配置兼容与消费契约 | 已完成 | `edr_detection_config_compat_tests` 通过 | N/A | 未推送 | `user/config.cpp`、`tests/detection_config_compat_tests.cpp` |
| T05/T06 长期审计留存与检查点 | 部分实现：响应检查点须验归档，资源上限与可信锚点待完成 | `edr_audit_segment_manifest_tests`、`--response-replay`、`--incident-health`、`audit_segments.test.js` 通过 | N/A | 未推送 | `user/audit_ledger_segments.h`、`user/audit_segment_manifest.h`、`user/response_server.cpp`、`console/audit_segments.js` |
| T07 隔离持久策略验收 | 已完成（含 `edr_host_isolation_tests`） | 本地 8 项契约测试通过 | 待可恢复 VM 断网验证 | 未发布 | `user/host_isolation.*`、`tests/host_isolation_tests.cpp` |
| T08 Sysmon ID 9 生产闭环 | 探针/解析/规则已就绪 | `tests/sysmon_live_runner_tests.ps1` 通过 | 待已部署 Sysmon ID 9 主机 | 未发布 | `scripts/verify_sysmon_delivery.ps1`、`scripts/sysmon_live_probe.cpp` |
| T09 驱动/安装/签名/响应现场矩阵 | 脚本与回归套件已就绪 | 本地契约测试全部通过 | 待提权可回滚 VM | 未发布 | `packaging/windows/*`、`tests/installer_*` |
| T10 严格验收分层与覆盖补盲 | 已完成 | `.gitlab-ci.yml` 增加 `windows-release-acceptance`（`-RequireNativeResponse`）；新增 `edr_canary_manager_tests` 等通过 | 待受控提权 CI Runner | 未推送 | `.gitlab-ci.yml`、`tests/canary_manager_tests.cpp` |
| T11 持续负载与恢复 | quick 基线探针已就绪 | `edr_pipeline_load_quick_tests` 通过 | 长稳/慢盘实测待独立窗口 | 未推送 | `tests/edr_pipeline_load_test_main.cpp` |
| T12 入口文档与状态台账 | 已完成 | `node scripts/readme_sync_check.js` 退出码 0 | N/A | 未推送 | `README.md`、`CODE_WIKI.md`、本文件 |
| T13 候选源码清理与复验 | 已完成（清理 19 个临时根文件） | `git diff --check`、CTest、Console 测试通过 | 待现场矩阵闭环后发布 | 未推送 | 工作区候选集 |
| T14 Spool 原子发布与崩溃边界 | 已完成 | `edr_reporter_spool_tests` 通过 | N/A | 未推送 | `user/reporter_spool.cpp`、`tests/reporter_spool_tests.cpp` |
| T15 EventBus 字节预算 | 已完成 | `edr_event_delivery_tests` 通过 | N/A | 未推送 | `user/event_bus.*`、`tests/event_delivery_tests.cpp` |
| T16 WFP callout classify 契约 | 已完成 | `edr_wfp_classify_contract_tests` 及 Python 契约通过 | 待 VM WFP 实测 | 未发布 | `driver/wfp_classify_policy.h`、`driver/wfp_skeleton.c` |
| T17 Policy 与 ConfigMask 代际同步 | 已完成 | `edr_driver_protocol_tests`、`edrdrv.sys` 编译通过 | 待 VM 并发更新 smoke | 未发布 | `driver/policy_queue_sync.h`、`driver/policy.c`、`driver/event_queue.c` |
| T18 卸载补偿与 WDM 维护重启 | 已完成 | `tests/installer_maintenance_tests.ps1` 通过 | 待 VM 重启演练 | 未发布 | `packaging/windows/maintenance.ps1`、`packaging/windows/setup.ps1`、`INSTALL.txt` |

2026-11-11 复核：响应账本原先只检查 checkpoint 锚点与请求 ID 的格式，独立篡改 `request_ids` 后仍会开放写入。现改为重新核验并重放已保留的归档，比较生成的 ID 窗口；请求 ID 篡改和归档截断均由 `edr_response_stream_replay_tests` 拒绝。该修复保留原始归档，不提供外部可信锚点，且响应账本冷启动工作量随归档增长；告警/incident 的 retained_range 仍不验证归档。清单和存储总量上限、长期有界恢复、全历史信任及故障注入矩阵仍是 T05/T06 的开放项，不应按上表的历史结论宣告整体完成。
