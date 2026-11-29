# EDR 正确性与交付完整性开发计划

> **For agentic workers:** 执行时按任务逐项实施并复核；适用时使用 superpowers:subagent-driven-development 或 superpowers:executing-plans。本文任务尚未执行，勾选框用于后续跟踪。

**Goal:** 修复当前审查确认的 11 个问题，表达运行覆盖和容量边界，用同一源码/制品完成分层验收，避免重复开发已有能力。

**Architecture:** 保留 collector→单消费者 EventBus→增强器→RuleEngine→告警/incident/Reporter 主链路；先修对象、时间、实例与持久写不变式，再补运维状态和现场认证。复用既有 quarantine 句柄模式、DNS/PortScan 预算、流式验链、分段格式、健康接口、测试和 CI。

**Tech Stack:** Windows C++17/MSVC/WDK、Win32/BCrypt、Node.js/Express/ws、CMake/CTest、PowerShell；配置 schema 与写者独占只复用经 Windows 验证的成熟实现，不新写锁、密码或 schema 验证算法。

**Spec:** [当前项目全面审查](../../EDR_PROJECT_REVIEW_2026-11-21.md)，证据目录 `.omo/evidence/20261120-project-review/`。本计划以三路调查完成且主代理交叉核实为前提，2026-11-21 收口。

## 全局约束

- 保留当前脏工作树、原始审计和历史证据；不 reset/clean/stash 覆盖他人工作，不把 HEAD 当作已捕获工作树。
- 本轮后续派发统一 `gpt-6.1-sol`，除非用户另行调整。专项职责沿用 AGENTS；共享 main/config/Event/CMake/native_tests/状态总目录由主代理串行接线。
- 所有行为改动先形成能失败的反例，再修复、通过正反例、独立复核。不能用当前绿灯否认本次尚未覆盖的错误路径。
- 任何代码变更均同步 README；内部契约更新 CODE_WIKI；构建坑位更新 CLAUDE。实际执行 `node scripts/readme_sync_check.js`，非 0 不完成。
- 默认 dry-run、真实动作独立开关、身份→持久 attempt→证据→动作→outcome 顺序保持。未知/部分状态明确传播并停止后续依赖动作，不吞错继续，不以空结果冒充完整。
- 优先复用仓内已验证路径和成熟开源/平台 API。新依赖固定版本、记录许可证与支持平台、更新锁文件；不在没有收益证明时重写基础设施。
- 源码/本地门禁/性能/现场/发布五种状态分开记录。跳过项目不计通过；文档变更后重建完整 source digest，不改旧 manifest。
- 本计划不把新增全检测器、自动切换失活来源、重写所有规则、放开 PID-only kill 或移除 Production 阻断作为默认任务。

## 阶段、顺序与依赖

阶段 A 建立候选基线并处理 P1；阶段 B 收口检测正确性与配置；阶段 C 完成审计恢复/容量、覆盖和测量；阶段 D 固定制品做现场与发布验收。T15/T16 是有明确交付需求才执行的分支。

```mermaid
flowchart TD
  T00["T00 基线与选型证据"] --> T01["T01 有界实例进程树"]
  T00 --> T02["T02 删除同句柄校验"]
  T02 --> T03["T03 终止副作用与恢复"]
  T03 --> T04["T04 部分线程结果传播"]
  T00 --> T09["T09 审计独占写者"]
  T09 --> T10["T10 流式启动恢复"]
  T10 --> T11["T11 长期容量与查询"]
  T00 --> T05["T05 强实例归因"]
  T05 --> T06["T06 真窗口与观察预算"]
  T00 --> T07["T07 操作级去重"]
  T00 --> T08["T08 配置 schema"]
  T08 --> T12["T12 实际覆盖状态"]
  T05 --> T12
  T01 --> T13["T13 全图测试与性能"]
  T04 --> T13
  T06 --> T13
  T07 --> T13
  T11 --> T13
  T12 --> T13
  T13 --> T14["T14 同制品现场认证"]
  T00 --> T15["T15 条件: Tray正式交付"]
  T15 --> T13
  T00 --> T16["T16 条件: 内核动作契约"]
  T16 --> T13
```

T02→T03 为同一响应 owner 串行修改的所有权依赖，不是算法必须依赖。T15/T16→T13 仅在选中该交付分支时生效；未选中的分支记录为范围外，不阻塞核心路径。可并行的产品文件组：进程树、响应、检测器、Node 审计；共享入口改动统一排队，禁止多个 worker 同时改 response_actions/main/config/CMake/native_tests。

## T00 / P1：冻结任务输入、建立回归基线和依赖选型记录

**Owner:** 主代理 + build-verifier；**成本:** 0.5–1 人日；**依赖:** 无。

**文件:** `.omo/evidence/<执行批次>/`；读 `scripts/build_provenance.js`、当前 git 状态、三份审查证据、既有 build manifest。

- [ ] 捕获 status、sourceSnapshot、变更归属、目标二进制 hash 和计划版本。执行前重新比较本报告基线，变化文件重新核读；不得直接搬用旧二进制证明新源码。
- [ ] 将 `review_probe.cpp` 的五类行为与双进程 audit writer 反例按责任拆到正式测试。原始证据不删除，测试夹具使用独立临时目录。
- [ ] 形成 schema/跨进程独占两份选型记录，核对成熟实现、许可证、Windows/MSVC/Node 支持、阻塞/崩溃恢复语义与依赖成本。见本文“复用依据”。选型必须在 T08/T09 写实现之前完成。
- [ ] 核对测试命令的权限和副作用；把真实动作/VM矩阵交 T14，单元错误注入不得调用真实响应。

**验收/产出:** 可重现基线、每个问题对应失败用例和 owner、候选摘要、依赖决策；无来源不明改动被回退。完整测试未运行或跳过须准确列出。

## T01 / P1：有界进程树与证据完整性

**Owner:** 进程树实现 owner；target-identity reviewer 只读复核；**成本:** 2–4 人日（含 G03）；**依赖:** T00。

**修改:** `user/process_tree_builder.cpp/.h`、`tests/process_tree_observation_tests.cpp`；主代理接 `user/main.cpp` 快照消费者和 `CMakeLists.txt`；文档 README/CODE_WIKI。

- [ ] 先扩展现有测试：深度0/1/5、未知根、长链、自环、双节点环、同PID新创建时间、旧实例迟到事件。
- [ ] 保持 `GetProcessTreeJson` 当前调用兼容，为结果增加明确 completeness/截断原因；深度和访问集合在遍历入口生效，节点总量/输出字节也有上限。深度达到上限正常标截断，环标数据冲突，不伪造完整树。
- [ ] 树关系绑定进程实例；PROCESS_STOP/缓存驱逐不影响新实例。初始化既有进程复用现有 process inventory/Windows Toolhelp，验证采集完整性后再提交；失败明确标记未观测范围。
- [ ] 修剪区分活跃/已退出/驱逐状态；快照消费者对不完整证据记录原因，不能把它当“没有后代”的授权依据。
- [ ] 跑 `edr_process_tree_observation_tests` 及 startup integration、preaction snapshot 测试，审查 mutex/快照边界。

**验收:** 所有输入有界终止；maxDepth 承诺成立；PID重用不形成跨实例环；长生命周期/启动前进程状态可信或明确不完整；响应前快照不因异常树递归崩溃。产出正式回归、字段说明和独立复核记录。

## T02 / P1：删除对象、hash 与动作同句柄绑定

**Owner:** response-specialist；target-identity/quarantine reviewer 只读复核；**成本:** 1–2 人日；**依赖:** T00。

**修改:** `user/response_actions.cpp/.h`、`tests/native_tests.cpp` 中 delete 测试（主代理串行）；复用 `user/quarantine_actions.cpp` 现有句柄/hash模式。

- [ ] 为平台 seam 增加同一保留句柄的 identity/hash/最终路径检查；使用 BCrypt，保持接口错误有明确状态。
- [ ] 打开普通非重解析目标并排除并发写/替换；从此句柄验证 hash、FileId、实际路径/self/受保护策略，持有至动作完成。audit attempt 后仍检查对象与策略，失败写 outcome。
- [ ] 在 hash 期间、hash后首次身份前、attempt中、删除前注入换文件、同FileId改写、truncate、读失败。每个位置明确预期：拒绝不匹配对象/内容，或在保留句柄下仍只处理原验证对象。
- [ ] 跑 `--response-path`、`--response-identity` 及 quarantine/自动响应相关测试；保持无hash手动请求原有策略，自动请求强hash不降级。

**验收:** 任何被删除对象与请求hash/身份一致；失败时 attempt/outcome、FileId/hash一致且无新对象删除；现有系统路径、self、句柄绑定负例全部通过。真实动作验证留 T14。

## T03 / P1：终止升级的暂停副作用与失败恢复

**Owner:** 同一 response owner；**成本:** 1–2 人日；**依赖:** T02（文件所有权）。

**修改:** `user/response_actions.cpp/.h`；新增专用平台失败路径测试文件，主代理接测试目标；保留 Native Terminate 的实例句柄约束。

- [ ] 用可注入 Win32 操作层覆盖“直接终止失败→部分/全部暂停→后续终止/job失败”，先证明失败路径存在残余 suspend count。
- [ ] 每次内部暂停保存实际成功线程句柄和本次计数增量；不通过全进程盲目 Resume 撤销他人暂停，也不再叠加无法追踪的内部层。
- [ ] 终止确认退出才报告终态；未确认退出时恢复本次增量，恢复失败显式带 partial/unknown、线程计数与错误。审计结果包含实际副作用。
- [ ] 覆盖 single/tree、显式 suspendBeforeTerminate=true/false、线程退出、PID/TID复用、job失败、恢复失败。

**验收:** 失败终止要么未留下本次暂停，要么准确报告残余影响并停止后续动作；无隐藏的 bool 失败副作用。不得重新启用 PID-only driver kill 充当升级路径。

## T04 / P2：部分线程结果贯穿 native、JS、playbook 与 UI

**Owner:** response owner；主代理串行接 JS 状态目录；**成本:** 增量约 1 人日；**依赖:** T03。

**修改:** `user/response_actions.cpp/.h`、`user/response_server.cpp`、`console/response_statuses.js`、`console/response_client.js`、`console/playbooks.js` 和对应测试/响应审计语义；若线格式变更交 wire reviewer。

- [ ] 为 Suspend/Resume 返回完整、部分、失败、未知结果及已观察/成功/失败/退出线程数；明确线程动态变化和已暂停计数的含义。
- [ ] 两线程一成一败不得返回完整 suspended/resumed；依赖“完整暂停”的树动作遇部分结果立即停止并恢复本次改动。
- [ ] 新状态在 response server、审计语义、JS normalize、playbook和UI全部可识别，旧状态仍兼容，不以未知字符串落到成功分支。
- [ ] 跑 native平台失败用例、response statuses/client、playbook与审计语义正反例。

**验收:** 每个终态贯穿 native→审计→HTTP→UI，部分/未知不被当成功；thread identity和真实动作门控保持。产出状态契约矩阵与回归。

## T05 / P2：C2/Ransom/PortScan 强实例归因

**Owner:** detection-specialist + telemetry-contract reviewer；**成本:** 1–2 人日；**依赖:** T00。

**修改:** `user/c2_beacon_detector.cpp/.h`、`user/ransom_burst_detector.cpp/.h`、`user/port_scan_detector.cpp/.h` 及三套同名测试；共享 Event/main 字段由主代理修改。

- [ ] 复用 DNS beacon/关联器的 PID+creation-time、来源限定opaque identity 契约；basename仅作上下文，不作实例身份证据。
- [ ] 测试同PID不同创建时间/GUID、同实例不同路径表示、旧实例迟到记录、跨源相同强实例、缺身份与冲突身份。
- [ ] 对缺可靠实例身份明确覆盖状态。Ransom 的无PID目录观察保留独立的“目录来源”语义，不伪装成进程实例。
- [ ] 确保 flagged、计数、容量隔离按实例划分；规则字段名和分数带保持，确需调整时交规则正反例复核。

**验收:** A/B实例反例均不合并；同实例的合法证据仍聚合；缺身份不产生跨实例确定结论；未擅自启用新的遥测来源。

## T06 / P2：真滑动窗口、重新武装和内部观察预算

**Owner:** detection-specialist；rule-regression/coverage reviewer；**成本:** 2–3 人日；**依赖:** T05。

**修改:** C2/Ransom detector 与专属测试；配置若新增预算键由主代理接 `user/config.cpp/.h`、`config/edr.config.json`、README。

- [ ] 复用 DNS/PortScan 已验证事件时间水位与预算原则，使用标准容器保留必要观察；逐观察过期，按当前窗口计数，不再以最近活动时间代替全部观察时间。
- [ ] 明确边界为窗口内含/不含端点，定义乱序/过旧数据；持续心跳后阈值降下时重新武装，下一次真实越阈值可报告。
- [ ] 定义每实例和全局观察/字节上限，覆盖 endpoint/extension 和时间队列。驱逐/容量不足有明确计数和coverage-limited，不能用驱逐制造重复报警或假完整。
- [ ] 加入10s/1,7,13s反例、持续低频、真正突发、二次突发、乱序、百万 distinct 单实例/跨实例输入，记录RSS与单事件耗时。
- [ ] 跑三类检测器正反例与生产规则；确认 EDR-151/152 不再由过期观察触发。

**验收:** 旧反例无告警，真实窗口阈值可达且可重新武装；观察数量/字节不超声明预算；压力下状态与覆盖边界可见。禁止只增加state_capacity或在flagged后忽略所有事件掩盖问题。

## T07 / P2：文件操作去重保留独立原始记录

**Owner:** telemetry-contract owner；**成本:** 1–2 人日；**依赖:** T00，可与T05并行；在T13前完成。

**修改:** `user/event_bus.cpp/.h`、`tests/event_delivery_tests.cpp`、`tests/native_tests.cpp` 语义去重场景；核对 `user/sysmon_parser.cpp` 已保留的原始标识。

- [ ] 建立操作身份契约：同原始record重投可去重，不同record即使路径/内容相同也保留；不能证明同一操作的跨源记录保留。
- [ ] FILE_CREATE/DELETE 不再仅凭2秒内容近邻确认“重复”。复用REG/DNS的独立操作保留做法；NET tuple只作为待审语义，不附带未经证明的全协议改动。
- [ ] 测同源不同record、同record重投、create/delete/recreate、实例复用、跨源缺operation ID及sink失败重试，检查每条onConsumed恰好一个终态。
- [ ] 跑事件交付/语义去重和 Ransom 计数集成，保存变更前后观察数量。

**验收:** 两条独立create进入sink；真实重投不重复产生状态；回执、丢弃与去重计数守恒；不把远端ACK或内容相等当原始操作ID。

## T08 / P2：单一 schema 拒绝静默配置错误

**Owner:** config owner（主代理串行）；**成本:** 1–2 人日，依赖评估可能调整；**依赖:** T00选型。

**修改:** 新建权威配置schema文件；`user/config.cpp/.h`、配置测试、必要的CMake依赖与文档。不得更换审计 canonical JSON 编码。

- [ ] 采用成熟 JSON Schema 验证实现，明确 `additionalProperties:false` 和既有兼容键；现有 ApplyValue 继续负责范围/原子candidate提交，schema不补默认值掩盖错键。
- [ ] 从权威schema生成文档/允许键核对，303个当前出厂键及历史明确兼容键必须有来源，禁止再维护不同步的手写第二名单。
- [ ] 测顶层/段内typo、错误类型、旧兼容配置、所有出厂键和错误配置不部分提交；诊断包含完整键路径。
- [ ] 跑配置兼容/strict atomic、selftest配置和 readme_sync_check；新依赖固定版本并保持离线构建可复现。

**验收:** `c2_becon` 等错键明确失败；合法配置行为与改前一致；不自动启用未声明来源，不静默采用默认配置继续启动。

## T09 / P1（共享目录条件）：Node 审计写者所有权

**Owner:** console-audit owner；audit-integrity reviewer；**成本:** 1–2 人日（以选型证据为准）；**依赖:** T00。

**修改:** `console/audit_chain.js`、`console/server.js` 生命周期、专属并发测试；必要依赖在 `console/package.json/package-lock.json`；复用原生排他句柄模式或通过Windows证明的成熟锁实现。

- [ ] 选型的硬条件：独占从历史恢复前持有到最后一次durable append后；不同端口/路径别名共用同目录仍互斥；崩溃可恢复；暂停旧进程再恢复不能形成双owner。纯进程内Map或未证明的mtime租约不合格。
- [ ] 在任何账本写入/HTTP ready前取得owner；第二写者明确启动失败。所有验证、尾状态、写入与fsync在同owner生命周期内；ownership丢失立即关闭写入准入。
- [ ] 复用本次双进程barrier为正式测试，另测正常关闭、crash、重启重叠、长时间暂停后恢复、路径别名与已有坏链。
- [ ] 若成熟候选的Windows暂停/恢复语义不满足，选型门禁不通过，保留问题状态并提交明确成本修订；不得用自动抢旧锁或try/catch继续写作为实现交付。

**验收:** 并发只有一个writer接纳，任何时序都不产生重复seq/prev；非owner写入前失败，原件不被重建。产出依赖/平台证明、竞争负例和生命周期文档。

## T10 / P2：审计写者有界流式恢复和就绪状态

**Owner:** 同一console-audit owner；**成本:** 2–4 人日；**依赖:** T09。

**修改:** `console/audit_chain.js`、server启动/审计调用、`console/audit_chain.test.js`、`console/console_audit_semantics.test.js`、server/ledger trust测试。

- [ ] 复用 `verifyFileStream`，将恢复移至HTTP可写ready之前；设置字节/记录/单行/内存预算和定期让出事件循环。descriptor snapshot与owner保持一致。
- [ ] 把恢复状态、写入准入和最后已验证tail纳入显式writer对象；append不能在请求内重新同步全文扫描，外部变化/owner异常进入不可写状态。
- [ ] 保留坏链/断尾/unsafe integer拒绝和原始文件；不得只读tail或相信未认证checkpoint替代历史验证。
- [ ] 测超过200k记录、超过256MiB、单行超限、外部变更、cold-start并发请求、fsync失败和恢复取消；异步队列必须有容量和关闭语义。

**验收:** 冷恢复扫描/内存受限；未就绪时动作明确拒绝，轻量API不被整本同步解析阻塞；小/大历史输出链与旧格式兼容，故障不生成假成功审计。

## T11 / P2：长期保留、响应去重与查询容量闭环

**Owner:** audit-chain-recovery + console-query owner；主代理串行契约接线；**成本:** 3–6 人日加容量运行；**依赖:** T10；涉及native检查点时独立integrity/replay复核。

**修改:** `user/audit_ledger_segments.h`、`user/audit_segment_manifest.h`、`user/response_server.cpp`；`console/audit_segments.js`、`console/audit_chain.js`、`console/verified_ledger.js` 及对应native/Node共享fixtures。

- [ ] 先写容量合同：原件保留上限、热查询范围、归档调查入口、响应requestId保留、启动时间和查询延迟目标。默认4GiB/原件保留现状继续，政策变化必须显式版本化。
- [ ] 在现有分段和retained_range上实现可验证分批归档查询/恢复状态；任何索引或checkpoint必须绑定完整性与可信锚，明确损坏和缺失的证明责任。
- [ ] 不降低response requestId防重放，不跨pending attempt归档，不把未验证归档当可信全历史；预算外状态通过API/health/UI公开并给明确恢复操作。
- [ ] 小配额先跑完事务故障，再按接近4GiB/200k+多段运行；记录扫描字节、启动/RSS、查询p95、quota拒绝/outcome预留与重启恢复。

**验收:** 查询范围和语义信任准确；达到声明容量前可用性满足合同，超过时显式限流/不可用；任一归档篡改、丢失、错checkpoint均拒绝信任/写入，不自动删原件。产出容量报告和运维恢复指南。

## T12 / P2：静态 coverage 连接实际来源与字段就绪

**Owner:** telemetry-contract/health + console-api；**成本:** 2–3 人日；**依赖:** T05、T08；与T11可并行。

**修改:** `console/technique_config_map.js`、现有 `/api/rules/coverage` 与UI、`user/collector_runtime_health.h`、`user/health_heartbeat.cpp`、`user/collector_imonitor.cpp/.h`；main/config/Event串行。

- [ ] 复用现有coverage导出，补规则→增强字段→检测器→依赖来源映射；未知映射明确unknown，不推算为enabled。
- [ ] 区分 disabled、requested-but-not-started、source-failed、running-unobserved、field-incomplete、observed-ready、budget-limited；把最近成功/失败与时间窗带入状态。
- [ ] iMonitor启动成功后的失活需可观测，记录实际被替代来源；不自动切换或宣称补齐丢失窗口。
- [ ] 用生产规则和当前配置生成矩阵；对每一类状态测试API/UI导出一致，现场用一个来源record贯穿collector→增强字段→规则→告警。

**验收:** 操作员能区分配置已开和覆盖已证实；静态539条规则/250标签不能冒充现场覆盖；不重复创建平行coverage页面。产出运行矩阵、健康契约和回归。

## T13 / P2：全图测试覆盖与性能证据

**Owner:** build-verifier + telemetry-loss/performance reviewers；**成本:** 2–3 人日及长测；**依赖:** T01–T12核心任务完成；选中的T15/T16及O项也须在最终门禁前完成。

**修改:** `scripts/measure_edr_load.ps1`、现有load目标/测试，必要时主代理接CMake/CI；证据写独立批次目录。

- [ ] 建立按改动模块/错误分支的测试矩阵，不报未经测量的行覆盖率。11项问题的反例、修复正例、故障和重启路径均应由门禁实际执行。
- [ ] 复用当前runner测quick、1800s/100eps基线、overload、disconnect；增加完整启用图、真实采集、慢盘、spool满、重启重放、关机drain与可信接收端ACK测量。
- [ ] 固定源码/二进制/配置hash，采集push/dispatch/persist/ACK p50/p95/p99、RSS、CPU、丢弃分类、存储增长和停止时间；远端/VM场景和合成场景独立标注。
- [ ] 项目验收目标建议：100eps/1800s基线零未解释丢弃；过载计数与每条回执守恒；停止时间、query p95/RSS目标在执行前写入配置和证据，先以现基线测定再定具体机器预算。
- [ ] 只有实测不达标才开启O02/O03或持久写批处理；不能为漂亮吞吐改变ACK/审计顺序。
- [ ] 最后一次本地门禁必须晚于所有发布范围的产品、依赖、CI、打包和文档改动。选中T15/T16/O项后先完成其变更，再重新冻结source/制品、重跑完整本地门禁和provenance；此后进入T14。后续源码漂移返回此步骤，不复用过期绿灯。

**验收:** 证据可重放、性能限制有解释，旧合成结果不用于真实系统背书；全部新反例入CI，完整本地门禁按新源码重跑并列出skip。

## T14 / P1发布门槛：同制品管理员、VM和发布认证

**Owner:** 主代理统筹，driver/response/build专项执行；**成本:** 3–7 人日，环境/签名等待另计；**依赖:** T13；如T15/T16进入发布范围则等待其完成。

**依据:** `docs/EDR_BASELINE_ACCEPTANCE_2026-11-14.md`、`scripts/ci_windows.ps1`、`.gitlab-ci.yml`、`packaging/windows/`；不新建平行验收框架。

- [ ] 固定候选源/程序/驱动/配置hash，在可恢复专用VM核对管理员、checkpoint、管理恢复通道和签名条件；条件缺失准确登记，不执行无恢复的隔离/重启。
- [ ] 跑 `-RequireNativeResponse`，两个required native不跳过；增加有限自有子进程的暂停/恢复/终止/树失败回滚、文件hash/身份竞争、隔离恢复实测。
- [ ] IPv4/IPv6隔离与管理通道、transaction rejected/unknown、agent crash/guest reboot持久化、isolate→snapshot→terminate顺序各有原始证据。
- [ ] Sysmon EventRecordID贯穿源/订阅/parser/bus/字段/规则；IMonitor OFF/ON实际覆盖矩阵；NONE/MINIFILTER/WFP/ALL四变体构建、Verifier和签名验证。
- [ ] 安装/升级/修复/卸载及每个中断恢复点，同一候选包跑完；程序/driver/installer签名与时间戳可核验。只有证据完整才通过正式工具生成认证状态和Production包。

**验收:** 所有必需场景通过且无未解释skip；manifest关联同一源码和全部制品，field/publication状态有独立证据。不能删除Production throw、手改attested或用staging文件smoke代替系统安装。

## T15 / P2条件任务：Tray正式交付

**进入条件:** 产品确定托盘属于该发布；否则维持文档已披露的独立组件。**Owner:** tray/build；**成本:** 1–2 人日；**依赖:** T00确定交付范围，纳入同包则须在T13最终门禁前完成。

**文件:** `console/tray/`、`console/tray/tests/`、CI/provenance、Windows installer。

- [ ] 复用已有 .NET10测试和launcher test；把运行结果/明确skip纳入CI。
- [ ] 关联tray程序、依赖和runtime hash；明确独立还是同包分发，安装/升级/卸载均处理生命周期。
- [ ] 实测URL handoff、loopback策略、凭据不随redirect转发、交互启动与退出；已有功能不重写。

**验收:** 交付声明、自动门禁、制品与用户安装体验一致；agent manifest不冒充tray认证。

## T16 / P2条件任务：内核辅助动作实例协议

**进入条件:** 明确要求接入内核动作；否则继续保持主响应不调用PID-only路径。**Owner:** driver/response；wire/identity/audit reviewers只读；**成本:** 2–4 人日及VM；**依赖:** T00选型/契约，进入发布则须在T13最终门禁前完成。

**文件:** `common/edr_ioctl.h`、`driver/ioctl.c`、`driver/kill_process.c`、用户态调用与wire/driver protocol测试。

- [ ] 定义版本化 PID+creation-time或等价实例字段；驱动lookup后核实实例，拒绝旧危险帧/陈旧实例，明确长度/权限/兼容策略。
- [ ] 统一protected/self/critical策略、requestId审计与真实动作开关；管理员直接设备路径的信任边界写清。
- [ ] 测PID重用、短帧、错版本、越权、退出竞争和driver/user状态兼容；专用VM完成真实负例。

**验收:** 动作始终绑定原始实例、审计可追踪，当前规避代码不能被简单删除当作完成。

## 后置改善和不进入默认范围的工作

**O01，0.5–1人日:** 复用ws现有maxPayload/超时/连接管理，显式限制认证前消息与连接配额；过大消息在JSON解析前关闭，其他认证与broadcast不受影响。对外部署可并行进入阶段B，本地场景后置。

**O02，3–5人日估计:** 先由T12形成依赖元数据，再评估main/config注册描述符和自动接线检查。仅在增量用例证明遗漏能被门禁发现且运行行为不变后推进，不以“文件大”直接立项全仓重构。

**O03，1–3人日评估:** T13定位真实regex/规则扫描热点后，比较成熟有界正则库或类型预索引；全生产规则命中集合、热更原子性和拒绝语义必须兼容。未证实热点时不更换引擎。

## 复用依据与选型决策门槛

- 文件对象/hash/动作：优先使用仓内quarantine已有Win32保留句柄和BCrypt模式；不新增密码库或自行hash算法。
- 时间窗/资源：复用DNS beacon/PortScan的成熟仓内约束与C++标准容器，不引入一套通用流处理平台。
- 流式I/O：复用 `verifyFileStream` 和 Node 官方 [File system API](https://nodejs.org/api/fs.html)，保持descriptor快照和fsync语义，不自行造读取协议。
- 跨进程独占候选：[proper-lockfile 上游](https://github.com/moxystudio/node-proper-lockfile) 提供跨进程锁，但其文档描述stale/mtime租约，**未在本项目证明Windows暂停/恢复时的严格单writer语义**。T00必须用T09硬条件核验，不能仅安装包就宣称已解决；原生独占句柄模式也是现有可复用路径。
- Schema候选：[json-schema-validator 上游](https://github.com/pboettch/json-schema-validator) 提供成熟nlohmann JSON Schema实现。T00验证C++17/CMake/离线固定版本、额外依赖体积及与当前原子配置提交的配合；不复制其源码重写验证器。

这些是已查看上游资料的复用方向，不是本轮已安装/采纳新依赖。交付选型记录必须明确一项选择和复现实验结果；未满足准入条件的候选不进入实现。

## 成本、追踪和最终成果

T00–T10/T12/T13的核心实现与本地验证估计约17–32人日；T11容量约3–6人日，T14现场约3–7人日；合计约23–45人日，允许独立模块并行，不含环境等待和T15/T16/O项。不是日历承诺；T00选型和T13测量后更新估计并说明变化依据。

进度账本对每项保存：输入snapshot、owner、状态（未开始/反例已复现/实现中/本地通过/现场待验/完成）、变更文件、失败与通过证据、review结论、skip与阻塞原因。主代理按阶段检查依赖，测试失败回到责任任务，禁止跨过失败项宣称整体验收。

最终成果应包括：11项问题的回归与修复；运行覆盖矩阵；审计容量/恢复合同和原始测量；匹配新源码的完整本地门禁；独立现场与发布证明；同步README/CODE_WIKI。当前完成的是调查、规划和可复现基线，所有上方开发任务均保持未勾选。
