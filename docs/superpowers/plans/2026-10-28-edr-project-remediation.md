# EDR 当前问题与能力收口 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: 使用 `superpowers:executing-plans` 逐项执行与验证。用户已明确“不要开子代理”；本计划由主对话独立实施，不自动派发工作或审查代理。2026-10-28 首批已完成 T1/T2；当前实现、测试与剩余边界见 [实施记录](../../EDR_REMEDIATION_2026-10-28.md)。

**Goal:** 修复证据摄取和恢复的已确认错误，限制长期运行资源，关闭 Sysmon/驱动/安装验收缺口，使已实现能力能够可靠构建、交付和验证。

**Architecture:** 保持现有 WinEvt → EventBus → detector → RuleEngine → ledger/Reporter → Node 控制台结构。优先复用已有 tail reader、路径保护、健康、spool 和审计链模块；不新增重复采集器/检测器。驱动生命周期和账本跨段契约先通过设计门禁，再修改实现。

**Tech Stack:** Windows x64、C++17/MSVC 14.44、Windows SDK 10.0.22621.0、Ninja/CMake、Node.js/Express、现有 Python/PowerShell 工具；驱动专项沿用当前 WDK 配置。

**Spec:** [2026-10-28 项目全面审查](../../EDR_PROJECT_AUDIT_2026-10-28.md)。条目 ID E28-01～13 为本计划的事实依据；报告中的可选扩展不自动纳入本期实施。

## 全局约束

- 基线对象为 `C:\Users\111\edr` 的 dirty 工作目录，起始 HEAD `484ebf5`；开始每项前重新核对文件和状态，不覆盖其他任务成果。
- 本轮实现已知缺陷时先保留失败证据，再作最小修复；新增开关、队列或旁路不得掩盖主流程错误。
- 有成熟开源能力则优先复用。普通 JSONL 尾读、HTTP、测试和 CI 复用现有模块/工具；只有跨段审计链、驱动生命周期等项目特有契约编写必要适配。扩大 Sigma 兼容时先评估 pySigma，不继续自制通用解析器。
- 当前默认关闭的真实响应保持原有门控；driver、VM、签名、安装和 SYSTEM 测试属于单独执行环境任务，当前审查未运行。
- 每项涉及产品、测试、构建或配置改动时更新 README；内部结构变化还需 CODE_WIKI。运行 `node scripts\readme_sync_check.js` 和 `git diff --check`，非零不得验收。
- 实施期间单主对话串行集成；不自动 commit、push、merge 或发布。验收证据包含命令、退出码、跳过理由和源码/二进制 SHA-256。
- 人日是单人纯工程估算，包含定向测试与文档；不含等待证书、环境准备、权限或外部 CI 排队。不是日历承诺。

## 总体目标与阶段成果

| 阶段 | 内容与顺序 | 成果 / 退出条件 |
| --- | --- | --- |
| 0：审查基线 | 本轮报告、源码清单、故障复现、独立本地验证 | 明确真实问题、已完成事项和现场边界；没有提前开发功能 |
| 1：主要正确性 | T1 摄取 → T5 驱动契约/修复 → T6 Sysmon 现场闭环 | 摄取不再假成功；驱动异常路径有正式策略及测试；Sysmon 有有效同窗口结论，失败原因也保留 |
| 2：恢复与容量 | T2 启动恢复 → T3 进程索引 → T4 搜索实际预算 → T10 账本生命周期 → T11 轮转历史狩猎 | 有界内存/读取，故障可见，历史范围明确且可查 |
| 3：可复现交付 | T7 SDK → T8 CI → T9 载荷绑定 | 干净检出可验证；已有门禁自动运行；exe/规则/配置/报告属于同一验收快照 |
| 4：发布前验收 | T12 环境矩阵 → T13 证据与文档收口 | 本地、权限跳过、来宾、安装、签名分别有可核查状态；没有未关闭的相应发布门禁 |

顺序表示单人默认推进顺序。SDK 修复可在等待现场环境时提前；T10/T11 是长期保留能力，允许独立排期，不阻止先交付 T1/T2/T3 的局部修复。

## 任务价值、成本与依赖

| 任务 | 来源 / 优先级 | 价值 | 估算 | 前置依赖 / 主要风险 |
| --- | --- | --- | --- | --- |
| T1 | E28-01 / P1 | 防止落盘失败被当成已交付 | 1～2 人日 | 现有复现；部分写入与 fsync 失败属于不确定持久化，需要显式状态 |
| T2 | E28-04、E28-05 / P2 | 控制启动内存并暴露恢复故障 | 1～2 人日 | T1 后统一恢复状态；旧数据、长行、并发变化语义 |
| T3 | E28-06 / P2 | 限制进程索引长期增长 | 1～2 人日 | T2 的完整性状态；父链淘汰不可误连 PID |
| T4 | E28-13 / P2 | 使搜索的真实 I/O/缓冲服从预算 | 1～2 人日 | T2 的错误分类；字节边界、UTF-8、残行与超时 |
| T5 | E28-02 / P1 | 防止异常生命周期释放活跃回调资源 | 2～4 人日 + 来宾时间 | 正式卸载/回滚错误契约为先行设计门禁；影响四变体 |
| T6 | E28-03 / P1 | 找到实际 Sysmon 零交付断点 | 0.5～1.5 人日 + 环境时间 | 现有生产探针/runner、可读频道与确定来源触发；空窗口不合格 |
| T7 | E28-07 / P2 | SDK 分发和默认构建可复现 | 0.5～1 人日 | 核实已有 SDK 上游/许可；本地缺少二进制不自动恢复用户文件 |
| T8 | E28-12 / P2 | 避免通过本地后缺少持续门禁 | 0.5～1.5 人日 | T7；远端账户/runner 实际情况另核实 |
| T9 | E28-08 / P2 | 阻止旧 exe 与新规则混装 | 1～2 人日 | T8 验收清单；先保留本地打包入口，可不立即触发远端发布 |
| T10 | E28-09 / P2 | 账本长期连续写入/查询 | 3～5 人日 | T1/T2；跨段链、崩溃一致性、磁盘满、迁移 |
| T11 | E28-10 / P2 | 使磁盘保留历史进入 IOC 搜索 | 1～2 人日 | T2/T4；复用当前 events 轮转，不硬依赖 T10 的原生审计分段 |
| T12 | E28-11 / P2，相关发布前必过 | 关闭系统权限、安装、驱动和信任矩阵 | 2～4 人日 + 环境时间 | T5/T6/T9；证书/权限/来宾资源可能成为外部依赖 |
| T13 | 全部 / 收口门禁 | 形成当前状态和可复核交付 | 0.5～1 人日 | 所有本期选择任务；各项文档成本已包含在各任务估算内，此项为整体验收 |

T1～T13 全量约 **15～30 人日**，不含外部等待；可以先交付正确性与恢复修复，再实施历史生命周期。没有把已有 168 个检测器或已有 triage/IOC 再建一遍。

## Review Focus

1. append-open、部分 write、fsync、close 失败后重试：只有已确认持久化的记录可产生成功去重确认，故障不得被缓存掩盖。归 T1。
2. 长行、截断 UTF-8、文件替换/权限变化：读取预算真实约束 I/O，缺文件和不可读分别报告。归 T2/T4/T10。
3. 长期新进程实例、父节点淘汰、PID 重用、时间倒退：容量有界且不借错误身份补齐父链。归 T3。
4. 中途初始化失败、注销失败、未完成 IRP、强制卸载：producer 和资源所有权有正式终态，不只检查成功路径。归 T5/T12。
5. 来源生成晚于 readiness、日志清空/轮转、狩猎扫描时重命名、构建后源码改变：检测/历史/载荷完整性以实际窗口和哈希报告。归 T6/T9/T10/T11。

## 具体任务

### T1：修复摄取提交和确认顺序

**Files:** `console/server.js:397`、`:1069`、`:1096`；`console/server.test.js`；可新增 `console/ingest_durability.test.js`；README/CODE_WIKI。

**Interfaces:** 保持 `/ingest`、`/ingest/falco`、`/ingest/events` 的现有成功响应。`addAlert` / `addEvent` 只有在必要的持久化步骤成功后，才向去重缓存、查询窗口、索引和广播提交成功状态。Reporter 的 2xx 确认契约不放宽。

- [x] 把本轮两个脚本中的摄取反例转成正式回归：首次 append-open 失败返回非 2xx，恢复后重试 accepted=1，完整磁盘记录至少一条，再次重试才能 dedup。
- [x] 补 write/fsync/close 故障与部分尾行测试，断言不发布成功状态、不把部分尾行当完整历史。若持久化结果不确定，明确锁存存储错误并要求核验，不偷偷清文件或吞错。
- [x] 运行失败测试保留 RED；调整提交顺序和失败状态，使失败请求不污染成功去重。批次允许已有成功项保持持久化，重试时按逐项已提交状态处理。
- [x] GREEN：`node --test console/ingest_durability.test.js console/server.test.js`，再跑控制台全量和现有事件轮转、路径保护回归。
- [x] 验收交付：两条已复现路由及 Falco 共用告警路径全部覆盖，返回 200 时有明确的本地 durable 成功依据；给出 Reporter/spool 重试集成证据。

**验收：** 2026-10-28 完成，HTTP 22 项及真实 Reporter 联调 2 项均 RED→GREEN；完整结果见 [实施记录](../../EDR_REMEDIATION_2026-10-28.md)。

### T2：有界启动恢复与明确错误状态

**Files:** `console/server.js:464`、`:860`、`:871`、`:1081`；`console/retro_hunt.js:552`；相应回归；复用现有 `readJsonLinesTail` / `readJsonLinesTailAsync` 与 `path_guard.js`；README/CODE_WIKI。

**Interfaces:** 将启动普通账本恢复改为有界尾读调用；不重新编写另一套通用 reader。元数据在 `/api/stats` 新增可选 `recovery` 字段，各 ledger 报告 `state`、`truncated`、`malformed` 与读取预算。`missing` 仅对应首次打开 ENOENT；读取失败明确启动失败或 `unavailable`，不得返回正常空历史。

- [x] 正式回归覆盖全文件远大于尾读预算、恰好换行边界、长行、UTF-8 边界、短读、权限、同名替换和追加变化；先保留当前失败证据。
- [x] 设定每账本默认 16MiB 的恢复读取预算；有效单行预算从当前 256KiB 请求体与规范化输出推导，至少覆盖全部现有合法输入。若选 512KiB，测试必须覆盖该边界和超过边界的显式不完整状态。
- [x] 复用现有 helper 的稳定快照/错误契约；记录上限仍沿用 LIMITS，不为绕过错误补全量读取路径。同步修复 retro hunt 的 stat 分类：只有 ENOENT 可返回 missing_file，EACCES/EIO 必须保留可观察错误。
- [x] GREEN：恢复专项与控制台全量；用受控 reader 统计真实读取字节，不仅检查最终数组长度；正常小账本 API 结果保持兼容。
- [x] 验收交付：大文件恢复峰值/读取量记录、missing 与 unavailable 区分、UI/统计不把恢复失败写成“无事件”。

**验收：** 2026-10-28 完成，恢复专项 12/12，控制台 336 通过/1 跳过，MCP 29/29；权限/快照读取失败拒绝初始化，详见 [实施记录](../../EDR_REMEDIATION_2026-10-28.md)。

### T3：限制进程索引与查询完整性

**Files:** `console/server.js:26`、`:874`、`:1021`，`console/process_hunt.js`、现有进程/狩猎回归及相应页面；README/CODE_WIKI。

**Interfaces:** 建议固定全局 `LIMITS.processes=50000`，沿用 Map 实现 LRU，避免引入额外缓存库；阈值是本计划的容量决策，实施时按负载证据复核。stats/进程查询新增兼容元数据 `process_index: {limit, retained, evicted, truncated}`。缺父节点维持未知，不按复用 PID 猜测父实例。

- [ ] RED：超过索引上限的新 ProcessGuid、父子混合、PID 重用、旧时间事件；断言内存索引有界且完整性状态可见。
- [ ] 在新增/访问时维护 O(1) LRU；淘汰只影响有限索引，不删除持久化事件。保留当前身份命名空间。
- [ ] 覆盖 ring 裁剪后查询、父节点被淘汰和同实例重新观察，确保不产生错误父链。
- [ ] GREEN：`node --test console/server.test.js console/process_hunt.test.js console/process_hunt.integration.test.js` 及新增索引专项。
- [ ] 验收交付：至少 100000 个不同进程实例的受控负载，索引不超过 50000；报告耗时/内存及不完整标记，不以准确端点总数描述索引窗口。

### T4：回溯狩猎实际读取和缓冲预算

**Files:** `console/retro_hunt.js:569`、`console/retro_hunt.test.js`、相关路由回归；README/CODE_WIKI。先修现有活动文件路径，再扩展 T11 的多段输入。

**Interfaces:** 保持 `runRetroHunt` 入口；明确区分 `read_bytes` 与完整记录的 `scanned_bytes`。实际读取不得超过 maxBytes 加最多一个用于完整行边界判定的字节；单行缓冲不得随损坏行无限增长，超时取消在流读取期间也生效。

- [ ] RED：把本轮 16MiB 无换行、10MiB 预算反例纳入正式回归，观察真实读取量；补 2MiB 行边界、UTF-8 分块、慢速输入与 EOF 残行。
- [ ] 优先复用项目中已有有界分块/行消费实现，增加 `runRetroHunt` 的适配；不要只在 readline 已产出完整行之后检查长度或预算。
- [ ] 为超长行设置显式 malformed/truncated 策略；达到预算或截止时间立即取消读取，不把超预算读取量报成零。兼容保留现有完整行扫描指标。
- [ ] GREEN：retro hunt 模块/路由/导出回归，实际读取量在预算内；正常账本结果不回归，并发准入仍能及时返回。
- [ ] 验收交付：字节与缓冲上限的边界测试、受控慢输入取消证据，以及 API/UI 对新增读取指标的兼容展示。

### T5：驱动注销、回滚与卸载错误契约

**Files:** `driver/driver_entry.c:184`、`:319`、`:356`；`driver/reg_notify.c:299`；相关 proc/thread/ob/minifilter 生命周期；驱动协议/静态测试与来宾探针；README/CODE_WIKI。

**Interfaces:** 保持既有四种编译拓扑和单一卸载 owner。`EdrStartupReverse` / `EdrCommonTeardown` 保留首个失败与未释放 producer 集合，只有已证明所有生产者退出后才允许销毁队列/设备。

- [ ] **先行设计门禁：** 针对 DriverEntry 失败、普通 WDM 卸载、minifilter mandatory unload 分别写资源状态表；查证系统允许的失败终态。明确返回错误、保留资源与模块代码驻留之间的关系。该表未闭环前不编写“简单忽略错误”的修复。
- [ ] 建立可拦截注销函数的受控回归，逐个失败注入；断言首错未被覆盖，注销确认前 queue/policy/device 不析构，且不会留下可执行回调指向已卸载模块。
- [ ] 按审定契约修改最小路径；不新增运行时双卸载 owner，也不把 sleep/反复重试当成注销完成依据。
- [ ] 分别构建 NONE/MINIFILTER/WFP/ALL，静态/受控回归通过；结合 T12 在隔离来宾验证正常与故障路径。
- [ ] 本地验收交付：状态表、每个注销失败点的受控证据、四变体哈希。Verifier 激活后的卸载记录交 T12 关闭，避免 T5/T12 循环依赖；未获得该现场记录前仍阻断相关驱动发布，不能用用户态 CTest 替代。

### T6：使用已有工具关闭 Sysmon 现场交付任务

**Files:** 优先不改产品。复用 `scripts/sysmon_live_probe.cpp`、`scripts/verify_sysmon_delivery.ps1`、`docs/EDR_SYSMON_OBSERVABILITY_2026-10-27.md`；根据真实断点决定是否另开最小修复。

**Interfaces:** 输入 probe exe、规则、全新输出目录、显式触发程序；输出 native query/callback/生产 bus 的同 EventRecordID 交集、触发 PID+UTC 窗口、来源健康、EDR-544 和实际退出码。

- [ ] 构建 `edr_sysmon_live_probe`，跑已有离线 probe/runner 测试；记录源/二进制哈希。
- [ ] 在具备频道权限和现有 Sysmon 配置的来宾运行既有 runner；readiness 之后再触发，保留日志清空/配置变化证据。当前轮次未执行此步骤。
- [ ] 成功验收：同窗口原生日志、callback、production bus 交集非空；本次生产 EventID 9 与 EDR-544 均有有效数量；不是借另一个进程或观察窗外记录凑成功。
- [ ] 失败验收：来源无事件标记无效窗口；有来源但未交付则按 subscribe/wait/next/render/queue/parse/bus 首个停止阶段定位，保留原始错误与计数。
- [ ] 仅当断点指向具体实现时增加能重现它的回归再修复；不重复实现 parser，不切换另一采集器掩盖原路径。

### T7：恢复 SDK 可复现依赖契约

**Files:** `.gitmodules`（若选标准子模块方案）、`CMakeLists.txt:28`、iMonitor 依赖说明、README；不擅自恢复本地已删除 SDK 二进制。

**Interfaces:** 使用本地 SDK 已登记的可信上游并固定 gitlink 对应 revision；标准 Git submodule 负责获取，CMake 在 ON 时明确验证 ATL 和 SDK 头文件，AUTO 对能力选择给出清晰配置状态。

- [ ] 核实当前 gitlink SHA、嵌套仓库上游和许可，排除把来源不明本地文件当可分发 SDK。
- [ ] 修复标准子模块元数据；如果采用已有源码分发流程排除 SDK，改为明确的外部依赖输入，避免保留无映射 gitlink。两种方案按真实分发目标选定一种并记录，不同时维护隐式路径。
- [ ] 在临时干净检出验证 OFF；在 SDK+ATL 均具备时验证 ON；缺任一项时 ON 在配置阶段明确失败，AUTO 的最终能力可见。
- [ ] 验收交付：`git submodule status` 不再出现缺映射错误，干净检出步骤能复现，原有 dirty SDK 内容保持原样。

### T8：将现有门禁接入标准持续集成

**Files:** `.gitignore` 的 workflow 分发规则、仓库选定提供方的标准 CI 配置、README；不自制任务调度平台。

**Interfaces:** 复用提供方 checkout/setup 工具与 CMake/CTest/npm/Python CLI，Windows 用户态门禁作为默认 job；driver/管理员测试单独标记环境，不在普通 runner 隐式尝试。

- [ ] 核实实际代码托管和现有远端外部 CI，若已有配置则接入/修正，避免再建重复流水线。
- [ ] 默认门禁覆盖干净安装依赖、Release 构建、CTest、console/MCP、Sigma、agent config、README、diff-check；报告全部跳过原因和工具链版本。
- [ ] 固定依赖 lock 和运行环境，上传日志/机器可读结果/源码哈希；敏感证书、密钥和运行账本不进入 artifacts。
- [ ] 验收：对受控错误的构建/测试/README 漂移给出非零结果；正确快照通过。未真正触发远端 job 时只称“配置完成/本地预检通过”。

### T9：阻止混合载荷打包

**Files:** `packaging/windows/build_installer.ps1:6`、`:28`、`:87`；`tests/installer_package_tests.ps1`、`tests/installer_smoke_test.js`；README/安装指南。

**Interfaces:** 打包输入必须有本次构建验证清单，包含源码快照 hash、exe SHA-256、规则/配置 hash、工具链、测试结果及跳过项；payload manifest 继续列成品逐文件 hash，并引用该清单。

- [ ] RED：旧 BuildDir、构建后规则变化、exe 被替换、缺验证清单、驱动 variant 标签与输入不符均拒绝打包。仅把默认目录改新不足以验收。
- [ ] 使用现有构建工具生成清单与输入一致性检查，打包前后复核哈希，状态变化立即失败；不自动重建或偷偷替换输入。
- [ ] 运行现有 StageOnly 文件生命周期与安装版 smoke，校验实际 exe/规则和 manifest 一致；不据此宣称管理员服务验收完成。
- [ ] 验收交付：一份完整同源载荷及拒绝混装反例。是否签名/发布由相应阶段单独决定，本任务不触发发布。

### T10：关键账本分段与容量生命周期

**Files:** `user/incident_store.*`、`user/alerter.*`、`user/response_server.*` 的持久化层；`console/audit_chain.js`、`console/incidents.js`；相应专组及 README/CODE_WIKI。

**Interfaces:** 先定义版本化 segment manifest，包含段序号、首/尾 chain_seq/hash、active 段、完整性与保留状态。跨段继续验链；原生恢复/Node 查询消费同一契约。普通日志轮转包不替代该契约。

- [ ] 设计门禁：明确 segment sealing、创建下一段、manifest 原子替换的提交点，以及每一步断电/磁盘满后的恢复决策；确定总磁盘预算与过期策略。
- [ ] RED：每实例 cap、重启累计、大历史、损坏旧段、缺中间段、部分尾行、manifest 换写和预算不足；读侧不得跳过旧段冒充完整结果。
- [ ] 实现最小跨段读写和迁移，保留旧单文件只读/升级规则；不删除审计历史来让测试通过。失败继续显式 writable=false/truncated/dropped。
- [ ] 验收：跨 segment 重启续链正确，容量到限有可见状态；预算内查询最新完整结果，超预算明确不完整/拒绝。高流量下记录延迟、fsync 和磁盘使用。

### T11：扫描已保留的轮转事件历史

**Files:** `console/retro_hunt.js:569`、`console/events_rotation.js`、`console/server.js` hunt/export 路由、相应 UI 和回归；README/CODE_WIKI。

**Interfaces:** 在 T4 实际读取预算已正确执行的基础上，狩猎输入包含受 path guard 保护的活动文件及已保留段快照；一个共享 max_bytes/deadline/match cap，不按文件倍增预算。返回覆盖段、时间范围、停止原因和不完整状态，保留现有 source basename 限制。

- [ ] RED：IOC 只在 `.1`/`.2`；开始后发生轮转、段被替换/删去、长行或总预算耗尽；同事件跨段重复按稳定事件键处理。
- [ ] 复用现有匹配器和轮转命名，增加多文件输入适配；先明确顺序，再读取；不把缺段当无命中成功。
- [ ] 验收：旧段 IOC 可命中且标明来源段；扫描范围/截断在 API、导出和 UI 一致；事件循环仍及时响应并发准入。

### T12：独立环境验收矩阵

**Files:** 既有 probe/runner/installer 测试、部署记录；只在已准备好的验收环境执行，当前轮次没有操作 VM 或 SCM。

- [ ] 驱动：NONE/MINIFILTER/WFP/ALL 分别记录实际加载、采集、正常停止、未完成请求、Verifier 激活状态与运行结果；T5 异常策略回归通过后才做相关加载。
- [ ] 信任：分别记录测试签名和目标发布签名/目录信任、Secure Boot 状态；有测试签名不能填写生产信任通过。
- [ ] 安装：管理员安装、修复、升级、卸载、SYSTEM 开机启动、历史保留、已有同名服务保护及失败回滚。
- [ ] 权限：严格 DACL/DPAPI 隔离恢复正例、Security/Defender/目录审计真实来源、bookmark 停机/清空/轮转；需要域控制器的项单列环境依赖。
- [ ] 验收交付：每项状态为通过/失败/跳过/待环境，并附产物哈希与证据路径。缺环境保留缺口，不用 XML 注入或模拟结果代填。

### T13：集成收口与当前任务状态索引

**Files:** README、CODE_WIKI、对应交付记录、此计划和审查状态引用；不改写旧历史报告的日期与结果。

- [ ] 每个 E28 条目关联实现 commit/工作区 hash、定向反例、最终门禁、残余限制；实现完成和现场完成分别打勾。
- [ ] 为旧 IMPLEMENTATION_PLAN、pending/历史审查增加当前索引入口，注明已被哪些交付关闭；Sigma 已支持的同字段 OR 正例不再保留为当前限制。
- [ ] 在统一快照运行必要的 Release/CTest、产品 selftest、console/MCP、agent config、README、空白和源码稳定性检查；已有通过结果只在源码未变时复用。
- [ ] 验收交付：报告内所有本期任务均有明确结果；未选的 T10/T11/P3 能力仍保留为排期项，不把“计划完成”标成“产品已修复”。

## 本轮交付边界与下一步

用户已授权开始实施；首批 **T1 摄取持久化错误** 与 **T2 有界启动恢复** 已验收。后续从 T3 进程索引继续，T5/T6 的驱动契约和 Sysmon 现场验收仍按各自设计/环境门禁推进，不能据首批通过将它们标为完成。

之后按照上面的阶段和依赖推进。P3 Sigma 扩展、外部可信锚点及新的检测器不作为本期默认内容；需要扩大范围时，以当前实现和明确验收重新立项。
