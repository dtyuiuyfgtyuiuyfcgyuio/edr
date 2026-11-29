# EDR 审查后续开发计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 先关闭证据链、读取可信度和运行预算问题，再完成可复现交付、长期保留及现场验收。

**Architecture:** 保持现有 collector→EventBus→detector/RuleEngine→alert/incident→Reporter/console 与认证响应边界。优先复用现有精确字符串序列化、验链器、有界读、Map、标准 Git/CI 与安装工具；共享协议由主代理串行定稿，模块可在稳定契约后分工实施。

**Tech Stack:** C++17、WinEvt/BCrypt/Windows API、Node.js/Express、Python、PowerShell、CMake/CTest/MSVC；本次审查不安装依赖，R16 实施时计划复用 csv-stringify 并更新 lock。

**Spec:** [2026-10-29 当前审查](../../EDR_PROJECT_REVIEW_2026-10-29.md)。源码起点 `8888899787f3d7f6898d62e6becab263fd0c63b5`；实施前重新核对当前工作区。

## 全局约束

- 本轮交付是审查与计划；下列产品任务未实施。旧 T1/T2 已完成，不重复安排实现；旧 T3～T13 按本计划重排，不抹掉旧验收历史。
- 保留用户已有 README/iMonitorSDK 改动；不得 reset、清理 SDK 或覆盖证据文件。
- 成熟开源/平台实现优先：使用 Git submodule、提供方 CI、Node stream/Map、已有 helper；扩展 Sigma 时优先 pySigma。自定义审计链提交协议需设计，其特定语义不是引入日志轮转包就自动解决。
- 先用已保存反例建立正式失败回归，再做最小修复；异常显式返回。禁止静默吞错、全量读取兜底、多算法试到验链成功、自动截尾或重算历史。
- 响应默认 dry-run、目标身份、attempt/outcome、未知结果不自动重试继续有效；现场与本地验收分开记账。
- 任何产品/测试/CMake/配置/文档变更同步 README；内部结构或协议变化同步 CODE_WIKI。实际运行 `node scripts/readme_sync_check.js` 和必要门禁。
- 实施中的 CMake/main/Event/规则共享文件由主代理串行接线；只读 reviewer 不修改产品。若使用项目角色，显式 gpt-6-luna，并核实实际 turn_context。
- 本文新增的接口字段/阈值是规划决策，尚不是当前产品能力。文件行号用于定位当前版本，实施时以符号定位。

## 阶段、价值与依赖

成本为工程估算人日，不是日历承诺，不含等待管理员/来宾/证书/生产接收端环境；首次协议设计和现场故障可能改变范围。

| 顺序/任务 | 对应发现、目标 | 成本 | 依赖 | 阶段出口 |
| --- | --- | --- | --- | --- |
| A / R1 | E29-01/16，审计整数与历史协议一致 | 2～4 | 无 | 真实跨语言正例/篡改/历史回放一致 |
| A / R2 | E29-02，读取可信度关联同一快照 | 1～2 | R1 契约 | 读取结果不冒充已验链证据 |
| A / R3 | E29-13，导出格式及内容 | 0.5～1 | 无，可并行 | 按钮、MIME、CSV 语义联合通过 |
| B / R4 | E29-05，进程索引有界 | 1～2 | 无 | 100000 实例输入、有界且不误连 |
| B / R5 | E29-06，狩猎真实预算 | 1～2 | 无 | 真实字节/缓冲/deadline 在限内 |
| 独立 / R6 | E29-03，驱动异常卸载契约 | 3～5 | OS 契约设计 | 四变体本地验证，现场仍单列 |
| 独立 / R7 | E29-04，Sysmon9 现场证据 | 0.5～1.5 | 合适来宾/频道 | 同窗口同 RecordID 证据或首断点 |
| C / R8 | E29-07，SDK 干净检出 | 1～2 | 上游/许可核实 | OFF/ON/AUTO 依赖矩阵可复现 |
| C / R9 | E29-11，标准 CI | 1～2 | R1/R3/R8；其他回归持续接入 | 正确快照通过、受控错误阻断 |
| C / R10 | E29-08，同源打包 | 1～2 | 验收清单；R9 可后接 | 旧 exe/新规则/错 variant 均拒绝 |
| D / R11 | E29-09，账本生命周期/人工恢复 | 4～7 | R1/R2 | 跨段续链、保留与崩溃恢复契约 |
| D / R12 | E29-10，多段事件狩猎 | 1.5～3 | R5 | 旧段命中、共享预算与完整性状态 |
| E / R13 | E29-12，环境验收 | 3～5 | R6 本地通过、R10；各子矩阵可独立 | variant/权限/签名/安装逐项记录 |
| E / R14 | E29-14，负载/效果基线 | 1～2 | R4/R5；已选生命周期变更稳定 | 目标负载与超载行为可解释 |
| 持续 / R15 | E29-15，索引与集成收口 | 0.5～1 | 每批验收 | 当前状态、证据及残余任务一致 |
| A 补充 / R16 | E29-17，CSV 公式文本边界 | 1～2 | 明确目标表格应用；server.js 与 R3 串行合并 | 导出单元格按纯文本，原始 JSON 不受损 |
| A 补充 / R17 | E29-18，恢复/摄取异常可见性 | 0.5～1 | 已完成的 T1/T2 API | 连接、存储和不完整状态分开呈现 |

A 阶段恢复正确性；B 阶段约束资源；C 阶段保证交付可复现；D 是长期运行能力项目，独立验收后才纳入发布；E 关闭环境和效果证据。R6/R7 可与用户态工作并行调查，但不以本地 CTest 替代现场结论。

依赖主链：`R1 → R2 → R11`；`R5 → R12`；`R8 → R9 → 构建验收清单 → R10 → R13`；`R6 本地门禁 → R13 驱动矩阵`；`R4/R5 → R14`。R15 每批更新。R10 不要求等待远端 CI 才能做本地清单验证，避免外部环境形成无谓阻塞。

同日二次复核后共 17 个实施任务，对应 18 项发现（R1 合并两项）。新增 R16/R17 放在 A 阶段的小批次，不要求先完成全部底层重构；R16 与 R3 触及共享导出代码，由主代理串行合并。首轮完整回归只在当前源码哈希一致前提下复用，新增行为实施后仍须补新回归。

主要实施风险与控制：R1 的字段类型/历史兼容需要消费者矩阵，不能只改单个 writer；R2 的额外验链成本由稳定快照、失效规则和并发预算控制；R3 的 CSV 增列需在发布说明中列明并核对现有消费者；R4/R5 的有界化不能破坏父实例与行边界；R6 必须证明代码驻留而不只证明数据未释放。R8 的上游/许可证、R9 的远端权限及 R13 的来宾/证书环境属于外部依赖。R10 拒绝混装可能暴露现有手工流程缺失，清单缺失时直接失败。R11/R12 的恢复与轮转竞态须先按提交状态表验收；R14 的小样本不外推生产误报率。以上风险分别由各任务正反例和阶段门禁承担，不新增吞错或隐式修复流程。

## Review Focus

1. 大于 2^53、不同低位和边界整数，以及 Unicode/转义值：两端哈希字节一致；R1 负责真实 writer 回归。
2. 验链后文件被替换/追加、损坏在读取窗之前、旧 outcome 身份不唯一：不得给新快照贴旧信任状态；R1/R2 负责。
3. PID 复用、父实例淘汰、迟到事件：有界索引仍不得构造错误父链；R4 负责。
4. 长无换行/UTF-8 分块/慢输入与跨段轮转：取消和预算必须在读取中生效；R5/R12 负责。
5. 注销失败仍存 producer、断电残尾、旧构建混装和权限跳过：分别由 R6、R11、R10、R13 给出拒绝/恢复/验收证据，不能靠增加重试或忽略错误通过。
6. 导出含公式起始字符，以及 stats 请求成功但存储失败/恢复部分：分别由 R16 的电子表格文本验证、R17 的真实 API→UI 回归覆盖，不能把 HTTP200 等同于输入安全或采集健康。

## R1：统一审计编码及旧 response 兼容协议

**Files:** 修改 `user/alerter.cpp`、`user/correlation_engine.cpp`、`user/incident_store.cpp`、`user/response_server.cpp` 的相关协议路径与必要读侧，以及 `console/incidents.js` 和相应 API/UI；扩展 `console/audit_chain.test.js`、`console/incidents.test.js`、`console/incidents_stream.test.js`、`tests/response_stream_replay_tests.cpp`。新增建议为 `tests/audit_cross_language_tests.py` 与最小 native writer fixture 目标；CMake 由主代理接线。同步 README/CODE_WIKI。

**Interfaces:** 精确 FILETIME 字段以十进制字符串编码；范围至少包括 alert.ts_100ns、incident/stage.firstSeen100ns/lastSeen100ns。复用 `EventToJsonLine` 已有格式；chain_seq 保持数字并受 2^53-1 上限约束，普通评分/小整数保持当前类型。incident 读侧保留规范十进制字符串，比较时可用内部 BigInt（JSON 输出前仍为字符串），禁止 parseInt/Number 后回写；ISO 展示可另外转换，不能把精度降低后的值当原始排序键。给历史格式制定可辨识的版本/结构规则；记录 `legacy`/不兼容状态而不篡改原件。R2 消费该协议及现有 `verifyFileStream` 结果。

- [ ] 用当前 native writer 产生固定 FILETIME `134376660920188499`、`2^53±1` 和低位不同的 alert/incident，Node 验链；保留当前失败输出。将同日复核已实测的旧 outcome 夹具（native Open 接受、Node 第2行拒绝）接入正式回归，保留原始字节与哈希；不能只模拟 C++ 数字格式或重新发明已完成的诊断 probe。
- [ ] 定稿字段类型、哈希输入、版本识别、旧日志只读/显式迁移及重启续链策略。旧缺 requestId outcome 必须绑定唯一 pending attempt、action 和连续链；没有唯一身份时拒绝。禁止以先试 A 再试 B 的无界兼容逻辑代替协议选择。
- [ ] 将上述契约落实为同一组固定字节夹具：数字格式、键排序、Unicode/转义、缺 ID 重建及历史是否允许作为重启续写起点均有唯一规则。旧数字解析后丢失的低位不能凭空恢复；迁移保留原字节/哈希和不兼容说明。native 对照同时断言 Open、pending 清除和 requestId 记录状态，不能用 Node 重建代替 native 接受性证据。
- [ ] 按该契约修改最小 writer/reader 范围；保留旧件，迁移生成独立产物并记录来源哈希。优先使用现有序列化/BCrypt/helper，不引入新的自制数字规范化器。
- [ ] 覆盖真实 writer 的嵌套字段、中文/非 BMP/控制字符、重启续链，单字符、时间戳、action/requestId/hash 篡改均被拒绝；两端对 legacy/mixed 的结论一致。incident/stage 相差 1 tick 的字符串经过 API、排序和 UI 仍能精确保留且有确定顺序，chain_seq 类型/安全上限保持兼容。
- [ ] 定向执行 `ctest --test-dir <build> -C Release --output-on-failure -R "audit|response_stream|alerter|incident|cross_language"` 与 `node --test console/audit_chain.test.js`；产品 selftest 独立输出必须全部验链有效。不得只检查告警条数。

**验收产物：** 版本化协议说明、真实 writer 夹具/正反例、旧格式决策表、selftest 全部有效与篡改拒绝的机器结果。关闭 E29-01、E29-16 分别记录，不把 synthetic 历史格式说成真实日志已发现。

## R2：把读取结果和链信任绑定到同一快照

**Files:** `console/server.js` 的恢复/告警列表/导出/响应历史，`console/audit_chain.js` 现有 verifier 适配，`console/public/index.html`；建议新增 `console/audit_readback_integrity.test.js`，扩展 server/查询门禁回归。复用 `console/incidents.js` 的门控模式。

**Interfaces:** 返回 `integrity.chain: {status, verified, broken_at, hash_covered_records, unhashed_prefix_records}` 与现有读取窗口字段并存；状态至少区分 valid/legacy/mixed/missing/empty/broken/unreadable/limit_exceeded/unverified。`verified=true` 表示响应中每条记录均由同一稳定快照的链验证覆盖；不能将当前 verifier 对 legacy/mixed 返回的 valid=true 直接映射为 verified=true。legacy/mixed 明确返回未哈希前缀范围；missing 表示文件不存在，empty 表示存在且零字节，二者均不凭零条数声称历史已验证。链损坏/不可读/超预算在正常证据读取入口返回 503 和元数据；旧记录是否只读显示按 R1 决策显式标记。诊断查看不得被普通 UI 当成可信记录。

- [ ] 固化本轮临时账本反例：先链有效，修改 status 保留 hash；当前响应历史无链提示。补 alerts 列表/CSV、窗外损坏、权限错误与 legacy 对照。
- [ ] 设计增量验证/缓存失效或不可变快照读取，使验证和展示对同一对象有效；mtime/size 不能单独证明未被同元数据替换。通过已有 ledgerQueryGate 控制成本，不每请求阻塞主线程全量扫描。
- [ ] 数据与元数据消费同一捕获快照/描述符，或同一不可变副本；使用 verifyFileStream.onRecord 时仅暂存所选记录，最终整份验证通过后才能发布，不能在 callback 到达时提前发送“可信”记录。
- [ ] 实现 API 和 UI 的链状态、预算/不完整提示；保留人工 reconcile 和显式 ACK 语义，不加入自动解锁或重试。
- [ ] 跑新增专项、`node --test console/audit_chain.test.js console/server.test.js console/ledger_query_gate.test.js`；损坏或预算异常绝不展示为正常 verified，正确新格式不被错误拒绝；验证期间替换/追加有确定行为。

**验收产物：** 同快照可信度接口、UI 联合反例、并发准入与大账本预算记录。对应 E29-02 / P2，不能宣传为修复了真实处置绕过。

## R3：修复覆盖率缺口导出

**Files:** `console/public/index.html:1992`、`console/server.js:3665`、`console/server.test.js:1992`；建议新增 `console/coverage_export_ui.test.js`，沿用前端函数提取或浏览器联合测试。

**Interfaces:** 按钮显式请求 `format=csv`；CSV 使用 `kind,technique,configKey,detector,ruleIds`，kind 为 `reference_gap|never_fired`，从同一过滤后集合产生 JSON/CSV。never_fired 规则缺 technique 时仍以空 technique+ruleIds 保留，不能丢行。保持 since 只影响观察窗口命中判断。

- [ ] 将本轮 UI→真实 HTTP 的 JSON-MIME/CSV 文件名反例固化为失败测试；第二反例断言 since 改变 neverFired 时对应 CSV 行变化。
- [ ] 复用现有查询/导出聚合、CSV 转义与 header；不要改变 auth/readKey 或新增响应能力。
- [ ] 验证中文/引号/多 technique、severity/tactic/since、空窗口、两种 kind 与 queryLimit 截断元数据；MIME、扩展名、响应体一致。
- [ ] 执行新专项与 `node --test console/server.test.js`，并检查实际按钮下载。无浏览器环境时明确仅完成前端函数+HTTP 证据。

**验收产物：** 正确的下载文件和过滤矩阵，关闭 E29-13 两个子问题。

## R4：进程索引容量与完整性

**Files:** `console/server.js` 的 LIMITS/addProcessEvent/process API，`console/process_hunt.js`、相关 UI；扩展现有 process_hunt/server 测试，建议 `console/process_index.test.js`。旧 T3 继续适用。

**Interfaces:** 初始上限采用旧计划的 `LIMITS.processes=50000`，作为可由负载证据调整的规划值；Map 维护 O(1) LRU。stats/进程查询返回 `process_index:{limit,retained,evicted,truncated}`；进程身份命名空间保持当前协议，淘汰不删除原始持久化事件。

- [ ] 先覆盖本轮 20001/10000 反例，再输入 100000 不同强身份，断言现状无上限而新要求有上限。
- [ ] 实现有限索引与元数据；父节点淘汰、PID 复用、迟到事件、同实例重新出现分别测试，不靠 PID 猜父链。
- [ ] 跑 `node --test console/server.test.js console/process_hunt.test.js console/process_hunt.integration.test.js console/process_index.test.js`；记录 100000 实例的 RSS、查询耗时及淘汰数量。

**验收产物：** 索引不超过上限、窗口完整性可见、父链正反例通过；关闭 E29-05。

## R5：狩猎实际 I/O、行缓冲和取消预算

**Files:** `console/retro_hunt.js`、其模块/路由/导出测试与 API/UI 指标。旧 T4 继续适用。

**Interfaces:** 保持 `runRetroHunt` 入口及 `scanned_bytes` 完整记录含义，新增 `read_bytes`；总读取不超过 maxBytes+1，单行缓冲按既有 MAX_LINE_BYTES 限制。deadline 在读取中也可取消，保留 timeout/byte_cap/malformed 的显式语义。

- [ ] 固化 16MiB 无换行/10MiB 预算，统计 stream 真正读入而非最终记录数组；补 UTF-8 跨块、2MiB 行边界、parseable 无换行残尾、慢输入和截止时间。
- [ ] 复用已有有界分块读取逻辑，按实际输入字节检查预算；不等 readline 先拼完整行，不补全量读取路径。
- [ ] 跑 `node --test console/retro_hunt.test.js console/retro_hunt_route.test.js console/retro_hunt_export.test.js`，确认正常结果兼容、准入及时返回、取消关闭句柄。

**验收产物：** 硬字节/缓冲上限及取消证据，关闭 E29-06；完成后才能实施 R12。

## R6：驱动失败与卸载状态契约

**Files:** `driver/driver_entry.c`、`driver/reg_notify.c`、相关 proc/thread/image/ob/minifilter/WFP 生命周期；受控失败注入与驱动测试。参考旧 T5。

**Interfaces:** `EdrStartupReverse`、`EdrCommonTeardown` 保留首错和 producer 所有权；资源回收前证明注册/执行者已撤销。WDM `DriverUnload` 返回 VOID，不能把内部错误当成系统拒绝卸载。

- [ ] 先完成 DriverEntry 失败、普通 WDM unload、minifilter mandatory unload 三张资源/代码驻留状态表；逐项对照 Microsoft DDI。尚无可证明终态的分支停止在设计门禁，不用 sleep/循环重试掩盖问题。
- [ ] 对每个注销失败点做受控注入；验证首错、活动 callback、remove-lock/open handle 与 queue/device/policy 生命周期。
- [ ] 按状态表做最小修改，构建 NONE/MINIFILTER/WFP/ALL；保留四份源/二进制哈希和失败矩阵。
- [ ] 由 R13 在隔离来宾完成活动 Verifier、正常/异常卸载；本地通过只关闭设计/代码阶段，未完成现场仍阻断相关驱动发布。

**验收产物：** 生命周期设计、失败注入与四变体结果；关闭 E29-03 需要本地与指定现场证据，避免与 R13 互等。

## R7：使用现有工具验证 Sysmon9

**Files:** 默认不改产品；复用 `scripts/sysmon_live_probe.cpp`、`scripts/verify_sysmon_delivery.ps1` 及 10/27 指南。参考旧 T6。

**Interfaces:** 输入经哈希的当前 probe、规则、独立新输出目录和已存在触发器；输出窗口、PID、源/独立 callback/production trace/bus 的 RecordID 与真实退出码。

- [ ] 显式构建 `edr_sysmon_live_probe`，运行现有 Python probe 与 PowerShell runner 离线契约。
- [ ] 在满足权限和既有 Sysmon 配置的来宾执行 readiness→触发→收集，不另开采集器来掩盖原生产路径。
- [ ] 同 RecordID 的实际交付与 EDR-544 命中分别验收；无来源为无效窗口；有来源未交付按 subscribe/wait/next/render/queue/parse/bus 首断点另立最小修复与失败回归。

**验收产物：** 一次有效现场窗口的完整证据或首断点诊断；只有交付和相应规则验收满足才关闭 E29-04。

## R8：恢复 SDK 干净检出契约

**Files:** `.gitmodules` 或显式外部依赖配置、`CMakeLists.txt:28`、README/依赖说明；不修改用户嵌套 SDK 内容。参考旧 T7。

**Interfaces:** 固定可信 upstream/revision/license；ON 同时要求 ATL 和 SDK 头/库，缺依赖配置阶段失败；AUTO 输出明确能力选择，OFF 不依赖 SDK。

- [ ] 核实当前 gitlink、嵌套上游及许可证；选择标准 submodule 或显式外部依赖一个方案，避免双重隐式输入。
- [ ] 在独立干净检出中测试 OFF、ON、AUTO 及缺 ATL/SDK 组合；`git submodule status` 不再因缺映射失败。
- [ ] 复核干净检出/分发说明与实际构建状态一致，原用户 SDK dirty 字节和 Git 状态不变。

**验收产物：** 可复现依赖输入、配置矩阵与干净检出日志，关闭 E29-07。

## R9：标准持续集成门禁

**Files:** 实际托管提供方 CI 配置、`.gitignore`、README；先查远端已有外置 CI，避免重复搭建。参考旧 T8。

**Interfaces:** 标准 checkout/setup/缓存/artifacts；默认 Windows 用户态 job，与 driver/admin job 分开；生成版本化验收清单供 R10。

- [ ] 确认远端提供方和外部流水线，再选 GitHub Actions 或 GitLab CI；不自制调度器，不把忽略的配置留在本机冒充已分发。
- [ ] 干净依赖安装、MSVC/SDK 版本、Release/CTest、console/MCP、Sigma/PyYAML、agent、README/diff、R1 跨语言测试纳入门禁；明确每项 skip。
- [ ] 上传无密钥/账本的日志、输入快照哈希、二进制/配置/规则哈希、测试结果及跳过列表；受控编译/测试/文档错误必须使 job 非零。
- [ ] 对本地预检和真实远端运行分别记账；远端未触发时保持该验收未完成。

**验收产物：** 跟踪的配置、负对照阻断、正确快照结果；关闭 E29-11 不只检查 YAML 存在。

## R10：打包来源和验收绑定

**Files:** `packaging/windows/build_installer.ps1`、现有 `tests/installer_package_tests.ps1`、`tests/installer_smoke_test.js` 与指南。参考旧 T9。

**Interfaces:** 必填验证清单包含 snapshot_hash、exe_sha256、rules/config_hash、driver_variant/hash、工具链、测试结果/跳过项；payload-manifest 引用清单哈希并保留逐文件哈希。不要固定标 ALL 来替代真实输入证明。

- [ ] 先建立旧 BuildDir、缺清单、exe 替换、构建后规则变化、错 variant 的拒绝测试。
- [ ] 校验打包前后输入一致性；失败不偷偷重建/替换输入。复用现有 installer/manifest。
- [ ] 跑 StageOnly 生命周期及安装版 smoke，检验实际载荷与清单；管理员服务生命周期留给 R13。

**验收产物：** 一份同源载荷和混装负例，不自动签名/发布，关闭 E29-08。

## R11：账本长期保留及人工恢复

**Files:** `user/incident_store.*`、`user/alerter.*`、`user/response_server.*` 持久化层，`console/audit_chain.js`、`console/incidents.js` 及相关 tests/docs。参考旧 T10。

**Interfaces:** 版本化 segment manifest 含段序号、首尾 seq/hash、active、保留/缺失状态。chain_seq 跨段全局递增且仍受安全整数上限约束；下一段首记录 chain_prev 必须等于前段尾 hash，不重置成零。只有完整保留并验至 genesis 的链才能标 full_history=true；策略清理旧段用显式 pruned 检查点、被清理 seq 范围和 full_history=false，验证范围从保留检查点起列明，本地检查点不冒充外部信任锚。意外缺段为 missing/broken，不当作策略清理。定义 sealing→创建新段→manifest 原子替换的提交点；各阶段崩溃分别给出可识别的旧 active/已封存/新空段/manifest 已提交状态和唯一恢复动作，不靠试多个状态直到成功。总字节/时间保留策略是设计输入，未定稿前不编码自动删除。

- [ ] 先写崩溃/磁盘满/残尾/缺旧段状态表与人工恢复流程；原件只读保留和哈希，检查完整前缀，任何恢复操作有审计记录，禁止静默截尾或补换行。
- [ ] 建立 per-instance cap、跨重启增长、多段、旧段损坏、manifest 变化和预算耗尽的失败测试。
- [ ] 实现最小 writer/reader 跨段契约及明确旧单文件迁移；保持 writable/truncated/dropped 可见，不跳过缺段声称完整。
- [ ] 验收重启续链、跨段篡改、有限启动成本、查询最新完整结果和超预算显式状态；记录 fsync/延迟/磁盘。

**验收产物：** 生命周期协议、恢复操作说明/必要工具、跨语言多段回归；关闭 E29-09。该阶段独立于 R12 的非审计 events 轮转。

## R12：狩猎保留的轮转事件段

**Files:** `console/retro_hunt.js`、`console/events_rotation.js`、hunt API/UI/导出及相应 tests。参考旧 T11。

**Interfaces:** 受 path guard 保护的活动/保留段稳定集合；所有段共享一个 maxBytes/deadline/match cap。返回扫描段、覆盖范围及完整性/停止原因，不按文件倍增预算。

- [ ] 固化 IOC 只在 `.1/.2`、扫描中轮转、删除/替换段、跨段重复与长行的反例。
- [ ] 复用现有匹配器/轮转命名与 R5 的有界消费者，定稿扫描顺序及稳定事件键去重。
- [ ] 验证旧段命中、来源段标识、API/UI/导出范围一致；缺段和总预算耗尽显式不完整，并发准入不回归。

**验收产物：** 已保留历史可检索与预算证明，关闭 E29-10。

## R13：现场、权限与部署矩阵

**Files:** 既有 runner/probe/installer 测试和新的逐项验收记录。参考旧 T12；这不是本次审查中已执行的操作。

**Interfaces:** 每行固定 OS、源码/二进制哈希、variant、权限、签名、触发器、结果、skip 原因、回滚证据。

- [ ] 驱动四变体分别加载/采集/正常停止、打开句柄/未完成请求与异常路径，确认 Verifier 是 active 状态而非仅配置成功；R6 本地门禁先通过。
- [ ] 测试签名和目标发布信任、Secure Boot 单列；管理员安装/升级/修复/卸载、SYSTEM 开机、旧历史与同名服务保护/失败回滚分别验收。
- [ ] 严格 DACL/DPAPI 隔离恢复、真实管道、Security/Defender/域审计、bookmark 停机/清空/轮转单列环境；缺域控/权限不能用 XML 注入代填。
- [ ] 在真实部署接收端验证 durable 2xx、未知结果保留 spool、主机重启重放和容量满的拒绝计数；本地 WinHTTP 联调不能代填远端确认。

**验收产物：** 通过/失败/跳过/待环境矩阵；逐行关闭 E29-12，各项独立，无环境时保留状态。

## R14：组合负载与检测效果基线

**Files:** 复用现有 EventBus/Reporter/health 工具和测试入口；建议新增 `tests/edr_load_profile_tests.cpp` 或测试驱动脚本，由主代理按工具链定稿，数据/报告存 `.omo` 与汇总文档。

**Interfaces:** 固定机器、启用集合、事件类型分布/速率与预期告警；正常目标负载与超载分开。先定义目标吞吐和容许丢失，再决定阈值，不能临时降低负载让结果通过。

- [ ] 同一输入分别跑正常、超载、短断网/重启重放场景；记录 P95/P99 交付延迟、RSS、磁盘、队列高水位、丢弃、ACK/重试、spool 拒绝。
- [ ] 用带已知结果的正/负事件集核对关键检测是否因丢弃缺少关联证据；对环境/样本范围以外不外推误报率。
- [ ] 按短测→长稳逐步运行；明确 60 秒短测与长稳各自证据，不把累计计数存在等同于没有检测损失。

**验收产物：** 可重复 workload、预算和基线结果，关闭 E29-14；是否调优另按证据建立最小任务。

## R15：每批集成收口和当前状态索引

**Files:** README、CODE_WIKI、当前审查/本计划及对应实施验收记录；历史报告保留日期语义。旧 T13 继续适用。

- [ ] 每个 E29 ID 关联实现 commit/快照、失败反例、定向结果、本地全量、现场状态；保留 E29-01/16 的独立关闭条件，即使同任务实施。
- [ ] 在同一稳定快照执行必要的 Release/CTest、产品 selftest+Node 独立验链、console/MCP、Sigma、agent 配置、README/diff 与源码前后哈希；把权限/PyYAML/管道子测试 skip 单列。
- [ ] 报告数字来自当次扫描，不能把 CTest 内部子断言 skip 计作真实能力通过；远端/发布资产不在本地门禁完成状态内。
- [ ] 当前入口指向最新验收；未做的生命周期、现场、P3 项仍保留排期。只有验收条件实际满足才勾选。

**验收产物：** 当前任务索引、验证摘要、稳定性证据及明确剩余项。本轮已完成调查与计划本身，不勾选上述产品实施步骤。

## R16：CSV 编码和电子表格文本边界

**Files:** `console/server.js` 的 alerts/events 导出及其他共享 CSV 路径、`console/package.json`、`console/package-lock.json`；建议新增薄适配 `console/csv_export.js` 和 `console/csv_export.test.js`，扩展 server 导出联合回归。R3 复用同一编码器而不再复制串接代码。

**Interfaces:** 复用成熟 [`csv-stringify/sync`](https://csv.js.org/stringify/options/escape_formulas/) 的标准编码和 escape_formulas 能力，固定经过验证的版本并提交 lock；不自制通用 CSV 库。明确定义 CSV 面向人用电子表格的文本化输出策略，原始 API/JSON 和审计证据保持原字节/字段语义。公式中和并无跨所有应用的自动保证，目标应用及保存重开行为必须列入验收；库选项不替代该测试。

- [ ] 将本轮真实 ingest→export 中 `=1+1`、`+1+1`、`@SUM(1,1)` 原样导出的反例纳入失败回归，补 `-`、制表/回车/换行、分隔符/引号、Unicode 前缀和已有引号字符；不使用外联/命令执行公式。
- [ ] 采用上述库及目标应用的文本策略实现统一 CSV 适配；显式保留 BOM、列顺序、行数上限和过滤行为。对需要变更的文本化表示写明数据消费契约，不原地更改账本或摄取数据。
- [ ] 运行 CSV 单元与真实 HTTP 导出回归；在声明支持的电子表格版本中验证首次打开、保存并重新打开，相关单元格为文本且无公式。环境不足时只关闭编码/HTTP阶段，保留表格行为待验。
- [ ] 重新执行 console/MCP、安装载荷 `npm ci --omit=dev` 和同源清单验证；记录依赖许可/版本及 CSV 消费者兼容性。

**验收产物：** 文本化契约、共用库适配、导出正反例和目标应用记录。关闭 E29-17，成本约 1～2 人日加目标应用验证；风险是前缀表示影响程序化 CSV 消费，不能宣称 CSV 与原 JSON 字节完全等同。

## R17：展示后端已有恢复与存储状态

**Files:** `console/public/index.html` 的 updateStats/refreshStats/refreshAll 和空结果文案；建议新增 `console/storage_health_ui.test.js`，复用 `ingest_durability.test.js` / `recovery.test.js` 的实际 API 夹具。无需新增配置、修复按钮或后端写入路径。

**Interfaces:** 消费已有 `recovery.alerts/events/triage.state`、截断/坏行等计数和 `ingest_storage.alerts/events.state/error_code`。连接成功独立保留；partial 提醒可见范围不完整，recovery_required 显示对应账本停止接收与现有人工核验说明。字段缺失按 unknown 呈现，missing 新账本区别于损坏，不因零条数推断无安全事件。

- [ ] 固化主代理真实临时账本 HTTP503 与实际 stats 响应→当前 UI 仅显示 connected/零卡片的失败回归，分别覆盖 refreshStats、refreshAll 与空列表。
- [ ] 增加统一状态摘要/告警区；保持鉴权和错误代码脱敏，缺失字段兼容旧 API。不得添加自动清账本、补换行、解除锁存或盲目重试控制。
- [ ] 覆盖 complete/partial/missing/unknown、单账本 recovery_required、其他账本仍 ready、正常恢复后清除旧提示；断言连接状态和存储状态不互相覆盖。
- [ ] 跑 UI 联合回归、后端 recovery/ingest 专项及 console 全量；实际浏览器检查桌面/窄屏可见提示，不用纯脚本通过代填人工交互证据。

**验收产物：** 真实 API→前端状态正反例、可见文案/无越权操作证明。关闭 E29-18，成本约 0.5～1 人日；T1/T2 后端的既有验收保持独立。

## 预期成果与本轮交付边界

第一阶段交付可独立验收的审计契约/读侧信任/导出及状态提示修复；第二阶段约束运行容量；后续分别交付可复现源码/安装载荷、长期账本/搜索能力和逐项现场证据。没有把新增检测器数量作为本期成功指标。

该计划由主对话根据三路调查与独立复现统一制定，经过同日二次补审，并逐项检查范围、接口、依赖、验收和重复实现。后续启动实施时先重读 Spec、确认当前状态变化，再按任务推进；本次审查不修改产品代码或代填产品任务完成状态。是否具备发布条件另按对应环境和集成门禁判断。
