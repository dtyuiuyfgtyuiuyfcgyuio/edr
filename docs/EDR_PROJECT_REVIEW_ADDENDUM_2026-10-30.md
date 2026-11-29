# EDR 项目审查补充（Addendum）— 2026-10-30

**定位：** 本文是 [`docs/EDR_PROJECT_REVIEW_2026-10-30.md`](EDR_PROJECT_REVIEW_2026-10-30.md) 的**增量补充**，不取代它。10-30 审查与统一整改计划（[`docs/superpowers/plans/2026-10-30-edr-unified-remediation.md`](superpowers/plans/2026-10-30-edr-unified-remediation.md)，R1-R20）仍是整改的唯一权威台账；本文只做三件事：登记该计划**未覆盖**的新发现（E30-05..E30-14）、固化本轮"已核查无问题"结论（防重复排查）、给出后续批次路线图（新任务号 R21-R26）。

**调查方式：** 3 个只读调查代理（native/驱动侧、控制台/规则/测试侧、文档/git 侧）+ 主对话交叉核验与去重。所有结论均带 file:line 证据。

**快照声明：** 分支 codex，HEAD 8888899；核验时工作树有 **78 项未提交改动在途**（另一会话正在执行统一计划，见 §1.2）。行号以 2026-10-30 核验时点为准，**凡引用在途修改文件的行号，实施前必须重扫**。

---

## 1. 三层现状结论

### 1.1 已完成且自洽（禁止重复开发）

- **AC28-01 告警整数编码全套**：`user/alerter.cpp`（`ts_100ns` 字符串化 :479、`HasUnsafeNumber` :24-38、`chain_seq` ≤2^53-1 与耗尽锁存 :633-637）、`console/audit_chain.js` 对称门控（:24-31/:227/:354/:574）、`tests/alert_chain_probe.cpp`、`tests/fixtures/` 3 个字节夹具、CMake `edr_alert_chain_probe` 目标 + CTest `edr_alert_chain_cross_language_tests`（CMakeLists.txt:1048-1064）、README/CODE_WIKI 已同步。**完整自洽，待提交。**
- **装配完整性**：CMake `EDR_USER_SOURCES` 249/255 个 user/*.cpp 全覆盖（差集为条件附加的 iMonitor 对与独立 lint 目标，有账）；`config/edr.config.json` 全部键 100% 有消费点、无孤儿字段；`user/main.cpp` 约 150 个检测器全部实例化并喂数、约 35 个采集器全部经 `StartCollector` 启动且失败入 `m_failedCollectors` 上报。
- **控制台契约**：README 声明的 58 条路由与 `console/server.js` 实际注册逐条一致（含角色）；分页 `LIMITS` 契约各路由统一；链完整性 503 契约（verify/incident/response-audit/response 动作四组）按 README:73,611 实现；`path_guard` dataDir 包含校验读写两侧统一启用；WebSocket `/ws` 限定路径、拒查询串、5 秒认证超时、`timingSafeEqual`。
- **规则面**：`rules/rules.json` 537 条（EDR-* 525 + SF-* 12）无重复 ID；`rule_engine.cpp:219-228` 支持四类动作并显式拒绝 `block`/空 match/重复 id；破坏性动作仅 1 条 terminate（SF-011 critical），kill/delete_file/quarantine/isolate/block 均为 0 条；抽查 10 条规则的匹配字段与 `user/` 实现全部一致。
- **安全默认**：`response_channel` 四个 enable_* 默认 false（config:385-397）；dry-run 贯穿（response_server.cpp:1680-1704）；auto-response 需 enable 且至少一个真实动作才武装（main.cpp:2141-2243），队列项按 pid+createTime 身份绑定；驱动 SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`、KILL 拒绝自杀与关键镜像、响应管道与审计文件 DACL 同型加固、pipe `FILE_FLAG_FIRST_PIPE_INSTANCE`。
- **驱动内核面**：event_queue IRP 取消所有权协议（cancel 竞态双检、`EdrQueueCancelAll` 回调等待）、`driver_entry.c` 反序回滚、image_notify 卸载在途等待——设计自洽，未发现 UAF/泄漏路径；隔离目录/恢复加固（quarantine_actions.cpp:756-830）未发现 TOCTOU；event_bus 去重/溢出有界且 STATS 事件被 `driver_event_parser.cpp:30` 正确消费。
- **README/CODE_WIKI 抽查 8 条 native 声明全部属实**（CTest 计数、驱动源数、IOCTL 移除、健康快照语义、file_reputation 边界、跨语言 CTest、EDR_POLICY_V1 单一真源、启动阶段注册表落盘）。
- **脚本与 CI 面**：`agent_config_check.py` 38+38 对等校验通过；sigma_to_edr 契约描述与 rule_engine/rule_lint 一致；在途 `ci_windows.ps1` 脚本自洽；console/package.json 依赖与 require 一致；scripts/ 无 .pyc 入库。

### 1.2 并发批次在途（本轮零触碰）

统一计划以下任务的实施正在另一会话进行，对应在途文件（git status 2026-10-30 快照）：

| 任务 | 在途文件（节选） |
| --- | --- |
| R1 剩余（incident 时间戳/旧 response） | `user/correlation_engine.cpp`、`user/incident_store.cpp`、`tests/incident_chain_probe.cpp`（新）、`console/incident_chain_native.integration.test.js`（新） |
| R4（进程索引容量） | `console/process_inventory.js`（新）及配套测试 |
| R6（驱动卸载契约） | `driver/*.c`（9 个）、`driver/lifecycle_cleanup.h`（新）、`tests/driver_lifecycle_contract_tests.cpp`（新） |
| R8（SDK 分发） | `.gitmodules`（新） |
| R9（标准 CI） | `.gitlab-ci.yml`（新）、`scripts/ci_windows.ps1`（新） |
| R10（同源打包/来源快照） | `scripts/build_provenance.js`（新）、`tests/build_provenance.test.js`（新）、`packaging/windows/build_installer.ps1` |
| R12（多段回溯狩猎） | `console/retro_hunt.js`、`console/retro_hunt_budget.test.js`、`console/retro_hunt_segments.test.js`、`console/events_rotation.js` |
| R16（CSV 公式边界） | `console/csv_export.js`（新）、`console/package.json`（csv-stringify） |
| R17/R18（前端可见性/MCP） | `console/public/index.html`、`console/public/incidents.js`、`console/mcp/src/server.mjs`、`console/mcp/package.json` |
| 其他在途（统一计划外） | `user/preaction_snapshot.{h,cpp}`（新）+ 配套测试、`user/main.cpp`、`user/response_server.*`、`console/server.js`、`console/system_status_ui.test.js` |

R2/R3/R5/R7/R11/R13/R14/R15/R19/R20 未见在途文件，按统一计划仍为待处理/待验证。

### 1.3 新发现 E30-05..E30-14（现有计划未覆盖）

| 编号 | 类型 | 优先级 | 建议归属 | 一句话 |
| --- | --- | --- | --- | --- |
| E30-05 | 未完成/门禁盲区 | P0 | R21 | 两个检测器测试文件无任何 runner |
| E30-06 | 缺陷（守门脚本） | P0 | R21 | readme_sync_check 解析器计数检查失灵 + SF 规则误报 |
| E30-07 | 文档漂移 | P0 | R21 | CLAUDE/AGENTS 引用不存在的 `_wb_*` 脚本 |
| E30-08 | 性能（内核热路径） | P1 | R22 | 注册表回调先分配后过滤 |
| E30-09 | 加固缺口 | P1 | R22 | SET_POLICY 为 FILE_ANY_ACCESS |
| E30-10 | 可观测性缺陷 | P1 | R22 | 四处静默丢弃/退出无计数或审计 |
| E30-11 | 仓库卫生 | P2 | R23 | 大体积一次性制品入库 + .gitignore 白名单模式脆弱 |
| E30-12 | 测试缺口 | P2 | R24 | 4 个模块零测试、采集器壳层与若干脚本测试无 runner/未入 CI |
| E30-13 | 规则卫生 | P2 | R25 | ID 空洞/非规范 ID/REFERENCE 技术无规则引用 |
| E30-14 | 控制台小项 | P2 | R26 | 恒真死条件、同步全量读残留、注释行号过期 |

详述：

- **E30-05 [P0]** `tests/firewall_tamper_detector_tests.cpp`、`tests/scheduled_task_detector_tests.cpp` 存在但 `CMakeLists.txt` 与 `tests/native_tests.cpp` 均无引用（grep 零命中，2026-10-30 复验 exit 1）——任何 runner 都不执行，属于门禁盲区。接线前需确认两文件可独立编译（是否缺 `native_tests.cpp` 的共用桩）。
- **E30-06 [P0]** `scripts/readme_sync_check.js`：
  - :573 解析器计数正则为 `(\d+)\s*\+?\s*个?日志s*/s*遥测解析器`——`日志s*/s*` 中 `s*` 是字面量笔误（应为 `\\s*`）；且 README 两种实际表述都无法命中：README.md:5 写"**10 个解析器**"（缺"日志/遥测"限定），README.md:358 表格写"日志/遥测解析器 | 10 个"（数字在标签后）。`checkCount`（:540-556）对 `matchAll` 零命中**静默放行**，因此解析器数量漂移完全不受门禁拦截。
  - :78 `const malformed = ids.filter((id) => !/^EDR-\d+$/.test(id))` 只认 `EDR-\d+`，把合法的 SF-001..SF-012 全部报为"不符合编号"（warning 误报）；与 `rule_lint.cpp:208/223` 接受 `^(?:EDR|SF)-\d{3}$` 的契约不一致。
- **E30-07 [P0]** 文档僵尸引用：AGENTS.md:91 与 CLAUDE.md:103/:179 引用的 `scripts/_wb_run_build.js`、`_wb_build.bat`、CLAUDE.md:180 的 `_wb_run_probe.js` 在仓库中均不存在（ls 证实）。同族问题：CLAUDE.md:11 保留 `D:\BT2\...vcvarsall.bat` 历史命令，与 :93 "D:/BT2 在本机不存在，不要再照抄" 的纠正条目内部矛盾（实际路径 `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat`，SDK 钉 10.0.22621.0）。
- **E30-08 [P1]** `driver/reg_notify.c`：每次 `RegNtPreSetValueKey`/`DeleteValueKey`/`DeleteKey`（全系统所有注册表写）都先做 1KB 非分页池分配（:204-208 `ExAllocatePool2(POOL_FLAG_NON_PAGED, EDR_REG_NAME_BYTES, ...)`）+ `ObQueryNameString`（:210），之后才做兴趣路径过滤（:229 `RegPathIsInteresting`）。正确性无问题，但注册表高负载下放大内核内存压力与 CPU。**该文件正被 R6 批次修改，实施前重扫行号。**
- **E30-09 [P1]** `common/edr_ioctl.h:50`：`IOCTL_EDR_SET_POLICY` 使用 `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)`，即只读打开的句柄也能改写阻断策略；对比 KILL 的 `FILE_WRITE_ACCESS`（:63，头注释 :55 明示意图）。设备 SDDL 限 SY/BA（`driver/device.c:21-22`）缓解但非纵深。
- **E30-10 [P1]** 四处静默可用性损失（打包为一项，逐处补计数/上报/审计 follow-up）：
  1. `driver/policy.c:77-127` — `EdrPolicyIsEnabled`/`GetEnableMask` 在 pin 重试耗尽后返回 FALSE/0，注释称 "fail-open"：对阻断是 fail-open，但**对遥测是静默关闭**，且无计数。
  2. `driver/event_queue.c:72-77` — drain 遇损坏槽位静默丢弃且**不递增 Dropped**（溢出覆盖最旧亦无类别优先级，高频 WFP/HANDLE 事件可挤掉低频高价值 PROCESS/REG 证据；STATS 有但口径低估）。
  3. `user/auto_responder.cpp:96-101` — 自动响应队列（容量 64）溢出仅 stderr + 计数，被丢弃的 terminate/delete_file 告警**不产生任何审计记录或 follow-up**。
  4. `user/response_server.cpp:2059-2060` — 响应管道 accept 循环 `CreateEventW` 失败即 `break` 退出线程，无错误上报/状态置位。
- **E30-11 [P2]** git 跟踪文件中的一次性制品：`vc_redist.x64.exe`（25MB）、`port_scan_detector.i`（5.7MB 预处理产物）、`compile_commands.json`（596KB）、`session-ses_020b.md`（600KB）、`pelican-bike.html`、`_r8*.js`/`_f2_*.js`/`_f3_*.js`/`_rl_link.rsp`/`_r8d_obj/` 探针残留。另 `.gitignore` 用全局 `*.jsonl` + 手工白名单豁免 3 个 fixture 的模式（在途 diff :63-68），后续新增 jsonl 测试数据易被静默忽略——建议改为目录级豁免（如 `tests/fixtures/**` 不忽略）。
- **E30-12 [P2]** 测试缺口：`canary_manager`、`host_isolation`、`security_baseline`、`system_snapshot` 无任何测试引用；约 17 个采集器壳层（collector_defender/dns/file_fallback/net_fallback/image_load/named_pipe/powershell/privilege/proc_etw/proc_poll/rdp/reg_baseline/security_log/taskscheduler/wmi/hooks(+stub)/imonitor_stub）未覆盖（其**解析器**多有独立测试，缺的是 EvtSubscribe/线程循环壳层）；`console/check_html_js.js` 无专属测试；`scripts/syslog_verify_receiver.test.js` 无 runner；`tests/agent_config_check_tests.py` 仅手动（CLAUDE.md:237）未入 CI；console/mcp 测试 CI 只 `npm ci` 不 `npm test`（`scripts/ci_windows.ps1:52-59`——R9 在途，落地后复核）。
- **E30-13 [P2]** 规则卫生：EDR-001~EDR-544 缺 21 个号（86,168,171,180,211-213,217-219,271-280,349）；`EDR-003-KILL`、`EDR-314B` 不符合 `rule_lint` 公布的 `^(?:EDR|SF)-\d{3}$` 形制（EDR-003-KILL 疑为历史别名，**改动前必须全仓 grep tests/账本/Sigma 映射的引用**）；T1090.003（AitM: SMB Relay）在 `console/server.js:83` REFERENCE_TECHNIQUES 与 `technique_config_map.js:63` 中，但 537 条规则无一引用——覆盖率路由将永久报告该 reference gap，需决定补规则或移除引用。
- **E30-14 [P2]** 控制台小项：`console/server.js:2425` `const effectiveMode = dispatched ? 'real' : 'real';` 恒真死条件；`console/incidents.js:349-354` `findIncident` 仍走同步全量读（路由已异步化，防未来误用）；`console/public/triage_panel.js:5,10` 头注释称 POST、实际与代码自身均为 GET（server.js:2600/2603）；`console/public/incidents.js:5`、`console/public/index.html:700` 引用的 server.js 行号已漂移。后三个文件在途修改中，实施前重扫。

---

## 2. 后续批次路线图（新任务号 R21-R26）

统一计划 R1-R20 保持不变；以下为新任务号，沿用统一计划的 5 步验收结构（固化 RED → 确认 RED → 最小实施 → 定向验证 → 复核与交付）。

- **阶段 A（收口复核，先于一切新实施）**：并发批次落定后，按统一计划"全局门禁"节跑全量：`cmake --build <build> --parallel 4` + `ctest --test-dir <build> -C Release --output-on-failure`（设置 EDR_BIN/EDR_REPORTER_PROBE/EDR_ALERT_CHAIN_PROBE）、console `node --test`、MCP 独立测试、sigma 两套、`node scripts/readme_sync_check.js`、`py -3.12 scripts/agent_config_check.py`、`git diff --check`；逐任务关闭记账；**AC28-01 批次 + 并发批次一并提交（提交需用户授权）**。
- **阶段 B（R21，P0 守门完整性，约 0.5-1 人日）**：E30-05 孤儿测试接入 runner（判定独立可编译后入 CTest 或合入 native_tests 分组）+ E30-06 两处正则修复（malformed 正则改 `^(?:EDR|SF)-\d{3}$` 对齐 rule_lint；解析器计数正则修正并与 README 表述统一，构造一次漂移验证 checkCount 真的能拦）+ E30-07 僵尸引用清理（AGENTS.md:91、CLAUDE.md:103/:179/:180 改指现存入口；CLAUDE.md:11 的 D:\BT2 行加"已过时，见 :93"标注或删除）。验收：`node scripts/readme_sync_check.js` 退出 0 且对 SF 零误报；CTest 无孤儿。
- **阶段 C（R22，P1 驱动与响应可观测性，约 2-4 人日）**：E30-08 先 `RegPathIsInteresting` 后分配（或兴趣路径预判降级）；E30-09 SET_POLICY 收紧为 FILE_WRITE_ACCESS（或文档化 SDDL 纵深理由）；E30-10 四处补齐计数/审计 follow-up（policy pin 失败计数入 STATS、corrupt slot 计入 Dropped、auto_responder 溢出写审计 follow-up、response_server CreateEvent 失败置健康位）。验收：驱动协议/生命周期测试全绿（先重扫 R6 在途改动），丢弃/失败路径在 STATS 或审计中可观测。
- **阶段 D（R23-R26，P2）**：R23=E30-11 仓库卫生（`git ls-files` 清单收窄 + .gitignore 目录级豁免）；R24=E30-12 测试缺口（补测试或明确豁免理由并记录）；R25=E30-13 规则卫生（ID 空洞补齐策略、EDR-003-KILL/EDR-314B 规范化或扩白名单、T1090.003 补规则或移除引用）；R26=E30-14 控制台小项。验收：readme 快照同步、CTest + `node --test` 全绿。
- **现场验证类（维持统一计划归属，需用户环境配合）**：R7（Sysmon9 生产交付来宾复验）、R13（驱动/安装/权限矩阵）。依赖 R6 本地通过与 R10 打包同源。

依赖关系：R21 不依赖任何在途批次（除 scripts/CMake 与在途文件重叠处需在阶段 A 后动手）；R22 依赖阶段 A（driver/* 正被 R6 修改）；R23-R26 依赖阶段 A 的门禁基线。

## 3. 文档间矛盾点（引用旧结论前必读）

1. **AC28-01 状态反转（最重要）**：10-29 审查载"仍开放、13 条 hash mismatch、项目验收被阻塞"；10-30 审查与 AC28 专项文档载"告警范围已关闭、13/13 verified"。**以 10-30 为准**；单独阅读 10-29 会得到相反结论。
2. **R1 范围漂移**：10-29 计划 R1 含 `user/alerter.cpp`；10-30 计划 R1 改为"告警实现复用、fixture/probe 不重建"，只做 incident 侧与旧 response 兼容。同一任务号两份计划内容不同，引用时注明版本。
3. **计数演进**：工作项 18→22、任务 17→20；E29-01 标"部分完成"又计入"21 项待处理"，口径并存（以 10-30 详情行为准）。
4. **CTest 99→100**：新增 `edr_alert_chain_cross_language_tests` 所致，非矛盾。
5. **CLAUDE.md 内部矛盾**：:11 保留 `D:\BT2` 命令 vs :93 纠正（归 E30-07 收口）。
6. **行号漂移**：E29-02 `:2747→:2745`、E29-05 `→:1128`；本文已修正本轮新发现的 4 处：E30-09 `ioctl.c:49`→`common/edr_ioctl.h:50`、E30-10 `response_server.cpp:2052`→`:2059`、E30-14 `server.js:2415`→`:2425`、E30-08 `reg_notify.c:199-228`→`:204/:229`。

## 4. 明确能力边界（非缺陷，防止误报重建）

- `IOCTL_EDR_KILL_PROCESS` 用户态未接线是**有意设计**：`user/response_actions.cpp:473-490` 注释明示请求无法绑定进程实例，identity-bound 执行链不调用 `DriverKill`；驱动侧 ABI 完整保留（driver/kill_process.c、ioctl.c、edr_ioctl.h:62-66）。
- 文件信誉仅 cache-only：`user/config.cpp:682` 显式拒绝 `cache_only_trust=false`（"online trust is unsupported"）。
- `auto_response.enable_kill` 接受不消费：`user/config.cpp:5102-5106` 注释明示，真实门控在 `response_channel.enable_process_termination`。
- iMonitor/Hooks stub 是 SDK 缺失时的文档化降级路径（`collector_hooks_stub.cpp` 返回 nullptr、`collector_imonitor_stub.cpp` Start=false；默认 `enable_imonitor:false`）。
- 驱动 WFP/Minifilter 编译期门控（`driver/driver_entry.c:20-34` 默认 `EDR_ENABLE_WFP 0`）：`driver_enable_net/block` 配置键的实际生效取决于安装的 .sys 变体（none/minifilter/wfp/all），无运行时探测——部署文档应随变体声明。
- IPv6 connect 仅遥测不阻断（`driver/wfp_skeleton.c:8-9`）；内核不采集进程命令行（`driver/proc_notify.c:5-7`，用户态 enrichment 补齐）。

## 5. 已核查无问题项（防重复排查）

除 §1.1 汇总外，以下具体检查已通过，后续审查不必重做：

1. CMake 测试注册与 README 快照一致（CTest 100 项，`add_test` 字面名可静态扫描）。
2. `tests/fixtures/*.jsonl` 被 `audit_chain_native.integration.test.js` 消费且 `.gitattributes -text` 保护字节不变；`.gitignore` 已加豁免。
3. 驱动 KILL allowlist 实际拒绝 9 个关键镜像（`driver/response_policy.h:11-14`）——仅 kill_process.c:11-19 头注释仍写 5 个（归入 E30-07 文档修正一并处理）。
4. `edr.exe`/`edr_native_tests.exe` 自保护与 DACL（response_server.cpp:2170-2175、:55-80）。
5. README 鉴权环境变量清单与 server.js 一致；`/api/response/audit` exactKeys 收口（server.js:2716）。
6. 静态页面（incidents/retro_hunt/triage_panel）query 参数、body 结构、状态词表与 server.js 当前实现一致（仅注释行号过期，见 E30-14）。
7. `console/package.json`（express ^4.21.0、ws ^8.21.1）与 require 一致；mcp engines node>=20。
8. scripts/ 中 .pyc 未入库；`tests/` 下运行期 jsonl 产物已被 .gitignore:125 豁免。

## 6. 已排除的误报

- "console/mcp/package.json 无 dependencies"：并发修改前的过期快照；`@modelcontextprotocol/sdk@1.32.2` 已由在途改动引入（Read 证实）。
- "README 58 条路由与 server.js 不符"：复验逐条一致。
- "SF-001..012 规则编号不合法"：门禁脚本正则缺陷（E30-06 第二项）造成的误报，规则本身合法。

---

_本文由主对话于 2026-10-30 产出（3 个只读调查代理 + 主代理交叉核验）。后续会话应以本文 §2 路线图 + 统一整改计划为唯一实施依据；引用本文行号前注意 §1.2 在途文件清单。_
