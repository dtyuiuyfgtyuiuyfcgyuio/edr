# EDR 当前项目全面审查（2026-12-19）

审查于 2026-12-19 启动并完成调查，2026-12-20 经用户确认后落盘。原生/驱动（`user/`、`driver/`、`common/`）与控制台/规则/配置/测试两路分别由子代理取证；文档、打包、仓库治理一路因并发上限未能派出子代理，由主代理内联完成。主代理对全部 P0、P1 和大部分 P2 逐条读码交叉核验。本轮只做审查与规划，没有修改产品代码，没有执行真实处置、驱动加载、安装或发布；实际运行的测试只有控制台与 MCP 套件。

统一开发计划见 [2026-12-19 计划](superpowers/plans/2026-12-19-edr-review-development-plan.md)。本计划取代 [2026-11-21 计划](superpowers/plans/2026-11-21-edr-review-development-plan.md)作为当前任务入口；11-21 计划的任务全部未启动，其有效内容已并入本计划。

## 审查基线和可信范围

- 工作区 `C:\Users\111\edr`，分支 `codex`，HEAD `43675f1`（2026-11-29 提交，包含 11 月的全部工作），工作树干净，与 `github/codex` 同步。
- 源码最后一次改动在 2026-11-15。11-21 审查针对的就是这棵树，其 R01–R11 的行号至今有效。
- 门禁：`node scripts/readme_sync_check.js` 与 `py -3.12 scripts/agent_config_check.py` 退出码均为 0。按 CI 原命令重跑控制台与 MCP 套件：482 项，468 通过、0 失败、14 跳过。CTest 未重跑；11-15 的历史日志为 116 项 0 失败、2 项权限跳过。
- 当前扫描：539 条规则（`EDR-001`~`EDR-546`，另有 `SF-*`）、170 个检测器、36 个采集器、10 个解析器、59 条控制台路由、303 个顶层配置键。计数不代表全部默认启用或现场有效。
- 这是模块级全面审查与风险取样，不是逐行的形式证明；没有行/分支覆盖率数据。

下文行号均指 `43675f1` 中的位置。

## 当前已有能力，避免重复开发

采集器、单消费者事件总线、检测器、规则引擎、告警、incident 生命周期和查询链路均已存在。三类原生账本已有分段、热保留、原件归档、配额与检查点；Reporter 已有持久 spool 与原子发布；真实响应默认 dry-run，身份校验、持久 attempt、证据快照与 outcome 顺序已实现；主机隔离已有 WFP 持久事务与启动读回；安装维护已有持久事务与 WDM 维护重启入口。

历史台账里的下列问题已在 11 月的工作中解决，本轮逐项核销，不再列入计划：

| 历史问题 | 当前状态与证据 |
| --- | --- |
| WFP 端口字节序、terminating callout 动作 | 已修：`driver/wfp_skeleton.c:184-201`、`driver/wfp_classify_policy.h`，有契约测试 |
| 主机隔离析构删规则、解除恒返回成功、无持久化 | 已修：`user/host_isolation.h:23-48` 无析构；`user/host_isolation.cpp:419-426` 逐项检查删除结果；策略存入 provider data 并在启动时读回 |
| 驱动损坏槽位与 pin 耗尽不计数 | 已修：`driver/event_queue.c:228-250`、`driver/policy.c:105-112`，经 STATS 进入健康指标 |
| 三类账本分段未接线 | 已修：`user/audit_ledger_segments.h:311-484` |
| preaction 证据目录裸建目录 | 已修：`user/preaction_snapshot.cpp:50-63`、`:104-157` |
| spool 最终文件先于提交可见 | 已修：`user/reporter_spool.cpp:724-810` |
| EventBus 只有条数上限 | 已修：`user/event_bus.cpp:340-388` |
| policy 与 ConfigMask 代际不同步 | 已修：`driver/policy_queue_sync.h:42-58` |
| 先隔离后终止未接线 | 已修：`user/auto_responder.cpp:219-230` |
| dispatch 晚于总线启动 | 已修：`user/main.cpp:3881-3890` |
| canary 无专属测试 | 已修：`tests/canary_manager_tests.cpp` |
| playbook 拒绝遗留无 outcome 的 attempt | 已修：`console/server.js:3391-3430` |
| 证据列表同步全量扫描、枚举失败包装成空结果 | 已修：`console/evidence_query.js` |

主机隔离跨重启与崩溃后保持仍待 VM 验收，不属于已核销范围。

## 主代理确认的问题清单

优先级含义：P0 为可被利用的安全漏洞或内核内存破坏；P1 为核心功能缺陷；P2 为正确性、容量或运维可信度问题；P3 为卫生与文档。

### P0：安全漏洞

#### S01：内核注册表回调栈缓冲区溢出，普通用户可触发

`driver/reg_notify.c:222-226` 把键的完整路径 `memcpy` 进 2012 字节的栈缓冲 `payload`（`EDR_SLOT_SIZE` 2048 减去 36 字节头）。此前只检查了长度非零且为偶数（`:194-199`），没有上界。路径超过约 1004 个 WCHAR 即越界写；随后 `:243` 的 `available` 无符号下溢，`:247-249` 会再次越界写。

- 触发条件：驱动已加载，且 `EDR_ENABLE_REGISTRY` 开启。该位在默认策略中就是开的（`driver/policy.c:44`），所有驱动变体都在 `driver/driver_entry.c:371` 注册了这个回调。标准用户在 HKCU 下建一个以 `\CurrentVersion\Run` 等自启动后缀结尾的深层键并写值即可命中兴趣过滤（`driver/reg_notify.c:77`、`:98`）。
- 后果：至少为内核栈破坏导致蓝屏。溢出内容是攻击者可控的键名，驱动又以 `/GS- /sdl-` 编译（`CMakeLists.txt:1884`），不能排除本地提权。
- 来源：`43675f1` 引入的回归。旧版键名取自定长栈块，天然有界；10-31 的零分配化改用 `CmCallbackGetKeyObjectIDEx` 取 CM 自有的全路径后，这个界丢失了。
- 其他回调已核对：`driver/image_notify.c:79` 使用 `CopyUnicodeBounded`，不受影响。

静态确认，未动态复现。对应计划 A1。

#### S02：控制台前端存储型 XSS，可借管理员点击触达响应接口

`console/public/index.html:1594`（端点表的 Isolate 按钮）与 `:2258`（告警详情的 View Evidence 按钮）把 `sourceId` 与证据路径拼进内联 `onclick` 的单引号 JS 字符串。`escapeHtml`（`:997`）只转义 `& < > "`，不转义单引号；代码随后把 `'` 换成 `&#39;`，但字符引用在属性值里会被 HTML 解析器还原，字符串照样被截断。`:788`、`:899` 是同一写法，入参为服务端校验过的标识，风险较低。

- 数据来源：`POST /ingest`（`console/server.js:1334-1336`）接受请求体里任意 `sourceId`，告警事件字段原样接受（`:326-338`）。服务端没有设置 CSP。
- 利用条件：持有 ingest 密钥的客户端（例如被攻陷的受监控端点），加上管理员点一次对应按钮。
- 后果：脚本在控制台页面内执行，可读取内存中的 `adminApiKey`（`console/public/index.html:579`）并调用 `/api/response/*`。

静态确认，未在浏览器实跑。对应计划 A4。

### P1：核心功能缺陷

| 编号 | 问题 | 位置 | 影响 |
| --- | --- | --- | --- |
| F01 | Minifilter 用 `Options & 0xF` 取创建方式，实际取到的是 `CreateOptions` 的低 4 位；拒绝时返回 `FLT_PREOP_DISALLOW_FSFILTER_IO`，不是 IRP 操作该用的 `FLT_PREOP_COMPLETE` | `driver/minifilter_skeleton.c:283`、`:302`、`:467` | 普通打开被当成创建，部分真实创建被跳过，文件阻断规则可被绕过。没有对应测试。11-01 台账已报，11-21 审查漏掉 |
| F02 | 主机隔离的出站 `ALE_AUTH_CONNECT` 层与入站层共用同一组条件，按 `FWPM_CONDITION_IP_LOCAL_PORT` 豁免允许端口 | `user/host_isolation.cpp:183`、`:188`；层定义 `:36-41` | 进程把 socket 绑到任一允许端口（如 3389、443）后可连任意地址，出站隔离被绕过。现有测试只覆盖参数解析。11-01 台账已报，11-21 审查漏掉 |
| F03 | 进程树递归不使用 `depth`/`maxDepth`，也没有 visited 集合（11-21 R01） | `user/process_tree_builder.cpp:111-130` | PID 复用成环即无界递归；`user/main.cpp:2244` 的响应前快照会走到这里 |
| F04 | 删除请求的哈希用独立可共享写/删除的句柄计算，之后才按路径取身份、再开删除句柄（11-21 R02） | `user/response_actions.cpp:240-251`、`:1491-1530` | 哈希通过后到首次身份绑定前，文件可被替换 |
| F05 | 终止升级的第二阶段丢弃 `Suspend` 的结果；终止与 job 都失败后直接返回，不恢复本次暂停（11-21 R03） | `user/response_actions.cpp:541`、`:577` | 目标进程状态被改变却不报告 |
| F06 | 审计写者没有跨进程独占；冷写在请求路径内同步全文验链（11-21 R10/R11，多实例条件） | `console/audit_chain.js:822-852`；`console/server.js:447-451` | 两个控制台实例共用数据目录时会写出分叉链 |

F06 的内部实现由子代理取证，主代理只核实了 `console/server.js` 的调用路径。

### P2：正确性、容量与运维可信度

| 类别 | 问题 | 位置 | 核实 |
| --- | --- | --- | --- |
| 检测正确性 | 部分线程成功即报告整进程已暂停/恢复（R04）；C2 beacon 与 ransom burst 按最后活动过期，旧计数持续累加（R05）；C2/Ransom/PortScan 按 PID+映像名合并不同进程实例（R06）；文件创建/删除去重会吞掉独立操作（R08） | `user/response_actions.cpp:724-785`；`user/c2_beacon_detector.cpp:90-152`；`user/ransom_burst_detector.cpp:110-155`；`user/event_bus.cpp:93-281` | 子代理 |
| 检测正确性 | EDR-545、EDR-546、EDR-451 可触发，但部分信号低于阈值永不告警，与规则注释不符；scheduled task 的两档 verdict 同值；`firewall_tamper.window_seconds`/`state_capacity` 存而不用 | `user/scheduled_task_detector.cpp:99-103`；`user/firewall_tamper_detector.cpp:45-55`；`rules/rules.json:11273-11287` | 主代理 |
| 配置 | 未知顶层键被静默接受（R09）；`usb_dedup_window_ms` 解析后被丢弃，README 仍称其生效 | `user/config.cpp:5254-5266`；`user/collector_usb.cpp:226-230` | 主代理 |
| 驱动 | 内核与共享策略引擎是两套逻辑：`EdrPolicyMatchFile` 的前缀匹配不要求落在路径分量边界；`EdrPolicyValidate` 排除回环 127.0.0.0/8，而共享引擎不排除，用户态放行的规则会被内核整表拒绝 | `driver/policy.c:237-275`；`driver/policy_validate.h:139-143`；`common/edr_policy_engine.h:36-48`、`:229-266` | 主代理 |
| 驱动 | 驱动编译行没有任何 `/O` 选项，并以 `/GS- /sdl-` 关闭栈保护与 SDL 检查；`DEPENDS` 漏了 `protected_access.h` 与 `edr_policy_engine.h` | `CMakeLists.txt:1884-1903` | 主代理 |
| 驱动 | PID-only kill 接口只按映像名拒绝系统关键进程，不检查已登记的受保护代理进程 | `driver/kill_process.c:63-70` | 主代理 |
| 响应 | 树终止的父映像白名单按子串匹配 | `user/response_actions.cpp:59-69`，用于 `:1231` | 主代理 |
| 控制台 | WebSocket 重连逻辑关闭旧连接前不摘 `onclose`，每 5 秒拆掉健康连接；被淘汰的告警在列表可见但 triage 返回 404；情报查询 `fetch` 无超时无格式校验；鉴权失败无节流；WebSocket 无 `maxPayload` 与连接配额（O01） | `console/public/index.html:2326-2365`；`console/server.js:1289`、`:1678`、`:844`、`:1294-1311`、`:4150` | 主代理 |
| 可观测性 | 告警因配额被拒不计数；健康接口不含采集来源的运行状态（G02） | `user/alerter.cpp:727-735`；`user/health_heartbeat.cpp` | 主代理 |
| 容量 | 审计读侧可服务范围（256MiB/20 万条）小于原件保留配额（G01）；C2/Ransom 内部观察集合无预算（R07）；关联引擎实体表无直接上限 | `console/audit_chain.js:346-403`；`user/c2_beacon_detector.h:44-64`；`user/correlation_engine.cpp:660` | 子代理；实体表主代理部分核实 |
| 进程树 | 只是开始事件缓存，没有既有进程枚举与完整退出生命周期（G03） | `user/process_tree_builder.cpp:39-79` | 子代理 |
| 测试与入口 | 6 条路由没有任何界面或 MCP 入口；`technique_config_map.js` 与 `response_statuses.js` 无专属测试 | `console/server.js:1586`、`:1656`、`:1960`、`:2338`、`:3075`、`:3987` | 子代理 |
| Tray | “受保护”状态只凭进程名判断 | `console/tray/Form1.cs:823-844` | 子代理 |

无界面入口的 6 条路由：`GET /api/events/history`、`GET /api/alerts/:caseId/similar`、`GET /api/hunt/retro/:huntId/export`、`POST /api/response/restore_quarantine`、`POST /api/playbooks`、`GET /api/rules/coverage/navigator`。

### P3：卫生与文档

- 根目录仍跟踪 `_g3_run.js`、`_rf_run.js`（`CLAUDE.md` 引用）、`_runtests.bat`、`_team_*`、`_covered_tech.json`、`_deferred_snippets.md`、`_wb_wirer_probe.js`、3 个由 `tests/behavior_baseline_detector_tests.cpp:38` 生成的 `edr-native-behavior-baseline-*.json`、`user/hive_copy_probe.txt`，以及 6 份历史计划文档和一批根级 VM 安装脚本。
- `tests/debug_alloc.cpp` 没有任何引用；另有 6 个测试文件未注册进任何门禁，多数是文档化的手工命令。
- 3 个 worktree 已失效；3 个本地分支已完全并入 `codex`。
- README 顶部的“当前实施计划”指向 11-14；R22 段落仍保留“生产接线尚未开始”的历史表述。
- `/api/health` 未鉴权返回告警与事件计数，是有意公开的存活探针（`console/server.js:3689` 注释）。
- 审计过滤词表缺 `playbook`/`not_found`；界面审计下拉缺三个动作；错误中间件不检查 `headersSent`；若干注释与文案过期。

### 分支与发布线

- `main`（GitHub 默认分支）是从 2026-10-21 净化快照起步的独立历史，共 5 个提交，与 `codex` 没有共同祖先。它的 10 月功能提交与 526 条规则均已被 `codex` 包含（规则逐条比对，仅 EDR-327/462/463 被 `codex` 后续演进）。
- 发布分支 `release/1.4.2026.1126`（本地 `codex-edr-release-reliability`，11-26/27 共 5 个提交）含 `codex` 缺少的增量：`.github/workflows/edr-ci.yml` 与 `windows-release.yml`、`scripts/collect_cpp_coverage.*`、`scripts/check_rule_lint_baseline.py` 与 `rule_lint_warning_baseline.json`、`packaging/windows/build_release_package.ps1` 与 `release_verification.md`、`docs/RELEASE_1.4.2026.1126.md`、`tests/quarantine_test_paths.h`，以及 `console/server.js` 中 ingest 账本的 Windows 回滚修复（6836cc3；`codex` 的 `appendJsonLineImpl` 仍以 `a+`/`a` 打开且无回滚）。
- `codex` 的 `.gitignore` 忽略 `/.github/`，GitHub 工作流需要先调整忽略规则才能入库。
- `deploy/vm_package` 严重过期：规则 129 条对主库 539 条，配置文件只有 16 行。

## 能力缺口与改进点

- 检测覆盖偏科：Defense Evasion 202 条（37%），Persistence 100、Privilege Escalation 91、Credential Access 70、Execution 65，而 Exfiltration 与 Initial Access 各 6 条、Impact 30 条、Discovery 29 条。常见端点技术 129 项中有 48 项没有任何规则标签，集中在 Exfiltration（T1020、T1048.001-.003、T1537、T1567.002、T1052.001）、Collection（T1560、T1074、T1039 等）与 Command and Control（T1090.002/.004/.006、T1102、T1008 等）。这是标签层面的核对，个别行为可能已被未打标签的规则覆盖。
- 严重度偏高：539 条中 high 324 条、critical 21 条、medium 164 条、low 30 条。
- 后端能力有接口没入口，见 P2 的 6 条路由。
- 11-21 审查的 G04（全生产图、慢盘、停止时间无同制品测量）、G05（现场与发布认证未完成）、G07（PID-only 内核 kill 缺实例字段）保持开放。

## 排除、降级与交叉验证

1. “EDR-545/546/451 不可达”的说法不成立：三条规则都能触发，够不到的是部分信号分支。已按此降级为 P2。
2. “`main` 的 10 月功能在 `codex` 中丢失”不成立：逐提交比对新增行，绝大多数命中率为 100%，少数偏低的是 `codex` 后续重构过的文件。
3. PID-only kill 不检查受保护进程：利用者需要管理员权限，README 已声明自保不保证抵抗管理员，故列为 P2 的纵深防御缺口，而不是权限提升漏洞。
4. `/api/health` 无鉴权是有意设计并已文档化，不计为缺陷；残留问题只是返回了告警与事件计数。
5. 11-21 审查“未确认新的无鉴权管理路由”的结论本轮未推翻。
6. 子代理曾把 XSS 定为 P0；主代理核实了利用条件（需 ingest 密钥与一次点击）后仍定为 P0，因为被攻陷的受监控端点正是 EDR 的典型对手。

## 实际验证结果

- `node scripts/readme_sync_check.js` 退出码 0；`py -3.12 scripts/agent_config_check.py` 退出码 0（Cursor 38 / Codex 38）。
- `node --test --test-reporter=tap console/*.test.js console/mcp/test/*.test.mjs`：482 项，468 通过，0 失败，14 跳过，约 17 秒；运行后工作树仍然干净。
- `build-reliability-acceptance-20261115/Testing/Temporary/LastTest.log`（2026-11-15）：116 项 0 失败，2 项权限相关跳过。本轮未重跑 CTest，以免覆盖这份历史证据。
- 两个 P0 与全部 P1 为主代理读码确认，没有动态复现。
- 本轮没有构建、没有加载驱动、没有运行安装器、没有执行 VM 或真实响应场景。

## 规划决定与预计成果

统一计划共 4 个前置任务、10 个安全修复任务、7 个正确性任务、3 个运维任务、4 个分支治理任务和 1 个现场认证任务。核心路径估计约 34–62 人日，是工程量估计而非日历承诺。用户已于 2026-12-20 确认：以 `codex` 为主干并回灌发布线增量；执行方式沿用“主代理加角色提示词”；Tray 不纳入正式交付，只修“受保护”误报。

预计产出：两个安全漏洞与六个核心缺陷各自的回归证据与修复；策略引擎、配置、检测器与控制台的可信状态；统一后的分支与发布线；同一源码与制品的本地门禁、性能数据与现场认证。
