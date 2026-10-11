# EDR 增量审查与功能清单

审查日期：2026-10-03（Asia/Shanghai）。状态：用户授权的当前环境可完成工作已于 2026-10-04 收口，最终结果见 [交付记录](EDR_DELIVERY_2026-10-04.md)。下表保留审查时的缺陷依据，不能把这些历史描述当作当前源码状态。

## 实施检查点（更新于 2026-10-04）

| 编号 | 当前状态与证据 |
| --- | --- |
| F01 | 共享 4 字节协议与保护进程名称回归通过；驱动已实际编译链接，对象回调和目标句柄已修正。驱动加载/VM 验证仍未执行。 |
| F02 | 已应用并查询验证 incident DACL；Windows 自动继承标记差异已修正，恢复专组通过。 |
| F03 | audit readiness、写失败阻断、自动响应 action/audit 分离已实现，原生故障注入与控制台集成测试通过。 |
| F04/F05 | 树计划携带创建时间、线程动作绑定已验证进程句柄、文件删除绑定文件句柄已实现；身份专组通过。无法证明身份的 PID-only 驱动降级与重启按路径删除已关闭。 |
| F06 | 已实现完整历史流式验链、单记录 8 MiB 上限及最近 50000 request ID 窗口；大于 8 MiB 的账本恢复与损坏反例通过。UTF-8 与安全整数序号边界复核后已修，专项回归通过。 |
| F07/F08 | 稳定在途队列、随机运行 incident ID 已实现，Reporter 与关联专组通过；Reporter 生命周期由 Agent 串行控制。 |
| F09/F29 | 端点范围与 PID/精确创建时间规范化已实现，专项回归通过；毫秒精度 Sysmon 不猜测完整创建时间，保留 provider-scoped opaque 身份。 |
| F10/F11/F12 | 查询截断显式报告、容量前排序、newest-first 分页及四路异步流式查询已实现；最终 Node 全量 142/142 通过。异步路径完整验证稳定文件快照并限制文件/记录/扫描/状态资源。 |
| F13/F27 | 告警追加使用保留文件句柄、保护 DACL 和 OS flush，失败锁存且不推进链/交付 sink；耐久性专组通过。 |
| F14/F15 | 17 个 collector 的实时快照已接入；关闭/unsupported/unavailable/null 和 Reporter 失败状态明确。续验修复健康 JSON 非法 UTF-8，组件/计数/字符串边界、替换字符、NUL 往返和故障隔离专组与聚合通过。 |
| F16 | opt-in bookmark、八类 factory、连续 token 前缀、strict gap/reset、protected 目录及 PowerShell 分片/tombstone 确认已实现；实际 Reporter/EventBus/规则/bookmark 组合测试覆盖接收、拒绝、异常与启动失败。真实清空/轮转另需环境验收。 |
| F17 | owner-before-DACL、UTF-8/NUL、独占目录、容量/重启/ACK、URL 绑定/凭据轮换/旧格式保留反例通过；ACK 删除失败保留项并报告 worker_failed，最终聚合通过。 |
| F19 | V2 metadata、机器范围 DPAPI、对象/目录句柄绑定及手动 restore 已实现；fake、当前用户真实临时文件重启/恢复/DACL/冲突及独立复核通过。严格 SYSTEM/Administrators 正例因非提升 token 明确跳过 77。 |
| F20 | 用户于 2026-10-04 明确暂不提供服务/信任根，保留外部集成待办；没有外部锚点完成声明。 |
| F25/F26 | 生产角色密钥与 HTTPS/数字 loopback 代理门控已实现，真实 CA 校验握手及最终 Node 142/142 通过；生产代理部署另需验收。 |
| F28 | incident 同一对象写入/OS flush、失败锁存及容量健康已实现，专项回归通过；max_records 为每实例 cap，没有自动轮转。 |
| F18 | 生产规则 lint CLI 与 CTest 已接线，专组/生产规则 2/2 通过；缺参数返回 2、缺文件返回 1。 |
| F21–F24 | 34 个 Markdown/TOML 角色镜像已落盘，全部显式 Luna；9/9 配置测试与集合校验通过。原生临时会话出现 unknown/只读工具策略拒绝；非模型配置探针确认项目层禁用，未宣称自动发现已完成。详见交付记录。 |
| 最终集成 | Release 产品/全部测试目标和显式驱动目标构建退出 0；续验 CTest 28 注册、27 通过、1 权限跳过、0 失败；产品自测独立新文件 13 行/13 个预期 ID。 |
| 收口 | Node 142/142、角色测试 9/9、双端 34/34 真解析、README 门禁和 diff/link 检查通过。F20、驱动加载/Verifier、严格权限/高流量/真实轮转和角色自动发现保留限制；见最终交付记录。 |

## 基线、范围与判定方法

项目：`C:\Users\111\edr`。Git HEAD：`da60dc7`。审查包含当前未提交改动，保留既有工作。重新执行 `node scripts/readme_sync_check.js` 得到：505 条规则、505 个唯一 ID、EDR-001 至 EDR-512、248 个 ATT&CK 技术标记、36 个 collector 文件、164 个 detector 文件、9 个 parser 文件、181 个测试套件文件和 47 条控制台路由。collector 文件数包含两个条件构建的 stub，不等同于同时运行的传感器数；ATT&CK 标记数不等同于动态检测覆盖率。

审查沿采集 → EventBus → 字段丰富/检测器 → RuleEngine → 告警/关联 → 响应 → 审计/控制台读取路径进行，并核对驱动终止协议、构建接线、项目子代理及旧审查。没有逐个动态执行 164 个检测器、全部规则、真实驱动或恶意样本，也没有验证当前生产部署的网络或文件 ACL。这是本次范围内全部已记录发现，不能保证找出所有潜在缺陷。

优先级：P0 为默认路径中已证实的重大立即影响，本轮没有足够证据的 P0；P1 为主要响应、证据或服务可用性问题；P2 为条件性正确性、持续运行、部署和交付缺口；P3 为可选成熟度扩展。证据分为“源码确认”“受控复现”“源码风险、待故障注入”和“能力/配置缺口”。默认关闭某项功能本身不算缺陷。

## 当前功能点清单

下表是初始审查快照，实施状态以上方检查点及后续验证记录为准。“依据”列的路径相对于项目根，行号为审查时的一基行号。

| ID | 优先级 / 证据 | 缺陷或缺失功能 | 触发、影响与判定依据 | 建议与验收场景 |
| --- | --- | --- | --- | --- |
| F01 | P1 / 源码确认 | 内核辅助终止 wire ABI 与构建接线不一致 | `user/response_actions.cpp:426` 发 4 字节 uint32 PID；`driver/ioctl.c:165` 要求 `sizeof(HANDLE)`，x64 为 8。`common/edr_ioctl.h:53` 声明 4 字节；`CMakeLists.txt:850` 的 EDR_DRIVER_SOURCES 未列入 ioctl 已引用的 kill_process.c。请求及构建链均有缺口。 | 固定宽度共享请求类型与 decoder，生产方与驱动共用长度契约；补驱动源接线。协议测试检查 4 字节接受、错误长度拒绝；真实驱动构建/加载另列验证，当前协议测试不能代替。 |
| F02 | P1 / 源码确认 | incident 限制性 DACL 未实际应用 | `user/incident_store.cpp:149` 构造 `sd`，但未赋 `sa.lpSecurityDescriptor`；`:162` 传入空 descriptor，文件继承目录 ACL。`:185` 忽略创建保护结果。敏感账号、路径和阶段记录可能超出预期读者范围。 | 显式设置并验证新文件和既存文件 DACL；保护失败应可见，禁止静默宣称已限制。以临时目录验证实际安全描述符和失败路径。 |
| F03 | P1 / 源码确认 | 自动响应未传播审计 outcome 未知状态 | `user/response_actions.cpp:716` 在 outcome 失败时设置 `auditWritten=false`；`user/auto_responder.cpp:230` 仍只输出 `result.status`，可能输出 terminated。`user/response_server.cpp:906` 将悬而未决 attempt 后的新动作全部拒绝，而 readiness 分支没有反映该阻断。 | 分离 action 状态与 audit 状态；显式未知/阻断状态及只读核对。测试动作已执行、outcome 失败、重启保留 pending，禁止自动重试动作。 |
| F04 | P1 / 源码风险、待故障注入 | 树处置未绑定枚举时的子进程实例 | `user/response_actions.h:123` 枚举接口只返回 PID；`user/response_actions.cpp:1012` 后续才 Open 子 PID，`:1044` 获得的是当前实例创建时间。枚举后 PID 重用时，无法证明目标仍是原子进程。 | 枚举和计划携带 PID/创建时间/父实例或保留句柄，暂停和终止验证同一实例；fake 平台在枚举后替换 PID，断言不处置新实例。 |
| F05 | P1 / 源码风险、待故障注入 | 文件删除及重启删除按路径绑定 | `user/response_actions.cpp:1293` 最后一次身份检查与 `:1338` 的属性检查、DeleteFile/MoveFileEx 分离；最终路径可在窗口内被替换。旧 R03 仍在。 | 尽可能对已验证句柄删除；重启删除需要独立身份与拒绝策略。注入最终检查后的替换，验证原对象绑定和拒绝替换对象。 |
| F06 | P1 / 源码确认 | 响应账本超过 8 MiB 后不能重启恢复 | `user/response_server.cpp:24` 和 `:757` 超限拒绝 Open。长期运行积累后响应服务无法重新启动；没有分段、轮转或检查点契约。旧 A04 仍在。 | 设计流式全历史验链及有界重放状态，后续安全分段/检查点；不能删除旧日志或跳过前段校验。测试 8 MiB 边界、大文件、坏行、断尾、pending 和旧格式兼容。 |
| F07 | P2 / 源码确认 | Reporter 慢请求期间队列溢出会删错记录 | `user/reporter.cpp:134` 复制队首后解锁 POST；`:43` 溢出会移除队首；`:139` POST 成功再次无条件弹队首，可能删掉另一条未发送记录。 | 稳定队列项身份和独立 in-flight 槽；用阻塞 transport 精确控制 A 在途、溢出、A 成功，断言 B 不被误删，丢失计数对应实际被放弃项。 |
| F08 | P2 / 源码确认 | incident ID 在重启后复用 | `user/correlation_engine.cpp:333` 用 `inc-<sequence>`；`user/correlation_engine.h:158` 从 0 开始；`user/main.cpp:2404` 重建 engine 并追加同一 store。控制台按 ID latest 覆盖旧事件。 | 加运行实例标识或 UUID，兼容读取旧 ID；两个 engine 依次写同一 store，验证 ID 唯一和旧 incident 保留。 |
| F09 | P2 / 源码风险、待反例测试 | incident 弱实体关联及主机归因不准确 | `user/correlation_engine.cpp:123` 同时使用裸 PID、image basename 与 processIdentity，任一 pivot 可合并；`:92` HostOf 返回 source，可能把 driver/sysmon 当作主机。同名程序和 PID 重用可误归并。 | 强进程身份优先；弱 pivot 要求额外关联证据；区分 endpoint identity 与 source。覆盖同名不同路径、PID 重用、同端点跨来源和跨端点反例。 |
| F10 | P2 / 受控复现 | 第 200000 条以后的 incident 状态被静默遗漏 | `console/incidents.js:171` 从头扫描后停止。第 200001 行关闭记录未回放，结果仍 open；返回没有窗口截断标识。旧 A07 仍在。 | 全量有界状态索引或可信窗口契约；完整性状态与查询完整性状态分别输出。测试边界后的关闭/更新不能以完整最新结果呈现。 |
| F11 | P2 / 受控复现及源码确认 | incident 候选截断与分页方向遗漏最新结果 | `console/incidents.js:191` 先按 Map 插入顺序截取，`:194` 才排序；1001 个 ID、limit=1 的 helper 复现返回 case-0，期望 case-1000。续审确认 `console/server.js:2041-2043` 又从降序数组的旧端分页；该 HTTP 分支尚未运行反例。 | 所有可信候选先确定性 newest-first，再限额；HTTP 使用 offset 起始的同向分页。分别测试 helper limit、HTTP offset=0/1 和相同时间的稳定 ID tie-break。 |
| F12 | P2 / 源码确认 | 大 JSONL 同步读取/验链占用控制台事件循环 | `console/audit_chain.js:68`、`console/incidents.js:51` 整文件 readFileSync；限制在读取之后。缓存只缓解相同快照重复读取。旧 A06 仍在。 | 异步流式验链、单行/文件资源上限和可信快照；不能把未验全历史尾部伪装成 verified。测试大文件、超长行、I/O 失败、写入中的文件和响应延迟。 |
| F13 | P2 / 源码确认，故障未注入 | 告警追加失败仍推进哈希链状态 | `user/alerter.cpp:355` 写/flush 后不检查 good，`:359` 推进 seq/prev，并交付 sink；文件未持久化与已持久化记录无法区分。 | 追加/flush 状态、错误计数和降级语义；短写/磁盘满故障测试保证游标不错误推进，sink 不宣称已持久化。与响应账本问题分开处理。 |
| F14 | P2 / 能力缺口 | 上游 collector 队列丢失缺少运行时统一指标 | 如 `user/collector_sysmon.cpp:109` 只在 Stop 汇总 queue_dropped/parse_errors；`:180` 运行时会丢弃。`user/health_heartbeat.cpp:77` 只取 EventBus 和 Reporter 指标。 | 统一只读 collector health 契约和逐来源采样，关联受影响规则/时间窗；故障注入队列溢出，验证运行期间可见。 |
| F15 | P2 / 配置与观测缺口 | 健康关闭时缺少明确未采样状态，启动数量不表示活性 | `config/edr.config.json:1121` health 默认关闭；`user/main.cpp:3471` 只有启用时启动，summary 仅 started 数量。现有计数 API 已实现，不能重报“完全没有计数”。 | 部署状态显式 sampled/disabled/unavailable，最后成功采集时间与活动状态；默认开关选择保持现有性能约束。 |
| F16 | P2 / 能力缺口 | Windows Event Log 无持久 bookmark/重启补采 | `collector_sysmon.cpp:70` 及 security_log、powershell、wmi 等使用 EvtSubscribeToFutureEvents；未找到 EvtCreateBookmark/EvtUpdateBookmark。服务离线期间记录不补采。 | 持久化频道 bookmark、重放幂等、日志被清空/轮转时显式 gap；测试停机再启动、重复记录和 bookmark 损坏。 |
| F17 | P2 / 能力缺口 | Reporter 没有耐久离线补报 | `user/reporter.h:4`、`reporter.cpp:40` 仅有内存有界队列，Stop/进程退出不保存 backlog。网络中断超缓存或重启会丢失补报机会。 | 有界磁盘 spool、ACK 后推进、重启恢复和接收端去重；与 F07 的并发正确性分别验收。 |
| F18 | P2 / 源码确认 | rule_lint 与其测试未接入正式构建/启动门禁 | `user/rule_lint.cpp` 和 `tests/rule_lint_tests.cpp:65` 存在，但 CMake、main、native_tests 未调用 LintRulesFile/RunRuleLintTests。旧 D06 仍在。 | 独立只读 lint 目标与 CTest/交付门禁，再评估启动校验；对 EDR-003-KILL、EDR-314B、SF-* 明确兼容规则，避免将历史合法 ID 全部误阻。 |
| F19 | P2 / 能力缺口 | 隔离成功后缺少持久化安全恢复动作 | `user/quarantine_actions.h:97` 只有 Execute，`response_server.h:26` 没有 restore。`quarantine_actions.cpp:614` sidecar 不保存原 DACL；原 ACL 只供当次失败回滚。 | 受审计 restore，持久权限/对象身份、hash、路径冲突和篡改门控；测试隔离→重启→恢复 round-trip，保持显式授权。 |
| F20 | P2 / 架构缺口 | 哈希链缺少外部可信锚点 | 原生与 Node 链使用无密钥 SHA-256；有文件写权者可整体重算或截短。旧 A05 仍在；现有“内部一致性”能力不因此判为坏实现。 | 远端签名检查点/可信保留与分段交接，明确密钥和信任根；重算/截短历史反例验证。 |
| F21 | P2 / 源码确认 | Cursor/Codex 子代理集合和职责镜像不同 | `.cursor/agents` 27 份、`.codex/agents` 24 份；缺 rule-reload-integrity、reporter-health-observability、native-audit-replay 三个 TOML。续审以 tomllib 解析全部 24 份；audit-run-analyst、playbook-safety-reviewer、rule-regression-reviewer 的 TOML instructions 各缺 MD 末尾新增要求。 | 按 name、description 和规范化角色正文对齐两个适配器，自动检查职责、交接和模型配置；目录存在不代表当前会话已加载。 |
| F22 | P2 / 源码确认 | 持久子代理配置未保证 Luna/high 或 xhigh | 24 个 TOML 均无 model/effort；`.codex/config.toml:5` 为 Astra/high。本轮实际派发的三个审查代理已显式使用 Luna。 | 新增及本轮会使用的 TOML 显式设置 gpt-6-luna 和 high/xhigh；派发时验证所选角色与模型，不能仅在提示词里写模型名。 |
| F23 | P2 / 源码确认 | Codex 代理配置不随仓库分发 | `.gitignore:85` 忽略整个 .codex，Cursor Markdown 已例外放行。 | 仅放行可共享 agents TOML 和必要无敏感配置；保留备份/运行状态忽略，验证 git check-ignore 和配置解析。 |
| F24 | P2 / 受控检查，文档部分已修 | 子代理计数和适配器一致性未纳入事实门禁 | 审查开始时 README 写 24、实际 Markdown 27，readme_sync_check 仍 PASS。本轮已把 `README.md:42`、`:48` 更正为 27 并明确 TOML 为 24；脚本依然没有 agent 数量/集合核对。旧审查中的规则/检测器基线也需按日期区分。 | 已完成文档计数修正；实现阶段补 adapter/count 门禁，避免 PASS 被解释为模型与角色集成已验证。 |
| F25 | P2 / 条件性部署缺口 | 非 loopback 直接 HTTP 暴露没有强制 TLS 边界 | `console/server.js:3081` HTTP server，`:3112` 非 loopback 只要求 read/ingest key。若直接对外部署，密钥和遥测可能明文传输；当前网络部署未核实。 | 明确并验证 loopback+TLS 反向代理或 HTTPS 监听契约；新增部署边界测试。默认 loopback 的存在使其属于条件性部署项。 |
| F26 | P2 / 条件性配置缺口 | loopback 无 read/ingest key 时信任所有本机客户端 | `console/server.js:919` 非 admin 密钥缺失直接放行；本机进程可读/摄取。该行为是开发配置契约，不自动等同远程鉴权绕过。 | 明确生产模式与开发模式，生产要求密钥和来源身份；测试本机无 key、错误 key、正确 key。 |
| F27 | P2 / 加固项，实际 ACL 未验证 | Alerter 没有显式收紧落盘权限 | `user/alerter.cpp:325` 仅 ofstream，敏感字段依赖目录继承 ACL。与 F02 的 descriptor 漏接不同。 | 统一日志目录/文件权限策略，验证受支持部署目录实际 ACL；避免声称当前文件已泄露。 |
| F28 | P2 / 能力缺口 | incident 记录上限后停止持久化，没有轮转或健康状态 | `user/incident_store.cpp:212` 达 maxRecords 后 stderr 提示一次并丢弃后续持久化；默认 config correlation.max_records=100000。 | 审计兼容轮转或明确 truncation/写失败健康字段；测试上限、重启和查询完整性，检测线程继续工作。 |
| F29 | P2 / 源码确认，双源部署未运行 | Sysmon/ETW 进程身份格式不同，跨源启动去重有限 | `user/sysmon_parser.cpp:56` 使用 ProcessGuid；`user/collector_proc_etw.cpp:318` 使用 sequence@ 或 PID@createTime；`user/event_bus.cpp:12` 直接把原 identity 纳入去重键。同一进程由两个来源报告时不能按该键去重。默认 Sysmon 未启用，非默认触发。 | 规范化映射并保留原来源身份；测试同一 PID/创建时间跨源只处理一次、不同创建时间的 PID 复用仍保留；不简单删除 identity。 |

## 已修复历史项目，不再作为新增缺陷

- D01/D02/D03：Run 键边界/大小写、Temp 目录规则动作降级、rundll32 事件类型约束已存在。
- D04/D05：内容指纹热重载、重复 ID 拒绝、失败保留旧规则已存在。
- R01/R02/R04：快照位于耐久 attempt 后；缺 hash 自动删除拒绝；系统根采用运行时 Windows/KnownFolder 查询。
- A01/A02/A03：文件断尾判定、原生三类历史验链和 incident broken/unreadable 503 已存在。
- T02：Reporter/EventBus 可查询计数及健康注入已存在；剩余缺口是上游 collector 活性/丢失、关闭采样说明及交付耐久性。
- G01：Cursor Markdown 已解除忽略；Codex TOML 仍忽略，见 F23。
- 本轮文档修正：README 的 Cursor 子代理数由 24 更正为 27，并增加最新审查与设计入口。F24 剩余工作是自动化事实门禁覆盖，不再把 README 当前计数列为错误。

## 初始审查时的验证与限制（历史基线）

1. 控制台现有基线：`npm test`（console 工作目录，Node v24.18.0），107/107 通过，0 失败，退出码 0。没有启动生产控制台或真实响应。
2. 原有事实检查：`node scripts/readme_sync_check.js` PASS；505/36/164/9/181/47 数字来自实际扫描。此门禁尚不验证子代理计数或模型，所以不能证明 F21–F24 已解决。
3. 主代理一段临时 Node 复现：1001 条独立 legacy incident，limit=1 返回 case-0；200001 条记录中最后一条 close 未回放，状态仍 open，未返回 truncated。使用临时目录，复现后仅删除本次创建的文件和空目录。
4. F01/F02/F03/F06/F07/F08/F13 等均以当前生产源码路径确认；F04/F05 尚未注入进程重用/文件竞态；文件实际 ACL、真实驱动加载、网络暴露与容量压力未做环境验证。
5. 本轮没有重新构建原生产品或执行完整原生测试；旧文档中的原生通过记录不计为本轮验证。没有关闭安全软件或执行恶意样本。

## 本轮实际审查 subagent

| 会话子任务 | 模型 / effort | 输入与职责 | 输出和交接 |
| --- | --- | --- | --- |
| detection_telemetry_audit | gpt-6-luna / xhigh | 当前源码、AGENTS、旧审查；检测/采集/规则/丢失观测只读审查 | 缺口、行号、测试建议 → 主代理合并；与响应/控制台审查边界分开 |
| response_audit_review | gpt-6-luna / xhigh | 响应/隔离/审计/关联源码及测试 | 动作与审计状态、目标身份、ABI、ACL、旧项复核 → 主代理 |
| console_agents_audit | gpt-6-luna / high | Node 控制台、权限、查询、代理适配器及现有单测 | 107 项基线结果、查询与配置缺口、职责边界 → 主代理 |

它们是初始审查实际运行的协作子代理。可复用的项目级新增角色、模型配置和端到端验收契约见 [协作设计](superpowers/specs/2026-10-03-edr-continuous-operations-design.md)。七个新定义现已写入 `.cursor/agents`/`.codex/agents`，镜像集合和模型配置已静态验证；会话自动发现尚未验证。用户后续授权实施后，实际工作代理也都通过工具显式指定 gpt-6-luna。
