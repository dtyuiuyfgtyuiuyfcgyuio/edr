# 原生运行证据与检测可靠性扩展

本阶段基于当前 dirty 工作区扩展已有流程。原有 Defender ASR、Sysmon 25、IOC 生命周期、FIM 哈希匹配、采集快照可靠性、传输 spool 和控制台查询准入能力已核实存在，没有重复实现。没有提交、发布、安装服务或加载驱动；原有修改保留。所有新派发与复用的工作、审查子代理均使用 GPT-6 Luna，分别按任务风险选择分析深度；共享字段、CMake、正式规则、产品 selftest 和文档由主代理统一整合。

## 选择依据

| 优先项 | 当前证据与价值 | 成本与兼容性 |
| --- | --- | --- |
| DoH 输入、身份和窗口 | 原实现把开始/完成都计数，以 PID+basename 聚合，并以最后活动时间代替真正滑窗，可能造成错误升级 | 沿用 detector、配置、评分字段和正式规则，增加有界窗口与可靠身份 |
| Task Scheduler 实际运行 | 旧采集与解析仅支持 106/140/141 配置变化，没有运行、动作及失败记录 | 沿用订阅、bookmark、事件类型和 Reporter，不增加采集器或配置段 |
| Defender CFA | 1123/1124/1127/1128 在解析和订阅中均遗漏，丢失系统已生成的防护证据 | 沿用 Defender parser/collector 和 RuleEngine，新增四条观察规则 |
| incident 页面竞态 | 较早筛选响应可以覆盖较新结果，同案详情与图也可被旧响应覆盖 | 使用请求代次，无新运行依赖或 API |
| lint 分数误报 | 路径、PID、名称等 regex 被当作分数门槛检查；同字段负向谓词和其他约束未组合 | 沿用静态 validator，限制分数策略范围并保留全部正则校验 |
| DNS 总线交付 | 产品自测暴露内容/两秒窗口去重吞掉完成事件和连续同名查询，单体 detector 回归发现不了 | 保留缺少稳定查询 ID 的 DNS 观测，其他类型去重保持原行为，新增真实总线集成回归 |

实现复用项目公共组件、Windows Event Log API、C++ STL 有序容器、Node 内置 test/vm。Context7 核实了 Node 24 的 `node:test` 与 `node:vm` 用法；没有引入重复的 npm 或扫描框架。Security 4688 与 PowerShell 4103 仍是候选，但前者与已有进程源重叠且需要严格区分创建者/新进程身份，后者依赖模块日志策略和新增参数语义，本批没有把它们混入既有事件形状。

## 运行事件契约

Task Scheduler 订阅与解析共用 `BuildTaskSchedulerSubscriptionQuery()`，支持九个 ID。原配置事件保持兼容。

| ID | operation_type | 原生字段 |
| --- | --- | --- |
| 100 / 102 | TASK_STARTED / TASK_COMPLETED | TaskName、UserContext、可用 InstanceId |
| 200 / 201 | TASK_ACTION_STARTED / TASK_ACTION_COMPLETED | TaskName、ActionName、可用 TaskInstanceId、EnginePID、ResultCode |
| 202 / 203 | TASK_ACTION_FAILED / TASK_ACTION_START_FAILED | TaskName、ActionName、可用 TaskInstanceId、EnginePID、ResultCode |

新字段为 `task_instance_id`、`task_action_name`、`task_result_code`、`task_engine_pid`、`task_event_user_sid`。运行事件必须具备 TaskName，动作事件还必须具备 ActionName；存在的实例 GUID 必须完整，可用数值字段必须是十进制 UInt32。EnginePID 的零值保留为原始元数据，不作为进程目标；缺失和非法数值分别处理。`task_user_context` 与 System/Security 的主体 SID 分开。PID、映像和进程创建时间保持未知，避免把任务引擎冒充为执行动作的子进程。

本机 provider 模板核对了 v0–v2 差异。201 可具有非零返回码；102/201 的完成操作不推断攻击成功。现有 TaskAbuse、PersistenceBurst、PersistenceChain 和进程树不会从这些 PID 为零的运行记录创造持久化或进程身份事实。测试对生产查询调用 Application 通道的原生 EvtQuery 验证 XPath，不以目标频道缺失作为通过条件。订阅机制依据 [Microsoft EvtSubscribe 文档](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe)。

## CFA 证据与规则

事件语义核对 [Microsoft CFA 监控文档](https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-monitor)及本机 Defender provider 模板。

| ID | 操作 | 规则 | 级别 / 动作 |
| --- | --- | --- | --- |
| 1123 | CFA_BLOCKED | EDR-525 | medium / alert |
| 1124 | CFA_AUDITED | EDR-526 | low / log |
| 1127 | CFA_SECTOR_WRITE_BLOCKED | EDR-527 | high / alert |
| 1128 | CFA_SECTOR_WRITE_AUDITED | EDR-528 | low / log |

保留 Path、Process Name、User 和独立 `cfa_detection_id`。检测 ID 不作为 ASR 规则 GUID；System/Execution PID 只写 `defender_provider_pid`。规则要求类型、来源、原生 ID、操作一致，以及非空路径和进程名。缺少上下文的原始事件继续采集，但不触发这四条规则。审核不代表阻断，阻断不证明感染或实际发生磁盘损坏。没有新增自动处置动作；原有破坏性功能仍默认 dry-run。

## DoH 与 lint 边界

DoH 只接受 DNS_QUERY、ReportAndEvaluate、completed；无 phase 的旧完成事件继续兼容。可靠 PID+创建时间或可信 GUID 才能累积；端点、来源和完整映像路径分别参与长度编码键。缺身份或范围信息无效的记录只保留独立查询证据，不创建关联状态。零时间、五分钟以上未来、创建时间晚于事件、同实例乱序均不推进窗口。每实例 1,024、全局 100,000 条观测预算触顶时移除最老记录；这是检测灵敏度限制，不能据此宣称完整覆盖。

`--selftest` 在 doh_abuse.enable=true 时注入成对 started/ReportOnly 与 completed 查询，验证生产分派只累积完成事件；默认关闭时不增加该序列。

集成自测首次得到 DoH-only 零告警，进一步定位到 `SemanticDeduplicator` 对 DNS 只以内容及两秒窗口推断重复。相同进程的开始记录先通过后，完成记录与后续查询被去重，不能靠改大自测时间间隔掩盖。当前事件形状没有稳定的单次查询 ID，因此 DNS 不参与这类语义去重；其余类型保留。`edr_dns_delivery_contract_tests` 用真实 EventBus、同步完成通知和 DoH sink 验证六条生命周期记录、完成计数 1/2/3、最终 80 分、来源/端点隔离与 FILE_CREATE 仍去重。保留更多原始 DNS 观测可能增加遥测量，队列仍有界并报告丢弃计数。

lint 的 band_leak 是同一个 score 字段谓词的接受集检查，使用与 RuleEngine 一致的 regex_search 和 AND 语义。它不证明整个规则在跨字段 OR 下满足某个分数门槛。普通字段继续验证坏正则，真实分数接受 50–54 仍警告；已有文档化 50 分门槛豁免保留。

## 验证记录

证据目录为 `build-edr-value-20261019-01a15411/`。任务开始的 Git 状态、binary diff 和 1,134 文件哈希保存在该目录。原生基线构建完成 903 步，CTest 为 58 项中 57 通过、1 权限跳过、0 失败；控制台初始基线 182/182，README 和 38/38 代理配置检查通过。

新增测试先验证旧实现失败，再实现修复：Task runtime 18 个断言失败；DoH 开始记录建立状态；incident 请求竞态 12 项失败；CFA 旧解析 8 项失败、缺少规则 4 项失败；lint 非分数字段误报。独立复核要求保留合法 EnginePID=0 后，也先用新例复现拒绝，再修复并通过。产品自测随后暴露 DNS 总线去重问题，新增真实队列测试先红后绿；最终 DoH-only 产品验证也已通过。

| 最终门禁 | 结果 | 证据文件 |
| --- | --- | --- |
| Release 集成构建 | MSVC 14.44 / Ninja / SDK 10.0.22621.0 / EDR_IMONITOR=OFF，退出 0；功能集成重编 805 步，DNS 交付修复后再重编 84 步 | `final-build.log` |
| 完整 CTest | 62 项中 61 passed、1 skipped、0 failed，退出 0，24.10 秒 | `final-ctest.log` |
| 控制台 | 203/203，含 incident UI 的 21 项回归，退出 0 | `final-console.log` |
| 产品自测矩阵 | 七组均退出 0，命中与下表一致 | `product-results.json`、`product-selftest.log` |
| 代理配置 | Cursor/Codex 均 38，缺项/模型/解析/漂移问题为零，配置回归 9/9 | `final-agent-config.json`、`final-agent-config-tests.log` |
| Ninja 依赖 | main 218、Defender parser 6、TaskScheduler parser 6、DoH detector 4 项有效依赖；四者均跟踪 event_bus.h，各模块头也在列 | `final-deps.log`、`independent-deps.log` |
| 源码稳定性 | 1,121 个产品源码/配置/规则/测试/脚本/打包/代理文件，最终构建及验收前后差异为零 | `final-before.json`、`final-after.json`、`source-stability.json` |
| 文档与空白 | README 源码事实同步和 git diff 空白检查最终结果见对应日志 | `final-readme.log`、`final-whitespace.log` |

| 产品 selftest 配置 | 全部告警 | DoH EDR-343 | FIM IOC EDR-520 |
| --- | --- | --- | --- |
| 默认关闭本批 DoH | 13 | 0 | 0 |
| DoH min_repeat_count=3 | 16 | 3，计数 1/2/3，末条 80 分 | 0 |
| DoH min_repeat_count=1 | 14 | 1，计数 1，80 分 | 0 |
| 有效 IOC feed | 14 | 0 | 1 |
| 未来生效 feed | 13 | 0 | 0 |
| 过期 feed | 13 | 0 | 0 |
| 已撤销 feed | 13 | 0 | 0 |

所有自测配置明确关闭 reporter、health、correlation、response_channel、auto_response 和 host isolation；没有发送 DNS 查询或运行攻击样本。自测只说明已注入的管道场景，不能代替实际日志生成。生产规则共 521 条、最高 EDR-528，采集器/检测器/解析器保持 36/167/10，C++ 测试套件源文件 224 个。

索引优化复用 STL multimap，按时间清理观测、全局预算及状态容量，不再对每条查询扫描整张状态表；索引节点同样受有界样本数约束，持有内部指针的 detector 禁止复制/移动。独立压力输入和优化编译配置保持相同，仅比较索引优化前后 detector：6,000 状态后的 2,500 次稳态查询从 693 ms 降至 139 ms；1,000 状态、100,000 样本触顶后的 1,000 次写入从 108 ms 降至 15 ms。原始输入、旧实现快照及日志保存在 `doh-performance/`；这是组件基准，不能外推为整机端到端提速。

独立 Luna 复核覆盖了 CFA 归因/规则、Task Scheduler 元数据及 PID 隔离、DoH 索引/窗口/容量、lint 接受集、UI 过期响应和 DNS 总线交付。复核发现的 EnginePID 零值、lint 的 eq/contains 组合与 DoH 索引生命周期问题均已修正并回归；最终总线测试和产品矩阵也由主代理实际运行验证。

唯一 CTest 权限跳过项是 `edr_quarantine_restore_native_tests`：测试要求 LocalSystem 或启用的管理员令牌，当前令牌不满足。原生日志生成、管理员服务、SYSTEM、真实驱动加载及 Driver Verifier 不属于本轮非特权测试已证明的范围。Windows 日志必须已启用且可读取，CFA 策略必须实际生成事件。独立解析/规则测试和 Application 查询验证不替代这些运行环境验收。
