# 传感器状态、原生任务审计与 HTTP 投递结果

本阶段在现有 dirty 工作区继续扩展 EDR，先核对代码、订阅、规则、测试和 10/19–10/20 交付。已有 DoH/DNS 交付、Task Scheduler 运行、CFA、Security 原生字段、提权关联、Sysmon 文件删除和 Syslog 健康均保留。本轮使用三个 GPT-6 Luna 实现代理及两个 GPT-6 Luna 独立审查代理，主代理负责共享接口、规则、CMake、产品分派、文档和最终验收。未新增运行依赖、配置键、采集器、检测器或真实响应动作。

## 优先级与复用

| 增量 | 缺口及价值 | 复用路径 |
| --- | --- | --- |
| HTTP 投递结果 | worker 已启动不代表 HTTP 持续投递成功，原心跳只显示队列及 spool | Reporter、WinHTTP、m_mutex、HealthHeartbeat |
| Sysmon 自身事件 | 4/16/255 不在订阅和解析白名单，遗漏传感器状态/配置/错误 | SysmonSubscriptionQuery、xml_util、AUDIT_LOG、RuleEngine |
| 任务原生审计 | 4698/4702 的审计主体与任务定义未采集，与 Operational 生命周期证据互补 | Security selector、TASK_SCHEDULER、既有 TaskAbuse 名称分析 |
| 审计策略/日志容量 | 4719/1104 已采集却无单事件规则，4719 丢失类别与变化明细 | Security parser、既有字段和严格生产规则 |

先查询了 Context7 的 Sysinternals 官方资料及 GitHub 的 Microsoft SysmonCommon 源码/成熟检测规则。实现复用项目既有 Windows Event Log、XML 字段工具、WinHTTP、STL 和 CMake；没有引入重复的事件框架或 npm 扫描栈。[实施计划](superpowers/plans/2026-10-20-edr-sensor-audit-delivery.md)记录文件所有权、接口与验证要求。

## 事件与规则

| 原生 ID | 事件 / operation_type | 新规则 | 级别/动作 |
| --- | --- | --- | --- |
| Security 4719 | AUDIT_LOG / AUDIT_POLICY_CHANGED | EDR-529 | low/log |
| Security 1104 | AUDIT_LOG / SECURITY_LOG_FULL | EDR-530 | medium/alert |
| Sysmon 4 | AUDIT_LOG / SYSMON_SERVICE_STATE_CHANGED | EDR-531 | low/log |
| Sysmon 16 | AUDIT_LOG / SYSMON_CONFIG_CHANGED | EDR-532 | low/log |
| Sysmon 255 | AUDIT_LOG / SYSMON_ERROR | EDR-533 | medium/alert |
| Security 4698 | TASK_SCHEDULER / TASK_REGISTERED | 复用 EDR-032 | 既有 high/alert |
| Security 4702 | TASK_SCHEDULER / TASK_UPDATED | 复用 EDR-033 | 既有 medium/alert |

五条新规则要求来源、原生 ID、操作和类型一致；任务创建/更新直接复用既有 EDR-032/033 及名称分析。后两条的严重度、动作与名称排除谓词保留，没有加入重复任务规则。创建/更新和配置变化不单独证明恶意性。530/531/533 是运维可用性规则，不虚构 ATT&CK tactic；现有 lint 对三者的缺 tactic 警告如实保留，其余命名/评分历史 warnings 也未隐藏。新增规则没有终止、删除或隔离动作，既有真实响应仍默认 dry-run。

### Sysmon 传感器状态

4 保留 State/Version/SchemaVersion；16 保留 Configuration/ConfigurationFileHash；255 保留 ID/Description，映射到独立 sysmon_* 字段，可选字段缺失时不填充。三个事件没有行为进程事实，即使 XML 带有同名 ProcessId/Image/ProcessGuid，也不会写行为 PID、PPID、映像、创建时间或实例 GUID，更不会将提供方 PID 当作处置目标。它们不写 Security 专用 audit_log_event_id。

语义与字段核对 [Sysmon 官方文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)及 [Microsoft SysmonCommon 固定版本 manifest](https://github.com/microsoft/SysmonCommon/blob/6678ccf265e13ea7b849f3ff479e1da5b42cb6e3/manifest.xml)。生产查询的所有 16 个开关组合都在 Application 频道实际执行 EvtQuery 和 EvtSubscribeToFutureEvents，并关闭句柄；最大 21 个 ID 谓词在当前 Windows API 上成功，因此保留既有查询结构。

### Security 任务与策略证据

4698/4702 同时加入订阅和 parser 白名单，结构化 selector 每组最多 10 个 ID。TaskName 必需；Subject* 和 SubjectLogonId 为审计主体/会话，不是任务运行账户。原生 System/Version=1 的客户端/RPC 字段仅保留在 task_client_*、task_rpc_locality 和 task_client_fqdn，不能据此建立本地进程身份。

创建定义只取 TaskContent，更新只取 TaskContentNew，不猜测别名。task_content 是完整 UTF-8 文本，最多 32768 字节；状态为 captured、missing、omitted_oversize 或 invalid_encoding。超过容量时省略正文，不输出看似完整的截断 XML；不执行或重新解释嵌入定义。默认脱敏在告警、原始事件导出和导出指纹中一并遮盖 task_content；显式 --redact=off 才导出原文。字段限制不代表原始事件的其他内容完整。

4719 保留 CategoryId、SubcategoryId、SubcategoryGuid、AuditPolicyChanges 和主体 LogonId；资源标记原样保留，不猜测本地化的策略增减含义。来源核对 [4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)、[4702](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4702)、[4719](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719)官方说明及本机 Security provider 模板（证据目录 security-provider-templates.json）。

## HTTP 可观测性

Reporter::DeliveryStats 由同一把 mutex 复制，满足 attempts = succeeded + failed + inProgress。attempt 在调用外部 PostFn/WinHTTP 之前登记，异常按一次失败计数，成功清零 consecutiveFailures。HTTP 成功先计数，再执行原有 spool ACK；后者失败时，transport succeeded 仍增加，同时保留 worker_failed 和待回放队列项。计数在对象生命周期中累计，Stop/Start 不重置。没有新增重试、网络调用、队列策略或 ACK 语义。

健康 JSON 分别以 reporter_ 和 event_reporter_ 前缀输出 attempts、succeeded、failed、consecutive_failures、in_progress、last_attempt_100ns、last_success_100ns。时间为 FILETIME epoch 的十进制字符串，零值导出 null；关闭通道的所有新增字段为 null。一次 POST 被接受不证明服务端持久化，空队列也不是端到端完整性的证明。

## 回归与审查中发现的问题

- 先记录旧接口缺少 Reporter 指标、Sysmon 58 条失败检查及新 Security 契约失败，再补实现。默认 task_content 脱敏的五条失败检查和健康字段缺失也先 RED 后 GREEN。
- 主代理发现 Security 测试使用非原生 EventID Version 属性，真实独立 Version 元素将导致 v1 客户端信息缺失。改用原生 fixture，先复现两组失败，再修正 parser；冲突属性不覆盖原生元素，缺失版本按 v0 处理。
- 新任务事件要求 TaskName，原来全 65536 ID 的 parity 夹具是空 EventData。补充真实必需字段，保留新 parser 的严格要求。
- Reporter ACK 失败测试曾依赖仓库 cwd，集成 CTest 从构建目录运行时失败。改用唯一绝对临时目录和 RAII，保留 CTest 的真实工作目录，并从仓库及任意目录分别验证。
- CMake 的统一编译设置仍用 foreach，五个契约测试显式注册，使 README 静态扫描与实际 CTest 名称/数量一致。
- 两份独立审查相对于本轮开始保存的 dirty 文件副本进行，没有把旧 HEAD 差异当作新代码。主代理继续执行跨模块和产品验收。
- 最终产品矩阵证明原有 EDR-032/033 已消费新增任务事件；主代理移除尚未发布的重复任务记录规则，正式新增规则仅 529–533，任务解析和隐私回归改为验证既有规则。

## 验收证据

所有证据保存在 build-edr-next-20261020-01a1593c/，包括初始 Git 状态、binary diff、1099 文件哈希及原文件副本。构建环境为 MSVC 14.44、SDK 10.0.22621.0、Release Ninja、EDR_IMONITOR=OFF；配置前设置 chcp 65001。

| 门禁 | 当前记录 |
| --- | --- |
| 初始原生基线 | 957 步构建退出 0；66 项 CTest 中 65 pass / 1 permission skip / 0 fail |
| 初始控制台 | 203/203，退出 0 |
| 专项与独立审查 | reporter、heartbeat、Sysmon、Security 版本与脱敏 RED/GREEN 日志；Reporter 测试夹具复核后并入最终门禁 |
| 集成 Release | 824 步重编退出 0（final-build.log）；临时目录及规则复用调整后增量构建退出 0（final-incremental.log、final-reuse-build.log） |
| 最终完整 CTest | 70 项中 69 pass / 1 permission skip / 0 fail，24.16 秒，退出 0（final-ctest.log） |
| 产品开关与脱敏矩阵 | disabled/sysmon/security/both/raw-task-content 五组退出 0；分别 13/16/17/20/20 条记录；新 529–533 与复用 032/033 按开关出现，行为 PID 均为 0，v1 metadata 与脱敏/原文检查通过（product-results.json、product-green.log） |
| 控制台与代理 | console203/203；Cursor/Codex 各38，无元数据/模型/解析差异，代理配置回归9/9（final-console.log、final-agent-config.log、final-agent-tests.log） |
| Ninja 依赖 | main220、Security parser6、Sysmon parser7、Reporter4、heartbeat8、旧Reporter delivery测试3，均VALID；相关event_bus/reporter头及新增security_log_parser.h均被跟踪（final-deps.log） |
| 源码稳定性与旧改动保护 | 最终复用修正后的增量构建及验收前后1103个文件，changes=[]；相对初始仅17个预期源码/规则/测试/CMake路径变化，unexpectedChanges=[]，AGENTS/CLAUDE字节未变（source-stability.json） |
| 文档及空白 | README plain gate与仓库配置下的git diff --check均退出0（final-readme.log、final-whitespace.log）；当前526条规则，最高EDR-533、36/167/10个采集器/检测器/解析器、232个C++测试源文件 |

稳定性快照覆盖最后一次规则复用调整后的增量构建及验收窗口，不冒充最初824步集成编译全过程的零变更窗口。两个实现测试问题和范围收紧的早期日志均保留，最终结果以表内的最终日志为准。Python检查退出0，但宿主会输出既有的platform-independent prefix提示；本轮没有修改Python安装。

尚未进行管理员服务、真实 Security/Sysmon 事件生成、内核加载或 Driver Verifier 验收；Application 频道 API 查询/订阅与合成分派不代表这些运行场景。唯一原生隔离恢复用例仍按启用的管理员/LocalSystem 令牌门禁处理。当前未重新打包或发布安装器。

## 当前阶段之外

Defender 5007 排除项变化需先固定原生旧/新值语义与误报边界；PowerShell 4103 需要独立模块日志及重组契约；Security 4688 与已有进程源重叠，需要单独审查创建者/新进程身份和重复观察。这些候选没有通过字符串猜测混入本批。后续应先获取具体来源证据，再确定检测契约及测试；当前阶段已优先处理可用现有公共组件直接补齐的采集、规则和投递观测缺口。
