# EDR 持续运行能力与子代理协作设计

日期：2026-10-03，最终状态更新于 2026-10-04。用户授权的当前环境可完成工作已实施、复核与验证收口，[第一期实施计划](../plans/2026-10-03-edr-phase1-correctness.md)及后续扩展的最终结果见 [交付记录](../../EDR_DELIVERY_2026-10-04.md)。七个角色已落盘并通过配置门禁。关联审查：[29 项功能清单与实施状态](../../EDR_GAP_REVIEW_2026-10-03.md)。

## 目标与成功标准

用户要求继续扩展现有 EDR，先审查缺陷和缺失功能，再新增多个专责 subagent，明确职责、触发、输入输出与协作，最后完成一致的集成和验证。子代理统一使用 GPT-6 Luna，思考强度 high 或 xhigh。

当前系统已有 C++17 端点程序、Windows 驱动、JSON 规则、Node.js 控制台、JSONL 审计和项目级开发子代理。本设计把 subagent 延续为开发协作角色；它们由主代理派发工作，不加入生产 EDR 的运行时处置链。当前实际启动的三个审查子代理均显式使用 gpt-6-luna（两个 xhigh，一个 high）。

验收以新增场景可复现、现有管道兼容、明确失败语义和实际门禁结果为准。所有新能力沿用 `edr::`、现有文件命名、Event/Alert 字段常量、配置加载与 CMake/测试聚合模式。真实终止/删除/隔离继续遵守已有显式开关、目标验证和审计顺序。

## 方案与分期

| 方案 | 主要做法 | 收益与代价 |
| --- | --- | --- |
| A，推荐 | 在现有模块补齐响应、证据和查询完整性；通过专责角色复核边界，分期加入耐久重放 | 可以沿用现有数据格式和测试，优先解决已有部署中的缺口；共享文件需要串行所有权控制。 |
| B | 新建独立遥测与响应协调服务及新消息协议 | 可独立扩展吞吐，但需要协议迁移、双重权限与持久化，现有缺陷仍需处理；当前证据不足以支持整体替换。 |
| C | 仅增加行为检测器与规则 | 能增加特定威胁场景，但采集、交付和查询完整性需另行交付；本次用户目标包含协作与集成，不能以规则数量作为验收。 |

总体需求拆为三个可独立验收的子项目。用户已授权全部可完成任务继续推进；按依赖逐项执行，仍须分别取得验证证据。

| 子项目 | 功能范围 | 依赖与交付 |
| --- | --- | --- |
| 第一期：现有路径正确性 | F01 驱动 ABI、F02 incident DACL、F03 自动响应审计状态、F07 Reporter 竞态、F08 incident ID、F10/F11 查询窗口与排序、F18 规则 lint 门禁、F21–F24 代理适配器与文档门禁；新增下表七个协作角色 | 先用合成平台复现；沿原协议/管道修复。用户评审后写逐文件实施计划，并进行计划评审与执行方式选择。 |
| 第二期：目标与持久账本 | F04/F05 实例/句柄绑定、F06/F12 流式验链和大日志服务、F13 写失败、F19 restore、F28 轮转/上限状态 | 先定义身份、未知状态与历史兼容，再做故障注入。不能为解除容量限制跳过重放保护。 |
| 第三期：遥测连续性和部署 | F09/F14–F17/F20/F25–F27/F29：来源与实体契约、逐 collector health、bookmark、离线 spool、可信外锚与部署模式 | 需要单独的数据保留、资源上限和部署契约；优先已有传感器实际依赖，不凭 ATT&CK 标签扩大功能宣称。 |

第一期并未覆盖全部 29 项；清单中未完成项继续保留，不会标记整套 EDR 扩展已经完成。

## 第一期设计细节

### 1. 驱动终止协议

共享头定义固定宽度、准确长度的终止请求；推荐沿当前文档和用户态约定保留 4 字节 uint32 PID。用户态发送、驱动读取和协议测试使用同一类型与 size 常量；拒绝短包、长包和无效 PID。保持 IOCTL code、METHOD_BUFFERED、FILE_WRITE_ACCESS 和设备访问控制。

该项解决 ABI 失配；内核强实例身份设计仍属于第二期 F04，不以通过长度单测代替真实驱动安全验证。原有驱动/用户态版本组合可能需要一致更新，实施计划必须注明兼容边界。

### 2. incident 文件权限

将已构造的安全描述符实际绑定到 SECURITY_ATTRIBUTES，并为既存文件显式验证/应用所需 DACL，优先使用已打开对象的安全 API 以避免路径再绑定。沿现有审计策略限制预期读取主体。

保护失败时不把文件标记为受保护；incident 持久化进入明确不可用状态并报告，检测继续运行。新文件、既存文件、宽继承权限和安全 API 失败均需测试。不得在测试中修改真实 incident 日志或生产目录权限。

### 3. 动作状态与审计状态

沿用 `ResponseActionResult::auditWritten` 和既有手动通道对审计失败的处理。自动 follow-up 在 outcome 未写入时输出明确未确认状态，保留实际 action 状态作为证据字段；不得将动作重新执行来补写结果。

响应 readiness 增加账本可追加/存在 pending 的观测状态；blocked 状态不伪装成 ready-to-execute。控制台客户端、状态枚举和 playbook 停止条件使用同一契约，未知状态进入现有只读 reconciliation 流程。第一期不增加“强行清 pending”或自动重试真实动作。

### 4. Reporter 稳定交付

待发队列使用稳定项 ID；in-flight 项与待发队列的容量和 drop 计数分别定义。POST 成功仅完成所发送的项，POST 失败按现有 backoff 重试同项，入队溢出不能删掉随后尚未发送的项。锁不覆盖网络请求。

本期保持内存有界缓存，新增 transport seam 以验证并发场景；耐久磁盘 spool 留待第三期。QueuedCount/DroppedCount 的定义随新队列状态更新并在心跳与文档对齐。

### 5. incident 唯一性与查询完整性

ID 使用每个 engine/run 唯一标识加序号或等价 UUID；跨重启追加同一日志不复用旧 ID。控制台兼容历史 inc-1 等旧 ID。

对已验链快照进行 latest-per-ID 回放；候选在限额前按 lastSeen 和稳定 ID 排序。达到回放资源上限时，查询单独输出 complete/window/incomplete 语义，并对无法保证最新状态的列表、摘要、详情、图谱保持一致的拒绝或明确降级，不将链 valid 等同于查询 complete。第一期选择明确拒绝不完整回放，避免新增未经全历史验证的尾部缓存；流式可信索引属于第二期。

需要覆盖 1001 条独立 incident 的 limit=1、200001 行 close、跨重启唯一 ID、legacy/mixed/broken/missing 快照与旧路由鉴权。原有 broken/unreadable 503 和路径包含检查继续使用。

### 6. 规则 lint 与交付门禁

复用 `rule_lint.*` 的 JSON 子集、regex 编译和评分区间探针，正式注册 lint 测试/生产规则检查目标。建立历史 ID 兼容集合或分类规则，避免把 SF-*、EDR-003-KILL、EDR-314B 当作新规则错误阻断。

第一期首先将静态检查纳入测试与交付，产品启动路径的严格程度随后根据生产规则结果决定；不在无验证的情况下让现有合法规则导致服务无法启动。README 事实门禁增加真实子代理数量/适配器差异检查，保留当前原生构建与 README 接线模式。

## 新增项目级 subagent 定义

所有角色新增两个适配器：`.cursor/agents/<name>.md` 和 `.codex/agents/<name>.toml`。Codex TOML 显式配置模型与思考强度，Cursor Markdown 共享职责和输入输出；不能把 Markdown 中的模型说明当作 Cursor 运行时强制配置已经生效。

| name / 模型 / effort | 职责与文件边界 | 触发条件 | 输入 | 输出 | 与现有代理协作 |
| --- | --- | --- | --- | --- | --- |
| edr-response-wire-contract-reviewer / gpt-6-luna / xhigh | 只读复核用户态↔驱动和 JS↔原生响应协议，关注类型、长度、版本、动作/状态/能力，不负责执行策略 | IOCTL、响应帧、status/capability 或 audit 状态变化 | common 协议、driver 解析、response client/server、正反例 | producer/consumer 契约矩阵、首个失配位置、反例与测试请求 | 分别交 driver-specialist 和 response-specialist 修复；审计字段交 audit-specialist；测试结果交 build-verifier |
| edr-response-target-identity-reviewer / gpt-6-luna / xhigh | 只读复核进程 PID/创建时间/父实例和文件句柄身份，专注枚举→验证→动作之间的绑定 | tree terminate、suspend/resume、delete/reboot delete、PID 重用或 TOCTOU | 响应请求、枚举快照、平台接口、策略及 fake 测试 | 身份不变式、可重现竞态、禁止执行条件和回归样例 | 交 response-specialist；文件/隔离契约交 quarantine-evidence；未知结果交 response-reconciliation；不自行执行动作 |
| edr-console-ledger-scalability-specialist / gpt-6-luna / high | 实现 incident 查询的最新排序、回放窗口和资源边界；主责 console/incidents.js 及专属测试 | 日志增长、分页遗漏、超限、I/O 卡顿、最新状态异常 | 审计 snapshot/integrity、API 参数/角色、容量与最新状态样例 | complete/window 状态、确定性排序、边界/性能测试与 doc_snippets | 链算法归 audit-integrity/readback 代理；HTTP 路由归 console-api；原生 ID 归 incident-correlation；不修改响应执行 |
| edr-transport-reliability-specialist / gpt-6-luna / xhigh | 实现 Reporter 稳定队列项、in-flight/ACK/backoff 与后续离线 spool；主责 user/reporter.* 及交付测试 | 慢网络、队列满、重复/遗漏上报、进程重启补报 | 入队项、容量/重试策略、接收端去重与健康字段 | 交付状态机、实际丢弃身份/计数、故障测试、spool 契约 | health 字段交 reporter-health/telemetry-loss；字段交 telemetry-contract；Node 摄取由 console-api 维护 |
| edr-rule-validation-gate-specialist / gpt-6-luna / high | 实现正式 rule_lint 目标、历史 ID 兼容与 CI/CTest 接线；主责 user/rule_lint.* 和专属测试 | 规则枚举、评分区间、编号迁移、lint 接线/门禁变化 | 生产规则、已有 lint、覆盖分析与构建目标清单 | error/warning 策略、可运行门禁、正反例和 wiring_requests | 覆盖分析/规则实现仍归 coverage-analyst、detection-specialist；接线交 integration-wirer；构建交 build-verifier |
| edr-telemetry-replay-specialist / gpt-6-luna / xhigh | 设计并后续实现 Event Log bookmark、停机窗口、逐频道重放；边界只在 event-log collectors/checkpoint | 服务重启、订阅恢复、日志清空/轮转、bookmark 损坏 | 频道/record ID、bookmark、保留策略、来源与去重契约 | 续读游标、重放/重复/gap 状态、资源上限及恢复测试 | 标准事件交 telemetry-contract；去重交 integration-wirer/EventBus；丢失交 telemetry-loss 和 incident；不改响应开关 |
| edr-agent-config-verifier / gpt-6-luna / high | 只读核对子代理 name/角色/模型/effort/交接一致性，校验两个适配器及可共享文件，不维护产品检测 | 新增/改名角色、model/effort 变化、镜像缺失、Git 忽略或派发失败 | Cursor MD、Codex TOML、AGENTS 路由、可用工具模型、Git 忽略结果 | 配置差异、解析/发现证据、实际派发参数和修复请求 | 角色配置由主代理改；文档交 docs-sync；接线/解析失败交 build-verifier；不能仅凭文件存在宣称已加载 |

### 通用输入输出与协作规则

输入包：`task_id`、`scope`、`owned_files`、`upstream_contract`、`expected_behavior`、`reproduction`、`constraints`。输出包：`findings`（priority/evidence_kind/file/line/trigger/expected/actual）、`changed_files`、`wiring_requests`、`validation`（命令/退出码/通过失败/限制）、`doc_snippets`、`open_items`。

触发由主代理结合路径和任务意图路由，文件变化不自动获得真实处置权限。只读 reviewer 不编辑产品文件；实现角色只修改分配范围。所有 worker 明确告知“不是独自工作，不回退他人编辑”，共享文件由主代理串行分配。

已有角色继续承担原职责：detection 生成事件/规则证据，response 专责授权和执行，audit 专责账本格式，incident-correlation 负责归并，integration-wirer 负责 Event/config/main/CMake 的统一接线，build-verifier 收口验证，docs-sync 最后同步文档。新增 reviewer 提供跨边界反例，不能同时接管两侧实现。

## 模型、发现与交付配置

新 Codex 角色文件按以下形式生成，逐角色指定 name、description、developer_instructions 和 effort：

```toml
name = "edr-response-wire-contract-reviewer"
description = "只读复核用户态与驱动、JS与原生响应协议的长度、版本和状态兼容。"
model = "gpt-6-luna"
model_reasoning_effort = "xhigh"
developer_instructions = """
先阅读 AGENTS.md。仅按分配范围只读审查，返回契约矩阵、生产方和消费方
位置、可复现反例及验证限制。不得执行真实响应或回退其他代理的编辑。
"""
```

其他角色使用表中的 high/xhigh；所有新增角色均显式 gpt-6-luna。缺失的三个已有 TOML 镜像也需补齐；本轮派发的已有角色明确覆盖目标模型/effort，保留主代理当前设置。

根据已读取的 [OpenAI 官方子代理文档](https://learn.chatgpt.com/docs/agent-configuration/subagents)，项目 `.codex/agents/*.toml` 可作为自定义代理定义，name 是身份来源，model 与 model_reasoning_effort 可以在文件中设置。不能把缺少 `[agents.<role>]` 表直接判为未注册；当前旧配置的实际问题是集合不齐、模型继承和 Git 分发。需要真实加载/派发验证才可声称集成生效。

初始审查数量为 Markdown 27/TOML 24；三份镜像和七个新角色现已写入，两个适配器各 34，实际解析门禁通过，原生会话自动发现仍需新会话验证。Git 仅放行必要的无敏感代理配置，备份/运行状态维持忽略；配置解析和 name/description/effort 必须实际验证。

## 集成流程与所有权

```mermaid
flowchart LR
    C[Collectors] --> B[EventBus / identity]
    B --> D[Enrichment / Detectors / RuleEngine]
    D --> A[Alert / Correlation]
    A --> R[授权与目标校验]
    R --> T[耐久 attempt]
    T --> E[证据捕获与动作]
    E --> O[outcome / audit 状态]
    A --> I[IncidentStore / DACL]
    I --> Q[验链快照 / 查询完整性 / 最新排序]
    O --> U[控制台状态 / 只读核对]
    A --> P[Reporter / 稳定 in-flight]
```

| 文件范围 | 唯一实现负责人 | 独立复核 / 交接 |
| --- | --- | --- |
| common/edr_ioctl.h、driver/ioctl.c、协议单测 | edr-driver-specialist | 新 wire-contract reviewer；用户态变更串行交 response-specialist |
| response_actions.*、auto_responder.* | edr-response-specialist | 新 target-identity/wire reviewer、现有 response-reconciliation |
| response_server.* 的 pending/readiness | edr-response-specialist，账本重放任务另行串行移交 audit-chain-recovery | audit-specialist、wire reviewer，禁止两个 writer 同时改文件 |
| incident_store.* 的 ACL | edr-audit-specialist | audit-integrity-reviewer，最终接线主代理收口 |
| correlation_engine.* | edr-incident-correlation-specialist | telemetry-contract 与新查询角色 |
| reporter.* | 新 transport-reliability specialist | reporter-health/telemetry-loss 与 build-verifier |
| user/collector_sysmon.cpp、collector_security_log.cpp、collector_defender.cpp、collector_privilege.cpp、collector_powershell.cpp、collector_rdp.cpp、collector_taskscheduler.cpp、collector_wmi.cpp 内的 bookmark/续读；新增 user/event_log_bookmark.*、tests/event_log_bookmark_tests.*（持续执行中） | 新 telemetry-replay specialist；仅上述 Windows Event Log collector 的订阅/续读和 checkpoint，不接管 ETW/driver collector | telemetry-contract 定义事件字段与来源身份；同一 collector 文件按主代理安排串行交接；config/main/CMake 仍归 integration-wirer |
| console/incidents.js 与专属测试 | 新 console-ledger-scalability specialist | incident-readback-integrity，路由变化串行交 console-api |
| rule_lint.* 与专属测试 | 新 rule-validation-gate specialist | rule-regression-reviewer；CMake/main/native test 聚合交 integration-wirer |
| .cursor/.codex 角色、AGENTS、README 门禁脚本 | 主代理 | 新 agent-config-verifier；docs-sync 同步文档 |

Context7 已查询 Node.js 官方 `fs.createReadStream`/`readline` 接口，来源为 [fs 文档](https://github.com/nodejs/node/blob/main/doc/api/fs.md) 和 [readline 文档](https://github.com/nodejs/node/blob/main/doc/api/readline.md)。第二期使用异步流式读取时必须显式处理 input stream error；逐行工具不自动提供单行长度上限，也不能据其 EOF 行行为忽略原有缺换行断尾校验。

## 验收与当前验证状态

实施计划将先写能证明错误的测试，再修改生产路径；测试不能只复制实现。原生 fake 平台和临时文件测试允许合成故障，不触发生产主机真实处置。

第一期新增验收：生产方/驱动长度契约、新旧文件实际 DACL、自动 outcome 失败与 pending readiness、Reporter in-flight 溢出、跨 engine ID 唯一、query limit 和 scan ceiling、生产规则 lint、两个适配器对齐与模型/effort 真正派发。

最终 Release 产品/全部默认测试与显式驱动目标构建退出 0；续验 CTest 28 注册、27 通过、1 严格权限跳过、0 失败；Node 142/142、角色测试 9/9、34/34 配置解析及 README/diff/link 门禁结果见交付记录。驱动真实加载/IOCTL 和 Driver Verifier 需授权测试 VM，未执行时单列限制，不由协议测试代替。

初始审查验证为控制台 107/107 基线、原有 README 门禁和两项 incident 缺陷复现。此段是历史基线；当前已落地产品代码、新角色和多批专项验证，最终状态见 EDR_GAP_REVIEW_2026-10-03.md 的 2026-10-04 检查点及交付记录。

第一期逐文件计划已写入且用户已授权执行与继续全部可完成任务。续审补充 F01 驱动源接线、F11 HTTP 分页方向、F21 三份过时正文镜像；清单仍为 29 个编号。外部集成和环境验收项继续追踪。

## 2026-10-04 实际扩展契约

用户明确未提供 F20 的外部可信存储/签名服务地址与信任根，将其保留外部集成待办。其余实现继续采用独立所有权并行，受限于四个并发槽，复用三个显式 Luna 工作代理；主代理串行维护 CMake/main/Config/Event/测试入口与统一构建。

已实施并通过当前环境验收：F09/F29 端点范围及精确创建时间身份，F14/F15 真实运行快照与 unsupported/null 语义，F16 连续消费前缀 bookmark 与脚本分片组，F17 受保护且绑定 URL 的有界 spool，F19 sourceRequestId/V2 DPAPI/对象绑定/无覆盖恢复，F25/F26 生产角色密钥与 TLS，F28 per-instance 容量和写失败诊断。对真实驱动、严格管理员 ACL/响应、生产代理和会话角色发现保留环境验收，不以 fake 或静态门禁替代。

续验契约：健康动态字符串必须产生严格 UTF-8、有界且保留有效内容，非法序列使用 U+FFFD，NUL 使用 JSON 转义；诊断失败仅影响本次诊断字段。生产 Dispatch 与原生组合测试共用 `DeliverTelemetryEvent`，保持 Reporter 接收→非 ReportOnly 检测→拒绝时负 receipt 的顺序；实际 store 仅提交连续完成的 token 前缀。两个新专组纳入 native 聚合和正式 CTest。
