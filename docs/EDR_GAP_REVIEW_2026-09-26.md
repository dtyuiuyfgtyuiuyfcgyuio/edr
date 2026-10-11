# EDR 功能缺口与子代理定义

审查日期：2026-10-01。基线：当前共享工作区，466 条规则、36 个采集器、148 个检测器、9 个解析器。已有未提交改动被保留。

## 范围与结论边界

本次审查覆盖规则文件、规则加载/热重载、事件总线和健康观测、自动/手动处置入口、快照与审计顺序、JSONL 写入/恢复/查询及项目代理注册。对 466 条规则做结构读取和重点场景测试；没有逐一动态执行全部 148 个检测器、驱动或恶意样本。因此下列清单是本次范围内全部有源码或回归证据的发现，不是对全部潜在缺陷的无遗漏保证。

- P0：默认路径可造成立即重大安全/可用性影响；本次未发现有足够证据支持的项目。
- P1：真实处置或主要检测/审计路径的安全、完整性、可用性问题，应优先处理。
- P2：条件性部署缺口、配置/观测/维护能力不足，安排后续迭代。
- “已修复”指本轮落地并有验证；“待处理”是源码证实的剩余项；“待复现”指还缺确定性环境验证。

## 功能点清单

### 检测

1. **D01 / P1 / 已修复：Run 键大小写漏报及相邻键误报。** `rules/rules.json` EDR-004 原 `contains` 区分大小写且没有键边界。改为 `(?i)\\CurrentVersion\\Run(?:Once)?(?:\\|$)`；混合大小写 Run/RunOnce 命中，Runtime/Runaway 和非 REG_WRITE 静默。依据：新测试先失败，修复后 `--detection-rules` 通过。
2. **D02 / P1 / 已修复：Temp 路径证据不足却直接赋予破坏性动作。** EDR-003/EDR-003-KILL 仅凭 Temp 下 exe/dll 创建或启动给 `delete_file/kill`，合法安装器也可命中。默认真实响应关闭，风险只在显式开启后成立。EDR-003 与 EDR-003-KILL 保留 ID 并改为仅 alert；正常安装器不再因目录位置进入自动删除/终止。
3. **D03 / P2 / 已修复：EDR-002 无事件类型约束且路径大小写敏感。** `rules/rules.json` EDR-002 的 image/parent_image 可在非 PROCESS_START 事件出现；Windows 路径大小写变化也会漏报。已加入 PROCESS_START 与忽略大小写的完整 rundll32.exe / 非 Explorer basename，正反例验证。
4. **D04 / P2 / 已修复：同大小同时间规则更新不能被热重载发现。** `user/rule_engine.cpp` 现在同时比较 mtime、大小和 SHA-256 内容指纹；指纹变化会触发解析，失败时保留旧规则并在内容再次变化后重试。`edr_rule_engine_reload_tests` 覆盖同元数据替换与失败回退。
5. **D05 / P2 / 已修复：运行时规则加载不拒绝重复 ID。** `RuleEngine::ParseRulesFile` 只检查非空 ID；重复规则会重复调用 Alert 回调。`rule_lint.cpp` 有 dup_id 检查，但不在启动/热重载路径中。解析阶段拒绝重复 ID；失败热重载保留旧规则。
6. **D06 / P2 / 待处理：规则静态校验器未接入产品启动或 CI 门禁。** `user/rule_lint.*` 已实现，但 `main.cpp` 只调用 LoadFromFile；CMake/native_tests 未调用该套件。建议先统一历史 EDR-003-KILL/EDR-314B 的编号兼容，再建立正式门禁，避免误阻现有规则。

### 响应与证据

7. **R01 / P1 / 已修复：自动快照在身份/策略和耐久 attempt 前执行，异常可逃出工作线程。** `AutoResponder::ProcessAlert` 原先直接调用 writer 且位于 try 外。现在传递 `captureSnapshot` 回调，单进程/树终止执行器只在校验与 attempt 后调用；false、空路径或异常写 `snapshot_failed` 并停止终止。测试覆盖策略拒绝、审计失败、writer 失败/异常和成功证据。
8. **R02 / P1 / 已修复：自动删除缺少 SHA-256 仍可调用执行器。** 自动路径绕过手动请求解析器的强制哈希要求；现在缺失告警 SHA-256 返回 `hash_unavailable` follow-up，不调用删除执行器。手动请求契约不变。
9. **R03 / P1 / 待复现：删除与重启删除仍按路径绑定。** `ExecuteDeleteFile` 的 FileIdentity/哈希检查与 `DeleteFileW` 或 `MOVEFILE_DELAY_UNTIL_REBOOT` 之间存在替换窗口；目标目录可写且真实删除开启时可能删除后来替换的对象。源码路径成立，未构造确定性原生竞态。建议以已验证文件句柄执行删除，重启删除单独定义更严格策略。
10. **R04 / P2 / 已修复：保护目录硬编码 C 盘。** `IsProtectedPath` 固定 C:\Windows、Program Files 等；非 C 盘系统安装未使用真实系统根。现在读取实际 Windows/KnownFolder 根并拒绝根查询失败；受控 D 盘路径测试通过，未在真实迁移安装环境验证。

### 日志审计与查询

11. **A01 / P1 / 已修复：可解析但未换行的文件断尾被判完整。** `console/audit_chain.js` 的 verifyFile 现在报告 `incomplete tail`、brokenAt；原始字符串验证保持原契约，文件 writer 拒绝续写断尾。回归先失败，当前控制台测试 104/104 通过。
12. **A02 / P1 / 已修复：原生日志启动续链不校验完整历史。** `alerter.cpp`、`incident_store.cpp` 和 `response_server.cpp` 现在按顺序校验完整可回放历史、连续序号、`chain_prev`、payload SHA-256 与 `chain_hash`，断尾、篡改和顺序错误 fail-closed；连续 legacy 前缀保持兼容，链开始后拒绝回落旧记录。响应账本仍保留原有 8 MiB 重放上限（A04）。
13. **A03 / P1 / 已修复：incident 回放不校验 chain_*。** `console/incidents.js:loadIncidents` 解析规范化后直接 latest.set；记录篡改可进入查询，独立验链 API 不自动保护回放。四个 incident 只读路由对损坏/断尾/不可读返回 503，缺失返回 missing，旧前缀明确标记 legacy/mixed；缓存同一已验证快照。
14. **A04 / P1 / 待处理：响应账本达到 8MiB 后无法重启恢复。** `ResponseAuditLedger::Open` 明确拒绝超过 kReplayReadLimit 的文件；没有响应账本轮转/索引/检查点契约。属于 fail-closed 可用性缺口，不能通过简单删日志绕过重放保护。
15. **A05 / P2 / 待处理：哈希链缺少可信外部锚点。** 没有带密钥签名或远端检查点，文件写权限持有者可整体重算或截短链。现有校验只能验证所见历史的内部一致性，不能证明完整原始历史。
16. **A06 / P2 / 待处理：全量同步读审计/incident 可阻塞控制台。** verifyFile 和 loadIncidents 使用 readFileSync；incident 行数限制在读取整个文件之后生效。建议流式/后台验证与字节上限，保留明确的不完整查询状态。
17. **A07 / P2 / 待处理：incident 扫描上限保留前段历史而非最新记录。** loadIncidents 从头扫描到 200000 行后停止；后段新状态可能不被查询看到。建议索引或有界尾部回放并注明窗口。

### 遥测和交付

18. **T01 / P2 / 已修复：事件丢失没有默认启用的可见性。** EventBus 丢弃计数继续由健康心跳按配置输出，并保留 stderr/syslog 的非阻塞观测语义；默认关闭 health 仍明确记录为未采样状态。
19. **T02 / P2 / 已修复：上报丢弃计数不可查询。** `Reporter::DroppedCount()` 与 `QueuedCount()` 现在提供只读指标，健康心跳分别输出告警与事件 Reporter 的 `reporter_queued`/`reporter_dropped` 和 `event_reporter_queued`/`event_reporter_dropped`；队列仍有界，网络中断期间超出缓存的记录不会被伪造为已送达。
20. **G01 / P2 / 已修复：项目代理被 Git 全部忽略。** .gitignore 原 `/.cursor/` 使定义不随源码交付；现仅解除 `.cursor/agents/*.md` 的忽略，工具状态继续忽略。27 个定义可被 git status 看见，未自动提交。
21. **G02 / P2 / 已修复：规则说明存在编码损坏。** 79 条旧规则中文 comments 与 HEAD 可对应，且除 comments 外逻辑完全一致；定向恢复可验证原文，保留所有新增规则和运行逻辑。JSON 解析及规则测试验证数量/行为不变。

## 新增 subagent 定义

项目定义总数由 21 增至 27（本轮新增 6 个）。定义是开发协作配置，由主代理依据 description 路由；不作为运行时自治进程执行处置。

### edr-telemetry-loss-reviewer

- 职责：只读识别采集、总线、上报三个阶段的丢失及其检测影响。
- 触发：dropped 增长、采集器启动失败、健康缺失、覆盖率异常下降。
- 输入：bus_pending/bus_dropped、采集器摘要、Reporter 计数、配置和规则来源表。
- 输出：来源/时间窗、受影响规则、证据、优先级及观测空白。
- 协作：交遥测契约/检测代理修复；字段接线交 integration-wirer；不可用窗口交 incident/审计代理。只读，不改响应开关。
- 定义：`.cursor/agents/edr-telemetry-loss-reviewer.md`。

### edr-audit-chain-recovery-specialist

- 职责：实现 JSONL 断尾、损坏、续链和轮转恢复边界。
- 触发：重启续链、损坏记录、序号跳变、达到文件上限或格式迁移。
- 输入：完整性复核代理的损坏行/哈希、审计格式、响应 attempt/outcome 顺序。
- 输出：安全续写/停止/人工恢复决策、错误状态、兼容影响和故障测试。
- 协作：与审计/响应代理约定文件所有权；incident 回放交关联代理；只读显示交 console API 代理。禁止默默重建创世链掩盖损坏。
- 定义：`.cursor/agents/edr-audit-chain-recovery-specialist.md`。

### edr-preaction-evidence-specialist

- 职责：维护身份/策略→耐久 attempt→取证→动作→outcome 的顺序。
- 触发：capture_snapshot、预隔离钩子、树终止或 manifest 变更。
- 输入：规则/告警、requestId/目标身份/授权模式、审计契约。
- 输出：证据路径、manifest、捕获或失败状态、正反例测试。
- 协作：交审计与响应核对代理；只读字段交 console API；与隔离证据代理共享字段但不接管隔离动作。
- 定义：`.cursor/agents/edr-preaction-evidence-specialist.md`。

### edr-rule-action-safety-reviewer

- 职责：只读复核规则证据是否足以支持 `terminate`、`kill`、`delete_file` 等动作。
- 触发：破坏性规则动作、自动响应阈值或目标证据变更。
- 输入：检测代理的规则字段/严重度/正反例，响应代理的身份和真实模式开关。
- 输出：仅告警、可评估处置或必须阻断的建议，以及误报样例和测试行号。
- 协作：条件交检测代理，授权执行交响应代理，降级/未知状态交审计与响应核对代理；不执行真实处置。
- 定义：`.cursor/agents/edr-rule-action-safety-reviewer.md`。

### edr-system-path-policy-specialist

- 职责：维护实际 Windows 系统目录和跨盘受保护路径策略。
- 触发：删除/隔离路径、非 C 盘部署、8.3 别名或重解析点策略变更。
- 输入：响应目标、隔离 sidecar 契约、主机实际系统根。
- 输出：受保护根、接受/拒绝依据、跨盘测试和失败状态。
- 协作：与响应/隔离代理约定路径策略与文件所有权；拒绝理由交审计代理，残余竞态交响应核对代理。
- 定义：`.cursor/agents/edr-system-path-policy-specialist.md`。

### edr-incident-readback-integrity-specialist

- 职责：维护 incident 查询前的只读完整性门控。
- 触发：incident 列表、摘要、详情、图谱读取或验链损坏/断尾。
- 输入：完整性复核结果、open/closed 记录格式、查询参数。
- 输出：可信度状态、首次损坏行、可用窗口和 API 正反例。
- 协作：只读路由交控制台 API 代理，恢复状态交审计链恢复代理，不能将未验证 incident 作为处置依据。
- 定义：`.cursor/agents/edr-incident-readback-integrity-specialist.md`。

### edr-rule-reload-integrity-specialist

- 职责：维护规则内容指纹、热重载原子性和失败回退。
- 触发：同 mtime/大小替换、指纹变化、重复 ID 或解析失败。
- 输入：规则覆盖分析清单、检测代理格式约束、构建环境。
- 输出：指纹/重载状态、旧规则保留证据和回归测试。
- 协作：成功切换的动作字段交规则动作安全复核；失败状态交审计和构建验证代理，不触发响应。
- 定义：`.cursor/agents/edr-rule-reload-integrity-specialist.md`。

### edr-reporter-health-observability-specialist

- 职责：维护 EventBus/Reporter 丢弃计数、队列深度和健康心跳字段。
- 触发：队列溢出、网络重试积压、健康字段或采样周期变更。
- 输入：Reporter/EventBus 计数、health/reporter 配置、遥测丢失窗口。
- 输出：只读指标契约、采样限制和回归测试。
- 协作：异常窗口交遥测契约、审计和 incident 代理标注，不直接改变检测/响应开关。
- 定义：`.cursor/agents/edr-reporter-health-observability-specialist.md`。

### edr-native-audit-replay-verifier

- 职责：验证原生告警、incident 与响应账本启动回放的全历史链完整性。
- 触发：重启续链、序号跳变、chain_prev/hash 不匹配、断尾或 attempt/outcome 顺序异常。
- 输入：审计链恢复策略、JSONL 格式和响应 requestId/action/outcome 契约。
- 输出：首次失败位置、可续写/停止判定和原生回归测试。
- 协作：结果交审计链恢复与响应代理；控制台只读门控由 incident readback 代理负责；不执行处置。
- 定义：`.cursor/agents/edr-native-audit-replay-verifier.md`。

## 集成与验证

- 检测保持 Event/RuleEngine/Alert 路径，未新增运行时协议或默认响应权限。
- 响应增加请求内部 callback，仍同步通过 ResponseServer 的现有真实模式和 executeMutex 门控；失败形成已有 snapshot_failed outcome。
- 自动 hash_unavailable 作为 follow-up 告警字段输出，不伪装成已下发删除。
- audit verifyFile 与 console writer 使用同一断尾判定；保留 legacyPrefix 兼容。
- EDR-003/EDR-003-KILL 降为 alert 后仍走原 Event→RuleEngine→Alert 路径；EDR-002 增加事件类型与映像 basename 约束；重复 ID 被拒且热重载保留旧规则。
- 规则热重载增加 SHA-256 内容指纹，mtime/大小不变的替换仍能触发解析；失败内容保留旧规则并在下一次内容变化后重试。
- 原生告警、incident、响应账本启动时逐行验链，支持连续 legacy 前缀并在链开始后拒绝混入旧记录；断尾、篡改和序号错误均停止打开。
- Reporter 的队列深度与丢弃计数通过健康心跳只读输出，主代理把告警 Reporter 注入心跳；指标线程不参与检测或处置。
- incident 四个只读路由在日志链损坏/断尾/不可读时返回 503；缓存的是同一份已验证快照，旧前缀以 legacy/mixed 显式标识。`verified` 只保证规范化记录链内部一致，既有解析器仍跳过空行，不能声称每字节认证。
- 文件删除受保护根来自实际 Windows 与 KnownFolder 位置；根查询失败时拒绝删除。受控 D 盘测试覆盖跨盘行为，真实非 C 盘系统安装仍未验。
- 新代理名称使用现有 `edr-...` 规范；frontmatter、职责、触发、输入输出与交接均有定义。
- 验证结果由最终控制台、原生测试和 README 门禁收口；详细命令见本轮实施计划。
