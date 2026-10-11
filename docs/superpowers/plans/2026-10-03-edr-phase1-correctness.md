# EDR 第一期正确性与子代理集成 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复第一期 12 项现有路径和代理交付缺口，新增七个可复用协作角色，以反例测试验证集成。

**Architecture:** 延用 Windows C++17 的 Event/Alert、响应 attempt/outcome 和 JSONL 链，以及 Node CommonJS 控制台。子代理是项目开发角色，由主代理协调所有权，不加入端点生产运行时。共享文件串行修改，每个交付经过独立复核。

**Tech Stack:** Windows x64、MSVC 2022、Windows SDK 10.0.22621.0、CMake/CTest、Node.js 24、Python 3.12+ 标准库 tomllib（仅角色配置校验）。

**Spec:** [持续运行能力与子代理协作设计](../specs/2026-10-03-edr-continuous-operations-design.md)；[29 项审查清单](../../EDR_GAP_REVIEW_2026-10-03.md)。

## Global Constraints

- 状态为用户授权后的实施中计划；已落盘的类、字段、文件和目标由测试与审查单独验收，不以计划复选框代替证据。
- 本计划范围：F01/F02/F03/F07/F08/F10/F11/F18/F21/F22/F23/F24，共 12 个编号（F03 同时覆盖自动结果与 readiness）；用户已额外授权其余第二、三期可完成任务，使用独立职责分派继续推进。
- 所有实际 worker/reviewer 使用 `gpt-6-luna`，effort 为 `high` 或 `xhigh`，通过工具/原生配置显式设置。主代理设置保持当前值。
- C++ 沿用 `edr::`、C++17、现有命名与字段常量；Node 沿用 CommonJS 和 node:test。配置/规则格式与旧 incident ID 保持可读。
- 默认 dry-run；真实 terminate/delete/quarantine/isolation 不获得新增授权。反例使用 fake 平台、内存 transport、临时文件；驱动真实加载仅能在授权测试 VM 验证。
- 工作区为 master 上的脏基线，HEAD `da60dc7`；不得 reset/clean/stash、回退他人编辑、只复制 HEAD 到新 worktree 或 blanket commit。执行建议是在当前目录创建 `edr-phase1-correctness` 分支，保留全部已有修改；计划确认包含该执行选择。若同名分支已存在，先读其状态，不能覆盖。
- 本计划不自动提交或发布；每项记录精确 diff 与测试证据，防止把现有未提交修改带入提交。README 每项同步，最后更新 CODE_WIKI/CLAUDE 中实际变化。
- 先写反例并确认红灯，再修复、运行绿灯；既有失败与本次回归分开记录。安全软件阻止执行时保留日志并报告，不能绕过保护。
- 当前事实基线：505 规则/36 collector 文件/164 detector 文件/181 测试套件文件/47 路由，MD 27/TOML 24；最终重新扫描，不能写死基线为交付结果。

## Review Focus

1. x64/32 位调用方混用：终止请求固定 4 字节，短包/长包/零 PID 均拒绝，见 Task 1。
2. 已存在的宽继承 ACL 或安全 API 失败：真实权限收紧，失败不继续 append，见 Task 2。
3. 动作已执行但 outcome 未落盘：只报告审计未确认、不再次执行，pending readiness 阻断动作，见 Task 3。
4. 网络请求未结束时队列溢出：成功 ACK 不移除其他未发送项，失败重试同项，见 Task 4。
5. 200001 行才出现 close、1001 候选、相同时间：查询完整性独立于验链，四路一致拒绝，最新分页确定，见 Task 6。

## 所有权和执行顺序

| Task | 主责 | 文件边界 / 后续交接 |
| --- | --- | --- |
| 1 | driver-specialist + response-specialist 串行 | common/driver 与用户态各自修改；wire reviewer 只读复核 |
| 2 | audit-specialist | incident_store 与 ACL 回归；main 接线由主代理 |
| 3 | response-specialist | native 状态；console-api 串行接收状态契约 |
| 4 | 新 transport-reliability specialist | reporter 和测试；health reviewer 复核指标 |
| 5 | incident-correlation-specialist | correlation_engine 和现有测试 |
| 6 | 新 console-ledger-scalability specialist | incidents；console-api 串行接路由和 HTTP 测试 |
| 7 | 新 rule-validation-gate specialist | lint 与 tests；integration-wirer 串行接 CMake |
| 8 | 主代理 | 七角色、三个镜像、校验脚本；agent-config-verifier 只读复核 |
| 9 | build-verifier + docs-sync 串行 | 受影响集成验证与事实文档 |

先执行 Task 8，以便后续按真实定义派发；然后执行 Task 1–7，最后 Task 9。Task 8 的门禁仅检查角色事实，不提前要求尚未落地的生产能力。`CMakeLists.txt`、`tests/native_tests.cpp`、`user/event_bus.h`、`user/main.cpp`、`README.md` 均由主代理串行收口；worker 返回 wiring_requests，不并发修改它们。所有 worker 告知“你不是独自工作，不回退他人编辑”。

## 验证命令约定

PowerShell 在仓库根执行，各命令分别保存退出码。现有构建树为 `build-rules-closeout-0926`，VS 多配置需要 Release；配置仅在新增目标/源文件后重跑：

```powershell
cmake -S . -B build-rules-closeout-0926 -DBUILD_TESTING=ON -DEDR_IMONITOR=OFF
cmake --build build-rules-closeout-0926 --config Release --target edr_native_tests edr_driver_protocol_tests --parallel 1
ctest --test-dir build-rules-closeout-0926 -C Release --output-on-failure
npm test --prefix console
node scripts/readme_sync_check.js
git diff --check
```

`ctest` 使用 executable target 名解析实际路径；测试需要生产规则时显式设置仓库根工作目录。依据 Context7 查询的 [CMake testing 文档](https://cmake.org/cmake/help/latest/guide/tutorial/Testing%20and%20CTest.html) 与 [CTest -C 文档](https://cmake.org/cmake/help/latest/manual/ctest.1.html)。全量 CTest 在最终收口运行；任务中运行各自过滤组，避免重复全量测试。原有 native aggregate 某些场景需要受控子进程/权限，必须保留其授权边界和结果限制。

### Task 1：固定终止 IOCTL wire ABI（F01）

**Files:** Modify `common/edr_ioctl.h`、`driver/ioctl.c`、`user/response_actions.cpp`、`tests/driver_protocol_tests.cpp`；主代理接线 `CMakeLists.txt` 的 `EDR_DRIVER_SOURCES` 加入已有 `kill_process.c`，当前 ioctl 引用却未列入；README 同步驱动兼容说明。

**Interfaces:** 新增共享 C 可用 `EDR_KILL_PROCESS_REQUEST`，仅含 `UINT32 pid`；`EDR_KILL_PROCESS_REQUEST_SIZE=4u`。新增纯解码 helper `static __inline int EdrDecodeKillProcessRequest(const void* input, ULONG length, UINT32* pid)`，合法长度及非零 PID 返回 1，其他返回 0；使用字节拷贝读取以支持非对齐输入。现有 `DriverKill(uint32_t pid)` 签名保持；发送和消费均使用该类型和常量，驱动调用共享 decoder。内核仅在查找进程时转为 HANDLE，不能把 HANDLE 宽度当 wire 宽度。IOCTL code/access/method 保持现值。

- [ ] 写 `TestKillProcessRequestWireContract`：`sizeof==4`、pid offset 0、PID 0 拒绝、输入长度 0/3/5/8 拒绝、长度 4 接受有效 PID；断言共享类型确实被生产方和消费方采用。解析谓词使用共同常量，不能独立复制“4”形成伪闭环。
- [ ] 构建/运行 `ctest --test-dir build-rules-closeout-0926 -C Release -R '^edr_driver_protocol_tests$' --output-on-failure`，记录修复前失败证据；现有仅断言 sizeof(HANDLE) 的测试不算红灯证明。
- [ ] 按共享请求修复发送和读取；保留 caller/critical 进程拒绝。更新 wire 注释，明确旧 x64 驱动需同步更新，不能声称跨版本兼容。
- [ ] 重建同目标并重跑协议测试。wire reviewer 返回生产方/消费方/负包长度矩阵；真实驱动 IOCTL 未执行时单列限制。

### Task 2：IncidentStore 实际 DACL 与失败关闭（F02）

**Files:** Modify `user/incident_store.h/.cpp`、`tests/audit_chain_recovery_tests.cpp`；接线 `user/main.cpp`（仅错误可观测）；README/CODE_WIKI。

**Interfaces:** 保留 `bool IncidentStore::Open()` 和写入接口。新增 Windows `ProtectFileFn = std::function<bool(HANDLE)>` 及 constructor 最后可选参数 `ProtectFileFn protectFile = {}`，用于安全 API 故障注入；默认路径必须使用真实 handle DACL API。新增 `HANDLE m_aclHandle=INVALID_HANDLE_VALUE`，Open 至 Close 保持此 handle，不允许 FILE_SHARE_DELETE，防止保护后路径被替换再打开 append stream。

- [ ] 在现有恢复测试加入 `TestIncidentStoreProtectsNewAndExistingFile`：临时新文件和带宽继承 ACL 的既有合法链，GetSecurityInfo 验证 protected owner-only DACL（预期 SDDL `D:P(A;;FA;;;OW)`），写入仍可回读；对不可用保护函数断言 Open=false、记录计数和文件字节未增加。
- [ ] 加 `TestIncidentStoreAclFailurePreservesHistory`：包含坏链/断尾时既有 fail-closed 不变，关闭重复调用安全，未受保护文件不能进入 append。主代理新增 focused `--audit-recovery`（调用已有 `RunAuditChainRecoveryTests()`），运行 `build-rules-closeout-0926/Release/edr_native_tests.exe --audit-recovery` 记录红灯。
- [ ] SECURITY_ATTRIBUTES 实际关联 sd；以 READ_CONTROL/WRITE_DAC 和必要 append 权限打开 handle，对既存对象调用 handle-based SetSecurityInfo 并验证结果，保持 descriptor/handle 生命周期。保护成功后再恢复/打开链；非 Windows 原路径保留。任意保护或恢复失败关闭 handle，取消旧“继承 ACL fallback”。
- [ ] main 对 Open 失败沿现有日志路径明确报告 incident persistence unavailable，检测继续；重建并执行恢复测试，记录实际 ACL 查询而非仅文本检查。

### Task 3：自动结果审计状态与 readiness（F03）

**Files:** Modify `user/auto_responder.h/.cpp`、`user/response_server.h/.cpp`、`tests/native_tests.cpp`；接线 `user/event_bus.h`；Modify `console/response_client.js`、`console/server.test.js`、`console/playbooks.test.js`；Create `console/response_readiness.test.js`；README/CODE_WIKI。

**Interfaces:** 新增 `ResponseAuditState { bool available; bool pending; bool writable; }` 和 `ResponseAuditLedger::State() const`，在同一 mutex 快照。新增 `bool writeFailed_=false`：任意持久写入失败置 true，成功 Open 时重置；`available=(file_!=INVALID_HANDLE_VALUE)&&!writeFailed_`，`pending=pendingAttempt_`，`writable=available&&!pending`。该状态是已知账本状态，不预测未来磁盘写入成功。Readiness JSON 仍返回合法已认证观测响应 `status:'ready'`，新增 `audit:{available,pending,writable}`，`ok` 表示响应可解析而非动作获准。客户端接受历史无 audit 的 response，但本地真实动作前无此观测以既有 audit_failed 拒绝并说明 readiness 未验证；新 audit 非 bool 或矛盾组合拒绝。Readiness 返回 pending 可供 UI/reconciliation 观测，但真实 mutation preflight 在 `audit.writable!==true` 时拒绝，read-only isolation_status 不受此动作 gate 影响。

新增常量 `kAutoResponseActionStatus="auto_response_action_status"`、`kAutoResponseAuditWritten="auto_response_audit_written"`；`EmitFollowUp` 增加最后可选 `const std::string& actionStatus={}`、`const std::string& auditWritten={}` 参数。执行结果 auditWritten=false 时 top-level `auto_response_status='audit_failed'`，证据字段保留实际 result.status 和字符串 `'false'`；true 保留原状态和 `'true'`。保持手动响应既有 audit_failed 语义，不添加同义状态。

JS 新增并导出 `assertResponseAuditWritable(readiness)`：缺失/不可追加则抛 Error，`code='EDR_RESPONSE_AUDIT_UNAVAILABLE'`、`status='audit_failed'`、`httpStatus=503`；正常返回 undefined。server 的 terminate/quarantine/suspend/resume/delete/isolation 与 playbook 相应真实动作分支，在已有模式/能力检查后、执行调用前使用此 helper；HTTP 对该 code 返回 503，playbook 转为既有 audit_failed 停止结果。历史 dry-run fake 兼容保留，isolation_status 只读分支不调用 helper。新 readiness 格式本身的校验由 ResponseClient.readiness 完成，helper 不重复解析帧。

- [ ] 扩展 `TestAutoResponderGating`：fake terminate 和 delete 成功但 failOutcome，执行次数恰为 1，follow-up 为 audit_failed、actual status 保留、audit_written=false；成功日志不能仍表示已确认 terminated/deleted。
- [ ] 加 `TestResponseLedgerReadinessState`：closed、open、durable pending、恢复 pending、匹配 outcome 后状态分别正确；失败 outcome 不清 pending。测试不通过真实处置制造 pending。
- [ ] Node readiness 测试覆盖正确 bool、畸形/矛盾 audit、历史 response；HTTP 与 playbook fake 客户端覆盖 pending/unavailable/unverified 时真实 executor 调用 0 次、只读核对可继续、审计未知不自动重试；现有真实动作 fake readiness 加入正常 audit 状态后继续原路径测试。
- [ ] 运行 `edr_native_tests.exe --auto-response` 和 `node --test console/response_readiness.test.js console/server.test.js console/playbooks.test.js` 确認红灯，再实现上述 native 契约和串行 JS 接线。
- [ ] 重跑同命令至绿灯；wire/reconciliation reviewer 验证“可观测 ready”和“可执行 writable”有明确区分，所有真实 mutation preflight 消费同一 gate。

### Task 4：Reporter 稳定 in-flight 与有界缓存（F07）

**Files:** Modify `user/reporter.h/.cpp`；Create `tests/reporter_delivery_tests.h/.cpp`；接线 `tests/native_tests.cpp`/`CMakeLists.txt`；README/CODE_WIKI。

**Interfaces:** 新增 `using PostFn=std::function<bool(const std::string&)>`；constructor 最后可选 `PostFn postFn={}`，默认仍 WinHTTP。内部 `QueueItem { uint64_t id; std::string body; }`，单个可选 in-flight 加 deque pending。`cacheLimit` 为总未确认项上限（包含 in-flight）；QueuedCount 返回总数。满时优先丢弃最旧 pending；若仅有 in-flight 占满则丢弃新项；cacheLimit=0 则所有入队显式丢弃。仅显式丢弃增加 DroppedCount，失败 POST 不算丢弃，成功只清所发 ID。

- [ ] `TestReporterOverflowDuringSuccessfulPost`：容量 2，用 condition_variable 卡住 A 的 POST；入队 B/C，释放 A 后必须发送 C，且 dropped=1（B），QueuedCount 最终 0。禁止 sleep-based 时序断言，fake callback 控制进度。
- [ ] `TestReporterFailureRetriesSameIdentity`：A 第一次失败期间满队列，下一次必须仍 A；再发送保留 pending，无重复成功 ACK 删除。加容量 0/1、Stop、空队列指标边界测试。
- [ ] 接线 `RunReporterDeliveryTests()` 与 focused `--reporter-delivery`；先红灯后实现，网络请求在锁外，ID ACK 和入队修改在锁内。保留既有 backoff 1000→60000 ms 和停止语义。
- [ ] 运行新 focused 组及既有 `--telemetry-metrics`；文档说明计数包含 in-flight，耐久 spool 仍未实现。health reviewer 核对调用方不再把 in-flight 当已交付。

### Task 5：跨 engine/run incident ID（F08）

**Files:** Modify `user/correlation_engine.h/.cpp`、`tests/correlation_engine_tests.cpp`；README/CODE_WIKI。

**Interfaces:** 保留现有四参数调用，constructor 增加第五个可选 `RunIdFn runIdFn={}`，`using RunIdFn=std::function<std::string()>`。新增 `std::string m_runId`，enabled engine 默认 factory 用 BCryptGenRandom 生成 16 bytes 的 32 位小写 hex 标识；ID 为 `inc-<runId>-<sequence>`。随机源失败或 factory 返回非 32 位小写 hex 时构造抛 std::runtime_error，startup 对该失败报告并关闭 incident correlation；不退化为 inc-1，检测仍继续。新增初始化异常处理仅由主代理接 `user/main.cpp`。

- [ ] `TestIncidentIdsRemainDistinctAcrossEngineRestart`：同一 alert identity 分别在两个 engine 首次 ObserveAlert，ID 都非空且不同；同 engine 后续 alert 仍关联同 ID；写入同一临时 store 后两个 ID 均保留。
- [ ] 检查现有 inc-数字断言并改为语义断言；构造 disabled engine 不依赖随机源，已有 JSON/close/merge 测试继续成立。
- [ ] 主代理新增 focused `--incident-correlation`（调用已有 `RunCorrelationEngineTests()`），运行 `build-rules-closeout-0926/Release/edr_native_tests.exe --incident-correlation` 记录旧实现 ID 复用，再生成 run ID；factory 注入抛异常、空字符串、非 hex 返回，断言 enabled 构造失败而 disabled 不调用 factory，不能仅用无法触发的 catch 声称覆盖。
- [ ] 重建运行 correlation 测试；Task 6 Node fixtures 同时覆盖旧 inc-1 和新格式，禁止迁移/重写旧日志。

### Task 6：完整回放与确定性最新分页（F10/F11）

**Files:** Modify `console/incidents.js`、`console/server.js`、`console/server.test.js`；Create `console/incidents.test.js`；README/CODE_WIKI。

**Interfaces:** `loadIncidents(dataDir,options={})` 保持同步签名，新增返回 `completeness:{status:'complete'|'limit_exceeded',scanned,limit:200000}`；所有返回分支均提供该对象，integrity 保持原结构且不改链验链结果。导出既有 `MAX_RECORDS_SCANNED` 供边界 fixture 使用；不能通过测试参数偷偷降低生产 cap。恰好 200000 非空记录可 complete；只有发现第 200001 条非空记录才 limit_exceeded。超限返回 incidents=[]。`findIncident` 使用同一 empty 语义，HTTP 四路先验共享 helper 再查找。

候选全部排序后再 slice(maxIncidents)，排序为 lastSeen100ns 降序、id 按 JS 字符串码位升序稳定 tie-break。list 分页改为 `slice(offset,offset+limit)`；现有鉴权、过滤和 total 语义保持，maxIncidents 仍表示服务候选上限。

- [ ] `latest incident precedes capacity truncation`：1001 ID，maxIncidents=1 返回 case-1000；同时间 IDs 连续两次返回相同升序；legacy/new ID 都可读。
- [ ] `incident replay rejects a close beyond scan ceiling`：第 200001 非空行关闭已知 ID，断言 completeness limit_exceeded、incidents=[]、integrity 仍为真实链状态；恰好 ceiling 和空行不误报。
- [ ] 四路 HTTP（list/summary/detail/graph）超限均 503，body `{error:'incident replay incomplete',integrity,completeness}`，无 partial incident/summary 泄漏；missing/legacy/mixed/broken/unreadable 继续原语义。
- [ ] HTTP `limit=1&offset=0` 返回最新、offset=1 返回次新；reader/ingest 鉴权不变。先运行 `node --test console/incidents.test.js console/server.test.js` 记录红灯，再实施 helper 和串行路由接线。
- [ ] 重跑同命令。说明本期仍全文件同步验链、非流式索引，避免误标 F12 已修。

### Task 7：可运行规则 lint 门禁（F18）

**Files:** Modify `user/rule_lint.cpp`、`tests/rule_lint_tests.cpp`；Create `user/rule_lint_main.cpp`、`tests/rule_lint_test_main.cpp`；接线 `CMakeLists.txt`；README/CODE_WIKI/CLAUDE。

**Interfaces:** 复用 `LintRulesFile/LintRulesJson/FormatRuleLintReport`；CLI `edr_rule_lint <path> [--json]`，退出 0=无 errors（warnings 可存在），1=解析/读取/规则 errors，2=参数错误。两目标 `edr_rule_lint`/`edr_rule_lint_tests`；CTest `edr_rule_lint_tests` 及 `edr_production_rule_lint` 后者命令 target + 绝对 rules/rules.json 路径。

合法 ID 主规则维持 EDR-三位/SF-三位；历史合法 ID `EDR-003-KILL`、`EDR-314B` 采用精确 allowlist 并给 legacy_id warning，不泛化后缀正则。不放过空值、错位、重复 ID；新未知后缀仍 bad_id error。

- [ ] 扩展 `TestRuleIdCompatibility`：两个 legacy IDs 无 bad_id error、均 legacy_id warning；EDR-001/SF-001 合法，EDR-003-OTHER/EDR-314C/SF-1 拒绝，重复 legacy 仍 dup_id。保留现有 regex/score-band/enum 测试。
- [ ] wrapper 调用 `RunRuleLintTests()` 并捕获异常返回 1；CLI failure fixture 验证 missing path/bad JSON/dup ID 不返回 0。先构建仅 lint 目标并运行过滤 CTest 记录红灯。
- [ ] 实现兼容集合和 CLI，按现有 CMake 编译选项接两目标；不在 main 启动强行 lint，不改生产规则来压掉检查错误。
- [ ] 运行 `cmake --build build-rules-closeout-0926 --config Release --target edr_rule_lint edr_rule_lint_tests --parallel 1`、`ctest --test-dir build-rules-closeout-0926 -C Release -R 'edr_(rule_lint_tests|production_rule_lint)' --output-on-failure`。生产若存在真实 error，先逐条分类、修可确认缺陷；不能禁用门禁制造通过。

### Task 8：七角色、镜像与配置交付门禁（F21–F24）

**Files:** Create 七份 `.cursor/agents/<name>.md` 和 `.codex/agents/<name>.toml`（名字/effort 见 spec 表）；Create 缺失三份 TOML：`edr-rule-reload-integrity-specialist`、`edr-reporter-health-observability-specialist`、`edr-native-audit-replay-verifier`。Modify 现有 TOML model/effort 和三份过时 instructions、`.gitignore`、`AGENTS.md`、`scripts/readme_sync_check.js`；Create `scripts/agent_config_check.py`、`tests/agent_config_check_tests.py`；README。

**Interfaces:** Python CLI `py -3.12 scripts/agent_config_check.py [--root PATH] [--json]`，`scan_agents(root: Path) -> dict` 返回 `{cursorCount,codexCount,missingInCodex,missingInCursor,modelEffortIssues,metadataDrift,parseErrors}`，非空问题列表退出 1。Python 使用标准库 tomllib 真解析，不使用 regex 冒充完整 TOML parser。MD frontmatter name/description 及规范化 body 与 TOML developer_instructions 同文，TOML 显式 model/effort。

现有 24 TOML 全部设置 `gpt-6-luna`，只读/文档/接线角色 high，driver/response/audit/身份等安全边界 xhigh；七新角色严格用 spec effort。Markdown 模型说明是派发要求，不能声称它强制 Cursor 运行时模型。`.codex/config.toml` 主代理 model 不改。

README 脚本新增 `facts.agents`；Node spawnSync 依次尝试 Windows `py -3.12`、`py -3.14`，非 Windows `python3`/`python` 仅接受 3.12+，调用同一 Python checker。缺少合适 runtime 时给明确 problem/非零，不能静默跳过。README 写清该校验依赖及命令。仅放行 `.codex/agents/*.toml`，其他 `.codex` 状态维持忽略。

- [ ] Python 临时 root tests：missing mirror、name mismatch、非法 TOML、description/body drift、错误 model/effort、相同合法角色。先对当前目录运行 checker 确认缺三镜像/模型错误，再生成角色。
- [ ] 同步过时三个 instructions：audit-run-analyst、playbook-safety-reviewer、rule-regression-reviewer；所有 34 角色两适配器同文，不改原职责以掩盖差异。
- [ ] 每个新角色写职责、触发、输入、输出、owned files、禁止事项、现有模块/角色交接；AGENTS 添加路由/所有权表。readonly reviewers 不接受实现所有权。
- [ ] `py -3.12 -m unittest discover -s tests -p agent_config_check_tests.py` 与 `py -3.12 scripts/agent_config_check.py --json` 通过；README facts 显示双端 34、所有差异空。
- [ ] `git check-ignore` 验证 role TOML 可交付且 `.codex` 运行状态仍忽略。以新角色名做实际低影响只读派发：agent-config-verifier 校验配置、wire reviewer 对协议矩阵复核、其余实现角色随各任务派发；记录工具接受的模型/effort。若当前会话不能重新加载角色，使用显式模型工具派发并报告“文件已验证、原生自动发现需新会话验证”，不能以文件存在宣称已加载。

### Task 9：集成验证与事实收口

**Files:** Modify `README.md`、`CODE_WIKI.md`、`CLAUDE.md`、`docs/EDR_GAP_REVIEW_2026-10-03.md`、本计划/spec 的状态；必要时修复前述任务实际集成缺陷。

**Interfaces:** 沿用所有任务定义，新增功能状态只能根据运行证据由“待实现”改为“实现/验证/受限”。最终 findings 单独保留第二、三期未完成项，不将本期通过解释为 29 项全部解决。

- [ ] 全部独立 reviewer gates 完成后，对共享文件检查接线：Reporter/恢复/correlation suite 被真实运行、response audit 字段到 JS preflight 与 playbook、四个 incident 路由同一 completeness gate、两个 lint CTest 真实注册。
- [ ] 构建受影响 native 和新 lint 目标，运行 CTest、完整 console npm test、角色 Python tests/checker、README checker、git diff --check；记录命令、退出码、通过/失败/未执行，不能以旧 107/107 替代新增场景。
- [ ] 重扫事实数量与最新日期，更新 README/CODE_WIKI 的实际路径和失败语义、CLAUDE 的验证限制；检查文档链接和重复 role 名。
- [ ] 全范围独立只读 reviewer 使用 Luna xhigh，输出可定位 findings；如有正确性/安全问题先修复再跑受影响检查。对无法执行的 driver VM/权限场景保留限制，不关闭对应验证项。
- [ ] 最终给用户结构化优先级清单、七角色定义、实际已完成编号、验证结果和剩余项，链接上述文件。用户已随后授权继续全部可完成任务；按依赖推进后续分期，不重复请求本期边界确认。

## 主代理 self-review（2026-10-03）

- Spec coverage：12 个第一期编号逐项映射 Task 1–8，角色定义和 Task 9 有门禁；第二、三期明确未覆盖。
- Step scan：写红灯/验证/实现/绿灯均有可核查动作；共享文件与模型不留无主接口。
- Type consistency：audit 状态布尔与 auto Event 字符串区分；JS completeness 与 integrity 分开；候选排序和 HTTP offset 一致；Reporter 容量含 in-flight。
- Review Focus：五类失败已分配具体反例；真实驱动加载与角色自动发现证据不被静态检查替代。
- Proportion：以接口、边界和断言定义任务，不预写生产函数体。此为初始计划自审，用户随后已授权实施并继续全部可完成任务。

## 2026-10-04 持续执行检查点

Task 1–9 当前环境可完成的产品实现、交叉复核与验证已收口，后续分期的 F04–F06、F09/F29、F12–F17、F19、F25–F28 也已实际落地。原任务复选框是初始逐条验收设计，最终执行状态以本表及 [交付记录](../../EDR_DELIVERY_2026-10-04.md) 为准；未执行的驱动 VM、严格提升权限和角色自动发现仍保留环境验收，不通过批量勾选隐藏限制。

| 任务 | 最终状态 |
| --- | --- |
| Task 1 | ABI/协议回归与实际驱动编译链接通过；加载/Verifier 未执行 |
| Task 2–3 | 实际 DACL、审计/readiness、动作与 outcome 分离专项及聚合通过 |
| Task 4–5 | in-flight/重试/溢出/失败状态及 engine ID 专项与聚合通过 |
| Task 6–7 | 查询排序/完整性/异步资源边界、正式 lint 专项和全量通过 |
| Task 8 | 七新角色及三镜像补齐；9/9 配置测试、34/34 解析通过，工作代理均显式 Luna；原生试运行受项目层禁用/只读策略限制，未完成自动发现验收 |
| Task 9 | Release ALL/显式 driver 构建退出 0；续验 CTest 27 Passed/1 权限 Skipped/0 Failed；Node 142/142；独立新产物自测 13 行/13 ID；README/diff/link 结果见交付记录 |

F20 已由用户明确保留外部集成待办。详细剩余权限、真实遥测压力/轮转、TLS 代理部署与角色发现边界见交付记录。

续验补齐：三个 Luna 工作代理分别负责健康边界、生产投递/receipt/bookmark 组合与原生角色发现。前两项已完成实现/测试、互换只读复核与主代理最终聚合；后者严格区分静态配置、实际工具接受和子代理完成。原生角色试运行结果单独记录，不以 CLI 退出 0 或模型自行报告代替真实 spawn 证据。
