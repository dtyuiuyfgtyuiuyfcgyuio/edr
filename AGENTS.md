# AGENTS.md — 本仓库对所有 AI Agent 的强制约定

适用范围：`C:\Users\111\edr` 及其所有子目录。适用对象：**任何**在此工作区执行改动的 AI Agent
（Pi / Claude Code / Codex / Cursor / Copilot / Gemini CLI / Trae / CodeBuddy / Kiro / 其他）。

本文件是唯一权威副本。`CLAUDE.md`、`GEMINI.md`、`.github/copilot-instructions.md`、
`.cursor/rules/readme-sync.mdc`、`.kiro/steering/readme-sync.md` 均指向本文件，不要在那些文件里
写与本文件冲突的内容。

---

## 规则 1（硬性）：每次改动收尾必须更新 README.md

只要一次任务对本工作区产生了**任何**下列改动，收尾时**必须**同步更新 `README.md`，
不允许"下次再补"：

| 改动内容                                                             | README 必须同步的位置                          |
| -------------------------------------------------------------------- | ---------------------------------------------- |
| 新增/删除/改名 采集器（`user/collector_*.cpp`）                      | 功能特性、目录结构、配置说明（采集器开关）     |
| 新增/删除/改名 检测器（`user/*_detector.cpp`）                       | 功能特性（含 ATT&CK 技术号）、配置说明（检测器段） |
| 增删改 `rules/rules.json`                                            | 目录结构里的规则条数与 ID 区间、检测规则格式示例 |
| 增删改 `config/edr.config.json` 的配置键                             | 配置说明表格                                   |
| `user/main.cpp` 命令行参数、`--selftest` 行为                        | 使用示例、参数表                               |
| `CMakeLists.txt` 的构建选项 / 目标 / 测试注册                        | 安装与构建、常用构建选项、运行测试             |
| `driver/` 的驱动变体、IOCTL、事件队列参数                            | 架构概览、目录结构、构建内核驱动               |
| `console/server.js` 的 API 路由、鉴权角色、环境变量                  | 启动 Web 控制台、功能特性（控制台能力）        |
| 响应通道 / 隔离 / 自动响应的开关与安全机制                           | 启用真实响应操作、配置说明（响应段）           |
| `tests/` 新增测试套件或测试分组参数                                  | 运行测试、贡献指南（测试要求）                 |
| 新增/移除顶层目录或文档                                              | 目录结构、相关文档                             |

同时更新 README 末尾的生成日期行为当前日期。

### 收尾自检（必须实际执行，不能凭记忆断言）

```bat
node scripts\readme_sync_check.js
```

该脚本会重新扫描源码，核对 README 中声明的规则条数 / ID 区间 / 采集器与检测器数量 /
命令行参数 / 构建选项 / 控制台路由是否与实际一致，并检查 README 是否比源码更旧。
**退出码非 0 时不得声称任务完成**，先补 README 再重跑。

### 例外（唯一）

改动仅限下列**纯噪声**文件时不要求更新 README：构建/测试日志（`*.log`、`*.txt` 输出）、
`build*/` 构建树、`*.obj` / `*.exe` / `*.pdb`、`edr-native-*` 运行时产物、`vm_screenshot*.png`、
`.pi/` `.omo/` `.claude/` 等工具状态目录。除此之外一律要更新。

---

## 规则 2：README 的事实必须可验证

- 不要写"支持 XX"却没有对应代码路径；每条功能特性都要能指到 `user/` 下的实现文件。
- 数量（规则条数、检测器个数、ID 区间）一律**重新扫描后再写**，不要沿用上一版数字。
  并发会话下这些数字最容易过期（历史上已多次踩中，见 `CLAUDE.md`）。
- 破坏性能力（进程终止 / 文件隔离 / 主机隔离）必须保留免责声明与"默认 dry-run"说明。

## 规则 3：文档分工，不要重复

- `README.md` — 面向使用者：能力清单、构建、运行、配置、贡献流程。
- `CODE_WIKI.md` — 面向读代码的人：模块详解、事件字段、规则索引、ATT&CK 映射全表。
- `CLAUDE.md` — 工作区施工约定与踩坑记录（构建陷阱、并发会话教训）。
- 本文件 — Agent 行为约定。

改动涉及模块内部结构时，`CODE_WIKI.md` 也要跟着更新；涉及构建/验证坑位时写进 `CLAUDE.md`。

---

## 子代理编制（项目级 .cursor/agents/）

两个适配器当前均为 38 个角色（Cursor Markdown 与 Codex TOML）；通过 `py -3.12 scripts/agent_config_check.py` 校验 name、职责正文、模型与思考强度。Codex 角色显式使用 gpt-6-luna；当前会话的手动派发需同样显式指定模型，文件存在不代表会话已重新加载。

2026-10-03 新增角色交接如下。共享 CMake/main/native_tests/Event 字段由主代理串行接线；只读角色不得修改产品或执行真实响应。

| 子代理 / effort | 职责与触发 | 输入 | 输出与协作 |
| --- | --- | --- | --- |
| `edr-response-wire-contract-reviewer` / xhigh | 只读复核 IOCTL、响应帧、status/capability 变化 | common/driver、native/JS 协议与正反例 | 契约矩阵/首个失配/测试请求交 driver、response、audit 和 build-verifier |
| `edr-response-target-identity-reviewer` / xhigh | 只读复核树终止、PID 重用、文件删除/恢复的对象绑定 | 目标快照、创建时间、句柄、平台接口/fakes | 身份不变式/竞态反例/拒绝条件交 response、quarantine-evidence、reconciliation |
| `edr-console-ledger-scalability-specialist` / high | incident 查询上限、排序、分页、I/O 异常 | 验链 snapshot、API 参数、容量与最新状态样例 | completeness/排序/测试交 console-api；链算法归 audit，native ID 归 correlation |
| `edr-transport-reliability-specialist` / xhigh | Reporter 慢请求、溢出、ACK、重试与后续 spool | 队列项/容量/重试/接收端去重契约 | 稳定交付状态与丢失计数交 health/telemetry-loss；字段归 telemetry-contract |
| `edr-rule-validation-gate-specialist` / high | lint、历史 ID、评分区间和 CTest 门禁变更 | 生产规则、lint、覆盖分析、构建目标 | error/warning 策略/正反例/wiring_requests 交 rule-regression、integration-wirer、build-verifier |
| `edr-telemetry-replay-specialist` / xhigh | Event Log 重启、轮转/清空、bookmark 损坏 | 八个 Event Log collector、频道/record ID、续读/去重契约 | bookmark/checkpoint、重放/gap 测试交 telemetry-contract/loss；不接管 ETW/driver |
| `edr-agent-config-verifier` / high | 只读核对新角色、模型/effort、镜像、Git 分发/派发失败 | MD/TOML、AGENTS 路由、模型工具与忽略结果 | 实际解析/发现差异及验证限制交主代理/docs-sync/build-verifier |

| 子代理 | 职责一句话 | 触发（路径/关键词） | 上游输入 | 下游交付 |
| --- | --- | --- | --- | --- |
| `edr-detection-specialist`（`edr-detection-specialist.md`） | 遥测与行为检测器及规则设计验证 | `user/*_detector.cpp`、`rules/rules.json` / 检测逻辑、ATT&CK 映射 | `edr-rule-coverage-analyst` 的候选清单、`edr-driver-specialist` 的事件类型 | 规则 ID、严重度与触发条件给 `edr-response-specialist` 与 `edr-audit-specialist`；`wiring_requests` 给 `edr-integration-wirer` |
| `edr-response-specialist`（`edr-response-specialist.md`） | 响应通道与自动响应的安全集成 | `user/response_*`、`console/server.js` `/api/response/*` / 终止、隔离、playbook | `edr-detection-specialist` 的告警字段与严重度 | `requestId/action/outcome` 给 `edr-audit-specialist`；行区间约定给 `edr-console-api-specialist` |
| `edr-audit-specialist`（`edr-audit-specialist.md`） | 告警与响应证据链的审计 | `user/alerter.*`、`user/reporter.*` / JSONL、重放、证据只读 | `edr-detection-specialist` 的规则与证据源、`edr-response-specialist` 的 attempt/outcome | 审计字段约定与关联样例给主代理 |
| `edr-integration-wirer`（`edr-integration-wirer.md`） | 新检测器 9 点接线清单补齐 | `user/event_bus.h`、`user/config.*`、`user/main.cpp`、`CMakeLists.txt` / 新检测器接线、字段常量注册、dispatch 指针、CMake 目标补源 | `edr-detection-specialist` 的 `wiring_requests` | 接线清单与新增文件列表给主代理及 `edr-build-verifier` 验证 |
| `edr-build-verifier`（`edr-build-verifier.md`） | 构建验证与测试门禁 | `scripts/_wb_run_build.js`、`CMakeLists.txt`、`tests/*` / 构建失败、测试门禁、收尾验证、`0xC0000005` | 各子代理的待验改动 | 门禁结果与失败分流给主代理，阻塞未过构建的合并 |
| `edr-rule-coverage-analyst`（`edr-rule-coverage-analyst.md`） | 规则与字段及分值的只读覆盖率核对 | `rules/rules.json`、`user/event_bus.h`、`console/technique_config_map.js` / 死信核对、覆盖率、盲区、可达分值枚举、ATT&CK 空白 | `rules/rules.json` 与事件字段及检测器可达集 | 候选规则 ID 与分值带给 `edr-detection-specialist` |
| `edr-console-api-specialist`（`edr-console-api-specialist.md`） | 控制台非响应类查询 API | `console/server.js` / 控制台查询 API、分页、过滤、鉴权角色、`LIMITS` | `edr-detection-specialist` 与 `edr-audit-specialist` 的查询需求 | 非响应路由与分页鉴权能力，`/api/response/*` 行区间与 `edr-response-specialist` 互斥 |
| `edr-docs-sync`（`edr-docs-sync.md`） | README 与 CODE_WIKI 文档同步 | `README.md`、`CODE_WIKI.md`、`scripts/readme_sync_check.js` / 文档同步、特性清单、目录结构、`readme_sync_check` 失败 | 各子代理的 `doc_snippets` | 执行 `node scripts\readme_sync_check.js --fix` 直至为 0 后交付文档 |
| `edr-driver-specialist`（`edr-driver-specialist.md`） | 驱动与线格式及内核采集 | `driver/*`、`common/edr_event.h`、`common/edr_ioctl.h` / 驱动、IOCTL、内核回调、环形队列、线格式、`edrdrv` | 驱动侧新增事件与 TLV 需求 | 新事件类型与 TLV 标签给 `edr-detection-specialist`，接线点给 `edr-integration-wirer` |
| `edr-incident-correlation-specialist`（`edr-incident-correlation-specialist.md`） | 多告警归并与 incident 攻击链 | `user/correlation_engine.*`、`user/incident_store.*`、`console/incidents.js` / 事件关联、阶段评分、incident 回放 | 检测代理的规则 ID、战术、时间和实体字段 | incident ID 与持久化契约给审计代理，查询字段给控制台 API 代理；仅建议响应，不执行处置 |
| `edr-playbook-specialist`（`edr-playbook-specialist.md`） | 手动 playbook 步骤编排 | `console/playbooks.js` / 模板、步骤依赖、失败停止、人工执行 | 检测/incident 代理的可信输入字段，响应代理的动作契约 | 每步 requestId 和结果给审计代理；模板与停止条件给主代理 |
| `edr-audit-integrity-reviewer`（`edr-audit-integrity-reviewer.md`） | 只读复核审计链与响应记录完整性 | `console/audit_chain.js`、`user/response_server.*` / 篡改、断尾、重放、旧日志迁移 | 审计代理的格式和响应代理的动作状态 | 可复现的失败行号与反例给责任代理、门禁结果给主代理 |
| `edr-telemetry-contract-specialist`（`edr-telemetry-contract-specialist.md`） | 多来源遥测的事件字段契约 | `user/collector_*`、`user/event_bus.*`、解析器 / 字段缺失、来源、时间戳、去重 | 驱动代理的事件类型与 TLV | 标准事件形状给检测代理，归因字段给 incident 与审计代理，接线变更给 integration-wirer |
| `edr-quarantine-evidence-specialist`（`edr-quarantine-evidence-specialist.md`） | 文件隔离、sidecar 与回滚证据 | `user/quarantine_actions.*` / 路径、哈希、DACL、回滚、证据元数据 | 响应代理的授权请求与 requestId | 文件状态、哈希、sidecar 与结果给审计代理，清单字段给控制台 API 代理 |
| `edr-response-reconciliation-specialist`（`edr-response-reconciliation-specialist.md`） | 未知响应结果的只读核对 | `console/response_client.js`、`console/response_statuses.js` / outcome_unknown、传输断开、重复请求 | 响应/playbook 代理的请求上下文与审计代理的记录 | 矛盾记录给完整性复核代理，核对状态给控制台 API 代理，未决处置交主代理 |
| `edr-rule-regression-reviewer`（`edr-rule-regression-reviewer.md`） | 静态规则正反例与生产测试的只读复核 | `rules/rules.json`、`tests/native_tests.cpp` / 新规则、规则收紧、ATT&CK 映射 | 检测代理的规则 ID、事件样例与阈值 | 误报/漏报样例及测试行号给检测代理，通过结果给构建验证代理 |
| `edr-playbook-safety-reviewer`（`edr-playbook-safety-reviewer.md`） | 处置目标身份、步骤停止和 dry-run 门控的只读复核 | `console/playbooks.js`、`console/server.js` `/api/playbooks/:id/run` / 目标缺失、失败停止、未知结果 | playbook 代理的模板与响应代理的状态契约 | 复现 case/step/runId 给编排与响应代理，未知结果给响应核对代理 |
| `edr-audit-run-analyst`（`edr-audit-run-analyst.md`） | playbook 执行与原生响应审计的只读关联分析 | `console/server.js` `/api/response/audit`、`console/audit_chain.js` / runId、caseId、缺失 outcome | playbook 代理的步骤契约与审计代理的记录格式 | 冲突记录给完整性复核与响应核对代理，查询字段需求给控制台 API 代理 |
| `edr-telemetry-loss-reviewer`（`edr-telemetry-loss-reviewer.md`） | 只读评估采集、总线和上报丢失 | `user/event_bus.*`、`user/health_heartbeat.*`、`user/reporter.*` / dropped、collector 失活 | 健康计数、采集器摘要、规则数据源清单 | 受影响规则与时间窗给遥测契约和检测代理，关联缺口给 incident/审计代理 |
| `edr-audit-chain-recovery-specialist`（`edr-audit-chain-recovery-specialist.md`） | JSONL 断尾、续链和轮转恢复 | `user/alerter.*`、`user/incident_store.*`、`user/response_server.*` / 重启续链、损坏、大文件 | 完整性复核代理的损坏证据及审计格式 | 恢复/拒绝决策、状态和迁移影响给审计/响应代理与主代理 |
| `edr-preaction-evidence-specialist`（`edr-preaction-evidence-specialist.md`） | 自动响应前快照与审计顺序 | `user/auto_responder.*`、`user/response_actions.*` / capture_snapshot、树处置钩子 | 检测规则/告警、响应 requestId 与目标身份、审计 attempt/outcome 契约 | 证据路径/manifest/失败状态给审计与响应核对代理，只读字段给控制台 API 代理 |
| `edr-rule-action-safety-reviewer`（`edr-rule-action-safety-reviewer.md`） | 只读复核规则动作是否有足够证据 | `rules/rules.json` 的 `terminate`/`kill`/`delete_file` 或自动响应阈值变化 | 检测代理的规则字段/正反例、响应代理的目标身份和开关 | 动作降级或额外证据需求给检测/响应代理，审计状态给审计/响应核对代理 |
| `edr-system-path-policy-specialist`（`edr-system-path-policy-specialist.md`） | 实际 Windows 系统根与受保护路径策略 | `user/response_actions.*`、`user/quarantine_actions.*` / 非 C 盘、8.3、重解析点 | 响应请求与隔离 sidecar 契约、目标主机系统目录 | 接受/拒绝依据、跨盘测试和失败状态给响应/隔离/审计代理 |
| `edr-incident-readback-integrity-specialist`（`edr-incident-readback-integrity-specialist.md`） | incident 查询前的链完整性门控 | `console/incidents.js`、`/api/incidents` / 损坏、断尾、旧前缀 | 完整性复核结果、关联层 open/closed 格式与查询参数 | 可信度、首次损坏行与可用窗口给控制台 API、审计恢复及编排复核代理 |
| `edr-rule-reload-integrity-specialist`（`edr-rule-reload-integrity-specialist.md`） | 规则内容指纹与热重载回退 | `user/rule_engine.*`、规则文件更新 / 同元数据替换、解析失败 | 覆盖分析代理的规则变更清单、检测代理的格式约束 | 指纹/重载状态与旧规则保留证据给检测、审计和构建验证代理；动作变更交规则动作安全复核代理 |
| `edr-reporter-health-observability-specialist`（`edr-reporter-health-observability-specialist.md`） | Reporter/EventBus 丢弃与健康心跳指标 | `user/reporter.*`、`user/health_heartbeat.*` / 队列溢出、健康字段 | 遥测丢失复核代理的窗口、health/reporter 配置 | 只读计数契约与字段交 telemetry-contract、审计和构建代理；不改变检测/响应开关 |
| `edr-native-audit-replay-verifier`（`edr-native-audit-replay-verifier.md`） | 原生三类 JSONL 启动全历史验链 | `user/alerter.*`、`user/incident_store.*`、`user/response_server.*` / 续链、断尾、篡改 | 审计链恢复代理的策略、审计格式与 requestId/action/outcome 契约 | 首次失败位置、可续写/停止判定和回归测试交审计、响应及主代理；不执行处置 |
| `edr-behavior-baseline-specialist`（`edr-behavior-baseline-specialist.md`） | 行为基线 detector 与专属测试 | `user/behavior_baseline_detector.*` / 训练、污染、分值 | 配置/规则/事件字段契约与覆盖清单 | detector 与专属测试由本角色负责；config/rules/Event/main/CMake 仅提交契约和 wiring_requests，由主代理交对应 owner 串行修改；持久化证据交基线完整性复核 |
| `edr-baseline-persistence-integrity-reviewer`（`edr-baseline-persistence-integrity-reviewer.md`） | 只读复核基线 JSON 原子替换、外部临时文件、损坏与漂移拒绝 | `Save`/`Load`/`Serialize` 与并发保存回归 / 基线路径、格式、容量上限变化 | 基线代理的格式变更说明、损坏样例 | 失败行号与反例交基线代理，测试缺口交 build-verifier，共性话题交审计链恢复 |
| `edr-rule-lint-gate-specialist`（`edr-rule-lint-gate-specialist.md`） | 启动规则检查策略与专属测试 | 启动路径、现有 lint API / D06 缺口 | 生产规则与 `edr-rule-validation-gate-specialist` 的 lint 契约 | 启动策略、测试与 wiring_requests 交主代理；lint 实现、正式目标、历史编号、CI/CTest 归规则校验门禁代理；共享 main/CMake 接线由主代理串行完成 |
| `edr-console-query-streaming-specialist`（`edr-console-query-streaming-specialist.md`） | incident/审计查询的有界流式读取 | `console/incidents.js`、`console/audit_chain.js` / A06/A07 缺口、同步读阻塞 | 只读路由、LIMITS、完整性复核证据 | 读取策略交 console-api，分页契约交 ledger-scalability，阻断状态交 incident-readback |

协作流转：`edr-detection-specialist` →（`rule IDs/severity`）→ `edr-response-specialist` →（`requestId/action/outcome`）→ `edr-audit-specialist`；`edr-rule-coverage-analyst` → `candidates` → `edr-detection-specialist`；`edr-integration-wirer` 消费 `edr-detection-specialist` 的 `wiring_requests`；`edr-build-verifier` 为所有人做门禁收口，通过后 `edr-docs-sync` 再收尾 `README`；`edr-console-api-specialist` 负责非响应控制台路由并与 `edr-response-specialist` 按 `/api/response/*` 行区间协作；`edr-driver-specialist` 负责 `driver/` 与 `common/` 线格式并将新事件类型交 `edr-detection-specialist` 解析。

新增协作流转：检测代理交付规则 ID、战术和实体字段给 `edr-incident-correlation-specialist`；事件关联代理只生成 incident 与响应建议，`edr-playbook-specialist` 只在人工触发时按响应代理审核的动作契约编排步骤；每步结果交审计代理记账。`edr-audit-integrity-reviewer` 独立只读复核审计代理产物，并将可复现问题交回责任代理。

规则与健康完整性流转：`edr-rule-reload-integrity-specialist` 在规则内容指纹变化时确认原子切换与失败回退，把状态交检测/审计/构建代理；`edr-reporter-health-observability-specialist` 暴露 EventBus/Reporter 的只读队列指标，异常窗口交遥测契约、审计和 incident 代理，不直接触发告警或处置。`edr-native-audit-replay-verifier` 对原生告警、incident、响应账本逐行验链，并将失败行和兼容状态交 `edr-audit-chain-recovery-specialist` 与响应代理。

遥测与响应证据流转：`edr-telemetry-contract-specialist` 将跨来源的标准事件字段交检测/关联/审计代理；`edr-quarantine-evidence-specialist` 只处理经响应代理授权的隔离目标并交付 sidecar 与回滚结果给审计代理；`edr-response-reconciliation-specialist` 在 `outcome_unknown` 后只读对照原生与控制台记录，矛盾交完整性复核代理，未决处置交主代理，不自动重试。

规则与执行复核流转：`edr-rule-regression-reviewer` 在检测代理修改规则后复核正反例与生产测试；`edr-playbook-safety-reviewer` 在编排代理修改步骤后复核目标和停止语义；`edr-audit-run-analyst` 按 `runId → caseId/step → requestId` 对照 attempt/outcome，并把缺口交完整性复核代理。三者均只读，修复仍由对应实现代理负责。

缺口审查流转：`edr-telemetry-loss-reviewer` 用健康和丢弃指标标注检测不可用窗口；`edr-preaction-evidence-specialist` 在响应代理授权后核对“身份/策略→持久化 attempt→证据钩子→动作→outcome”的顺序；`edr-audit-chain-recovery-specialist` 消费完整性复核代理的损坏证据后决定安全续写或停止，并把状态交响应与审计代理。三者的产出由主代理合并进能力缺口清单，交构建验证代理复核。

本轮专责交接：`edr-rule-action-safety-reviewer` 对破坏性规则给出“仅告警/可评估处置/必须阻断”建议，检测代理负责改规则，响应代理核对真实门控；`edr-system-path-policy-specialist` 把实际系统根、拒绝理由和残余竞态交响应、隔离、审计代理；`edr-incident-readback-integrity-specialist` 把损坏文件的行号和查询阻断状态交控制台 API 与审计链恢复代理，编排代理不得将未经验证的 incident 当作处置依据。

2026-10-11 新增角色交接如下（行为基线与两项缺口收口）。共享 CMake/main/native_tests/Event 字段由主代理串行接线；只读角色不得修改产品或执行真实响应。

行为基线与查询流转：`edr-behavior-baseline-specialist` 只拥有 detector 与专属测试，配置、规则、事件字段及 main/CMake 只交契约和 wiring_requests，由主代理交对应 owner 串行接线；字段契约交 `edr-rule-coverage-analyst` 与 `edr-detection-specialist`，`edr-baseline-persistence-integrity-reviewer` 独立只读复核基线文件原子性、漂移与 fail-closed 加载并把反例交回基线代理。`edr-rule-lint-gate-specialist` 只负责启动检查策略、专属测试与接线方案；lint 实现、正式目标和 CI/CTest 由 `edr-rule-validation-gate-specialist` 负责，共享 main/CMake 接线由主代理串行完成。`edr-console-query-streaming-specialist` 只改控制台读取路径，窗口与不完整状态显式返回，链完整性 503 契约交 `edr-incident-readback-integrity-specialist` 保持。新角色的 effort 分别为 high / xhigh / high / high。
