# EDR 可靠性与交付开发计划 · 2026-12-20

**目标**　确保模拟操作不会执行真实动作，响应结果能与审计对账，配置启用的检测可以实际到达，交付和发布结论有可复核证据。

**架构**　保留现有 Windows Agent、EventBus、规则引擎、原生账本和 Node 控制台。沿采集到告警、操作到审计、构建到安装三条路径修正契约，先用失败样本固定行为，再做小范围变更。

**技术栈**　C++17 / Win32 / WDK、Node.js / Express / MCP、PowerShell / Inno Setup、CMake / Ninja / CTest、Python 3.12。

**依据**　[审查报告与原始条件](../../EDR_PROJECT_REVIEW_2026-12-20.md)，基线 `codex@43675f1`。本计划取代[11 月 21 日计划](2026-11-21-edr-review-development-plan.md)的排期，保留其已有测试场景。已开始实施。下方进度表以已落盘代码、回归及待验项区分状态，原任务清单保留验收条件。

## 执行记录 · 2026-12-22

本次在原工作区增量修改，保留并行工作。以下记录不代表已签名或已发布。未勾选的原始清单作为最终验收检查表保留。

| 任务 | 已实施及验证范围 | 尚需验证或开发 |
|---|---|---|
| T00 | CI 检查所有字面注册，合并 13 项证据，补 Sysmon 离线探针、门禁篡改和严格跳过反例 | WDK 构建机端到端运行完整 CI |
| T01 | 六种动作绑定预期模式，逐动作能力门控，模拟派发矩阵及原生解析回归 | 管理员管道和新旧二进制交叉验证 |
| T18、T19 | 注册表写入以完整字段为单位限制长度，前端按钮以监听器传递数据。组包与 UI 模拟点击通过 | 内核四变体及 Verifier、真实浏览器回归 |
| T02、T03 | 保留文件句柄、摘要复核、线程增量回收和父映像保护，原生假平台测试 | 专用环境下复核使用中的文件和线程退出竞争 |
| T04 | 告警精确时间、删除身份状态、线程计数、隔离标志、手动请求丢包阶段和业务 ID。自动跟进区分未尝试写账，保留隔离和取证阶段 | 完整跨版本重启与 UI |
| T05–T07 | 三个检测器独立分派、严格顶层解析与取证兼容、阈值上界、实例窗口、RDP 地址和 18 条规则信号约束 | 将独立分派探针纳入持续门禁，补全局内存预算、弱身份可见性及全部信号组合 |
| T08、T09 | 文件操作身份、三态入队、采集器计数、批次停止、启动异常回收 | 运行覆盖页面，持续流和线程创建异常注入 |
| T10 | 写入互斥、启动流式验链和冷写预算，竞争写者测试 | 异常退出后锁文件需人工核查，长期容量与恢复时延未验 |
| T11 | 恢复告警去重索引，单条格式拒收持久化摘要并核对回执，Syslog 队列停止期限，双 Reporter 分类统计 | 请求体超限、批次拒收仍保留重试，诊断文件需运维归档。慢网与长时间离线待测 |
| T12、T13 | 分诊读取验链窗口，页面标注统计范围，MCP 分页和节点上限，服务端树总量和深度上限，原生树深度与 PID 生命周期 | 大规模库存压力及跨来源迟到记录验证 |
| T14 | Minifilter 回调、路径边界和 IPv4 校验，设备晚到重试、重连后策略重新确认与健康计数 | WDK 编译和真实设备重载验证 |
| T15 | 卸载移至用户确认后。模拟开机 Recover 保留维护状态，显式取消和接管通过 | 文件阶段完整回滚、Inno 编译和交互、VM 中断矩阵 |
| T16 | quick 要求 16 次持久化和投递，负例失败，延迟空值与停止时长可查 | 完整图负载、长稳、慢盘、网络故障、覆盖率 |
| T17 | 本机用户态回归 | 提权、重启、驱动、签名和发布门槛仍开放 |

12 月 22 日的构建与测试以 `dec22-final-build.log`、`dec22-final.xml`、`dec22-final-console.log` 为准。12 月 20 日的首次修复证据继续保留。

本次验收目录为本机的 `build-review-20261219-43675f1/`。复核以 `verified-final.log`、`verified-final.xml`、`final-console.log`、`fixed-maintenance2.log`、`provenance-local.log`、`review_current-after.log`、`review_prior-after.log`、`modes-after.log`、`window-after.log` 与 `nohit-after.log` 为准。初始审查日志按原名保留。

## 与并行计划的交接

工作区同时出现了[12 月 19 日计划](2026-12-19-edr-review-development-plan.md)。两份计划有交集，实施时按下表合并同一责任人的任务和验收证据，工时不相加。本文只对当前检出版本给出建议，不变更另一份计划的分支、发布或产品范围决定。

| 本文 | 并行计划 | 合并方式 |
|---|---|---|
| T00、T18、T19 | N00–N02、A1、A4、A10 | 共用基线和驱动、前端修复。新增模式门控 T01 同列最高优先级 |
| T02–T04、T13 | A5–A7 | 一套对象身份、线程恢复与进程树测试，补父映像、原生告警和业务 ID |
| T05–T09 | B1–B5、C2 | 共用实例、窗口、去重、配置和规则测试，补单开检测器、停止与健康归因 |
| T10–T12、T16 | A9、B6–B7、C1、C3 | 共用写者独占、查询和容量验收，补永久拒收、接收重启与零样本负例 |
| T14、T15、T17 | A2–A3、A8、D3、E1 | 合并驱动策略和现场验证，补卸载确认及开机恢复。分支回灌、发布流程、仓库清理仍由原计划单列 |

## 执行边界与顺序

主代理负责优先级、共享文件、接口冻结、进度跟踪、跨端回归与最终验收。专项代理按下表负责实现与测试，沿用本轮非 Luna 分工。涉及多模块时按任务分支评审，主代理串行合入 `user/main.cpp`、`user/event_bus.h`、`user/config.*`、`tests/native_tests.cpp`、`CMakeLists.txt`、`console/server.js` 和规则文件。后续执行可用 superpowers:subagent-driven-development 或 superpowers:executing-plans 逐项推进。

| 阶段 | 任务与依赖 | 交付与退出条件 |
|---|---|---|
| A · 先保护模拟操作 | T00、T01、T18、T19 当日并行，编号不代表先后。T01 先在本地固定失败用例，无需等待 CI 变更 | 模拟模式对真实或未知能力零派发，跨端版本不一致明确拒绝。驱动写入边界与前端事件绑定通过回归，基线能识别漏跑 |
| B · 修复高影响边界 | T02、T03、T05、T08、T10、T13、T14、T15 可在各自范围并行。先做 T02、T03、T05、T15。T04 等响应契约确定 | 身份、失败恢复、生产分派、安装取消和重启交接均有自动回归。每项独立评审 |
| C · 收口数据质量 | T06、T07、T09、T11、T12 按下表接续。T16 的快测负例可提前提交 | 告警、事件回执、审计、窗口和运行覆盖可对账。负载程序能拒绝零样本 |
| D · 验收候选版本 | T16 全图测量后冻结输入，T17 在隔离的 Windows VM 完成 | 本机、特权现场、发布资格各自有结论，证据对应同一构建和变体 |

总估计 **45–79 人日**，其中 T00–T16、T18 和 T19 合计 41–71 人日，T17 为 4–8 人日。估计含实现、同伴复核和专项测试，不含等待签名、VM 排队、产品决定和异常返工。可并行工时不直接换算为日历承诺。资源有限时首先关闭 T01、T18 和 T19，然后完成 T02、T03、T04 和 T15。生产发布仍需通过其余适用门槛。

| 任务 | 优先级 | 负责专项 | 前置任务 | 人日 | 所解问题 |
|---|---|---|---|---:|---|
| T00 | P2 | 构建与测试 | 无 | 1–2 | V04 |
| T18 | P0 | 驱动安全 | 无 | 1–2 | S01 |
| T19 | P0 | 控制台前端 | 无 | 1–2 | S02 |
| T01 | P0 | 响应与控制台 | 无 | 2–3 | R01 |
| T02 | P1 | 响应与隔离 | T00 | 1–2 | R02 |
| T03 | P1 | 进程响应 | T00 | 3–5 | R03、R04 |
| T04 | P1 | 响应审计 | T01、T02、T03 | 2–4 | R05、R06、R07 |
| T05 | P1 | 检测与配置 | T00 | 2–3 | D01、D03 |
| T06 | P2 | 行为检测 | T05 | 3–5 | D02 |
| T07 | P2 | 生产规则 | T05 | 2–3 | D04 |
| T08 | P1 | 遥测契约 | T00 | 2–3 | D05、D07 |
| T09 | P1 | 采集与健康 | T08 | 3–5 | D06、D07 |
| T10 | P1 | 审计与容量 | T00 | 3–6 | Q01、Q02 |
| T11 | P1 | 可靠传输 | T08 | 3–5 | Q03、Q04 |
| T12 | P1 | 查询、前端与 MCP | T10 | 2–3 | Q05、Q07 |
| T13 | P1 | 进程证据与 MCP | T00 | 2–4 | Q06 |
| T14 | P1 | 驱动与用户态 | T00，健康字段与 T09 协调 | 3–5 | K01、K02 |
| T15 | P1 | 安装维护 | T00 | 3–5 | V01、V02 |
| T16 | P2 | 性能与质量 | 快测依赖 T00，全图依赖 T04–T14 | 2–4 | V03 |
| T17 | 发布门槛 | 主代理与现场验证 | T00–T16、T18、T19 | 4–8 | V05 |

**每项交付规范**　先记录当前失败输入、预期和实际结果。已有函数可复用时先补调用层回归。新依赖优先选维护中的开源实现，核对许可证、Windows 支持、版本锁定及离线构建。失败时保留诊断，不静默截断、不放宽权限、不跳过完整性校验。每项评审记录负责人、实际变更、测试日志、失败项、跳过理由与可回退版本。发现已修复时只补缺少的验证证据。

**五个跨模块复核点**　能力探测后切换服务版本（T01），文件验证期间读取错误（T02），已发生隔离但后续取证失败（T04），远端提交后本机确认失败又同时重启（T11），计划维护重启恰逢开机恢复任务运行（T15）。这些场景都应早于正常路径验收。

## A. 基线与最高优先级

### T18　注册表事件组包的容量约束

- [ ] 用 `tests/driver_protocol_tests.cpp` 或专属离线用例对固定长度缓冲区进行边界测试。覆盖空名称、恰好容纳、超过容量、字符不完整、附加字段空间不足。用合成内存数据，不操作系统注册表。
- [ ] 调整 `driver/reg_notify.c`，复用已有受限 Unicode 复制和 TLV 规则，先验证可用空间再写入或做减法。首字段放不下时按明确契约拒收或标记不完整，不把截断路径当作完整证据。每条退出路径释放引用。复核 `CMakeLists.txt` 内核安全编译参数和 WDK 兼容性。
- [ ] 验收每个字段和最终总长度都在预算内，边界保护区保持不变，用户态解析能识别不完整数据。与 T14 共用代码时由驱动负责人串行合入，四变体编译和 Verifier 证据归 T17。

### T19　把控制台按钮数据与事件处理分开

- [ ] 在 `console/evidence_ui.test.js` 和 `console/system_status_ui.test.js` 增加端点标识、证据路径含引号、反斜线、非 ASCII、空值及超长值的渲染与点击测试。以假处理函数记录调用次数和参数，不连接真实处置。
- [ ] 修改 `console/public/index.html`，使用 DOM 文本节点、事件监听和受控数据引用。检查同一组件其他动态按钮，保留现有角色、确认和后端鉴权。
- [ ] 验收外部数据不出现在可执行属性中，显示及传参保持原值，重新渲染后单击只触发一次预期处理，未授权操作仍被拒绝。运行控制台套件与浏览器回归。

### T00　确认测试集合与来源证据

- [ ] 在 `tests/build_provenance.test.js`、`scripts/ci_gate_tests.ps1` 逐项移除、重复、篡改门禁记录，验证旧实现对遗漏项的行为。模拟缺 Python、缺 Node、普通权限和严格权限，检查注册清单。
- [ ] 让 `scripts/ci_windows.ps1`、`scripts/ci_gate_helpers.ps1` 和 `scripts/build_provenance.js` 共用带版本的必测清单。先覆盖现有 12 项，补 agents-tests 和 provenance-tests，加入 `tests/sysmon_live_probe_contract_tests.py`。旧清单可读但不能冒充新标准。CI 预检 CTest ≥3.21、指定 SDK、WDK 和工具完整性。
- [ ] 用 `ctest --test-dir $B -N --show-only=json-v1` 对比按配置维护的必测名称。缺项、重名、失败、证据不符均失败。严格模式两项原生用例不得跳过。将内部断言跳过也列入摘要，记录 27 条 lint 警告的 ID、类别及处置理由。

- [ ] 将 `driver/ob_notify.c` 引用的 `driver/protected_access.h` 纳入构建依赖检查。在独立构建树中验证头文件变化会重编对应对象，干净构建与增量行为一致。

### T01　让模拟模式在派发前生效

- [ ] 在 `console/playbooks.test.js` 和 `console/response_suspend.test.js` 使用相同假客户端，组合 terminate/suspend/resume、控制台开关、全局模式和逐项能力 real/dry_run/缺失。先固定 R01 的错误调用数 1。
- [ ] 统一 `console/server.js` 直接路由和剧本的逐动作判断。模拟请求遇真实能力只在本地记账，缺能力明确不可用，只有对应能力明确为 dry_run 才可调用支持模式约束的通道。真实请求还须满足证据、权限和账本可写条件。
- [ ] 在 `console/response_client.js`、`user/response_server.cpp` 约定版本化请求字段 `expected_mode`，由原生在动作前校验。新旧端混用或两次请求间服务重启时，未获双方明确支持的模拟请求保持本地，禁止降级后再发。保持全局和逐项开关原默认值。
- [ ] 验收假客户端对真实、未知能力的模拟请求均收到 0 次动作，匹配的模拟请求恰好 1 次并带业务 ID。注入 readiness 后模式变化，原生执行器调用为 0，后续步骤停止。已有同向配置和审计测试继续通过。

## B. 目标与审计一致性

### T02　文件内容和实际操作使用同一对象

- [ ] 扩展 `tests/native_tests.cpp` 的响应路径和身份用例，注入读取中断、同身份内容变化、对象切换、attempt 前后变化和路径策略拒绝。每个失败用例记录处置次数。
- [ ] 修改 `user/response_actions.h/.cpp`，复用 `user/quarantine_actions.cpp` 的保留句柄设计及 BCrypt。让同一受控句柄贯穿路径和身份验证、完整读取、摘要比较与执行。把 EOF 和读取失败分开，保留手动与自动请求各自的摘要要求。
- [ ] 验收不匹配或读错均为 0 次处置。已有 attempt 的失败有对应 outcome，保留原有系统路径和自保护拒绝。运行 response_identity、quarantine_restore 和自动响应相关用例。

### T03　进程树保护、线程部分结果与回滚

- [ ] 在 `tests/native_tests.cpp` 为线程枚举、打开、暂停和恢复增加可注入操作。覆盖已有外部暂停计数、部分成功、线程退出、进程复用、终止失败和恢复失败。另测根、子、孙三层的父映像保护和父身份不可核实。
- [ ] 调整 `user/response_actions.h/.cpp`，使用已核实根实例及父映像，配置保护时对无法验证的父实例跳过并记录原因。只撤销本次成功增加的暂停计数，清晰区分已请求、退出已确认、部分和未知。
- [ ] 验收完整成功要求全部符合条件的线程达到目标。失败后自有增量归零或有明确残留数量和错误。禁止盲目恢复其他暂停。被保护的子项与父实例不明项处置次数均为 0。将新的状态与计数交 T04 同批发布。

### T04　统一业务请求、原生告警和阶段结果

- [ ] 用 `tests/alert_chain_probe.cpp`、`console/audit_chain_native.integration.test.js` 生成真实告警并读回。已知创建时间用十进制字符串 `createTime100ns` 表达，保持 64 位精度。在 `user/alerter.cpp` 与 `console/server.js` 统一新增字段的序列化和归一化，保留旧记录可读。缺失、冲突或仅有事件时间时不得自动选择目标。
- [ ] 在 `console/response_statuses.js`、`console/response_client.js`、`console/server.js` 中增加独立原生夹具验证，确保两类 identity 状态可解析、可过滤。区分 readiness 与动作阶段，动作派发后无回包时响应、账本和查询都保留同一 requestId。只读核对，不自动重发。
- [ ] 在 `user/response_server.cpp`、`user/auto_responder.cpp`、`console/response_audit_semantics.js` 与展示端明确隔离、快照、线程和终止的各阶段状态。仅在成功持久化后报告写入。旧记录未记录的字段标为未知。
- [ ] 验收探测丢包业务调用 0 次且不报业务未知，动作丢包调用 1 次且可按 ID 查询。隔离成功再快照失败，重启后仍可看到隔离事实。用 `tests/response_stream_replay_tests.cpp` 和 `console/response_client.test.js` 核对新旧记录及部分失败停止。

## C. 采集和检测

### T05　生产分派与合法配置

- [ ] 在 `tests/detection_delivery_pipeline_tests.cpp` 使用生产分派入口，必要时仅将 `EventDispatchSink` 从 `user/main.cpp` 抽到 `user/event_dispatch_sink.h`，共享同一实现。分别单启三项、全关、带 SilverFox、ReportOnly，断言事件到规则的完整命中集合。
- [ ] 补齐外层条件，增加启用条件、准入和调用集合一致性检查。禁止靠强制开启另一检测器修复。验收三类正例在独立和共同启用时具有相同的目标规则命中，关闭负例均无误报。
- [ ] 在 `user/config.cpp`、`user/port_scan_detector.h/.cpp` 以同一容量约束校验，首选拒绝大于 256 的阈值，先统计旧配置影响并给迁移诊断。以 `tests/port_scan_detector_tests.cpp` 验证 5、20、256 可达，257、1024 明确拒绝且不更换旧生效配置。
- [ ] 复用现有解析器的键检查与原子提交。先列出受支持的非出厂键，审查[已有 schema 候选和约束](2026-11-21-edr-review-development-plan.md)。未知顶层键报告完整路径。用 `tests/detection_config_compat_tests.cpp`、`tests/triage_cli_tests.py` 固定启动严格、只读兼容和生产配置成功三个场景。

- [ ] 在 `tests/usb_collector_tests.cpp` 固定实际兼容行为，说明 usb_dedup_window_ms 已不抑制状态转换。快速插拔仍各有一条记录。

### T06　按实例和观察时间统计

- [ ] 在 `tests/detection_window_identity_test_main.cpp`、`tests/lateral_movement_detector_tests.cpp` 固定不同实例不合并、相同强实例可归并、旧记录迟到、缺身份、窗口边界和二次越阈。
- [ ] 针对 `user/c2_beacon_detector.cpp`、`ransom_burst_detector.cpp`、`port_scan_detector.cpp`、`lateral_movement_detector.cpp` 复用 DNS 强身份契约。只对需要的集合补逐观察过期、内部总量预算和驱逐计数，保留 PortScan 已有滑窗。
- [ ] 验收 10 秒窗口、阈值 3，1/7/13 不触发，1/2/3 触发一次，回落后可重触发。不同实例不继承标记。容量压力下不超过声明预算，驱逐、无身份、覆盖不完整均可查。

### T07　规则信号区分与 RDP 来源

- [ ] 先用 `tests/native_tests.cpp` 载入生产 `rules/rules.json`，逐组固定单信号、多信号、仅分数与分数边界的预期 ID 集合。将 EDR-119/130 的兼容用途另行核对。
- [ ] 复用 `user/reg_modify_detector.cpp`、`wmi_exec_detector.cpp`、`local_collect_detector.cpp`、`lateral_transfer_detector.cpp` 已输出的信号和分段。只调整有依据的谓词，保持历史 ID、动作和严重度，无授权不扩展自动响应。
- [ ] 用 `tests/rdp_chain_detector_tests.cpp` 从原始 XML 验证 `user/rdp_parser.cpp` 与 `user/rdp_chain_detector.cpp`。空地址和同一地址的等价文本不增加独立来源，两个有效来源才命中 EDR-301。生产 lint 零错误、无未解释的新警告。

### T08　事件接纳、去重与回执

- [ ] 在 `tests/event_delivery_tests.cpp` 和 `tests/telemetry_delivery_integration_tests.cpp` 写正常、挤掉旧项、拒绝本项、失败重投、同路径重建场景。分别使用真实 Sysmon 字段和无记录 ID 的其他来源。
- [ ] 在 `user/event_bus.h/.cpp` 增加显式接纳结果，区分三种状态，逐一迁移 Push 的调用方，保持原消费回执所有权。仅在来源、频道、记录代际及操作可证明相同的情况下归并。更新 `user/collector_runtime_health.h` 与 Sysmon、Security 等 trace。
- [ ] 验收不同记录先后到达 sink 两次，相同操作重投不产生重复副作用，失败未确认可重试。每次输入恰有一个最终回执，驱逐失败归旧项，拒收不得推进成功时间，bookmark 不越过失败记录。

### T09　采集器停止与实际覆盖

- [ ] 对 Security、TaskScheduler、WMI、Privilege、PowerShell、Defender、RDP 的 `user/collector_*.cpp` 复用 Sysmon 批次停止与超时复查策略。扩展 `tests/sysmon_collector_pull_tests.cpp` 的持续可读、空批、超时后再有记录、双频道公平性用例。
- [ ] 对报告列出的工作线程启动点注入第 1 个和中途创建失败，回收已建线程、订阅和句柄。核对 `user/main.cpp` 的启动失败归因、`user/health_heartbeat.cpp` 的状态和控制台覆盖页。
- [ ] 验收收到 stop 后至多完成当前批再退出，持续可读不会无限 join。区分配置未开、被 iMonitor 替代、无观测接口、已启动、已收到所需字段、发生丢失。用 `tests/collector_runtime_health_tests.cpp` 和 `console/server.test.js` 验证来源失活时页面不宣称完整覆盖。

## D. 账本、交付与控制台

### T10　共享目录单写者与有界恢复

- [ ] 在 `console/audit_chain.test.js` 和 `console/ledger_readback.test.js` 同步两个进程到首写之前。覆盖相同目录不同路径表示、进程退出、暂停后恢复、断尾和快照切换。记录旧实现重复序号的失败行。
- [ ] 在 `console/audit_chain.js`、`console/server.js` 中先确定写者所有权，再验链，再开放写入。评估[既有跨进程锁候选](2026-11-21-edr-review-development-plan.md)及 Windows 独占句柄。选型必须通过原持有者暂停后恢复时仍无双写的测试。复用 verifyFileStream，禁止请求首次写入触发全文同步读。
- [ ] 对 20 万条与 256 MiB 各做边界前后测试。验收第二写者在写前明确失败或有序串行，重启后序号连续。损坏账本拒写且保留原件。分开给出 4 GiB 保留、热查询和完整恢复范围，超过预算返回具体状态。先测内存峰值、启动时间和事件循环延迟，再决定是否扩展已有检查点。

### T11　确定性拒收、重放与停机清算

- [ ] 在 `console/ingest_reporter.integration.test.js` 和 `tests/reporter_ingest_probe.cpp` 增加 8192/8193 字符、原始对象和请求字节边界测试，之后紧接正常项。分别注入明确格式错误、凭据问题、限流、503、断开和 ACK 删除失败。
- [ ] 修改 `user/reporter.h/.cpp`、`user/reporter_spool.cpp` 与 `console/server.js`，把 Post 的布尔结果细分为已确认、临时失败、明确不可接受、待人工处理。统一生产者和接收端预算。明确拒收先持久化受控诊断再允许同队列向前，不当作成功，诊断写失败保持阻断。瞬时错误保留原 ID 和退避。禁止把所有 4xx 一律丢弃。
- [ ] 复用相同指纹从受信任的有界历史重建告警索引，核对来源、时间和事件。用 `tests/reporter_spool_tests.cpp`、`tests/syslog_forwarder_tests.cpp` 注入慢发送和进程停止，`user/main.cpp` 在停止后保留最终计数。
- [ ] 验收格式错误有证据且合法后继能送达，503 后只确认一次。窗口内两端重启重投不新增同来源同一告警，独立事件可见。测试指定停止期限，期末总数等于已确认、持久待发、未确认、已明确拒绝或放弃的互斥分类之和。分别报告 spool 开关和 Syslog 结果。

### T12　同一告警窗口与正确的 MCP 分页

- [ ] 在 `console/server.test.js`、`console/ledger_readback.test.js` 构造 10,000 和 10,001 条小告警，按规则找第 2 条。检查 activity、similar、单项和批量分诊及统计。再测超字节窗口、损坏、重启和查询期间轮转。
- [ ] 在 `console/server.js` 复用 verifiedAlerts、ledgerQueryGate 及时间线已有的完整性判断。批量请求构造一次 caseId 索引。窗口外返回明确不完整原因，受损时拒绝依赖证据的操作。更新 `console/public/index.html` 的窗口与统计说明。
- [ ] 在 `console/mcp/src/tools.mjs`、`console/mcp/README.md` 与 `console/mcp/test/server.test.mjs` 校准事件排序提示。验收可见且仍在同一快照的案件不会误报 404，三条乱序 incident 的 offset 0、1 分别返回最新、次新，工具文字与结果一致。

### T13　原生证据树与控制台树的边界

- [ ] 用 `tests/process_tree_observation_tests.cpp` 固定深度 0、1、5，未知根、环、长链、宽树、PID 重用、迟到 STOP 和既有进程初始化失败。复用进程库存，`user/process_tree_builder.cpp` 按实例建立关系并限制深度、节点、字节，区分未观察、已退出、驱逐和截断。
- [ ] 保留 `GetProcessTreeJson(pid,maxDepth)` 的调用兼容，在证据及消费者显示不完整原因。缺少后代信息时不得据此扩大动作范围。用 `edr_preaction_snapshot_tests` 固定快照结果。
- [ ] 在 `console/process_inventory.js`、`console/server.js`、`console/mcp/src/tools.mjs` 复用 hunt 的遍历预算，保留旧调用契约。验收深度 0 仅有根，环不会无限递归。MCP 的 max_nodes=1 对单根多子、多根都只返回一个节点且 truncated=true，库存驱逐单独标识。

## E. 驱动与部署

### T14　文件过滤契约和重连就绪

- [ ] `tests/driver_protocol_tests.cpp` 覆盖六种创建动作和不同低位选项，精确路径、后代、同名前缀兄弟路径、尾分隔符、大小写和规则索引。让测试与 `driver/policy.c` 共用 `common/edr_policy_engine.h` 的边界判断，防止测试与生产各用一套。
- [ ] 按报告所列 WDK 契约校正 `driver/minifilter_skeleton.c` 的动作解读与回调结果。保持监控、阻断独立及默认关闭阻断。复用 post-create 已有结果判断。离线通过后在专用 VM 逐一比较真实文件结果、返回状态、事件和规则索引。
- [ ] 在 `user/collector_driver.cpp`、`user/driver_policy_publisher.cpp`、`user/main.cpp` 将设备存在、可读、策略代际确认和自保护分开报告。扩展 `tests/driver_lifecycle_contract_tests.cpp` 注入首次缺席、迟到、重载、发布失败和停止。验收成功重连后确认当前策略，失败时明确降级，停止可中断重试。

- [ ] 统一用户态和内核对特殊 IPv4 地址的有效性判定。用同一组表格样本比对构建、验证、发布和拒绝行为，拒绝时不变更旧代际。

### T15　用户确认后的卸载与维护重启

- [ ] 在 `tests/installer_maintenance_tests.ps1` 复用模拟 SCM，插入 PrepareMaintenanceReboot → 驱动已停止 → 开机 Recover → 接管，覆盖 NONE/WFP、重复 Recover、显式取消、旧事务未交接即中断、接管校验失败。
- [ ] 修改 `packaging/windows/edr.iss`、`setup.ps1` 和 `maintenance.ps1`。初始化只预检，用户确认且允许执行后再改变系统对象。服务变更与文件阶段共同保留恢复依据，完成后才提交。明确计划等待、异常恢复、取消和接管四种语义。原快照在新事务持久化成功前保持有效。
- [ ] 验收交互取消后文件、服务、任务和启动类型无变化。计划内重启后驱动保持停止、日志仍在，显式取消恢复原状态。失败恢复可重入，成功只清理本事务。用 `tests/installer_package_tests.ps1` 和 `tests/installer_smoke_test.js` 检查实际载荷，VM 覆盖文件阶段中断和静默卸载。

## F. 性能与最终验收

### T16　让性能结果反映生产链路

- [ ] 修改 `tests/edr_pipeline_load_test_main.cpp` 和 `tests/fixtures/load-baseline.json`。先跑生产规则和仅 EDR-294 的同一 quick 输入，加入预期命中集合、非空延迟样本、停止后 Reporter 最终计数和停机耗时。零告警负例必须非零退出，空样本显示不可用。
- [ ] 在固定时钟、相同输入与规则下锁定 200 条输入对应的预期结果，本轮对照为 16 次落盘和 16 次投递尝试。规则调整需先核对期望。以同一候选二进制分别测 quick、基线 100/s × 1,800 秒、过载、离线、慢盘、停止。区别注入式发送、真实回环接收和完整生产分派。
- [ ] 基线要求总线无丢弃、无未解释的未确认项。过载下按原因守恒，报告 p50/p95/max、峰值内存、CPU、停机时间、队列高水位及硬件。预先冻结各环境资源预算，缺少预算时只报告测量值。用兼容 MSVC 的现有覆盖工具记录受改模块行与分支覆盖，列出未覆盖关键分支和工具限制。

### T17　按候选制品分层签收

- [ ] 对照候选源码校验 VM 载荷的规则、配置与哈希，拒绝无意混入旧快照。核对主机隔离允许端口的方向定义，分别测 IPv4/IPv6 入站服务、出站目的、管理地址及恢复，未经确认不改变已有方向策略。

- [ ] 主代理在 `scripts/ci_windows.ps1`、`.gitlab-ci.yml`、`scripts/build_provenance.js` 和[已有验收文档](../../EDR_BASELINE_ACCEPTANCE_2026-11-14.md)基础上建立清单。记录源码摘要、构建工具、配置、变体、载荷及各阶段哈希。每一变体使用自身对应的已验证制品，不借用其他构建结果。
- [ ] 本机门槛要求注册集合完整、0 失败、所有跳过有原因、lint 零错误、README 与代理配置通过。独立环境运行 iMonitor OFF/ON，管理员严格门禁要求响应管道和原生隔离恢复均通过。补跑受限的 junction 断言。
- [ ] 在可恢复 VM 运行 NONE、MINIFILTER、WFP、ALL 四变体，覆盖服务启动、驱动签名与加载、重启、Verifier、停止、更新、安装取消与中断、修复、卸载及管理连通性。核对隔离前后状态与恢复，保存事件和审计，复原现场。
- [ ] 发布负责人核对程序、驱动和安装器签名链、时间戳、制品对应关系及回滚记录。任何缺失保持 Production 阻断。分别出具本机、现场、发布三栏结论，不得以可构建取代现场通过。

## 执行命令与交接

以下为开发阶段可复用的用例入口。使用新的构建目录，在已配置的 x64 MSVC 开发者 PowerShell 中执行。先检查工具链，以实际 SDK 路径传参，SDK 与 WDK 分开核对。已有工作目录不做清理或覆盖。

```powershell
$B = Join-Path $PWD ('build-edr-check-' + [guid]::NewGuid().ToString('N'))
$Sdk = $env:WindowsSDKVersion.TrimEnd('\')
chcp.com 65001
cmake -S . -B $B -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_SYSTEM_VERSION=$Sdk" -DBUILD_TESTING=ON -DEDR_IMONITOR=OFF -DEDR_DRIVER_FEATURES=NONE
cmake --build $B --parallel 4
cmake --build $B --target edr_sysmon_live_probe
ctest --test-dir $B -N
ctest --test-dir $B -C Release --output-on-failure --output-junit "$B/ctest.xml"
$env:EDR_BIN = Join-Path $B 'edr.exe'
$env:EDR_ALERT_CHAIN_PROBE = Join-Path $B 'edr_alert_chain_probe.exe'
$env:EDR_INCIDENT_CHAIN_PROBE = Join-Path $B 'edr_incident_chain_probe.exe'
$env:EDR_REPORTER_PROBE = Join-Path $B 'edr_reporter_ingest_probe.exe'
npm.cmd test --prefix console
node --test tests/build_provenance.test.js scripts/syslog_verify_receiver.test.js
py -3.12 tests/sysmon_live_probe_contract_tests.py "$B/edr_sysmon_live_probe.exe"
powershell.exe -NoProfile -File tests/installer_maintenance_tests.ps1
py -3.12 scripts/agent_config_check.py
node scripts/readme_sync_check.js
git diff --check
```

每条命令均须核对退出码，任一非零先归因，后续命令成功不得覆盖失败。依赖按锁文件准备，Sigma 使用 `scripts/requirements-sigma-win-x64.txt` 的固定版本和哈希。完整 CI 还需具备 WDK 的构建机及隔离的严格权限作业。每次合入同步 README，内部接口变化更新 CODE_WIKI，新增构建陷阱记录到 CLAUDE。

**验收记录模板**　每项保存“任务号、负责人、来源问题、提交与摘要、红灯输入及日志、修复后正反例、门禁与跳过项、残余风险、回滚点、主代理复核结论”。状态依次为待开始、实施中、待复核、已验收。外部条件不足标注阻塞原因。默认保留旧账本、旧证据和数据，涉及不兼容的持久化变更先验证恢复。

**后置决定**　Tray 不纳入正式交付，保留独立的状态准确性复核。旧 PID-only 内核动作维持主路径停用。规则性能优化先看 T16 的热点证据。WebSocket 资源预算可并入后续容量评审。当前不启动大规模重构或扩展真实响应能力。
