# EDR Agent

面向 Windows 平台的端点检测与响应（EDR）原型：多源遥测采集 → 有界事件总线 → 行为增强 → JSON 规则引擎（MITRE ATT&CK 映射）→ 告警 / 上报 / 认证响应，配套本地 Web 控制台。

**539 条规则**（`EDR-001` ~ `EDR-546`，覆盖 250 项 ATT&CK 技术、13 个战术）· **36 个采集器** · **170 个检测器** · **10 个解析器** · **268 个测试套件源文件**。逐条评分与规则索引见 [`CODE_WIKI.md`](CODE_WIKI.md)。

> **免责声明**：安全研究 / 原型验证用途。进程终止、文件隔离、主机隔离具有破坏性，请在**隔离测试环境**中使用。终止、隔离文件、删除等响应动作默认 dry-run；主机隔离没有 dry-run 模式，只靠默认关闭的 `enable_host_isolation` 约束，打开后一经触发就真实下发 WFP 阻断规则。

**当前审查与计划（2026-12-20）**　[全面审查](docs/EDR_PROJECT_REVIEW_2026-12-20.md)和[开发计划](docs/superpowers/plans/2026-12-20-edr-verified-backlog.md)列出三项优先修复内容，涉及驱动注册表事件的容量检查、控制台按钮的数据处理和剧本模拟执行的模式校验。三项已落地代码和离线回归，现场状态见计划执行记录。Production 打包仍保持阻断。

[可靠交付基线计划](docs/superpowers/plans/2026-11-14-reliable-delivery-baseline.md)与[验收流程和证据边界](docs/EDR_BASELINE_ACCEPTANCE_2026-11-14.md)保留启动、生命周期、审计容量、响应、托盘及负载场景。用户态测试、驱动现场验证和发布资格分别记录。

**告警验链修复（2026-10-30）：** [AC28-01 告警范围已关闭](docs/AC28_01_INTEGER_ENCODING_2026-10-30.md)：新产品 selftest 13/13 条告警跨语言验链有效，单 tick 篡改仍拒绝，原生重启续链回归通过。历史不安全 number 链明确拒绝并保留原件；共享 Node 门控会拒绝当前 incident 的不安全整数链（查询返回 503），该条为 10-30 时点记录；incident 精确字符串与旧 response 兼容边界已由下述 10-31 收口及当前审查更新。

**审计协议与读侧信任收口（2026-10-31）：** R1/R2 批次落地：incident/stage `firstSeen100ns`/`lastSeen100ns` 统一为 uint64 十进制字符串（Node 侧 BigInt 排序，跨语言 probe 覆盖 2^53 两侧与 uint64 max）；旧 response 缺显式 requestId 的 outcome 双端一致拒绝（原件保留）；`console/verified_ledger.js` 使 `/api/alerts`、`/api/alerts/:caseId/timeline`、`/api/export/alerts`、`/api/response/audit` 从同一描述符快照返回 `chain_trust`/`completeness`/`snapshot`（附 `X-EDR-Chain-Trust` 等响应头），broken/unreadable/超预算一律 503 且不返回普通记录，timeline 锚定同一验证快照并显式标注 `unverified_sources:['events']`；可能派发到原生响应通道的 playbook 步骤（terminate/suspend/resume 的 dry-run 派发亦携带告警身份过管道，quarantine/isolate 按真实开关）在每个派发点强制 verified 证据，未验证返回 503 `untrusted_alert_evidence`（HTTP 摄取产生 legacy 记录，因此摄取来源的 playbook 派发会被阻断，属预期安全边界）。同一批次收口：进程索引 20000 实例有界淘汰（`process_inventory.js`，retained/evicted/truncated 对外可见）、狩猎预算落到真实读取字节边界并纳入轮转保留段、coverage 导出 format=csv 修正、四条 CSV 出口统一 csv-stringify `escape_formulas:true`（全部单元格按表格文本输出）、前端展示链信任/恢复完整性/摄取存储状态、MCP 迁移官方 SDK（同 id isError 响应与协议版本协商）、驱动注销失败契约（`driver/lifecycle_cleanup.h`，首错保留、producer 全部撤销后才销毁资源）、preaction 证据快照束、SDK submodule 化（`.gitmodules`）、同源构建清单（`scripts/build_provenance.js`）与 `.gitlab-ci.yml`+`scripts/ci_windows.ps1` CI 门禁。守门脚本同步修复（解析器计数正则、SF-* 规则误报）。

**R22 增量（2026-10-31 晚）：** 注册表回调热路径零分配化（E30-08）：`driver/reg_notify.c` 改用 `CmCallbackGetKeyObjectIDEx`（CM 管理键名缓冲，调用方零分配），兴趣过滤先于任何事件构建与分配执行，非兴趣键零分配退出；`edrdrv.sys` 四变体定义下链接验证通过。并发批次同日修复：`IOCTL_EDR_SET_POLICY` 访问位收紧至 `FILE_WRITE_ACCESS`（E30-09）、auto_responder 队列溢出丢弃告警补审计 follow-up（`queue_dropped`，E30-10）、response listener `CreateEventW`/连接失败经 `MarkListenerFailure` 显式记账（E30-10）。R11 审计分段：Node 侧镜像 `console/audit_segments.js`（与 C++ 契约测试共享 fixture，fail-closed 三态）与 C++ 校验器 `user/audit_segment_manifest.h` 已落地并过门禁，截至该历史批次生产接线尚未开始；当前三类原生账本及控制台分段读侧已接线，长期留存与恢复检查点仍开放，见本轮计划 T05/T06。R14 负载基线四场景全部实测留证（`.omo/evidence/r14-load-20261031/`）：baseline 1800s×100evt/s 双零丢弃（bus/reporter dropped=0，push p95 0.167ms、persist p95 6.7ms、RSS 峰值 17.7MB）；overload 300s×10000evt/s 总线 8192 满载淘汰 2,183,112 条（push p50 0.007ms）；disconnect 断连恢复留证；quick 由 CTest `edr_pipeline_load_quick_tests` 门禁覆盖。环境含并发构建负载，数值不作生产外推。

### 统一整改实施进度（2026-10-30）

当前工作区正在按统一计划实施；旧审查报告描述的是当时的快照，不代表本次整改已全部完成。Incident/stage 的 FILETIME 使用精确十进制字符串，原生写入、Node 验链与重启续链已有联调测试；历史不安全数值链保留原件并明确拒绝。响应链的哈希验证不代表动作成功或 attempt/outcome 配对已验证。

自动响应前证据包先写入并确认各文件，最后提交 manifest；失败时终止后续动作。回溯狩猎扫描活动及保留事件段，实际读取、扫描字节和窗口完整度分别报告。进程索引有 20000 实例上限；控制台提供存储恢复状态、覆盖缺口 CSV 与公式转义。MCP 使用锁定的官方 SDK，维持只读接口。

本地 SDK 子模块映射指向固定版本；上游要求另行取得许可证。GitLab CI 和安装来源清单仍需在目标 runner 和签名环境完成端到端验证。驱动注销失败终态、Sysmon EventID 9、特权隔离恢复与安装矩阵仍须分别取得现场证据；本地测试通过不等于现场验收通过。

---

## 2026-12-22 上报、采集与查询状态

- 控制台 `GET /api/process-tree?max_nodes=200` 的上限包含所有后代，最多返回 64 层。响应头 `X-EDR-Tree-Truncated` 表示查询发生截断，与库存驱逐分开显示。告警卡片标明统计窗口。

- 配套控制台可以对单条格式错误的上报返回持久化拒收凭据。Reporter 核对摘要后放行后续记录，拒收单独计数。控制台的 `ingest-rejections.jsonl` 保存摘要和诊断元数据，不保存报文正文。文件达到 16 MiB 后需归档，无法写入凭据时发送端保留重试。普通 400、未授权、413 和批量错误仍可能阻塞该通道。
- Syslog 停机默认最多再给队列两秒排空时间，已在发送的报文另受套接字超时限制。停机日志列出未确认及放弃数量。需要跨重启保留未确认记录时请使用 Reporter spool。
- 启用驱动采集后，设备晚到可重试，重新连接时会重新发布配置。健康计数分别显示设备已连接、策略已确认和累计发布错误。真实加载、重启和签名仍需专用环境验收。

## 2026-12-20 升级注意事项

- **控制台和 Agent 请配套升级。** 终止、挂起、恢复、删除、隔离文件与隔离恢复使用带预期模式的 v2 请求。旧控制台调用新版原生端时，未绑定模式的真实请求会被拒绝。模拟调用不会自动降级重试。部分线程结果会报告 partial_suspend 或 partial_resume。真实响应仍须显式开启，主机隔离例外见页首。
- Agent 现在拒绝未识别的顶层配置键。只读 `--triage` 仍兼容未来键。端口检测 `port_scan.min_distinct_ports` 允许 5–256。USB 的 `usb_dedup_window_ms` 仅保留配置兼容，状态切换不按时间抑制。
- EDR-416 至 EDR-433 同时检查分数和信号。例如 EDR-420 需要 `wmi_exec_signals` 包含完整的 `wmic_process_call_create` 信号。进程树导出限制深度、节点数和字节，截断或库存缺失不可当作无后代的证明。
- 共享审计目录写入竞争时返回错误。进程异常中断可能留下 `.writer.lock`，需确认所有写者退出并核验账本后再由管理员处理。不要按文件年龄自动清锁。大账本缓存失效时，超过 16 MiB 的同步冷写会拒绝，重启后流式复核。
- Windows CI 使用 CTest 3.21+，构建证明门禁版本为 2，要求 13 项完整证据，旧清单不作为新版发布证明。新增回归复用 `edr_driver_protocol_tests`、`edr_response_triage_tests`，前端事件绑定由 `node --test console/action_binding_ui.test.js` 验证。

## 功能特性

### 有界启动恢复（2026-10-28）

控制台启动时对 alerts/events/triage 复用尾读模块，每个账本最多恢复末尾 16MiB（另读至多 1 字节判定行边界），单行 512KiB，并保持原有记录数上限。仅恢复有提交换行的完整记录，截断、坏 JSON、非法 UTF-8 和字段不合法记录分别计数；`GET /api/stats.recovery` 区分 `complete` / `partial` / `missing` 并给出窗口预算。只有首次打开 ENOENT 表示缺文件；权限、短读、文件替换或读取期间变化会拒绝初始化，不展示为正常空历史。回溯狩猎同样不再把权限故障或目录路径误报为 missing_file。验证见[实施记录](docs/EDR_REMEDIATION_2026-10-28.md)，定向命令：`node --test console/recovery.test.js`。

### 摄取持久化确认（2026-10-28）

控制台 `/ingest`、`/ingest/falco` 和 `/ingest/events` 只有在 JSONL 写入、刷盘和关闭成功后才提交内存去重、查询和索引状态。打开文件前失败仍可重试；写入、刷盘或关闭结果不确定，或发现未以换行结束的旧尾记录时，该账本锁存 `recovery_required`，后续摄取返回 `503 code=ingest_storage_unavailable`，不删除或补写原记录。`GET /api/stats` 的 `ingest_storage.alerts/events` 返回状态及不含绝对路径的错误码；两个账本独立隔离。恢复前须停止实例并核验/修复账本，随后重启；不提供运行时绕过开关。原生 Reporter 保留未确认的 spool 项。实现及验证见[分阶段实施记录](docs/EDR_REMEDIATION_2026-10-28.md)。

定向验证：`node --test console/ingest_durability.test.js`；真实 WinHTTP/Reporter/spool 联调由 CTest `edr_ingest_delivery_integration_tests` 驱动 `edr_reporter_ingest_probe`，没有该探针时独立 Node 测试明确跳过，不算联调通过。

### Sysmon 生产订阅观测（2026-10-27）

`user/collector_sysmon.cpp` 保留生产 pull 订阅，常驻健康计数区分订阅、等待唤醒、`EvtNext`、复位和后续交付。设置 `$env:EDR_SYSMON_TRACE='1'` 后向 stderr 输出逐次 JSONL 诊断（默认关闭），包含本次运行标识、UTC、线程、查询/flags/bookmark 和原生 EventID/EventRecordID；不输出完整 XML。生产 callback 为 null，push callback 只用于独立现场对照。通用丢弃/交付计数与扩展计数同时保留。

手动工具 `scripts/sysmon_live_probe.cpp` 直接链接生产 collector，构建：`cmake --build <build> --config Release --target edr_sysmon_live_probe`（需 `BUILD_TESTING=ON`，不随默认构建运行，也不注册为 CTest）。在已具备 Sysmon 日志和读取权限的来宾中运行 `scripts/verify_sysmon_delivery.ps1`，先等待 pull/push ready 再执行显式指定的既有触发器，保存独立源查询、callback、生产 trace、完整健康快照和退出码；采集交付与 EDR-544 命中分别判定。工具不安装或重配置 Sysmon。使用命令和本机/来宾验收边界见[交付记录](docs/EDR_SYSMON_OBSERVABILITY_2026-10-27.md)。

专项验证：`ctest --test-dir <build> -C Release --output-on-failure -R "sysmon_collector_pull|health_snapshot|sysmon_raw_access|sysmon_parser_contract"`。探针离线契约与 PowerShell 5.1 runner 回归分别由 `tests/sysmon_live_probe_contract_tests.py` 和 `tests/sysmon_live_runner_tests.ps1` 执行，命令见交付记录；它们不连接真实 Sysmon 来源。真实生产断点仍须来宾同窗口复验，本机注入测试通过不代表现场恢复。

### 检测窗口、父进程实例与订阅交付（2026-10-25）

本批修复既有遥测和检测链路：Sysmon 拉取订阅区分超时与结果耗尽，增加订阅/拉取健康计数；端口扫描按每个端口的最近观察时间过期，并在活动集合降至阈值以下后允许新一轮扫描告警；PowerShell 下载执行关联隔离可靠的父进程实例。沿用原有 `enable_sysmon`、`port_scan`、`powershell_download_execute` 开关和 EDR-294 / EDR-300 规则，均不新增响应动作。实现与严格适用边界见[本批交付记录](docs/EDR_DETECTION_DELIVERY_HISTORY_2026-10-25.md)。

持久化回溯狩猎历史只返回经过验证的摘要字段，保留完整行边界上的有效记录，读取期间发生文件变化或短读时显式报错。新增独立测试覆盖实际生产 collector、检测器窗口/身份、原生 XML → EventBus → 生产规则以及历史读取契约。专项命令：`ctest --test-dir <build> -C Release --output-on-failure -R "sysmon_collector_pull|detection_window_identity|detection_delivery_pipeline"`。完整计划见[实施计划](docs/superpowers/plans/2026-10-25-edr-detection-delivery-history.md)；测试结果由交付记录单列，专项输入不等同 VM 现场验收。

### 原始磁盘读取与关联状态完整性（2026-10-25）

`enable_sysmon=true` 时订阅并解析 Sysmon 9 RawAccessRead（原生 Version 2），复用 `AUDIT_LOG`、`operation_type=SYSMON_RAW_ACCESS_READ` 和 `target_path` 保留读取进程与目标设备，EDR-544（T1006）仅记低级别日志。设备观测不表示读取了某个具体文件，也不独立证明凭据提取；备份、磁盘和取证工具也可能产生此记录。来源 Provider/Channel、版本、原生字段名、非零 PID 与可选 GUID 使用严格契约；提供方 PID 不作行为 PID，设备不写入 `file_path`，不补造进程父子关系。

所有已支持 Sysmon 家族现在统一拒绝值冲突的重复字段，完全相同的重复值保持可读。常驻事件 1–6 使用等价范围条件控制 XPath 开销，16 种可选开关组合均有 WinEvt 查询与订阅测试。AttackChainDetector 与 SilverFoxDetector 的退出事件退休逻辑增加实例及时间边界，避免迟到退出记录清除较新证据。

新增 `edr_sysmon_parser_contract_tests`、`edr_sysmon_raw_access_tests` 与 `edr_sysmon_raw_access_product_tests`（后者需 Python），覆盖 native XML、正反例、规则、总线/JSONL 和产品开关/脱敏。运行 `ctest --test-dir <build> -C Release --output-on-failure -R "edr_sysmon_|edr_behavior_contract_tests"`；现场采集仍依赖已安装且记录 RawAccessRead 的 Sysmon。详细实施、子代理分工与现场边界见[本轮交付记录](docs/EDR_RAW_READ_INTEGRITY_2026-10-25.md)。

### NTLM 凭据验证关联与磁盘 IOC 扫描（2026-10-24）

Security 4776 使用原生 Security-Auditing provider、Security channel 与 Version 0 契约。`user/ntlm_validation_detector.cpp` 按日志所属计算机与来源工作站分别聚合：60 秒内至少 12 次失败、5 个账户产生 EDR-542；达标后 120 秒内其中一个账户凭据验证成功产生 EDR-543（T1110.003，均 medium/alert）。配置 `ntlm_validation: {"enable": false}` 默认关闭，启用时还需 `enable_security_log: true` 及相应凭据验证审计策略。失败告警每来源冷却 300 秒，成功每账户每轮一次；最多 1024 来源、8192 失败观察及独立 8192 条记录去重缓存，容量淘汰在健康心跳中显示 `coverage_limited` 与累计计数。原始记录逐条交付；不把来源工作站当作 IP，也不从提供方 PID 推断行为进程。验证成功不等于已经建立登录会话。

`edr.exe --ioc-scan <目录> [--ioc-scan <目录> ...] --ioc-feed <feed.json> [--ioc-report <report.jsonl>] [--ioc-processes]` 执行一次只读扫描，不启动采集器或响应。哈希由独立头 `user/ioc_sweep_sha256.h`（FIPS 180-4 流式 SHA-256）计算，复用 threat_intel 的 JSON 结构、匹配 sha256 与 **pattern** 两类指标（`{"type":"pattern","value":"<2..512 位偶长十六进制>"}`，2026-10-25 增补）：feed 携带模式指标即自动启用内容扫描——同一遍读取在喂哈希的同时流式匹配字节模式（跨 64KiB 分块携带边界、非重叠前向，超限文件整体跳过不扫描），文件因 sha 命中或任一模式出现而入选，报告行带 `pattern_ids`（实际 sha256 仍然计算），stdout 汇总仅在 feed 含模式时追加 `pattern_indicators`/`pattern_matches`；`--ioc-max-files` 默认 20000、`--ioc-max-dirs` 默认 10000（范围均 1..1000000），`--ioc-max-mb` 默认 64（1..4096），深度固定 8。相对根目录按当前工作目录解析，默认跳过重解析点，UNC、设备路径及 I/O 错误显式计数。`--ioc-processes` 追加运行进程映像核查（Toolhelp32 一次快照，仅 `PROCESS_QUERY_LIMITED_INFORMATION` 打开，从磁盘对映像文件哈希、非内存扫描；>64MiB 映像记为 `too_large` 未验证项，pid 0 跳过，进程数上限 4096），报告行带 `kind:"file"`/`kind:"process"` 区分，stdout 汇总含 `processes_seen`/`process_images_hashed`/`process_matches`。标准输出包含匹配数、错误数和文件/目录上限标记；达到上限的部分扫描仍返回 0，参数、情报或报告输出失败返回非零。JSONL 报告在扫描后写出；不会自动隔离或删除命中文件。

新增正式测试覆盖原生 XML、订阅、总线、关联、生产规则、JSONL、产品开关以及真实 IOC CLI（`edr_ioc_sweep_tests`、`edr_ioc_sweep_cli_tests`、`edr_response_triage_tests`）。Sigma 导入管道另有 CTest 门禁 `edr_sigma_pipeline_product_tests`：六个内置样例经 `scripts/sigma_to_edr.py` 转换、`validate_edr_rule` 模式校验后合并，再由 `edr_rule_lint` 验收（0 错误、0 bad_id），并含不支持构造的负例与字节确定性检查。本轮隔离构建和验证范围见[能力扩展交付记录](docs/EDR_CAPABILITIES_2026-10-24.md)。

本轮隔离 Release 验收为 CTest 89 通过、1 权限跳过、0 失败（共 90 项），控制台 252/252、MCP 29/29。专项命令：`ctest --test-dir build -C Release -R "ntlm_validation|ioc_sweep|response_triage" --output-on-failure`；负载测试默认运行真实 60 秒，可单独调用 `edr_ntlm_validation_load_tests.exe rules/rules.json --evidence-dir <已有目录>`，CTest 使用独立的 2 秒 `--quick`。`sandbox-w11` 现场验收因当前令牌权限不足而未验证，独立离线测试不等同 VM 现场结果。

遥测：ETW（进程 / DNS / 网络 / 镜像加载）、Sysmon、iMonitorSDK、内核驱动回调、WMI、PowerShell 日志、任务计划、安全日志、注册表监控、USB、钩子（剪贴板 / 句柄 / 注入）等 36 个采集器。
引擎：自定义 JSON 规则子集（非 Sigma），`eq` / `contains` / `regex` / `not_regex` + `all` / `any`。情报：内置 SilverFox IOC + 自建情报源 `threat_intel`，支持 IPv4/IPv6 单地址与 CIDR 网段匹配、可选的 IOC 文件热更新与失败回退。
各检测器均默认关闭、独立开关，统一管道为「检测器打 `*_score` → 规则匹配」，判定阈值 **≥55 SUSPICIOUS / ≥75 MALICIOUS**（低于 55 不写 verdict）。

| 战术 | 代表能力（ATT&CK 技术号） |
| --- | --- |
| 执行 | PowerShell 编码执行 T1059.001、混淆 T1027、CMSTP T1218.003、mshta T1218.005、.NET 注册工具 T1218.009、MSDT T1203、间接执行 T1202、WSL T1202、WMI T1047、计划任务 T1053.005、隐藏窗口 T1564.003 |
| 持久化 | Run/RunOnce、IFEO T1546.012、辅助功能后门 T1546.008、COM 劫持 T1546.015、Winlogon T1547.004、启动目录 T1547.009、屏保 T1546.002、文件关联 T1546.001、服务路径 T1574.009/.010、ServiceDll T1574.011、服务恢复 T1037.004、DLL 搜索顺序 T1574.002、Office T1137、浏览器扩展 T1176、PS Profile T1546.013、启动/打印/时间提供程序 T1547.003/.012、Port Monitor 注册 T1547.010（EDR-148/512，REG_WRITE 双形状） |
| 提权 / 凭据 | LSASS T1003.001、NTDS T1003.003、DCSync、Kerberoast、AS-REP T1558.004、Golden Ticket、PtH、NTLM 中继、私钥 T1552.004、云元数据 IMDS 凭据窃取 T1552.005、UAC 绕过、PPID 欺骗 T1134.004、句柄守卫 T1055、LLMNR/NBT-NS/mDNS 投毒 T1557.001、网络提供程序 DLL 持久化 T1556.008、密码管理器库窃取 T1555.005 |
| 横向移动 | T1021、跨向量链路关联 `lateral_chain`、战役级 kill-chain 汇总 `correlation_rollup`（≥4 战术且分 ≥85 时投递 `INCIDENT_CORRELATED` 合成事件命中 EDR-443，T1078 / T1021）、工具投递 T1570、RDP 链 / 劫持、SSH T1021.004、命名管道 T1559 |
| 防御规避 | 事件日志篡改 T1070.001 / T1562.002（含 EventLog 服务停用 EDR-472/473）、AV 篡改 T1562.001、注册表安全面 T1112、时间戳 T1070.006、文件名伪装 T1036、MoTW 绕过、Control Panel 代理执行 T1218.002、`bcdedit bootstatuspolicy ignoreallfailures` 恢复抑制 T1490（EDR-471） |
| 发现 / 收集 | 主机画像 T1007 / T1012 / T1016 / T1018 / T1069 / T1082 / T1087、网络发现爆发 T1018 / T1049、本地收集 T1005、剪贴板 T1115、邮箱转发规则 T1114.003、邮箱委派权限 T1098.002、ARP 缓存投毒 T1557.002、口令策略侦察 T1201、事件日志枚举 T1654 |
| C2 / 影响 | C2 Beacon、DNS Beacon、DoH、外发 T1041、BITS T1105、勒索突发、卷影删除 T1490、磁盘擦除、挖矿、账户访问移除 T1531 |

平台能力：金丝雀蜜罐（T1083 / T1005）、健康心跳（含 EventBus 分发延迟观测 `dispatch` 组件：消费线程逐事件类型 QPC 计时统计 + 慢分发限频告警，见 [`CODE_WIKI.md`](CODE_WIKI.md) 附录 S）、ATT&CK 覆盖率报告（`GET /api/rules/coverage`）与 Navigator 图层导出（`GET /api/rules/coverage/navigator`，按技术输出覆盖规则数梯度）、安全响应通道、规则热重载（`rule_reload`，运行期按指纹原子切换规则集且解析失败不中断检测）、Web 控制台（triage / 狩猎 / 回溯 IOC 狩猎（含 Retro Hunt 操作页与重启后可查的持久化狩猎历史）/ 进程树 / 攻击链回放 / SOAR playbook 手动触发 / incident 只读页：统计卡、列表、详情、攻击链、分页与过滤，无处置按钮）、审计哈希链（`GET /api/audit/chain/verify`；JSONL 特殊字段如 `__proto__` 也参与哈希）、证据只读浏览、Ghidra 只读 MCP。incident 四个只读路由会对链损坏、断尾或不可读日志返回 503；缺文件返回空并标记 `missing`，旧格式标记 `legacy` / `mixed`。哈希链没有外部可信锚点，拥有文件写权限者可整体重算或截短链。控制台全部 JSONL 持久化（alerts / events / triage / playbooks / 审计 / incidents / retro_hunts）在读写两侧统一做 dataDir 包含校验（`console/path_guard.js`，回归测试 `console/path_guard.test.js`），路径逃逸一律拒绝；`/api/playbooks/:id/run` 等敏感路由维持 admin API key 鉴权。`edr.exe --triage [--out <dir>]` 一次性导出只读 triage 诊断包（脱敏配置 / 规则摘要 / 告警 / incident / 响应审计尾部 + manifest，**账本尾部仍可能包含敏感证据，注意分发范围**），布局与语义见下文「导出 triage 诊断包」。

### 回溯 IOC 狩猎（2026-10-24）

native 侧威胁情报检测（`user/threat_intel_detector.cpp`）只匹配未来事件；控制台回溯狩猎补上历史扫描。`POST /api/hunt/retro`（admin，body `{ iocs: [...], max_bytes? }`）以 IOC 集（`sha256` / `domain` / `ipv4` / `ipv6` / `cidr4` / `cidr6`，最多 500 条，规范化后查重：sha256 与域名转小写、IPv6 转规范压缩形、CIDR 主机位归零）流式扫描历史 `events.jsonl`，`max_bytes` 默认 32MiB、可调 10–512MiB，按完整行边界截断（字节上限处的残行不计入）。逐行匹配 `dst_ip` / `src_ip` / `ip` / `domain` / `query` / `host` / `sha256` 键（大小写不敏感，有界 JSON 游走：深度 6、每事件最多 512 键），域名命中精确匹配或子域后缀，CIDR 按二进制包含判定；返回逐行匹配（`ioc_id` / 行号 / 事件类型 / 时间戳 / 样本值截断 128 字符）。扫描走 `fs.createReadStream` + readline，每处理 4096 行通过 `setImmediate` 让出事件循环，使并发狩猎准入和其他 API 不被大账本解析长期延迟，受字节预算、墙钟超时（默认 10s）、500 条匹配上限、单行 2MiB（超限计 malformed 不解析）约束；文件缺失返回 `stopped_reason: 'missing_file'` 零结果，提前截断标 `truncated: true` 并给 `byte_cap` / `timeout` / `match_cap` 原因。并发上限 2，满载返回 `503 code=retro_hunt_busy` 与 `Retry-After: 1`；最近 20 次狩猎保留在内存环形历史，且每次狩猎追加一行摘要（不含 matches，含 `match_count`）到 `dataDir/retro_hunts.jsonl`，追加失败不影响响应。`GET /api/hunt/retro`（read）合并内存环形与持久化账本尾部（`console/retro_hunt_history.js` 只读最后 512KiB、仅解析以换行结尾的完整行、残行/坏行/缺 `hunt_id` 跳过、按 `hunt_id` 去重保最后一条，缺文件不算错误），内存优先，结果仍按新到旧排列、上限 20，每条带 `source: 'memory'|'history'`；`GET /api/hunt/retro/:huntId`（read）先查内存（完整结果含 matches，`source: 'memory'`），未命中回退持久化摘要（仅摘要无 matches，`source: 'history'`），未知 ID 404——狩猎历史因此可在控制台重启后保留。控制台 UI 提供 Retro Hunt 页签（`public/retro_hunt.js`）：IOC 文本框（`[prefix:]value` 语法，裸值默认 `domain:`）、32/128/512MiB 扫描上限、截断/停止原因横幅、匹配表最多渲染 200 行。所有响应只含 `events.jsonl` 基名，不回显服务器绝对路径。实现在 `console/retro_hunt.js` 与 `console/retro_hunt_history.js`（纯模块），回归在 `console/retro_hunt.test.js`、`console/retro_hunt_route.test.js`（含重启场景）与 `console/retro_hunt_history.test.js`。

### 采集覆盖与历史查询容量（2026-10-14）

本地账户采集分别跟踪本地用户和每个配置组；账户域之间独立分页、提交完整快照和保留旧基线。SMB 共享要求所有分页完整后才提交，完整空快照继续参与监控；失败快照不清空基线。监听采集分别跟踪 TCP/UDP 与 IPv4/IPv6 四张表，使用 `listener.address_family` 标注地址族，并以保存的进程上下文生成删除事件。Windows 防火墙规则采集对注册表快照设置枚举与字节上限，并校验读取前后的值数量和 FILETIME 版本；完整的 Missing 结果代表空集合，原始注册表值变化也会产生 modified。FIM 固定监控配置路径；`GetFileReputation` 在同一文件句柄上核验身份并计算 SHA-256，采集器据此比较大小和摘要。权限、读取、身份及超限失败保留基线，只有明确的文件/路径不存在才表示 Missing。FIM 的当前失败和超限文件会在采集器健康字段中标为未覆盖。新增 USB、关键进程与 hook 扫描可靠性：USB 按盘符区分 Failed/Missing/Present，元数据未知时保留既有身份，并以可靠的 8 位十六进制卷序列号变化表示同盘符替换；关键进程只在完整且有界的 Toolhelp 快照上推进缺席阈值；hook 扫描分别提交 IFEO 与 HKCU COM 完整基线。三者健康快照加入现有心跳，支持运行状态/失败覆盖观察；具备健康快照接口的采集器共 28 个，运行时按实际启动的组件报告。Stop 会等待已开始的同步源查询返回。

上述采集器沿用已有开关和轮询设置；USB 为 `enable_usb_monitor`、`usb_poll_ms`，关键进程为 `enable_critical_process_monitor`、`critical_process_poll_ms`、`critical_process_missing_threshold`、`critical_process_images`，hook 扫描为 `hook_scan.enable`、`hook_scan.poll_seconds`、`hook_scan.max_entries`。配置默认关闭，不新增配置键或检测规则。五条全历史只读查询（审计链验证及四条 incident 查询）在每个控制台运行实例内共享两个并发名额；鉴权和参数校验先执行，满载时立即返回 `503`、`code=ledger_query_busy` 和 `Retry-After: 1`，请求不会排队或共享缓存结果。

采集回归以 `edr_local_account_collector_tests`、`edr_local_account_native_read_tests`、`edr_share_collector_tests`、`edr_share_native_read_tests`、`edr_listener_collector_tests`、`edr_firewall_collector_tests`、`edr_fim_collector_tests`、`edr_usb_collector_tests`、`edr_critical_process_collector_tests` 和 `edr_hook_scan_collector_tests` 注册为 CTest；控制台准入回归位于 `console/query_gate.test.js` 与 `console/ledger_query_gate.test.js`。事件字段和健康边界见 [`CODE_WIKI.md`](CODE_WIKI.md) §5.1.1 与 §6.2；本轮正式验收见[采集器续接记录](docs/EDR_CONTINUATION_2026-10-14.md)。

2026-10-14 续接采集器可靠性工作记录与门禁结果见[续接交付记录](docs/EDR_CONTINUATION_2026-10-14.md)；该记录将主构建、完整 CTest、产品 selftest 与最终哈希核验保留为待填门禁，尚未报告通过。

2026-10-14 最终复核：隔离 Release 构建退出码 0；54 个 CTest 中 53 通过、1 个生产隔离恢复测试因权限不足跳过；控制台 182/182；启用配置 selftest 输出 16 条告警并包含 EDR-517/519，禁用配置输出 13 条告警；代理定义 38/38 且无配置问题，配置校验回归 9/9。续接时源码与 10-12 快照一致；收口仅清理两个测试文件的末尾换行并重编验收，最终 1073 个相关源码、配置、规则、测试和 agent 文件在构建及验收前后哈希一致。完整证据及权限/平台边界见[本阶段交付记录](docs/EDR_VALUE_EXPANSION_2026-10-12.md)。

新增行为检测（默认关闭，遵循统一 `*_score` → 规则匹配管道，见 `user/` 同前缀实现文件）：邮箱转发规则 `mailbox_rule`（T1114.003，`mailbox_rule_detector.cpp`，EDR-484/485）、LLMNR/NBT-NS/mDNS 投毒 `llmnr_poison`（T1557.001，`llmnr_poison_detector.cpp`，EDR-486/487，依赖 `enable_listener_monitor=true`）、网络提供程序 DLL 持久化 `netprovider_persist`（T1556.008，`netprovider_persist_detector.cpp`，EDR-488，REG_WRITE 双形状）、密码管理器库窃取 `password_vault`（T1555.005，`password_vault_detector.cpp`，EDR-489/490）、ARP 缓存投毒 `arp_poison`（T1557.002，`arp_poison_detector.cpp`，EDR-493/494，ettercap / bettercap / arpspoof 与 `arp -f` 静态表加载）、云实例元数据凭据窃取 `cloud_metadata`（T1552.005，`cloud_metadata_detector.cpp`，EDR-496/497，169.254.169.254 / 云元数据主机 / 令牌拉取形状）、邮箱委派权限滥用 `mailbox_delegate`（T1098.002，`mailbox_delegate_detector.cpp`，EDR-491/492；`-accessrights` / `-extendedrights` / `-grantsendonbehalfto` 取值只在该授予 cmdlet 自己的语句区间内解析——多语句中后随 `Remove-*` 携带的 FullAccess 不为早前 `Add-*` 背书，PowerShell 反引号续行按软空白处理）、GPP 组策略首选项凭据窃取 `gpp_password`（T1552.006，`gpp_password_detector.cpp`，EDR-500/501，Get-GPPPassword / gpp-decrypt / SYSVOL Groups.xml）、Control Panel 代理执行 `control_panel_proxy`（T1218.002，`control_panel_proxy_detector.cpp`，EDR-502/503，`control.exe` 驱动 `.inf` / 用户可写路径 `.cpl` 与 `Control_RunDLL` 形状）、隐藏本地账户 `hidden_user_account`（T1564.002，`hidden_user_account_detector.cpp`，EDR-504/505，Winlogon `SpecialAccounts\UserList` 写 0，REG_WRITE 双形状 + 命令面）、口令策略侦察 `password_policy_discovery`（T1201，`password_policy_discovery_detector.cpp`，EDR-506/507，AD 策略 cmdlet / `net accounts` / `secedit /export`；带 setter 参数的 `net accounts` 属改策略，归 `account_op`）、MSI 安装包滥用 `msi_package_install`（T1546.016，`msi_package_install_detector.cpp`，EDR-508/509，msiexec 安装动词 + 远程 URL/UNC 或用户可写路径的包）、事件日志枚举 `log_enumeration`（T1654，`log_enumeration_detector.cpp`，EDR-510/511，`wevtutil el` / `Get-WinEvent -ListLog` / 指名安全通道；`clear-log` / `cl` / `sl` / `qe` 刻意不匹配）。账户访问移除 `T1531` 由既有 `account_op` 检测器覆盖，55–74 分带新增 EDR-495（`net user /delete`、`/active:no`）；聚合分低于 55 的事件（如 50 分 `net user /active:yes` 账户启用）不写任何 `account_op_*` 字段。告警外发：`webhook` 段开启后，**所有落盘告警（含自动响应 follow-up 告警）**经告警落盘钩子（`alerter.cpp` 的 `SetSink` 监听器，参数与 `alerts.jsonl` 落盘行同文）转发到 `webhook_notifier.cpp`，以 JSON 信封 POST 到运维配置的 URL，每条恰好一次、不双份——有界队列满时丢最旧、失败**不重试**（只计数并限频记日志）、析构时有界冲刷；sink 跑在事件消费线程上，其异常被 Alerter 收口（首次失败记一条 stderr、此后静默但持续计数），不影响告警落盘；告警内容含主机名与完整告警 JSON，属敏感遥测外发，启用前请确认接收端与传输路径可信。

手动 playbook 现含 `ransomware-contain` 和 `suspend-investigate`；自定义步骤可选 `terminate`、`quarantine`、`isolate`、`unisolate`、`suspend`、`resume`。进程动作要求 PID 与创建时间，文件隔离要求路径与 SHA-256；告警或人工模板缺少目标身份时停止，不再补占位值。步骤失败或结果未知时停止后续动作，dry-run 步骤不能接续真实处置。执行返回 `runId`，管理员可用 `/api/response/audit?runId=<UUID>&phase=attempt|outcome` 按 `caseId`、步骤及原生 `requestId` 追查；控制台写入的响应审计现接续 SHA-256 哈希链，旧 JSONL 前缀保持可读。审计写入失败时停止执行。真实处置仍需显式开启相应响应开关，默认 dry-run。

## 架构概览

三层：内核驱动 `edrdrv.sys`（WDM 风格回调 + 环形队列）→ 用户态代理 `edr.exe`（C++17）→ Web 控制台（Node.js Express + WebSocket）。

```
采集层(36 采集器) → EventBus(8192 条 / 64 MiB 双预算, 超限分类淘汰计数) → 增强(AMSI / SilverFox / 行为评分)
   → RuleEngine(539 条规则) → 输出(本地 JSONL / 事件日志 / HTTP 上报) → 响应(命名管道, 默认 dry-run)
```

项目级子代理位于 `.cursor/agents/` 与 `.codex/agents/`：Cursor 38 个 / Codex 38 个，职责、触发条件、输入输出和交接约定见 [`AGENTS.md`](AGENTS.md)。本轮新增 `edr-behavior-baseline-specialist`、`edr-baseline-persistence-integrity-reviewer`、`edr-rule-lint-gate-specialist`、`edr-console-query-streaming-specialist` 四个角色（双端镜像已落盘，Codex TOML 显式使用 gpt-6-luna 和 high/xhigh）。角色文件存在不代表当前会话已重新加载；本轮实际协作使用显式模型派发。

配置门禁依赖 Python 3.12+ 标准库 tomllib：`py -3.12 scripts/agent_config_check.py --json` 检查双端集合、职责正文、模型及角色思考强度；`node scripts/readme_sync_check.js` 同样调用该校验，缺失/空目录、非法类型或不可用运行时不能静默通过。

## 目录结构

```
common/    用户态 / 内核态共享头文件（edr_event.h 线格式、edr_ioctl.h）
.cursor/agents/  项目级子代理（38 个；职责、触发与交接见 AGENTS.md）
user/      代理源码：main.cpp、config、event_bus、rule_engine、
           collector_*.cpp、*_detector.cpp、alerter / reporter / response_server / auto_responder、
           preaction_snapshot（响应前证据快照束）、
           host_isolation.cpp + host_isolation_rules.h（隔离策略 → WFP 阻断规则的纯模型）
driver/    内核驱动 edrdrv.sys（proc_notify / reg_notify / event_queue / lifecycle_cleanup.h 注销失败契约 / build_driver.bat）
rules/     rules.json（539 条，EDR-001~EDR-546）+ silverfox_ioc*.json + threat_intel.json
config/    edr.config.json 默认配置
console/   server.js / playbooks.js / incidents.js / response_client.js / retro_hunt.js / retro_hunt_history.js /
           verified_ledger.js（同快照验链读侧）/ process_inventory.js（有界进程索引）/ csv_export.js（escape_formulas CSV）/
           public / tray
           mcp/ 控制台只读调查 MCP（官方 SDK；见 console/mcp/README.md）
tests/     native_tests.cpp + *_tests.cpp；fixtures/（告警链历史字节夹具）
scripts/   验证 / 部署 / 签名脚本；build_provenance.js（同源构建清单）与 ci_windows.ps1（CI 门禁）；
           check_rule_lint_baseline.py + rule_lint_warning_baseline.json（规则 lint 告警基线门禁）；
           collect_cpp_coverage.ps1 / collect_portable_cpp_coverage.sh（C++ 覆盖率采集，仅做过语法校验）
           tools/  Ghidra + ghidra-mcp
docs/      有证据的 EDR 功能缺口清单与实施计划（含 EDR_AUTH_NETWORK_2026-10-23.md）
```

完整目录树见 [`CODE_WIKI.md`](CODE_WIKI.md) §3。

## 环境要求

Windows 10 / 11（x64）· Visual Studio 2022（MSVC v143，C++17）· Windows SDK ≥ 10.0.22621.0 · CMake 3.20+
可选：Node.js 18+（Web 控制台）、.NET SDK（托盘应用）、WDK（内核驱动）、ATL（iMonitor 采集器）。

## 安装与构建

```bat
:: 1) 环境：x64 Native Tools Command Prompt for VS 2022
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" amd64 10.0.22621.0

:: 2) 用户态代理 + 测试（NMake 生成器，与仓库 CI 一致）
cmake -S . -B build -G "NMake Makefiles" -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build

:: 3) 内核驱动（可选，需 WDK）——变体 none | minifilter | wfp | all
cd driver && build_driver.bat all            :: 输出 driver\out\edr_*.sys

:: 4) Web 控制台
cd console && install.cmd
```

构建选项：`EDR_IMONITOR`（`AUTO` 默认 / `ON` / `OFF`，`ON` 需 ATL）、`BUILD_TESTING`、`EDR_DRIVER_FEATURES`（`NONE` / `MINIFILTER` / `WFP` / `ALL`）、`CMAKE_SYSTEM_VERSION`。

GitLab Windows 门禁分别构建 `EDR_IMONITOR=OFF` 和 `ON`，ON 作业初始化锁定的 SDK 子模块。原生响应集成在非提权环境返回 CTest 跳过码 77。需要实际完成响应管道测试时，在隔离验收环境使用 `scripts\ci_windows.ps1 -RequireNativeResponse`，权限跳过将失败。

本地验收应使用新的 `-BuildDir`。在本地化 MSVC 工具链上，若 Ninja 的 `-t deps` 报告 C++ 对象没有记录头文件依赖，应在一致的控制台代码页下重新配置和构建。

> 改 `.h` 后 NMake 增量构建可能不可靠（中文环境 `/showIncludes` 漏依赖），若出现「构建正常但旧二进制异常」（`bad_alloc` / `0xC0000005`），先 `cmake --build build --target clean` 再完整重建。

## 使用示例

```bat
build\edr.exe --console                       :: 控制台模式（默认）
build\edr.exe --selftest --config config\edr.config.json --rules rules\rules.json   :: 自检
build\edr.exe --install-service && sc start edr                                     :: 服务模式（卸载 --uninstall-service）
```

| 参数 | 说明 |
| --- | --- |
| `--console` / `--service` | 控制台模式（默认） / Windows 服务模式 |
| `--install-service` / `--uninstall-service` | 注册 / 卸载 Windows 服务 |
| `--selftest` | 注入合成事件、验证规则命中后退出 |
| `--config <path>` / `--rules <path>` | 配置 / 规则文件路径 |
| `--redact=on\|off` | 敏感遥测脱敏（默认 on） |
| `--baseline` / `--sysinfo` | 生成注册表基线 / 打印环境信息 |
| `--triage --out <dir>` | 导出只读 triage 诊断包后退出（**配置已脱敏，账本尾部仍需控制分发范围**；详见下文） |
| `--ioc-scan <path>`（可重复） | 一次性 IOC 文件清查后退出，需配合 `--ioc-feed`；详见下文 |
| `--ioc-feed <feed.json>` | IOC 清查使用的威胁情报 feed（`threat_intel` 形状，只取 sha256 子集） |
| `--ioc-report <out.jsonl>` | 可选，逐匹配一行 JSON 写入报告文件 |
| `--ioc-max-files N` / `--ioc-max-mb N` | 清查文件数上限（默认 20000）/ 单文件大小上限 MB（默认 64） |
| `--help` / `-h` | 打印用法 |

### 导出 triage 诊断包（--triage）

```bat
build\edr.exe --triage --out D:\triage\host-a
```

只读导出，不写 / 不锁 / 不轮转任何运行时状态（建议代理停止后执行）。固定名文件集：

- `config.json`：代理配置副本；字符串值与敏感键按既有导出策略脱敏，manifest 标记 `config_redacted=true`。
- `rules_summary.json`：规则条数 + 完整规则文件的 SHA-256（规则原文不拷入包）。
- `alerts.tail.jsonl` / `incidents.tail.jsonl` / `response_audit.tail.jsonl`：三本账各取尾部 N 行（默认 1000）。
- `manifest.json`：每文件 sha256 / bytes / lines / missing，**最后写出**——没有 manifest.json 的目录是中断的导出，不得信任或分发。

缺文件标记 `missing` 并继续导出；`--out` 目录必须为空（与账本同目录放行，同名包文件拒绝覆盖）；tailLines 合法域 100..100000（当前 CLI 使用默认值 1000，无独立开关）。`--triage` 与 `--selftest` / `--baseline` / `--sysinfo` / 服务动作互斥，一次只允许一个动作。

### IOC 文件清查（--ioc-scan）

```bat
build\edr.exe --ioc-scan D:\data --ioc-scan E:\downloads --ioc-feed feed.json --ioc-report matches.jsonl
```

一次性只读扫描：迭代遍历每个根目录（不递归调用、受文件数 / 深度 / 单文件大小上限约束），对流过哈希的文件计算 SHA-256 并与 feed 中 `type:"sha256"` 指标比对，命中则输出文件路径、大小与命中的指标 ID 列表。重解析点（含目录）与 UNC 根默认拒绝，设备路径一律拒绝；权限 / I/O 失败计入错误并采样前 10 个路径。stdout 输出一行 JSON 汇总（`files_seen` / `files_hashed` / `matches` 等计数）；`--ioc-report` 指定时逐匹配一行 JSON 写入（文件会被截断重写）。退出码 0 表示扫描完成（与是否命中无关），2 表示参数或 feed / 报告路径无效。清查不读取配置、不进告警链、不执行任何响应动作；在目标主机上由响应方人工发起，报告含文件路径属敏感信息，注意分发范围。

### 启动 Web 控制台

```bat
cd console
set EDR_INGEST_API_KEY=<sensor-secret>      :: 传感器上报密钥
set EDR_READ_API_KEY=<operator-secret>      :: 分析师只读密钥
set EDR_ADMIN_API_KEY=<admin-secret>        :: 管理员处置密钥
npm start
```

默认监听 `http://127.0.0.1:8080`（`PORT` / `EDR_BIND_HOST` 可改）；演示可用 `console\start.cmd`（API key 经 `EDR_API_KEY` / `EDR_ADMIN_API_KEY` 环境变量提供，未设置时为免鉴权开发模式，脚本不再内置演示密钥）。证据目录由 `EDR_EVIDENCE_DIR` 决定（默认 `C:\ProgramData\EDR\evidence`），证据路由均为 `read` 以上鉴权且只读。

### 启用真实响应操作

响应动作默认全部 dry-run（仅审计日志）。主机隔离没有 dry-run 模式，只能手动触发，并受默认关闭的 `enable_host_isolation` 约束。启用步骤：

**主机隔离当前状态：** `user/host_isolation.cpp` 已实现 WFP 持久策略、事务及系统状态读回，不再沿用旧 netsh 全局阻断/仅内存状态实现。阻断规则只豁免回环流量与管理地址；`host_isolation_allowed_ports` 的例外 TCP 端口仅在入站层生效，出站层不按本地端口豁免，把 socket 绑到允许端口不能绕过出站阻断（规则模型在 `user/host_isolation_rules.h`，由 `edr_host_isolation_tests` 断言）。升级前已处于隔离状态的主机沿用旧的出站规则，读回时仍能识别并解除，重新隔离后才是新形态。管理通道、IPv4/IPv6、部分失败、崩溃/重启、绑定允许端口的实机阻断与解除隔离仍待同源 VM 现场验收；默认开关保持关闭。已有隔离后调整开关前应核对恢复入口，详见[计划 T07](docs/superpowers/plans/2026-11-07-edr-review-development-plan.md)。

```bat
:: 1) 生成 32 字节命令密钥
powershell -Command "$k=New-Object byte[] 32; [Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($k); [Convert]::ToBase64String($k) | Out-File response_key.txt -Encoding ASCII"
:: 2) config\edr.config.json 的 response_channel 段：enable / enable_process_termination / enable_quarantine
::    / enable_delete_file / enable_process_suspend / enable_process_resume 置 true，并设 command_key_file
:: 3) 控制台按需打开（缺一即回落 dry-run）
set EDR_RESPONSE_CHANNEL_ENABLE=true
set EDR_ENABLE_PROCESS_TERMINATION=true
set EDR_ENABLE_PROCESS_SUSPEND=true
set EDR_ENABLE_PROCESS_RESUME=true
set EDR_ENABLE_DELETE_FILE=true
set EDR_RESPONSE_COMMAND_KEY_FILE=..\response_key.txt
:: 4) 手动主机隔离：config 设 enable_host_isolation / host_isolation_management_ip / host_isolation_allowed_ports，
::    控制台设 EDR_ENABLE_HOST_ISOLATION=true；前端 Response 页或 Endpoints 行内按钮触发
```

> 仅监听本地命名管道（默认 `\\.\pipe\edr-response-v1`），仅允许 SYSTEM / Administrators，HMAC-SHA256 认证 + 命令密钥 + 重放保护。终止 / 挂起 / 恢复校验 `pid + createTime100ns` 并拒绝系统关键进程；删除文件校验 `path` + `sha256` 精确匹配，并校验 agent 自身及目标文件身份、实际 Windows / Program Files / ProgramData / Public 目录（含非 C 盘安装）；系统目录查询失败则拒绝删除。目标在审计 attempt 后被替换或新建会返回 `identity_changed` 且记录 outcome；隔离校验管理 IP 精确匹配。自动终止的快照写入在目标策略/身份核验和持久化 attempt 之后执行，失败会记录 `snapshot_failed` 并停止终止；自动删除缺少告警 SHA-256 时返回 `hash_unavailable`，不调用删除执行器。所有真实动作仍受现有显式开关控制，默认 dry-run；`outcome_unknown` 禁止盲重试。文件身份复核与最终删除之间仍有短暂并发路径竞态。
> 单项响应接口在控制台 dry-run 时，转发前核对 native 自报的 `delete_file` / `suspend` / `resume` 能力。为 `real` 时拒绝转发并记录 `local_only`，能力未知则返回 `native_not_ready`，确认为 `dry_run` 才转发。手动 playbook 也按具体动作校验。旧端不支持绑定时，模拟请求仅本地记账，真实请求拒绝。
> 只读远程排查动作 `triage_processes` / `triage_connections` / `triage_file`（实现 `user/response_triage.cpp`，协议解析 `user/response_server.cpp`）：仅读取进程快照（Toolhelp32 + `PROCESS_QUERY_LIMITED_INFORMATION`，扫描上限 4096、结果上限 200）、TCP/UDP 连接表（`GetExtendedTcpTable`/`GetExtendedUdpTable`，结果上限 512）与文件只读事实（`FILE_READ_DATA|FILE_READ_ATTRIBUTES` 打开，拒绝目录 / 重解析点 / 设备与 UNC 路径，>64 MiB 返回 `file_too_large`，绝不跟随符号链接；可选 `sha256` 为期望值并返回 `hash_matched`；可选 `patterns` 为 1..8 条十六进制字节模式（每条 2..128 hex，即 1..64 字节），在同一句柄上流式做**非重叠前向**内容扫描并返回 `pattern_hits`（仅命中>0 的条目、每条计数上限 1000，扫描 I/O 失败不毁掉哈希结果、改标 `pattern_scan_failed`），用于"有字节特征但没有哈希"的响应方场景）。三类动作在 dry-run 与 real 模式下都真实执行（只读，无破坏性），不写入除响应审计账本外的任何端点状态；attempt/outcome 审计记录沿用哈希链且不干扰破坏性动作的 pending 状态，账本写入失败不阻断只读查询（响应 `audit_written:false`）。响应体有界（15 KiB 预算，超出部分置 `truncated`）。控制台提供 `GET /api/response/triage/processes?max_results=N`（1..200，追加可选 `include_signature=true|false`——按路径对每个进程做 Authenticode 验签（WinVerifyTrust，每请求至多 100 次调用，超出与无映像路径的条目报 `not_checked`），词表 `trusted`/`unsigned`/`untrusted`/`expired`/`revoked`/`unknown`/`not_checked`，仅在开启时每行携带 `signature` 字段）、`GET /api/response/triage/connections?max_results=N`（1..512，不接受该参数）及 `POST /api/response/triage/file`（body 为 `{path, sha256?, patterns?}`），均需 admin API key 与已启用的响应通道基础设施；只读调用不依赖破坏性动作开关。原生不可用或执行失败返回 503，保留原生 `audit_written`；控制台仅审计摘要，追加失败另标 `console_audit_written:false`。动作词表纳入 `console/response_statuses.js`，`/api/response/audit?action=triage_*` 可按动作过滤。原生回归为 CTest 目标 `edr_response_triage_tests`（含模式扫描矩阵、跨 64KiB 分块命中、计数上限与扫描失败降级），客户端与路由回归由控制台测试自动发现；CTest 另有 `edr_response_channel_integration_tests`（需 node，经 `EDR_BIN` 指向构建产物）拉起真实 `edr.exe` 做命名管道端到端验证——管道 DACL 仅允许提权 SYSTEM/管理员客户端，非提权运行时该项探测后干净跳过。控制台 UI 提供 Remote triage 页签（2026-10-25，`public/triage_panel.js`）：进程表（可选 maxResults 1..200，默认携带 `include_signature=true`，渲染每行 `signature` 徽标——trusted 绿 / unsigned·untrusted·revoked 红 / expired·unknown 琥珀 / not_checked 灰）、连接表（可选 maxResults 1..512）、文件核查表单（路径 + 可选期望 SHA-256 + 可选十六进制模式文本框，客户端先行校验 1..8 条、偶长 2..128，原生拒绝状态映射为人话提示），表格渲染上限 200 行、API 字符串全量转义；纯辅助函数（模式解析、徽标配色、状态文案、FILETIME 换算）经受保护导出由 `console/triage_panel.test.js` 覆盖。

### 运行测试

AC28-01 告警跨语言回归：`ctest --test-dir build -C Release -R "alert_chain_cross_language|audit_recovery|alerter_durability" --output-on-failure`。目标 `edr_alert_chain_probe` 调用真实原生 writer，CTest `edr_alert_chain_cross_language_tests` 将该二进制传给 Node `verifyFileStream`，覆盖 2^53 两侧、不同低位、uint64 上界、Unicode/转义、跨进程续链及篡改拒绝。手工运行控制台全量时设置 `EDR_ALERT_CHAIN_PROBE` 为该构建产物的绝对路径（Visual Studio 通常在 `build\Release\`，Ninja 在 `build\`），否则该原生集成组显式跳过；历史字节夹具随源码分发并禁止换行转换。

```bat
ctest --test-dir build --output-on-failure              :: 全部（CTest）
ctest --test-dir build -R "directory_access|dcsync_audit|wmi_subscription|event_log_bookmark" --output-on-failure
build\edr_native_tests.exe                              :: 原生测试全量（用法见 --help）
build\edr_native_tests.exe --credential-detectors       :: 分组专项，可单独或组合使用：
::   --detection-rules  --response-path  --browser-extension  --auto-response  --named-pipe-abuse
::   --clipboard-theft  --powershell  --startup-watch  --gap-only
::   --reporter-delivery  --audit-recovery  --incident-correlation  --response-identity  --response-replay
py -3.12 -m unittest discover -s tests -p vm_probe_tests.py -v   :: VM 探针回归（外部 VM 调用 mock，本机 CMD 边界实测）
py -3.12 -m unittest discover -s tests -p vm_login_tests.py -v   :: VM 登录键盘注入回归（外部进程 mock）
py -3.12 tests/sigma_to_edr_tests.py                    :: Sigma→EDR 转换器单元测试（stdlib 即可；安装 PyYAML 后自动启用端到端 YAML 用例）
py -3.12 scripts/check_rule_lint_baseline.py --baseline scripts/rule_lint_warning_baseline.json -- build\edr_rule_lint.exe rules/rules.json --json
                                                         :: 规则 lint 告警基线门禁：出现新的（规则 ID、告警码）即失败
cd console && npm test                                  :: Web 控制台测试
```

控制台测试依赖通过 `npm ci --prefix console` 安装（包含开发依赖）。HTTPS 回归复用锁定的 `@peculiar/x509@1.13.0` 与 Node WebCrypto，每次异步生成一次性 localhost/127.0.0.1 证书和私钥，验证受信握手、角色鉴权和不受信证书拒绝；兼容 Node 18+，测试身份不用于部署。VM 登录与探针回归运行 `py -3.12 -m unittest discover -s tests -p "vm_*tests.py" -v`，替换外部 VM 调用，CMD 边界用例仅操作主机自有临时目录。登录保留可打印 ASCII 的大小写及标点，使用 en-US 键盘映射；探针查询来宾实际 TEMP，以唯一文件名和内容标记拒绝旧结果。现场验证边界见[本次续接记录](docs/EDR_CONTINUATION_2026-10-24.md)。

## 配置说明

优先级：**命令行 > 配置文件 > 默认值**。完整默认值见 `config/edr.config.json`，逐段字段见 [`CODE_WIKI.md`](CODE_WIKI.md) §11.3。

| 配置段 | 关键字段 | 说明 |
| --- | --- | --- |
| 采集器开关 | `enable_proc_etw`、`enable_reg_watch`、`enable_sysmon`、`enable_security_log`、`enable_net_etw`、`enable_driver_collector`… | 各数据源独立开关 |
| 增强模块 | `amsi`、`silverfox`、`behavior_enrich`、`file_reputation` | 检测增强与文件信誉 |
| 行为检测器 | `c2_beacon`、`obfuscation`、`eventlog_tamper`、`ssh_abuse` 等（统一含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`） | 均默认关闭；部分依赖 `enable_security_log=true` |
| 行为检测器（2026-10-02 批次） | `mailbox_rule`、`llmnr_poison`、`netprovider_persist`、`password_vault`（各含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`，默认 `false` / 55 / 300 / 1024） | 均默认关闭；`llmnr_poison` 依赖 `enable_listener_monitor=true` |
| 行为检测器（2026-10-03 批次） | `arp_poison`、`cloud_metadata`、`mailbox_delegate`（各含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`，默认 `false` / 55 / 300 / 1024） | 均默认关闭；`arp_poison` 走命令 / 脚本面，`cloud_metadata` 覆盖云 IMDS 凭据窃取，`mailbox_delegate` 覆盖邮箱委派权限滥用 |
| 行为检测器（2026-10-03 第二批） | `gpp_password`、`control_panel_proxy`（各含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`，默认 `false` / 55 / 300 / 1024） | 均默认关闭；`gpp_password` 覆盖 GPP cpassword 窃取，`control_panel_proxy` 覆盖 control.exe 代理执行 |
| 行为检测器（2026-10-03 第三批） | `hidden_user_account`、`password_policy_discovery`（各含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`，默认 `false` / 55 / 300 / 1024） | 均默认关闭；`hidden_user_account` 同时覆盖 REG_WRITE 双形状与命令面，`password_policy_discovery` 只占「读策略」面 |
| 关联层 | `correlation.*`（含战役投递 `rollup_enable` / `rollup_min_stage_count` / `rollup_min_score` / `rollup_state_capacity`，默认 `true` / 4 / 85 / 1024）、`lateral_chain.*`、`host_profile.*`、`persist_burst.*` | 告警→incident 折叠、跨向量链、主机画像；跨过战役档时由 `correlation_rollup` 重新投递 `INCIDENT_CORRELATED` 合成事件，使 EDR-443 按整条 kill chain 告警；纯关联不触发响应 |
| 输出 / 上报 | `alerts_path`、`redact`、`eventlog`、`rules_path`、`reporter`、`health` | 落盘、脱敏、HTTP 上报、队列与丢弃指标心跳 |
| 健康心跳 dispatch 组件 | `health.dispatch_timing.enable`、`slow_warn_us`、`warn_cooldown_seconds` | 随 `health.enable` 创建；默认启用耗时采样、50ms 慢事件阈值和 30 秒日志冷却。阈值 0 保留耗时统计但关闭慢事件分类；慢事件计数不受日志限频影响。每组件最多 64 键，包含分发汇总和最慢事件类型明细 |
| 兼容键 | `accessibility_hijack.dedup_window_seconds` / `accessibility_hijack.state_capacity`、`firewall_tamper.window_seconds` / `firewall_tamper.state_capacity`、`golden_ticket` / `hidden_artifacts` / `input_simulation` / `wifi_cred_theft` 各自的 `min_score` 与 `dedup_window_seconds`、`auto_response.enable_kill` | 默认配置省略这些键。读取旧配置时接受原值并输出 `accepted but not consumed`。四类检测的告警分值由对应规则决定。自动终止的真实门控为 `response_channel.enable_process_termination`。 |
| Webhook 告警外发 | `webhook.enable`、`webhook.url`、`webhook.timeout_seconds`、`webhook.queue_capacity` | 默认关闭；URL 由运维配置；所有落盘告警（含自动响应 follow-up）经 Alerter `SetSink` 以 JSON 信封 POST 外发，每条恰好一次，队列满丢最旧，失败不重试（计数 + 限频日志） |
| 规则热重载 | `rule_reload.enable`、`rule_reload.poll_seconds` | 周期比对规则文件 mtime、大小与 SHA-256 指纹，变化时原子切换规则集；解析失败保留上一版并等文件再变后重试（默认关闭） |
| 行为学习基线 | `behavior_baseline.enable`、`training_seconds`、`window_seconds`、`dedup_seconds`、`state_capacity`、`min_score`、`pollution_score`、`baseline_path`、`max_age_days`、`max_observations` | 默认关闭；学习子进程、写入目录和网络端点，训练结束后冻结观察集合；偏离仅记录或告警，配置与边界见下文 |
| 响应 | `response_channel`、`auto_response` | 默认 dry-run |

全部配置段与顶层键的完整索引见下方「事实快照」折叠块。

### 检测规则格式

```json
{
  "id": "EDR-354", "severity": "high", "action": "alert", "condition": "all",
  "mitre_attack": ["T1176"], "mitre_tactic": ["Persistence"],
  "match": { "browser_extension_score": { "regex": "^(?:7[5-9]|[89][0-9]|100)$" } }
}
```

- 运算符：`eq` / `contains` / `regex`（`(?i)` 前缀忽略大小写）/ `not_regex`；`condition` 取 `all`（默认）或 `any`；`action` 取 `alert` 或 `terminate`。
- EDR-003 与 EDR-003-KILL 保留 ID，但 Temp 目录里的 exe/dll 创建或启动只产生 `alert`；该路径本身不足以授权自动删除或终止。EDR-002 仅匹配 `PROCESS_START`，并用忽略大小写的完整 `rundll32.exe` / 非 Explorer 父进程 basename。规则加载遇到重复 ID 会拒绝，热重载同时比较 mtime、大小和 SHA-256 内容指纹，失败时继续使用上一版规则。
- 建议用 `condition: "all"` 同时约束事件字段，避免相似路径或参数误报。`EDR-004` 的 `reg_key` 示例为 `{"regex":"(?i)\\\\CurrentVersion\\\\Run(?:Once)?(?:\\\\|$)"}`：大小写不敏感，只接受完整 Run/RunOnce 键段；`Runtime`、`Runaway` 不命中。进程命令规则同时约束 `type`、`image`、`command_line`（如 `EDR-001`、`EDR-464/465/470/472/473`）。
- Sigma YAML 规则可用 `py -3.12 scripts/sigma_to_edr.py rule.yml --out out.json --id-start NNN --existing rules/rules.json` 导入为本子集；引擎没有 per-rule enabled 字段，导入规则在合并进 rules.json 后才生效。支持 `contains`/`|all`/`endswith`/`startswith`/`re`/`exists` 修饰符、值列表隐式 OR、`keywords`（默认映射 `command_line`，可用 `--keyword-field` 改）、`1 of`/`all of` 及 and/or/not 组合；单字段 OR 组（如 `Image|endswith` 值列表）与其他字段的 AND 约束可按字段分组合并为每字段一条 regex 备选（2026-10-25 增补，要求各 OR 分支的字段集合一致且构成完整逐字段叉积，含逐备选独立锚定）；仍无法忠实表达的结构（OR 分支跨不同字段集、部分叉积、同字段混用大小写敏感 `|re` 与不敏感值）会直接报错而不是输出弱化规则。ID 默认 `SIG-<hash8>`（运行时可加载、独立 lint 报 bad_id），`--id-start` 分配 lint 干净的 `SF-NNN` 并对 `--existing` 去重；完整映射表与限制见脚本模块 docstring，配套测试为 `tests/sigma_to_edr_tests.py` 与管道门禁 `tests/sigma_pipeline_tests.py`。
- 原生告警、incident 和响应账本在启动续链时逐行校验序号、`chain_prev`、payload SHA-256 与 `chain_hash`；断尾、篡改和顺序错误直接 fail-closed，连续 legacy 前缀保持兼容。
- `Reporter` 暴露线程安全的 `DroppedCount()` / `QueuedCount()` / `GetDeliveryStats()`；`HealthHeartbeat` 分别输出 `reporter_*` 和 `event_reporter_*` 的队列、丢弃、POST 尝试/成功/失败、连续失败、在途状态与最近尝试/成功时间。HTTP 接受与本地 durable ACK 分开统计，指标只读且不参与检测或处置。

## Windows 安装包（2026-10-18）

安装器输出为 `dist/EDR-Setup-1.0.2026.1018-x64.exe`，包含代理、独立 `edr_guard.exe` 服务、本地 Web 控制台、Node 与 VC++ 运行依赖，可离线安装；内核驱动是独立可选的测试签名 ALL 组件，默认不勾选。正常安装需要管理员权限，程序放在 Program Files，配置、随机访问密钥和日志放在 `%ProgramData%\EDRAgent`。`EDR-Guard` 独立监控 `edr` 服务；每次修复/升级都会核验两服务的 SCM 恢复策略。勾选驱动时 `edrdrv` 独立设为 system-start，`edr` 服务不依赖它；升级移除历史 `edrdrv` 依赖并保留其他依赖，驱动加载失败仍不阻断用户态检测。升级和卸载先停止守护服务，安装完成后先启动并确认 `edr` 再启动守护服务。Windows SCM 策略与状态转换契约由 `edr_guard_service_tests` 覆盖。开始菜单提供 Web 控制台入口（`http://127.0.0.1:8080`）和访问密钥的管理员查看入口。

安装复用原生 Windows 服务与系统任务计划程序；修复保留配置和密钥，卸载保留历史数据。自动响应和真实处置保持关闭。驱动选项要求目标测试 VM 已配置证书信任和测试签名；安装器不修改 Secure Boot、启动安全或证书信任。安装 EXE 旁提供公开证书、SHA-256 与载荷 manifest；安装器本身未做商业发布代码签名。

驱动源码构建统一启用 `/INTEGRITYCHECK`，并在 DriverEntry 的启动阶段失败时写入原始 NTSTATUS 与阶段号，便于区分回调注册和后续初始化错误。阶段标记保存在驱动服务注册表键 `EdrLastStartupStage` / `EdrLastStartupStatus`；测试签名或 VM 加载成功不能替代生产签名认证。当前驱动构建、现场加载及限制见[驱动与现场验收记录](docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md)。

新增 `packaging/windows/` 保存构建、安装/卸载和已安装控制台 launcher；`dist/` 为忽略跟踪的产物。参数与验证范围见[打包说明](packaging/windows/README.md)，用户操作见[中文安装说明](packaging/windows/INSTALL.txt)，产物校验与实测记录见[安装包验收](docs/EDR_INSTALLER_2026-10-18.md)。专属测试为 `tests/installer_package_tests.ps1` 和 `tests/installer_smoke_test.js`；低权限文件验证安装器不执行管理员服务、SYSTEM 任务或真实驱动加载，须与这些环境验收区分。

## 贡献指南

- 分支 `feat/xxx` / `fix/xxx`，小步提交，PR 建议 < 400 行。
- 代码约定：C++17、命名空间 `edr`、内部 UTF-8 + Win32 宽字符（`/utf-8`）、不用异常（规则加载除外）、`/W4` 不引入新警告。
- 新检测器 / 解析器必须配套 `tests/*_tests.cpp`；涉及响应操作的测试用 `response_test_child.cpp` 子进程。
- 合入前必须通过：构建 → `ctest --test-dir build --output-on-failure` → `--selftest` → （改动 `console/` 时）`npm test`。
- 改动本工作区后必须执行 `node scripts\readme_sync_check.js`，退出码非 0 视为未完成；模块级说明同步 `CODE_WIKI.md`，构建坑位同步 `CLAUDE.md`。

## 相关文档

- [2026-12-20 全面审查](docs/EDR_PROJECT_REVIEW_2026-12-20.md)与[分阶段开发计划](docs/superpowers/plans/2026-12-20-edr-verified-backlog.md)记录了 30 个工作项、20 个开发任务及对应验收条件。
- [规则 lint 基线与 C++ 覆盖率](docs/RULE_LINT_AND_CPP_COVERAGE.md)：从 `release/1.4.2026.1126` 回灌的门禁与采集脚本，基线按本主干 539 条规则、27 个已审定告警重建；覆盖率脚本尚未在本机执行。
- [2026-12-19 全面审查](docs/EDR_PROJECT_REVIEW_2026-12-19.md)及[统一开发计划](docs/superpowers/plans/2026-12-19-edr-review-development-plan.md)：与上一条并行完成的独立审查，两个安全漏洞的结论互相印证，另核销 11-01 台账、厘清 `main` 与 `codex` 的分叉并列出 ATT&CK 标签缺口。两份计划的合并方式见各自的“与并行计划的交接”一节：代码修复以 12-20 计划为主，分支回灌、发布流程与仓库清理由 12-19 计划承接。
- [2026-11-21 全面审查](docs/EDR_PROJECT_REVIEW_2026-11-21.md)及[当期计划](docs/superpowers/plans/2026-11-21-edr-review-development-plan.md)保留历史问题与回归场景，任务状态见最新审查。

- [2026-11-07 全面审查](docs/EDR_PROJECT_REVIEW_2026-11-07.md)及[19 项后续任务计划](docs/superpowers/plans/2026-11-07-edr-review-development-plan.md)：当前源码反例、误报排除、依赖、成本及验收标准。

- [2026-10-31 全面复核与后续开发计划](docs/superpowers/plans/2026-10-31-edr-review-and-development-plan.md)：区分发布风险、长期审计、现场验收、功能缺口与工程改进，明确依赖和验收边界。

- [当前项目全面审查（2026-10-30）](docs/EDR_PROJECT_REVIEW_2026-10-30.md)及[统一开发计划](docs/superpowers/plans/2026-10-30-edr-unified-remediation.md)：基于当前未提交改动后的源码与真实 writer/HTTP/stdio 反例重新核对，区分当前缺陷、条件风险、能力边界和现场待验；取代 10-29 报告作为当前任务入口，历史证据保留。
- [审查补充 Addendum（2026-10-30）](docs/EDR_PROJECT_REVIEW_ADDENDUM_2026-10-30.md)：登记统一计划未覆盖的新发现 E30-05..E30-14（孤儿测试、守门脚本正则、驱动热路径与可观测性、仓库卫生等，映射新任务号 R21-R26）、并发在途批次对照、已核查无问题清单、文档矛盾点与能力边界。
- [AC28-01 精确整数编码与兼容契约（2026-10-30）](docs/AC28_01_INTEGER_ENCODING_2026-10-30.md)：告警 `ts_100ns` 复用事件的 uint64 十进制字符串；安全整数旧链保持字节并续写，不安全 number 旧链明确拒绝验链和续写，原件保留、另选新路径开始新链。无链前缀继续标记 `legacy`/`mixed`，不计为已认证历史。incident 和旧 response 兼容仍按 10-30 当前计划单列。
- [T1/T2 再次验收（2026-10-28）](docs/EDR_ACCEPTANCE_2026-10-28.md)：功能门禁通过；独立验链发现历史数字规范化不兼容 AC28-01，综合验收暂不通过。
- [当前项目全面审查（2026-10-28）](docs/EDR_PROJECT_AUDIT_2026-10-28.md)：摄取持久化反例、恢复与容量、SDK/打包、历史覆盖和现场验收缺口，附已实现事项排除清单。
- [审查后的分阶段开发计划（2026-10-28）](docs/superpowers/plans/2026-10-28-edr-project-remediation.md)：任务优先级、成本、依赖、文件范围与验收标准；当前交付仅为审查和规划。
- [未完成任务收尾验收（2026-10-24）](docs/EDR_COMPLETION_2026-10-24.md)：测试证书库接入、VM 脚本回归与当前工作区验证。
- [显式凭据与网络保护交付记录（2026-10-23）](docs/EDR_AUTH_NETWORK_2026-10-23.md)：Security 4648、Defender 1125/1126、字段契约与验收证据。
- [遗留收尾与工作区验收（2026-10-24）](docs/EDR_CONTINUATION_2026-10-24.md)：TLS 测试证书、VM 密码保真、来宾 TEMP 路径与探针新鲜度，以及当前回归结果。
- [驱动与现场验收（2026-10-25）](docs/EDR_DRIVER_LIVE_ACCEPTANCE_2026-10-25.md)：启动阶段诊断、注册表回调参数修复、四变体构建签名及 sandbox-w11 / Sysmon 验收边界。

[`CODE_WIKI.md`](CODE_WIKI.md)（架构 / 模块 / 事件字段 / 规则索引 / ATT&CK 全表）· [`CLAUDE.md`](CLAUDE.md)（构建与验证约定）· [`rules/SILVERFOX.md`](rules/SILVERFOX.md) · [`console/mcp/README.md`](console/mcp/README.md)（控制台只读调查 MCP）

2026-10-12 采集覆盖与历史查询容量的实现、最终测试矩阵和原生验证限制见[交付记录](docs/EDR_VALUE_EXPANSION_2026-10-12.md)与[阶段计划](docs/superpowers/plans/2026-10-12-edr-coverage-reliability.md)。

2026-10-16 DNS 滑动窗口、进程实例隔离及告警升级的实现与当前验收见 [DNS 检测增强交付记录](docs/EDR_DNS_BEACON_2026-10-16.md)。

本轮审查与代理输入输出契约见 [`docs/EDR_GAP_REVIEW_2026-09-26.md`](docs/EDR_GAP_REVIEW_2026-09-26.md)；已实施步骤和验证门禁见 [`docs/EDR_REMEDIATION_PLAN_2026-09-26.md`](docs/EDR_REMEDIATION_PLAN_2026-09-26.md)。

2026-10-03 增量审查见 [`docs/EDR_GAP_REVIEW_2026-10-03.md`](docs/EDR_GAP_REVIEW_2026-10-03.md)，包含 29 项分级发现；[持续运行设计](docs/superpowers/specs/2026-10-03-edr-continuous-operations-design.md) 与[第一期计划](docs/superpowers/plans/2026-10-03-edr-phase1-correctness.md) 对应的协议、Reporter 队列、incident 查询、规则 lint、角色配置、Event Log 重放、安全恢复、spool 和健康指标已落地。各项运行证据及环境验收限制以[交付记录](docs/EDR_DELIVERY_2026-10-04.md)为准。

驱动终止 IOCTL 固定使用 4 字节 PID，请求和解码使用共享契约；旧 x64 驱动按 HANDLE 长度读取，必须与新用户态同步升级。协议单测不能代替真实驱动加载验证。规则 lint 可用 `edr_rule_lint rules/rules.json --json`，错误退出非零；CTest 注册单元与生产规则检查，两个历史 ID 仅作为精确兼容例外。

Reporter 未确认队列容量包含单个 in-flight 项；成功只确认所发 ID，溢出丢最旧 pending（仅 in-flight 占满时丢新项），失败重试同项。默认缓存为内存；可选 `reporter.spool` 提供有界、受保护的磁盘 backlog，持久化成功后才接受新项，匹配 ACK 后删除，重启补报。目的 URL 的 SHA-256 绑定拒绝跨目的地补报，允许同 URL 凭据轮换；旧未绑定 spool 保留并显式拒绝自动恢复。incident 查询独立报告 `completeness`：发现第 200001 条非空记录时四个查询路由一致返回 503；完整候选先按时间降序、ID 升序排序再限额，列表 offset 从最新结果开始。四路查询异步流式验证稳定快照，默认全段合计/单行上限为 256 MiB/8 MiB，状态索引最多 50000 个 incident；超限或文件变化返回失败，不发布部分结果。

响应 readiness 单独返回 `audit.available/pending/writable`；真实动作要求审计可写，未完成 attempt 和写失败均阻断后续动作，只读隔离状态查询仍可用。自动响应记录动作实际状态与 `audit_written`，outcome 未落盘时报告 `audit_failed`，不会自动重执行动作。incident 文件应用受保护的所有者 DACL；告警文件通过同一受保护句柄追加并执行 OS flush，失败锁定写入且不通知持久化 sink。三类原生账本的健康快照同时暴露活动段指标：告警与 incident 组件使用 `segment_sequence/segment_records/segment_bytes/segment_record_limit/segment_byte_limit/sealed_segments`，响应组件使用 `audit_segment_*`；段号是活动段首条记录的全局链序号，达到记录或字节预算时只封存轮转、不删除旧段。

进程树计划保存 PID、创建时间与父实例，动作使用已验证的进程句柄；当前 PID-only 驱动终止协议不能证明调用方目标创建时间，因此用户态响应暂停该升级回退。文件删除按已验证句柄设置 disposition，失败返回拒绝/失败，不再排入按路径执行的重启删除。新增 `edr_response_identity_tests`、`edr_response_stream_replay_tests` 和独立 `edr_alerter_durability_tests` 验证这些边界，响应账本逐行恢复完整历史，8 MiB 是单条记录上限，最近 50000 request ID 的跨重启幂等窗口有界；具体通过状态见审查记录。

<!-- readme-sync:begin (由 scripts/readme_sync_check.js 生成，勿手改) -->

### 事实快照

最后核对：2026-12-20（由 `node scripts\readme_sync_check.js --fix` 生成）

| 项目 | 实际值 |
| ---- | ------ |
| 检测规则条数 | 539（唯一 ID 539 个） |
| 规则 ID 区间 | EDR-001 ~ EDR-546 |
| 覆盖 ATT&CK 技术 | 250 个 |
| 覆盖 ATT&CK 战术 | 13 个 |
| 采集器实现文件 | 36 个（`user/collector_*.cpp`） |
| 检测器实现文件 | 170 个（`user/*_detector.cpp`） |
| 日志/遥测解析器 | 10 个（`user/*_parser.cpp`） |
| 单元测试套件文件 | 268 个（`tests/*_tests.cpp`） |
| CTest 注册目标 | 116 个：`edr_alert_chain_cross_language_tests`、`edr_alerter_durability_tests`、`edr_audit_recovery_tests`、`edr_audit_segment_manifest_tests`、`edr_behavior_baseline_edge_tests`、`edr_behavior_baseline_tests`、`edr_behavior_contract_tests`、`edr_bulwark_feature_tests`、`edr_canary_manager_tests`、`edr_collector_runtime_health_tests`、`edr_correlation_rollup_tests`、`edr_credential_handle_delivery_tests`、`edr_critical_process_collector_tests`、`edr_dcsync_audit_tests`、`edr_defender_cfa_tests`、`edr_defender_exclusion_tests`、`edr_defender_network_protection_tests`、`edr_defender_tests`、`edr_detection_config_compat_tests`、`edr_detection_delivery_pipeline_tests`、`edr_detection_window_identity_tests`、`edr_dispatch_timing_tests`、`edr_dns_delivery_contract_tests`、`edr_dns_failure_tests`、`edr_doh_abuse_tests`、`edr_driver_lifecycle_contract_tests`、`edr_driver_protocol_tests`、`edr_endpoint_identity_tests`、`edr_etw_health_tests`、`edr_etw_tamper_tests`、`edr_event_delivery_tests`、`edr_event_log_bookmark_tests`、`edr_event_log_replay_config_tests`、`edr_fim_collector_tests`、`edr_firewall_collector_tests`、`edr_guard_service_tests`、`edr_health_snapshot_tests`、`edr_health_snapshot_unit_tests`、`edr_hook_scan_collector_tests`、`edr_host_isolation_tests`、`edr_incident_chain_cross_language_tests`、`edr_incident_correlation_tests`、`edr_incident_store_health_tests`、`edr_ingest_delivery_integration_tests`、`edr_ioc_sweep_cli_tests`、`edr_ioc_sweep_tests`、`edr_listener_collector_tests`、`edr_local_account_collector_tests`、`edr_local_account_native_read_tests`、`edr_logon_success_config_tests`、`edr_logon_success_tests`、`edr_lsass_sam_collector_tests`、`edr_lsass_sam_state_tests`、`edr_lsass_snapshot_native_probe_tests`、`edr_native_tests`、`edr_net_etw_tests`、`edr_ntlm_validation_delivery_tests`、`edr_ntlm_validation_detector_tests`、`edr_ntlm_validation_load_tests`、`edr_ntlm_validation_product_tests`、`edr_pipeline_load_quick_tests`、`edr_preaction_snapshot_tests`、`edr_privilege_escalation_contract_tests`、`edr_process_context_tests`、`edr_process_tree_observation_tests`、`edr_production_rule_lint`、`edr_quarantine_restore_native_tests`、`edr_quarantine_restore_tests`、`edr_rat_analyzer_tests`、`edr_registry_dedup_tests`、`edr_registry_watch_snapshot_tests`、`edr_reporter_delivery_tests`、`edr_reporter_metrics_tests`、`edr_reporter_spool_config_tests`、`edr_reporter_spool_tests`、`edr_response_channel_integration_tests`、`edr_response_identity_tests`、`edr_response_stream_replay_tests`、`edr_response_triage_tests`、`edr_rule_engine_reload_tests`、`edr_rule_lint_tests`、`edr_security_audit_visibility_tests`、`edr_security_baseline_defender_tests`、`edr_security_directory_access_tests`、`edr_security_explicit_credentials_tests`、`edr_security_log_contract_tests`、`edr_security_ntlm_validation_tests`、`edr_self_protection_client_tests`、`edr_service_collector_tests`、`edr_share_collector_tests`、`edr_share_native_read_tests`、`edr_sigma_pipeline_product_tests`、`edr_startup_pipeline_integration_tests`、`edr_syslog_forwarder_tests`、`edr_sysmon_collector_pull_tests`、`edr_sysmon_executable_tests`、`edr_sysmon_file_delete_tests`、`edr_sysmon_parser_contract_tests`、`edr_sysmon_raw_access_product_tests`、`edr_sysmon_raw_access_tests`、`edr_sysmon_sensor_health_tests`、`edr_sysmon_tamper_tests`、`edr_sysmon_wmi_subscription_tests`、`edr_system_snapshot_tests`、`edr_task_content_redaction_tests`、`edr_taskscheduler_runtime_tests`、`edr_telemetry_contract_tests`、`edr_telemetry_contract_unit_tests`、`edr_telemetry_delivery_integration_tests`、`edr_threat_intel_reload_tests`、`edr_threat_intel_tests`、`edr_triage_cli_tests`、`edr_triage_pack_tests`、`edr_usb_collector_tests`、`edr_wfp_classify_contract_tests`、`edr_wfp_classify_source_contract_tests` |
| 配置顶层键 | 303 个（其中嵌套配置段 184 个） |
| 控制台 HTTP 路由 | 59 条 |
| 驱动源文件 | 13 个，变体 all / minifilter / none / wfp |
| Agent 配置 | Cursor 38 个 / Codex 38 个；缺失镜像 0，元数据差异 0，模型/effort 问题 0，解析错误 0 |
| 代理命令行参数 | `--baseline`、`--config`、`--console`、`--help`、`--install-service`、`--ioc-feed`、`--ioc-max-dirs`、`--ioc-max-files`、`--ioc-max-mb`、`--ioc-processes`、`--ioc-report`、`--ioc-scan`、`--out`、`--redact=off`、`--redact=on`、`--rules`、`--selftest`、`--service`、`--sysinfo`、`--triage`、`--uninstall-service`、`-h` |
| 测试分组参数 | `--audit-recovery`、`--auto-response`、`--browser-extension`、`--clipboard-theft`、`--credential-detectors`、`--detection-rules`、`--endpoint-identity`、`--gap-only`、`--health-snapshot`、`--incident-correlation`、`--incident-health`、`--named-pipe-abuse`、`--powershell`、`--reporter-delivery`、`--reporter-spool`、`--reporter-spool-crash`、`--response-identity`、`--response-path`、`--response-replay`、`--startup-watch`、`--telemetry-contract`、`--telemetry-delivery`、`--telemetry-metrics`、`--threat-intel` |
| CMake 选项 | `CMAKE_SYSTEM_VERSION`、`EDR_DRIVER_FEATURES`、`EDR_IMONITOR` |

规则严重级分布：high 324 / medium 164 / low 30 / critical 21

规则动作分布：alert 462 / log 76 / terminate 1

战术分布：Defense Evasion 202、Persistence 100、Privilege Escalation 91、Credential Access 70、Execution 65、Command and Control 42、Lateral Movement 42、Impact 30、Discovery 29、Collection 24、Initial Access 6、Exfiltration 6、Resource Development 4

<details>
<summary>配置段完整索引（184 个嵌套段 + 119 个标量键）</summary>

嵌套配置段（`"段名": { ... }`，检测器段通常含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`）：

`accessibility_hijack`、`account_op`、`acl_abuse`、`amsi`、`amsi_bypass`、`anti_analysis`、`anti_forensics`、`api_hook`、`appinit_dll`、`archive_staging`、`arp_poison`、`as_rep_roast`、`attack_chain`、`audit_segments`、`auto_response`、`av_tamper`、`behavior_baseline`、`behavior_enrich`、`bits_abuse`、`boot_provider_persist`、`browser_extension`、`browser_theft`、`c2_beacon`、`canary`、`cert_abuse`、`clipboard_theft`、`cloud_metadata`、`cmstp_bypass`、`com_hijack`、`control_panel_proxy`、`cor_profiler_hijack`、`correlation`、`cred_file_hunt`、`credential_dumping`、`cryptominer`、`data_exfiltration`、`dcsync`、`defense_evasion`、`dev_util_proxy`、`discovery_recon`、`disk_wipe`、`dll_hijack`、`dll_search_order`、`dns_beacon`、`dns_failure`、`doh_abuse`、`dotnet_proxy_exec`、`downgrade_attack`、`dpapi_abuse`、`driver_load`、`email_collection`、`etw_script_tamper`、`event_log_replay`、`eventlog_tamper`、`file_assoc`、`file_reputation`、`fileless_attack`、`firewall_rule`、`firewall_tamper`、`forced_auth`、`golden_ticket`、`gpo_abuse`、`gpp_password`、`handle_guard`、`health`、`hidden_artifacts`、`hidden_user_account`、`hidden_window`、`history_tamper`、`hive_copy`、`hook_persistence`、`hook_scan`、`host_profile`、`hosts_redirect`、`iis_module`、`indirect_exec`、`inject_chain`、`input_simulation`、`iso_mount`、`kerberoast_burst`、`lateral_chain`、`lateral_move`、`lateral_transfer`、`llmnr_poison`、`local_account`、`local_collect`、`log_enumeration`、`logon_brute_force`、`logon_script_persist`、`logon_success`、`lolbin_chain`、`lolbin_parent_child`、`lsa_package`、`lsass_dump`、`mailbox_delegate`、`mailbox_rule`、`masquerade`、`memory_scanner`、`motw_bypass`、`msdt_abuse`、`mshta_abuse`、`msi_package_install`、`named_pipe_abuse`、`net_discovery`、`net_share_discovery`、`netprovider_persist`、`netsh_helper`、`network_sniffing`、`nonstandard_port_egress`、`ntds_dit`、`ntlm_relay`、`ntlm_validation`、`obfuscation`、`office_persist`、`pass_the_hash`、`password_cracking`、`password_policy_discovery`、`password_spray`、`password_vault`、`path_interception`、`pe_anomaly`、`persist_burst`、`persist_chain`、`port_scan`、`powershell_download_execute`、`powershell_reassembly`、`ppid_spoof`、`private_key`、`privilege_escalation`、`privileged_group`、`process_hollowing`、`ps_profile`、`ransom_burst`、`ransom_ops`、`ransom_precursor`、`rdp_chain`、`rdp_session_hijack`、`reg_cred_hunt`、`reg_modify`、`registry_persistence`、`remote_access`、`remote_exec`、`reporter`、`response_channel`、`rule_reload`、`scheduled_task`、`screensaver_persist`、`script_host_abuse`、`secboot_tamper`、`service_dll_hijack`、`shadow_copy`、`share_change`、`shim_db`、`shortcut_persist`、`signed_binary_abuse`、`silverfox`、`sip_hijack`、`software_discovery`、`ssh_abuse`、`ssh_key_persistence`、`surveillance`、`svc_install`、`svc_path_abuse`、`svc_recovery`、`task_abuse`、`threat_intel`、`ticket_cache_abuse`、`time_change`、`timestomp`、`token_impersonation`、`tunnel_tool`、`uac_bypass_chain`、`usb_exfil`、`web_exfil`、`webhook`、`webshell`、`wifi_cred_theft`、`winlogon_hijack`、`winrm_abuse`、`winrm_config_tamper`、`wmi_exec`、`wmi_persistence`、`wsl_abuse`、`xsl_script`

顶层标量 / 数组键：

`alerts_path`、`critical_process_images`、`critical_process_missing_threshold`、`critical_process_poll_ms`、`defender_max_xml_bytes`、`defender_queue_capacity`、`defender_workers`、`driver_block_file_paths`、`driver_enable_block`、`driver_enable_file`、`driver_enable_net`、`driver_net_rules`、`enable_critical_process_monitor`、`enable_defender_log`、`enable_dns_etw`、`enable_driver_collector`、`enable_etw_tamper_monitor`、`enable_file_fallback`、`enable_fim_monitor`、`enable_firewall_monitor`、`enable_hooks_com`、`enable_hooks_handle`、`enable_hooks_injection`、`enable_hooks_input`、`enable_hooks_powershell`、`enable_hooks_rpc_create_process`、`enable_hooks_service`、`enable_hooks_surveillance`、`enable_hooks_system`、`enable_hooks_windows_hook`、`enable_host_isolation`、`enable_image_load`、`enable_imonitor`、`enable_imonitor_credential_monitor`、`enable_imonitor_injection_deep`、`enable_imonitor_process_open`、`enable_imonitor_remote_thread`、`enable_listener_monitor`、`enable_local_account_monitor`、`enable_net_etw`、`enable_net_fallback`、`enable_powershell_log`、`enable_privilege_esc`、`enable_proc_etw`、`enable_proc_poll`、`enable_process_tree_enrich`、`enable_rat_analyzer`、`enable_rdp_log`、`enable_reg_baseline`、`enable_reg_watch`、`enable_security_log`、`enable_service_monitor`、`enable_share_monitor`、`enable_startup_watch`、`enable_sysmon`、`enable_sysmon_image_load`、`enable_sysmon_process_access`、`enable_sysmon_remote_thread`、`enable_taskscheduler_log`、`enable_usb_monitor`、`enable_wmi_collector`、`etw_tamper_poll_ms`、`etw_tamper_protected_guids`、`etw_tamper_scan_processes`、`etw_tamper_skip_images`、`etw_tamper_watch_sessions`、`event_bus_capacity`、`event_bus_max_bytes`、`event_bus_max_event_bytes`、`eventlog`、`fim_max_file_bytes`、`fim_poll_ms`、`fim_watch_files`、`firewall_poll_ms`、`host_isolation_allowed_ports`、`host_isolation_management_ip`、`image_load_queue_capacity`、`listener_poll_ms`、`local_account_poll_ms`、`local_account_watch_groups`、`net_etw_udp`、`net_poll_ms`、`powershell_max_script_chars`、`powershell_max_xml_bytes`、`powershell_queue_capacity`、`powershell_workers`、`privilege_esc_max_xml_bytes`、`privilege_esc_queue_capacity`、`privilege_esc_workers`、`process_tree_max_depth`、`process_tree_prune_age_ms`、`rat_analyzer_dedup_window_seconds`、`rat_analyzer_min_score`、`rat_analyzer_scan_interval_seconds`、`rat_analyzer_state_capacity`、`rdp_max_xml_bytes`、`rdp_queue_capacity`、`rdp_workers`、`redact`、`reg_baseline_ms`、`rules_path`、`security_log_max_xml_bytes`、`security_log_queue_capacity`、`security_log_workers`、`service_poll_ms`、`share_poll_ms`、`startup_watch_dirs`、`sysmon_max_xml_bytes`、`sysmon_queue_capacity`、`sysmon_workers`、`taskscheduler_max_xml_bytes`、`taskscheduler_queue_capacity`、`taskscheduler_workers`、`usb_dedup_window_ms`、`usb_poll_ms`、`watch_dirs`、`wmi_max_xml_bytes`、`wmi_queue_capacity`、`wmi_workers`

</details>

<details>
<summary>控制台 HTTP 路由清单（59 条，按鉴权角色分组）</summary>

| 角色 | 方法 | 路由 |
| ---- | ---- | ---- |
| public | GET | `/api/health` |
| ingest | POST | `/ingest` |
| ingest | POST | `/ingest/events` |
| ingest | POST | `/ingest/falco` |
| read | GET | `/api/alerts` |
| read | GET | `/api/alerts/:caseId/activity` |
| read | GET | `/api/alerts/:caseId/similar` |
| read | GET | `/api/alerts/:caseId/timeline` |
| read | GET | `/api/audit/chain/verify` |
| read | GET | `/api/endpoints` |
| read | GET | `/api/endpoints/:sourceId` |
| read | GET | `/api/events` |
| read | GET | `/api/events/history` |
| read | GET | `/api/evidence` |
| read | GET | `/api/evidence/:requestId/file` |
| read | GET | `/api/evidence/:requestId/manifest` |
| read | GET | `/api/export/alerts` |
| read | GET | `/api/export/events` |
| read | GET | `/api/hunt/retro` |
| read | GET | `/api/hunt/retro/:huntId` |
| read | GET | `/api/hunt/retro/:huntId/export` |
| read | GET | `/api/incidents` |
| read | GET | `/api/incidents/:incidentId` |
| read | GET | `/api/incidents/:incidentId/graph` |
| read | GET | `/api/incidents/summary` |
| read | GET | `/api/process-hunt` |
| read | GET | `/api/process-timeline` |
| read | GET | `/api/process-tree` |
| read | GET | `/api/processes` |
| read | GET | `/api/rules` |
| read | GET | `/api/rules/coverage` |
| read | GET | `/api/rules/coverage/gaps/export` |
| read | GET | `/api/rules/coverage/navigator` |
| read | GET | `/api/stats` |
| read | GET | `/api/stats/health` |
| read | GET | `/api/stats/mitre` |
| read | GET | `/api/stats/timeseries` |
| read | GET | `/api/system/status` |
| read | GET | `/api/threat-intel/cache-stats` |
| read | GET | `/api/threat-intel/lookup` |
| admin | PATCH | `/api/alerts/:caseId/triage` |
| admin | POST | `/api/alerts/triage/batch` |
| admin | POST | `/api/hunt/retro` |
| admin | GET | `/api/playbooks` |
| admin | POST | `/api/playbooks` |
| admin | POST | `/api/playbooks/:id/run` |
| admin | GET | `/api/response/audit` |
| admin | POST | `/api/response/delete_file` |
| admin | POST | `/api/response/isolate` |
| admin | GET | `/api/response/isolation/status` |
| admin | POST | `/api/response/quarantine` |
| admin | POST | `/api/response/restore_quarantine` |
| admin | POST | `/api/response/resume` |
| admin | POST | `/api/response/suspend` |
| admin | POST | `/api/response/terminate` |
| admin | GET | `/api/response/triage/connections` |
| admin | POST | `/api/response/triage/file` |
| admin | GET | `/api/response/triage/processes` |
| admin | POST | `/api/response/unisolate` |

鉴权环境变量：`EDR_ADMIN_API_KEY`、`EDR_API_KEY`、`EDR_BIND_HOST`、`EDR_CONSOLE_MODE`、`EDR_CONSOLE_TLS_CERT_FILE`、`EDR_CONSOLE_TLS_KEY_FILE`、`EDR_CONSOLE_TLS_PROXY_MODE`、`EDR_ENABLE_DELETE_FILE`、`EDR_ENABLE_HOST_ISOLATION`、`EDR_ENABLE_PROCESS_RESUME`、`EDR_ENABLE_PROCESS_SUSPEND`、`EDR_ENABLE_PROCESS_TERMINATION`、`EDR_ENABLE_QUARANTINE`、`EDR_EVIDENCE_DIR`、`EDR_HOST_ISOLATION_ALLOWED_PORTS`、`EDR_HOST_ISOLATION_MANAGEMENT_IP`、`EDR_INGEST_API_KEY`、`EDR_READ_API_KEY`、`EDR_RESPONSE_CHANNEL_ENABLE`、`EDR_RESPONSE_COMMAND_KEY_FILE`、`EDR_RESPONSE_PIPE_NAME`、`EDR_RULES_PATH`、`EDR_THREAT_INTEL_API_KEY`、`PORT`

</details>

<details>
<summary>驱动源文件（13 个）</summary>

`device.c`、`driver_entry.c`、`event_queue.c`、`image_notify.c`、`ioctl.c`、`kill_process.c`、`minifilter_skeleton.c`、`ob_notify.c`、`policy.c`、`proc_notify.c`、`reg_notify.c`、`thread_notify.c`、`wfp_skeleton.c`

</details>

<!-- readme-sync:end -->

## 持续运行新增配置（2026-10-04）

| 配置 / 环境变量 | 默认与行为 |
| --- | --- |
| `event_log_replay.enable` | `false`；八个 Event Log collector 保持仅订阅未来事件。开启后无 checkpoint 从最旧保留记录开始，有有效 checkpoint 从其后开始。 |
| `event_log_replay.checkpoint_directory` | 配置样例 `%ProgramData%\EDR\checkpoints`；绝对路径，目录须由运行账户拥有并保护。父目录应先创建；各过滤订阅使用独立 bookmark。 |
| `event_log_replay.max_pending_records` | `0` 自动采用每个采集器队列加 worker 上限；可设 1–8200，实际按采集器上限收紧。 |
| `event_bus_capacity` | 默认 `8192`（16–65536）；队列条目数与 `event_bus_max_bytes` 同时生效，启动后不可变更。 |
| `event_bus_max_bytes` | 默认 `67108864`（64 MiB，1 MiB–4 GiB）；按事件保留字节计费，超预算先淘汰最旧事件并计 `byte_evicted`。 |
| `event_bus_max_event_bytes` | 默认 `4194304`（4 MiB，64 KiB–64 MiB，且不得大于总字节预算）；单事件超限直接拒绝并计 `oversized_dropped`，不触发旧证据淘汰。 |
| `audit_segments.max_records` | `0` 表示沿用各账本默认值（告警/响应 100000，incident 取 `correlation.max_records`）；设置时范围 1000–100000000，仅对下一次 `Open()` 生效。 |
| `audit_segments.max_bytes` | 默认 `67108864`（64 MiB，1 MiB–4 GiB）；告警、incident、响应账本统一的单段字节上限，仅对下一次 `Open()` 生效。 |
| `audit_segments.max_retained_segments` | 默认 `1`（1–1024），热窗口保留的封存段数量，另含当前活动段。旧段及响应检查点沿用现有 `retained_range` 协议，原件保留，不自动删除。未完成响应可能延后归档边界。 |
| `audit_segments.max_total_bytes` | 默认 `4294967296`（每类账本 4 GiB，64 MiB–1 TiB）；包括原件、归档及元数据。80% 预警，达到准入边界拒绝新记录；响应 attempt 预留 outcome 空间。配额状态通过健康计数和响应就绪状态返回。 |
| `reporter.spool.enable` | `false`；开启要求 reporter 已启用且 URL 非空，alerts/events 目录必须不同。 |
| `reporter.url` | 启用 reporter 时不可为空，拒绝 NUL 和 URL fragment；查询参数原样保留，`/ingest?…` 的事件地址转换为 `/ingest/events?…`。`%23` 是编码后的路径内容，可保留。 |
| `reporter.spool.directory` / `event_directory` | 样例分别为 `%ProgramData%\EDR\spool\alerts`、`events`；先由运行账户创建受控父目录，spool 创建并保护叶目录。 |
| `reporter.spool.max_records` / `max_bytes` / `max_item_bytes` | 默认 1000 / 16777216 / 1048576；上限 1000 / 67108864 / 4194304，单项不可大于总容量。满容量拒绝新项，已有未确认项保留。 |
| `health.enable` | 周期采样；关闭输出 `sampling=disabled,last_sample_ts=null`，不会将关闭或未支持的监测当作健康。 |
| `health.dispatch_timing.enable` | 默认 `true`，仅在 `health.enable=true` 时采样；可独立关闭计时，`dispatch` 组件报告 `disabled` 且无计数，消费线程不读取时钟。 |
| `health.dispatch_timing.slow_warn_us` | 默认 50000 微秒（50ms），整数范围 0–60000000；严格超阈值才计为慢分发。`0` 关闭慢事件分类与日志，但保留耗时统计。 |
| `health.dispatch_timing.warn_cooldown_seconds` | 默认 30，整数范围 0–86400；跨事件类型共享日志冷却，`0` 不限频。慢事件总数不受日志冷却影响。 |
| `EDR_CONSOLE_MODE` | 默认 `development`；`production` 要求 read/ingest/admin 三把独立显式密钥，各至少 32 个 ASCII 字符且至少 12 种字符。请用随机生成的密钥；字符检查不等于熵证明。 |
| `EDR_CONSOLE_TLS_CERT_FILE` / `EDR_CONSOLE_TLS_KEY_FILE` | 同时设置，直接 HTTPS，最低 TLS 1.2；文件为 PEM，启动时校验。 |
| `EDR_CONSOLE_TLS_PROXY_MODE=loopback` | 外部 TLS 代理方案；控制台仅允许数字 loopback 监听，Express 不信任转发头。生产无 TLS 或显式 loopback 代理契约拒绝启动；非 loopback 直接 HTTP 拒绝。 |

健康组件报告 queue/render/parse/overflow 和最近成功交付时间；ETW 源报告 session loss 查询，查询失败不输出假零丢失。健康快照覆盖八类 Event Log、五类 ETW、driver/file_fallback/net_fallback/proc_poll、service_monitor 及 registry_watch，共 19 个 collector；其余来源报告 `unsupported`，启动失败报告 `unavailable`。registry_watch 区分静态配置目标、活动通知句柄、缺失目标、当前读取/通知失败和累计失败；部分目标缺失或读取失败报告 `degraded`，不会被其他目标的成功掩盖。Reporter 的 `runtime_state` 区分 `not_started/started/start_failed/worker_failed/stopping/stopped/disabled`；配置启用但启动失败不会伪装成关闭，启动失败、worker 失败和停止期间拒绝接受新项。spool 确认删除失败保留在途项并报告 `worker_failed`。`bus_overflow_observed` 表示本次入队观察到旧事件被淘汰，当前事件仍入队；不是当前来源丢失数。incident `max_records` 是每段记录的轮转阈值；正常轮转继续报告可写，不产生容量丢弃。

健康快照的动态字符串按完整 UTF-8 码点限制到 4096 字节；非法字节替换为 U+FFFD，NUL 等控制字符使用 JSON 转义。组件上限为 256，每组件计数上限为 64，并分别标记截断；一个诊断查询失败或一路 Reporter 故障不会使其他采样字段消失。

Event Log checkpoint 只推进已被 EventBus sink 消费的连续前缀；解析、队列淘汰、上报拒绝、损坏、日志清空/旧 bookmark 均锁存可见 gap/reset/error，禁止静默改为仅未来事件。生产入口通过 `DeliverTelemetryEvent` 共用序列化、Reporter 接收和规则检测逻辑；上报拒绝仍运行检测，然后产生负 receipt，checkpoint 不跳过该记录。该确认不代表所有异步外部 sink 已持久化。spool 提供至少一次交付，服务端有界内存去重不能保证跨控制台重启的恰好一次。

PowerShell 分片识别与重组使用相同的 `maxFragments` 边界；只有内容完全相同且 tombstone 未过期的分片重复才按原始遥测独立确认，不能越过此前未确认的位置。checkpoint 在读写和替换期间以含 `FILE_LIST_DIRECTORY` 的目录句柄锁定祖先及叶目录，禁止 delete-sharing；配置父目录和运行身份仍属部署信任边界。

管理员可向 `/api/response/restore_quarantine` 提交 `sourceRequestId` 和恢复原因；路径由受保护的 V2 sidecar 决定，不接受调用者提供目的路径。原生响应需既有 quarantine 能力门控和耐久审计，默认 dry-run；恢复不覆盖现有文件，验证 SHA-256、文件实例、原目录和原 DACL，ACL 恢复失败显式报告部分恢复。旧 sidecar 不可恢复；DPAPI 使用机器范围，访问边界依赖 SYSTEM/Administrators DACL；迁移到另一机器不保证可解密，不能替代外部可信审计锚点。F20 按用户答复保留外部集成待办。

新增专组可运行 `edr_reporter_spool_tests`、`edr_reporter_spool_config_tests`、`edr_event_log_bookmark_tests`、`edr_event_log_replay_config_tests`、`edr_event_delivery_tests`、`edr_collector_runtime_health_tests`、`edr_etw_health_tests`、`edr_quarantine_restore_tests`、`edr_health_snapshot_tests`、`edr_telemetry_delivery_integration_tests`，并纳入 CTest。后两组亦可从构建目录运行 `Release/edr_native_tests.exe --health-snapshot` 或 `--telemetry-delivery`，覆盖 JSON 边界与实际 Reporter/总线 receipt/bookmark 组合。`edr_quarantine_restore_native_tests` 验证严格 SYSTEM/Administrators 权限边界，缺少管理员或 LocalSystem 身份时返回 77，由 CTest 标记跳过；普通恢复专组包含仅用于临时目录的当前用户 IO 适配器。Visual Studio 构建使用 `--config Release`，CTest 加 `-C Release`。本轮完整功能清单、七个新角色及验收结果见 [持续扩展交付记录](docs/EDR_DELIVERY_2026-10-04.md)。

## IOC、服务监控与进程狩猎增量（2026-10-04）

- 通用 ThreatIntelDetector 使用 Win32 严格解析和规范化 IPv6，feed 与网络事件的压缩/展开写法可相互匹配；规范化重复 IOC、非法压缩及内嵌 NUL 被拒绝。IPv4-mapped IPv6 保留 `ipv6` 类型，不与 IPv4 IOC 混合。
- IOC 跨事件计分按端点和可靠进程实例隔离：精确创建时间可跨来源累计，opaque identity 仅在同来源内累计；仅有 PID 或缺少可靠身份的事件只评估本条匹配，避免 PID 重用继承旧分数。沿用现有 feed、阈值和有界状态配置，不新增开关。
- 服务采集器仅对完整 SCM 分页快照做 diff，查询失败保留上次基线；初始配置作为基线，二进制路径或启动类型的确认变化才生成 `modified`。配置暂不可读报告 `config_degraded`，首次恢复可读只建立配置基线；枚举/来源失败优先报告 `source_error`。提交计数与总线溢出观测分开。
- 新增只读 `GET /api/process-hunt?processKey=<规范进程键>` 和 MCP 工具 `edr_process_hunt`，返回同端点子树的平面节点与相关事件。`maxNodes/maxDepth/eventLimit` 默认 200/16/500，上限 1000/64/1000；进程和事件各扫描至多 20000 条，节点与事件各有 2 MiB 字节预算。MCP 对应参数为 `process_key/max_nodes/max_depth/event_limit`。结果含 `truncated/reasons/completeness`，完整性只针对保留窗口；按最近事件优先预算，再按时间升序返回。未知/重复/数组参数或非法上限返回 400，缺少进程返回 404，需要 read 鉴权。

新增 CTest 专组 `edr_service_collector_tests` 和 `edr_threat_intel_tests`；后者亦可在构建目录运行 `Release/edr_native_tests.exe --threat-intel`。控制台与 MCP 测试沿用 `npm test`。本阶段优先级、工作代理职责及实际验收见 [增量扩展记录](docs/EDR_VALUE_EXPANSION_2026-10-04.md)。该批次服务健康新增后覆盖 18 个 collector，registry_watch 加入后为 19 个；2026-10-12 批次加入五类来源后，具备健康快照的实现共 24 个。尚未接入的来源继续报告 `unsupported`。

## 许可证

仓库当前未包含 LICENSE 文件。如需对外发布，请先与维护者确认许可证选择。

---

### IOC 情报热更新（2026-10-05）

`user/threat_intel_detector.cpp` 在现有消费者线程内检查情报更新，无需重启代理。配置仍默认关闭；启用 `threat_intel.enable` 后，可在该段设置：

| 配置键 | 默认值 / 范围 | 行为 |
| --- | --- | --- |
| `threat_intel.reload_poll_seconds` | `0` / 整数 0–86400 | 0 关闭轮询；例如 30 表示间隔至少 30 秒，在下一条进程启动、映像加载、DNS、网络连接或 FIM 变化事件到来时检查。没有此类事件时不主动轮询。 |

每次读取最多 4 MiB，以同一份字节计算 SHA-256 并校验全部指标；大小和修改时间相同的内容替换也能被发现。空指标集、损坏或不可读文件保留上一份有效情报和累计证据；相同损坏内容不会重复解析。成功替换清空旧 IOC 累计状态，防止跨版本混用分数或来源。开启轮询时，启动阶段缺失/损坏的文件可在修复后恢复；文件更新建议先写临时文件再替换原文件。

独立构建目标与 CTest `edr_threat_intel_reload_tests` 覆盖实际文件替换、失败回退、状态清理、启动恢复和配置边界；原有 `--threat-intel` 分组及原生聚合测试同时包含这些回归。CTest 还将生产 `rules/rules.json` 传入独立测试程序，验证网段命中经真实规则引擎触发 EDR-440，以及哈希 + 网段证据触发 EDR-439。手动执行：`build\Release\edr_threat_intel_reload_tests.exe rules\rules.json`；不传规则路径则沿用原有单元回归模式。

### CIDR 网段威胁情报（2026-10-05）

`user/threat_intel_detector.cpp` 的情报源新增 `ipv4_cidr` / `ipv6_cidr` 类型。例如在自建 feed 的 `indicators` 数组中添加以下格式（保留地址仅作示例）：

```json
{"id":"TI-NET-01","type":"ipv4_cidr","value":"203.0.113.0/24","confidence":"high","source":"operator"}
```

IPv6 示例值为 `2001:db8::/32`。沿用 `threat_intel.enable` 与 `feed_path`，默认关闭。匹配 `NET_CONNECT.dst_ip`，覆盖网段首尾地址；IPv4 前缀范围 0–32、IPv6 0–128，`/0` 表示该地址族的全部地址。主机位会清零，因此 `203.0.113.77/24` 与 `203.0.113.0/24` 视为同一网段，重复配置会拒绝整份 feed。前缀仅接受无符号、无前导零的十进制整数；非法地址、端口、IPv6 zone ID 和内嵌 NUL 均拒绝。

网段命中按既有 `ipv4` / `ipv6` 类别输出，基础分 65，复用 EDR-440 告警；精确地址和重叠网段的 IOC ID 全部保留，但同地址族只算一类证据，重复事件不重复叠加跨类别奖励。IPv4-mapped IPv6 只匹配 IPv6 网段。失败热更新保留旧索引，成功更新整体替换索引并清空累计证据。回归覆盖前缀边界、重叠归因、误报输入、规范化重复项及生产规则接线。

### 进程别名关联边界（2026-10-06）

`CorrelationEngine` 的进程别名按端点和采集来源隔离；已学习别名以最后一次强进程身份（PID + 创建时间）证据为准，独立按 `correlation.window_seconds` 过期，并按 `state_capacity` 淘汰最旧项。别名过期或淘汰会同时移除关联索引，避免旧 GUID/序列号继续连接活跃 incident；同一作用域内的冲突别名仍阻断至进程重启。窗口内乱序告警不会回退 incident/阶段时间，超出最新时间窗口的迟到告警保留原始告警，但不生成关联结果。独立回归由 `edr_incident_correlation_tests` 覆盖。

### 可配置慢分发观测（2026-10-07）

开启 `health.enable` 后，可通过 `health.dispatch_timing` 调整分发耗时采样及告警。例如 `{"enable":true,"slow_warn_us":20000,"warn_cooldown_seconds":60}` 使用 20ms 阈值和 60 秒日志冷却；省略该段保持原有 50ms / 30 秒行为，健康总开关仍默认关闭。非法类型、未知键、非整数或超界值拒绝整份配置，不部分应用。

相关配置与指标仅用于性能观测。

独立 `dispatch` 健康组件新增 `dispatch.04_slow_events`（全部超阈值事件）和 `dispatch.05_slow_threshold_us`（当前阈值）；每个已展示事件类型新增 `slow_count`。日志被限频时这些计数仍增长，可按事件类型定位持续拖慢检测管道的遥测。指标累计至 agent 重启，覆盖完整事件分发，不能直接归因到单个检测器。输出保持每组件不超过 64 键，保留汇总、`other` 和最慢的类型；未展示类型计入 `dispatch.03_omitted_types`。运行 `edr_dispatch_timing_tests` 可验证配置、分类、限频及健康输出边界。

### 遥测、行为关联与总线健康收尾（2026-10-07）

- Security 采集订阅与解析器共用可检查的事件 ID 清单，补齐此前解析器已支持但实时订阅遗漏的 `4768/4616/4728/4732/4756/4719/1104`，恢复 AS-REP、系统时间、组成员及审计异常检测的输入路径。使用结构化查询及有界 selector，避免扩展事件清单触发 Windows XPath 表达式限制。沿用 `enable_security_log`；实际事件仍依赖 Windows 审计策略、频道权限和事件生成。
- DNS ETW 按实际 provider 版本解析：`3008/v0` 为完成事件，提供查询类型、结果及名称统计；`3009/v0–v2` 为查询开始事件，v1/v2 优先采用非零 `ClientPID`，缺少时回退头部 PID，并记录归因来源。开始事件仅上报，分发入口在任何有状态分析前返回，避免开始与完成重复累计。属性长度、数值宽度、UTF-16、缺失值和未知版本均有边界校验。沿用 `enable_dns_etw`。
- LOLBin 链（T1218/T1059）按可靠父进程实例聚合不同子进程；攻击链按可靠进程实例累计，精确 PID + 创建时间可跨来源关联，opaque 身份限制在同端点、可信来源内。PID 重用、弱身份和停止事件不会继承其他实例的证据；沿用 `lolbin_chain` / `attack_chain` 配置与 EDR-299 / EDR-134。时间窗口边界及乱序事件由回归测试覆盖。
- 关联引擎的冲突身份阻断集合也受 `correlation.state_capacity` 限制；达到容量后，当前 agent 生命周期内停用 opaque 进程关联并输出诊断日志，精确 PID + 创建时间及其他实体关联继续生效。重启重新建立身份状态。
- 开启 `health.enable` 后，心跳补充总线容量、高水位、在途事件、溢出丢失、消费失败、停机弃置、成功消费、语义去重及最旧待处理时长。`bus_dropped = bus_overflow_dropped + bus_consumer_failed + bus_abandoned`；成功消费含去重事件。待处理时长使用单调入队时间，不受事件源时钟影响；未绑定总线时输出 null。T15 起同时报告字节预算：`bus_byte_capacity`、`bus_max_event_bytes`、`bus_pending_bytes`、`bus_high_watermark_bytes`、`bus_byte_evicted`（字节压力淘汰最旧事件）与 `bus_oversized_dropped`（单事件超限拒绝）；两类淘汰均不静默截断主流程证据字段。

本轮独立 Release 构建通过；最终全量 CTest 为 38 项通过、1 项生产隔离 ACL 测试因权限跳过，控制台 157 项测试与四场景产品自测通过。已有非阻塞编译/规则 lint 提示及实时采集验证边界见交付记录。

新增独立构建/CTest 目标 `edr_behavior_contract_tests`、`edr_telemetry_contract_unit_tests`、`edr_health_snapshot_unit_tests`；遥测契约也接入原生聚合测试及 `edr_native_tests --telemetry-contract`（CTest `edr_telemetry_contract_tests`）。可运行：

```powershell
cmake --build <构建目录> --target edr_behavior_contract_tests edr_telemetry_contract_unit_tests edr_health_snapshot_unit_tests
ctest --test-dir <构建目录> -R "edr_(behavior_contract|telemetry_contract|event_delivery|health_snapshot)" --output-on-failure
```

Visual Studio 构建增加 `--config Release`，CTest 增加 `-C Release`。实现范围、测试证据与平台验证边界见 [本轮收尾记录](docs/EDR_EXPANSION_CLOSEOUT_2026-10-07.md)。默认 dry-run 响应策略保持原有安全门控。

### 安全诊断包导出（2026-10-07）

在代理停止后运行 `edr.exe --config config/edr.config.json --triage --out C:/EDR/triage-pack`，导出脱敏配置、规则摘要与哈希、告警/incident/响应审计尾部及 manifest v2。默认尾窗 1000 行；缺失、不可读、尾窗限制及超长行省略均在 manifest 中声明。全部配置字符串与凭据命名字段默认脱敏，解析失败不复制原文；账本可能仍有敏感信息，分享前审查。此包不用于还原配置，也不提供外部真实性锚点。

输出要求本地普通目录；拒绝目录重解析点、既有目标/临时文件和不相关文件，兼容账本目录。新目录与输出使用受保护的所有者 ACL，输出以独占句柄、OS flush 和拒绝覆盖的句柄改名完成，失败仅清理本次创建对象。可运行独立 CTest `edr_triage_pack_tests`，或原生测试 `edr_native_tests --triage-pack`；检测到 Python 时 CTest 另注册真实 CLI 专组 `edr_triage_cli_tests`。CLI 先加载指定配置，并允许 `--rules` 覆盖。详细边界与本阶段验收见 [增量扩展记录](docs/EDR_VALUE_EXPANSION_2026-10-04.md)。

中文 MSVC + Ninja 构建时，先在同一开发者 shell 执行 `chcp 65001`，再首次 CMake configure 和后续 build；核对 Ninja `-t deps` 的头文件数量大于零。已有错误编码的构建树需重新配置并完整编译，避免 class/Event/Config 布局更新后混用旧对象。Ninja 产物位于构建树根目录，CTest 使用 `ctest --test-dir <构建目录> --output-on-failure`。

### Bulwark 离线分析能力适配（2026-10-09）

复用 `obfuscation.enable`：新增重复字符码强转、反引号和多种 PowerShell 构造组合检测；纯高熵、长 Base64、符号比例只判 suspicious，并通过 `obfuscation_hard_signal=false` 区分软证据。EDR-411/412 分别匹配命令与脚本的结构性证据，新增 EDR-513 只做低级别记录，减少浏览器编码参数误报及重复匹配。编码参数按完整参数识别，避免 `-encode-file` 等前缀误匹配。

复用 `dns_beacon.enable`：DNS 查询新增主标签熵、元音比例、连续辅音、数字字母交错及长度组合分析，输出 `dns_dga_score/signals/label`；EDR-514 对 60+ 软证据做低级别记录。DGA 词法分析不要求进程映像；频率/熵关联的现行窗口与归因边界见下方“DNS 异常通信关联增强”。两个开关仍默认关闭，新规则不请求终止或隔离，默认 dry-run 保持原样。

新 CTest 目标 `edr_bulwark_feature_tests` 覆盖正反例、生产规则和 EventBus/告警 JSON 集成；可直接运行 `ctest --test-dir <构建目录> -R edr_bulwark_feature_tests --output-on-failure`。功能对照、优先级、字段及检测边界见 [Bulwark 适配记录](docs/EDR_BULWARK_PORT_2026-10-09.md)。

IOC 测试夹具增加独占的进程临时目录及同名文件清理隔离回归，避免全量原生、IOC 分组、IOC 专组并行时，缺失 feed 用例释放的文件名被其他套件取得后相互替换或删除。混淆构造识别也检查操作符边界，`--joiner/--replace-file` 不算构造组合；编码命令支持完整的双引号参数。

### 行为学习基线（2026-10-11）

目录观察需要含 `image` 归因的文件事件，例如 Sysmon Event ID 11；普通 `collector_file_fallback` 目录监视事件缺少该归因，会被跳过。进程和网络观察也要求相应的父进程/进程映像字段。

`user/behavior_baseline_detector.cpp` 按小写映像文件名学习父进程创建的子进程、进程写入目录和连接端点。不同路径的同名程序共享基线，因此本能力适合作为调查线索；软件升级与部署变化也可能产生偏离。默认 `enable=false`，训练 86400 秒，偏离证据窗口 3600 秒，告警去重 600 秒，最多 4096 个映像及每类 64 个观察值。训练结束后冻结集合，新子进程/目录/端点分别计 40/30/30 分；默认输出门限 55，EDR-515 对 55–74 分仅记录，EDR-516 对 75–100 分告警。ATT&CK 标签 T1059/T1005/T1071 用于调查分类，偏离本身不能证明这些攻击行为；规则不请求终止或隔离。

污染保护需要同时开启 `behavior_enrich.enable=true` 来提供 `chain_score`，该上游开关也默认关闭；只开启行为基线时仍可学习与检测偏离，启动日志会提示污染保护缺少输入。`chain_score>=pollution_score`（默认 75）冻结该映像当前年龄周期的训练并持久化污染标记。超过 `max_age_days`（默认 30）清空旧观察重新训练；迟到事件不改变状态，重启后保留最后事件时间以拒绝旧事件重放。去重窗口内更高得分可以升级输出，避免记录级偏离压住后续告警。`baseline_path` 默认为 `%ProgramData%\EDR\behavior_baseline.json`，父目录须已存在且由可信管理员保护，空路径仅使用内存。有效基线通过独占临时文件、flush 与原子替换保存，在正常停机和 `--selftest` 消费线程退出后保存；非法、过期或超过 8 MiB 的文件不发布旧观察。基线文件存储进程名、目录和连接端点，需按本机遥测管理权限。配置整数有范围校验，路径拒绝嵌入 NUL，配置加载失败保留旧配置。

运行 `ctest --test-dir <构建目录> -R edr_behavior_baseline --output-on-failure` 验证 `edr_behavior_baseline_tests` 的训练、评分、配置及生产规则，以及 `edr_behavior_baseline_edge_tests` 的跨重启乱序、污染持久化、失效文件和并发/失败保存边界。模块字段与持久化格式见 CODE_WIKI。

行为学习基线批次的独立 Release 构建、41 项 CTest 通过/1 项权限跳过、163 项控制台测试及六种产品自测记录见 [行为基线交付记录](docs/EDR_DELIVERY_2026-10-11.md)。这些是该批次的历史结果；后续新增能力的当前全量验收见下方增量能力记录。

发布源码同时包含托盘启动脚本，并排除本地签名私钥、环境凭据、测试响应密钥、Python 缓存和托盘构建输出；测试密钥文件由用例自行生成，不作为项目配置分发。

### 2026-10-11 增量检测与可信查询

`LogonSuccessDetector`（`user/logon_success_detector.cpp`，T1110.001 / T1078）补充单账号爆破成功闭环：同一来源、端点、规范化远端地址和域账号在滑动窗口内多次失败后，以远程类型 3/10 成功登录触发 EDR-517。状态有容量上限，成功保留短期时间标记防止迟到记录重新告警；失败计数饱和在阈值。它与多账号密码喷洒检测分别启用。仅告警，不请求真实处置。

`DnsFailureDetector`（`user/dns_failure_detector.cpp`，T1568.002 / T1071.004）按可靠进程实例关联已完成的 DNS 查询，仅将成功 `0` 和 Windows name-error `9003` 纳入比例；未知状态不计入分母。达到查询量、不同失败名称数和失败比例时 EDR-518 记录；另有足够高熵失败时 EDR-519 告警。统计异常属于调查线索，不等同已确认 C2。默认关闭；需要 `enable_dns_etw=true` 或提供完整状态与可靠进程归因的其他 DNS 遥测。DNS ETW 通过同一进程句柄取得映像及精确创建时间，当前 PID 实例晚于事件或不可查询时不归因。

| 配置段 | 默认值与边界 |
| --- | --- |
| `logon_success` | `enable=false`；`window_seconds=300`（30–86400）；`state_capacity=8192`（256–8192）；`min_failures=10`（2–256）。启用 Security 日志后提供 4624/4625。 |
| `dns_failure` | `enable=false`；`window_seconds=300`（30–86400）；`state_capacity=2048`（256–8192）；`min_queries=20`、`min_distinct_names=10`（各 2–256）；`min_failure_percent=80`（1–100）；`min_high_entropy_failures=5`（1–256）。每实例最多保留 256 条观察。 |

规则启动和热重载对同一份文件内容执行 lint、解析和 SHA-256 指纹。语义错误阻断候选，重载失败继续使用原规则；warnings 输出日志并保持兼容。运行时将规则 ID 命名格式 `bad_id` 视为 advisory，以保留非空自定义 ID；独立 `edr_rule_lint` / CTest 的出厂命名格式校验仍严格。评分区间探针使用与运行引擎一致的 `regex_search`。

控制台 `GET /api/audit/chain/verify` 改为异步稳定快照验链，限制 256 MiB / 单行 64 KiB / 200000 条，超限或不可读返回 503。incident 只读查询在最多 50000 个可信状态上先筛选、统计，再分页，返回 `completeness`；详情也能查询第 1000 条以后的状态。`GET /api/response/audit` 异步读取最多 16 MiB / 20000 条的固定尾部窗口，分块读取与解析让出事件循环，快照变化、短读和 I/O 失败返回 503。同步 helper 保留供既有调用方使用。

registry watcher 改为按目标提交完整快照，读取、枚举或子值查询失败时保留原基线，避免恢复后把已有值误报为新写入。首次成功读取只建立基线；完整 HKU 枚举后才移除卸载用户的动态目标，枚举失败时保留已知目标及缺失基线。状态限制为 2080 个目标（动态 2048）、每目标 4096 个值/16 MiB、总计 65536 个值/64 MiB；超限候选拒绝并报告健康异常。静态通知覆盖、目标缺失情况及读取/通知失败计数反映当前状态，停止后活动通知数归零；沿用原 `enable_reg_watch` 开关。

新增 CTest：`edr_logon_success_tests`、`edr_logon_success_config_tests`（含两项检测配置与 EDR-517/518/519 正反例）、`edr_dns_failure_tests`、`edr_process_context_tests`、`edr_registry_watch_snapshot_tests`。启用新检测器时 `--selftest` 额外注入失败后成功登录、DNS name-error 合成序列，可验证 EDR-517/519 的产品分派与规则接线；默认关闭时保留原自测事件。阶段实施、验证及限制见 [增量能力记录](docs/EDR_VALUE_EXPANSION_2026-10-11.md)。

**2026-10-11 历史验收记录：** 当日独立 Release 构建通过；完整 CTest 为 46 项通过、1 项生产隔离恢复测试因权限跳过，控制台 171/171 通过，新检测器启用/禁用产品自测通过。最后一轮重编 triage/隔离测试 owner 权限改动后重跑完整 CTest、自测与代理校验（38/38、9/9）；构建前后 1063 个相关文件哈希一致，README 同步与空白门禁通过。此数据属于 2026-10-11 批次，不代表 2026-10-12 当前源码的最终验收；当前阶段状态见上方“采集覆盖与历史查询容量”。未实测驱动加载或管理员真实采集，详见对应批次交付记录。

### DNS 异常通信关联增强（2026-10-16）

`dns_beacon` 沿用已有配置和事件管线，按事件时间的 `(当前时间 - window_seconds, 当前时间]` 滑动窗口分别统计查询总数和 `dns_entropy > 3.5` 的查询数；两个配置阈值同时满足才输出分数。状态按来源、端点作用域及可靠进程实例隔离：使用 PID 与精确创建时间，或有效非零进程 GUID；本机遥测缺少端点字段时使用本机作用域。映像路径是可选展示字段，路径别名、重命名或缺失不会拆分同一可靠实例。仅映像名或裸 PID 不参与关联，PID 重用不会继承旧实例计数。无可靠身份时仍可产生独立的 DGA 词法证据。

EDR-244 对 10–19 分、EDR-243 对 20–100 分分别告警；同一事件序列跨入更高分档时再次上报，同档重复抑制，窗口内证据不足后重新武装。这两条规则均为 `action=alert`，统计异常只作为调查线索。检测器保持默认关闭；ReportOnly、未完成查询、缺失时间戳及超过当前时间五分钟的事件不参与分析，乱序事件不倒退已有实例窗口。

保留 `dns_beacon_query_count/high_entropy_count/window_seconds` 诊断字段。全局最多留存 100,000 条观测，达到预算时优先驱逐其他最久未观察的实例，单实例占满时丢弃自身最旧观测，计数成为当前窗口的下界；丢弃证据尚未过期时不会据此提前重新武装。`min_query_count`、`min_high_entropy_count` 的既有 100,000 上限仍可由单实例达到。实例数另受 `state_capacity` 限制；这些预算不等于进程 RSS 上限。

现有 `edr_bulwark_feature_tests` 覆盖生产规则升级和实例隔离，专属 DNS 用例覆盖窗口边界、身份、时间和容量。可运行 `edr_bulwark_feature_tests.exe rules/rules.json beacon` 只验证生产规则关联，或通过 CTest 运行完整目标。

本批最终独立 Release 构建通过，完整 CTest 为 56 项通过、1 项生产隔离恢复测试因权限跳过；25 个 DNS 专属用例、三种配置产品 selftest 和 182 个控制台测试通过。测试证据及容量、权限和真实采集的验收边界见上述交付记录。

### IOC 生命周期（2026-10-18）

现有 `threat_intel` feed 的每个指标新增可选 `valid_from`、`valid_until` 和 `revoked` 字段，覆盖哈希、证书、域名、IPv4/IPv6 和 CIDR。使用事件时间在 `[valid_from, valid_until)` 内匹配；`revoked=true` 不参与匹配。省略时间边界保持原有无期限行为，不新增采集或处置开关。

时间只接受 UTC `YYYY-MM-DDTHH:mm:ss[.1-7位小数]Z`，精度为 Windows FILETIME 的 100ns；非法日期、偏移时区、超过七位小数、非布尔撤销值和倒置/空时间窗口会拒绝整份候选并返回错误。复用既有 JSON、事件日志时间解析与事务替换；已验证 feed 的原子替换规则保持一致。这里是自定义 feed 的生命周期字段，不是完整 STIX/TAXII 导入。

过期证据会从进程关联中移除并重算分数，其他有效证据保留，避免过期哈希继续推动 EDR-439。无时间戳事件仅匹配无时间边界指标，且仅单事件评分；早于同进程已保存状态的事件也只单事件评分，不借用或覆盖未来证据。详情、示例和测试见 [IOC 生命周期](docs/EDR_IOC_LIFECYCLE_2026-10-18.md)。沿用 `edr_threat_intel_tests`、`edr_threat_intel_reload_tests` 和原生聚合测试，并覆盖正式 EDR-439/440 联动。

### 监控文件哈希 IOC（2026-10-18）

通用 `threat_intel` 现在接收 FIM 的 `FILE_INTEGRITY` 事件，使用 `fim_sha256` 匹配已有 SHA-256 情报。新增高危、仅告警规则 EDR-520：在配置监控文件新增或内容变化时发现已知哈希，无需等待文件执行。指标仍受有效期、撤销和最低分阈值约束。

文件事件仅单事件评分，不创建、借用或清理进程关联状态，不根据 PID 推断文件所属进程。仅接受 `added/modified`、`fim_baseline=true`、有效路径和完整 64 位十六进制摘要；删除事件携带的历史摘要不参与匹配。初始基线继续静默，不新增启动扫描或目录递归。需要启用 `enable_fim_monitor`、配置 `fim_watch_files`，并启用现有 `threat_intel` 自建 feed。详情与验证见 [FIM 哈希情报](docs/EDR_FIM_IOC_2026-10-18.md)。

`edr_fim_collector_tests` 的 CTest 调用现在传入正式规则文件，验证真实临时文件创建、原生 SHA-256、IOC 匹配和 EDR-520 告警的完整链路，以及文件删除不误报。原有 IOC 专项与原生聚合测试新增四组回归，覆盖 PID 为空、文件/进程证据隔离、缺失/畸形字段和生命周期约束。

### Defender ASR 与 Sysmon 进程篡改（2026-10-19）

沿用 `enable_defender_log` 的采集、bookmark 与健康链路，新增 ASR 1121 阻断、1122 审核和 1129 警告模式用户放行事件。保留 `asr_rule_id`、检测路径、进程名称与用户；提供方 PID 单独记录为 `defender_provider_pid`，ASR 事件不填充行为进程 PID。EDR-521 为 high/alert，EDR-522 为 low/log，EDR-523 为 medium/alert；规则要求事件来源、ID、操作类型及完整规则 GUID 一致，审核和用户放行不会被描述为阻断。

沿用 `enable_sysmon`，新增 Sysmon 25 进程映像篡改事件，映射为独立的 `PROCESS_TAMPERING`（59）。保留实际进程 PID、可用的 ProcessGuid 和原始 `process_tampering_type`，不以记录时间填写进程创建时间，也不覆盖进程树中的已知祖先和映像。EDR-524 为 high/alert，提供 T1055.012 调查关联；保留原始篡改类型，具体机制仍需调查。四条规则均不请求自动处置。

两项能力要求相应 Windows 日志源已存在并生成事件；不安装或重配置 Defender/Sysmon。采集订阅和测试复用同一查询构造函数；新增 `edr_sysmon_tamper_tests`，Defender 测试沿用原目标，CTest 都传入正式规则路径。字段、配置和验证边界见 [原生防护事件扩展](docs/EDR_NATIVE_PROTECTION_2026-10-19.md)。

### 原生运行证据与检测可靠性（2026-10-19）

沿用 `enable_taskscheduler_log`，采集器补充任务启动/完成（100/102）和动作启动/完成/失败/启动失败（200/201/202/203）。保留任务实例、动作路径、可用返回码和独立的引擎 PID、事件主体 SID。完成记录不直接代表动作成功；引擎 PID 不作为被监控进程身份。新增运行事件不会被任务注册规则或持久化计数器当作新的持久化配置。

沿用 `enable_defender_log`，补充受控文件夹访问的文件修改阻断/审核（1123/1124）与扇区写入阻断/审核（1127/1128），对应 EDR-525–528。阻断规则仅告警，审核规则为低级别日志；原始检测 ID 单独保留，Defender 提供方 PID 不参与处置。日志源与防护策略须已存在并生成事件。

`doh_abuse` 只统计完成查询，按来源、端点、完整映像路径与可靠进程实例隔离。未知身份仅保留单条查询证据，不累加重复或多提供方信号；零时间、矛盾创建时间、过远未来和同实例乱序输入被拒绝。每实例最多 1,024 条、总计最多 100,000 条窗口样本，超限移除最老证据，可能降低灵敏度。查询已知 DoH 域名是调查线索，不能单独证明实际使用 DoH 或绕过监控。开启该检测器时，`--selftest` 增加开始/完成成对的合成 DNS 查询，用于验证计数与生产分派，不发送 DNS 请求。

incident 页面按请求代次更新列表、摘要、详情与攻击链，筛选、翻页、重复打开与关闭详情后返回的过期响应不再覆盖当前结果或认证提示。启动规则 lint 只对 `score` / `*_score` 检查分数区间，按同字段谓词的 AND 语义计算接受集；所有字段仍检查正则类型与编译。该区间检查不分析跨字段 `condition:any` 是否绕过分数条件。

DNS 事件缺少稳定的单次查询标识，EventBus 不再按内容与两秒时间窗口推断重复；开始、完成和连续相同查询均保留，避免开始记录吞掉完成记录、频率或状态变化。其他事件类型继续沿用原有去重。DNS 遥测量可能增加，既有有界队列与健康丢弃指标继续适用。

新增 CTest 目标 `edr_taskscheduler_runtime_tests`、`edr_defender_cfa_tests`、`edr_doh_abuse_tests`、`edr_dns_delivery_contract_tests`，控制台竞态测试位于 `console/incidents_ui.test.js`。字段、设计选择、验证证据与权限边界见[本阶段记录](docs/EDR_RUNTIME_COVERAGE_2026-10-19.md)。

### 原生日志契约、文件删除与外发健康（2026-10-20）

Security 4697 使用原生 `ServiceFileName` 接通服务安装检测；4616 v1 的 UTC 时间转换为 100ns，严格检查日期和小数格式；4672 从 `Subject*` 恢复登录账户与会话 ID，保留 `LOGON_ELEVATED`。4672 不作为进程权限使用证据，提供方 PID 也不作为处置目标。沿用 `enable_security_log`、`svc_install.enable` 和 `time_change.enable`。

沿用 `enable_sysmon`，新增事件 23/26 到 `FILE_DELETE`，保留删除路径、进程 GUID、哈希、可执行标记与事件 23 的归档标记。删除事件不覆盖进程祖先，也不尝试打开已删除文件。启用 `history_tamper.enable` 后，历史文件删除可达现有 EDR-369（T1070.003 / T1562.003，high/alert）；23 的归档标记不证明副本目前仍存在。

`privilege_escalation.enable` 的关联按端点、来源和可靠进程实例隔离，执行 `state_capacity` 上限，并按每个信号的时间过期。缺可靠身份只保留当前事件分数，PID 为零不创建进程状态；零时间、过远未来、错误创建时间和同实例乱序不累积。Sysmon 7/10 与 Security 特权日志使用各自真实字段。该检测是提权调查线索，分数不证明提权成功。原开关、配置范围和 EDR-319 保持原契约。

Syslog 在初始化和解析目的地址成功后报告启动成功，重复启停可用；在途项与待发项共同受队列容量约束。健康快照新增 `syslog_enabled/state/running`、`syslog_pending/in_flight/capacity`、`syslog_enqueued/sent/failed/dropped/rejected/start_failures/last_error`（均为 `syslog_` 前缀键）。关闭时统计为 null，启动失败时保留失败状态。`sent` 仅代表本地 UDP 发送成功；目的地址在启动时解析，地址变更需重启外发通道，UDP 不提供远端确认或重试。

新增 CTest：`edr_security_log_contract_tests`、`edr_privilege_escalation_contract_tests`、`edr_sysmon_file_delete_tests`、`edr_syslog_forwarder_tests`；健康字段由 `edr_health_snapshot_unit_tests` 回归。启用 `history_tamper` 或 `privilege_escalation` 时，`--selftest` 增加相应合成输入以检查生产分派和规则命中，不操作真实文件或权限。详细字段及验收见[本阶段记录](docs/EDR_EVENT_CONTRACTS_2026-10-20.md)。

控制台测试的本机 HTTP 客户端统一使用 Node 原生 `http`，避免 Windows 动态分配的端口触发 Fetch 浏览器端口拒绝表；产品路由与鉴权契约保持原样。

### 传感器状态、任务审计与 HTTP 投递可观测性（2026-10-20）

沿用 `enable_sysmon`，接入 Sysmon 4 服务状态、16 配置更新和 255 内部错误，映射既有 `AUDIT_LOG`。保留服务/Schema 版本、配置引用/哈希和原始错误 ID/描述；不赋予行为进程身份。EDR-531/532 为 low/log，EDR-533 为 medium/alert；配置变化和传感器错误需要调查，不直接判定恶意。

沿用 `enable_security_log`，接入 4698 创建和 4702 更新任务审计，保留任务名、创建/修改主体及登录会话，复用 `TASK_SCHEDULER` 和既有任务名称检测。原生 `TaskContent` / `TaskContentNew` 最多保留 32768 UTF-8 字节，缺失、超限、编码错误分别显式标记，超限不冒充完整定义。v1 客户端和 RPC 字段只作元数据；主体账户不是任务运行账户。默认 `--redact=on` 时任务定义与脚本文本一样导出为 `[redacted]`，显式关闭脱敏才导出原始内容。

Security 4719 保留审计类别、子类别 GUID 与原始策略变化；EDR-529 以 low/log 记录变更。1104 通过 EDR-530 发出 medium/alert 的 Security 日志容量告警。任务创建/更新复用既有 EDR-032/033；本轮五条新规则严格匹配来源、原生 ID、操作和类型，只记录或告警，自动响应仍默认关闭。

HTTP 健康新增两组 `*_attempts/succeeded/failed/consecutive_failures/in_progress/last_attempt_100ns/last_success_100ns`。每次尝试（包括重试/异常）单独计数；同一快照满足 attempts = succeeded + failed + in_progress。时间是 FILETIME 100ns 十进制字符串；尚无对应观察为 null，禁用通道的全部新增指标为 null。成功表示 POST 被 HTTP 接受，不等于后端持久化或 spool ACK 成功；计数在 Reporter 实例的 Stop/Start 之间保留。

新增 `edr_sysmon_sensor_health_tests`、`edr_security_audit_visibility_tests`、`edr_reporter_metrics_tests`、`edr_task_content_redaction_tests`，共用生产规则并纳入 CTest；健康输出继续由 `edr_health_snapshot_unit_tests` 覆盖。启用上述采集开关时，`--selftest` 经原生解析器和生产分派注入对应合成记录。字段、优先级、审查与实际验收见[本阶段交付记录](docs/EDR_SENSOR_AUDIT_DELIVERY_2026-10-20.md)。

### 文件保护证据与 LSASS 句柄观测（2026-10-21）

沿用 `enable_sysmon`，补齐事件 27/28 的 PE 创建阻断与文件粉碎阻断证据（EDR-534/535，medium/alert）；两者映射 `AUDIT_LOG`，不伪装成成功创建或删除。事件 29 映射 `FILE_CREATE`，保留新 PE 创建事实，不单独判定恶意。字段依据微软签名 Sysmon 的只读 schema 4.91 输出核对；订阅查询保持原可选项，27..29 使用区间避开 XPath 复杂度限制。

沿用 `enable_defender_log`，对原生 5007 的具体 Paths/Extensions/Processes 排除键变更输出 EDR-536（medium/alert，T1562.001 调查线索）；同时支持 HKLM 配置与 Policies 范围。只有完整锚定的 `New Value` 才派生排除类别、条目和注册表键，保留原始旧/新值，不推断新增、删除或恶意性。提供方 PID 仅作元数据；冲突重复字段被拒绝。

`enable_lsass_sam_collector` 的 LSASS 采样使用完整宽度扩展句柄，每轮一次有界系统快照；按本轮已知进程句柄的对象类型过滤，使用 `CompareObjectHandles` 比较目标，支持只有 `PROCESS_VM_READ` 的句柄。事件是 `LSASS_HANDLE_OBSERVED` 句柄观测，不证明发生读内存或 SAM/SECURITY 文件读取。按源/目标进程实例、完整 handle 与权限去重，状态上限 65,536，单调时钟窗口锚定最近实际发布；系统快照上限 64 MiB。Stop 可打断轮询等待，已开始的同步源查询仍需返回。健康快照给出失败、抑制、淘汰与身份缺口，PPL 可见性保持未验证，不用快照成功代表完整覆盖。

进程树只从 `PROCESS_START` 建立祖先与映像，其他遥测保留原父链；未捕获启动的进程不由文件或网络事件补造父关系。LSASS 观测使用既有 `PROCESS_ACCESS` 和公共权限字段，避免误计真实内存读取；源采集器按配置去重，总线不叠加固定内容窗口。

新增 CTest：`edr_sysmon_executable_tests`、`edr_defender_exclusion_tests`、`edr_lsass_sam_state_tests`、`edr_lsass_sam_collector_tests`、`edr_lsass_snapshot_native_probe_tests`、`edr_process_tree_observation_tests`、`edr_credential_handle_delivery_tests`。原生探针只检查系统元数据与自持句柄，环境不可用返回 77 并显式跳过；其余回归不访问真实 LSASS。`--selftest` 随 Sysmon/Defender 开关注入相应原生解析样例。字段、来源、审查与完整验收见[本阶段记录](docs/EDR_EVIDENCE_COVERAGE_2026-10-21.md)。

构建来源快照记录受跟踪源码的删除和重命名，并拒绝打包目录残留已删除的受检文件。防火墙篡改检测忽略已禁用规则；计划任务注册关联和按用户统计的删除状态均有容量边界，并记录容量淘汰。`firewall_tamper.window_seconds` 和 `state_capacity` 为兼容保留项，当前无状态检测不使用它们，配置时会提示。主机隔离参数和系统快照测试的检查在 Release 构建中保持启用；隔离规则有效性及恢复仍需独立现场验证。`edr_ktest_wire_contract` 编译门禁检查 VM 驱动冒烟工具使用共享协议及当前 IOCTL 权限；`edr_registry_dedup_tests` 检查独立注册表操作不因内容相同而丢失，跨来源的同一操作可能因此保留多条观测。

审计分段契约验证器对链式记录拒绝不安全的 JSON 数字，即使舍入后的值恰好产生匹配哈希；分段生产写入、热窗口归档（`retained_range`）与检查点恢复均已接线。


GitLab source snapshots: use `-DEDR_IMONITOR=OFF` without the external SDK. iMonitorSDK is wired as a standard git submodule (`.gitmodules`, pinned to `3f3d8774`) — a clean clone restores it with `git submodule update --init`; CMake fails fast at configure time with the same hint when the SDK headers are missing, and `-DEDR_IMONITOR=OFF` builds without it. Source snapshots published through the GitLab API do not preserve local Git history or submodule entries; restore the pinned upstream revision via the same submodule step.

### 目录复制权限、WMI 生命周期与续读诊断（2026-10-22）

- `security_log_parser.cpp` 与既有 `DcsyncDetector` 新增 Security 4662 目录复制权限访问证据（T1003.006）。订阅在来源侧限定 `ObjectServer=DS` 与 Control Access 位；保留 Subject、64 位 LogonId、对象、权限 GUID 和成功/失败结果，提供方 PID 仅为元数据。`EDR-537` 是非机器、非系统账户的 medium/alert 调查线索，不表示凭据已复制；合法同步账户也可能命中。
- `sysmon_parser.cpp` 新增 19/20/21 的 filter、consumer、binding 生命周期，保留原生 Operation、查询、目标与两端引用。`EDR-538` 仅对 Created binding 产生 medium/alert（T1546.003）；Deleted/未知操作保留遥测，不推断进程身份或载荷执行，也不向既有 WMI 执行关联添加虚假订阅。
- `event_log_bookmark.*` 将运行时文件/API/资源故障归为 `unavailable`，内容、身份或信任策略无效归为 `corrupt`；两者都停止订阅并保留检查点及具体错误，不自动跳到未来事件。缺少检查点仍按已有首次续读策略处理。

沿用原开关：4662 需要 `enable_security_log=true`，产生 EDR-537 还需 `dcsync.enable=true`；WMI 生命周期需要 `enable_sysmon=true` 以及 Sysmon 实际采集 WmiEvent。各开关仍默认关闭。域控还需启用 Directory Service Access 审计及匹配对象 SACL；本轮未修改这些系统策略。新增规则均只告警，现有真实响应默认 dry-run 的门控保留。

新增三个独立 CTest 目标：`edr_security_directory_access_tests`、`edr_dcsync_audit_tests`、`edr_sysmon_wmi_subscription_tests`，并扩展现有 bookmark 与 Security 订阅回归。设计、来源、测试和现场边界见[阶段交付记录](docs/EDR_DIRECTORY_WMI_REPLAY_2026-10-22.md)与[实现计划](docs/superpowers/plans/2026-10-22-edr-directory-wmi-replay.md)。

### 显式凭据尝试与网络保护（2026-10-23）

- `security_log_parser.cpp` 接入 Security 4648：严格要求原生 provider、Security channel 与显式 `Version=0`，输出 `LOGON / EXPLICIT_CREDENTIAL_LOGON`。EDR-539 为 low/log，记录显式凭据尝试，重复记录也逐条交付；事件不证明登录成功，不计入成功登录或爆破计数。原生十六进制 `ProcessId` 按 32 位 PID 校验，提供方 PID 独立保存；没有可靠创建时间或父进程证据，不据此建立进程实例或父链。
- `defender_parser.cpp` 接入 Defender 1125/1126：分别输出 `NETWORK_PROTECTION_AUDIT`（EDR-540，low/log）与 `NETWORK_PROTECTION_BLOCKED`（EDR-541，medium/alert）。原始 `Destination`、检测 `ID`、进程名称与用户保留为证据；不解析 URL 或推断 C2、连接成功，提供方 PID 仅为元数据。

沿用 `enable_security_log` / `enable_defender_log`，默认均为 `false`；无新增配置键、依赖或采集器。实际事件取决于日志读取权限、Audit Logon 与 Defender 网络保护策略，本次实现不修改这些系统策略。新增独立 CTest `edr_security_explicit_credentials_tests`、`edr_defender_network_protection_tests`；针对性运行：`ctest --test-dir build -C Release -R "explicit_credentials|network_protection" --output-on-failure`。产品自测使用原生 XML 走解析、总线、分派、生产规则和 JSONL 输出，验收状态及现场边界见[交付记录](docs/EDR_AUTH_NETWORK_2026-10-23.md)。

## GitHub 发行版 1.3.2026.1020（2026-10-21 验收）

本版发布源码与离线 x64 安装器使用独立 GitHub 副本构建，规则 526 条。公开副本完整 CTest 为 69 通过、1 权限跳过、0 失败，控制台 202/202；本地完整工作区的静态 TLS 样例测试不随公开副本分发。五组产品开关/脱敏矩阵、安装器配置与回滚验证、676 个默认载荷文件哈希和安装/修复/卸载/数据保留验证通过。

发布验收同时修正了源码树外构建时测试规则/情报的相对路径依赖；CMake 将 fixture 配置到构建树。安装版 launcher 新增可选端口参数，验证使用系统分配端口与 IPC readiness；正式安装仍默认 127.0.0.1:8080，现有 Ghidra 进程保持运行。管理员服务、SYSTEM 启动和真实驱动加载仍未验收；可选驱动沿用 10/18 的测试签名产物。

完整功能、附件与验证边界见[本版发行说明](docs/RELEASE_1.3.2026.1020.md)，下载入口为 [GitHub Release](https://github.com/dtyuiuyfgtyuiuyfcgyuio/edr/releases/tag/v1.3.2026.1020)。

## 2026-11-05 响应、证据与历史查询

- 主机隔离仍默认关闭。启用后使用 Windows Filtering Platform（WFP）持久事务，阻断规则覆盖回环流量与管理地址之外的连接；例外 TCP 本地端口只在入站层豁免（2026-12-20 修正：此前出站层同样按本地端口豁免）。代理退出会保留隔离。启动和查询时核对 WFP 规则，无法确认时返回 `state_unknown`。操作提交后未能确认结果时返回 `outcome_unknown`。发现旧版 netsh 规则时先由管理员核对归属并迁移。真实响应仍需显式启用。
- 自动响应前证据目录必须是规范化的本地绝对路径。代理拒绝重解析点、不可信所有者及可被非受信主体修改的证据根。私有快照目录中的 manifest 在其余文件持久化后提交，写入失败会阻止响应。
- 告警和事件列表支持 `cursor` / `next_cursor`，游标丢失或重复时返回 409。告警保留旧 `offset` 入口，事件列表仅覆盖当前保留窗口。新 incident 记录最多包含 32 个告警引用，详情区分旧记录、超出保留窗口和证据读取失败。
- `console\start.cmd` 通过 PowerShell 启动控制台，密钥从环境继承。退出时仅停止本次启动的 Node 进程。情报查询缓存成功结果，上游失败可重新查询。
- 驱动 STATS 保留既有丢弃计数，新增损坏槽位与策略读取失败的可选计数。安装器按清单校验驱动哈希，按变体注册及卸载。跨变体切换需先卸载已安装的驱动，驱动仍是默认关闭的测试签名组件。升级先校验既有服务和控制台任务的归属，再停止组件。
- 现场响应门禁使用 `scripts\ci_windows.ps1 -RequireNativeResponse`。真实响应管道与原生文件恢复必须各自通过。缺失、跳过或失败会使门禁返回非零，CTest 报告仍分别记录失败和跳过。

## 2026-11-06 候选验证与维护

- Windows CI 归档验收制品和报告，Sigma 测试在独立 Python 3.12 x64 环境使用哈希锁定的 PyYAML。测试签名流程保留链接产物，使用证书存储中的签名身份签署副本，并在打包前校验两份摘要、签名和来源清单。
- 升级或卸载的停止阶段发生错误时，安装器恢复原本运行的自有服务和控制台任务。NONE/WFP 驱动的热卸载关闭，维护时先停用驱动并安排重启，再升级或卸载。MINIFILTER/ALL 通过 `fltmc unload` 卸载。
- incident 持久化在同一独占写入句柄上恢复哈希链和追加。Sysmon 9 现场 runner 要求同一精确记录 ID 同时出现于原生记录、订阅、EventBus 和已写入的 EDR-544。
- EDR-462/463 在同一来源与账号的事件时间窗口分别跨过 25 和 50 次时触发。EDR-220 仍由 `logon_brute_force.min_failures` 和 `dedup_seconds` 控制，相关采集和检测开关沿用既有默认值。
- 文件重命名事件保留旧路径。新 minifilter 在确认目标路径且事件容量允许时增加 `new_file_path`，旧驱动或目标无法确认时省略该字段。

## 服务保活与进程自保

代理服务启动后向已加载驱动注册自身进程并定期重新检查；驱动不可用时检测继续运行，Windows 事件日志报告自保状态，开启健康心跳时 `self_protection` 组件同时给出状态和错误码。驱动限制针对代理进程和线程的终止句柄，注册前已存在的句柄不受追溯保护；管理员通过 Windows 服务管理器正常停止和维护服务，直接结束进程也可能被拦截。此保护不保证抵抗管理员或内核级对抗。守护服务只处理曾观察到运行后的异常退出，正常停止不自动重启。

保活相关构建目标为 `edr_guard`；专项 CTest 为 `edr_guard_service_tests`、`edr_self_protection_client_tests` 和 `edr_driver_lifecycle_contract_tests`。服务恢复动作按 5 秒、15 秒和后续每次 60 秒配置，守护服务等待 90 秒后参与恢复，并限制为每 10 分钟最多 3 次启动尝试。升级最后一步以事务方式核验两服务恢复配置，失败恢复旧策略；正常维护先停止 `EDR-Guard` 再停止 `edr`。驱动完整自保需要单独安装并成功加载签名驱动，无驱动时保留检测并报告自保不可用。
`edr_guard.exe --configure-recovery` 用于管理员修复两项服务恢复配置；任何一项配置或核验失败都会尝试恢复两者原策略，并返回非零退出码及错误信息。

## 2026-11-07 持久化、维护与检测边界

- 安装维护使用 `packaging/windows/maintenance.ps1` 保存持久事务：停服前备份已验证的旧载荷、配置、服务恢复策略、运行状态及控制台任务。复制或系统集成失败、取消安装，以及下一次安装发现未提交事务时恢复旧载荷。管理员启动恢复任务用于重启后恢复；备份损坏或组件归属异常会保留事务并停止。手动维护按同一 `-TransactionId` 依次执行 `setup.ps1 -Action Preflight`、`Install`、`Commit`；`Recover` 恢复未提交事务。`Preflight` 必须指定待安装的 `-DriverManifestFile`，即完整 payload 清单。专项回归为 `powershell.exe -File tests/installer_maintenance_tests.ps1`，Windows CI 与来源清单强制包含 `installer-maintenance` 门禁。
- 告警、incident 和原生响应账本通过 `user/audit_ledger_segments.h` 使用 v1 分段清单。默认按 64 MiB 或每段 100000 条轮转；incident 的既有 `max_records` 用作每段轮转阈值。旧日志原件保留，默认不清理旧段。每个账本持有独占写入锁；默认完整历史模式冷启动逐段验证，启用 retained_range 时，响应账本会核验并重放保留的归档段以验证检查点，告警和 incident 账本只验证留存窗口。响应请求的未完成状态恢复后才开放动作。单条 JSON 上限统一为 8 MiB，控制台仍另有限制查询总字节数、记录数和保留窗口。缺段、损坏、未提交轮转或超预算均显式返回不可用，禁止把局部结果当成完整历史。
- 登录失败窗口按端点、规范化来源 IP、域、账号及可靠 SID 分开累计，Windows 不变区域 Unicode 大小写归一。缺失域或 SID 的记录使用独立的未知身份空间；缺少账号或有效远程 IP 时不累计。超出系统时间五分钟容差的未来事件不修改状态，迟到或时钟回拨事件不消耗批次计数。EDR-220 的批次门槛与 EDR-462/463 的持续窗口独立；EDR-463 只标注单账号口令猜测，不再标注密码喷洒。
- `task_abuse.min_score` 在注册、更新和删除突发分支生效，低于门槛的记录不消耗去重或删除突发状态。Sysmon 现场 runner 另检查日志清空证据、文件创建时间及记录范围；代际变化或读取失败时返回未完成。
- 驱动启动失败后的回调注销若仍失败，会写入诊断并触发显式内核 fail-stop，避免系统卸载仍被回调引用的映像。此终止路径须在可恢复 VM 中验证；NONE/WFP 的受控重启维护及 MINIFILTER/ALL 的卸载约束保持生效。源码实现、本地测试、管理员现场验收与正式签名发布分别记录，测试包不代表生产发布。
- 保留事件历史通过只读 `GET /api/events/history?limit=200&cursor=...` 查询，复用现有轮转文件快照；按最新追加顺序跨文件分页，`limit` 为 1–1000。每次查询最多读取 16 MiB，游标绑定保留窗口并在十分钟后过期；追加、轮转或控制台重启也可使其过期，返回 409。缺段、坏记录、不可读或断尾返回 503，预算耗尽显式标为 `partial`。它包含轮转文件，但不会声称包含已淘汰的历史。
- 打包入口显式区分 `-PackageType Test` 与 `Production`；当前仅生成带 `/pa` 证据的测试包，正式类型在驱动生命周期、同源远端/现场及 `/kp`、用户态和安装器时间戳签名全部核实前被阻断。本地化 MSVC 的头文件依赖问题仍按现有构建说明处理；验收须重编译受影响对象或使用干净构建目录。

## 2026-11-08 EventBus 预算与审计分段配置收口

- `audit_segments.max_records` 显式 `0` 现按文档语义沿用各账本默认值；`1–999` 仍拒绝，避免把过小预算误当默认。配置回归覆盖显式 0、上下边界及非法子范围。
- `edr_event_delivery_tests` 增加慢消费 backlog、多生产者并发与停止后重配置场景：持续采样断言 `pendingBytes` 不超过字节预算，每个入队、淘汰或拒绝事件恰好收到一次 `onConsumed` 终态回执。以上仅为本地单元/并发回归，真实 RSS 与生产负载仍属 T11 现场测量范围。

## 2026-11-09 长期审计留存检查点、驱动代际同步与维护事务收口

- 审计分段清单（`user/audit_segment_manifest.h`、`user/audit_ledger_segments.h`、`console/audit_segments.js`）新增 `retained_range` 长期留存归档与 `checkpoint` 恢复闭环：`RetainHotSegments` 在归档旧封存段前逐段重算磁盘 SHA-256、字节数与记录数，移入 `archived_segments`（原文件原样保留在磁盘，默认不删除旧段），并将 `coverage` 更新为 `retained_range`。原生响应账本归档前额外生成检查点（包含已归档前缀终态 `request_ids` 并强校验 `pending_attempt == false`），拒绝在存在未完成 `attempt` 的段边界归档；冷启动从检查点与热保留段继续验链，同时保持对已归档 `requestId` 的幂等防重放。
- 内核驱动新增 `driver/policy_queue_sync.h` 与 `EDR_POLICY.Generation` 代际同步：`EdrPolicyUpdate`、`EdrPolicyApplyCommandLine` 与 `EdrIoctlSetConfig` 在同一策略自旋锁内递增代际并立即同步更新 `Queue.ConfigMask`（`edr_driver_protocol_tests` 覆盖单调性与掩码一致性）。
- 安装维护脚本对卸载时移除服务或任务失败提供补偿。WDM 变体（`NONE` / `WFP`）的 `setup.ps1 -Action PrepareMaintenanceReboot` 将驱动设为按需启动（`Start=3`）并保存 `awaiting_reboot`。卸载动作移至确认后的 usUninstall。计划内开机恢复保留维护窗口，显式 Rollback 可取消。取消卸载、文件阶段中断和重启接管仍需现场验证，详见[维护审查 V01、V02](docs/EDR_PROJECT_REVIEW_2026-12-20.md)。
- 补齐 `CanaryManager` 独立 CTest 目标 `edr_canary_manager_tests`（覆盖部署、篡改检测、幂等清理与 `..` 目录穿越拒绝），并在 `netprovider_persist_detector` 与 `control_panel_proxy_detector` 中统一拦截 `..` 路径穿越。



2026-11-11 响应审计检查点恢复会重新核验归档记录并比较请求 ID；归档缺失、损坏或检查点 ID 不一致时拒绝开放写入。此验证随归档增长增加冷启动 I/O；全历史资源上限与外部可信锚点仍待解决。

## 2026-11-14 可靠交付基线

- 进程树及 dispatch 接线在 EventBus 消费开始前建立；`--selftest` 检查首条合成 PROCESS_START 的进程树观察结果。新增 CTest `edr_startup_pipeline_integration_tests`，使用当前构建制品，不加载真实采集器。
- incident 以 `open/update/merged/incident` 持久化生命周期，合并记录带 `merged_into`，关闭记录带原因；低计数过期、容量淘汰和正常停机也有终态。200 ms 消费线程维护使用单调空闲时钟且不越过最早排队证据，避免积压拆链和历史重放污染事件时间水位。更早的阶段证据同步修正 firstSeen 与首条规则归属。
- Node 验链拒绝真实空物理行并保留实际行号，正常 LF/CRLF 终止符仍有效。`/api/response/audit` 和 `/api/audit/chain/verify?file=response` 在哈希可信度之外返回控制台 phase 的 `semantic_trust`；pending/未知/矛盾记录保留调查可读性，不作为已确认成功。原生响应账本采用显式 `responseAudit` 校验，按原生 attempt/outcome 和 checkpoint 契约验证，不按字段猜测账本类型。
- `auto_response.isolate_before_terminate` 复用持久 WFP 隔离及配置的管理通道；启用自动响应时，缺少真实终止、树处置、主机隔离或合法管理策略的组合在启动时拒绝。身份与持久 attempt 前不执行隔离，Rejected/Unknown 阻断后续终止；默认真实响应开关保持关闭。
- 审计容量按三类账本分别计量，包含受验证的崩溃遗留临时 manifest；`manifest_bytes` 包含当前与遗留临时元数据，在 4 MiB 预算的 80% 预警，90% 前停止新增准入。响应就绪状态在首次请求前预判 attempt、outcome 和轮转元数据空间。原件保留且不切换空账本。健康增加 storage total/quota、manifest bytes 和维护失败计数；这不等于自动清理或无限留存。
- 托盘仅允许回环 HTTP 或 HTTPS，不回退连接目标，也不跟随重定向转发密钥。`console/start.ps1` 传递实际端口、TLS 与 IPv6 地址。防护卡片只陈述观察到的事实：EDR 服务状态取自服务控制管理器（`console/tray/AgentServiceProbe.cs`），名称为 `edr` 的进程只作线索，任何状态都不再显示“此设备受到保护”（2026-12-20 修正；判定在 `console/tray/ProtectionStatus.cs`）。独立验证：`dotnet run --project console/tray/tests/EdrTray.Tests.csproj -c Release`，以及 `powershell -NoProfile -File console/tray/tests/launcher.test.ps1`；托盘尚未进入安装载荷。
- MCP 保留官方 SDK，兼容更新 Hono 锁定依赖；构建前设置 UTF-8 代码页，避免中文 MSVC include 前缀乱码造成 Ninja 漏跟踪头文件。负载继续复用 `scripts/measure_edr_load.ps1`，结果仅适用于记录的场景与制品。

## 2026-12-20 审查后修正与分支治理

对应 [2026-12-19 计划](docs/superpowers/plans/2026-12-19-edr-review-development-plan.md)的 Tray 状态修正、A3、B5 与 D1；任务台账见该计划末尾。

- 托盘防护卡片改为陈述事实：“EDR 服务运行中”“EDR 服务运行中，控制台离线”“需要检查 EDR 防护”“无法确认 EDR 服务状态”。服务状态查询服务控制管理器中的 `edr` 服务；只存在同名进程时判为“需要检查”，不再得出“受保护”的结论。
- 主机隔离的出站层不再按本地端口豁免（见“启用真实响应操作”）。读回同时接受当前形态与升级前的旧形态，完整的旧规则集仍可解除；新旧混合、缺条或被改动的规则集返回 `state_unknown`。新形态下的实机阻断尚未验证。
- EDR-545、EDR-546、EDR-451 的规则注释改为与实际可达信号一致：阈值未调整；低于阈值的信号（删除阻断规则 35、其他入站放行 50、可疑任务名 45、可写目录落地辅助程序 60）只写入对应 `*_score` 字段，供关联与狩猎使用。计划任务“注册后快速删除”的 verdict 由两档同为 SUSPICIOUS 改为 ≥75 记 MALICIOUS；没有规则匹配 verdict 字段。
- 规则 lint 告警基线门禁随发布线增量回灌：`scripts/check_rule_lint_baseline.py` 对 `edr_rule_lint --json` 的（规则 ID、告警码）做只减不增检查，当前基线 27 项。它尚未接入 `scripts/ci_windows.ps1`。`collect_cpp_coverage.ps1` 与 `collect_portable_cpp_coverage.sh` 只做过语法校验。
- 发布线其余增量评估结论：GitHub 工作流、发布打包脚本与 `docs/RELEASE_1.4.2026.1126.md` 绑定发布线的 CTest 跳过集合、旧驱动二进制和 `.omo` 构建结果，须在重新发布 `main` 时一并处理；`console/server.js` 的摄取回滚、七个采集器的线程启动回滚、Webhook 日志脱敏与两个测试头文件的回灌，等待并行会话结束对相关共享文件的修改。

本轮验证范围：托盘与测试用 VS BuildTools 的 Roslyn 编译器对照 .NET 10 运行时编译，17 项托盘测试通过（本机没有 .NET SDK，未执行 `dotnet build`，也未启动托盘窗口）；`edr_host_isolation_tests` 9 组通过，`host_isolation.cpp` 在四个链接它的目标下均 `/W4` 零警告；`edr_native_tests` 全量通过；规则 lint 539 条、0 错误、27 警告，基线门禁通过且对发布线的旧基线能报出 5 个新增项。未做：WFP 实机隔离、覆盖率脚本实跑、GitHub 工作流实跑。

_README 生成日期：2026-12-24，基于当前工作目录源码整理。_
