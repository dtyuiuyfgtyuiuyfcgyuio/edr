# EDR Agent

面向 Windows 平台的端点检测与响应（EDR）原型：多源遥测采集 → 有界事件总线 → 行为增强 → JSON 规则引擎（MITRE ATT&CK 映射）→ 告警 / 上报 / 认证响应，配套本地 Web 控制台。

**507 条规则**（`EDR-001` ~ `EDR-514`，覆盖 248 项 ATT&CK 技术、13 个战术）· **36 个采集器** · **164 个检测器** · **10 个解析器** · **202 个测试套件**。逐条评分与规则索引见 [`CODE_WIKI.md`](CODE_WIKI.md)。

> **免责声明**：安全研究 / 原型验证用途。进程终止、文件隔离、主机隔离具有破坏性，请在**隔离测试环境**中使用；所有破坏性操作默认 dry-run。

---

## 功能特性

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

平台能力：金丝雀蜜罐（T1083 / T1005）、健康心跳（含 EventBus 分发延迟观测 `dispatch` 组件：消费线程逐事件类型 QPC 计时统计 + 慢分发限频告警，见 [`CODE_WIKI.md`](CODE_WIKI.md) 附录 S）、ATT&CK 覆盖率报告（`GET /api/rules/coverage`）、安全响应通道、规则热重载（`rule_reload`，运行期按指纹原子切换规则集且解析失败不中断检测）、Web 控制台（triage / 狩猎 / 进程树 / 攻击链回放 / SOAR playbook 手动触发 / incident 只读页：统计卡、列表、详情、攻击链、分页与过滤，无处置按钮）、审计哈希链（`GET /api/audit/chain/verify`；JSONL 特殊字段如 `__proto__` 也参与哈希）、证据只读浏览、Ghidra 只读 MCP。incident 四个只读路由会对链损坏、断尾或不可读日志返回 503；缺文件返回空并标记 `missing`，旧格式标记 `legacy` / `mixed`。哈希链没有外部可信锚点，拥有文件写权限者可整体重算或截短链。控制台全部 JSONL 持久化（alerts / events / triage / playbooks / 审计 / incidents）在读写两侧统一做 dataDir 包含校验（`console/path_guard.js`，回归测试 `console/path_guard.test.js`），路径逃逸一律拒绝；`/api/playbooks/:id/run` 等敏感路由维持 admin API key 鉴权。`edr.exe --triage [--out <dir>]` 一次性导出只读 triage 诊断包（完整配置原文 / 规则摘要 / 告警 / incident / 响应审计尾部 + manifest，**包内含完整配置，注意分发范围**），布局与语义见下文「导出 triage 诊断包」。

新增行为检测（默认关闭，遵循统一 `*_score` → 规则匹配管道，见 `user/` 同前缀实现文件）：邮箱转发规则 `mailbox_rule`（T1114.003，`mailbox_rule_detector.cpp`，EDR-484/485）、LLMNR/NBT-NS/mDNS 投毒 `llmnr_poison`（T1557.001，`llmnr_poison_detector.cpp`，EDR-486/487，依赖 `enable_listener_monitor=true`）、网络提供程序 DLL 持久化 `netprovider_persist`（T1556.008，`netprovider_persist_detector.cpp`，EDR-488，REG_WRITE 双形状）、密码管理器库窃取 `password_vault`（T1555.005，`password_vault_detector.cpp`，EDR-489/490）、ARP 缓存投毒 `arp_poison`（T1557.002，`arp_poison_detector.cpp`，EDR-493/494，ettercap / bettercap / arpspoof 与 `arp -f` 静态表加载）、云实例元数据凭据窃取 `cloud_metadata`（T1552.005，`cloud_metadata_detector.cpp`，EDR-496/497，169.254.169.254 / 云元数据主机 / 令牌拉取形状）、邮箱委派权限滥用 `mailbox_delegate`（T1098.002，`mailbox_delegate_detector.cpp`，EDR-491/492；`-accessrights` / `-extendedrights` / `-grantsendonbehalfto` 取值只在该授予 cmdlet 自己的语句区间内解析——多语句中后随 `Remove-*` 携带的 FullAccess 不为早前 `Add-*` 背书，PowerShell 反引号续行按软空白处理）、GPP 组策略首选项凭据窃取 `gpp_password`（T1552.006，`gpp_password_detector.cpp`，EDR-500/501，Get-GPPPassword / gpp-decrypt / SYSVOL Groups.xml）、Control Panel 代理执行 `control_panel_proxy`（T1218.002，`control_panel_proxy_detector.cpp`，EDR-502/503，`control.exe` 驱动 `.inf` / 用户可写路径 `.cpl` 与 `Control_RunDLL` 形状）、隐藏本地账户 `hidden_user_account`（T1564.002，`hidden_user_account_detector.cpp`，EDR-504/505，Winlogon `SpecialAccounts\UserList` 写 0，REG_WRITE 双形状 + 命令面）、口令策略侦察 `password_policy_discovery`（T1201，`password_policy_discovery_detector.cpp`，EDR-506/507，AD 策略 cmdlet / `net accounts` / `secedit /export`；带 setter 参数的 `net accounts` 属改策略，归 `account_op`）、MSI 安装包滥用 `msi_package_install`（T1546.016，`msi_package_install_detector.cpp`，EDR-508/509，msiexec 安装动词 + 远程 URL/UNC 或用户可写路径的包）、事件日志枚举 `log_enumeration`（T1654，`log_enumeration_detector.cpp`，EDR-510/511，`wevtutil el` / `Get-WinEvent -ListLog` / 指名安全通道；`clear-log` / `cl` / `sl` / `qe` 刻意不匹配）。账户访问移除 `T1531` 由既有 `account_op` 检测器覆盖，55–74 分带新增 EDR-495（`net user /delete`、`/active:no`）；聚合分低于 55 的事件（如 50 分 `net user /active:yes` 账户启用）不写任何 `account_op_*` 字段。告警外发：`webhook` 段开启后，**所有落盘告警（含自动响应 follow-up 告警）**经告警落盘钩子（`alerter.cpp` 的 `SetSink` 监听器，参数与 `alerts.jsonl` 落盘行同文）转发到 `webhook_notifier.cpp`，以 JSON 信封 POST 到运维配置的 URL，每条恰好一次、不双份——有界队列满时丢最旧、失败**不重试**（只计数并限频记日志）、析构时有界冲刷；sink 跑在事件消费线程上，其异常被 Alerter 收口（首次失败记一条 stderr、此后静默但持续计数），不影响告警落盘；告警内容含主机名与完整告警 JSON，属敏感遥测外发，启用前请确认接收端与传输路径可信。

手动 playbook 现含 `ransomware-contain` 和 `suspend-investigate`；自定义步骤可选 `terminate`、`quarantine`、`isolate`、`unisolate`、`suspend`、`resume`。进程动作要求 PID 与创建时间，文件隔离要求路径与 SHA-256；告警或人工模板缺少目标身份时停止，不再补占位值。步骤失败或结果未知时停止后续动作，dry-run 步骤不能接续真实处置。执行返回 `runId`，管理员可用 `/api/response/audit?runId=<UUID>&phase=attempt|outcome` 按 `caseId`、步骤及原生 `requestId` 追查；控制台写入的响应审计现接续 SHA-256 哈希链，旧 JSONL 前缀保持可读。审计写入失败时停止执行。真实处置仍需显式开启相应响应开关，默认 dry-run。

## 架构概览

三层：内核驱动 `edrdrv.sys`（WDM 风格回调 + 环形队列）→ 用户态代理 `edr.exe`（C++17）→ Web 控制台（Node.js Express + WebSocket）。

```
采集层(36 采集器) → EventBus(容量 8192, 溢出丢最旧并计数) → 增强(AMSI / SilverFox / 行为评分)
   → RuleEngine(507 条规则) → 输出(本地 JSONL / 事件日志 / HTTP 上报) → 响应(命名管道, 默认 dry-run)
```

项目级子代理位于 `.cursor/agents/` 与 `.codex/agents/`：Cursor 34 个 / Codex 34 个，职责、触发条件、输入输出和交接约定见 [`AGENTS.md`](AGENTS.md)。七个新增角色与三份补齐镜像已落盘，Codex TOML 显式使用 gpt-6-luna 和 high/xhigh。角色文件存在不代表当前会话已重新加载；本轮实际协作使用显式模型派发。

配置门禁依赖 Python 3.12+ 标准库 tomllib：`py -3.12 scripts/agent_config_check.py --json` 检查双端集合、职责正文、模型及角色思考强度；`node scripts/readme_sync_check.js` 同样调用该校验，缺失/空目录、非法类型或不可用运行时不能静默通过。

## 目录结构

```
common/    用户态 / 内核态共享头文件（edr_event.h 线格式、edr_ioctl.h）
.cursor/agents/  项目级子代理（34 个；职责、触发与交接见 AGENTS.md）
user/      代理源码：main.cpp、config、event_bus、rule_engine、
           collector_*.cpp、*_detector.cpp、alerter / reporter / response_server / auto_responder
driver/    内核驱动 edrdrv.sys（proc_notify / reg_notify / event_queue / build_driver.bat）
rules/     rules.json（507 条）+ silverfox_ioc*.json + threat_intel.json
config/    edr.config.json 默认配置
console/   server.js / playbooks.js / incidents.js / response_client.js / public / tray
           mcp/ 控制台只读调查 MCP（见 console/mcp/README.md）
tests/     native_tests.cpp + *_tests.cpp
scripts/   验证 / 部署 / 签名脚本      tools/  Ghidra + ghidra-mcp
docs/      有证据的 EDR 功能缺口清单与实施计划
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
| `--triage --out <dir>` | 导出只读 triage 诊断包后退出（**包内含完整配置原文，注意分发范围**；详见下文） |
| `--help` / `-h` | 打印用法 |

### 导出 triage 诊断包（--triage）

```bat
build\edr.exe --triage --out D:\triage\host-a
```

只读导出，不写 / 不锁 / 不轮转任何运行时状态（建议代理停止后执行）。固定名文件集：

- `config.json`：**完整代理配置原文逐字拷贝——包内含完整配置，注意分发范围**。
- `rules_summary.json`：规则条数 + 完整规则文件的 SHA-256（规则原文不拷入包）。
- `alerts.tail.jsonl` / `incidents.tail.jsonl` / `response_audit.tail.jsonl`：三本账各取尾部 N 行（默认 1000）。
- `manifest.json`：每文件 sha256 / bytes / lines / missing，**最后写出**——没有 manifest.json 的目录是中断的导出，不得信任或分发。

缺文件标记 `missing` 并继续导出；`--out` 目录必须为空（与账本同目录放行，同名包文件拒绝覆盖）；tailLines 合法域 100..100000（当前 CLI 使用默认值 1000，无独立开关）。`--triage` 与 `--selftest` / `--baseline` / `--sysinfo` / 服务动作互斥，一次只允许一个动作。

### 启动 Web 控制台

```bat
cd console
set EDR_INGEST_API_KEY=<sensor-secret>      :: 传感器上报密钥
set EDR_READ_API_KEY=<operator-secret>      :: 分析师只读密钥
set EDR_ADMIN_API_KEY=<admin-secret>        :: 管理员处置密钥
npm start
```

默认监听 `http://127.0.0.1:8080`（`PORT` / `EDR_BIND_HOST` 可改）；演示可用 `console\start.cmd`（内置演示密钥）。证据目录由 `EDR_EVIDENCE_DIR` 决定（默认 `C:\ProgramData\EDR\evidence`），证据路由均为 `read` 以上鉴权且只读。

### 启用真实响应操作

默认全部 dry-run（仅审计日志；主机隔离仅手动触发）。启用步骤：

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

### 运行测试

```bat
ctest --test-dir build --output-on-failure              :: 全部（CTest）
build\edr_native_tests.exe                              :: 原生测试全量（用法见 --help）
build\edr_native_tests.exe --credential-detectors       :: 分组专项，可单独或组合使用：
::   --detection-rules  --response-path  --browser-extension  --auto-response  --named-pipe-abuse
::   --clipboard-theft  --powershell  --startup-watch  --gap-only
::   --reporter-delivery  --audit-recovery  --incident-correlation  --response-identity  --response-replay
cd console && npm test                                  :: Web 控制台测试
```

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
| 健康心跳 dispatch 组件 | （暂无独立配置键，随 `health.enable` 启用） | EventBus 消费线程逐事件类型分发延迟观测：QPC 计时（Scope RAII 包裹 sink 调用）→ 64 直索引槽 + other 桶滚动统计；单次分发 >50ms 限频 stderr 告警（30s 共享冷却）；经健康心跳 `dispatch` 组件输出 4 个数字前缀汇总键 + 最慢类型明细（自带 64 键预算防截断）。当前构造为硬编码 `(true, 50000us, 30s)`，enable / 阈值 / 冷却暂不可配置（技术债） |
| 死键（仅接受不生效） | `accessibility_hijack.dedup_window_seconds` / `accessibility_hijack.state_capacity`；`golden_ticket` / `hidden_artifacts` / `input_simulation` / `wifi_cred_theft` 各自的 `min_score` 与 `dedup_window_seconds`；`auto_response.enable_kill` | 解析时接受并在启动 stderr 注记 `accepted but not consumed`：accessibility_hijack 检测器内置去重且使用固定状态容量；四个检测器 ctor 无 `min_score` 门（生效的是 55+ house band），其有效去重键是同段的 `window_seconds`；自动终止的真实门控是 `response_channel.enable_process_termination` |
| Webhook 告警外发 | `webhook.enable`、`webhook.url`、`webhook.timeout_seconds`、`webhook.queue_capacity` | 默认关闭；URL 由运维配置；所有落盘告警（含自动响应 follow-up）经 Alerter `SetSink` 以 JSON 信封 POST 外发，每条恰好一次，队列满丢最旧，失败不重试（计数 + 限频日志） |
| 规则热重载 | `rule_reload.enable`、`rule_reload.poll_seconds` | 周期比对规则文件 mtime、大小与 SHA-256 指纹，变化时原子切换规则集；解析失败保留上一版并等文件再变后重试（默认关闭） |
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
- 原生告警、incident 和响应账本在启动续链时逐行校验序号、`chain_prev`、payload SHA-256 与 `chain_hash`；断尾、篡改和顺序错误直接 fail-closed，连续 legacy 前缀保持兼容。
- `Reporter` 暴露线程安全的 `DroppedCount()` / `QueuedCount()`，`HealthHeartbeat` 输出告警与事件上报队列的 `reporter_queued` / `reporter_dropped` 及 `event_reporter_queued` / `event_reporter_dropped`，指标只读且不参与检测或处置。

## 贡献指南

- 分支 `feat/xxx` / `fix/xxx`，小步提交，PR 建议 < 400 行。
- 代码约定：C++17、命名空间 `edr`、内部 UTF-8 + Win32 宽字符（`/utf-8`）、不用异常（规则加载除外）、`/W4` 不引入新警告。
- 新检测器 / 解析器必须配套 `tests/*_tests.cpp`；涉及响应操作的测试用 `response_test_child.cpp` 子进程。
- 合入前必须通过：构建 → `ctest --test-dir build --output-on-failure` → `--selftest` → （改动 `console/` 时）`npm test`。
- 改动本工作区后必须执行 `node scripts\readme_sync_check.js`，退出码非 0 视为未完成；模块级说明同步 `CODE_WIKI.md`，构建坑位同步 `CLAUDE.md`。

## 相关文档

[`CODE_WIKI.md`](CODE_WIKI.md)（架构 / 模块 / 事件字段 / 规则索引 / ATT&CK 全表）· [`CLAUDE.md`](CLAUDE.md)（构建与验证约定）· [`rules/SILVERFOX.md`](rules/SILVERFOX.md) · [`console/mcp/README.md`](console/mcp/README.md)（控制台只读调查 MCP）

本轮审查与代理输入输出契约见 [`docs/EDR_GAP_REVIEW_2026-09-26.md`](docs/EDR_GAP_REVIEW_2026-09-26.md)；已实施步骤和验证门禁见 [`docs/EDR_REMEDIATION_PLAN_2026-09-26.md`](docs/EDR_REMEDIATION_PLAN_2026-09-26.md)。

2026-10-03 增量审查见 [`docs/EDR_GAP_REVIEW_2026-10-03.md`](docs/EDR_GAP_REVIEW_2026-10-03.md)，包含 29 项分级发现；[持续运行设计](docs/superpowers/specs/2026-10-03-edr-continuous-operations-design.md) 与[第一期计划](docs/superpowers/plans/2026-10-03-edr-phase1-correctness.md) 对应的协议、Reporter 队列、incident 查询、规则 lint、角色配置、Event Log 重放、安全恢复、spool 和健康指标已落地。各项运行证据及环境验收限制以[交付记录](docs/EDR_DELIVERY_2026-10-04.md)为准。

驱动终止 IOCTL 固定使用 4 字节 PID，请求和解码使用共享契约；旧 x64 驱动按 HANDLE 长度读取，必须与新用户态同步升级。协议单测不能代替真实驱动加载验证。规则 lint 可用 `edr_rule_lint rules/rules.json --json`，错误退出非零；CTest 注册单元与生产规则检查，两个历史 ID 仅作为精确兼容例外。

Reporter 未确认队列容量包含单个 in-flight 项；成功只确认所发 ID，溢出丢最旧 pending（仅 in-flight 占满时丢新项），失败重试同项。默认缓存为内存；可选 `reporter.spool` 提供有界、受保护的磁盘 backlog，持久化成功后才接受新项，匹配 ACK 后删除，重启补报。目的 URL 的 SHA-256 绑定拒绝跨目的地补报，允许同 URL 凭据轮换；旧未绑定 spool 保留并显式拒绝自动恢复。incident 查询独立报告 `completeness`：发现第 200001 条非空记录时四个查询路由一致返回 503；完整候选先按时间降序、ID 升序排序再限额，列表 offset 从最新结果开始。四路查询异步流式验证稳定快照，默认文件/单行上限为 256 MiB/64 KiB，状态索引最多 50000 个 incident；超限或文件变化返回失败，不发布部分结果。

响应 readiness 单独返回 `audit.available/pending/writable`；真实动作要求审计可写，未完成 attempt 和写失败均阻断后续动作，只读隔离状态查询仍可用。自动响应记录动作实际状态与 `audit_written`，outcome 未落盘时报告 `audit_failed`，不会自动重执行动作。incident 文件应用受保护的所有者 DACL；告警文件通过同一受保护句柄追加并执行 OS flush，失败锁定写入且不通知持久化 sink。

进程树计划保存 PID、创建时间与父实例，动作使用已验证的进程句柄；当前 PID-only 驱动终止协议不能证明调用方目标创建时间，因此用户态响应暂停该升级回退。文件删除按已验证句柄设置 disposition，失败返回拒绝/失败，不再排入按路径执行的重启删除。新增 `edr_response_identity_tests`、`edr_response_stream_replay_tests` 和独立 `edr_alerter_durability_tests` 验证这些边界，响应账本逐行恢复完整历史，8 MiB 是单条记录上限，最近 50000 request ID 的跨重启幂等窗口有界；具体通过状态见审查记录。

<!-- readme-sync:begin (由 scripts/readme_sync_check.js 生成，勿手改) -->

### 事实快照

最后核对：2026-10-11（由 `node scripts\readme_sync_check.js --fix` 生成）

| 项目 | 实际值 |
| ---- | ------ |
| 检测规则条数 | 507（唯一 ID 507 个） |
| 规则 ID 区间 | EDR-001 ~ EDR-514 |
| 覆盖 ATT&CK 技术 | 248 个 |
| 覆盖 ATT&CK 战术 | 13 个 |
| 采集器实现文件 | 36 个（`user/collector_*.cpp`） |
| 检测器实现文件 | 164 个（`user/*_detector.cpp`） |
| 日志/遥测解析器 | 10 个（`user/*_parser.cpp`） |
| 单元测试套件文件 | 202 个（`tests/*_tests.cpp`） |
| CTest 注册目标 | 40 个：`edr_alerter_durability_tests`、`edr_audit_recovery_tests`、`edr_behavior_contract_tests`、`edr_bulwark_feature_tests`、`edr_collector_runtime_health_tests`、`edr_correlation_rollup_tests`、`edr_defender_tests`、`edr_dispatch_timing_tests`、`edr_driver_protocol_tests`、`edr_endpoint_identity_tests`、`edr_etw_health_tests`、`edr_etw_tamper_tests`、`edr_event_delivery_tests`、`edr_event_log_bookmark_tests`、`edr_event_log_replay_config_tests`、`edr_health_snapshot_tests`、`edr_health_snapshot_unit_tests`、`edr_incident_correlation_tests`、`edr_incident_store_health_tests`、`edr_native_tests`、`edr_net_etw_tests`、`edr_production_rule_lint`、`edr_quarantine_restore_native_tests`、`edr_quarantine_restore_tests`、`edr_rat_analyzer_tests`、`edr_reporter_delivery_tests`、`edr_reporter_spool_config_tests`、`edr_reporter_spool_tests`、`edr_response_identity_tests`、`edr_response_stream_replay_tests`、`edr_rule_engine_reload_tests`、`edr_rule_lint_tests`、`edr_service_collector_tests`、`edr_telemetry_contract_tests`、`edr_telemetry_contract_unit_tests`、`edr_telemetry_delivery_integration_tests`、`edr_threat_intel_reload_tests`、`edr_threat_intel_tests`、`edr_triage_cli_tests`、`edr_triage_pack_tests` |
| 配置顶层键 | 293 个（其中嵌套配置段 177 个） |
| 控制台 HTTP 路由 | 50 条 |
| 驱动源文件 | 13 个，变体 all / minifilter / none / wfp |
| Agent 配置 | Cursor 34 个 / Codex 34 个；缺失镜像 0，元数据差异 0，模型/effort 问题 0，解析错误 0 |
| 代理命令行参数 | `--baseline`、`--config`、`--console`、`--help`、`--install-service`、`--out`、`--redact=off`、`--redact=on`、`--rules`、`--selftest`、`--service`、`--sysinfo`、`--triage`、`--uninstall-service`、`-h` |
| 测试分组参数 | `--audit-recovery`、`--auto-response`、`--browser-extension`、`--clipboard-theft`、`--credential-detectors`、`--detection-rules`、`--endpoint-identity`、`--gap-only`、`--health-snapshot`、`--incident-correlation`、`--incident-health`、`--named-pipe-abuse`、`--powershell`、`--reporter-delivery`、`--reporter-spool`、`--response-identity`、`--response-path`、`--response-replay`、`--startup-watch`、`--telemetry-contract`、`--telemetry-delivery`、`--telemetry-metrics`、`--threat-intel` |
| CMake 选项 | `CMAKE_SYSTEM_VERSION`、`EDR_DRIVER_FEATURES`、`EDR_IMONITOR` |

规则严重级分布：high 318 / medium 148 / critical 21 / low 20

规则动作分布：alert 441 / log 65 / terminate 1

战术分布：Defense Evasion 196、Persistence 98、Privilege Escalation 89、Credential Access 66、Execution 58、Lateral Movement 42、Command and Control 38、Discovery 29、Impact 26、Collection 22、Exfiltration 6、Initial Access 5、Resource Development 4

<details>
<summary>配置段完整索引（177 个嵌套段 + 116 个标量键）</summary>

嵌套配置段（`"段名": { ... }`，检测器段通常含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`）：

`accessibility_hijack`、`account_op`、`acl_abuse`、`amsi`、`amsi_bypass`、`anti_analysis`、`anti_forensics`、`api_hook`、`appinit_dll`、`archive_staging`、`arp_poison`、`as_rep_roast`、`attack_chain`、`auto_response`、`av_tamper`、`behavior_enrich`、`bits_abuse`、`boot_provider_persist`、`browser_extension`、`browser_theft`、`c2_beacon`、`canary`、`cert_abuse`、`clipboard_theft`、`cloud_metadata`、`cmstp_bypass`、`com_hijack`、`control_panel_proxy`、`cor_profiler_hijack`、`correlation`、`cred_file_hunt`、`credential_dumping`、`cryptominer`、`data_exfiltration`、`dcsync`、`defense_evasion`、`dev_util_proxy`、`discovery_recon`、`disk_wipe`、`dll_hijack`、`dll_search_order`、`dns_beacon`、`doh_abuse`、`dotnet_proxy_exec`、`downgrade_attack`、`dpapi_abuse`、`driver_load`、`email_collection`、`etw_script_tamper`、`event_log_replay`、`eventlog_tamper`、`file_assoc`、`file_reputation`、`fileless_attack`、`firewall_rule`、`forced_auth`、`golden_ticket`、`gpo_abuse`、`gpp_password`、`handle_guard`、`health`、`hidden_artifacts`、`hidden_user_account`、`hidden_window`、`history_tamper`、`hive_copy`、`hook_persistence`、`hook_scan`、`host_profile`、`hosts_redirect`、`iis_module`、`indirect_exec`、`inject_chain`、`input_simulation`、`iso_mount`、`kerberoast_burst`、`lateral_chain`、`lateral_move`、`lateral_transfer`、`llmnr_poison`、`local_account`、`local_collect`、`log_enumeration`、`logon_brute_force`、`logon_script_persist`、`lolbin_chain`、`lolbin_parent_child`、`lsa_package`、`lsass_dump`、`mailbox_delegate`、`mailbox_rule`、`masquerade`、`memory_scanner`、`motw_bypass`、`msdt_abuse`、`mshta_abuse`、`msi_package_install`、`named_pipe_abuse`、`net_discovery`、`net_share_discovery`、`netprovider_persist`、`netsh_helper`、`network_sniffing`、`nonstandard_port_egress`、`ntds_dit`、`ntlm_relay`、`obfuscation`、`office_persist`、`pass_the_hash`、`password_cracking`、`password_policy_discovery`、`password_spray`、`password_vault`、`path_interception`、`pe_anomaly`、`persist_burst`、`persist_chain`、`port_scan`、`powershell_download_execute`、`powershell_reassembly`、`ppid_spoof`、`private_key`、`privilege_escalation`、`privileged_group`、`process_hollowing`、`ps_profile`、`ransom_burst`、`ransom_ops`、`ransom_precursor`、`rdp_chain`、`rdp_session_hijack`、`reg_cred_hunt`、`reg_modify`、`registry_persistence`、`remote_access`、`remote_exec`、`reporter`、`response_channel`、`rule_reload`、`screensaver_persist`、`script_host_abuse`、`secboot_tamper`、`service_dll_hijack`、`shadow_copy`、`share_change`、`shim_db`、`shortcut_persist`、`signed_binary_abuse`、`silverfox`、`sip_hijack`、`software_discovery`、`ssh_abuse`、`ssh_key_persistence`、`surveillance`、`svc_install`、`svc_path_abuse`、`svc_recovery`、`task_abuse`、`threat_intel`、`ticket_cache_abuse`、`time_change`、`timestomp`、`token_impersonation`、`tunnel_tool`、`uac_bypass_chain`、`usb_exfil`、`web_exfil`、`webhook`、`webshell`、`wifi_cred_theft`、`winlogon_hijack`、`winrm_abuse`、`winrm_config_tamper`、`wmi_exec`、`wmi_persistence`、`wsl_abuse`、`xsl_script`

顶层标量 / 数组键：

`alerts_path`、`critical_process_images`、`critical_process_missing_threshold`、`critical_process_poll_ms`、`defender_max_xml_bytes`、`defender_queue_capacity`、`defender_workers`、`driver_block_file_paths`、`driver_enable_block`、`driver_enable_file`、`driver_enable_net`、`driver_net_rules`、`enable_critical_process_monitor`、`enable_defender_log`、`enable_dns_etw`、`enable_driver_collector`、`enable_etw_tamper_monitor`、`enable_file_fallback`、`enable_fim_monitor`、`enable_firewall_monitor`、`enable_hooks_com`、`enable_hooks_handle`、`enable_hooks_injection`、`enable_hooks_input`、`enable_hooks_powershell`、`enable_hooks_rpc_create_process`、`enable_hooks_service`、`enable_hooks_surveillance`、`enable_hooks_system`、`enable_hooks_windows_hook`、`enable_host_isolation`、`enable_image_load`、`enable_imonitor`、`enable_imonitor_credential_monitor`、`enable_imonitor_injection_deep`、`enable_imonitor_process_open`、`enable_imonitor_remote_thread`、`enable_listener_monitor`、`enable_local_account_monitor`、`enable_net_etw`、`enable_net_fallback`、`enable_powershell_log`、`enable_privilege_esc`、`enable_proc_etw`、`enable_proc_poll`、`enable_process_tree_enrich`、`enable_rat_analyzer`、`enable_rdp_log`、`enable_reg_baseline`、`enable_reg_watch`、`enable_security_log`、`enable_service_monitor`、`enable_share_monitor`、`enable_startup_watch`、`enable_sysmon`、`enable_sysmon_image_load`、`enable_sysmon_process_access`、`enable_sysmon_remote_thread`、`enable_taskscheduler_log`、`enable_usb_monitor`、`enable_wmi_collector`、`etw_tamper_poll_ms`、`etw_tamper_protected_guids`、`etw_tamper_scan_processes`、`etw_tamper_skip_images`、`etw_tamper_watch_sessions`、`eventlog`、`fim_max_file_bytes`、`fim_poll_ms`、`fim_watch_files`、`firewall_poll_ms`、`host_isolation_allowed_ports`、`host_isolation_management_ip`、`image_load_queue_capacity`、`listener_poll_ms`、`local_account_poll_ms`、`local_account_watch_groups`、`net_etw_udp`、`net_poll_ms`、`powershell_max_script_chars`、`powershell_max_xml_bytes`、`powershell_queue_capacity`、`powershell_workers`、`privilege_esc_max_xml_bytes`、`privilege_esc_queue_capacity`、`privilege_esc_workers`、`process_tree_max_depth`、`process_tree_prune_age_ms`、`rat_analyzer_dedup_window_seconds`、`rat_analyzer_min_score`、`rat_analyzer_scan_interval_seconds`、`rat_analyzer_state_capacity`、`rdp_max_xml_bytes`、`rdp_queue_capacity`、`rdp_workers`、`redact`、`reg_baseline_ms`、`rules_path`、`security_log_max_xml_bytes`、`security_log_queue_capacity`、`security_log_workers`、`service_poll_ms`、`share_poll_ms`、`startup_watch_dirs`、`sysmon_max_xml_bytes`、`sysmon_queue_capacity`、`sysmon_workers`、`taskscheduler_max_xml_bytes`、`taskscheduler_queue_capacity`、`taskscheduler_workers`、`usb_dedup_window_ms`、`usb_poll_ms`、`watch_dirs`、`wmi_max_xml_bytes`、`wmi_queue_capacity`、`wmi_workers`

</details>

<details>
<summary>控制台 HTTP 路由清单（50 条，按鉴权角色分组）</summary>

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
| read | GET | `/api/evidence` |
| read | GET | `/api/evidence/:requestId/file` |
| read | GET | `/api/evidence/:requestId/manifest` |
| read | GET | `/api/export/alerts` |
| read | GET | `/api/export/events` |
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
| read | GET | `/api/stats` |
| read | GET | `/api/stats/health` |
| read | GET | `/api/stats/mitre` |
| read | GET | `/api/stats/timeseries` |
| read | GET | `/api/system/status` |
| read | GET | `/api/threat-intel/cache-stats` |
| read | GET | `/api/threat-intel/lookup` |
| admin | PATCH | `/api/alerts/:caseId/triage` |
| admin | POST | `/api/alerts/triage/batch` |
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

健康组件报告 queue/render/parse/overflow 和最近成功交付时间；ETW 源报告 session loss 查询，查询失败不输出假零丢失。健康快照覆盖八类 Event Log、五类 ETW、driver/file_fallback/net_fallback/proc_poll 及 service_monitor，共 18 个 collector；其余来源报告 `unsupported`，启动失败报告 `unavailable`。Reporter 的 `runtime_state` 区分 `not_started/started/start_failed/worker_failed/stopping/stopped/disabled`；配置启用但启动失败不会伪装成关闭，启动失败、worker 失败和停止期间拒绝接受新项。spool 确认删除失败保留在途项并报告 `worker_failed`。`bus_overflow_observed` 表示本次入队观察到旧事件被淘汰，当前事件仍入队；不是当前来源丢失数。incident `max_records` 是每个 store 实例的追加上限，达到上限报告 `capacity_reached`，后续拒绝追加报告 `truncated`；没有自动轮转。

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

新增 CTest 专组 `edr_service_collector_tests` 和 `edr_threat_intel_tests`；后者亦可在构建目录运行 `Release/edr_native_tests.exe --threat-intel`。控制台与 MCP 测试沿用 `npm test`。本阶段优先级、工作代理职责及实际验收见 [增量扩展记录](docs/EDR_VALUE_EXPANSION_2026-10-04.md)。服务健康新增后覆盖 18 个 collector；尚未接入的来源继续报告 `unsupported`。

## 许可证

仓库当前未包含 LICENSE 文件。如需对外发布，请先与维护者确认许可证选择。

---

### IOC 情报热更新（2026-10-05）

`user/threat_intel_detector.cpp` 在现有消费者线程内检查情报更新，无需重启代理。配置仍默认关闭；启用 `threat_intel.enable` 后，可在该段设置：

| 配置键 | 默认值 / 范围 | 行为 |
| --- | --- | --- |
| `threat_intel.reload_poll_seconds` | `0` / 整数 0–86400 | 0 关闭轮询；例如 30 表示间隔至少 30 秒，在下一条进程启动、映像加载、DNS 或网络连接事件到来时检查。没有此类事件时不主动轮询。 |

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
- 开启 `health.enable` 后，心跳补充总线容量、高水位、在途事件、溢出丢失、消费失败、停机弃置、成功消费、语义去重及最旧待处理时长。`bus_dropped = bus_overflow_dropped + bus_consumer_failed + bus_abandoned`；成功消费含去重事件。待处理时长使用单调入队时间，不受事件源时钟影响；未绑定总线时输出 null。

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

复用 `dns_beacon.enable`：DNS 查询新增主标签熵、元音比例、连续辅音、数字字母交错及长度组合分析，输出 `dns_dga_score/signals/label`；EDR-514 对 60+ 软证据做低级别记录。原有 DNS 频率/熵累计保持原契约，DGA 词法分析不要求进程映像。两个开关仍默认关闭，新规则不请求终止或隔离，默认 dry-run 保持原样。

新 CTest 目标 `edr_bulwark_feature_tests` 覆盖正反例、生产规则和 EventBus/告警 JSON 集成；可直接运行 `ctest --test-dir <构建目录> -R edr_bulwark_feature_tests --output-on-failure`。功能对照、优先级、字段及检测边界见 [Bulwark 适配记录](docs/EDR_BULWARK_PORT_2026-10-09.md)。

IOC 测试夹具增加独占的进程临时目录及同名文件清理隔离回归，避免全量原生、IOC 分组、IOC 专组并行时，缺失 feed 用例释放的文件名被其他套件取得后相互替换或删除。混淆构造识别也检查操作符边界，`--joiner/--replace-file` 不算构造组合；编码命令支持完整的双引号参数。

发布源码同时包含托盘启动脚本，并排除本地签名私钥、环境凭据、测试响应密钥、Python 缓存和托盘构建输出；测试密钥文件由用例自行生成，不作为项目配置分发。

_README 生成日期：2026-10-11，基于当前工作目录源码整理。_

GitLab source snapshots: use `-DEDR_IMONITOR=OFF` without the external SDK. To enable iMonitor, clone `https://github.com/wecooperate/iMonitorSDK.git` into `iMonitorSDK` and check out `3f3d8774808c16bb066aea0201f4bed3fb71ae07`. Source snapshots published through the GitLab API do not preserve local Git history or submodule entries.
