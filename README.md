# EDR Agent

面向 Windows 平台的端点检测与响应（Endpoint Detection and Response）原型系统。提供可插拔的多源遥测采集、基于 JSON 的检测规则引擎、MITRE ATT&CK 映射、本地 Web 控制台以及经过认证的安全响应处置通道。

> **免责声明**：本项目为安全研究 / 原型验证用途。内置的进程终止、文件隔离、主机隔离等能力具有破坏性，请在**隔离的测试环境**（虚拟机等）中使用，并在部署前仔细阅读 [`docs` 配置说明](#配置说明) 与 `config/edr.config.json` 中的开关项。

---

## 功能特性

- **多源遥测采集**：ETW（进程 / DNS / 网络 / 镜像加载）、Sysmon、iMonitorSDK、内核驱动回调、WMI、PowerShell 日志、任务计划程序、安全日志、注册表监控、USB 设备等 20+ 采集器
- **威胁情报关联**：内置 SilverFox 威胁情报 IOC 匹配（SHA-256 / 证书哈希 / 域名 / IPv4），支持行为关联评分
- **检测规则引擎**：自定义 JSON 规则子集（非 Sigma），支持 `eq / contains / regex / not_regex` 断言与 `all / any` 条件组合，映射 MITRE ATT&CK 战术与技术
- **进阶行为检测器**：C2 Beacon、勒索软件突发（批量文件）、DNS Beacon、横向移动、端口扫描、暴力破解、密码喷洒、Kerberoast、进程镂空、LOLBin 链、持久化链（含注册表持久化 T1547）、RDP 会话链、UAC 绕过链、WMI 持久化链、PowerShell 下载执行链、远程访问工具、反取证（日志清除 / 审计策略篡改）、系统时间篡改（4616 回滚）、特权组成员变更（4728/4732/4756）、隧道工具、防火墙规则篡改（T1562.004）、共享变更（T1021.002）、本地账户变更（T1136.001）、AV 篡改（T1562.001）、时间戳篡改（T1070.006）、LSASS 一行式转储（T1003.001）等 50+ 个检测器（均为可选开关）
- **金丝雀文件蜜罐**：在敏感位置部署诱饵文档（`canary`），任何读取 / 修改 / 删除即触发高置信告警（T1083/T1005）
- **钩子持久化检测（T1546）**：辅助功能后门 Debugger 键（T1546.008）、IFEO 注入（T1546.012）、COM 对象劫持 InprocServer32/LocalServer32（T1546.015）；周期全表面扫描采集器（`hook_scan`）+ 实时打分检测器（`hook_persistence`）
- **AV 篡改检测（T1562.001）**：Defender 引擎能力禁用（Set-MpPreference）、排除项添加、MpCmdRun 特征擦除、MSI 卸载、Defender Policies 注册表写
- **时间戳篡改检测（T1070.006）**：timestomp 工具、PowerShell 文件时间属性赋值、.NET `[IO.File]::Set*Time` 调用
- **混淆检测（T1027）**：base64 长令牌(≥80) 80、`-enc`/`FromBase64String` 90、插入符/引号拼接 85、环境变量子串`%x:~n,m%`/`$env`切片 80、高熵`shannon>4.5` 75、特殊字符占比>30% 60；阈值`SUSPICIOUS≥55`/`MALICIOUS≥75`，55以下不写verdict；命令面`PROCESS_START kCommandLine`+脚本面`PS_SCRIPT kScriptBlockText`（`obfuscation`）
- **LSASS 一行式转储检测（T1003.001）**：comsvcs.dll MiniDump 一行命令、mimikatz/nanodump/secretsdump/pypykatz 工具令牌、procdump 定向 lsass、`.Dump()` / `*.dmp` 输出命名
- **计划任务滥用检测（T1053.005）**：任务名内嵌解释器关键字 / 用户可写路径、RTLO 或双扩展名伪装、GUID 匿名任务、批量删除风暴（反取证清理）（`task_abuse`）
- **文件名伪装检测（T1036）**：RTLO 字符、系统二进制形近名（svch0st.exe 类）、双扩展名（invoice.pdf.exe）、空白/尾点填充（`masquerade`）；目录错位执行由 process_hollowing 覆盖，二者互补
- **CMSTP 代理执行检测（T1218.003 / T1127）**：`cmstp.exe /ni /s` 加载远程或本地 INF 的 `InstallHinfSection`（`cmstp_bypass`）；远程 INF（http/https/UNC）90、用户可写路径 90、本地 INF 85、裸 `/ni` 75；`control.exe` 加载可写路径 `.cpl` 75，与 `dev_util_proxy` / `indirect_exec` 互补
- **文件关联劫持检测（T1546.001）**：`HKCU\Software\Classes\<ext>` / `HKCR` 合并视图下 `shell\open\command` / `OpenWithProgids` / `exefile` 关联指向解释器 90、可写路径 90、其它载荷扩展 85、空槽位 75（`file_assoc`）；系统自带 notepad 关联与 `assoc`/`ftype` 只读查询（无 `=`）保持静默，REG_WRITE 双形状均覆盖
- **隐藏窗口执行检测（T1564.003）**：`powershell -WindowStyle Hidden` / `CREATE_NO_WINDOW` / `STARTF_USESHOWWINDOW` / `start /min`（`hidden_window`）；隐藏+编码/下载载荷 90、隐藏风格 85、`start /min` 载荷 80 / 裸 75；可见样式（Minimized/Normal）与 `get-help` 查询保持静默
- **浏览器扩展持久化检测（T1176）**：仅在受支持的 Chrome / Edge / Chromium 系镜像 basename 上识别 `--load-extension`，并检测 `ExtensionInstallForcelist`、结构化解析后逐项确认的 `ExtensionSettings.force_installed` 及外部扩展 path/update_url（`browser_extension`）；加载的 HKU 用户配置单元由 watcher 周期覆盖，白名单按 `browser:id@update_host` 逐扩展精确匹配
- **Office 启动持久化检测（T1137）**：Outlook VbaProject.OTM 写入、Office Addins 注册表 + LoadBehavior（90）、Word STARTUP .wll / Excel XLSTART 加载项落地（85）、Outlook WebAddins/主页劫持与对象模型注册（80）、普通 Addins 键写入（75）（`office_persist`）；只读目录枚举与常规 WinWord/Excel 启动静默
- **启动目录快捷方式持久化检测（T1547.009）**：WScript.Shell CreateShortcut 指向 Startup、Startup 下 .lnk/.url 文件创建/改名（90）、copy/move 进 Startup（80）、WScript.Shell 对象构造（65）（`shortcut_persist`）；Explorer 浏览与非快捷方式文档静默
- **间接命令执行检测（T1202）**：forfiles /c（90）、pcalua -a（85）、ieexec 远端程序集（80）、conhost --headless（75）、ftp -s 脚本（70）、presentationhost XBAP/XAML（65）（`indirect_exec`）；无载荷参数的裸调用静默
- **屏幕保护持久化检测（T1546.002）**：HKCU 控制面板 Desktop SCRNSAVE.EXE 指向解释器或用户可写路径（90）、system32 外其它载荷扩展（85）、空槽位注册（75）（`screensaver_persist`）；system32 自带屏保与只读查询静默，REG_WRITE 双形状覆盖
- **服务路径劫持检测（T1574.009 / T1574.010）**：未加引号带空格 ImagePath 的抢占点（85/90）、icacls 开放服务二进制写权限给非管理员（85）、binPath 重定向到可写目录（80）（`svc_path_abuse`）；正确加引号路径、无空格未引用路径、只读查询与安装器写入静默
 [C:/Users/111/edr/README.md#162D]
- **ServiceDll 劫持检测（T1574.011）**：HKLM Services\...\Parameters ServiceDll 指向可写目录（90）、system32 外（85）、空槽位（75）（`service_dll_hijack`）；system32 正版实现与只读查询静默，REG_WRITE 双形状覆盖，与 svc_path_abuse（ImagePath 面）互补
- **DLL 搜索顺序劫持检测（T1574.002）**：KnownDLLs 劫持（90）、DLL 写入应用镜像目录（85）、用户可写目录（80）、空 KnownDLLs 槽位（75）（`dll_search_order`）；system32 与 TrustedInstaller/msiexec 写入静默，镜像加载面由 dll_hijack 覆盖
- **服务恢复劫持检测（T1037.004）**：FailureActions / FailureCommand 指向解释器或可写路径（90）、非 system32 可执行文件（85）、空槽位（75）（`svc_recovery`）；system32 与只读查询静默，sc failure 命令面与注册表双形状覆盖
- **COM 劫持检测（T1546.015）**：`Software\Classes\CLSID\{GUID}\InprocServer32` / `LocalServer32` 指向可写/解释器路径（90）、system32 外（85）、空槽位（75）（`com_hijack`）；system32 正版组件与只读查询静默，`reg add` 命令面与 REG_WRITE 双形状覆盖
- **Winlogon 劫持检测（T1547.004）**：`HKLM\...\Winlogon` `Userinit`/`Shell`/`GinaDLL` 指向可写/解释器（90）、非 system32（85）、空槽位（75）（`winlogon_hijack`）；`userinit.exe` / `explorer.exe` 系统默认值静默
- **Mshta 代理执行检测（T1218.005）**：`mshta http(s)://` 远程 HTA（90）、`javascript:/vbscript:` 内联（85）、可写目录 .hta（80）、其它 .hta（75）（`mshta_abuse`）；裸 `mshta.exe` 与非 mshta 进程静默
- **PowerShell 配置文件持久化检测（T1546.013）**：`$PROFILE` / `profile.ps1` 引用叠加写动词（Set-Content / Add-Content / Out-File / `-OutFile` / 重定向）与载荷标记（下载 cradle、`-enc`、`iex`）打分（`ps_profile`）；写入 cradle 到 profile 95、AllUsers（`$PSHOME` / Program Files）写入或 profile 文件落位 90、CurrentUser 写入或 profile 目录内文件 85、profile 命名文件在 profile 目录外暂存 75、仅引用+载荷标记 60；只读引用（Get-Content / Test-Path / 点源执行、notepad/ise）与 `about_Profiles` 帮助主题保持静默
- **Agent 健康心跳**：周期自检（uptime / 事件总线积压与丢弃计数 / 已启动采集器数）输出到 stderr 与可选 syslog（`health`）
- **ATT&CK 覆盖率报告**：Web 控制台 `Coverage` 页 / `GET /api/rules/coverage?severity=&tactic=&since=&format=csv`——规则目录按战术×技术聚合矩阵、从未命中的规则清单、参考技术盲区（reference gaps）与覆盖率百分比及 `gapsWithSuggestion`（每项 `{technique, configKey, detector, ruleIds}`，照 `configKey` 开开关即闭环）；支持运营化查询：`severity`/`tactic` 过滤目录侧、`since`（ISO-8601）过滤已触发集（alert 时间）、`format=csv` 以 BOM+`LIMITS.queryLimit` 导出 `neverFired`/`referenceGaps` 清单；`GET /api/rules/coverage/gaps/export?format=json|csv`（read，BOM+LIMITS 风格 CSV，复用同聚合）导出可执行盲区清单；缓存键 `mtimeMs+size+sha256`（文件小重读可接受，附 `mtime` 粒度陷阱注释）；盲区→开关静态表 `console/technique_config_map.js`（有检测器记 `{configKey, detector}`，无对应显式 `null` 注释）
- **安全响应**：本地命名管道响应通道（HMAC-SHA256 消息认证、管道 ACL、命令密钥、重放保护），支持进程终止、文件隔离、**手动文件删除**（`POST /api/response/delete_file`，需 `sha256` 精确匹配，禁止自动触发）及**手动主机隔离**（`POST /api/response/isolate` / `POST /api/response/unisolate`，管理 IP 精确匹配、禁止自动触发）；可选的自动响应器（terminate-on-detection，仅限进程终止）
- **Web 控制台**：告警管理与处置（triage）、端点清单、事件狩猎、进程树 / 时间线分析、响应操作审计（默认 dry-run，Response 页支持 `terminate`/`quarantine`/`delete_file`/`isolate`/`unisolate` 手动处置、Endpoints 每行 Isolate 快捷按钮、只读隔离状态卡 `GET /api/response/isolation/status`）
- **SOAR Playbook（手动触发）**：控制台 `GET /api/playbooks` 列出、`POST /api/playbooks` 新建（需 admin）、`POST /api/playbooks/:id/run` 手动执行（需 admin）；playbook 以 JSONL 存 `playbooks.jsonl`（0600 权限+fsync）；内置示例 `ransomware-contain` 三步——按告警 `pid` 终止进程 → 按 `sha256` 文件隔离 → 手动主机隔离，每步复用现有 `responseClient` 方法与审计链路，`outcome_unknown` 禁盲重试；全程仅手动触发，无定时器与自动执行，无外发 webhook
- **证据只读浏览（Evidence 只读后端）**：控制台 `GET /api/evidence`（read，列出去重 requestId 清单，每项含 requestId/rule/severity/时间；可选扫描 `EDR_EVIDENCE_DIR` 目录补全）、`GET /api/evidence/:requestId/manifest`（read，`edr.snapshot.manifest.v1` schema 校验）、`GET /api/evidence/:requestId/file?file=snapshot.txt|process_tree.json|alert.json|response.json|manifest.json`（read，allowlist 精确匹配，路径 canonicalize 落在 `EDR_EVIDENCE_DIR` 内，禁 `..`/绝对路径/符号链接，单文件 8MB 上限，`Content-Disposition` attachment）；证据由原生 `auto_response` 的 `capture_snapshot` 落盘 `C:\ProgramData\EDR\evidence\<requestId>/{snapshot.txt,process_tree.json,alert.json,response.json,manifest.json}` 并经 follow-up 告警 `auto_response_evidence_path` 回流控制台，仅读取不触发任何响应动作
- **静态逆向集成**：内置 Ghidra 及只读 MCP 服务器（`tools/`）

## 架构概览

系统由三层组成：**内核驱动层**（`edrdrv.sys`，WDM 风格，进程 / 注册表回调 + 环形事件队列）、**用户态代理层**（`edr.exe`，C++17，采集器 → 有界事件总线 → 增强器 → 规则引擎 → 告警 / 上报 / 响应）、**Web 控制台层**（Node.js Express + WebSocket）。

```
        内核驱动 (edrdrv.sys)           用户态代理 (edr.exe)          Web 控制台 (Node.js)
              │  IOCTL                        │  HTTP / WS                    │
              └──────────►  EventBus ◄────────┴──────────►  Express + WebSocket
                              │ 有界单消费者队列 + 语义去重                    │
                              ▼                                               ▼
                       EventDispatchSink                               告警管理 / 事件狩猎
                       ├─ AMSI 增强器                                    / 进程树 / 响应操作
                       ├─ SilverFox 检测器
                       ├─ BehaviorEnricher（行为链评分 / LSASS 读取）
                       └─ RuleEngine ──► Alerter / Reporter / AutoResponder
```

数据流：**采集层**（各 Collector 统一为标准 `Event`）→ **事件总线**（`EventBus`，容量 8192，溢出丢弃最旧并计数）→ **增强层**（AMSI / SilverFox / 行为评分）→ **检测层**（`RuleEngine` 规则匹配，生成 `Alert`）→ **输出层**（本地 JSONL、Windows 事件日志、HTTP 上报）→ **响应层**（自动终止或等待管理员处置）。

## 目录结构

```
edr/
├── CMakeLists.txt              # 顶层构建脚本
├── cmake/FindWdkKm.cmake       # WDK 内核模式 SDK 查找模块
├── common/                     # 用户态 / 内核态共享头文件
│   ├── edr_event.h             #   事件线格式定义（EDR_EVT_* / TLV）
│   └── edr_ioctl.h             #   IOCTL 控制码与结构
├── user/                       # 用户态代理源码（C++17）
│   ├── main.cpp                #   入口 + Agent 类
│   ├── config.h/cpp            #   配置系统（命令行 > 文件 > 默认值）
│   ├── event_bus.h/cpp         #   事件总线
│   ├── rule_engine.h/cpp       #   规则引擎
│   ├── collector_*.cpp         #   20+ 采集器
│   ├── *_detector.cpp          #   行为检测器
│   ├── silverfox_detector.*    #   SilverFox 威胁情报
│   ├── alerter.* / reporter.*  #   告警输出 / HTTP 上报
│   ├── response_server.*       #   响应通道服务器（命名管道）
│   ├── response_actions.*      #   进程终止
│   ├── quarantine_actions.*    #   文件隔离
│   └── auto_responder.*        #   自动响应器
├── driver/                     # 内核驱动（edrdrv.sys）
│   ├── driver_entry.c          #   DriverEntry 入口
│   ├── proc_notify.c           #   进程回调
│   ├── reg_notify.c            #   注册表回调
│   ├── event_queue.c           #   环形事件队列（4096 × 2048B）
│   ├── build_driver.bat        #   驱动构建入口（none|minifilter|wfp|all）
│   └── edr_test_signing.cer    #   测试签名证书
├── config/edr.config.json      # 默认配置文件
├── rules/                      # 检测规则与威胁情报
│   ├── rules.json              #   主规则集（405 条，EDR-001 ~ EDR-412 + SF-001 ~ SF-012）
│   ├── silverfox_ioc.json      #   IOC 数据 v1
│   └── silverfox_ioc.v2.json   #   IOC 数据 v2
├── console/                    # Web 控制台（Node.js）
│   ├── server.js               #   Express 服务器
│   ├── playbooks.js            #   SOAR playbook 存储与执行（仅手动触发，无定时器/webhook）
│   ├── response_client.js      #   响应通道客户端
│   ├── public/                 #   前端静态资源
│   ├── tray/                   #   系统托盘应用（C# WinForms）
│   ├── install.cmd             #   控制台安装脚本
│   └── start.cmd               #   控制台启动脚本
├── tests/                      # 单元测试
│   ├── native_tests.cpp        #   主测试入口
│   └── *_tests.cpp             #   各模块测试
├── scripts/                    # 辅助脚本（验证 / 部署 / 签名）
├── deploy/                     # VM 部署脚本
├── iMonitorSDK/                # 第三方 SDK（可选，内核级监控）
└── tools/                      # 第三方工具（Ghidra / ghidra-mcp）
```

## 环境要求

| 组件        | 要求                                   |
| ----------- | -------------------------------------- |
| 操作系统    | Windows 10 / 11（x64）                 |
| 编译器      | Visual Studio 2022（MSVC v143），C++17 |
| Windows SDK | 10.0.22621.0 及以上                    |
| 构建系统    | CMake 3.20+                            |
| Node.js     | 18+（仅 Web 控制台需要）               |
| .NET SDK    | 可选，构建系统托盘应用（C#）           |
| WDK         | 可选，构建内核驱动 `edrdrv.sys`        |
| ATL         | 可选，启用 iMonitor 采集器支持         |

## 安装与构建

### 1. 准备构建环境

打开 **x64 Native Tools Command Prompt for VS 2022**（或先执行 `vcvarsall.bat amd64`）：

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" amd64 10.0.22621.0
```

### 2. 构建用户态代理（edr.exe + 测试）

推荐使用 `NMake Makefiles` 生成器（与仓库内 CI/脚本一致）：

```bat
cmake -S . -B build -G "NMake Makefiles" -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

也可以使用 Visual Studio 生成器：

```bat
cmake -S . -B build-vs -A x64 -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON
cmake --build build-vs --config Release
```

构建产物：`build\edr.exe`、`build\edr_native_tests.exe` 及各测试可执行文件。

> **注意**：修改 `.h` 头文件后，NMake 增量构建可能不可靠（部分中文环境下 `/showIncludes` 依赖解析会漏掉头文件），若出现"构建崩、旧二进制正常"的异常（典型症状：`Config`/`Event` 布局错配导致的 `bad_alloc` 或 `0xC0000005`），请先执行 `cmake --build build --target clean` 再完整重建。

### 3. 构建内核驱动（可选，需 WDK）

```bat
cd driver
build_driver.bat all        :: 变体：none | minifilter | wfp | all
```

输出位于 `driver\out\edr_*.sys`。CMake 检测到 WDK 时也会提供 `edrdrv` 目标：

```bat
cmake --build build --target edrdrv
```

### 4. 安装 Web 控制台

```bat
cd console
install.cmd        :: npm install + 可选托盘应用构建
```

### 5. 常用构建选项

| 选项                   | 取值                                  | 说明                               |
| ---------------------- | ------------------------------------- | ---------------------------------- |
| `EDR_IMONITOR`         | `AUTO`（默认）/ `ON` / `OFF`          | iMonitor 采集器支持，`ON` 需要 ATL |
| `BUILD_TESTING`        | `ON` / `OFF`                          | 是否构建测试目标                   |
| `EDR_DRIVER_FEATURES`  | `NONE` / `MINIFILTER` / `WFP` / `ALL` | 驱动功能拓扑                       |
| `CMAKE_SYSTEM_VERSION` | `10.0.22621.0`（默认）                | Windows SDK 版本                   |

## 使用示例

### 运行代理（控制台模式）

```bat
build\edr.exe --console
```

常用参数：

| 参数                                        | 说明                                          |
| ------------------------------------------- | --------------------------------------------- |
| `--console`                                 | 控制台模式（默认），运行采集器直至 Ctrl+C     |
| `--service`                                 | 以 Windows 服务模式运行                       |
| `--selftest`                                | 自检模式：注入合成事件、验证规则命中后退出    |
| `--config <path>`                           | 配置文件路径（默认 `config\edr.config.json`） |
| `--rules <path>`                            | 规则文件路径（默认 `rules\rules.json`）       |
| `--redact=on\|off`                          | 敏感遥测脱敏开关（默认 on）                   |
| `--install-service` / `--uninstall-service` | 注册 / 卸载 Windows 服务                      |

### 自检模式

```bat
build\edr.exe --selftest --config config\edr.config.json --rules rules\rules.json
```

检查 `alerts.jsonl` 确认命中 EDR-001（PowerShell 编码执行）等告警。

### 以服务方式运行

```bat
build\edr.exe --install-service
sc start edr
:: 卸载：build\edr.exe --uninstall-service
```

### 启动 Web 控制台

```bat
cd console
set EDR_INGEST_API_KEY=<sensor-secret>      :: 传感器上报密钥
set EDR_READ_API_KEY=<operator-secret>      :: 分析师只读密钥
set EDR_ADMIN_API_KEY=<admin-secret>        :: 管理员处置密钥
npm start
```

控制台默认监听 `http://127.0.0.1:8080`（可通过 `PORT` / `EDR_BIND_HOST` 环境变量修改）。证据落盘根目录由 `EDR_EVIDENCE_DIR` 决定，默认 `C:\ProgramData\EDR\evidence`（与原生 `auto_response_snapshot_dir` / `capture_snapshot` 一致），控制台异机时内存告警中的 `auto_response_evidence_path` 为主、`EDR_EVIDENCE_DIR` 扫描为辅；三证据路由均为 `read` 以上鉴权、只读（禁止调 `responseClient`、禁止删改证据文件、禁止路径穿越/符号链接跟随，单文件 8MB 上限）。简易演示可直接运行 `console\start.cmd`（内置演示密钥）。

### 启用真实响应操作（进程终止 / 文件隔离 / 手动主机隔离）

默认响应操作强制 dry-run（仅审计日志，主机隔离仅支持手动触发，禁止任何自动隔离）。要启用真实处置：

```bat
:: 1. 生成 32 字节响应命令密钥
powershell -Command "$k=New-Object byte[] 32; [Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($k); [Convert]::ToBase64String($k) | Out-File response_key.txt -Encoding ASCII"

:: 2. 修改 config\edr.config.json：
::    "response_channel": {
::      "enable": true,
::      "enable_process_termination": true,
::      "enable_quarantine": true,
::      "enable_delete_file": true,
::      "command_key_file": "response_key.txt"
::    }

:: 3. 启动代理
build\edr.exe

:: 4. 启动控制台并允许真实终止/删除文件
cd console
set EDR_RESPONSE_CHANNEL_ENABLE=true
set EDR_ENABLE_PROCESS_TERMINATION=true
set EDR_ENABLE_DELETE_FILE=true
set EDR_RESPONSE_COMMAND_KEY_FILE=..\response_key.txt
npm start

:: 5. （可选）启用手动主机隔离（仍为手动，不自动触发）
:: config\edr.config.json: "enable_host_isolation": true, "host_isolation_management_ip": "192.0.2.10", "host_isolation_allowed_ports": "443"
:: 控制台环境变量：
set EDR_ENABLE_HOST_ISOLATION=true
set EDR_HOST_ISOLATION_MANAGEMENT_IP=192.0.2.10
set EDR_HOST_ISOLATION_ALLOWED_PORTS=443
:: 前端操作：Response 页 Action 选择 Isolate/Unisolate（仅 reason）或 Endpoints 每行 Isolate 按钮；只读状态 GET /api/response/isolation/status
npm start
```

> 响应通道安全机制：仅监听本地命名管道（默认 `\\.\pipe\edr-response-v1`）、仅允许 SYSTEM / Administrators 客户端、HMAC-SHA256 消息认证、命令密钥独立、重放保护。进程终止前会校验 `pid + createTime100ns` 双重身份，并拒绝系统 / 关键 / 受保护 / 黑名单进程（`svchost.exe`、`lsass.exe` 等）；文件删除前校验 `path`+`sha256` 精确匹配、拒绝系统目录与自删（见 `user/response_actions.cpp:VerifyNotSelf`/`ValidDeletePath`，`response_server.cpp:delete_file`），`sha256` 大小写不敏感全小写比对。**主机隔离**管理 IP 必须精确匹配（见 `user/host_isolation.cpp` 与 `response_server.cpp`），所有隔离与删除操作均经 `POST /api/response/isolate` / `POST /api/response/unisolate` / `POST /api/response/delete_file` 手动触发并审计（`EDR_ENABLE_DELETE_FILE` 三重门控 `EDR_RESPONSE_CHANNEL_ENABLE`+`EDR_ENABLE_DELETE_FILE`+`readiness.capabilities.delete_file==='real'`，不满足走 `dry_run` 审计），`outcome_unknown` 时禁止盲重试。

### 运行测试

```bat
:: 全部测试（CTest）
ctest --test-dir build --output-on-failure

:: 原生测试套件（支持分组参数）
build\edr_native_tests.exe --credential-detectors   :: 凭据检测器专项
build\edr_native_tests.exe --detection-rules        :: 检测规则专项
build\edr_native_tests.exe --browser-extension      :: 浏览器扩展检测专项
build\edr_native_tests.exe --auto-response          :: 自动响应专项
build\edr_native_tests.exe                          :: 全部（usage 见 --help）

:: Web 控制台测试
cd console && npm test
```

## 配置说明

配置优先级：**命令行参数 > 配置文件 > 代码默认值**。完整默认配置见 `config/edr.config.json`，主要分类：

| 配置段       | 关键字段                                                                                                                                                                                                                                                                                                                                                                                                                                   | 说明                                                                                                                                                                                                               |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 采集器开关   | `enable_proc_etw`、`enable_reg_watch`、`enable_sysmon`、`enable_security_log`…                                                                                                                                                                                                                                                                                                                                                             | 各数据源独立开关                                                                                                                                                                                                   |
| 增强模块     | `amsi`、`silverfox`、`behavior_enrich`、`file_reputation`                                                                                                                                                                                                                                                                                                                                                                                  | 检测增强与文件信誉                                                                                                                                                                                                 |
| 行为检测器   | `c2_beacon`、`ransom_burst`、`logon_brute_force`、`password_spray`、`kerberoast_burst`、`process_hollowing`、`dns_beacon`、`lateral_move`、`port_scan`、`persist_chain`、`lolbin_chain`、`powershell_download_execute`、`rdp_chain`、`uac_bypass_chain`、`wmi_persistence`、`remote_access`、`registry_persistence`、`anti_forensics`、`time_change`、`privileged_group`、`firewall_rule`、`share_change`、`local_account`、`shadow_copy`、`obfuscation`… | 均默认关闭，按需开启（依赖安全日志的检测器需 `enable_security_log=true`；`firewall_rule`/`share_change`/`local_account` 分别依赖 `enable_firewall_monitor`/`enable_share_monitor`/`enable_local_account_monitor`） |
| 命名管道滥用 | `named_pipe_abuse.enable`、`named_pipe_abuse.min_score`、`named_pipe_abuse.window_seconds`、`named_pipe_abuse.state_capacity`、`named_pipe_abuse.min_distinct_pids`、`named_pipe_abuse.dedup_window_seconds` | T1559 IPC 检测器，默认关闭；依赖 `enable_named_pipe_monitor`，检测工具名/GUID/高熵命名、重复连接、跨进程活动与突发，仅告警不阻断 |
| 剪贴板窃取 | `clipboard_theft.enable`、`clipboard_theft.min_score`、`clipboard_theft.window_seconds`、`clipboard_theft.state_capacity`、`clipboard_theft.min_reads`、`clipboard_theft.dedup_window_seconds` | T1115 检测器，默认关闭；依赖 `enable_hooks_surveillance` 的 `CLIPBOARD_ACCESS` 遥测，检测文本读取、异常读取进程、收集工具、重复读取与访问突发；仅保存计数/信号，不保存剪贴板内容，不阻断 |
| 金丝雀蜜罐   | `canary.enable`、`canary.files`（路径数组）、`canary.poll_ms`、`canary.dedup_window_seconds`                                                                                                                                                                                                                                                                                                                                               | 部署诱饵文件并监控访问 / 篡改 / 删除                                                                                                                                                                               |
| 钩子持久化   | `hook_persistence.enable`、`hook_scan.enable`、`hook_scan.poll_seconds`、`hook_scan.max_entries`                                                                                                                                                                                                                                                                                                                                           | T1546 检测器 + 周期注册表表面扫描采集器                                                                                                                                                                            |
| 计划任务滥用 | `task_abuse.enable`、`task_abuse.delete_burst_threshold`                                                                                                                                                                                                                                                                                                                                                                                   | T1053.005 检测器（依赖 `enable_task_scheduler_log`）                                                                                                                                                               |
| 文件名伪装   | `masquerade.enable`、`masquerade.min_score`                                                                                                                                                                                                                                                                                                                                                                                                | T1036 检测器（RTLO/形近名/双扩展/空白填充）                                                                                                                                                                        |
| 健康心跳     | `health.enable`、`health.poll_seconds`                                                                                                                                                                                                                                                                                                                                                                                                     | 自检上报（stderr + 可选 syslog），纯观测不影响检测                                                                                                                                                                 |
| AV 篡改      | `av_tamper.enable`、`av_tamper.min_score`、`av_tamper.dedup_window_seconds`                                                                                                                                                                                                                                                                                                                                                                | T1562.001 检测器（Defender 配置面）                                                                                                                                                                                |
| 时间戳篡改   | `timestomp.enable`、`timestomp.min_score`、`timestomp.dedup_window_seconds`                                                                                                                                                                                                                                                                                                                                                                | T1070.006 检测器                                                                                                                                                                                                   |
| 混淆检测   | `obfuscation.enable`、`obfuscation.min_score`、`obfuscation.dedup_window_seconds`、`obfuscation.state_capacity`                                                                                                                                                                                                                                                                                                                                                                | T1027 检测器（base64≥80 80、`-enc`/`FromBase64String` 90、插入符/引号拼接85、环境变量子串80、高熵75、特殊字符>30% 60；55以下不写verdict；脚本面取`kScriptBlockText`）                                                                                                                                                                                                   |
| LSASS 转储   | `lsass_dump.enable`、`lsass_dump.min_score`、`lsass_dump.dedup_window_seconds`                                                                                                                                                                                                                                                                                                                                                             | T1003.001 命令面检测器（与 `credential_dumping` 互补；规则 EDR-346）                                                                                                                                               |
| 系统恢复抑制 | `shadow_copy.enable`、`shadow_copy.min_score`、`shadow_copy.dedup_window_seconds`                                                                                                                                                                                                                                                                                                                                                          | T1490 检测器（`vssadmin`/WMI/PowerShell 卷影副本删除、备份目录删除、`bcdedit` 关闭恢复；卷影删除+关恢复组合 95；规则 EDR-348）                                                                                      |
| 批量持久化前兆 | `persist_burst.enable`、`persist_burst.min_score`、`persist_burst.window_seconds`、`persist_burst.dedup_seconds`                                                                                                                                                                                                                                                                                                                          | 主机级批量持久化关联（服务 35、Run/RunOnce 或 IFEO 30、WMI 消费者订阅 25、计划任务 20；3+ 机制 +20；规则 EDR-407；与按进程聚合的 `persist_chain` 互补）                |
| AS-REP 烘烤 | `as_rep_roast.enable`、`as_rep_roast.window_seconds`、`as_rep_roast.dedup_seconds`（需 `enable_security_log=true`）                                                                                                                                                                                                                                                                                                                       | T1558.004 检测器（4768 无预认证请求：单次 65、重复 80~90、3+ 账户横扫 85；规则 EDR-406）                                                                             |
| NTDS 提取   | `ntds_dit.enable`、`ntds_dit.min_score`、`ntds_dit.dedup_window_seconds`                                                                                                                                                                                                                                                                                                                                                                    | T1003.003 检测器（卷影透视 90、`ntdsutil` IFM 85、`esentutl`/PowerShell 拷贝 80、工具拷贝 70、命令行引用 60、非系统进程读文件 80；规则 EDR-379）                      |
| CMSTP 代理   | `cmstp_bypass.enable`、`cmstp_bypass.min_score`、`cmstp_bypass.dedup_window_seconds`、`cmstp_bypass.state_capacity`                                                                                                                                                                                                                                                                                                                        | T1218.003 / T1127 检测器（远程 INF 90、可写路径 90、本地 INF 85、裸 /ni 75；`control.exe` 可写路径 .cpl 75）                                                                                                       |
| 文件关联劫持 | `file_assoc.enable`、`file_assoc.min_score`、`file_assoc.dedup_window_seconds`、`file_assoc.state_capacity`                                                                                                                                                                                                                                                                                                                                | T1546.001 检测器（解释器 90、可写路径 90、其它载荷 85、空槽位 75；只读 ftype/assoc 查询静默）                                                                                                                      |
| 隐藏窗口执行 | `hidden_window.enable`、`hidden_window.min_score`、`hidden_window.dedup_window_seconds`、`hidden_window.state_capacity`                                                                                                                                                                                                                                                                                                                    | T1564.003 检测器（隐藏+编码载荷 90、隐藏风格 85、`start /min` 载荷 80/裸 75；可见样式静默）                                                                                                                        |
| Office 持久化  | `office_persist.enable`、`office_persist.min_score`、`office_persist.dedup_window_seconds`、`office_persist.state_capacity`                                                                                                                                                                                                                                                                                                                | T1137 检测器（VBA/COM 加载项 90、WLL/XLSTART 85、WebAddins 80、普通 Addins 键 75；只读枚举静默）                                                                                                                   |
| 启动目录快捷方式 | `shortcut_persist.enable`、`shortcut_persist.min_score`、`shortcut_persist.dedup_window_seconds`、`shortcut_persist.state_capacity`                                                                                                                                                                                                                                                                                                        | T1547.009 检测器（CreateShortcut/文件落地 90、copy 进 Startup 80、对象构造 65；浏览静默）                                                                                                                          |
| 间接命令执行 | `indirect_exec.enable`、`indirect_exec.min_score`、`indirect_exec.dedup_window_seconds`、`indirect_exec.state_capacity`                                                                                                                                                                                                                                                                                                                    | T1202 检测器（forfiles 90、pcalua 85、ieexec 80、conhost 75、ftp 70、presentationhost 65；裸调用静默）                                                                                                             |
| 屏幕保护持久化 | `screensaver_persist.enable`、`screensaver_persist.min_score`、`screensaver_persist.dedup_window_seconds`、`screensaver_persist.state_capacity`                                                                                                                                                                                                                                                                                            | T1546.002 检测器（解释器/可写路径 90、其它载荷 85、空槽位 75；自带屏保与只读查询静默）                                                                                                                             |
| 服务路径劫持 | `svc_path_abuse.enable`、`svc_path_abuse.min_score`、`svc_path_abuse.dedup_window_seconds`、`svc_path_abuse.state_capacity`                                                                                                                                                                                                                                                                                                                | T1574.009/.010 检测器（未引用带空格路径 85/90、弱 ACL 85、binPath 可写目录 80；正确引号与安装器静默）                                                                                                              |
| ServiceDll 劫持 | `service_dll_hijack.enable`、`service_dll_hijack.min_score`、`service_dll_hijack.dedup_window_seconds`、`service_dll_hijack.state_capacity`                                                                                                                                                                                                                                                                     | T1574.011 检测器（可写目录 90、system32 外 85、空槽位 75；system32 与只读查询静默）                                                                                                                                |
| DLL 搜索顺序劫持 | `dll_search_order.enable`、`dll_search_order.min_score`、`dll_search_order.dedup_window_seconds`、`dll_search_order.state_capacity`                                                                                                                                                                                                                                                                       | T1574.002 检测器（KnownDLLs 90、应用镜像目录 85、可写目录 80、空槽位 75；system32 与安装器静默）                                                                                                                   |
| 服务恢复劫持 | `svc_recovery.enable`、`svc_recovery.min_score`、`svc_recovery.dedup_window_seconds`、`svc_recovery.state_capacity`                                                                                                                                                                                                                                                                                             | T1037.004 检测器（解释器/可写路径 90、非 system32 85、空槽位 75；system32 与只读查询静默）                                                                                                                        |
| COM 劫持     | `com_hijack.enable`、`com_hijack.min_score`、`com_hijack.dedup_window_seconds`、`com_hijack.state_capacity`                                                                                                                                                                                                                                                                                                     | T1546.015 检测器（可写/解释器 90、system32 外 85、空槽位 75；system32 与只读查询静默）                                                                                                                           |
| Winlogon 劫持 | `winlogon_hijack.enable`、`winlogon_hijack.min_score`、`winlogon_hijack.dedup_window_seconds`、`winlogon_hijack.state_capacity`                                                                                                                                                                                                                                                                                     | T1547.004 检测器（可写/解释器 90、非 system32 85、空槽位 75；userinit/explorer 系统值静默）                                                                                                                    |
| Mshta 滥用   | `mshta_abuse.enable`、`mshta_abuse.min_score`、`mshta_abuse.dedup_window_seconds`、`mshta_abuse.state_capacity`                                                                                                                                                                                                                                                                                                      | T1218.005 检测器（http 90、javascript/vbscript 85、可写 .hta 80、其它 .hta 75；裸 mshta 静默）                                                                                                              |
| 浏览器扩展   | `browser_extension.enable`、`browser_extension.min_score`、`browser_extension.dedup_window_seconds`、`browser_extension.state_capacity`、`browser_extension.allowlist`                                                                                                                                                                                                                                                                     | T1176 检测器；注册表 watcher 独立于 iMonitor，重连晚创建键并每 2 秒扫描已加载 HKU 的策略/扩展值；Sysmon 可提供完整值，driver/iMonitor 仅提供值名低置信证据；白名单格式为 `browser:32位扩展ID@更新主机`                     |
| 输出         | `alerts_path`、`redact`、`eventlog`、`rules_path`                                                                                                                                                                                                                                                                                                                                                                                          | 告警落盘与脱敏                                                                                                                                                                                                     |
| 上报         | `reporter`                                                                                                                                                                                                                                                                                                                                                                                                                                 | HTTP 上报（URL + `x-api-key`）                                                                                                                                                                                     |
| 响应         | `response_channel`、`auto_response`                                                                                                                                                                                                                                                                                                                                                                                                        | 响应通道与自动响应（默认关闭）                                                                                                                                                                                     |

### 检测规则格式

规则文件 `rules/rules.json` 使用自定义 JSON 子集：

浏览器扩展分为 `EDR-353` medium（55–74）和 `EDR-354` high（75–100）；下面展示 high 规则：

```json
{
  "id": "EDR-354",
  "severity": "high",
  "action": "alert",
  "condition": "all",
  "mitre_attack": ["T1176"],
  "mitre_tactic": ["Persistence"],
  "match": {
    "browser_extension_score": {
      "regex": "^(?:7[5-9]|[89][0-9]|100)$"
    }
  }
}
```

- 断言运算符：`eq`（精确）、`contains`（包含）、`regex`（正则，`(?i)` 前缀表示忽略大小写）、`not_regex`（正则不匹配）
- 条件逻辑：`condition: "all"`（所有断言均须满足，默认）或 `"any"`（任一满足即可）
- `action`：`alert`（告警）或 `terminate`（触发自动响应）

## 贡献指南

### 开发工作流

1. **认领问题**：先在 issue / 任务列表说明改动意图，避免重复劳动
2. **分支开发**：从 `main` 切出功能分支（`feat/xxx`、`fix/xxx`）
3. **小步提交**：每个提交只做一件事，提交信息写明动机
4. **代码评审**：保持 PR 精简（建议 < 400 行），评审通过后合入
5. **回归验证**：合入前必须通过下列完整验证：

```bat
:: 1) 构建（Release）
cmake --build build

:: 2) 全部单元测试
ctest --test-dir build --output-on-failure

:: 3) 自检
build\edr.exe --selftest --config config\edr.config.json --rules rules\rules.json

:: 4) 控制台测试（若改动 console/）
cd console && npm test
```

> **构建注意事项**：改动头文件后 NMake 增量构建可能不可靠，请执行 `cmake --build build --target clean` 后完整重建（原因见上文"安装与构建"）。

### 代码约定

- **C++ 标准**：C++17
- **字符编码**：内部统一 UTF-8（`std::string`）；Win32 API 使用宽字符（`std::wstring`），编译选项 `/utf-8`
- **命名空间**：所有用户态代码位于 `edr` 命名空间
- **错误处理**：不使用异常（规则加载除外），使用返回码 + stderr 日志
- **线程安全**：`EventBus`、`Alerter`、`Reporter`、`ResponseServer` 内部需同步；`BehaviorEnricher`、`SilverFoxDetector` 等仅在消费者线程调用
- **内存安全**：优先 `std::unique_ptr` / `std::vector`，所有外部输入做边界检查与上限限制
- **告警级别**：编译选项 `/W4`（不启用 `/WX`），新增代码不得引入新警告

### 添加新的采集器

1. 创建实现文件 `user/collector_xxx.cpp`，实现 `ICollector` 接口（`Start(EventBus*)` 返回 `false` 表示不可用，`Stop()` 释放资源）
2. 在 `user/collector_xxx.h` 中声明工厂函数 `ICollector* CreateXxxCollector();`
3. 在 `CMakeLists.txt` 的 `EDR_USER_SOURCES` 列表中加入源文件
4. 在 `user/config.h/cpp` 添加采集器开关配置项并解析
5. 在 `user/main.cpp` 的 `Agent::Run()` 中注册并启动采集器

### 添加新的检测规则

编辑 `rules/rules.json`，按上述"检测规则格式"添加规则对象，并确保：

- `id` 唯一且遵循 `EDR-XXX` 编号（参考附录索引区间）
- 注明 `mitre_attack` / `mitre_tactic` 映射
- 为规则添加对应的单元测试（见 `tests/native_tests.cpp` 中的规则命中验证模式）

### 添加新的事件字段

1. 在 `user/event_bus.h` 的 `field` 命名空间添加字段键常量
2. 在采集器中填充 `event.fields[field::kXxx] = value`
3. 在规则中通过字段名引用，如需脱敏在 `alerter.cpp` 的 `Redact()` 中登记

### 测试要求

- 新检测器 / 解析器必须配套单元测试，测试文件位于 `tests/`（参考 `*_tests.cpp` 既有模式）
- 测试不得依赖真实环境副作用；涉及响应操作的测试使用 `response_test_child.cpp` 子进程
- 提交前运行 `ctest --test-dir build --output-on-failure` 确保全部通过

### 文档

- 涉及行为 / 约定变更时同步更新本 README 与 `CLAUDE.md`（工作区约定）
- 模块级说明参考 `CODE_WIKI.md`（含事件类型、字段键、规则索引、ATT&CK 映射等完整参考）

## 相关文档

- [`CODE_WIKI.md`](CODE_WIKI.md) — 架构、模块详解、事件系统、规则索引、ATT&CK 映射
- [`CLAUDE.md`](CLAUDE.md) — 工作区构建 / 验证约定与已知坑位
- [`rules/SILVERFOX.md`](rules/SILVERFOX.md) — SilverFox 威胁情报说明

### Handle Guard detector

The opt-in `handle_guard` detector analyzes driver `HANDLE_OPEN` events for high-risk process and thread rights, including process VM read/write/operation, remote-thread creation, handle duplication, thread context access, and suspend/resume combinations. It emits `handle_guard_score`, `handle_guard_verdict`, and `handle_guard_signals`, mapped to MITRE ATT&CK `T1055` and `T1003.001`.

It is disabled by default. Enable `handle_guard.enable` in `config/edr.config.json` together with the driver collector and its `OBJECT_HANDLE` callback. The detector only enriches telemetry and alerts; it does not block handle operations. `min_score`, `dedup_window_seconds`, and `state_capacity` control the threshold, duplicate-alert window, and bounded state map.

### Named Pipe Abuse detector

The opt-in `named_pipe_abuse` detector consumes `NAMED_PIPE` telemetry from the ETW named-pipe collector. It scores known offensive tool names, GUID/high-entropy pipe names, repeated connections, cross-process PID activity, and short activity bursts. It emits `named_pipe_abuse_score`, `named_pipe_abuse_verdict`, `named_pipe_abuse_signals`, and bounded activity counters, mapped to MITRE ATT&CK `T1559`.

It is disabled by default. Enable `named_pipe_abuse.enable` together with `enable_named_pipe_monitor`. `min_score`, `window_seconds`, `min_distinct_pids`, `dedup_window_seconds`, and `state_capacity` control scoring and bounded state. The detector enriches telemetry and alerts only; it does not block pipe operations.

### Clipboard Theft detector

The opt-in `clipboard_theft` detector consumes `CLIPBOARD_ACCESS` telemetry from the hook-surveillance collector and maps suspicious clipboard collection to MITRE ATT&CK `T1115`. It scores text-format reads, unusual reader processes, known collection-tool images, repeated reads, and short access bursts. Enriched events include `clipboard_theft_score`, `clipboard_theft_verdict`, `clipboard_theft_signals`, and bounded access/read counters.

It is disabled by default. Enable `clipboard_theft.enable` together with `enable_hooks_surveillance`. `min_score`, `window_seconds`, `min_reads`, `dedup_window_seconds`, and `state_capacity` control scoring and bounded per-process state. The detector never captures or stores clipboard contents, and only enriches and alerts; it does not block clipboard access.

<!-- readme-sync:begin (由 scripts/readme_sync_check.js 生成，勿手改) -->

### 事实快照

最后核对：2026-09-06（由 `node scripts\readme_sync_check.js --fix` 生成）

| 项目 | 实际值 |
| ---- | ------ |
| 检测规则条数 | 405（唯一 ID 405 个） |
| 规则 ID 区间 | EDR-001 ~ EDR-412 |
| 覆盖 ATT&CK 技术 | 207 个 |
| 覆盖 ATT&CK 战术 | 13 个 |
| 采集器实现文件 | 36 个（`user/collector_*.cpp`） |
| 检测器实现文件 | 133 个（`user/*_detector.cpp`） |
| 日志/遥测解析器 | 9 个（`user/*_parser.cpp`） |
| 单元测试套件文件 | 144 个（`tests/*_tests.cpp`） |
| CTest 注册目标 | 6 个：`edr_defender_tests`、`edr_driver_protocol_tests`、`edr_etw_tamper_tests`、`edr_native_tests`、`edr_net_etw_tests`、`edr_rat_analyzer_tests` |
| 配置顶层键 | 257 个（其中嵌套配置段 141 个） |
| 控制台 HTTP 路由 | 40 条 |
| 驱动源文件 | 13 个，变体 all / minifilter / none / wfp |
| 代理命令行参数 | `--baseline`、`--config`、`--console`、`--help`、`--install-service`、`--redact=off`、`--redact=on`、`--rules`、`--selftest`、`--service`、`--sysinfo`、`--uninstall-service`、`-h` |
| 测试分组参数 | `--auto-response`、`--browser-extension`、`--clipboard-theft`、`--credential-detectors`、`--detection-rules`、`--gap-only`、`--named-pipe-abuse`、`--powershell`、`--startup-watch` |
| CMake 选项 | `CMAKE_SYSTEM_VERSION`、`EDR_DRIVER_FEATURES`、`EDR_IMONITOR` |

规则严重级分布：high 257 / medium 117 / low 17 / critical 14

规则动作分布：alert 368 / log 34 / delete_file 1 / kill 1 / terminate 1

战术分布：Defense Evasion 166、Persistence 88、Privilege Escalation 79、Credential Access 49、Execution 48、Command and Control 33、Lateral Movement 30、Impact 22、Collection 13、Discovery 12、Exfiltration 6、Initial Access 5、Resource Development 1

<details>
<summary>配置段完整索引（141 个嵌套段 + 116 个标量键）</summary>

嵌套配置段（`"段名": { ... }`，检测器段通常含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`）：

`accessibility_hijack`、`account_op`、`acl_abuse`、`amsi`、`amsi_bypass`、`anti_analysis`、`anti_forensics`、`api_hook`、`appinit_dll`、`archive_staging`、`as_rep_roast`、`attack_chain`、`auto_response`、`av_tamper`、`behavior_enrich`、`bits_abuse`、`boot_provider_persist`、`browser_extension`、`browser_theft`、`c2_beacon`、`canary`、`cert_abuse`、`clipboard_theft`、`cmstp_bypass`、`com_hijack`、`cor_profiler_hijack`、`cred_file_hunt`、`credential_dumping`、`cryptominer`、`data_exfiltration`、`dcsync`、`defense_evasion`、`dev_util_proxy`、`discovery_recon`、`disk_wipe`、`dll_hijack`、`dll_search_order`、`dns_beacon`、`doh_abuse`、`downgrade_attack`、`dpapi_abuse`、`driver_load`、`email_collection`、`etw_script_tamper`、`file_assoc`、`file_reputation`、`fileless_attack`、`firewall_rule`、`forced_auth`、`golden_ticket`、`gpo_abuse`、`handle_guard`、`health`、`hidden_artifacts`、`hidden_window`、`history_tamper`、`hive_copy`、`hook_persistence`、`hook_scan`、`hosts_redirect`、`iis_module`、`indirect_exec`、`inject_chain`、`input_simulation`、`kerberoast_burst`、`lateral_move`、`local_account`、`logon_brute_force`、`logon_script_persist`、`lolbin_chain`、`lolbin_parent_child`、`lsa_package`、`lsass_dump`、`masquerade`、`memory_scanner`、`motw_bypass`、`mshta_abuse`、`named_pipe_abuse`、`netsh_helper`、`network_sniffing`、`ntds_dit`、`ntlm_relay`、`obfuscation`、`office_persist`、`pass_the_hash`、`password_cracking`、`password_spray`、`path_interception`、`pe_anomaly`、`persist_burst`、`persist_chain`、`port_scan`、`powershell_download_execute`、`powershell_reassembly`、`privilege_escalation`、`privileged_group`、`process_hollowing`、`ps_profile`、`ransom_burst`、`ransom_ops`、`ransom_precursor`、`rdp_chain`、`rdp_session_hijack`、`reg_cred_hunt`、`registry_persistence`、`remote_access`、`remote_exec`、`reporter`、`response_channel`、`screensaver_persist`、`script_host_abuse`、`secboot_tamper`、`service_dll_hijack`、`shadow_copy`、`share_change`、`shim_db`、`shortcut_persist`、`signed_binary_abuse`、`silverfox`、`sip_hijack`、`ssh_key_persistence`、`surveillance`、`svc_install`、`svc_path_abuse`、`svc_recovery`、`task_abuse`、`ticket_cache_abuse`、`time_change`、`timestomp`、`token_impersonation`、`tunnel_tool`、`uac_bypass_chain`、`usb_exfil`、`web_exfil`、`webshell`、`wifi_cred_theft`、`winlogon_hijack`、`winrm_abuse`、`winrm_config_tamper`、`wmi_persistence`、`xsl_script`

顶层标量 / 数组键：

`alerts_path`、`critical_process_images`、`critical_process_missing_threshold`、`critical_process_poll_ms`、`defender_max_xml_bytes`、`defender_queue_capacity`、`defender_workers`、`driver_block_file_paths`、`driver_enable_block`、`driver_enable_file`、`driver_enable_net`、`driver_net_rules`、`enable_critical_process_monitor`、`enable_defender_log`、`enable_dns_etw`、`enable_driver_collector`、`enable_etw_tamper_monitor`、`enable_file_fallback`、`enable_fim_monitor`、`enable_firewall_monitor`、`enable_hooks_com`、`enable_hooks_handle`、`enable_hooks_injection`、`enable_hooks_input`、`enable_hooks_powershell`、`enable_hooks_rpc_create_process`、`enable_hooks_service`、`enable_hooks_surveillance`、`enable_hooks_system`、`enable_hooks_windows_hook`、`enable_host_isolation`、`enable_image_load`、`enable_imonitor`、`enable_imonitor_credential_monitor`、`enable_imonitor_injection_deep`、`enable_imonitor_process_open`、`enable_imonitor_remote_thread`、`enable_listener_monitor`、`enable_local_account_monitor`、`enable_net_etw`、`enable_net_fallback`、`enable_powershell_log`、`enable_privilege_esc`、`enable_proc_etw`、`enable_proc_poll`、`enable_process_tree_enrich`、`enable_rat_analyzer`、`enable_rdp_log`、`enable_reg_baseline`、`enable_reg_watch`、`enable_security_log`、`enable_service_monitor`、`enable_share_monitor`、`enable_startup_watch`、`enable_sysmon`、`enable_sysmon_image_load`、`enable_sysmon_process_access`、`enable_sysmon_remote_thread`、`enable_taskscheduler_log`、`enable_usb_monitor`、`enable_wmi_collector`、`etw_tamper_poll_ms`、`etw_tamper_protected_guids`、`etw_tamper_scan_processes`、`etw_tamper_skip_images`、`etw_tamper_watch_sessions`、`eventlog`、`fim_max_file_bytes`、`fim_poll_ms`、`fim_watch_files`、`firewall_poll_ms`、`host_isolation_allowed_ports`、`host_isolation_management_ip`、`image_load_queue_capacity`、`listener_poll_ms`、`local_account_poll_ms`、`local_account_watch_groups`、`net_etw_udp`、`net_poll_ms`、`powershell_max_script_chars`、`powershell_max_xml_bytes`、`powershell_queue_capacity`、`powershell_workers`、`privilege_esc_max_xml_bytes`、`privilege_esc_queue_capacity`、`privilege_esc_workers`、`process_tree_max_depth`、`process_tree_prune_age_ms`、`rat_analyzer_dedup_window_seconds`、`rat_analyzer_min_score`、`rat_analyzer_scan_interval_seconds`、`rat_analyzer_state_capacity`、`rdp_max_xml_bytes`、`rdp_queue_capacity`、`rdp_workers`、`redact`、`reg_baseline_ms`、`rules_path`、`security_log_max_xml_bytes`、`security_log_queue_capacity`、`security_log_workers`、`service_poll_ms`、`share_poll_ms`、`startup_watch_dirs`、`sysmon_max_xml_bytes`、`sysmon_queue_capacity`、`sysmon_workers`、`taskscheduler_max_xml_bytes`、`taskscheduler_queue_capacity`、`taskscheduler_workers`、`usb_dedup_window_ms`、`usb_poll_ms`、`watch_dirs`、`wmi_max_xml_bytes`、`wmi_queue_capacity`、`wmi_workers`

</details>

<details>
<summary>控制台 HTTP 路由清单（40 条，按鉴权角色分组）</summary>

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
| read | GET | `/api/endpoints` |
| read | GET | `/api/endpoints/:sourceId` |
| read | GET | `/api/events` |
| read | GET | `/api/evidence` |
| read | GET | `/api/evidence/:requestId/file` |
| read | GET | `/api/evidence/:requestId/manifest` |
| read | GET | `/api/export/alerts` |
| read | GET | `/api/export/events` |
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
| admin | POST | `/api/alerts/triage/batch` |
| admin | GET | `/api/playbooks` |
| admin | POST | `/api/playbooks` |
| admin | POST | `/api/playbooks/:id/run` |
| admin | GET | `/api/response/audit` |
| admin | POST | `/api/response/delete_file` |
| admin | POST | `/api/response/isolate` |
| admin | GET | `/api/response/isolation/status` |
| admin | POST | `/api/response/quarantine` |
| admin | POST | `/api/response/terminate` |
| admin | POST | `/api/response/unisolate` |

鉴权环境变量：

</details>

<details>
<summary>驱动源文件（13 个）</summary>

`device.c`、`driver_entry.c`、`event_queue.c`、`image_notify.c`、`ioctl.c`、`kill_process.c`、`minifilter_skeleton.c`、`ob_notify.c`、`policy.c`、`proc_notify.c`、`reg_notify.c`、`thread_notify.c`、`wfp_skeleton.c`

</details>

<!-- readme-sync:end -->

## 许可证

仓库当前未包含 LICENSE 文件。如需对外发布，请先与维护者确认许可证选择。

---

_README 生成日期：2026-09-06，基于当前工作目录源码整理。_
