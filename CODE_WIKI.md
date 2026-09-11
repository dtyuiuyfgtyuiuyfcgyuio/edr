# EDR Agent - Code Wiki

## 目录

1. [项目概述](#1-项目概述)
2. [整体架构](#2-整体架构)
3. [目录结构](#3-目录结构)
4. [核心模块详解](#4-核心模块详解)
5. [关键类与函数](#5-关键类与函数)
6. [事件系统与数据流](#6-事件系统与数据流)
7. [检测规则引擎](#7-检测规则引�?
8. [响应与处置系统](#8-响应与处置系�?
9. [内核驱动模块](#9-内核驱动模块)
10. [Web控制台](#10-web控制�?
11. [配置系统](#11-配置系统)
12. [构建与运行](#12-构建与运�?
13. [依赖关系](#13-依赖关系)
14. [扩展开发指南](#14-扩展开发指�?

---

## 1. 项目概述

### 1.1 项目简�?

**EDR Agent** 是一�?Windows 平台的端点检测与响应（Endpoint Detection and Response）原型系统。它提供可插拔的遥测采集、基�?JSON 的检测规则、本�?Web 控制台以及安全的响应处置预览机制�?

### 1.2 核心特�?

- **多源遥测采集**：支�?ETW、Sysmon、iMonitorSDK、驱动回调、WMI、PowerShell 日志、任务计划程序、安全日志等多种数据�?
- **行为检�?*：内�?SilverFox 威胁情报关联�?BehaviorEnricher 行为链评�?
- **规则引擎**：自定义 JSON 规则，支�?MITRE ATT&CK 映射
- **安全响应**：经过认证的本地命名管道响应通道，支持进程终止和文件隔离
- **自动响应**：可配置的检测即处置（terminate on detection�?
- **Web控制�?*：告警管理、端点清单、事件狩猎、进程树分析
- **静态逆向分析**：集�?Ghidra 的只�?MCP 服务�?

### 1.3 技术栈

| 层级 | 技�?|
|------|------|
| 用户态代�?| C++17, Win32 API, ETW, TDH |
| 内核驱动 | C, WDM, ntddk.h |
| Web控制�?| Node.js, Express, WebSocket |
| 前端界面 | 原生 HTML/JavaScript |
| 构建系统 | CMake 3.20+ |
| 威胁情报 | VirusTotal API (可�? |

---

## 2. 整体架构

### 2.1 系统架构�?

```
┌─────────────────────────────────────────────────────────────────────�?
�?                         EDR Agent 系统                               �?
├─────────────────────────────────────────────────────────────────────�?
�?                                                                      �?
�? ┌──────────────�?   ┌──────────────�?   ┌──────────────�?         �?
�? �? 内核驱动�?  �?   �? 用户态代�?  �?   �? Web控制�?   �?         �?
�? �? (edrdrv.sys)�?   �?  (edr.exe)  �?   �?(Node.js)    �?         �?
�? └──────┬───────�?   └──────┬───────�?   └──────┬───────�?         �?
�?        �?                    �?                    �?                 �?
�?        �?IOCTL               �?HTTP/WS             �?                 �?
�?        �?                    �?                    �?                 �?
�? ┌──────────────────────────────────────────────────────────────�?    �?
�? �?                       事件总线 (EventBus)                     �?    �?
�? �?                 有界单消费者队�?+ 语义去重                    �?    �?
�? └──────────────────────────────┬───────────────────────────────�?    �?
�?                                �?                                      �?
�?                                �?                                      �?
�? ┌──────────────────────────────────────────────────────────────�?    �?
�? �?                     事件分发�?(DispatchSink)                  �?    �?
�? �? ┌────────────�?┌───────────�?┌────────────�?               �?    �?
�? �? �?AMSI增强�?�?│SilverFox  �?│Behavior    �?               �?    �?
�? �? �?           �?│检测器      �?│Enricher    �?               �?    �?
�? �? └─────┬──────�?└─────┬─────�?└─────┬──────�?               �?    �?
�? └────────┼────────────────┼───────────────┼───────────────────────�?    �?
�?          �?               �?              �?                              �?
�?          �?               �?              �?                              �?
�? ┌───────────────────────────────────────────────────────�?               �?
�? �?                   规则引擎 (RuleEngine)                �?               �?
�? �?             JSON 规则匹配 + MITRE ATT&CK                �?               �?
�? └───────────────────────┬───────────────────────────────�?               �?
�?                         �?                                               �?
�?         ┌───────────────┼───────────────�?                               �?
�?         �?              �?              �?                               �?
�? ┌──────────────�?┌──────────────�?┌──────────────�?                    �?
�? �?  Alerter    �?�? Reporter    �?│AutoResponder �?                    �?
�? �?(告警输出)    �?�?(HTTP上报)    �?�?(自动响应)    �?                    �?
�? └──────┬───────�?└──────────────�?└──────┬───────�?                    �?
�?        �?                                   �?                             �?
�?        �?                                   �?                             �?
�? alerts.jsonl                        ResponseServer                        �?
�? Windows Event Log               (命名管道, HMAC认证)                     �?
�?                                           �?                             �?
�?                                           �?                             �?
�?                                  ┌──────────────────�?                   �?
�?                                  �? ResponseActions  �?                   �?
�?                                  �? QuarantineActions�?                   �?
�?                                  └──────────────────�?                   �?
�?                                                                            �?
└─────────────────────────────────────────────────────────────────────────────�?
```

### 2.2 数据�?

1. **采集�?*：各 Collector 从不同数据源采集原始事件，归一化为标准 `Event` 结构
2. **事件总线**：`EventBus` 提供有界队列，支持单消费者、语义去�?
3. **增强�?*：`EventDispatchSink` 在规则评估前对事件进行增强（AMSI、SilverFox、行为评分）
4. **检测层**：`RuleEngine` 将事件与所有规则匹配，生成告警
5. **输出�?*：告警写入本�?JSONL、Windows 事件日志，或通过 HTTP 上报
6. **响应�?*：可触发自动终止或等待管理员通过控制台手动处�?

---

## 3. 目录结构

```
edr/
├── CMakeLists.txt              # 顶层构建脚本
├── README.md                   # 项目说明
├── IMPLEMENTATION_PLAN.md      # 实施计划
├── msvc_toolchain.cmake        # MSVC 工具链配�?
├── build_edr*.bat              # 多版本构建脚�?
�?
├── common/                      # 用户�?内核态共享头文件
�?  ├── edr_event.h             # 事件线格式定�?
�?  └── edr_ioctl.h             # IOCTL 控制码与结构
�?
├── config/
�?  └── edr.config.json         # 默认配置文件
�?
├── console/                     # Web 控制�?(Node.js)
�?  ├── server.js               # Express 服务器主文件
�?  ├── response_client.js      # 响应通道客户�?
�?  ├── package.json            # Node 依赖
�?  ├── public/                 # 前端静态资�?
�?  �?  └── index.html          # 控制�?UI
�?  └── tray/                   # 系统托盘应用 (C# WinForms)
�?      ├── Program.cs
�?      ├── Form1.cs
�?      └── EdrTray.csproj
�?
├── cmake/
�?  └── FindWdkKm.cmake         # WDK 内核模式 SDK 查找模块
�?
├── driver/                      # 内核驱动 (edrdrv.sys)
�?  ├── edrdrv.h                # 驱动内部头文�?
�?  ├── driver_entry.c          # DriverEntry 入口
�?  ├── device.c                # 设备对象管理
�?  ├── ioctl.c                 # IOCTL 处理
�?  ├── event_queue.c           # 环形事件队列
�?  ├── proc_notify.c           # 进程创建/退出回�?
�?  ├── reg_notify.c            # 注册表回�?
�?  ├── minifilter_skeleton.c   # Minifilter 骨架
�?  ├── wfp_skeleton.c          # WFP 骨架
�?  ├── build_driver.cmd        # 驱动构建脚本
�?  └── edr_test_signing.cer    # 测试签名证书
�?
├── iMonitorSDK/                 # 第三�?iMonitor SDK (可�?
�?  ├── inc/                     # SDK 头文�?
�?  ├── sample/                  # 示例代码
�?  └── doc/                     # 文档
�?
├── rules/                       # 检测规则与威胁情报
�?  ├── rules.json              # 主规则集
�?  ├── SILVERFOX.md            # SilverFox 说明
�?  ├── silverfox_ioc.json      # IOC 数据 v1
�?  └── silverfox_ioc.v2.json   # IOC 数据 v2
�?
├── scripts/                     # 辅助脚本
�?  ├── install_ghidra.ps1      # Ghidra 安装脚本
�?  ├── run_auto_validation.ps1 # 自动化验证脚�?
�?  └── fix_toolset_libs.ps1    # 工具库修复脚�?
�?
├── tests/                       # 单元测试
�?  ├── native_tests.cpp        # 主测试入�?
�?  ├── silverfox_tests.cpp     # SilverFox 测试
�?  ├── behavior_enricher_tests.cpp # 行为增强测试
�?  ├── imonitor_mapping_tests.cpp  # iMonitor 映射测试
�?  └── response_test_child.cpp # 响应测试子进�?
�?
├── tools/                       # 第三方工�?
�?  ├── ghidra/                  # Ghidra 逆向分析平台
�?  └── ghidra-mcp/              # Ghidra MCP 服务�?
�?
├── deploy/
�?  └── deploy_to_vm.ps1        # VM 部署脚本
�?
└── user/                        # 用户态代理源代码
    ├── main.cpp                # 程序入口 + Agent �?
    ├── config.h/cpp            # 配置系统
    ├── collector.h             # 采集器接�?
    �?
    ├── event_bus.h/cpp         # 事件总线
    ├── rule_engine.h/cpp       # 规则引擎
    ├── alerter.h/cpp           # 告警输出
    ├── reporter.h/cpp          # HTTP 上报�?
    �?
    ├── response_server.h/cpp   # 响应通道服务�?
    ├── response_actions.h/cpp  # 进程终止操作
    ├── quarantine_actions.h/cpp# 文件隔离操作
    ├── auto_responder.h/cpp    # 自动响应�?
    �?
    ├── silverfox_detector.h/cpp# SilverFox 威胁检测器
    ├── behavior_enricher.h/cpp # 行为增强�?
    ├── amsi_enricher.h/cpp     # AMSI 扫描增强
    ├── amsi_platform.h/cpp     # AMSI 平台抽象
    ├── file_reputation.h/cpp   # 文件信誉检�?
    �?
    ├── collector_driver.cpp    # 内核驱动采集�?
    ├── collector_proc_etw.cpp  # ETW 进程采集
    ├── collector_proc_poll.cpp # 轮询进程采集
    ├── collector_sysmon.cpp    # Sysmon 日志采集
    ├── collector_imonitor.cpp  # iMonitor 采集�?
    ├── collector_imonitor_stub.cpp # iMonitor 存根
    ├── collector_reg_watch.cpp # 注册表实时监�?
    ├── collector_reg_baseline.cpp # 注册表基�?
    ├── collector_file_fallback.cpp # 文件监控回退
    ├── collector_net_fallback.cpp  # 网络监控回退
    ├── collector_dns.cpp           # DNS ETW 采集
    ├── collector_image_load.cpp    # 镜像加载采集
    ├── collector_privilege.cpp     # 特权提升采集
    ├── collector_security_log.cpp  # 安全日志采集
    ├── collector_wmi.cpp           # WMI 事件采集
    ├── collector_taskscheduler.cpp # 任务计划采集
    ├── collector_powershell.cpp    # PowerShell 日志采集
    ├── collector_startup_watch.cpp # 启动项监�?
    ├── collector_rat_analyzer.cpp  # RAT 分析�?
    �?
    ├── sysmon_parser.h/cpp      # Sysmon XML 解析
    ├── security_log_parser.h/cpp # 安全日志解析
    ├── wmi_parser.h/cpp          # WMI 事件解析
    ├── taskscheduler_parser.h/cpp# 任务计划解析
    ├── powershell_parser.h/cpp   # PowerShell 日志解析
    ├── privilege_log_parser.h/cpp# 特权日志解析
    �?
    ├── process_query.h/cpp       # 进程信息查询
    ├── json_lite.h               # 轻量 JSON 解析
    ├── xml_util.h                # XML 工具
    └── process_access.h          # 进程访问权限定义
```

---

## 4. 核心模块详解

### 4.1 Agent 主类 ([main.cpp](file:///c:/Users/111/edr/user/main.cpp))

`Agent` 类是用户态代理的核心协调器，负责�?

- 加载配置文件和命令行参数
- 初始化和启动各采集器
- 建立事件总线与分发槽
- 加载规则引擎
- 管理告警输出、HTTP 上报和响应通道
- 处理服务模式 (`--service`) 和控制台模式

**关键成员函数**�?

| 函数 | 职责 |
|------|------|
| `Run(Config&)` | 主运行循环，初始化所有子系统 |
| `StartCollector(name, ICollector*)` | 启动单个采集器并管理生命周期 |

### 4.2 事件总线 ([event_bus.h](file:///c:/Users/111/edr/user/event_bus.h))

`EventBus` 实现了一�?*有界单消费者队�?*，是所有事件的中央枢纽�?

**设计特点**�?
- 默认容量 8192 条事件，满时丢弃最旧事件并计数
- 内置 `SemanticDeduplicator` 进行语义去重
- 单消费者线程确保事件按顺序处理
- 通过 `ISink` 接口向消费者分�?

**关键数据结构 - Event**�?

```cpp
struct Event {
    uint16_t type;              // EDR_EVT_* 事件类型
    uint64_t ts100ns;           // FILETIME 时间�?(100ns单位)
    uint32_t pid;                // 进程ID
    uint32_t ppid;               // 父进程ID
    uint32_t flags;              // EDR_FLAG_* 标志
    std::string source;          // 事件来源
    std::string processIdentity; // 进程稳定标识
    std::string parentProcessIdentity;
    uint64_t processStartTime100ns;
    std::map<std::string, std::string> fields; // 扩展字段
};
```

### 4.3 事件分发�?([main.cpp](file:///c:/Users/111/edr/user/main.cpp#L39-L71) EventDispatchSink)

`EventDispatchSink` 实现 `ISink` 接口，是事件进入规则引擎前的最后一站：

1. **AMSI 增强**：对符合条件的事件进�?AMSI 扫描
2. **SilverFox 检�?*：威胁情�?IOC 匹配与行为关�?
3. **行为增强**：父子进程链评分、LSASS 读取突发检�?
4. **Reporter 输出**：归一化事件通过 HTTP 上报
5. **规则评估**：将事件提交给规则引�?

### 4.4 规则引擎 ([rule_engine.h](file:///c:/Users/111/edr/user/rule_engine.h))

`RuleEngine` �?JSON 文件加载检测规则，并对每个事件评估所有规则�?

**规则格式**�?

```json
{
  "id": "EDR-001",
  "severity": "high",
  "action": "alert",
  "condition": "all",
  "mitre_attack": ["T1059.001"],
  "mitre_tactic": ["Execution"],
  "match": {
    "image": { "regex": "(?i)powershell(\\.exe)?$" },
    "command_line": { "contains": "-enc" }
  }
}
```

**支持的谓词操作符**�?
- `eq` - 精确匹配
- `contains` - 包含子串
- `regex` - 正则匹配（支�?`(?i)` 不区分大小写�?
- `not_regex` - 正则不匹�?

**条件逻辑**�?
- `condition: "all"` - 所有字段谓词都必须满足（默认）
- `condition: "any"` - 任一字段谓词满足即可

---

## 5. 关键类与函数

### 5.1 采集器体�?

所有采集器实现 `ICollector` 接口�?

```cpp
class ICollector {
public:
    virtual ~ICollector() = default;
    virtual bool Start(EventBus* bus) = 0;  // 返回false表示不可�?
    virtual void Stop() = 0;
};
```

**采集器清�?*�?

| 采集�?| 源文�?| 数据�?| 默认启用 |
|--------|--------|--------|----------|
| ProcEtwCollector | [collector_proc_etw.cpp](file:///c:/Users/111/edr/user/collector_proc_etw.cpp) | ETW Kernel-Process | �?|
| ProcPollCollector | [collector_proc_poll.cpp](file:///c:/Users/111/edr/user/collector_proc_poll.cpp) | CreateToolhelp32Snapshot 轮询 | �?回退) |
| SysmonCollector | [collector_sysmon.cpp](file:///c:/Users/111/edr/user/collector_sysmon.cpp) | Sysmon Operational 日志 | �?|
| DriverCollector | [collector_driver.cpp](file:///c:/Users/111/edr/user/collector_driver.cpp) | edrdrv.sys IOCTL | �?|
| IMonitorCollector | [collector_imonitor.cpp](file:///c:/Users/111/edr/user/collector_imonitor.cpp) | iMonitorSDK | �?|
| RegWatchCollector | [collector_reg_watch.cpp](file:///c:/Users/111/edr/user/collector_reg_watch.cpp) | RegNotifyChangeKeyValue | �?|
| RegBaselineCollector | [collector_reg_baseline.cpp](file:///c:/Users/111/edr/user/collector_reg_baseline.cpp) | 注册表定期对�?| �?|
| SecurityLogCollector | [collector_security_log.cpp](file:///c:/Users/111/edr/user/collector_security_log.cpp) | Security 事件日志 | �?|
| WmiCollector | [collector_wmi.cpp](file:///c:/Users/111/edr/user/collector_wmi.cpp) | WMI 事件日志 | �?|
| TaskSchedulerCollector | [collector_taskscheduler.cpp](file:///c:/Users/111/edr/user/collector_taskscheduler.cpp) | TaskScheduler 日志 | �?|
| PowerShellCollector | [collector_powershell.cpp](file:///c:/Users/111/edr/user/collector_powershell.cpp) | PowerShell Operational 日志 | �?|
| StartupWatchCollector | [collector_startup_watch.cpp](file:///c:/Users/111/edr/user/collector_startup_watch.cpp) | ReadDirectoryChangesW | �?|
| ImageLoadCollector | [collector_image_load.cpp](file:///c:/Users/111/edr/user/collector_image_load.cpp) | ETW ImageLoad | �?|
| PrivilegeCollector | [collector_privilege.cpp](file:///c:/Users/111/edr/user/collector_privilege.cpp) | 安全日志特权事件 | �?|
| DnsEtwCollector | [collector_dns.cpp](file:///c:/Users/111/edr/user/collector_dns.cpp) | DNS Client ETW | �?|
| FileFallbackCollector | [collector_file_fallback.cpp](file:///c:/Users/111/edr/user/collector_file_fallback.cpp) | ReadDirectoryChangesW | �?|
| NetFallbackCollector | [collector_net_fallback.cpp](file:///c:/Users/111/edr/user/collector_net_fallback.cpp) | GetTcpTable2 轮询 | �?|

### 5.2 Alerter ([alerter.h](file:///c:/Users/111/edr/user/alerter.h))

告警输出模块，支持双通道输出�?

- **本地 JSONL 文件**：`alerts.jsonl`，每行一�?JSON 告警
- **Windows 事件日志**：源�?"EDR-Agent"，事�?ID 1001/1002

**关键函数**�?
- `OnAlert(const Alert&)` - 处理单个告警
- `Redact(const std::string&)` - 敏感信息脱敏
- `AlertToJsonLine(alert, redact)` - 告警序列�?
- `EventToJsonLine(event, redact)` - 事件序列�?

### 5.3 Reporter ([reporter.h](file:///c:/Users/111/edr/user/reporter.h))

可选的 HTTP 上报模块（默认关闭）�?

- 使用 WinHTTP 发�?POST 请求
- 5 秒超时，指数退避（1s �?60s�?
- 本地缓存最�?1000 条，溢出丢弃
- 通过 `x-api-key` 请求头认�?

### 5.4 ResponseServer ([response_server.h](file:///c:/Users/111/edr/user/response_server.h))

经过认证的本地响应通道服务器：

**安全机制**�?
- 仅监听本地命名管道（默认 `\\.\pipe\edr-response-v1`�?
- 仅允�?SYSTEM �?Administrators 组客户端连接
- HMAC-SHA256 消息认证
- 独立的响应命令密钥（base64，≥32字节�?
- 重放保护

**支持的操�?*�?
- `Readiness` - 检查通道就绪状�?
- `Terminate` - 进程终止
- `Quarantine` - 文件隔离

### 5.5 AutoResponder ([auto_responder.h](file:///c:/Users/111/edr/user/auto_responder.h))

检测即处置（Terminate-on-detection）模块：

**工作流程**�?
1. 规则匹配产生 `action: "terminate"` 的告�?
2. AutoResponder 将告警入队（容量 64�?
3. 专用工作线程异步执行终止
4. 每个决策产生后续告警，包�?`auto_response_status` 等字�?

**限流机制**�?
- 最小触发严重级别（默认 `high`�?
- 每分钟最多执行次数（默认 4�?
- 支持进程树终止和挂起后终�?

### 5.6 SilverFoxDetector ([silverfox_detector.h](file:///c:/Users/111/edr/user/silverfox_detector.h))

威胁情报关联与行为检测器�?

- 支持 IOC 类型：SHA-256、证�?SHA-256、域名、IPv4
- 进程级状态跟踪，时间窗口关联（默�?600 秒）
- 为事件添�?`silverfox_*` 系列字段

### 5.7 BehaviorEnricher ([behavior_enricher.h](file:///c:/Users/111/edr/user/behavior_enricher.h))

事件行为增强模块�?

**PROCESS_START 增强**�?
- 父子进程对频率统计（罕见�?+25，首次见 +10�?
- 特定组合加权（浏览器启动 PowerShell +60�?
- 用户可写目录启动（Temp/AppData �?+15�?
- 输出 `chain_score`�?-100）和 `chain_reasons`

**PROCESS_READ 增强**�?
- LSASS 进程读取突发检测（默认 60 秒窗口，4MB 阈值）
- 输出 `lsass_read_burst_bytes` �?`lsass_read_burst_count`

---

## 6. 事件系统与数据流

### 6.1 事件类型定义

事件类型常量定义�?[edr_event.h](file:///c:/Users/111/edr/common/edr_event.h#L30-L76)�?

| 常量 | �?| 含义 |
|------|----|------|
| `EDR_EVT_PROCESS_START` | 1 | 进程创建 |
| `EDR_EVT_PROCESS_STOP` | 2 | 进程退�?|
| `EDR_EVT_REG_WRITE` | 3 | 注册表写�?|
| `EDR_EVT_FILE_CREATE` | 4 | 文件创建 |
| `EDR_EVT_NET_CONNECT` | 5 | 网络连接 |
| `EDR_EVT_STATS` | 6 | 统计信息 |
| `EDR_EVT_IMAGE_LOAD` | 7 | 镜像加载 |
| `EDR_EVT_DNS_QUERY` | 8 | DNS 查询 |
| `EDR_EVT_PROCESS_ACCESS` | 9 | 进程访问 |
| `EDR_EVT_LOGON` | 10 | 用户登录 |
| `EDR_EVT_ACCOUNT_CHANGE` | 11 | 账户变更 |
| `EDR_EVT_SERVICE_INSTALL` | 12 | 服务安装 |
| `EDR_EVT_WMI_EVENT` | 13 | WMI 事件 |
| `EDR_EVT_TASK_SCHEDULER` | 14 | 任务计划 |
| `EDR_EVT_PRIVILEGE` | 15 | 特权操作 |
| `EDR_EVT_POWERSHELL_SCRIPT` | 16 | PowerShell 脚本 |
| `EDR_EVT_THREAD_CREATE` | 17 | 线程创建 |
| `EDR_EVT_PROCESS_READ` | 18 | 进程内存读取 |
| `EDR_EVT_FILE_READ` | 19 | 文件读取 |
| `EDR_EVT_APC_INJECT` | 20 | APC 注入 |
| `EDR_EVT_CONTEXT_CHANGE` | 21 | 线程上下文更�?|
| `EDR_EVT_MEMORY_WRITE` | 22 | 跨进程内存写�?|
| `EDR_EVT_FILE_DELETE` | 23 | 文件删除 |
| `EDR_EVT_USB_DEVICE` | 24 | USB 设备 |
| `EDR_EVT_NET_LISTENER` | 25 | 网络监听�?|
| `EDR_EVT_SERVICE_CHANGE` | 26 | 服务变更 |
| `EDR_EVT_CRITICAL_PROCESS` | 27 | 关键进程 |
| `EDR_EVT_FILE_INTEGRITY` | 28 | 文件完整�?|
| `EDR_EVT_SHARE_CHANGE` | 29 | 共享变更 |
| `EDR_EVT_BLOCK` | 30 | 阻断审计 |
| `EDR_EVT_DEFENDER` | 31 | Defender 事件 |
| `EDR_EVT_RPC_CREATE_PROCESS` | 32 | RPC 创建进程 |
| `EDR_EVT_WINDOWS_HOOK` | 33 | 窗口钩子 |
| `EDR_EVT_SERVICE_INSTALL_HOOK` | 34 | 服务安装钩子 |
| `EDR_EVT_SERVICE_START_HOOK` | 35 | 服务启动钩子 |
| `EDR_EVT_SERVICE_CONFIG_CHANGE` | 36 | 服务配置变更 |
| `EDR_EVT_CO_INSTANCE` | 37 | COM 实例 |
| `EDR_EVT_SECTION_MAP` | 38 | 节映�?|
| `EDR_EVT_HANDLE_DUPLICATE` | 39 | 句柄复制 |
| `EDR_EVT_INPUT_SIMULATION` | 40 | 输入模拟 |
| `EDR_EVT_SYSTEM_SHUTDOWN` | 41 | 系统关机 |
| `EDR_EVT_SYSTEM_TIME_CHANGE` | 42 | 系统时间变更 |
| `EDR_EVT_CLIPBOARD_ACCESS` | 43 | 剪贴板访�?|
| `EDR_EVT_WALLPAPER_CHANGE` | 44 | 壁纸更改 |
| `EDR_EVT_CAMERA_ACCESS` | 45 | 摄像头访�?|
| `EDR_EVT_KEYLOGGER` | 46 | 键盘记录 |
| `EDR_EVT_POWERSHELL_HOOK` | 47 | PowerShell 钩子 |

### 6.2 事件字段�?

`event_bus.h` �?`field` 命名空间定义了所有标准字段键常量�?70+ 个），分类如下：

- **基础字段**：`type`, `pid`, `ppid`, `image`, `command_line`, `parent_image`
- **文件系统**：`file_path`, `file_action`, `target_path`
- **网络**：`dst_ip`, `dst_port`, `src_ip`, `src_port`, `protocol`
- **注册�?*：`reg_key`, `reg_value`, `reg_operation`, `reg_old_target`, `reg_new_target`
- **Sysmon**：`sysmon_event_id`, `sysmon_version`, `sysmon_rule_name`
- **进程访问/注入**：`source_pid`, `target_pid`, `granted_access`, `call_trace`, `cross_process`, `access_create_thread`, `access_vm_operation`, `access_vm_read`, `access_vm_write`, `access_duplicate_handle`
- **线程创建**：`thread_id`, `start_address`, `start_module`, `start_function`, `remote_thread`
- **凭据转储**：`base_address`, `memory_size`, `file_offset`, `file_length`
- **登录/安全**：`logon_id`, `logon_type`, `logon_process`, `auth_package`, `subject_user_name`, `elevated_token`, `privileges`
- **WMI**：`wmi_namespace`, `wmi_query`, `wmi_provider_name`, `wmi_operation`
- **PowerShell**：`script_block_text`, `script_block_id`, `script_path`
- **文件信誉**：`sha256`, `signature_status`, `signer_subject`, `signer_issuer`
- **行为增强**：`chain_score`, `chain_reasons`, `lsass_read_burst_bytes`, `lsass_read_burst_count`
- **C2 信标检�?*：`c2_beacon_score, c2_beacon_repeat_connections, c2_beacon_destinations, c2_beacon_window_seconds (C2BeaconDetector, opt-in, �?README New Detection Capabilities)
- **勒索批量文件**：`bulk_file_score, bulk_file_count, bulk_file_extensions, bulk_file_window_seconds (RansomBurstDetector, opt-in)
- **SilverFox**：`silverfox_family`, `silverfox_score`, `silverfox_confidence`, `silverfox_signals`
- **自动响应**：`auto_response_status`, `auto_response_request_id`, `auto_response_mode`
- **浏览器扩展持久化**：`browser_extension_score`, `browser_extension_verdict`, `browser_extension_signals`, `browser_extension_evidence`
- **MITRE ATT&CK**：`mitre_attack`, `mitre_tactic`

### 6.3 内核-用户态事件协�?

内核驱动与用户态之间通过 [edr_event.h](file:///c:/Users/111/edr/common/edr_event.h) 定义的线格式通信�?

```
┌─────────────────────────────────�?
�?      EDR_EVENT_HEADER (36B)    �?
├─────────────────────────────────�?
�?magic (4B) = "EDDR"             �?
�?version (2B) = 1                 �?
�?type (2B) = EDR_EVT_*            �?
�?length (4B) = 总长(含头)         �?
�?ts_100ns (8B) = FILETIME 时间�? �?
�?pid (4B)                          �?
�?ppid (4B)                         �?
�?flags (4B)                        �?
�?reserved (4B)                     �?
├─────────────────────────────────�?
�?   EDR_TLV_HEADER (4B) × N       �?
├─────────────────────────────────�?
�?tag (2B) | len (2B) | value      �?
└─────────────────────────────────�?
```

**TLV 标签**�?
- `EDR_TAG_IMAGE` (1) - 进程镜像路径 (UTF-16LE)
- `EDR_TAG_COMMAND_LINE` (2) - 命令�?(UTF-16LE)
- `EDR_TAG_PARENT_IMAGE` (3) - 父进程镜�?(UTF-16LE)
- `EDR_TAG_SHA256` (4) - SHA-256 哈希 (十六进制 ASCII)
- `EDR_TAG_FILE_PATH` (5) - 文件路径 (UTF-16LE)
- `EDR_TAG_DST_IP` (6) - 目标 IP (ASCII)
- `EDR_TAG_DST_PORT` (7) - 目标端口 (u16)
- `EDR_TAG_REG_KEY` (8) - 注册表键 (UTF-16LE)
- `EDR_TAG_REG_VALUE` (9) - 注册表�?(UTF-16LE)

---

## 7. 检测规则引�?

### 7.1 规则分类

项目包含 80+ 条检测规则，覆盖 MITRE ATT&CK 多个战术�?

| 规则范围 | 示例 ID | 描述 |
|----------|---------|------|
| **执行** | EDR-001 ~ EDR-003 | PowerShell、编码命令、脚本宿�?|
| **持久�?* | EDR-032 ~ EDR-038, EDR-069, EDR-070 | 计划任务、启动目录、注册表 Run、IFEO、Winlogon |
| **凭据访问** | EDR-008, EDR-060 ~ EDR-063, EDR-073 | LSASS 内存读取、SAM/SECURITY/SYSTEM hive 读取、转储工具命令行 |
| **进程注入** | EDR-052 ~ EDR-059, EDR-064 ~ EDR-068 | 远程线程、APC 注入、上下文劫持、内存写入、跨进程访问 |
| **防御规避** | EDR-075 ~ EDR-078 | 系统还原禁用、防火墙服务禁用、netsh 关闭、Defender 实时保护关闭 |
| **PowerShell** | EDR-049 ~ EDR-051 | 网络下载、AMSI 篡改、反�?注入基元 |
| **BITS** | EDR-071, EDR-072 | bitsadmin 下载、BITS 目录文件 |
| **高权限计划任�?* | EDR-079 | SYSTEM/HIGHEST 权限计划任务 |
| **浏览器衍�?* | EDR-080 | 浏览器启�?PowerShell |
| **行为链评�?* | EDR-081 | 基于 chain_score 的综合评�?|
| **混淆检测** | EDR-411 ~ EDR-412 | 通用混淆信号（base64 长令牌/`-enc`/`FromBase64String`/拼接混淆/环境变量子串/高熵/特殊字符比），T1027 |

### 7.2 规则执行流程

```
Event 到达 RuleEngine::OnEvent()
    �?
    ├── 遍历所�?Rule
    �?    �?
    �?    ├── 遍历 Rule 的所�?FieldPredicate
    �?    �?    �?
    �?    �?    ├── 检查事件是否包含该字段
    �?    �?    �?  └── 不包�?�?该谓�?= false
    �?    �?    └── 字段存在 �?按操作符评估
    �?    �?          ├── eq: 精确字符串比�?
    �?    �?          ├── contains: std::string::find
    �?    �?          ├── regex: std::regex_match
    �?    �?          └── not_regex: !std::regex_match
    �?    �?
    �?    ├── 谓词合并 (condition=all/any)
    �?    �?
    �?    └── 规则匹配 �?创建 Alert 对象
    �?
    └── 调用 AlertCallback (�?Agent 注册)
          �?
          ├── Alerter::OnAlert() �?本地文件 + 事件日志
          ├── Reporter::Enqueue() �?HTTP 上报
          └── action == "terminate" �?AutoResponder::Enqueue()
```

---

## 8. 响应与处置系�?

### 8.1 响应架构

```
控制�?(Node.js)                         代理 (edr.exe)
     �? HTTP REST API                        �?
     �? (EDR_ADMIN_API_KEY)                  �?
     �?                                       �?
  dryRunResponse()                            �?
     �?                                       �?
     ├── EDR_ENABLE_PROCESS_TERMINATION=true �?
     �?    �?                                 �?
     �?    └── ResponseClient (命名管道) ────┼──�?ResponseServer
     �?                                       �?     �?
     �?                                       �?     ├── HMAC 认证
     �?                                       �?     ├── 客户�?token 检�?
     �?                                       �?     ├── 管道 ACL (SYSTEM/Admin)
     �?                                       �?     �?
     �?                                       �?     ├── ResponseActionExecutor
     �?                                       �?     �?    ├── 身份验证 (pid@create-time)
     �?                                       �?     �?    ├── 目标策略检�?
     �?                                       �?     �?    �?  ├── 拒绝系统进程
     �?                                       �?     �?    �?  ├── 拒绝服务进程
     �?                                       �?     �?    �?  ├── 拒绝关键进程
     �?                                       �?     �?    �?  ├── 拒绝受保护进�?
     �?                                       �?     �?    �?  ├── 拒绝会话0进程
     �?                                       �?     �?    �?  ├── 拒绝黑名单进�?
     �?                                       �?     �?    �?  └── 拒绝当前进程/同镜�?
     �?                                       �?     �?    ├── 审计记录 (attempt �?outcome)
     �?                                       �?     �?    └── TerminateProcess()
     �?                                       �?     �?
     �?                                       �?     └── QuarantineActionExecutor
     �?                                       �?           ├── 路径验证
     �?                                       �?           �?  ├── 拒绝 UNC/设备/相对路径
     �?                                       �?           �?  ├── 拒绝目录/重解析点
     �?                                       �?           �?  ├── 拒绝系统/应用目录
     �?                                       �?           �?  └── 仅允许本地固定卷
     �?                                       �?           ├── SHA-256 哈希
     �?                                       �?           ├── 同卷原子移动
     �?                                       �?           ├── DACL 保护 (SYSTEM/Admin only)
     �?                                       �?           └── JSON 元数�?sidecar
     �?                                       �?
     └── 否则 �?仅本�?dry-run 审计日志
```

### 8.2 进程终止策略

`ResponseActionExecutor` 强制执行严格的目标验证：

**拒绝列表（无覆盖�?*�?
- 系统进程：PID 0 (Idle), PID 4 (System)
- 关键进程：标记为 critical 的进�?
- 受保护进程：具有 Protected Process 标志
- 会话 0 进程
- 特定黑名单：`svchost.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `smss.exe`
- 当前进程和同镜像进程

**所需的精确身�?*�?
- `pid` + `createTime100ns`�?00ns FILETIME 格式的进程创建时间）
- 执行前后双重校验创建时间

**树终�?*�?
- 可选的子进程递归终止（`maxTreeSize`: 4-64�?
- 先挂起再终止（`suspendBeforeTerminate`�?
- 每个子节点独立应用策略检�?

### 8.3 文件隔离机制

`QuarantineActionExecutor` 实现安全的文件隔离：

**隔离流程**�?
1. 验证路径：本地固定卷、常规文件、非保护目录
2. 打开文件句柄，计�?SHA-256
3. 验证文件大小 �?`quarantine_max_file_bytes`（默�?256MB�?
4. 写入审计 attempt 记录
5. 同卷原子移动到隔离目录（`MoveFileEx`�?
6. 目标文件命名：`<sha256>.quarantined`
7. 设置保护 DACL（仅 SYSTEM �?Administrators�?
8. 创建 sidecar：`<sha256>.json` 含原始路径、哈希、时间戳、原因、请�?ID
9. 如任何步骤失败，尽力回滚并如实记录状�?

---

## 9. 内核驱动模块

### 9.1 驱动架构

驱动程序 `edrdrv.sys` 是一个传�?WDM 风格�?NT 驱动（非 KMDF）：

```
┌─────────────────────────────────────────────────────�?
�?                   edrdrv.sys                         �?
├─────────────────────────────────────────────────────�?
�? DriverEntry()                                        �?
�?   ├── EdrCreateDevice()  �?创建 \Device\edrdrv    �?
�?   �?                     �?创建 \DosDevices\edrdrv  �?
�?   ├── EdrQueueInit()      �?初始化环形队�?         �?
�?   ├── EdrProcNotifyRegister() �?PsSetCreateProcessNotify�?
�?   └── EdrRegNotifyRegister()  �?CmRegisterCallback    �?
�?                                                      �?
�? 事件产生                                              �?
�?   ├── proc_notify.c �?ProcessCreate/Exit 回调       �?
�?   └── reg_notify.c  �?注册表操作回�?                �?
�?                                                      �?
�? 事件队列 (event_queue.c)                             �?
�?   ├── 无锁 (KSPIN_LOCK) 环形缓冲�?                  �?
�?   ├── 4096 slots × 2048 bytes = 8MB 非分页内�?    �?
�?   └── 挂起 IRP 列表 (等待用户态读�?                 �?
�?                                                      �?
�? IOCTL 处理 (ioctl.c)                                 �?
�?   ├── IOCTL_EDR_SET_CONFIG   �?设置采集掩码          �?
�?   └── IOCTL_EDR_FETCH_EVENT  �?批量读取事件          �?
�?                                                      �?
�? 骨架模块 (编译期开�?                                 �?
�?   ├── minifilter_skeleton.c �?文件系统微过�?        �?
�?   └── wfp_skeleton.c        �?WFP 网络过滤          �?
└─────────────────────────────────────────────────────�?
```

### 9.2 队列几何

[edrdrv.h](file:///c:/Users/111/edr/driver/edrdrv.h#L15-L17) 定义的队列参数：

| 参数 | �?| 说明 |
|------|----|------|
| `EDR_SLOT_SIZE` | 2048 字节 | 单事件最大序列化大小 |
| `EDR_QUEUE_CAPACITY` | 4096 slots | 队列容量 |
| `EDR_STR_MAX_BYTES` | 512 字节 | 单个字符串字段最大长�?|

### 9.3 IOCTL 协议

定义�?[edr_ioctl.h](file:///c:/Users/111/edr/common/edr_ioctl.h)�?

**IOCTL_EDR_SET_CONFIG** (0x801)�?
- 输入：`EDR_CONFIG` 结构�?2 字节�?
  - `version` = 1
  - `enable_mask`: `EDR_ENABLE_PROCESS | EDR_ENABLE_REGISTRY`

**IOCTL_EDR_FETCH_EVENT** (0x800)�?
- 输出缓冲区：64KB (`EDR_FETCH_BUFFER_SIZE`)
- 驱动批量复制尽可能多的完整事�?
- 如缓冲区不足以容纳最小事件，返回 `STATUS_BUFFER_TOO_SMALL`

---

## 10. Web控制�?

### 10.1 架构

控制台是一�?Node.js Express 应用，位�?[console/server.js](file:///c:/Users/111/edr/console/server.js)�?

```
┌──────────────────────────────────────────────�?
�?         Web 控制�?(Node.js)                 �?
├──────────────────────────────────────────────�?
�? Express HTTP + WebSocket                     �?
�?                                               �?
�? 数据�?(内存 + JSONL)                         �?
�?   ├── alerts.jsonl     �?告警                �?
�?   ├── events.jsonl     �?事件                �?
�?   ├── triage.jsonl     �?告警处置历史        �?
�?   └── audit.jsonl      �?响应操作审计        �?
�?                                               �?
�? 认证�?(API Key)                              �?
�?   ├── EDR_INGEST_API_KEY  �?传感器上�?      �?
�?   ├── EDR_READ_API_KEY    �?分析师读�?      �?
�?   └── EDR_ADMIN_API_KEY   �?管理员处�?      �?
�?                                               �?
�? 业务�?                                       �?
�?   ├── 告警管理 (CRUD + 状态流�?              �?
�?   ├── 端点清单                                �?
�?   ├── 事件狩猎 (搜索 + 过滤)                  �?
�?   ├── 进程�?/ 时间�?                        �?
�?   ├── 响应操作 (dry-run �?real)             �?
�?   └── 威胁情报查询 (VirusTotal)               �?
�?                                               �?
�? 外部集成                                      �?
�?   ├── Falco 告警接入 (/ingest/falco)          �?
�?   └── 响应通道 (命名管道客户�?                �?
└──────────────────────────────────────────────�?
```

### 10.2 REST API

| 方法 | 路径 | 角色 | 说明 |
|------|------|------|------|
| POST | `/ingest` | ingest | 接收 EDR 告警 |
| POST | `/ingest/falco` | ingest | 接收 Falco 告警 |
| POST | `/ingest/events` | ingest | 接收归一化原始事�?|
| GET | `/api/alerts` | read | 查询告警列表 |
| GET | `/api/alerts/:caseId/activity` | read | 告警处置历史 |
| PATCH | `/api/alerts/:caseId/triage` | admin | 更新告警状�?|
| GET | `/api/stats` | read | 统计信息 |
| GET | `/api/endpoints` | read | 端点清单 |
| GET | `/api/endpoints/:sourceId` | read | 端点详情 |
| GET | `/api/events` | read | 事件狩猎 |
| GET | `/api/processes` | read | 进程列表 |
| GET | `/api/process-tree` | read | 进程�?|
| GET | `/api/process-timeline` | read | 进程时间�?|
| POST | `/api/response/terminate` | admin | 进程终止 (dry-run，`reason` + `target{pid,createTime100ns}`) |
| POST | `/api/response/quarantine` | admin | 文件隔离 (dry-run，`reason` + `target{path,sha256}`) |
| POST | `/api/response/delete_file` | admin | 文件删除（手动，仅 `reason`+`target{path,sha256}`，`sha256` 必填且大小写不敏感全小写比对，`reason` 控字符校验复用 `isolate` 段，三重门控 `EDR_RESPONSE_CHANNEL_ENABLE`+`EDR_ENABLE_DELETE_FILE`+`readiness.capabilities.delete_file==='real'`，不满足走 `dry_run` 审计 `not_ready`/`native_not_ready`/`accepted`，`dispatched` 错误写 `outcome_unknown` 审计，`deleted`/`win32_error`/`path` 校验） |
| POST | `/api/response/isolate` | admin | 主机隔离（手动，仅 `reason`；管理 IP/允许端口由服务端环境变量 `EDR_HOST_ISOLATION_MANAGEMENT_IP`/`EDR_HOST_ISOLATION_ALLOWED_PORTS` 注入，精确匹配） |
| POST | `/api/response/unisolate` | admin | 解除主机隔离（手动，仅 `reason`，同上） |
| GET | `/api/response/isolation/status` | admin | 主机隔离只读状态（`isolated/managementIp/allowedPorts/elapsedMs`，`outcome_unknown` 时禁止盲重试） |
| GET | `/api/response/audit` | admin | 响应审计（支持 `isolate/unisolate/delete_file` 状态过滤、脱敏、分页） |
| GET | `/api/playbooks` | admin | 列出 playbooks（仅手动触发，auth admin，playbooks.jsonl 0600+fsync） |
| POST | `/api/playbooks` | admin | 新建 playbook（需 admin，exactKeys+boundedString 校验，duplicate JSON key 拒绝） |
| POST | `/api/playbooks/:id/run` | admin | 手动执行 playbook（需 admin，`{caseIds}`，`ransomware-contain` 示例三步：按告警 pid terminate → 按 sha256 quarantine → 手动 isolate，每步走现有 `responseClient` 方法与 `audit.jsonl`（含 playbookId/step/outcome_unknown，复用 uncertainTargets 防盲重试），禁止自动触发/定时器/webhook） |
| GET | `/api/evidence` | read | 证据浏览（只读，内存告警 `auto_response_evidence_path` 去重，补扫描 `EDR_EVIDENCE_DIR` 默认 `C:\ProgramData\EDR\evidence`，每项 requestId/rule/severity/timestamp） |
| GET | `/api/evidence/:requestId/manifest` | read | 证据 manifest（只读，`edr.snapshot.manifest.v1` schema 校验，`requestId` 小写 UUID 校验，路径 canonicalize 禁穿越/符号链接） |
| GET | `/api/evidence/:requestId/file` | read | 证据文件下载（只读，`?file=snapshot.txt\|process_tree.json\|alert.json\|response.json\|manifest.json` exact allowlist，8MB 上限，`Content-Disposition` attachment，路径 canonicalize 禁穿越/符号链接） |
| GET | `/api/rules/coverage` | read | 覆盖率报告（已支持 `severity/tactic/since/format=csv`，缓存键 `mtimeMs+size+sha256`，响应追加 `gapsWithSuggestion: {technique, configKey, detector, ruleIds}[]`，复用 `technique_config_map.js` 盲区→开关映射，缺失项 `null` 带注释） |
| GET | `/api/rules/coverage/gaps/export` | read | 盲区可执行清单导出（只读，`?format=json|csv`，`auth read`，`exactKeys+boundedString` 校验，复用 `coverage` 聚合 `referenceGaps/neverFired`，输出每项 `{technique, configKey, detector, ruleIds}`，CSV 复用 BOM+`LIMITS.queryLimit` 风格） |

> **覆盖率盲区收尾（10.2 增补，只读不触发处置）**：`console/technique_config_map.js` 为静态表 `technique->{configKey, detector}`，覆盖 `REFERENCE_TECHNIQUES` 中有对应检测器的技术，其余显式 `null` 并注释；`GET /api/rules/coverage` 在原字段外追加 `gapsWithSuggestion`（不破坏现有字段，运维照 `configKey` 开开关即可）；`GET /api/rules/coverage/gaps/export` 复用同聚合的 `referenceGaps`/`neverFired` 与 `technique->ruleIds` 映射，`format=json`（默认）或 `csv`（BOM、`LIMITS.queryLimit` 截断、quoted CSV），`auth read`、`exactKeys`+`boundedString` 校验；CSV 列 `technique,configKey,detector,ruleIds`（`ruleIds` 以 `;` 拼接）；三者均只读不调用 `responseClient`。

> **证据后端说明（10.2 增补，只读不触发任何响应动作）**：证据由原生 `auto_response` 的 `capture_snapshot` 落盘 `baseDir/<requestId>/{snapshot.txt,process_tree.json,alert.json,response.json,manifest.json}`（`baseDir` 默认 `C:\ProgramData\EDR\evidence`，控制台经 `EDR_EVIDENCE_DIR` 环境变量覆盖，`createRuntime` 解构处读取），经 follow-up 告警 `auto_response_evidence_path` 字段回流控制台；`GET /api/evidence` 以内存告警字段为主、目录扫描为辅，去重 `requestId`（小写 UUID 严格形状，复用 playbook id 校验风格）并聚合 `rule/severity/timestamp`；`file` 参数 exact allowlist，路径拼接后 canonicalize 校验仍在 `baseDir` 内，禁 `..`/绝对路径/符号链接跟随，缺失 404、越界/非法 400，单文件 8MB 上限，`Content-Disposition` attachment；三路由均 `auth('read')` 以上且永不调用 `responseClient` 或删改文件。

### 10.3 认证与安�?

- API Key 通过 `x-api-key` 请求头传递（**不接�?*查询字符串）
- 三个独立密钥角色：ingest（传感器）、read（分析师）、admin（管理员�?
- 使用 timing-safe 比较（`crypto.timingSafeEqual`�?
- 敏感控制字符校验
- 响应操作默认强制 dry-run

### 10.4 告警处置流程

告警状态机�?

```
     new �?investigating �?resolved
                     �?
                       false_positive
```

每个状态变更记录在 `triage.jsonl`，包含：
- `caseId` - 稳定的告�?ID（SHA-256 指纹�?
- `status` - 新状�?
- `note` - 分析师备�?
- `timestamp` - ISO-8601 时间�?
- `actor` - 操作者身�?

---

## 11. 配置系统

### 11.1 配置来源优先�?

1. **命令行参�?*（最高优先级�?
2. **配置文件**（JSON 格式�?
3. **代码默认�?*（最低优先级�?

### 11.2 命令行参�?

```
edr.exe [--console] [--service] [--selftest]
        [--config <path>] [--rules <path>] [--redact=on|off]
        [--install-service] [--uninstall-service]
```

| 参数 | 说明 |
|------|------|
| `--console` | 控制台模式（默认�?|
| `--service` | Windows 服务模式 |
| `--selftest` | 自检模式：注入合成事件后退�?|
| `--config <path>` | 配置文件路径（默�?`config\edr.config.json`�?|
| `--rules <path>` | 规则文件路径（默�?`rules\rules.json`�?|
| `--redact=on\|off` | 敏感信息脱敏开�?|
| `--install-service` | 注册 Windows 服务 |
| `--uninstall-service` | 卸载 Windows 服务 |

### 11.3 配置文件结构

完整配置�?[edr.config.json](file:///c:/Users/111/edr/config/edr.config.json)，主要分类：

```jsonc
{
  // ===== 采集器开�?=====
  "enable_driver_collector": true,
  "enable_proc_etw": true,
  "enable_sysmon": false,
  "enable_imonitor": false,
  "enable_reg_watch": true,
  "enable_security_log": false,
  "enable_powershell_log": false,
  // ... 更多采集�?

  // ===== Sysmon 参数 =====
  "sysmon_queue_capacity": 512,
  "sysmon_workers": 2,
  "sysmon_max_xml_bytes": 262144,
  "enable_sysmon_image_load": false,
  "enable_sysmon_process_access": false,
  "enable_sysmon_remote_thread": false,

  // ===== 增强模块 =====
  "file_reputation": { "enable": false, "max_file_bytes": 67108864 },
  "amsi": { "enable": false, "max_content_chars": 4096 },
  "silverfox": { "enable": true, "correlation_window_seconds": 600 },
  "behavior_enrich": {
    "enable": false,
    "window_seconds": 300,
    "lsass_burst_window_seconds": 60,
    "lsass_burst_threshold_bytes": 4194304
  },
  "browser_extension": {
    "enable": false,
    "min_score": 55,
    "dedup_window_seconds": 300,
    "state_capacity": 1024,
    "allowlist": [
      "chrome:abcdefghijklmnopabcdefghijklmnop@updates.corp.example"
    ]
  },

  // ===== 输出 =====
  "alerts_path": "alerts.jsonl",
  "redact": true,
  "eventlog": true,
  "rules_path": "rules\\rules.json",

  // ===== HTTP 上报 =====
  "reporter": { "enable": true, "url": "http://127.0.0.1:8080/ingest", "api_key": "" },

  // ===== 响应通道 =====
  "response_channel": {
    "enable": false,
    "enable_process_termination": false,
    "enable_quarantine": false,
    "pipe_name": "\\\\.\\pipe\\edr-response-v1",
    "command_key_file": "",
    "max_tree_size": 32
  },

  // ===== 自动响应 =====
  "auto_response": {
    "enable": false,
    "min_severity": "high",
    "max_per_minute": 4,
    "tree_termination": false,
    "suspend_before_terminate": false
  }
}
```

---

## 12. 构建与运�?

### 12.1 构建环境要求

- Windows 10/11 SDK 10.0.26100.0+
- Visual Studio 2022 (MSVC v143)
- CMake 3.20+
- （可选）WDK - 构建内核驱动
- （可选）ATL - 构建 iMonitor 支持

### 12.2 构建命令

**基础构建（用户态代�?+ 测试�?*�?

```powershell
cmake -S . -B build-clean -A x64 -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON
cmake --build build-clean --config Release --target edr edr_native_tests
ctest --test-dir build-clean -C Release --output-on-failure
```

**构建内核驱动**�?

```powershell
cmake --build build-clean --config Release --target edrdrv
```

**启用 iMonitor**（需�?ATL 和厂�?SDK）：

```powershell
cmake -S . -B build-imonitor -A x64 -DEDR_IMONITOR=ON
cmake --build build-imonitor --config Release --target edr
```

### 12.3 运行代理

**控制台模�?*�?
```powershell
cd build-clean\Release
.\edr.exe --console
```

**服务模式**�?
```powershell
# 安装服务
.\edr.exe --install-service

# 启动服务
sc start edr

# 卸载服务
.\edr.exe --uninstall-service
```

**自检模式**�?
```powershell
.\edr.exe --selftest
# 检�?alerts.jsonl 确认 EDR-001 �?EDR-004 告警
```

### 12.4 运行 Web 控制�?

```powershell
$env:EDR_INGEST_API_KEY = '<sensor-secret>'
$env:EDR_READ_API_KEY = '<operator-secret>'
$env:EDR_ADMIN_API_KEY = '<admin-secret>'
npm --prefix console start
```

控制台默认绑�?`127.0.0.1`，访�?`http://127.0.0.1:3000`�?

### 12.5 启用真实响应操作

```powershell
# 1. 生成响应命令密钥
$key = New-Object byte[] 32
[Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($key)
[Convert]::ToBase64String($key) | Out-File response_key.txt -Encoding ASCII

# 2. 更新配置 - config/edr.config.json
#    response_channel.enable = true
#    response_channel.enable_process_termination = true
#    response_channel.enable_quarantine = true
#    response_channel.command_key_file = "response_key.txt"

# 3. 启动代理
.\edr.exe

# 4. 启动控制台（启用真实终止�?
$env:EDR_RESPONSE_CHANNEL_ENABLE = 'true'
$env:EDR_ENABLE_PROCESS_TERMINATION = 'true'
$env:EDR_RESPONSE_COMMAND_KEY_FILE = 'response_key.txt'
npm --prefix console start
```

---

## 13. 依赖关系

### 13.1 用户态代理依�?

**系统�?*（Windows SDK）：

| �?| 用�?|
|----|------|
| `iphlpapi.lib` | 网络接口信息 |
| `winhttp.lib` | HTTP 上报 |
| `advapi32.lib` | 注册表、服务、事件日�?|
| `ws2_32.lib` | Windows 套接�?|
| `tdh.lib` | ETW 事件解析 (TdhFormatProperty) |
| `wevtapi.lib` | Windows 事件日志订阅 |
| `bcrypt.lib` | SHA-256 哈希 (BCryptHash) |
| `wintrust.lib` | Authenticode 签名验证 |
| `crypt32.lib` | 证书操作 |
| `amsi.lib` | AMSI 扫描接口 |
| `dnsapi.lib` | DNS 相关 |

**第三方组�?*�?

| 组件 | 路径 | 用�?|
|------|------|------|
| iMonitorSDK | `iMonitorSDK/inc/` | 内核级进�?线程/内存监控（可选） |
| nlohmann/json | `iMonitorSDK/sample/nlohmann/json.hpp` | JSON 解析（iMonitor 示例用） |

### 13.2 内核驱动依赖

| �?| 用�?|
|----|------|
| `ntoskrnl.lib` | 内核核心 API |
| `hal.lib` | 硬件抽象�?|
| `wdmsec.lib` | 安全描述�?|
| `BufferOverflowK.lib` | 缓冲区溢出检�?|

### 13.3 Web 控制台依�?

| �?| 版本 | 用�?|
|----|------|------|
| `express` | ^4.21.0 | HTTP 服务器框�?|
| `ws` | ^8.21.1 | WebSocket 实时推�?|

### 13.4 模块内部依赖�?

```
main.cpp
  ├── config.h/cpp
  ├── event_bus.h/cpp
  �?    └── edr_event.h (common)
  ├── rule_engine.h/cpp
  �?    └── event_bus.h
  ├── alerter.h/cpp
  �?    └── rule_engine.h
  ├── reporter.h/cpp
  ├── silverfox_detector.h/cpp
  �?    └── event_bus.h
  ├── behavior_enricher.h/cpp
  �?    └── event_bus.h
  ├── amsi_enricher.h/cpp
  �?    └── amsi_platform.h
  ├── response_server.h/cpp
  �?    ├── response_actions.h/cpp
  �?    └── quarantine_actions.h/cpp
  ├── auto_responder.h/cpp
  �?    ├── alerter.h
  �?    ├── response_actions.h
  �?    └── rule_engine.h
  ├── collector.h
  �?    └── event_bus.h
  �?
  ├── collector_driver.cpp ──�?edr_ioctl.h (common)
  ├── collector_proc_etw.cpp
  ├── collector_sysmon.cpp ──�?sysmon_parser.h
  ├── collector_imonitor.cpp
  ├── collector_security_log.cpp ──�?security_log_parser.h
  ├── collector_wmi.cpp ──�?wmi_parser.h
  ├── collector_taskscheduler.cpp ──�?taskscheduler_parser.h
  ├── collector_powershell.cpp ──�?powershell_parser.h
  ├── collector_privilege.cpp ──�?privilege_log_parser.h
  ├── file_reputation.h/cpp
  └── process_query.h/cpp
```

---

## 14. 扩展开发指�?

### 14.1 添加新的采集�?

1. **创建实现文件**：`user/collector_xxx.cpp`
2. **实现 ICollector 接口**�?
   ```cpp
   #include "collector.h"
   #include "event_bus.h"
   
   namespace edr {
   class XxxCollector : public ICollector {
   public:
       bool Start(EventBus* bus) override {
           m_bus = bus;
           // 初始化资源，启动工作线程
           return true;  // false 表示不可�?
       }
       void Stop() override {
           // 停止线程，释放资�?
       }
   private:
       EventBus* m_bus = nullptr;
   };
   
   ICollector* CreateXxxCollector() {
       return new XxxCollector();
   }
   }
   ```
3. **�?`main.cpp` 声明工厂函数**：`ICollector* CreateXxxCollector();`
4. **�?`CMakeLists.txt` �?`EDR_USER_SOURCES` 列表添加文件**
5. **�?`config.h` 添加配置开�?*
6. **�?`config.cpp` 解析配置**
7. **�?`main.cpp` �?`Agent::Run()` 启动采集�?*

### 14.2 添加新的检测规�?

编辑 `rules/rules.json`，添加规则对象：

```json
{
  "id": "EDR-XXX",
  "severity": "high",
  "action": "alert",
  "description": "规则描述",
  "mitre_attack": ["T1234"],
  "mitre_tactic": ["Technique"],
  "match": {
    "type": { "eq": "PROCESS_START" },
    "image": { "regex": "(?i)evil\\.exe$" },
    "command_line": { "contains": "--malicious" }
  }
}
```

### 14.3 添加新的事件字段

1. �?`user/event_bus.h` �?`field` 命名空间添加常量
2. 在采集器中填�?`event.fields[field::kXxx] = value`
3. 在规则中通过字段名引�?

### 14.4 代码约定

- **C++ 标准**：C++17
- **字符编码**：内部使�?UTF-8（`std::string`），Win32 API 使用宽字符（`std::wstring`�?
- **命名空间**：所有用户态代码在 `edr` 命名空间
- **错误处理**：不使用异常（除了规则加载），使用返回码 + stderr 日志
- **线程安全**：`EventBus`、`Alerter`、`Reporter`、`ResponseServer` 内部同步；`BehaviorEnricher`、`SilverFoxDetector` 仅在消费者线程调�?
- **内存安全**：使�?`std::unique_ptr`、`std::vector`、边界检查、最大限�?

### 14.5 测试

运行原生测试套件�?

```powershell
cmake --build build --config Release --target edr_native_tests
ctest --test-dir build -C Release --output-on-failure
```

测试文件位于 `tests/` 目录�?
- `native_tests.cpp` - 主测试入�?
- `silverfox_tests.cpp` - SilverFox 检测器测试
- `behavior_enricher_tests.cpp` - 行为增强测试
- `imonitor_mapping_tests.cpp` - iMonitor 事件映射测试
- `response_test_child.cpp` - 响应操作测试子进�?

---

## 附录 A：事件类型完整参�?

参见 [common/edr_event.h](file:///c:/Users/111/edr/common/edr_event.h#L30-L76) 定义的所�?EDR_EVT_* 常量�?

## 附录 B：规�?ID 索引

| ID | 严重�?| 技�?|
|----|--------|------|
| EDR-001 | high | T1059.001 PowerShell 执行 |
| EDR-002 | high | 编码 PowerShell 命令 |
| EDR-003 | medium | 脚本宿主执行 |
| EDR-004 | medium | T1547.001 注册�?Run �?|
| EDR-005 ~ EDR-031 | 各种 | 基础检测规�?|
| EDR-032 ~ EDR-038 | medium/high | T1053 计划任务持久�?|
| EDR-049 ~ EDR-051 | medium/high | PowerShell 恶意脚本 |
| EDR-052 ~ EDR-059 | high/critical | 进程注入检�?|
| EDR-060 ~ EDR-063 | high/critical | 凭据转储检�?|
| EDR-064 ~ EDR-068 | high/critical | 注入深度检�?|
| EDR-069 ~ EDR-070 | medium | 启动目录删除 |
| EDR-071 ~ EDR-081 | medium/critical | BITS、防御规避、行为链评分 |

## 附录 C：MITRE ATT&CK 映射

项目规则覆盖以下 ATT&CK 战术�?

- **执行 (Execution)**：T1059.001 (PowerShell), T1059.003 (Windows Script Host)
- **持久�?(Persistence)**：T1053 (计划任务), T1547.001 (注册�?Run), T1547.009 (启动目录), T1546.012 (IFEO)
- **权限提升 (Privilege Escalation)**：T1053 (计划任务)
- **防御规避 (Defense Evasion)**：T1562.001 (禁用安全工具), T1036 (伪装)
- **凭据访问 (Credential Access)**：T1003.001 (LSASS 内存), T1003.002 (SAM 文件)
- **发现 (Discovery)**：T1087 (账户发现)
- **横向移动 (Lateral Movement)**：T1021 (远程服务)
- **收集 (Collection)**：T1005 (数据本地收集)
- **命令与控�?(Command and Control)**：T1071 (应用层协�?, T1090 (代理)
- **渗出 (Exfiltration)**：T1041 (C2 通道渗出)
- **影响 (Impact)**：T1490 (抑制系统恢复)

---

*文档生成时间�?026-08-05*
*基于项目 commit：当前工作目录版�?

---

## 附录 A. 检测器增量（2026-08-21 更新）

以下检测器在主文档生成后加入，均默认关闭、遵循统一管道（security_log_parser 新增 EventID → 类型化事件 → 检测器打 *_score → 规则用 house regex 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict 字段）：

| 检测器 | 数据源 | 评分要点 | 规则 |
|---|---|---|---|
| RegistryPersistenceDetector | REG_WRITE（ETW 注册表监控） | 单机制 40 分静默；≥2 个不同机制 55+，每多一个 +15；重复写入加成。覆盖 Run/RunOnce、IFEO Debugger、Winlogon、AppInit_DLLs、LSA 包、COM 劫持、服务注册、WMI 订阅等 | EDR-331 |
| AntiForensicsDetector | AUDIT_LOG（1102/1100/4719/1104） | 日志清除 55；服务停止 20；审计策略变更(4719) 30；日志已满(1104) 15；同窗口重复清除 +25 | EDR-332 |
| TimeChangeDetector | SYSTEM_TIME_CHANGE（4616） | 回滚 65 SUSPICIOUS；大步前进(默认≥86400s) 45；普通偏移 30；窗口内二次回滚 +15 → 80 MALICIOUS；≤容差(默认 5s) 的 NTP 校正忽略 | EDR-333 |
| PrivilegedGroupDetector | ACCOUNT_CHANGE（4728/4732/4756 GROUP_MEMBER_ADD） | 敏感组（Administrators/Domain·Enterprise·Schema Admins/Backup·Account·Server Operators/RDP Users）单次 60 SUSPICIOUS；二次敏感 +20 → 80 MALICIOUS；非敏感 churn ≥3 次 30 分落标 | EDR-334 |
| FirewallRuleDetector | FIREWALL_RULE（enable_firewall_monitor 采集器） | allow 入站 25 / 出站 15；RDP(3389/TermService) +25；any 协议或全空规则 +20（仅 allow）；敏感程序（脚本宿主/隧道工具/SSH） +20；移除 block 规则 25，移除其他 10；print/ipc 不涉及 | EDR-335 |
| ShareChangeDetector | SHARE_CHANGE（enable_share_monitor 采集器） | 新增共享 20；隐藏共享(含$) +25；敏感路径（盘根/Users/Windows/ProgramData/Temp/Public/Inetpub/Sysvol） +30；修改敏感路径 +30；移除共享 10~15；print/ipc 忽略 | EDR-336 |
| LocalAccountDetector | LOCAL_ACCOUNT（enable_local_account_monitor 采集器） | 新增本地用户 25；可疑用户名（admin/svc*/adm*/backup* 等） +30；全名含 admin +10；启用被禁用账户 +25；特权组(Administrators/Backup Operators/RDP Users 等)成员添加 35，可疑成员 +15 | EDR-337 |
| ShadowCopyDetector | PROCESS_START（命令行） | vssadmin delete shadows /all 90 MALICIOUS；按卷删除 75；wmic shadowcopy delete 75；PowerShell Win32_ShadowCopy 移除 70；wbadmin delete catalog 70；bcdedit recoveryenabled off 60；卷影删除+关闭恢复组合 95 | EDR-348 |
| NtdsDitDetector | PROCESS_START（命令行）+ FILE_READ（文件访问） | 命令面：卷影透视 90；ntdsutil IFM 85；esentutl / PowerShell 拷贝 80；拷贝工具 70；命令行引用 60。文件面：非系统进程读 `ntds.dit` 80（system32 / Windows 目录二进制豁免） | EDR-379 |
| AsRepRoastDetector | TGT_REQUEST（4768 安全日志） | PreAuthType=0 单次 65 SUSPICIOUS；同源同账户重复 80~90 MALICIOUS；窗口内 3+ 不同无预认证账户 85 MALICIOUS（横扫） | EDR-406 |
| PersistenceBurstDetector | REG_WRITE + SERVICE_CHANGE + TASK_SCHEDULER + WMI_EVENT（主机级窗口） | 服务创建/修改 35；Run/RunOnce 或 IFEO 启动键写 30；WMI 事件消费者订阅 25；计划任务注册/删除 20；3+ 不同机制 +20（上限 100）；与按 (pid,image) 聚合的 PersistenceChainDetector 互补 | EDR-407 |

新增解析 EventID：4616（系统时间变更，EventData PreviousTime/NewTime 支持十进制与 0x 十六进制 FILETIME）、4728/4732/4756（组成员添加，TargetUserName=组名、MemberName/MemberSid=成员）、4719（审计策略变更）、1104（安全日志已满）。

新增配置段（config/edr.config.json）：registry_persistence、anti_forensics、time_change（含 tolerance_seconds/big_jump_seconds）、privileged_group、firewall_rule、share_change、local_account——依赖安全日志的检测器需 enable_security_log=true；firewall_rule/share_change/local_account 分别依赖 enable_firewall_monitor/enable_share_monitor/enable_local_account_monitor 采集器。

修复的产品缺陷：tunnel_tool_detector.cpp 的 ssh/plink 端口转发分支曾因在小写化命令行上搜索大写 "-R"/"-L"/"-D" 而成为死代码（2026-08-21 修复为小写匹配，探针验证 70 分/SUSPICIOUS）。
---

## 附录 B. 检测器增量（2026-08-29/30：CMSTP / 文件关联 / 隐藏窗口 / 浏览器扩展 / PowerShell Profile 批次）

> 注：2026-08-29 09:03 发生共享接线文件回滚事故（并发会话将 `main.cpp` / `config.h/cpp` / `CMakeLists.txt` / `event_bus.h` / `edr.config.json` / `rules.json` / `native_tests.cpp` 整体打回 08-23 基线，约 59 个后期检测器源码成为无接线孤儿）。本批三检测器在回滚后基线上重铺接线，并把构建所需的 6 个基础字段键（`kFileCreationTime` / `kFilePreviousCreationTime` / `kUserSid` / `kSessionId` / `kExitStatus` / `kPreAuthType`）恢复到 `event_bus.h`，孤儿批次源码因此可编译但规则（EDR-347~404 中他人部分）已失，需各所有者按其检测器源码重建。

以下四个检测器为 2026-08-29 新增，均默认关闭、遵循统一管道（检测器打 *_score → 规则用 house regex `^(?:5[5-9]|[6-9][0-9]|100)$` 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict 字段）：

| 检测器 | 数据源 | 评分要点 | 规则 |
|---|---|---|---|
| CmstpBypassDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | cmstp 加载远程 INF（http/https/UNC）90；INF 在用户可写路径（Temp/AppData/Public/ProgramData）90；本地 INF 85；裸 `cmstp /ni` 或 `/s` 75；`control.exe` 加载可写路径 `.cpl` 75。枚举型提及（reg query /f cmstp）静默 | EDR-350 |
| FileAssocDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT + REG_WRITE 双形状（sysmon/reg_watch 快照含数据；driver/imonitor 裸键+值名） | 关联指向解释器（powershell/cmd/wscript/rundll32/mshta/regsvr32）90；用户可写路径 90；其它载荷扩展 85；槽位注册未见数据（driver 形状仅值名）75。系统自带 system32 notepad 关联、只读 `ftype`/`assoc` 查询（行内无 `=`）与无关 Run 键写入静默。覆盖 HKCU/HKLM `Software\Classes` 与 HKCR 合并视图 | EDR-351 |
| HiddenWindowDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 隐藏 + 编码/下载载荷（-enc/IEX/DownloadString/WebClient/http）90；隐藏窗口风格（`-WindowStyle Hidden` / `-w hidden` / CREATE_NO_WINDOW / STARTF_USESHOWWINDOW）85；`start /min` 带载荷 80、裸 `start /min` 75。**可见样式（Minimized/Normal/Maximized）为合法 UI 用法保持静默**；get-help 查询静默 | EDR-352 |
| BrowserExtensionDetector | PROCESS_START + POWERSHELL_SCRIPT + REG_WRITE；注册表 watcher 与内核回调覆盖 Chrome/Edge policy、外部扩展及 WOW6432Node 路径 | 真实浏览器 `--load-extension` 基础 60，可写/相对/UNC 路径 +20，同路径 `--disable-extensions-except` +10；ForceList 基础 65；明确 `force_installed` 的 ExtensionSettings 基础 70；外部 path/update_url 基础 70；HKCU/HKU、脚本直写、非官方更新主机加分并封顶 100。删除/重命名、只读查询、非 force 策略与正文伪造浏览器名静默；`browser:id@host` 精确白名单只抑制 ID+主机同时匹配项 | EDR-353 |
| PsProfileDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本体（kScriptBlockText）+ FILE_CREATE / FILE_RENAME 路径面 | profile 写动词（Set-Content/Add-Content/Out-File/-OutFile/New-Item/重定向）+ 载荷标记（下载 cradle/-enc/iex）95；AllUsers（$PSHOME / Program Files）写入或 profile 文件落位 90；CurrentUser 写入或 profile 目录内 profile.ps1 文件 85；profile 命名文件在 profile 目录外暂存 75；仅引用+载荷标记（无写动词）60。只读引用（Get-Content/Test-Path/点源/notepad/ise）与 `about_Profiles` 帮助主题静默；`$profileFoo` 变量名边界不误报 | EDR-360 |

新增配置段（config/edr.config.json）：`cmstp_bypass`、`file_assoc`、`hidden_window`、`browser_extension`、`ps_profile`（均含 enable/min_score/dedup_window_seconds/state_capacity，默认关闭；`browser_extension` 另含严格格式的 `allowlist`）。

单测：`tests/cmstp_bypass_detector_tests.cpp`（13 例）、`tests/file_assoc_detector_tests.cpp`（15 例）、`tests/hidden_window_detector_tests.cpp`（14 例）、`tests/ps_profile_detector_tests.cpp`（14 组：禁用开关、cradle 写入 95、CurrentUser 写入 85、重定向、AllUsers、命令面、只读引用静默、文件面三档、非 profile 文件静默、`$profileFoo` 变量边界、dedup、min_score 门禁、容量重置），均含 PS 脚本体只入 kScriptBlockText 的 house 契约用例、无体 PS 事件静默用例，经 `native_tests.cpp` 同时挂入 `--detection-rules` 分组与全量 main()。

浏览器扩展专项：`tests/browser_extension_detector_tests.cpp` 覆盖 14 组禁用/阳性/负例、switch 边界、删除操作、精确白名单、阈值、去重与容量用例；`edr_native_tests --browser-extension` 还串行验证严格配置解析和 EDR-353 生产规则边界。

PowerShell Profile 接线（2026-08-30）：`ps_profile_detector.cpp/.h` 源码与测试在早前回滚事故中成为孤儿（接线全失），本次按 9 处清单重铺：event_bus.h 字段常量（kPsProfileScore/Verdict/Signals/Text）、config.h 四字段、config.cpp 解析段、main.cpp 六处（include / dispatch 指针 / Inspects 链 / Enrich 调用 / 构造块 / unique_ptr 成员）、CMakeLists 三个目标源列表、native_tests.cpp 挂接、rules.json 新增 EDR-360（T1546.013，55+ house band）、edr.config.json `ps_profile` 段（默认关闭）。接线中误删的 `enrichWithSvcPathAbuse` 声明已补回。检测器修复：`HasWriteVerb` 补 `-outfile`（`Invoke-WebRequest -OutFile $PROFILE` 属写动词，测试 TestRedirectIntoProfile 的 95 分契约）。

SilverFox 规则补录（2026-08-30）：rules.json 此前缺 SF-011 / SF-012（BYOVD 驱动工件与安全软件篡改访问，检测器信号 BYOVD_DRIVER_ARTIFACT / SECURITY_SOFTWARE_TAMPER_ACCESS 于 2026-08-26 加入），`TestSilverFoxByovdSignals` 因无对应规则而失败。补 SF-011（critical，action=terminate，T1553.002）与 SF-012（high，alert，T1562.001），与 rules/SILVERFOX.md「响应动作」节一致。规则总数 353（EDR-001~EDR-360 + SF-001~SF-012）。

五个持久化/代理执行检测器接线（2026-08-30，本会话）：`office_persist_detector`（T1137）、`shortcut_persist_detector`（T1547.009）、`indirect_exec_detector`（T1202）、`screensaver_persist_detector`（T1546.002）、`svc_path_abuse_detector`（T1574.009/.010）。源码与单测此前已成孤儿（磁盘有、接线无），本轮按 9 处清单统一重铺：event_bus.h 字段常量（各含 kScore/kVerdict/kSignals/kText）、config.h 四字段、config.cpp 五段严格解析、main.cpp 六处（include/dispatch 指针/Inspects 链/Enrich 调用/构造块/unique_ptr 成员）、CMakeLists 两个目标（edr 的 EDR_USER_SOURCES 与 edr_native_tests 的 tests+user 列表）、native_tests.cpp 五套件挂接（--detection-rules 与全量 main 双路）、rules.json 新增 EDR-355~EDR-359（55+ house band）、edr.config.json 五段（默认关闭）。生产规则边界由 `TestNewPersistExecProductionRules` 锁定（90/75/65 等档位命中 + 54 边界静默）。

教训（本轮实锤，印证 CLAUDE.md 头文件坑位）：改 `event_bus.h` / `config.h` 后 NMake 增量重编出的 `edr_native_tests.exe` 在多个测试分组入口即抛 `std::length_error("vector too long")`（旧二进制同分组正常、`--gap-only` 偶发正常，`--help` 正常），为 `Config`/`Event` 新旧 ABI 混链的又一变体；`cmake --build build-sisyphus --target clean` 全量重编后全部消失。诊断期间用独立 `cl` 单文件探针（RuleEngine+EventBus 最小程序）验证规则文件与事件路径本身无害，可把故障面收敛到链接 ABI。

三个服务/DLL劫持检测器接线（2026-08-30，本会话）：`service_dll_hijack_detector`（T1574.011）、`dll_search_order_detector`（T1574.002 写入面）、`svc_recovery_detector`（T1037.004）。`service_dll_hijack_detector.h` 原为语法损坏的孤儿头（`#include <cstddef><cstdint>...`），已修正并补全实现；`dll_search_order` 与 `svc_recovery` 为全新检测器。均按 9 处清单接线：event_bus.h 字段常量（kServiceDllHijack*/kDllSearchOrder*/kSvcRecovery*）、config.h 四字段、config.cpp 三段严格解析、main.cpp 六处（include/dispatch/Inspects/Enrich/构造/unique_ptr）、CMakeLists 双目标、`native_tests.cpp` 三套件双路挂接、rules.json 新增 EDR-400~402（55+ house band）、edr.config.json 三段（默认关闭）。评分：ServiceDll 可写目录 90、system32 外 85、空槽位 75；KnownDLLs 劫持 90、DLL 写入应用镜像目录 85、可写目录 80；服务恢复指向解释器/可写路径 90、非 system32 85、空槽位 75；system32、TrustedInstaller/msiexec 与只读查询保持静默。
