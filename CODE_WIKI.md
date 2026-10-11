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
6. **分发延迟观测**：`OnEvent` 入口构造 `DispatchTimingScope`（RAII + QPC 计时），把整次 sink 调用耗时（含栈展开）记入 `DispatchTiming` 记账层，再经健康心跳 `dispatch` 组件暴露（双层设计、64 键预算与硬编码构造见附录 S.1）。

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

规则热重载同时记录文件 mtime、大小和 SHA-256 内容指纹。即使替换前后
mtime/大小相同，只要指纹变化也会重新解析；解析失败继续使用旧规则，并把
失败指纹记为已处理值，直到内容再次变化才重试。`ParseRulesFile` 在切换前
拒绝重复规则 ID，保证同一事件不会因重复定义产生双重告警。

触发侧：`rule_reload.enable`（默认 false）开启后，Agent 主循环（200ms 轮询）
按 `rule_reload.poll_seconds`（1..86400，默认 30）周期调用
`RuleEngine::MaybeReload()`；调用发生在消费者线程之外，线程安全由引擎内
`shared_mutex` 保证，热重载与失败回退日志走 stderr（`[edr-rules]` 前缀）。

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

启动时按 JSONL 顺序校验已有链：序号连续、`chain_prev`、载荷稳定 JSON 的
SHA-256 与 `chain_hash` 必须一致，解析错误和没有换行的断尾会拒绝打开。连续
的无链 legacy 前缀可以读取，首条链记录从序号 1/全零前链开始；链开始后不允许
再混入旧记录。`IncidentStore` 使用相同规则，响应账本通过固定大小缓冲区执行全历史校验，8 MiB 限制作用于单条记录，
不再限制总账本长度；保留最近 50000 个 request ID 作为滚动幂等窗口。

### 5.3 Reporter ([reporter.h](file:///c:/Users/111/edr/user/reporter.h))

可选的 HTTP 上报模块（默认关闭）�?

- 使用 WinHTTP 发�?POST 请求
- 5 秒超时，指数退避（1s �?60s�?
- 本地缓存最�?1000 条，溢出丢弃
- 通过 `x-api-key` 请求头认�?
- `DroppedCount()` 与 `QueuedCount()` 提供线程安全只读指标；`HealthHeartbeat`
  输出 `reporter_queued` / `reporter_dropped`，只用于观测，不参与检测或响应。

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

项目包含 483 条检测规则，覆盖 MITRE ATT&CK 多个战术：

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
| **混淆检测** | EDR-411 / EDR-412 / EDR-513 | PROCESS_START / POWERSHELL_SCRIPT 的结构性证据分开告警；Base64/高熵/符号统计证据由 EDR-513 低级别记录，T1027 / T1027.001 |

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

手动 `delete_file` 的 `ValidDeletePath` 在审计 attempt 前逐级检查路径：只接受盘符绝对路径，拒绝设备路径、点分量、尾随空格/点、ADS 冒号、祖先或叶子的重解析点及目录目标；`GetLongPathNameW` 展开 8.3 别名后再做受保护目录判断。仅当叶子因 `ERROR_FILE_NOT_FOUND` 缺失时允许继续，以保留 `already_gone` 幂等响应。检查与最终 `DeleteFileW` 之间仍有路径竞态，真实处置环境应收紧目标目录的并发改名权限。

受保护根现在经 `GetWindowsDirectoryW`、`SHGetKnownFolderPath` 取得实际 Windows、Program Files、Program Files (x86)、ProgramData 和 Public 目录，并保护 Windows 所在卷回收站；任一关键系统根查询失败或根路径无效时拒绝删除。`IsProtectedResponsePathForRoots` 对盘符绝对路径及键段边界判定，受控 D 盘根路径测试覆盖非默认安装位置；本机未真实迁移 Windows 安装盘。`--response-path` 运行原生定向测试。

`ResponseActionExecutor::VerifyNotSelf` 在服务器未预置 `selfIdentity_` 的嵌入调用场景，会经平台接口读取当前进程映像及文件身份，再与目标比较，失败即拒绝。删除请求在审计 attempt 前取得目标 `ResponseFileIdentity`，写入 attempt 后再核对一次：文件消失返回 `already_gone`；目标被替换或原本缺失的目标被新建返回 `identity_changed` 并写 outcome。二次身份核对后到 `DeleteFileW` / `MoveFileExW` 之间仍有竞态窗口。

树终止执行顺序：根目标的 `pid + createTime100ns` 身份与策略检查 → 持久化 attempt → 再次核验根身份 → 预隔离/快照钩子 → 操作前再次核验根身份 → 进程操作 → outcome。身份变化、钩子失败或审计 attempt 失败均跳过终止；隔离/快照失败写对应失败 outcome。`ResponseAuditLedger` 的新 outcome 带 `requestId`，写入和重放均要求与 attempt 的 `requestId`、`action` 配对；旧 outcome 缺少 `requestId` 仍兼容重放。控制台响应状态过滤识别 `tree_truncated`、`suspend_failed`、`isolation_failed`、`snapshot_failed`。

自动响应的 `captureSnapshot` 现在由 `AutoResponder` 作为请求回调交给 `ResponseActionExecutor`，在单进程与进程树终止中都必须先通过目标校验和持久化 attempt；返回 false、空证据路径或抛异常时写 `snapshot_failed` outcome 并停止终止。`auto_response` 的 `delete_file` 分支必须从告警获得 SHA-256；缺失时只发 `hash_unavailable` follow-up，不调用删除执行器。该分支仍需现有自动响应及真实删除开关，手动删除的请求协议不变。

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
        [--install-service] [--uninstall-service] [--triage [--out <dir>]]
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
| `--triage [--out <dir>]` | 导出只读 triage 诊断包后退出；`--out` 提供输出目录（缺失时直接报错）。包布局、原子性与快照语义见附录 S.2 |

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
- `audit_chain_recovery_tests.cpp` - 原生 JSONL 启动验链与 fail-closed 回归
- `rule_engine_reload_tests.cpp` - 规则内容指纹热重载与失败回退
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

- **执行 (Execution)**：T1059.001 (PowerShell), T1059.003 (Windows Script Host), T1203 (MSDT 客户端执行漏洞利用，msdt_abuse / EDR-414), T1202 (WSL 间接命令执行，wsl_abuse / EDR-413), T1218.009 (.NET 注册工具代理执行，dotnet_proxy_exec)
- **持久化 (Persistence)**：T1053 (计划任务), T1547.001 (注册表 Run), T1547.009 (启动目录), T1546.012 (IFEO), T1547.003 / T1547.012 (时间提供程序 / 打印处理器注册：boot_provider_persist / EDR-455), T1547.010 (Port Monitors：REG_WRITE 快照形状 EDR-148 / driver·imonitor 形状 EDR-512), T1098.002 (Additional Email Delegate Permissions 邮箱委派权限：mailbox_delegate / EDR-491/492，规则侧同时标注 Privilege Escalation), T1547.002 (Authentication Package：lsa_package / EDR-375)
- **权限提升 (Privilege Escalation)**：T1053 (计划任务)
- **防御规避 (Defense Evasion)**：T1562.001 (禁用安全工具), T1562.005 (禁用或修改工具映射修正：av_tamper / EDR-476), T1036 (伪装), T1134.004 (PPID 欺骗：ppid_spoof / EDR-436), T1202 (WSL 间接命令执行，wsl_abuse / EDR-413), T1553.005 (MoTW 绕过：Zone stripping 由 motw_bypass / EDR-376 覆盖，镜像挂载由 iso_mount / EDR-415 覆盖)
- **凭据访问 (Credential Access)**：T1003.001 (LSASS 内存), T1003.002 (SAM 文件), T1552.004 (私钥窃取：private_key / EDR-438), T1539 (窃取 Web 会话 Cookie：browser_theft / EDR-475；2026-10-03 修正，原误挂 T1552.003 = Bash History), T1557.001 (LLMNR/NBT-NS 投毒：llmnr_poison / EDR-486/487), T1557.002 (ARP 缓存投毒：arp_poison / EDR-493/494), T1556.008 (网络提供程序 DLL：netprovider_persist / EDR-488), T1555.005 (密码管理器库：password_vault / EDR-489/490), T1552.005 (云实例元数据 API：cloud_metadata / EDR-496/497)
- **发现 (Discovery)**：T1087 (账户发现), T1018/T1049 (网络发现爆发：net_discovery / EDR-437), T1135 (网络共享发现爆发：net_share_discovery / EDR-479), T1518/T1518.001 (软件与安全软件盘点广度：software_discovery / EDR-477), T1057 (进程发现映射修正：host_profile processes 类别 / EDR-474), T1007/T1012/T1016/T1018/T1069/T1069.002/T1082/T1087/T1087.002 (主机画像广度：host_profile / EDR-445~450), T1057/T1082/T1083 (主机级多技术关联：discovery_recon / EDR-310)
- **横向移动 (Lateral Movement)**：T1021 (远程服务)
- **收集 (Collection)**：T1005 (数据本地收集), T1114.003 (邮箱转发规则：mailbox_rule / EDR-484/485)
- **命令与控�?(Command and Control)**：T1071 (应用层协�?, T1090 (代理)，T1095/T1571 (非应用层协议与非标准端口出口形状：nonstandard_port_egress / EDR-481)
- **渗出 (Exfiltration)**：T1041 (C2 通道渗出)
- **影响 (Impact)**：T1490 (抑制系统恢复), T1531 (账户访问移除：account_op / EDR-495), T1561.001 / T1561.002 (磁盘擦除：disk_wipe / EDR-461/498)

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
| PersistenceBurstDetector | REG_WRITE + SERVICE_CHANGE + TASK_SCHEDULER + WMI_EVENT（主机级窗口） | 服务创建/修改 35；Run/RunOnce 或 IFEO 启动键写 30；WMI 事件消费者订阅 25；计划任务注册/删除 20；4+ 不同机制 +20（上限 100）；与按 (pid,image) 聚合的 PersistenceChainDetector 互补 | EDR-407 |
| PpidSpoofDetector | PROCESS_START（映像/父映像 + ppid 字段） | 关键系统二进制父进程白名单矩阵（svchost←services/wininit、lsass←winlogon、services←wininit、smss←System/空、csrss/wininit←smss、winlogon←services）命中异常父进程 90 MALICIOUS；用户态进程报 PID 0/4 内核父 60 SUSPICIOUS；按 parent\x1Fchild basename 对去重，容量上限清空重置 | EDR-436 |
| NetDiscoveryDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面（主机级窗口） | 单类别网络枚举：netstat -o 进程关联 70；nltest /dclist·/domain_trusts 与 net group /domain 60；net view / 裸 netstat / Get-NetTCPConnection / arp -a 55；窗口内同类 ≥burst_threshold（默认 4）个不同目标升级 80（ping -n 1 仅计入爆发不单独告警）。与 discovery_recon 的多类别关联互补；按 category+detail 去重 | EDR-437 |
| PrivateKeyDetector | FILE_READ / FILE_CREATE（kFilePath）+ PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 命令面：mimikatz crypto:: 90；certutil -exportPFX 90；Export-PfxCertificate 80；复制/读取动词指向私钥 70；裸提及 55。文件面：非白名单进程读私钥（id_rsa/id_dsa/id_ecdsa/id_ed25519/*.ppk/*.pfx/*.p12 及 .ssh/.gnupg/.aws 下 .pem/.key、.aws\credentials）75；写入临时/共享/UNC 85；其它落盘 60。ssh/sshd/ssh-keygen/git/putty/pageant 豁免；按 进程\x1F目标 去重。与 cred_file_hunt（T1552.001 内容搜寻）互补 | EDR-438 |

新增解析 EventID：4616（系统时间变更，EventData PreviousTime/NewTime 支持十进制与 0x 十六进制 FILETIME）、4728/4732/4756（组成员添加，TargetUserName=组名、MemberName/MemberSid=成员）、4719（审计策略变更）、1104（安全日志已满）。

新增配置段（config/edr.config.json）：registry_persistence、anti_forensics、time_change（含 tolerance_seconds/big_jump_seconds）、privileged_group、firewall_rule、share_change、local_account——依赖安全日志的检测器需 enable_security_log=true；firewall_rule/share_change/local_account 分别依赖 enable_firewall_monitor/enable_share_monitor/enable_local_account_monitor 采集器。

修复的产品缺陷：tunnel_tool_detector.cpp 的 ssh/plink 端口转发分支曾因在小写化命令行上搜索大写 "-R"/"-L"/"-D" 而成为死代码（2026-08-21 修复为小写匹配，探针验证 70 分/SUSPICIOUS）。
---

## 附录 B. 检测器增量（2026-08-29/30：CMSTP / 文件关联 / 隐藏窗口 / 浏览器扩展 / PowerShell Profile 批次）

> 注：2026-08-29 09:03 发生共享接线文件回滚事故（并发会话将 `main.cpp` / `config.h/cpp` / `CMakeLists.txt` / `event_bus.h` / `edr.config.json` / `rules.json` / `native_tests.cpp` 整体打回 08-23 基线，约 59 个后期检测器源码成为无接线孤儿）。本批四检测器在回滚后基线上重铺接线，并把构建所需的 6 个基础字段键（`kFileCreationTime` / `kFilePreviousCreationTime` / `kUserSid` / `kSessionId` / `kExitStatus` / `kPreAuthType`）恢复到 `event_bus.h`，孤儿批次源码因此可编译但规则（EDR-347~404 中他人部分）已失，需各所有者按其检测器源码重建。

以下四个检测器为 2026-08-29 新增，均默认关闭、遵循统一管道（检测器打 *_score → 规则用 house regex `^(?:5[5-9]|[6-9][0-9]|100)$` 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict 字段）：

| 检测器 | 数据源 | 评分要点 | 规则 |
|---|---|---|---|
| CmstpBypassDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | cmstp 加载远程 INF（http/https/UNC）90；INF 在用户可写路径（Temp/AppData/Public/ProgramData）90；本地 INF 85；裸 `cmstp /ni` 或 `/s` 75；`control.exe` 加载可写路径 `.cpl` 75。枚举型提及（reg query /f cmstp）静默 | EDR-350 |
| FileAssocDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT + REG_WRITE 双形状（sysmon/reg_watch 快照含数据；driver/imonitor 裸键+值名） | 关联指向解释器（powershell/cmd/wscript/rundll32/mshta/regsvr32）90；用户可写路径 90；其它载荷扩展 85；槽位注册未见数据（driver 形状仅值名）75。系统自带 system32 notepad 关联、只读 `ftype`/`assoc` 查询（行内无 `=`）与无关 Run 键写入静默。覆盖 HKCU/HKLM `Software\Classes` 与 HKCR 合并视图 | EDR-351 |
| HiddenWindowDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 隐藏 + 编码/下载载荷（-enc/IEX/DownloadString/WebClient/http）90；隐藏窗口风格（`-WindowStyle Hidden` / `-w hidden` / CREATE_NO_WINDOW / STARTF_USESHOWWINDOW）85；`start /min` 带载荷 80、裸 `start /min` 75。**可见样式（Minimized/Normal/Maximized）为合法 UI 用法保持静默**；get-help 查询静默 | EDR-352 |
| BrowserExtensionDetector | PROCESS_START + POWERSHELL_SCRIPT + REG_WRITE；注册表 watcher 独立于 iMonitor，覆盖 Chrome/Edge policy、外部扩展及 WOW6432Node 路径，并每 2 秒扫描已加载 `HKEY_USERS\\<SID>`；内核 driver/iMonitor 仅提供 value name，属于低置信证据 | 真实浏览器 `--load-extension` 基础 60，可写/相对/UNC 路径 +20，同路径 `--disable-extensions-except` +10；ForceList 基础 65；明确 `force_installed` 的 ExtensionSettings 基础 70；外部 path/update_url 基础 70；HKCU/HKU、脚本直写、非官方更新主机加分并封顶 100。删除/重命名、只读查询、非 force 策略与正文伪造浏览器名静默；`browser:id@host` 精确白名单只抑制 ID+主机同时匹配项；EDR-353 为 55–74 medium，EDR-354 为 75–100 high | EDR-353 / EDR-354 |
| PsProfileDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本体（kScriptBlockText）+ FILE_CREATE / FILE_RENAME 路径面 | profile 写动词（Set-Content/Add-Content/Out-File/-OutFile/New-Item/重定向）+ 载荷标记（下载 cradle/-enc/iex）95；AllUsers（$PSHOME / Program Files）写入或 profile 文件落位 90；CurrentUser 写入或 profile 目录内 profile.ps1 文件 85；profile 命名文件在 profile 目录外暂存 75；仅引用+载荷标记（无写动词）60。只读引用（Get-Content/Test-Path/点源/notepad/ise）与 `about_Profiles` 帮助主题静默；`$profileFoo` 变量名边界不误报 | EDR-360 |

新增配置段（config/edr.config.json）：`cmstp_bypass`、`file_assoc`、`hidden_window`、`browser_extension`、`ps_profile`（均含 enable/min_score/dedup_window_seconds/state_capacity，默认关闭；`browser_extension` 另含严格格式的 `allowlist`）。

单测：`tests/cmstp_bypass_detector_tests.cpp`（13 例）、`tests/file_assoc_detector_tests.cpp`（15 例）、`tests/hidden_window_detector_tests.cpp`（14 例）、`tests/ps_profile_detector_tests.cpp`（14 组：禁用开关、cradle 写入 95、CurrentUser 写入 85、重定向、AllUsers、命令面、只读引用静默、文件面三档、非 profile 文件静默、`$profileFoo` 变量边界、dedup、min_score 门禁、容量重置），均含 PS 脚本体只入 kScriptBlockText 的 house 契约用例、无体 PS 事件静默用例，经 `native_tests.cpp` 同时挂入 `--detection-rules` 分组与全量 main()。

浏览器扩展专项：`tests/browser_extension_detector_tests.cpp` 覆盖 15 组禁用/阳性/负例、JSON 转义与多项白名单、HKU/路径/rename、switch 边界、删除操作、阈值、去重与容量用例；`edr_native_tests --browser-extension` 还串行验证严格配置解析和 EDR-353/354 生产规则边界。

PowerShell Profile 接线（2026-08-30）：`ps_profile_detector.cpp/.h` 源码与测试在早前回滚事故中成为孤儿（接线全失），本次按 9 处清单重铺：event_bus.h 字段常量（kPsProfileScore/Verdict/Signals/Text）、config.h 四字段、config.cpp 解析段、main.cpp 六处（include / dispatch 指针 / Inspects 链 / Enrich 调用 / 构造块 / unique_ptr 成员）、CMakeLists 三个目标源列表、native_tests.cpp 挂接、rules.json 新增 EDR-360（T1546.013，55+ house band）、edr.config.json `ps_profile` 段（默认关闭）。接线中误删的 `enrichWithSvcPathAbuse` 声明已补回。检测器修复：`HasWriteVerb` 补 `-outfile`（`Invoke-WebRequest -OutFile $PROFILE` 属写动词，测试 TestRedirectIntoProfile 的 95 分契约）。

SilverFox 规则补录（2026-08-30）：rules.json 此前缺 SF-011 / SF-012（BYOVD 驱动工件与安全软件篡改访问，检测器信号 BYOVD_DRIVER_ARTIFACT / SECURITY_SOFTWARE_TAMPER_ACCESS 于 2026-08-26 加入），`TestSilverFoxByovdSignals` 因无对应规则而失败。补 SF-011（critical，action=terminate，T1553.002）与 SF-012（high，alert，T1562.001），与 rules/SILVERFOX.md「响应动作」节一致。规则总数 353（EDR-001~EDR-360 + SF-001~SF-012）。

五个持久化/代理执行检测器接线（2026-08-30，本会话）：`office_persist_detector`（T1137）、`shortcut_persist_detector`（T1547.009）、`indirect_exec_detector`（T1202）、`screensaver_persist_detector`（T1546.002）、`svc_path_abuse_detector`（T1574.009/.010）。源码与单测此前已成孤儿（磁盘有、接线无），本轮按 9 处清单统一重铺：event_bus.h 字段常量（各含 kScore/kVerdict/kSignals/kText）、config.h 四字段、config.cpp 五段严格解析、main.cpp 六处（include/dispatch 指针/Inspects 链/Enrich 调用/构造块/unique_ptr 成员）、CMakeLists 两个目标（edr 的 EDR_USER_SOURCES 与 edr_native_tests 的 tests+user 列表）、native_tests.cpp 五套件挂接（--detection-rules 与全量 main 双路）、rules.json 新增 EDR-355~EDR-359（55+ house band）、edr.config.json 五段（默认关闭）。生产规则边界由 `TestNewPersistExecProductionRules` 锁定（90/75/65 等档位命中 + 54 边界静默）。

教训（本轮实锤，印证 CLAUDE.md 头文件坑位）：改 `event_bus.h` / `config.h` 后 NMake 增量重编出的 `edr_native_tests.exe` 在多个测试分组入口即抛 `std::length_error("vector too long")`（旧二进制同分组正常、`--gap-only` 偶发正常，`--help` 正常），为 `Config`/`Event` 新旧 ABI 混链的又一变体；`cmake --build build-sisyphus --target clean` 全量重编后全部消失。诊断期间用独立 `cl` 单文件探针（RuleEngine+EventBus 最小程序）验证规则文件与事件路径本身无害，可把故障面收敛到链接 ABI。

三个服务/DLL劫持检测器接线（2026-08-30，本会话）：`service_dll_hijack_detector`（T1574.011）、`dll_search_order_detector`（T1574.002 写入面）、`svc_recovery_detector`（T1037.004）。`service_dll_hijack_detector.h` 原为语法损坏的孤儿头（`#include <cstddef><cstdint>...`），已修正并补全实现；`dll_search_order` 与 `svc_recovery` 为全新检测器。均按 9 处清单接线：event_bus.h 字段常量（kServiceDllHijack*/kDllSearchOrder*/kSvcRecovery*）、config.h 四字段、config.cpp 三段严格解析、main.cpp 六处（include/dispatch/Inspects/Enrich/构造/unique_ptr）、CMakeLists 双目标、`native_tests.cpp` 三套件双路挂接、rules.json 新增 EDR-400~402（55+ house band）、edr.config.json 三段（默认关闭）。评分：ServiceDll 可写目录 90、system32 外 85、空槽位 75；KnownDLLs 劫持 90、DLL 写入应用镜像目录 85、可写目录 80；服务恢复指向解释器/可写路径 90、非 system32 85、空槽位 75；system32、TrustedInstaller/msiexec 与只读查询保持静默。

## 附录 D. 检测器增量（2026-09-12：WSL 滥用 / MSDT Follina / ISO 挂载批次）

以下三个检测器为 2026-09-12 新增，均为全新源码（非孤儿重接线），默认关闭、遵循统一管道（检测器打 *_score → 规则用 house regex `^(?:5[5-9]|[6-9][0-9]|100)$` 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict 字段；PROCESS_START 取 kCommandLine、POWERSHELL_SCRIPT 取 kScriptBlockText）：

| 检测器 | 数据源 | 评分要点 | 规则 |
| --- | --- | --- | --- |
| WslAbuseDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | `--exec` 跨边界执行 Windows 解释器 90；`--import/--export/--mount` 镜像暂存 85；`bash -c` 非交互 85；`/mnt/<盘符>` 访问与裸 `--exec` 载荷 80；隐式发行版执行（`-d/--distribution/-u/--user` 带命令）与 `\\\\wsl$` 落盘 75。裸 `wsl` 与 `--list/--status/--help/--shutdown/--terminate/--update` 管理动词静默。与 `indirect_exec`（EDR-357，无 WSL 面）互补 | EDR-413 |
| SoftwareDiscoveryDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 覆盖面式软件普查：两 facet 60、三 facet 75（恶意）；枚举安全产品（SecurityCenter2 / Get-MpComputerStatus / sc query WinDefend / AV 厂商串）把分数托底到 70，特权行为者托底到 90；特权 +10（封顶 100）。单条 `wmic product get` 属例行管理保持静默。与 host_profile（EDR-474，无软件盘点面）互补 | EDR-477 / EDR-478 / EDR-483 |
| NetShareDiscoveryDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 共享发现突发：六个不同命令 85、五个 75、四个 70、三个（默认 min_commands）60；同时出现本地枚举面（net view / wmic share get / Get-SmbShare）与远端 UNC 面（dir \\host\share）加 10，特权加 10，封顶 100。单次共享探测静默。与 net_discovery（T1018/T1049）、share_change（T1021.002/T1070.005）互补 | EDR-479 / EDR-480 |
| NonstandardPortEgressDetector | NET_CONNECT（dst_ip / dst_port / protocol） | 出口连接形状评分：非常规目的端口 25、≥5 个不同目标主机 25、≥4 个不同端口 20、raw 协议或经典 raw 端口（1337/4444/5555/6666/31337）25、窗口内 ≥12 次连接 15。many_hosts + many_ports 托底 55；单靠连接量永远不到下限。24 个常见端口（含 443/8080/8443）单独使用静默。与 tunnel_tool（T1572/T1090）、doh_abuse（T1071.004）互补 | EDR-481 / EDR-482 |
| MsdtAbuseDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | `ms-msdt:` URI 调用（Follina CVE-2022-30190，任意镜像）90；msdt 引用远端载荷（http/UNC/.hta/.diagcab/.ps1）90；脚本解释器引用 85；诊断动词（/id/PCWDiagnostic//af//moreoptions）+ 可写路径 85；其它带参 msdt 调用 75（Office 父进程 +10 封顶 100 → 85）。裸 `msdt.exe` 静默。已知 FP 面：合法排错也走 `msdt /id <pack>`（75 档），只收武器化形状时把 `msdt_abuse.min_score` 提到 85 | EDR-414 |
| IsoMountDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | `Mount-DiskImage` 且镜像在可写路径 90；其它 `Mount-DiskImage` 85；`explorer.exe` 打开 .iso/.img/.vhd/.vhdx（双击挂载）75。只读检查（`dism /get-imageinfo`、`Get-DiskImage` 查询）、`Dismount-DiskImage` 清理与压缩包列目录静默。与 `motw_bypass`（EDR-376，Zone.Identifier 面）互补 | EDR-415 |

新增配置段（config/edr.config.json）：`wsl_abuse`、`msdt_abuse`、`iso_mount`（均含 enable/min_score/dedup_window_seconds/state_capacity，默认关闭）。
新增配置段（config/edr.config.json，2026-10-02 批次）：`software_discovery`（enable/min_score/window_seconds/min_categories/dedup_window_seconds/state_capacity）、`net_share_discovery`（含 min_commands）、`nonstandard_port_egress`（enable/min_score/window_seconds/dedup_window_seconds/state_capacity），三段均默认关闭。

单测：`tests/wsl_abuse_detector_tests.cpp`（13 例：禁用开关、跨边界 90、import 暂存 85、bash -c 85、/mnt 访问 80、隐式执行 75、wsl$ 落盘 75、脚本面 85、空脚本静默、管理动词静默、裸 wsl 静默、良性静默、min_score 门禁）、`tests/msdt_abuse_detector_tests.cpp`（11 例：禁用、ms-msdt URI 90、远端载荷 90、脚本解释器 85、可写诊断包 85、Office 父进程提升 85、普通带参 75、脚本面 90、空脚本静默、裸 msdt 静默、良性静默）、`tests/iso_mount_detector_tests.cpp`（10 例：禁用、可写挂载 90、普通挂载 85、Explorer 挂载 75、脚本面 90、空脚本静默、dism 检查静默、卸载静默、列目录静默、良性静默），均含 PS 脚本体只入 kScriptBlockText 的 house 契约用例，经 `native_tests.cpp` 同时挂入 `--detection-rules` 分组与全量 main()；生产规则边界由 `TestWslMsdtIsoProductionRules` 锁定（90 命中 + 54 边界静默 + 无分清洁静默）。

## 附录 E. 检测器增量（2026-09-13：注册表安全面 / WMI 执行 / 本地收集 / 横向工具投递批次）

以下五个检测器为 2026-09-13 新增，均为全新源码，默认关闭、遵循统一管道（检测器打 *_score → 规则用 house regex `^(?:5[5-9]|[6-9][0-9]|100)$` 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict/score/signals；PROCESS_START 取 kCommandLine、POWERSHELL_SCRIPT 取 kScriptBlockText、REG_WRITE 双形状）：

| 检测器 | 数据源 | 评分要点 | 规则 |
| --- | --- | --- | --- |
| RegModifyDetector | REG_WRITE / REG_DELETE（driver 形状 裸键+值名；sysmon/reg_watch 形状 含值名全路径） | 安全控制面降级：UAC（EnableLUA 75、ConsentPromptBehaviorAdmin/PromptOnSecureDesktop/FilterAdministratorToken 70、LocalAccountTokenFilterPolicy 65）、LSA/认证（RunAsPPL 70、LmCompatibilityLevel/NoLMHash/LimitBlankPasswordUse/RestrictAnonymous/DisableDomainCreds 60）、SMB 签名 55、机器级 PowerShell ExecutionPolicy 65、SmartScreen 55。广度加分 `min(100, 峰值基分 + (不同键数-1)*19)`，同主机短窗口多键篡改升入恶意带。按值名判定时同时匹配 `kRegValue` 与 `kRegKey` 末路径组件。明确不覆盖 Defender（av_tamper）、Run 键（registry_persistence）、COM/Winlogon、服务 DLL、文件关联、屏保，以及既有单键规则 EDR-260/295/296/297/298 | EDR-416 ~ EDR-419 |
| WmiExecDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 + WMI_EVENT | `wmic process call create` 75；`wmic /node:` 远程 55（带 `-u`/`-p` 凭据 74）；`Invoke-CimMethod`/`Invoke-WmiMethod -MethodName Create` 75；`Get-WmiObject`/`Get-CimInstance Win32_Process` + `.Create(` 75；`Win32_ProcessStartup` 隐藏窗口 75；非 system32/临时目录路径的 wmic 55。补足 EDR-144/EDR-268 只看 `wmic.exe` 命令行的盲区；WMI 事件订阅持久化仍归 wmi_persistence/persist_burst，纯查询侦察归 discovery_recon | EDR-420 ~ EDR-423 |
| LocalCollectDetector | PROCESS_START + FILE_CREATE + FILE_READ（per-pid 关联状态） | 资料目录枚举（Desktop/Documents/Downloads/OneDrive/AppData）+ 复制 30+30；`Compress-Archive`/归档工具打包用户目录 +45（与枚举叠加 75）；暂存目录（%TEMP%/ProgramData/Public）落盘 +30，与已读同名再 +25；单进程 ≥8 次文档扩展名 FILE_READ burst 每读 1 分（封顶 100）。**关联状态用硬编码 900s `kEpisodeWindow100ns` 过期，与 `m_dedupWindow100ns` 严格分离**（混用会让 `dedup_window_seconds=0` 每次事件清空状态，本批次实测踩中并修复）。明确不覆盖 archive_staging（解包方向）、cred_file_hunt/reg_cred_hunt、data_exfiltration/web_exfil、browser_theft、usb_exfil、canary | EDR-424 ~ EDR-428 |
| LateralTransferDetector | PROCESS_START + FILE_CREATE（UNC 解析 + per-host 广度状态） | 进程映像即 UNC 可执行/脚本 90；管理共享（c$/admin$）搬运 90；`esentutl /y` 打 UNC 90；PowerShell `-FromSession` 90；普通共享搬运可执行 85 / 普通文件 75；管理共享可执行引用 74；普通共享可执行引用 55 / 普通文件 54（54 静默）。`robocopy` 目录级工具投递按可执行搬运计分；`ipc$` 与 `bitsadmin` UNC 参数显式静默，分别归 lateral_movement/bits_abuse。`FindUncLocation` 跳过 `\\?\`/`\\.\` 与裸 `\\host`（后者是认证路径，归 lateral_movement），并在空白/引号处截断 share，避免吞入后续本地参数。同 episode 窗口内 ≥2 个不同远端主机 +10 封顶 100。明确不覆盖 bits_abuse(T1105)、lateral_movement(T1021)/winrm_abuse、tunnel_tool、named_pipe_abuse、discovery_recon | EDR-429 ~ EDR-433 |
| DotnetProxyExecDetector | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 仅识别 `regasm.exe`/`regsvcs.exe`；HTTP/UNC 或用户可写程序集 90；`/U` 注销与脚本解释器组合 85；普通程序集参数 75。编译器类工具归 `dev_util_proxy`，其它代理执行归 `signed_binary_abuse`；裸注册工具、帮助查询和无关映像静默 | EDR-434 / EDR-435 |

新增配置段（config/edr.config.json）：`reg_modify`、`wmi_exec`、`local_collect`、`lateral_transfer`、`dotnet_proxy_exec`（均含 enable/min_score/dedup_window_seconds/state_capacity，默认关闭；额外阈值一律硬编码为检测器常量，不占配置键——`config.cpp` 严格拒绝未知键）。

新增事件字段（user/event_bus.h）：`reg_modify_score|verdict|signals|techniques`、`wmi_exec_*`、`local_collect_*`、`lateral_transfer_*`、`dotnet_proxy_exec_score|verdict|signals|text`（各 4 个，共 20 个）。

单测：`tests/reg_modify_detector_tests.cpp`（9 例）、`tests/wmi_exec_detector_tests.cpp`（18 例）、`tests/local_collect_detector_tests.cpp`（14 例）、`tests/lateral_transfer_detector_tests.cpp`（18 例）、`tests/dotnet_proxy_exec_detector_tests.cpp`（18 组，含远程/UNC/可写程序集、注销/解释器组合、普通参数、脚本面、帮助与空参数静默、阈值、去重、容量和类型白名单），全部覆盖分类器、**54/55 与 74/75 两侧边界**、去重窗口、状态容量上界、`Inspects()` 白名单与显式静默用例；套件入口均为全局作用域 `Run<X>DetectorTests()`，经 `native_tests.cpp` 挂入 `--detection-rules` 分组与全量 main()。覆盖率盲区闭环：`console/technique_config_map.js` 中 T1112 / T1047 / T1005 / T1570 由 `null` 改为指向新检测器。

## 附录 F. 检测器增量（2026-09-22：威胁情报 IoC / 横向链路关联 / 事件关联与攻击链 / 主机画像批次）

以下四个模块为 2026-09-22 新增。与附录 E 的“单面打分检测器”不同，本批次的定位是**关联层与情报层**：`ThreatIntelDetector` / `LateralChainDetector` / `HostProfileDetector` 是检测器（沿用统一管道：打 *_score → 规则用 house regex `^(?:5[5-9]|[6-9][0-9]|100)$` 匹配 55+；≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict），第四个 `CorrelationEngine` 是**纯关联器，自身绝不触发响应动作**。四者默认关闭。

> `HostProfileDetector` 补的是**已文档化但一直未闭环的盲区**：`console/technique_config_map.js` 里 T1007 / T1012 / T1016 / T1018 / T1068 / T1069.002 / T1087.002 七项全部是 `configKey: null`（“no dedicated detector”），对应技术只有静态单命令规则（EDR-141 ipconfig/route、EDR-142 sc/tasklist、EDR-042 无签名 .sys）而没有任何行为检测器。本批次把这七个条目全部指向实现，盲区清零。

| 检测器 / 模块 | 数据源 | 评分要点 | 规则 |
| --- | --- | --- | --- |
| ThreatIntelDetector | PROCESS_START（映像哈希）、IMAGE_LOAD（校验和 / 签名证书指纹）、DNS_QUERY（域名）、NET_CONNECT（目的 IP） | 运营商自建情报源通用匹配器，与 `SilverFoxDetector` 平级互补（SilverFox 走内置固定源，本检测器走 `feed_path` 可换源）。五类指标：`sha256` 85、`cert_sha256` 80、`ipv4`/`ipv6` 65、`domain` 60；**跨类别命中每多一类 +15**（`kCrossTypeBonus`），故 sha256+domain 同主体 = 100 直接进恶意带。哈希命中面同时接受 `kSha256` 直填与 `kHashes` 列表内 `sha256=` 前缀项；域名匹配为精确 + 父域后缀（`DomainMatches` 做标签边界校验，避免 `notexample.com` 误匹配 `example.com`）。**装载策略为全有或全无**：任一指标非法（类型未知 / 值格式错 / 字段非法）整份情报源拒绝装载，不做部分装载，避免“半个情报源”造成漏报误判；同时接受顶层裸数组形式。`unordered_map` 精确索引（`m_byHash/m_byDomain/m_byAddress/m_byCert`）指向 `m_indicators` 内的实体，避免重复字符串。输出 9 个字段：`threat_intel_score/verdict/signals/ioc_ids/ioc_types/ioc_sources/ioc_confidence/ioc_count/feed` | EDR-439（sha256 硬命中外加 ≥2 类指标，85+）<br>EDR-440（单类网络/证书命中，60+）<br>EDR-444（feed 联动观测，55 档） |
| LateralChainDetector | SERVICE_INSTALL + LOGON + PRIVILEGE + FILE_* + NET_CONNECT + PROCESS_START（per-subject 向量集合 + 链窗口） | 跨向量横向移动关联器，补齐“单面检测器各自看不到组合”的盲区。六向量权重：远程服务 20（SERVICE_INSTALL 的 UNC / 临时路径，证据串附带服务名以便直接定性 `PSEXESVC`）、远程登录 20（LOGON type 3/10 或 type 9 + NTLM 重放）、管理共享 15（FILE_* 的 `\\host\c$|admin$|ipc$` 路径）、远程执行 15（远程执行工具 + `/node:`/`-computername`，以及 `IsBareRemoteHost` 识别的**裸远程主机形态** `psexec.exe \\host -u user cmd`）、会话复用 10（PRIVILEGE 敏感凭据复用）、发现 10（发现类工具）；**≥4 个不同向量额外 +20**（`kBreadthBonus`，故四向量必然 ≥85 进恶意带，与向量组合无关）。归因键取 `processIdentity` → 回退 `pid:` → 再回退 `img:`。**链窗口与去重窗口严格分离**（`window_seconds` 累积向量 vs `dedup_window_seconds` 抑制重复告警——混用会让 `dedup_window_seconds=0` 每次事件清空链，附录 E 的 local_collect 踩过同类坑）；`InChain` 冷却防同链刷屏，**但冷却只压制同广度的重复：本事件若新增了链上未见的向量（`widened`）则无条件放行**，否则 SUSPICIOUS→MALICIOUS 的升级会在窗口内被静音（2026-09-24 第六轮修复）。`IsBareRemoteHost` 扫描命令行中**任意位置**的 `\\`（不能只判断串首，命令行以 `psexec.exe ` 开头），token 只允许 `alnum . - _` 且不含后续 `\`。输出 `lateral_chain_score/verdict/signals/vector_count/evidence/remote_host/window_seconds` | EDR-441（≥4 向量，75+）<br>EDR-442（3 向量，55 档 log） |
| CorrelationEngine | 告警回调（`Alert{ruleId, severity, action, event*, mitreAttack, mitreTactic}`） | **告警→incident 折叠 + kill-chain 图谱，纯关联层**。实体仅使用端点内的强进程身份（PID + 创建时间、可靠实例 ID、按来源隔离的 opaque 别名）与精确文件/注册表路径；裸 PID、镜像 basename、用户名和远程主机不作为关联键。incident：`{id, host, primaryImage, primaryUser, firstSeen100ns, lastSeen100ns, alertCount, score, severity, rules[], tactics[], stages[]}`；stage：`{tactic, ruleId, severity, firstSeen100ns, lastSeen100ns, alertCount}`。评分 = 严重度权重（critical 90 / high 75 / medium 50 / low 25 / info 10）+ 每多一个**不同**战术 +5（上限 +20）。`FlushExpired(now100ns)` 对超出窗口且 ≥`min_alerts_to_close` 的 incident 回调收口；自由函数 `IncidentToJson()` 输出扁平 JSON 图谱供控制台渲染。**关键设计**：`Observe()` **返回** `CorrelationAnnotation{incidentId, stage, tactics, score, alertCount, stageCount}`，而非改写事件——告警事件指针为 `const Event*` 且仅在分发期有效，早期版本的 `const_cast<Event&>` 写法已移除。挂在 `m_rules.SetAlertCallback` 内、`m_alerter->OnAlert(alert)` 之前，确保拿到的 Alert 已完成 Enrich（含 tactics）。**双回调**：`SetIncidentCallback` 在窗口收口时触发，`SetIncidentOpenedCallback` 在 incident **首次成型**时触发——后者是短时入侵的唯一留痕路径（见下方 IncidentStore）。**注意**：`Observe()` 只返回 annotation，本身不产出可被规则匹配的事件；EDR-443 的实际产出点是下方 `CorrelationRollup` | EDR-443（≥4 战术且分 ≥85，critical——由 `CorrelationRollup` 投递的合成事件命中） |
| CorrelationRollup | `CorrelationEngine::Observe()` 返回的 `CorrelationAnnotation` + 触发它的原始事件 | **把关联结果重新投递回总线**，补上 `const_cast` 写法移除后一直缺失的产出点。`Publish(annotation, origin)` 在 incident 跨过战役档（`rollup_min_stage_count` 且 `rollup_min_score`）时 Push 一条 `EDR_EVT_INCIDENT_CORRELATED`（type 58，`source="correlation"`，`fields["type"]="INCIDENT_CORRELATED"`），携带 `correlated_incident_id/stage/tactics/score/alert_count/stage_count` 六字段；时钟与 `endpoint_id`/`timestamp_provenance` 从 origin **继承**而非重新取墙钟。**只搬总量，不复制身份**：`pid`/`processIdentity`/路径字段一律不带，否则关联层会按实体键把它折进链里。**再发布策略为“只报增长”**：同一 incident 仅在战术数增加或分数上一个十位档（+10）时才重新投递，同档反复触发不刷屏；容量满按插入序淘汰。**总线溢出即回滚**：`Push()` 返回 false 时删除该 incident 的记录，下一条告警重新尝试，战役不会静默丢失。**反馈环切断点**在 `main.cpp` 告警回调——`CorrelationRollup::IsRollup(*alert.event)` 为真时跳过 `Observe()`（`Observe()` 在实体集为空时仍会新建 incident，所以这层显式判断是必需的，不能靠“没有实体就不会关联”）。阈值须与规则同步：把 EDR-443 调到低于 `rollup_min_*` 不会更早告警，因为更小的 incident 根本没有事件被投递 | EDR-443（战役级 critical 告警的唯一产出路径） |
| HostProfileDetector | PROCESS_START | 按 **actor（`Basename(kImage)` + `\|` + `kSubjectUserName`）** 聚合的画像**广度**检测器。七个固定类别（`Classify()` 命中即返回，非重叠）：`processes`（T1007：tasklist / pslist / wmic process / Get-Process / Get-CimInstance Win32_Process）、`services`（T1007：sc query·qc·qdescription / net start / Get-Service / wmic service / driverquery / fltmc）、`registry`（T1012：reg query / reg export / Get-ItemProperty / Get-ChildItem HKLM / regedit /e）、`netconfig`（T1016：ipconfig / route print / netsh interface show / Get-NetIPConfiguration / arp -a / getmac）、`systeminfo`（T1082：systeminfo / msinfo32 / Get-ComputerInfo / wmic os get）、`groups`（T1069/T1069.002：net localgroup / net group / whoami /groups·/priv / Get-LocalGroup / dsquery group / get-adgroupmember）、`accounts`（T1087/T1087.002：net user / net accounts / Get-LocalUser / wmic useraccount / dsquery user）。**评分只看广不看量**：`2 类 55 / 3 类 67 / 其余 55+(n-2)×12`，上限 100；`LooksPrivileged()` 命中（`runas `、` /user:`、`-verb runas`、`start-process -verb`、`psexec`、`/rl highest`、`schtasks /create`）再 +10 并置 `privileged=true`。**关键设计**：① 类别窗口挂在 **actor** 而非进程实例上——`reg.exe` / `net.exe` 每次查询重新起进程也能正确累积；② 同类重复不制造广度（`state.categories` 是 map，同键覆盖）；③ `ts100ns == 0` 直接返回（无法开窗就不猜时钟）；④ 乱序时间戳（`now < lastSeen100ns`）直接丢弃，避免污染窗口；⑤ 提权标志在容量重置时**显式跨 `clear()` 保留**（早期版本持有 `ActorState&` 引用跨越 `clear()` 是 UB，已改为先取标志、再 clear、后重新 `operator[]`）；⑥ 去重按「类别数增长 OR 冷却期满」双条件——`grew` 让更宽的画像立刻放行，`cooled` 让沉寂后复现重新告警。输出 `host_profile_score/verdict/signals/categories`（逗号连接、**字典序排序**以保证规则匹配稳定）/`category_count/window_seconds/privileged` | EDR-445（≥4 类，79+，high alert）<br>EDR-446（3 类，67，medium log）<br>EDR-447（privileged + ≥77，critical alert）<br>EDR-448（≥79 且 `categories` 含 `groups`\|`accounts`，high alert——补 **T1069.002 域组 / T1087.002 域账户** 的零规则空白）<br>EDR-449（67–78 同类别过滤，medium log）<br>EDR-450（55 与 65，low log） |

**IncidentStore（攻击链落盘）**：`user/incident_store.{h,cpp}`，`IncidentStore(path, redact, maxRecords)`。把关联层 incident 以**逐行 append + 每行 flush** 写入 `correlation.incident_path`（默认 `incidents.jsonl`）。记录两类行：`{"kind":"open",...}`（首次成型，由 `SetIncidentOpenedCallback` 触发）与 `{"kind":"incident",...}`（窗口收口，由 `SetIncidentCallback` 触发）。`IncidentRecordToJsonLine()` 复用 `IncidentToJson()` 的 JSON 体（砍掉其首个 `{` 再拼接 `{"kind":"..."`），开启 `redact` 时过一遍 `Alerter::Redact`。**文件权限**：Windows 侧用 `ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;OW)", SDDL_REVISION_1, ...)` + `CreateFileA` 构造「受保护 DACL，仅属主完全访问」——需 `<sddl.h>`，`advapi32` 两个 target 均已链接。`max_records` 达限后一次性 stderr 告警并截断（`Truncated()` 可查）。**关停次序**：`m_bus.Stop()`（已 join 消费者线程）→ `m_correlation->FlushExpired(Now100ns())` → `m_incidentStore->Close()`。`Now100ns()` 用 `GetSystemTimePreciseAsFileTime`。

**为什么必须有 `open` 行**：关联层只在**窗口结束**且 `alertCount >= min_alerts_to_close` 时才收口，而一次短时入侵（全部 incident 都是 `alertCount=1`）在进程退出前永远到不了阈值——只落 `kind:"incident"` 会让整场入侵**完全不留痕**。`open` 行把「链一旦成型就记账」补上，`--selftest` 因此从 0 字节变为 13 条。

新增配置段（`config/edr.config.json`，均默认关闭；`config.cpp` 严格拒绝未知键）：`threat_intel`（enable / feed_path / min_score / dedup_window_seconds / state_capacity）、`lateral_chain`（enable / min_score / window_seconds / dedup_window_seconds / state_capacity）、`correlation`（enable / window_seconds / state_capacity / min_alerts_to_close / incident_path / max_records）、`host_profile`（enable / min_score / window_seconds / min_categories / dedup_window_seconds / state_capacity）。样例情报源：`rules/threat_intel.json`（2 条文档样例指标，域名用保留 `.invalid` TLD，可直接作模板）。

新增事件字段（`user/event_bus.h`，共 32 个）：`threat_intel_score|verdict|signals|ioc_ids|ioc_types|ioc_sources|ioc_confidence|ioc_count|feed`（9）、`lateral_chain_score|verdict|signals|vector_count|evidence|remote_host|window_seconds`（7）、`correlated_incident_id|stage|tactics|score|alert_count|stage_count`（6）、`host_profile_score|verdict|signals|categories|category_count|window_seconds|privileged`（7）。

单测：`tests/threat_intel_detector_tests.cpp`（18 例，套件标记 `[threat_intel]`）、`tests/lateral_chain_detector_tests.cpp`（16 例，`[lateral_chain]`）、`tests/correlation_engine_tests.cpp`（13 例，`[correlation]`）、`tests/host_profile_detector_tests.cpp`（18 例，`[host_profile]`）。情报源测试走**真实文件装载路径**（写临时 feed 文件再 `LoadIndicators`，而非直接注入内存）；host_profile 测试覆盖「单类重复静默 / 七类齐发触发一次 / 2 类静默 / 3 类首触发 / 广度升级到恶意带 / 100 分封顶 / 窗口衰减 / 按用户分 actor / 提权加分 / 同类重复不制造广度 / 去重抑制与更宽画像放行 / min_score 与 min_categories 双侧边界 / 非 PROCESS_START 忽略 / 无时间戳忽略 / 容量有界 / Inspects 白名单」共 18 项。套件入口为全局作用域 `Run<X>Tests()`，经 `tests/native_tests.cpp` 挂入全量 `main()`；源文件同时登记在 `CMakeLists.txt` 的 `EDR_USER_SOURCES` 与 `edr_native_tests` 两个列表。覆盖率盲区闭环：`console/technique_config_map.js` 新增 `T1583.001` / `T1071.001` / `T1071.004` / `T1021` 指向 `threat_intel_detector.cpp` 与 `lateral_chain_detector.cpp`；`T1007` / `T1012` / `T1016` / `T1068` / `T1069.002` / `T1087.002` 由 `null` 改为 `host_profile_detector.cpp`，`T1018` 由 `null` 改为 `net_discovery_detector.cpp`——原先的 7 个 `configKey: null` 盲区**全部清零**。

### 规则覆盖审计：检测器「死信」（2026-09-24 第七轮）

**问题类别**：检测器把判决写进事件字段（`*_score` / `*_verdict` / `*_signals`），但 `rules.json` 里**没有任何规则的 `match` 键引用这些字段**。此时 `RuleEngine::OnEvent()` 永远不会为该事件构造 `Alert`，`m_alertCallback` 不触发，检测器等于纯装饰——分析成本照付，告警为零。这类缺陷不报错、不打日志，只有把「字段常量表 × 规则 match 键集合」做全量交叉核对才能发现。

**审计方法**（可复用）：① 从 `user/event_bus.h` 抽出全部 `constexpr const char* k* = "literal"` 常量（本次 964 个）；② 从中筛出 `*_score` 结尾者（148 个）；③ 收集 `rules.json` 所有规则 `match` 键（238 个）构成集合；④ 求差集。第一版脚本因为「只匹配字段名、不解析字面量」产生了 200 余条假阳性（如 `kPathInterceptScore` 的实际字面量并不是 `path_intercept_score`），**必须先经 `event_bus.h` 解析出真实字面量再比对**。

**修复的三类缺陷**：

1. **11 个检测器的判决字段零规则消费**——`accessibility_hijack`、`acl_abuse`、`amsi_bypass`、`appinit_dll`、`boot_provider_persist`、`cert_abuse`、`cor_profiler_hijack`、`cred_file_hunt`、`dcsync`、`dev_util_proxy`、`disk_wipe`。逐个人工枚举其**可达分值**（源码中的 `Finding{score,...}` 字面量与 `score = N` 赋值）后新增 **EDR-451~461**。这类检测器大多共用「多候选取最大分」的 `Finding` 模式，故分值域是**离散字面量集合**而非连续区间——写规则时必须对齐集合，不能凭区间猜（例如 `cert_abuse` 只有 60/70/90，`appinit_dll` 只有 70/80/90）。
2. **`logon_brute_score` 无规则消费**——`logon_brute_score = min(100, failures)`，而唯一的 EDR-220 只匹配 `logon_brute_failures >= 1`（存在性断言），分数本身被丢弃。补 **EDR-462**（≥25，medium）与 **EDR-463**（≥50，high）做持续度分层。注意 `LogonBruteForceDetector` **不接收 `minScore`**（构造函数只有 enabled/window/capacity/minFailures/dedup），故分值下限由 `logon_brute_force.min_failures`（默认 10，`BoundedUInt(..., 2, 100000)`）决定，最低可达 2。
3. **`RemoteAccessDetector` 会打出低于 55 的死信分**——`ComputeScore()` 基分 45，加 `toolViaProcess` 才 +15 到 60。该检测器**既无 `min_score` 配置键**（`config.cpp` 只接受 enable/window_seconds/state_capacity）**也无下限守卫**，于是「仅进程启动、无服务/管道/监听者」这一路会打出 `remote_access_score=45` 且 `Verdict(45)` 返回空串。EDR-311 要求 ≥55，所以该事件**既不告警也不产生任何可消费信号**。修复方式是在 `WriteState()` 里加 `if (Verdict(score).empty()) return;`（`Verdict()` 是文件内既有 helper：≥75 MALICIOUS / ≥55 SUSPICIOUS / 其余空串），并补 `TestSubThresholdIsSilent` 回归测试。

**修复后**：`*_score` 未消费数 **14 → 2**。剩余两者为**设计使然**，已在 README 中注明：`rat_score` 由配套的 `rat_verdict` 三档规则（EDR-247/248/249）消费；`silverfox_score` 被表达能力更强的 `silverfox_confidence`（档位）/`signals`/`evidence_count` 取代，SF-001~012 全部走后者。

**规则分值域合规：50–54 死带迁移**：房屋评分契约是「≥55 才算 SUSPICIOUS，≥75 才算 MALICIOUS」，但历史上有 51 条规则写成 `^([5-9][0-9]|100)$` / `^([6-9][0-9]|100)$`，这两个正则**会匹配 50–54**（`[5-9][0-9]` 覆盖 50–99）。当前之所以没出事，是因为各检测器的 `minScore` 门（93 个检测器在写判决前 `if (score < m_minScore) return;`）恰好把 50–54 挡在字段之外——**属于潜伏缺陷而非现网缺陷**，但一旦有人把某个 `min_score` 调到 50 就会立刻放出假告警。本次将 51 处统一迁移到严格式 `^(?:5[5-9]|[6-9][0-9]|100)$`（`[6-9]` 类改为 `^(?:6[0-9]|[7-9][0-9]|100)$`，语义不变）。**迁移必须做等价性证明**：写了独立 C++ 探针，用与 `RuleEngine` 完全相同的 `std::regex(..., ECMAScript)` 在 0–100 全域逐值比对迁移前后，确认**唯一差异就是 50–54 被排除**，`[6-9]` 类零差异。注意 `RuleEngine` 只做前缀 `(?i)` → `icase` 翻译，非捕获组 `(?:...)` 在 ECMAScript 下可用。

**规则分值域合规：50–54 死带迁移**：房屋评分契约是「≥55 才算 SUSPICIOUS，≥75 才算 MALICIOUS」，但历史上有 51 条规则写成 `^([5-9][0-9]|100)$` / `^([6-9][0-9]|100)$`，这两个正则**会匹配 50–54**（`[5-9][0-9]` 覆盖 50–99）。上一轮曾判定这是「潜伏缺陷」（因为各检测器的 `minScore` 门把 50–54 挡在字段之外），**但本轮证明这个判断是错的**——存在四处**没有下限门**的发射点，50–54 是**现网可达**的：
- `BehaviorEnricher`（`chain_score`，可达 `{10,15,25,35,40,50,60,75,90,100}`，原门是 `if (score > 0)`，无 `min_score` 配置）——**50 分有测试断言为证**（`DT_CHECK(start.fields.at(kChainScore) == "50")`），即 EDR-135 的「用户可写目录 + 链分 ≥50」路径在迁移前是**真实触发**的；
- `AttackChainDetector`（`score = 阶段数 × 15`，单阶段 15，且 `WriteState` 会被单阶段状态调用，无 `min_score`）；
- `CredentialDumpingDetector`（单信号 25，`pipe + image_load` 45，无 `min_score`）；
- `RemoteAccessDetector`（基分 45，无 `min_score`）。

这四处的共同特征是**文件内已有 `Verdict()` helper（编码了 55/75 两档）却没被当门用**，只用来决定是否写 `*_verdict` 字段。识别此类缺陷的最快探针是**在测试里搜 `== "5x"` 的断言**——只要有一条断言钉在 50–54，该路径就是可达死带。

修复：四处分别加下限早退（`BehaviorEnricher` 用 `if (score < 55) return;`；其余三处用既有 `Verdict(score).empty()`）。**迁移规则时必须先扫「是否有分数只有 <55 可达」**，否则会把一条本来能触发（虽然违反契约）的规则改成永不触发。

**迁移的等价性证明**：写了独立 C++ 探针，用与 `RuleEngine` 完全相同的 `std::regex(..., ECMAScript)` 在 0–100 全域逐值比对迁移前后，确认**唯一差异就是 50–54 被排除**，`[6-9]` 类零差异。注意 `RuleEngine` 只做前缀 `(?i)` → `icase` 翻译，非捕获组 `(?:...)` 在 ECMAScript 下可用。

**连带改动的测试**（改带子必须逐条核对语义，不能只改正则）：`tests/behavior_enricher_tests.cpp` 六处 `== "35"/"25"/"15"/"50"` 改为 `find(...) == end()`（断言「被扣住」而非「等于某低分」）；`tests/detector_tests.cpp` 的 `TestAttackChainBasic` / `PerPidIsolation` / `WindowExpiry` 三处 1/2/3 阶段断言同步改为 withheld；`TestRuleEdr135Pipeline` 由「50 分触发」重构为**负例（50 分被扣住 + EDR-135/EDR-081 都不触发）+ 正例（browser→user-writable powershell 打满 100，两规则同时触发）**——负正例俱全，比原来只测正例更有价值。注意 `IsWhitelistedPair` 对 `chrome.exe` 只放行 `chrome.exe→chrome.exe`，而 `browser_ps` 加分要求 `IsPowerShellChild(childBase)`，所以**浏览器链的 fixture 必须用 powershell 子进程**，用 `tool.exe` 只会得到 50 分（这是个很容易踩的测试夹具陷阱）。

### 构建环境陷阱（本批次实测）

1. **本机 `vcvarsall.bat` 不可用**：它会 shell out 到 `reg.exe`，而 `reg.exe` 在沙箱程序黑名单中，导致 INCLUDE/LIB 从未注入（表现为 `fatal error C1083: windows.h: No such file or directory`）。需手工设置 `INCLUDE` / `LIB` / `PATH`。
2. **Windows SDK 10.0.26100.0 与 10.0.28000.0 的 `\um` 目录不完整**：缺 `WinNls.h`（只有 `WinNls32.h`），任何引入 `windows.h` 的翻译单元都会 `C1083: winnls.h` 失败。**必须用 10.0.22621.0**（本机唯一完整安装）。
3. **需显式加 ATL 路径**：`collector_imonitor.cpp` 依赖 `atlbase.h`，位于 `VC\Tools\MSVC\<ver>\atlmfc\include`（与 `\lib\x64`），默认 MSVC include 不含。
4. **`edr_native_tests.exe` 链接后被主机安全策略清除**：链接本身零错误（`[100%] Built target edr_native_tests`），但 PE 落盘瞬间即被隔离，改输出名/改目录同样被清，而 `edr.exe` 与其它 test exe 均安然无恙——是该聚合二进制内嵌超大量恶意载荷测试字符串所致。绕行验证：构建仅含三个新模块的迷你 harness（`mini.exe`）可成功链接，证明新代码编译与链接均正常；产品二进制 `build\edr.exe --selftest`（`edr.exe` 完好）加载出 437 条规则，并在开启三模块后输出 `threat intel detector ready (2 indicators ...)` / `lateral chain detector ready` / `correlation engine ready (window=1800s, min_alerts=2)` 与 13 条带 ATT&CK 阶段归因的 incident，端到端验证通过。

## 附录 G. 检测器增量（2026-09-24：事件日志篡改 / SSH 滥用）

以下两个检测器为 2026-09-24 新增，并发交付时由 detection agent 已写入 `rules/rules.json` EDR-466~469、`config/edr.config.json` `eventlog_tamper`/`ssh_abuse` 段及 `user/*_detector.cpp` 实现；本轮 integration 仅补接线与文档，未改动规则与检测器本体。

| 检测器 | 数据源 | 评分要点（阈值 SUSPICIOUS≥55 / MALICIOUS≥75，55 以下不写 verdict） | 规则 | ATT&CK |
| --- | --- | --- | --- | --- |
| EventlogTamperDetector (`eventlog_tamper`) | REG_WRITE + PROCESS_START（`wevtutil` / `Clear-EventLog` 命令行 + 审计策略注册表） | `wevtutil cl` 清空 90、`wevtutil sl <channel> /e:false` 禁用 85、`Clear-EventLog` 清除 85、注册表 `HKLM\SYSTEM\CurrentControlSet\Services\EventLog` 通道配置篡改 80、枚举通道信息 75；可达分值 `55/75/80/85/90` | EDR-466（清空/高置信）、EDR-467（禁用/篡改） | T1070.001 (Indicator Removal: Clear Windows Event Logs)、T1562.002 (Impair Defenses: Disable Windows Event Logging) |
| SshAbuseDetector (`ssh_abuse`) | PROCESS_START（`ssh`/`scp`/`sftp`/`ssh-keygen` 命令行）+ NET_CONNECT（22/22 端口外联） | 爆破/扫描式 SSH 连接（短窗多目标）90、隧道/端口转发 `-L/-R/-D` 85、非白名单进程调用 ssh 二进制 80、异常参数（`-o StrictHostKeyChecking=no` 等）75、可疑客户端指纹 60、普通 ssh 调用 55；可达分值 `55/60/75/80/85/90` | EDR-468、EDR-469（互补覆盖横向移动 SSH 通道） | T1021.004 (Remote Services: SSH) |

新增配置段（`config/edr.config.json`）：`eventlog_tamper`、`ssh_abuse`（均含 `enable`/`min_score`/`dedup_window_seconds`/`state_capacity`，默认 `enable:false, min_score:55`）。

新增事件字段（`user/event_bus.h`）：`eventlog_tamper_score|verdict|signals`、`ssh_abuse_score|verdict|signals`（各 3 个，共 6 个）。

单测：`tests/eventlog_tamper_tests.cpp`、`tests/ssh_abuse_tests.cpp`（由 detection 批次交付，套件入口 `RunEventlogTamperTests()`/`RunSshAbuseTests()` 经 `native_tests.cpp` 挂入 `--detection-rules`）。

## 附录 H. 响应扩展：进程挂起/恢复（2026-09-24 suspend/resume）

**通道与配置**：`config.h` 新增 `responseEnableProcessSuspend`/`responseEnableProcessResume`（默认 false，`config/edr.config.json` `response_channel.enable_process_suspend/resume`）；`user/main.cpp` `Agent::Run` 中 `ResponseServer::Start` 调用已透传 `cfg.responseEnableProcessSuspend/Resume`（原先默认值 false 导致通道即使配置开启也走 dry-run）。`ResponseServer` 构造函数已持有 `realSuspend`/`realResume` 标志，`Build` 与 `ready` 能力位 `capabilities.suspend/resume` 供控制台门控。

**请求与审计**：`ResponseRequest::Kind::Suspend/Resume`，`ParseResponseRequest` 解析 `action:"suspend"|"resume"`，请求体 `{version:1, requestId, timestamp, action, reason, target:{pid, createTime100ns}}`，走同一 `executeMutex` 串行，使用 `AttemptAction`/`OutcomeAction` 写入 `audit.jsonl` 的 `attempt/outcome` 且与 `ResponseActionExecutor::ExecuteSuspend/Resume` 的 `NativeResponseActionPlatform` 同步。dry-run 路径经 `AcceptDryRun(request,"suspend"|"resume")` 单行写盘（`effective_mode:"dry_run", status:"accepted"`），失败写 `audit_failed/replay` 等。

**控制台**：`console/server.js` `suspendResumeResponse(action)` 通用处理器（`POST /api/response/suspend|resume`，`auth('admin')`，三重门控 `EDR_RESPONSE_CHANNEL_ENABLE`+`EDR_ENABLE_PROCESS_SUSPEND/RESUME`+`readiness.capabilities.suspend/resume==='real'`，不满足回 `dry_run`/`native_not_ready`/`not_ready` 并写审计；成功时写 `audit.jsonl` 并返回 `result`）。`console/response_client.js` 新增 `suspend`/`resume` 方法，`public/index.html` Response 页已有对应按钮与状态过滤（`suspend_failed` 归入审计状态集）。

**安全不变性**：沿用既有 `pid+createTime100ns` 双重身份校验、系统/关键/黑名单拒绝、重放保护与 HMAC，与 `terminate` 同等级别；默认仍 dry-run，未显式开启对应开关的链路一律不落真实操作。

### 静态规则补充

EDR-004 的 REG_WRITE `reg_key` 改为大小写不敏感且有键段边界的 `(?i)\\CurrentVersion\\Run(?:Once)?(?:\\|$)`：Run/RunOnce 无论大小写及其值名均可命中，Runtime/Runaway 和非 REG_WRITE 保持静默（T1547.001，`high`，`alert`）。

EDR-003 / EDR-003-KILL 仍匹配 Temp 下的 exe/dll 创建和启动，但动作均为 `alert`：单一目录位置不能证明恶意，自动响应器只处理 `terminate` / `kill` / `delete_file` 动作，故这两条不再进入破坏性分支。EDR-002 增加 `PROCESS_START` 字段约束，并以 `(?i)` 完整 basename 匹配 `rundll32.exe`，排除大小写不同的 Explorer 父进程与 `fakerundll32.exe`。`RuleEngine::ParseRulesFile` 在装载中用 ID 集合拒绝重复项；失败的热重载保留原规则集，避免重复告警。

EDR-464 以 `PROCESS_START` 的真实 `wevtutil.exe` 映像和 `sl <channel> /e:false|/e:0` 命令行三条件检测关闭事件通道；EDR-470 以真实 `reg.exe add` 命令、WINEVT Channels 子键、`/v Enabled /t REG_DWORD /d 0|0x0` 检测关闭注册表通道。两者均映射 T1562.002、动作 `alert`，不因普通查询、`Enabled=1` 或不同注册表分支触发；与 `EventlogTamperDetector` 的分值规则 EDR-466/467 并存。

EDR-471 以 `PROCESS_START` 的真实 `bcdedit.exe` 映像和 `/set <store> bootstatuspolicy ignoreallfailures` 写操作检测恢复界面抑制（T1490，Impact，`alert`）；`/enum` 查询即使命令行提到该令牌、`displayallfailures` 与仿冒映像均保持静默。

2026-09-25 规则增量：EDR-472 对 `PROCESS_START + sc.exe + config EventLog start= disabled` 告警；EDR-473 对 `PROCESS_START + powershell.exe|pwsh.exe + Set-Service -Name EventLog -StartupType Disabled` 告警。两条均为 T1562.002、`high`、`alert`，与 EDR-464/466/467 的通道停用和行为分值规则互补。EDR-028 现在要求真正的 `bcdedit /set [store] recoveryenabled no|off`，只读 `/enum` 不命中。生产正反例写入 `tests/native_tests.cpp` 的既有规则测试组。

### 手动 playbook 执行与审计关联（2026-09-25）

`console/playbooks.js` 增加 `suspend-investigate` 模板及 `suspend`/`resume` 步骤。`console/server.js` 的 `/api/playbooks/:id/run` 为每次执行生成 UUID `runId`，每个 case/step 先写 `phase:attempt,status:planned,requested_mode`，再经已有 `ResponseClient` 下发动作，最后写 `phase:outcome,status,effective_mode,requestId`。`planned` 只表示已安排检查，不表示原生动作已下发。`/api/response/audit` 新增 `runId`、`caseId`、`phase` 过滤，仍使用有界尾部扫描和脱敏输出；原生 `requestId` 保持原字段，便于跨层核对。

控制台对 `audit.jsonl` 的新写入走 `console/audit_chain.js` 的 `appendChainedRecord()`：先按 JSON 实际序列化结果去掉 `undefined` 等未落盘字段，再以 `stableStringify(payload)` 算 payload hash，写入 `chain_seq/chain_prev/chain_hash`，与原生审计链格式一致。旧记录作为 `legacyPrefix` 保留；文件尺寸、mtime 或 inode 变化时重新验链和读取尾记录，损坏或不完整尾部拒绝继续追加。读取端仍按原有有界查询返回记录；`GET /api/audit/chain/verify?file=response` 做全量完整性检查。该链没有外部可信锚点，不能识别有写权限者整体重算或截短后重建的历史。

目标构造：进程动作使用告警或 admin 模板中的 `pid + createTime100ns`，已有告警身份时模板不得覆盖为不同对象；文件隔离使用真实 `path + sha256`，模板覆盖必须与告警已有路径/哈希一致。缺失或不一致记 `target_invalid`，没有占位目标。`stepSucceeded()` 仅接受动作对应的明确成功状态或 dry-run 接受状态；失败后停止整次执行，`outcome_unknown` 立即停止，且前一步 dry-run 时不允许后一步转入真实模式。attempt 写入失败时不调用原生通道；outcome 写入失败返回 503/`outcome_unknown`，禁止继续。重复 case ID 在执行前拒绝。`console/playbooks.test.js` 验证目标缺失、暂停 dry-run、失败停止、未知结果、审计过滤和 dry-run→真实模式门控。

## 附录 I. 审计哈希链（2026-09-24 audit chain）

**覆盖文件**：`alerts.jsonl`（`user/alerter.h/cpp`）、`incidents.jsonl`（`user/incident_store.h/cpp`）、`audit.jsonl`（`user/response_server.cpp` `ResponseAuditLedger`）。三者写入路径均为「先构造无链 payload（`base`），再对 `stableStringify(payloadWithoutChain)` 做 `SHA256` 得 `payloadHash`，最后 `chain_hash = SHA256(seq|prev|payloadHash)`」，与 `console/audit_chain.js` 的 `stableStringify`/`chainHashFor`/`payloadHashFor` 完全同构。

**C++ 实现**：`Sha256HexLedger`/`ChainHashForLedger`/`StableJsonLedger`（BCrypt SHA-256，key 排序递归序列化，`double` 用 `%.15g`，`int` 用 `long long` 透传；与 `alerter.cpp` 的 `Sha256Hex`/`ChainHashFor`/`StableJson` 逐字符一致）。`ResponseAuditLedger` 新增私有状态 `auditChainSeq_`/`auditChainPrev_(64×'0')`，`Open` 末尾以 1 MiB 尾部扫描（`ResumeChainTailLedger`：`ifstream` 读末 1 MiB，`istringstream` 逐行 `jsonlite::parse` 找最大 `chain_seq`/`chain_hash`）续链；每个 `Attempt*/Outcome*`（含 `AcceptDryRun`）均在持锁区内 `seq=prev+1; prev=chainPrev_; ch=ChainHashFor(seq,prev,payloadHash); line=base.substr(0,size-1)+",\"chain_seq\":"+seq+",\"chain_prev\":\""+prev+"\",\"chain_hash\":\""+ch+"\"}\r\n"` 并在写盘成功后 `auditChainSeq_=seq; auditChainPrev_=ch`；`Close` 清零链状态。`IncidentStore` 与 `Alerter` 同理（独立 `m_chainSeq`/`m_chainPrev` 与 `ResumeChain*`）。

**JS 校验**：`console/audit_chain.js` 导出 `verifyChain(input, opts)` / `verifyFile(path)` / `ZERO_HASH`。实现：跳过末尾空行、`trim \r`、先扫 `legacyPrefix`（首个含 `chain_*` 前均为遗留行，直接放行），随后每行强制 `chain_seq`（首条必须为 1，后续为安全整数且逐条递增）、`chain_prev`/`chain_hash`（64 hex）格式校验，`prev` 必须等于前一条的 `hash`（首条必须 `ZERO_HASH`），并重算 `payloadHash=SHA256(stableStringify(stripChainFields(obj)))` 比对 `chain_hash`；`stripChainFields` 使用无原型对象保留 JSON 自有 `__proto__` 字段，避免特殊键逃过哈希；`null`、数组及其他非对象 JSON 行均报损坏，不抛异常；任一项失配记 `issues` 并置 `valid:false, brokenAt:line`，`legacyPrefix` 内缺链不算错（兼容旧文件）。链本身不是带密钥签名，缺少外部锚点时无法识别拥有文件写权限者整体重算或截短链。

只读 `verifyFile` 还要求 JSONL 的最后一条已提交记录以换行结束；即使断尾内容恰好能解析成 JSON，缺少结尾换行也报告 `incomplete tail` 与损坏行号。写入端 `appendChainedRecord` 对这种断尾保持拒绝续写。原生三处写入器的启动续链仍只扫描尾部并提取序号/哈希，完整历史校验需要后续专门修复。

**HTTP 校验端点**：`console/server.js` `GET /api/audit/chain/verify`（紧邻 `app.get('/api/response/audit'` 块之后、`/api/stats` 之前，非 `/api/response/*` 专属区避免冲突），`auth('read')`（与 `/api/alerts` 同级），`boundedString(req.query.file,32,true)` + `['alerts','incidents','response'].includes(file)` allowlist，`Object.keys(req.query).some(k=>k!=='file')` 拒绝多余参数，`map={alerts:files.alerts, incidents:withinDataDir('incidents.jsonl'), response:files.audit}`（2026-10-03 起统一走 dataDir 包含守卫），`require('./audit_chain').verifyFile(map[file])` 直接返回 `{valid, brokenAt, total, legacyPrefix, issues}`。

**JSONL 路径包含守卫（2026-10-03）**：新增 `console/path_guard.js` 导出 `resolveWithinBase(baseDir, candidate)`——resolve 后用 `path.relative` 判定候选路径必须落在 base 内（拒绝空 relative、`..` 前缀与绝对 relative）。`createRuntime` 内以同名局部 `appendJsonLine` / `readJsonLines` / `readJsonLinesTail` 遮蔽模块级实现，所有运行时内调用点先过 `withinDataDir` 守卫再落到 `*Impl` 函数；模块级函数保持原语义供直接导入（如 `server.test.js` 直接用 `readJsonLinesTail`）。`console/playbooks.js::playbookFile` 与 `console/incidents.js::incidentFile` 同样改走 `resolveWithinBase`；`evidenceFilePathWithinBase` 收紧为显式 `!relative || relative === '..' || startsWith('..'+sep) || isAbsolute` 判定。`console/debug_export.js` 与 `console/smoke_test.js` 的 API key 改为环境变量优先、缺省时 `crypto.randomUUID()` 现生成，源码不再内嵌可复用 key；`console/check_html_js.js` 改为零执行词法扫描（字符串/模板/注释/正则识别 + 括号配平，导出 `scanBlock`），不再用 `new Function` 编译页面脚本。守卫行为由 `console/path_guard.test.js`（3 例：合法路径归一化、`..` 逃逸与 base 自身拒绝、绝对路径与 `baseEvil` 前缀兄弟目录拒绝）回归锁定。

incident 只读回放现在在 `console/incidents.js::readSnapshot` 对同一份已读取文本验链，并按设备/inode/大小/mtime/ctime 缓存该已验证快照。`/api/incidents` 的列表、摘要、详情、图谱四路由仍要求 `read` 鉴权；链损坏、断尾或读取失败返回 503 与 `integrity`，不返回 incident；缺文件返回空并标记 `missing`，全旧记录标记 `legacy`，旧前缀加新链标记 `mixed`。`verified` 表示规范化记录链内部一致；旧前缀没有密码学认证，解析器沿既有语义跳过空行，拥有文件写权限者仍可能重算整链。全文件同步读取及较大文件的请求阻塞风险仍待修。

**精度与尾部说明**：`ts_100ns` 为 `uint64` FILETIME（100ns），JS `Date.parse` 仅 `Number.MAX_SAFE_INTEGER` 内精确，超过 2^53 的链上 `ts` 仍以字符串比对校验，不做数值化；`tail 1MiB` 仅用于续链初值重建，验链侧全量读取并逐行校验，截断尾仅影响首条 `chain_prev` 是否为零的判定，遗留前缀兼容路径已显式处理。

## 附录 J. 检测器增量（2026-10-02：邮箱转发规则 / LLMNR 投毒 / 网络提供程序持久化 / 密码库批次 + Webhook 告警外发）

以下四个检测器为 2026-10-02 新增，均默认关闭、遵循统一管道（检测器打 *_score → 规则用 house regex 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict 字段；命令面取 kCommandLine、POWERSHELL_SCRIPT 脚本体只入 kScriptBlockText）：

| 检测器 | 数据源 | 评分要点 | 规则 | ATT&CK |
| --- | --- | --- | --- | --- |
| MailboxRuleDetector (`mailbox_rule`) | PROCESS_START 命令行（kCommandLine）+ POWERSHELL_SCRIPT 脚本面（kScriptBlockText） | New-InboxRule / Set-InboxRule 带 -ForwardTo / -RedirectTo / -ForwardAsAttachmentTo 90（命令面带转发参数同档）；Set-Mailbox 带 -ForwardingSmtpAddress / -ForwardingAddress / -DeliverToMailboxAndForward 85（邮箱级 SMTP 转发）；裸 inbox-rule cmdlet 出现在原始命令行（无确认外转）60 SUSPICIOUS 观测档（仅命令面，供调优）。同 cmdlet 不带转发参数（查看 / 改名 / 显示名维护）属合法管理操作静默。去重键 `signal\|target`：同信号同目标窗口内只告一次，不同转发目标立即重新武装 | EDR-484（≥75，high/alert）/ EDR-485（55–74，medium/log） | T1114.003 (Email Collection: Email Forwarding Rule) |
| LlmnrPoisonDetector (`llmnr_poison`) | NET_LISTENER（`collector_listener.cpp`，`enable_listener_monitor`）+ PROCESS_START / POWERSHELL_SCRIPT 命令面 | 监听面：非 svchost 进程**新绑定**（`kListenerAction == "added"`，监听消失是历史不是活动投毒）名称解析 UDP 端口——5355 (LLMNR) 85、137 (NBNS) 75、5353 (mDNS) 65；svchost.exe（系统真实响应者）与 mDNSResponder.exe（Bonjour 合法占用 5353）白名单静默。命令面：mitm6 80（本检测器独占档）；inveigh / responder / nbns_spoof 75（与 forced_auth T1187 的 85 档刻意错开：那边管凭据强制，这边管投毒）。监听面同 `protocol\|port` 窗口内不重复告警（map 同键覆盖） | EDR-486（≥75，high/alert）/ EDR-487（55–74，medium/log） | T1557.001 (Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay) |
| NetProviderPersistDetector (`netprovider_persist`) | REG_WRITE（**双形状**，见 CLAUDE.md 注册表契约：driver/imonitor 裸键+值名；sysmon/reg_watch/reg_baseline 快照含值名全路径+数据） | `...\Control\NetworkProvider\Order` 任意写（重排 / 扩展 provider 加载顺序，driver 形状值名走 kRegValue、快照形状取键末段）85；快照形状 `NetworkProvider\ProviderPath` 值数据解析到 System32 / SysWOW64 之外 90；值数据为系统目录属合法 provider 安装（如 LanmanWorkstation）静默；值数据无路径 85；driver 形状 ProviderPath 写（内核事件无值数据、目标目录无法核验，属罕见值得复核的中档）85。去重键 `signal\|key` | EDR-488（≥75，high/alert） | T1556.008 (Modify Authentication Process: Network Provider DLL) |
| PasswordVaultDetector (`password_vault`) | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面（文本解析按房屋契约 kCommandLine → (PS_SCRIPT) kScriptBlockText → kImage） | keepass2john 90（一步拿到可离线破解的哈希，完整窃取链）；`bw export`（Bitwarden CLI）85；.kdbx / .kdb 库文件与导出 / 复制 / 归档动词同现 80；keepassxc-cli export 70；keepassxc-cli 自动化用法（非交互）60；1Password CLI 批量读取（op item list / op read / op://）60。裸 keepass 提及与无暂存动词的 .kdbx 引用静默（该基线归 cred_file_hunt 的 65–75 档）；无 CLI export 参数的 keepassxc GUI 属正常使用静默。去重键 `signal` | EDR-489（≥75，high/alert）/ EDR-490（55–74，medium/log） | T1555.005 (Credentials from Password Stores: Password Managers) |

**WebhookNotifier（`user/webhook_notifier.{h,cpp}`，webhook 告警外发，默认关闭）**：可选的告警外发通道，把每条落盘告警以 JSON 信封 POST 到运维配置的 URL，供 SOAR/SIEM 下游消费而无需轮询 JSONL 账本。信封形状 `{"kind":"alert","source":"edr-agent","host":"<计算机名>","ts":"<ISO-8601 UTC>","alert":<告警 JSON 原文>}`（告警行不是 JSON 对象时降级为 `alert_raw` 转义字符串字段，`BuildEnvelope` 为纯函数可独立测试）。挂接点自 2026-10-03 起为 **`Alerter::SetSink` 监听器**（见附录 Q）：`main.cpp` 在 webhook notifier armed 之后注册 sink，`Alerter::OnAlert` 收尾在文件互斥锁之外以「落盘 JSONL 同一行」调用 sink，sink 回调只构造信封并入队、绝不做网络 I/O，规则告警回调内的直接 `Notify` 已移除；全部传输在内部 worker 线程（生产 WinHTTP，resolve/connect/send/receive 超时均取 `timeout_seconds`；测试用注入 transport）。设计契约：① **有界队列** `queue_capacity`（16–65536，默认 256），满时丢弃最旧信封放行最新并计 dropped，与 `EventBus::Push` / `Reporter::Enqueue` 的房屋语义一致（最新永远胜出）；② **明确不重试**：失败的 POST 计入 `FailedCount` 并限频记一次日志，不重新入队——本地重试会在超时语义不明时造成重复告警并掩盖断供，下游应对账 `alerts.jsonl` / `/api/alerts`，而不是依赖该通道做至少一次投递；③ **析构有界冲刷**：停止收新、按固定 5 秒 deadline 尽力排空队列后 join worker，超时未发出的信封计 dropped，在途传输调用总是等待完成；④ 只读计数器 `DroppedCount()` / `DeliveredCount()` / `FailedCount()` / `QueuedCount()`（atomic，`Notify()` 可并发调用）。**覆盖面（2026-10-03 扩大，机制详见附录 Q）：所有落盘告警——规则告警与 `auto_responder` 的 follow-up 告警（后者直连 `m_alerter->OnAlert()`）——现在都经 `Alerter::SetSink` 进 webhook，每条恰好一次、不双份**（follow-up 依旧绕过 Reporter / syslog 告警外发，这两路只挂在规则告警回调；本段 2026-10-02 版「follow-up 不被 webhook 外发」的旧边界自本轮起作废）。告警内容含主机名与完整告警 JSON，属敏感遥测外发：URL 由运维配置，启用前应确认接收端与传输路径可信（内网 / TLS）。

新增配置段（`config/edr.config.json`，均默认关闭；`config.cpp` 严格拒绝未知键）：`mailbox_rule` / `llmnr_poison` / `netprovider_persist` / `password_vault`（各含 enable / min_score / dedup_window_seconds / state_capacity，默认 false / 55 / 300 / 1024）与 `webhook`（enable / url / timeout_seconds（BoundedUInt [1,60]，默认 5）/ queue_capacity（BoundedUInt [16,65536]，默认 256））。

新增事件字段（`user/event_bus.h`，共 18 个）：`mailbox_rule_score|verdict|signals|cmdlets|targets`（5）、`llmnr_poison_score|verdict|signals|ports|tools`（5）、`netprovider_persist_score|verdict|signals|keys`（4）、`password_vault_score|verdict|signals|tools`（4）。

单测：`tests/mailbox_rule_detector_tests.cpp`（13 例）、`tests/llmnr_poison_detector_tests.cpp`（监听面三档 + 白名单/无关静默 + 监听去重、命令面 mitm6/inveigh 档 + token 双边界负例（含 `nbns_spoofed` 类尾部粘词）+ 工具去重）、`tests/netprovider_persist_detector_tests.cpp`（13 例，含 System32 前缀伪装正例与 `%%SystemRoot%%` 不可展开路径静默用例）、`tests/password_vault_detector_tests.cpp`（keepassxc-cli export 判定为子命令级，见附录 O）、`tests/webhook_notifier_tests.cpp`（9 例，信封构造 / 原始串降级 / 时间戳 / 禁用与空 URL 静默 / 背压丢最旧 / 失败计数不毒化队列 / 析构冲刷），套件入口 `Run<X>Tests()` 经 `tests/native_tests.cpp` 的 `RUN_SUITE` 挂入 `--detection-rules` 分组。

规则与映射增量：`rules/rules.json` 新增 **EDR-484~490**（总数 476 → 483，max ID EDR-483 → EDR-490；EDR-484/486/488/489 为 ≥75 high/alert，EDR-485/487/490 为 55–74 medium/log 观测带）；`console/technique_config_map.js` 新增 T1114.003 → `mailbox_rule`、T1557.001 → `llmnr_poison`、T1556.008 → `netprovider_persist`、T1555.005 → `password_vault`。既有规则映射补挂：EDR-455（boot/print provider 持久化，`boot_provider_persist_detector` 既有覆盖）的 `mitre_attack` 增加 **T1547.012**（打印处理器）。2026-10-02 映射修正：EDR-455 的 `mitre_attack` 收敛为 **T1547.003 / T1547.012**（时间提供程序 / 打印处理器，与 `boot_provider_persist_detector.cpp` 头注释一致），原误列的 T1542 与 T1547.005（后者仍由 EDR-331 / EDR-375 lsa_package 侧持有）已移除。

## 附录 K. 检测器增量（2026-10-03：ARP 投毒 / 云元数据 IMDS + 账户访问移除规则）

本轮新增两个检测器（均默认关闭、遵循统一管道：检测器打 *_score → 规则用 house regex 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict；命令面取 kCommandLine、脚本面脚本体只入 kScriptBlockText、最后回落 kImage），并补上既有 `account_op` 检测器的 55–74 分带消费者。

| 检测器 | 数据源 | 评分要点 | 规则 | ATT&CK |
| --- | --- | --- | --- | --- |
| ArpPoisonDetector (`arp_poison`) | PROCESS_START 命令行 + 脚本面 | ettercap / bettercap / arpspoof 80（毒化工具面，token 双边界（起始+尾部）：`xettercap` / `myarpspoof` / `arpspoofing` / `ettercapped` 静默，且 `ettercap` 词干不会在 `bettercap` 内误命中而串味工具归属）；`arp -f` / `arp.exe -f` / 引号形 `"C:\...\arp.exe" -f`（大小写不敏感）75（静态 ARP 表加载，投毒前置动作）。`arp -a` / `-d` / `-g`、裸 `arp`、`getmac` 属正常操作静默。去重键 `signal\|tool`（工具档）与纯 `signal`（静态加载档，所有拼写共键） | EDR-493（≥75，high/alert）/ EDR-494（55–74，medium/log；placeholder 档——检测器当前可达下限 75，无信号产出 55–74，保留为未来低档信号的就绪路由） | T1557.002 (Adversary-in-the-Middle: ARP Cache Poisoning) |
| CloudMetadataDetector (`cloud_metadata`) | PROCESS_START 命令行 + 脚本面 | 链路本地 IMDS 端点 85（`169.254.169.254` 八位组边界匹配，`169.254.169.2545` / `1169.254.169.254` 静默；`fd00:ec2::254`；GCP 的 `metadata.google.internal` / `metadata.goog`）；其它云厂商元数据主机 80（`metadata.tencentyun.com` / `metadata.azure.com` / `metadata.oraclecloud.com` 与阿里云 IMDS 地址 `100.100.100.200`，同样八位组边界）；令牌拉取形状 70（`x-aws-ec2-metadata-token` / `metadata-flavor` / `/metadata/identity/oauth2/token` / `/metadata/instance?api-version`，主机被省略时仍可命中）。普通 HTTP 取件与内网命令静默。去重键 `signal` | EDR-496（≥75，high/alert）/ EDR-497（55–74，medium/log） | T1552.005 (Unsecured Credentials: Cloud Instance Metadata API) |

**账户访问移除（T1531，无新检测器）**：既有 `account_op` 检测器（`user/account_op_detector.cpp`，常开）本轮补上 `net user <name> /delete`（70）与 `net user <name> /active:no`（60）两个信号——它们落在 EDR-326（≥75）看不到的 55–74 分带，此前「检测器已打 verdict 而零规则消费」属死信。新增 **EDR-495**（medium/log，`account_op_score` 55–74 **且** `account_op_signals` 命中整 token `account_delete` / `account_disable`）接住；整 token 交替式 `(?:^|,)(?:account_delete|account_disable)(?:,|$)` 使 `account_deleted`、`domain_account_create` 不误命中，也让 `account_create` / `domain_account_create` / `local_group_add` 这些 55–74 信号继续留给后续规则（检测器侧新增 `account_delete` / `account_disable` 信号名与 `net_user_delete` / `net_user_active` 命令类型）。**sub-55 stamp 门收紧（2026-10-03 收敛批次）**：`Verdict()` 的 SUSPICIOUS 下限由 50 收紧为 55，`account_op_*` 字段的 stamp 门改加在**最终聚合分**上——累计不足 55 的组合（50 分 `account_enable` / `net user /active:yes`，35 分 `account_policy_change`，40 分 `password_change`）不再写任何 `account_op_*` 字段；此前 stamp score=50 + verdict=SUSPICIOUS 属零规则消费死信并违反「<55 不写 verdict」房屋契约。55+ 行为不变（EDR-326 的 ≥75 与 EDR-495 的 55–74 均不受影响，50 ∉ 两者分数带）。

新增配置段（`config/edr.config.json`，均默认关闭；`config.cpp` 严格拒绝未知键）：`arp_poison` / `cloud_metadata`（各含 enable / min_score / dedup_window_seconds / state_capacity，默认 false / 55 / 300 / 1024）。

新增事件字段（`user/event_bus.h`，共 8 个）：`arp_poison_score|verdict|signals|tools`（4）、`cloud_metadata_score|verdict|signals|indicator`（4）。

单测：`tests/arp_poison_detector_tests.cpp`（三工具四形态 + 静态表四拼写 + token 双边界负例（含 `arp -fl` 类尾部粘词）+ 正常操作静默 + min_score 门 + 工具/静态去重 + 容量重置 + 生产规则 EDR-493/494 正反例含 50–54 死带与缺字段）、`tests/cloud_metadata_detector_tests.cpp`（13 例，三档端点 + 八位组边界负例 + 正常取件静默 + min_score 门 + 分档去重 + 容量重置 + 生产规则 EDR-496/497 正反例）；`tests/account_op_detector_tests.cpp` 增补 EDR-495 生产规则块（整 token 边界与其它 55–74 信号隔离）。套件入口 `Run<X>Tests()` 经 `tests/native_tests.cpp` 的 `RUN_SUITE` 挂入全量运行。

规则与映射增量：`rules/rules.json` 新增 **EDR-493~497**（本轮批次内总数 483 → 488，max ID EDR-490 → EDR-497；EDR-493/496 为 ≥75 high/alert，EDR-494/497 为 55–74 medium/log 观测带，EDR-495 为 medium/log）；本批次贡献的 ATT&CK 技术为 T1557.002 / T1552.005 / T1531。`console/technique_config_map.js` 新增 T1557.002 → `arp_poison`、T1552.005 → `cloud_metadata`；`console/server.js` 的 `REFERENCE_TECHNIQUES` 增列 `T1552.005` / `T1557.002`（纳入参考覆盖率报告，二者现已由规则覆盖，不再计入 `referenceGaps`）。

> **并发批次合流（同一工作区另一会话）**：`mailbox_delegate`（T1098.002，邮箱委派权限）批次占用 **EDR-491/492** 并新增检测器 `mailbox_delegate_detector.cpp`（config 段 `mailbox_delegate`）；另有两条 55–74 死信补齐 **EDR-498**（`disk_wipe`，T1561.001/.002）与 **EDR-499**（`boot_provider`，T1547.003/.012）。合流后工作区实际值：**492 条规则 / EDR-001~EDR-499 / 242 项技术 / 158 个检测器 / 174 个测试套件 / 286 个配置顶层键（170 个配置段）**，README 事实快照以 `readme_sync_check.js` 重新生成为准。

**验证说明**：`build-rules-closeout-0926` 树重建 `edr` / `edr_native_tests` 两目标零错误；`--detection-rules`、`--gap-only` 与全部 10 个分组 EXIT=0；`edr.exe --selftest` EXIT=0（启用两新段后可见 `[edr] arp poison detector ready` / `[edr] cloud metadata detector ready`）。**全量无参 `edr_native_tests` 在本机环境被一个既有失败阻塞**：`TestResponseDeleteFilePathPolicy` 的 `RemoveDirectoryW(link.c_str())`（目录符号链接删除）断言失败——用未改动的 10-02 旧二进制（`build-oct2/edr_native_tests.exe`）复现同一失败，与本轮改动无关，需在具备符号链接权限的环境下单独复验。

## 附录 L. 检测器增量（2026-10-03 第二批：GPP cpassword / Control Panel 代理执行）

第二批新增两个检测器，同为默认关闭、命令面（kCommandLine）+ 脚本面（脚本本体只入 kScriptBlockText、最后回落 kImage）双平面。

| 检测器 | 评分要点 | 规则 | ATT&CK |
| --- | --- | --- | --- |
| GppPasswordDetector (`gpp_password`) | Get-GPPPassword / Get-GPPAutologon / Get-GPPDomainPassword / Get-CachedGPPPassword 90（一条 cmdlet 枚举 SYSVOL 并打印解密口令，完整窃取链）；gpp-decrypt / gpprefdecrypt 85；词起始边界的 `cpassword` token + 搜索动词（findstr / Select-String / grep / find / type）80（手工 hunt）；SYSVOL 路径 + GPP XML 名（Groups.xml / Services.xml / ScheduledTasks.xml / Printers.xml / Drives.xml / DataSources.xml / Registry.xml）75；裸 `cpassword` token 65（观察档）。`encpassword` / `reencpassword` 因词起始边界静默；`gpresult` / `Get-GPO` / `gpupdate` 属只读正常操作静默（`gpo_abuse` 只占「写策略」面）。去重键 `signal` | EDR-500（≥75，high/alert）/ EDR-501（55–74，medium/log） | T1552.006 (Unsecured Credentials: Group Policy Preferences) |
| ControlPanelProxyDetector (`control_panel_proxy`) | control.exe + `.inf` 85（INF Install 段执行，签名二进制代码执行 / MOTW 绕过）；control.exe + `.cpl` **且路径落在用户可写或远端位置**（UNC `\\`、`\AppData\`、`\Temp\`、`\Users\Public\`、`\ProgramData\`、`\Downloads\`、`\Desktop\`）80（投放的 DLL 载荷）；`Control_RunDLL` + `.cpl` 同位置条件 70（rundll32 shell32.dll 形状）。所有 needle 走词起始边界，`connectwisecontrol.exe` / `mycontrol.exe` 静默；`control.exe main.cpl`、System32 路径的 `.cpl`、`control.exe /name Microsoft.X`、裸 `control.exe` 属正常管理操作静默（**刻意排除**，避免误报系统 applet 打开）。去重键 `signal` | EDR-502（≥75，high/alert）/ EDR-503（55–74，medium/log） | T1218.002 (System Binary Proxy Execution: Control Panel) |

新增配置段：`gpp_password` / `control_panel_proxy`（各含 enable / min_score / dedup_window_seconds / state_capacity，默认 false / 55 / 300 / 1024）。

新增事件字段（`user/event_bus.h`，共 8 个）：`gpp_password_score|verdict|signals|tools`（4）、`control_panel_score|verdict|signals|files`（4）。

单测：`tests/gpp_password_detector_tests.cpp`（14 例，五档 + 词起始边界负例 + 只读策略命令静默 + min_score 门 + 分档去重 + 容量重置 + 生产规则 EDR-500/501 正反例含 50–54 死带与缺字段）、`tests/control_panel_proxy_detector_tests.cpp`（12 例，三档 + 系统 applet 静默 + 厂商同名二进制边界 + min_score 门 + 分档去重 + 容量重置 + 生产规则 EDR-502/503 正反例）。

规则与映射增量：`rules/rules.json` 新增 **EDR-500~503**（总数 492 → 496，max ID EDR-499 → EDR-503）；覆盖 ATT&CK 技术 242 → **244**（新增 T1552.006 / T1218.002）。`console/technique_config_map.js` 新增 T1552.006 → `gpp_password`、T1218.002 → `control_panel_proxy`。

## 附录 M. 检测器增量（2026-10-03 第三批：隐藏本地账户 / 口令策略侦察）

第三批新增两个检测器，均默认关闭。第一个跨**注册表 + 命令**双平面，第二个只占命令 / 脚本面。

| 检测器 | 数据源 | 评分要点 | 规则 | ATT&CK |
| --- | --- | --- | --- | --- |
| HiddenUserAccountDetector (`hidden_user_account`) | REG_WRITE（**双形状**）+ PROCESS_START / POWERSHELL_SCRIPT | 85 = `Winlogon\SpecialAccounts\UserList` 值写入数据 0（快照形状：kRegKey 末段是账户名、kRegValue 是数据），或命令面写出显式零形状（`/d 0`、`dword:0`、`-Value 0`、`= 0`）；75 = 驱动形状（kRegKey 止于 UserList、kRegValue 是账户名、无数据可核验）；70 = UserList 写入非零数据（取消隐藏 / 正常编辑）；65 = 命令面提及该路径但无可辨识零形状。路径按 hive 无关分段匹配（`HKLM\...` 与 `\REGISTRY\MACHINE\...` 等价）。**刻意静默**：其它 SpecialAccounts 子键、仅含 `userlist` 而无 SpecialAccounts 父对、`reg query`（读）、`reg delete`（取消隐藏）。去重键 `signal\|account`（隐藏不同账户分别告警） | EDR-504（≥75，high/alert）/ EDR-505（55–74，medium/log） | T1564.002 (Hide Artifacts: Hidden Users) |
| PasswordPolicyDiscoveryDetector (`password_policy_discovery`) | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面 | 75 = 专用 AD 策略读取 cmdlet（Get-ADDefaultDomainPasswordPolicy / Get-ADFineGrainedPasswordPolicy / Get-ADUserResultantPasswordPolicy / Get-DomainPolicy）；70 = `net accounts /domain`（域策略读）；65 = 裸 `net accounts`（本地策略读）与 `secedit /export`（导出本地安全策略）。**只占「读策略」面**：任何带 setter 参数的 `net accounts`（`/minpwlen`、`/maxpwage`、`/minpwage`、`/uniquepw`、`/lockoutthreshold`、`/lockoutduration`、`/lockoutwindow`、`/forcelogoff`）判为改策略、归 `account_op`（`account_policy_change`），本检测器静默；`secedit /configure` 同样静默。`net accounts` needle 走词起始边界，避免 `tenet accounts` 之类误命中。去重键 `signal` | EDR-506（≥75，high/alert）/ EDR-507（55–74，medium/log） | T1201 (Password Policy Discovery) |

新增配置段：`hidden_user_account` / `password_policy_discovery`（各含 enable / min_score / dedup_window_seconds / state_capacity，默认 false / 55 / 300 / 1024）。

新增事件字段（`user/event_bus.h`，共 8 个）：`hidden_user_score|verdict|signals|accounts`（4）、`password_policy_score|verdict|signals|tools`（4）。

单测：`tests/hidden_user_account_detector_tests.cpp`（13 例，快照隐藏/可见 + 驱动形状 + 命令面两档 + hive 无关前缀 + `reg query`/`reg delete` 静默 + 按账户去重 + min_score 门 + 容量重置 + 生产规则 EDR-504/505 正反例含 50–54 死带与缺字段）、`tests/password_policy_discovery_detector_tests.cpp`（13 例，四档 + 八种 setter 参数全静默 + `secedit /configure` 静默 + min_score 门 + 分档去重 + 容量重置 + 生产规则 EDR-506/507 正反例）。两套件同时挂入全量块与 `--detection-rules` 分支清单。

规则与映射增量：`rules/rules.json` 新增 **EDR-504~507**（总数 496 → 500，max ID EDR-503 → EDR-507）；覆盖 ATT&CK 技术 244 → **246**（新增 T1564.002 / T1201）。`console/technique_config_map.js` 新增 T1564.002 → `hidden_user_account`、T1201 → `password_policy_discovery`。

## 附录 N. 检测器增量（2026-10-03 第四批：MSI 安装包滥用 / 事件日志枚举 + EDR-475 标签修正）

第四批新增两个检测器（均默认关闭、命令面 + 脚本面双平面），并修正一条既有规则的 ATT&CK 误标。

| 检测器 | 评分要点 | 规则 | ATT&CK |
| --- | --- | --- | --- |
| MsiPackageInstallDetector (`msi_package_install`) | msiexec 必须带安装动词（` /i`、`/package`、` /a `）才参与判定：85 = 包来自 URL（http / https / ftp）或 UNC 共享（直接从攻击者基础设施取包，签名二进制代理执行）；70 = 包落在用户可写位置（`\AppData\`、`\Temp\`、`\Users\Public\`、`\ProgramData\`、`\Downloads\`、`\Desktop\`）。Program Files / `Windows\Installer` 下的包属正常部署静默；无安装动词（`/x` 卸载、`/p` 补丁、`/unreg`、裸 `msiexec`）静默；`msiexec` needle 走词起始边界（`xmsiexec.exe` 静默）。去重键 `signal\|package` | EDR-508（≥75，high/alert）/ EDR-509（55–74，medium/log） | T1546.016 (Event Triggered Execution: Installer Packages) |
| LogEnumerationDetector (`log_enumeration`) | 75 = 清单枚举或单日志配置查询**指名防御通道**（Security、Sysmon、Defender、Microsoft-Windows-PowerShell、WinRM、Terminal Services、AppLocker、CodeIntegrity、SMBClient、WDAC）——清日志/关日志前的探路动作；65 = 批量清单枚举（`wevtutil el`、`Get-WinEvent -ListLog ...`、`Get-EventLog -List`）；60 = 未指名防御通道的单日志配置读取（`wevtutil gl`、`Get-WinEvent -ListProvider`）。**只占「枚举清单」面**：`wevtutil clear-log` / `cl` / `sl`（清日志、停日志、改日志配置）属篡改，归 `eventlog_tamper` / `defense_evasion`；`wevtutil qe` 与 `Get-WinEvent -LogName` 是读事件内容而非清单，同样静默。needle 自带子命令（`wevtutil el` / `wevtutil gl`），清日志调用不可能命中。去重键 `signal` | EDR-510（≥75，high/alert）/ EDR-511（55–74，medium/log） | T1654 (Log Enumeration) |

**EDR-475 标签修正（映射纠错，非新规则）**：EDR-475 是既有的「浏览器 Cookie 库窃取」规则（`match` 同时约束 `browser_theft_data_types` 的整 token `cookies` 与 `browser_theft_score` ≥55），但原先携带 **T1552.003**——那是 Unsecured Credentials: Bash History，属 Linux shell 历史技术，与浏览器 Cookie 毫无关系。本轮改为 **T1539**（Steal Web Session Cookie，正是读取 Cookie 罐的准确技术），保留 T1555.003（同检测器的登录数据形状）。**该技术号此前仅此一处携带**，故总技术数守恒（246 → 246）。

新增配置段：`msi_package_install` / `log_enumeration`（各含 enable / min_score / dedup_window_seconds / state_capacity，默认 false / 55 / 300 / 1024）。

新增事件字段（`user/event_bus.h`，共 10 个）：`msi_package_score|verdict|signals|files|sources`（5）、`log_enumeration_score|verdict|signals|tools|channels`（5）。

单测：`tests/msi_package_install_detector_tests.cpp`（13 例，远程/暂存两档 + Program Files 静默 + 无安装动词静默 + 词起始边界与 URL 路径 `/i` 负例 + min_score 门 + 按包去重 + 容量重置 + 生产规则 EDR-508/509 正反例含 50–54 死带与缺字段）、`tests/log_enumeration_detector_tests.cpp`（13 例，三档 + 四种篡改形态与 `qe`/内容读静默 + min_score 门 + 分档去重 + 容量重置 + 生产规则 EDR-510/511 正反例）。两套件同时挂入全量块与 `--detection-rules` 分支清单。

规则与映射增量：`rules/rules.json` 新增 **EDR-508~511**（总数 500 → 504，max ID EDR-507 → EDR-511）；覆盖 ATT&CK 技术 246 → **248**（新增 T1546.016 / T1654；EDR-475 的 T1552.003 → T1539 为等量替换）。`console/technique_config_map.js` 新增 T1546.016 → `msi_package_install`、T1654 → `log_enumeration`。

## 附录 Q. 检测器增量（2026-10-03 第二批：邮箱委派权限 + Webhook SetSink 全覆盖 + 死信规则补齐）

本附录覆盖与附录 K 并发合流的另一批次：新检测器 `mailbox_delegate`（ARP 投毒 / 云元数据 / 账户访问移除的增量行与规则见附录 K，不在此重复）、webhook 外发挂接点改造为 `Alerter::SetSink` 全覆盖、以及两条 55–74 死信修复与一处既有规则映射补挂。全部遵循统一管道（检测器打 *_score → 规则用 house regex 匹配 55+；判定阈值 ≥55 SUSPICIOUS / ≥75 MALICIOUS，低于 55 不写 verdict；命令面取 kCommandLine、脚本面脚本体只入 kScriptBlockText、最后回落 kImage），新检测器默认关闭。

| 检测器 | 数据源 | 评分要点 | 规则 | ATT&CK |
| --- | --- | --- | --- | --- |
| MailboxDelegateDetector (`mailbox_delegate`) | PROCESS_START 命令行 + POWERSHELL_SCRIPT 脚本面（kCommandLine → kScriptBlockText → kImage 回退，覆盖 `powershell.exe -Command "..."` 载体） | Add-MailboxPermission / Add-ADPermission 授予 FullAccess（`-AccessRights` / `-Accessright` 值含 FullAccess，`-User` / `-Identity` 任意次序）85——委托受害者邮箱给攻击者控制的账户是 BEC 核心持久化：不碰密码即可读信并以受害者身份发信（T1098.002）；Add-RecipientPermission `-AccessRights` SendAs、Set-Mailbox `-GrantSendOnBehalfTo`、Add-ADPermission `-ExtendedRights` "Send-as"/"Send As" 三形态合并 80（都等于拿到「以受害者名义发言」的权利，仅 cmdlet 面不同）；Add-MailboxFolderPermission（无论子参数）65。静默面：Get-\*Mailbox\*Permission\* / Get-RecipientPermission / Get-ADPermission 查询、Remove-\*（移除委托是补救不是授予，即便命令文本携带 FullAccess/SendAs）、无授予语义的 `-AccessRights` 值（ReadPermission / ChangeOwner / CreateItems…）、裸 Set-Mailbox（配额 / 显示名维护）与 Set-MailboxFolderPermission（set-mailbox needle 带边界，不会误认 Set-Mailbox）。去重键 `signal\|target`（target 取 `-Identity` 指定的被委托邮箱，`-identity` 全词 needle 防 `-Id <n>` 误认；无 identity 命令共空 target 键，不同 identity 立即重新武装） | EDR-491（≥75，high/alert）/ EDR-492（55–74，medium/log） | T1098.002 (Account Manipulation: Additional Email Delegate Permissions) |

**旗标取值 span 绑定与反引号续行（2026-10-03 收敛批次语义修复）**：授予旗标（`-accessrights` / `-extendedrights` / `-grantsendonbehalfto`）的取值只在「grant cmdlet 出现位置 → 下一个邮箱委派 cmdlet 家族 token」的区间内解析（`RegionHasFlagValue` 只在该 region 内找旗标，取值从不跨语句）——多语句命令里后随 `Remove-*` 携带的 `-AccessRights FullAccess` 不再为更早的 `Add-*` 授予「背书」：`Add-...-AccessRights ReadPermission` 换行 `Remove-...-AccessRights FullAccess` 由误报 85 改为静默；`Remove-...FullAccess ; Add-...FullAccess` 的 Add 区间自有 FullAccess 仍 85；管道边界 `Add-... FullAccess | Remove-...` 的取值落在 Add 区间内，同样仍 85。PowerShell 反引号续行（反引号 + 换行（含 CRLF）+ 下一行缩进）按软空白处理（`TrySkipContinuation` 在值未开始与值中两种位置都消费；孤立反引号后无换行则不动）——`-AccessRights ` 续行后接 FullAccess 现在命中 EDR-491（此前漏报）。

**Webhook 外发挂接点改造（`Alerter::SetSink` 全覆盖）**：`user/alerter.h/.cpp` 新增 `SetSink(std::function<void(const std::string& alertJson)>)` 监听器，`Alerter::OnAlert` 收尾在**文件互斥锁之外**以「与落盘 JSONL 同一行」的告警 JSON 调用 sink（sink 跑在事件消费线程上，其异常由 Alerter 收口：收尾的 sink 调用包 try/catch，首次失败打一条 stderr `[alerter] alert sink threw; further sink errors suppressed`，此后静默但持续计数——`m_sinkFailures`，`std::atomic`——sink 异常不再外泄带垮事件处理，写盘先于 sink 的顺序不变）；`user/main.cpp` 在 webhook notifier armed 之后注册 sink 转发 `WebhookNotifier::Notify`，并**删除**了规则告警回调内的直接 `Notify`。效果：**所有落盘告警——规则告警与 `auto_responder` follow-up 告警（`auto_responder.cpp` 收尾直接调 `m_alerter->OnAlert`，不经规则回调）——现在都进 webhook，且每条恰好一次、不双份**。Reporter / syslog 的告警外发仍只挂在规则告警回调，follow-up 依旧不经这两路：webhook 是唯一全覆盖的告警外发通道。附录 J 中「follow-up 不被 webhook 外发」的旧边界自本轮起作废（其外发面描述以本段为准）。

规则增量：`rules/rules.json` 新增 **EDR-491/492**（`mailbox_delegate_score`：≥75 high/alert、55–74 medium/log，T1098.002，规则侧标注 Persistence / Privilege Escalation）；**EDR-498**（`disk_wipe_score` 55–74，medium/log，T1561.001/.002——死信修复：`cipher /w` 空闲空间擦除 60 分与 PowerShell 卷擦除 70 分是 disk_wipe 可达但此前无规则消费的分值，≥75 已由 EDR-461 告警）；**EDR-499**（`boot_provider_score` 55–74，medium/log，T1547.003/.012——死信修复：boot provider 注册路径下新建 subkey（尚无 DLL 值）70 分此前无规则消费，≥75 已由 EDR-455 告警）。既有规则映射补挂：**EDR-375**（`lsa_package`，LSA 安全包 / 口令过滤器）的 `mitre_attack` 增加 **T1547.002**（Boot or Logon Autostart Execution: Authentication Package，与既有 T1547.005 / T1556.002 并列）。ARP 投毒与账户访问移除的规则（EDR-493/494/495）见附录 K。

映射增量：`console/technique_config_map.js` 新增 T1098.002 → `mailbox_delegate`、T1531 → `account_op`、T1561.001 → `disk_wipe`、T1547.002 → `lsa_package`（T1557.002 → `arp_poison` 与 T1552.005 → `cloud_metadata` 见附录 K）。

新增配置段（`config/edr.config.json`，默认关闭；`config.cpp` 严格拒绝未知键）：`mailbox_delegate`（enable / min_score / dedup_window_seconds / state_capacity，默认 false / 55 / 300 / 1024；`arp_poison` 段见附录 K）。

新增事件字段（`user/event_bus.h`，共 5 个）：`mailbox_delegate_score|verdict|signals|cmdlets|targets`。

单测：`tests/mailbox_delegate_detector_tests.cpp`（13 例，三档授予 + 静默面（查询 / Remove-\* / 非授予 AccessRights / 裸 Set-Mailbox）+ min_score 门 + 去重窗口与零窗口关闭 + 容量重置 + 命令 / 脚本双面覆盖 + `-Id <n>` identity 抽取守卫 + 生产规则 EDR-491/492 正反例），套件入口 `RunMailboxDelegateDetectorTests()` 经 `tests/native_tests.cpp` 的 `RUN_SUITE` 挂入 `--detection-rules` 分组。

## 附录 O. 收敛批次（2026-10-03 第五批：mailbox_delegate span 绑定 + account_op sub-55 stamp 门 + Alerter sink 收口 + EDR-512）

本批为「遗留工单收敛」：无新检测器、无新配置段、无新事件字段；一条新规则 + 两处既有规则注释修正 + 两处检测器语义修复 + Alerter sink 异常收口与新测试套件。两处语义修复的机制说明见附录 K（account_op sub-55 stamp 门）与附录 Q（mailbox_delegate 旗标 span 绑定与反引号续行）小节内的批注，此处不重复。

**规则增量**：`rules/rules.json` 新增 **EDR-512**（high/alert，T1547.010，Persistence）：REG_WRITE **driver/imonitor 形状**的 Port Monitor 注册——`reg_key` 以 `Control\Print\Monitors\<name>` 结尾（裸键路径止于监视器键）且 `reg_value` 恰为 `Driver`（值名）。补齐 **EDR-148** 只覆盖快照形状（`reg_key` 以 `\Driver` 结尾 + `reg_value` 为 .dll 数据）留下的内核面盲区；规则 comments 注明合法打印机监视器（LANMANPRINT）同签名、需按环境调参。规则总数 504 → **505**，max EDR-511 → **EDR-512**；T1547.010 已由 EDR-148 携带，技术总数守恒（248 → 248）。

**既有规则注释修正（match 不变，仅 comments 如实化）**：**EDR-494**（arp_poison 55–74）如实标注为 placeholder 档——检测器当前可达下限 75，无信号产出 55–74，保留为未来低档信号的就绪路由（非阻塞）；**EDR-326**（account_op ≥75）删去失实的「50+ alerted」描述（其正则实为 ≥75），改为正确分工：55–74 的 delete/disable 走 EDR-495，sub-55 不 stamp。

**Alerter sink 异常收口（`user/alerter.{h,cpp}`）**：`OnAlert` 收尾的 sink 调用包 try/catch——sink 跑在事件消费线程上，异常不再外泄（否则会带垮事件处理）；首次失败打一条 stderr（`[alerter] alert sink threw; further sink errors suppressed`），此后静默但持续计数（`m_sinkFailures`，`std::atomic`）。写盘先于 sink 的顺序不变。

**新测试套件**：`tests/alerter_sink_tests.{h,cpp}`（`RunAlerterSinkTests`，6 例：sink 收到与 `alerts.jsonl` 逐字节相同的链哈希行 / 每告警恰一次 / 无 sink 正常 / sink 抛异常被收口 / 写盘先于 sink / sink 替换语义），已注册进 `tests/native_tests.cpp` 两处清单（`--detection-rules` 分组的 `RUN_SUITE` + 全量块裸调用）与 `CMakeLists.txt` 的 `edr_native_tests` 源列表。

**needle 边界权威升级（2026-10-03 晚，覆盖下文各附录的「词起始边界」表述）**：全部命令面工具 needle 的边界匹配统一为 **`HasTokenBounded` token 双边界**——起始边界（串首或前一字符非字母数字）+ **尾部边界**（串尾或后一字符不属于 `[A-Za-z0-9_]`）。尾部拒绝字母/数字/下划线（`nbns_spoofed` / `arpspoofing` / `ettercapped` / `msiexecd` / `net accountsx` / `cpassworded` 类尾部粘词由误命中改静默），接受点号（`.exe` / `.py` / `.psd1`）、空格、引号、路径分隔符、连字符、串尾。已落地：`llmnr_poison` / `arp_poison` 先行收口，同模板对齐并发批次的 `gpp_password` / `control_panel_proxy` / `msi_package_install` / `password_policy_discovery` 四检测器（control_panel 侧 `Control_RunDLLA` / `Control_RunDLLW` 两个真实导出因此补为显式 needle，非导出粘词 `Control_RunDLL2` / `_Legacy` 由尾边界拒绝）。本附录之后新增的命令面 needle 一律交付即带双边界。同批将 `password_vault` 的 keepassxc-cli 导出判定收紧为**子命令级**（export token 须直接跟在 keepassxc 可执行 token 的子命令槽内，`-q export` / `-k <keyfile> export` 经选项跳过仍可达；注释文案里的裸 "export" 词与 `| export-csv` 管道外移分别按截断/复合规则处理），`keepassxc-cli show db  # see export docs` 由误报 70 改 60。

## 附录 P. 持续运行正确性与协作配置（2026-10-03）

- `common/edr_ioctl.h` 定义固定 4 字节终止请求及驱动共用 decoder，拒绝零 PID、空输入和短/长帧；内核查询时才转为 HANDLE。`kill_process.c` 纳入驱动构建源。旧 x64 驱动需同步升级，协议测试不能代表真实加载。
- `user/reporter.*` 使用带 ID 的 pending 与独立 in-flight；容量包含所有未确认项。成功只清所发 ID，失败保留身份，溢出丢最旧 pending；容量 0 明确丢新项。`PostFn` 提供确定性故障注入；默认仍为内存模式；可选 reporter_spool 使用稳定项 ID 与受保护磁盘 backlog。
- `console/incidents.js` 完整验链后回放最多 200000 非空记录。`completeness` 与 `integrity` 独立，发现第 200001 条时四路返回 503 且不暴露部分结果。候选按时间降序、ID 升序排序后限额，HTTP offset 从最新结果开始。四个生产路由 await loadIncidentsAsync：逐行异步验证稳定 descriptor/path 快照，默认上限为 256 MiB 文件、64 KiB 记录、200000 非空记录、50000 独立 incident 状态及 64 条错误详情。资源上限、追加/替换、非法 UTF-8 和断尾均拒绝发布部分结果；同步 export 仅保留兼容调用。
- `user/correlation_engine.*` 使用 128 位随机 engine nonce 加 sequence；旧 `inc-1` 保持可读。随机源或注入 factory 失败不退回碰撞 ID，启动仅停用 correlation，检测继续。
- `edr_rule_lint` 为独立只读 CLI，CTest 包含单元与生产规则；legacy ID 仅精确允许 EDR-003-KILL/EDR-314B 并给 warning，重复和未知后缀仍 error。
- 两适配器各 34 角色，TOML 明确 Luna/high/xhigh；`scripts/agent_config_check.py` 用 tomllib 校验结构、集合、正文和角色 effort，README 门禁消费同一结果。空目录和非法类型不能返回通过；原生角色自动发现需当前环境实际验证。
- `ResponseAuditLedger::State()` 持锁返回 available/pending/writable；WriteFn 支持实际追加/flush 失败注入，写失败后所有 append 入口拒绝延长可能损坏的尾部，只能经成功 Open 重建恢复。readiness 的 `ok/status` 表示观察请求成功，实际 mutation 另检查 audit 可写；历史无 audit 字段仅可观察。
- `AutoResponder` 将真实 action status 与 audit_written 放入独立字段；outcome 失败输出 audit_failed，既成动作不会被重复执行。HTTP 与 playbook 真实 mutation 共用 audit preflight，isolation_status 维持只读。
- `ResponseProcessIdentity` 将 PID/createTime 与 parent PID/createTime 贯穿树计划；Suspend/Resume/Terminate/Wait 使用已验证句柄。PID-only kernel request 的升级回退已暂停；内核 helper 自身用 `ObOpenObjectByPointer` 绑定经检查的对象。对象回调使用 WDK 导入的 PsProcessType/PsThreadType，Parameters 指向联合体，注册要求 object-type 指针。
- `OpenFileForDelete` 返回句柄与该句柄的 FILE_ID，比较预审计身份后以 `SetFileInformationByHandle` 删除同一对象；不使用 MoveFileEx 重启路径回退。已存在的系统根、reparse、hash、自身身份政策继续执行。
- `IncidentStore` 创建时设置 security descriptor，并通过保留的句柄应用/复核 DACL，拒绝保护失败；Windows 可返回 D:PAI，比较只归一化 AI 控制标记，仍检查 protected 与精确 owner ACE。
- `Alerter` 保留禁止 delete-sharing 的文件句柄，创建/重开都验证 owner-only protected ACL；从同一对象重放历史，WriteFile 完整长度与 FlushFileBuffers 成功后才更新序号/hash 并通知 sink。失败实例锁定，需要新实例重新验链；GetWriteStatus 提供错误和计数。单行重放资源有上限，超限拒绝续写。

- `ResponseAuditLedger::Open` 分块扫描保留句柄的历史快照，逐行恢复链和 pending attempt；大账本前段也验证，最近 request ID 窗口有界，旧 ID 超出窗口后不再保证跨重启永久去重。当前仍无账本轮转/外部可信锚点。

## 附录 Q. 重放、补报、恢复与运行诊断（2026-10-04）

- `Event::onConsumed` 是本地内存回调，不进入遥测 JSON。EventBus 在 sink 正常返回或成功语义去重后确认；旧项淘汰、消费异常、无 sink 和未启动即停止时失败确认，回调在队列锁外调用并隔离异常。消费失败清除此事件的 semantic key，不能把后续重试当作已处理重复。Push 的 false 可表示旧项淘汰而新项仍入队，不能据此确认当前项失败。
- `event_log_bookmark.*` 给每个 Event Log 过滤订阅独立 checkpoint；Capture 在 pull 线程记录来源位置，Complete 按 token 连续前缀推进。跨 worker 完成顺序不允许跳过未完成项。新订阅从最旧保留记录开始，错误锁存禁止未来-only fallback；CRC 只检测意外损坏，权限边界不能抵抗已控制运行账户的攻击者。
- `reporter_spool.*` 在叶目录/文件验证当前 token 所有者与 protected ACL，持有目录与独占 lock 句柄；先完整写入并 Flush，再接受队列项，匹配 ACK 才用项句柄删除。失败保留文件并导出状态，容量含在途项。不同 alert/event spool 目录和目的 URL 绑定防止 backlog 意外跨目的地重放；凭据轮换由配置授权，不持久化 API key。
- `HealthHeartbeat::Snapshot` 动态构造 JSON，字符串长度受限且不截断 UTF-8 字符，未启用 reporter 数值为 null。采集器实时快照由各对象同步读取；停止 heartbeat 后再释放采集器/账本/Reporter，避免诊断指针失效。事件计数指入队，不指所有 sink 已耐久落盘。
- `etw_health.*` 通过不可变 session 名称调用 ControlTrace QUERY，独立读取 EventsLost/LogBuffersLost/RealTimeBuffersLost；失败只发布 query status，不用零代替未知。worker-active 独立于 session 是否存在；当前未接入来源明确 unsupported。
- 当前健康实现覆盖 17 个 collector：八个 Event Log 来源（Sysmon、Security、PowerShell、WMI、TaskScheduler、Defender、Privilege、RDP），五个 ETW 来源（proc_etw、net_etw、dns、image_load、named_pipe），以及 driver/file_fallback/net_fallback/proc_poll。`collector_runtime_health.h` 通过原子计数描述实际工作线程、源/API 错误、有效快照、最后成功时间及提交/总线溢出观测；不能由 `events_submitted` 推断无损接收。driver 的 `kernel_queue_dropped` 仅在真实 STATS 出现后发布，同时标注 32 位计数宽度；该数会回绕，不能当作扩展的生命周期累计值。
- checkpoint 的目录 walk 在 load/save/replace 期间保留所有可移动祖先及叶目录句柄，均禁止 delete-sharing；相邻 token 只有已确认时才属于可提交前缀。运行身份、具有配置父目录删除权的主体及进程不运行期间的目录保护属于部署信任边界，owner-only 叶目录不代替父目录治理。
- 目录锁定请求 `FILE_LIST_DIRECTORY`，不能仅使用 metadata/read-control 权限推断重命名受阻。PowerShell collector 通过 reassembler 的 `TryGetFragmentKey` 共用分片资格和容量边界，内容完全相同的有效 tombstone 重复使用独立 receipt；变化或不完整分片仍由分片组管理。
- Reporter 保留启动失败的对象，健康快照输出 `start_failed`；停止进入 `stopping` 后即拒绝入队。`EventReporterUrl` 仅在 URL 路径以 `/ingest` 结尾时追加 `/events`，原样保留查询参数；Config 在启动前拒绝空启用 URL、NUL 与 literal fragment。
- durable ACK 删除失败保留原在途项、锁存 spool 失败并将 worker 状态设为 `worker_failed`，新入队被拒绝。`ReporterSpoolOptions::beforeAcknowledge` 仅供确定性故障测试，false/异常可拒绝 ACK，true 仍须执行真实句柄删除，不能绕过删除成功条件。
- `IncidentStore` 写入与 OS flush 使用已验证保留句柄，失败锁存；GetWriteStatus 包含 open/writable/truncated/writeFailures/dropped/sequence/error。每实例 cap 达到时 capacity_reached，实际拒绝后 truncated；新实例完整重放旧链并重新计算本实例额度，没有轮转。
- `QuarantineExecutor::Restore` 仅从 sourceRequestId 查 V2 DPAPI 元数据，恢复原路径/DACL，验证 volume/file ID/size/hash、目录/reparse/系统路径策略，不覆盖现有目标。durable attempt 后按目的目录句柄相对 rename，继续在同一文件句柄恢复 DACL；后者失败保留受限权限并报告 partialRestore，禁止不安全路径回滚。审计绑定 sidecar SHA-256。DPAPI 使用 CRYPTPROTECT_LOCAL_MACHINE，不是受信 producer 的签名；同权限主体可以重新保护内容，F20 外部信任根仍待接入。
- 恢复通过同步文件句柄调用 `NtSetInformationFile(FileRenameInformation)`，目标由已验证的目录句柄和单个叶名称指定，禁止替换。导出缺失、失败或异常 pending 状态均拒绝成功确认；不用完整目标路径重新解析绕过目录绑定。依据：[Microsoft NtSetInformationFile](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationfile)。
- `console/deployment_security.*` 区分 production/development，生产密钥不能用共享回退值；支持直接 HTTPS PEM/TLS1.2 或数字 loopback TLS 代理契约，trust proxy=false。`deployment_security_live.test.js` 使用公开测试证书进行真实受信 CA 握手、角色鉴权及不受信拒绝，测试私钥不得用于部署。

接口依据：[Microsoft ControlTraceW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-controltracew)，[Node 24 HTTPS](https://nodejs.org/docs/latest-v24.x/api/https.html)、[TLS](https://nodejs.org/docs/latest-v24.x/api/tls.html)（Context7 校对）。真实驱动加载、生产 TLS 代理和 Event Log 清空/轮转需环境验收，不用源码单测替代。

### 健康 JSON 与消费确认组合验证（2026-10-04）

`health_heartbeat.cpp` 的 `BoundedValidUtf8` 先保留最多 4096 字节的完整码点前缀，再以 `MultiByteToWideChar(CP_UTF8, 0)` 将非法序列替换为 U+FFFD，使用 `WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS)` 返回严格 UTF-8。替换导致扩张时再按码点裁到 4096 字节；随后交 `jsonlite::escape`，显式长度保留嵌入 NUL 并将其编码为 `\u0000`。只改健康输出的局部转换，不改变共用 JSON parser。专项验证 256/257 组件、64/65 计数边界、null/未知、诊断抛错、双 Reporter 故障隔离、非法序列替换及控制字符往返。

`telemetry_delivery.h/.cpp` 将 `main.cpp` 私有 Dispatch 的顺序提取成 `DeliverTelemetryEvent`：有事件 Reporter 时先序列化并入队；非 `ReportOnly` 事件继续交 RuleEngine；Reporter 拒绝后在检测完成时抛错，由 EventBus 产生负消费 receipt。规则回调异常亦拒绝 receipt。`EventLogBookmarkTokenGroup` 逐 token 完成，store 仅推进连续完成前缀。`telemetry_delivery_integration_tests` 使用实际 Reporter、受保护 spool、EventBus、规则引擎和 bookmark store，仅以 fake WinEvt API 提供合成事件；验证分组 `ReportOnly`、容量拒绝、检测异常和启动失败。阻塞 PostFn 有 RAII 释放，临时根目录必须独占创建成功才能清理。

两组已进入 native 聚合及 CTest：`edr_health_snapshot_tests` / `edr_telemetry_delivery_integration_tests`。转换契约经 Context7 与 [MultiByteToWideChar](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-multibytetowidechar)、[WideCharToMultiByte](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-widechartomultibyte) 官方文档校对。


## 附录 R. IOC 实例隔离、服务快照与有界狩猎（2026-10-04）

- `threat_intel_detector.cpp/.h`：IPv6 用 `InetPtonA/InetNtopA` 规范化，feed 判重与 `NET_CONNECT` 用同一转换。mapped IPv6 不转入 IPv4 命名空间；C 字符串转换前拒绝嵌入 NUL。状态 key 用长度前缀编码 PID、端点和精确创建时间或来源限定的 opaque identity；仅 PID 和空来源 opaque 无跨事件状态。精确身份清理同 PID/端点的旧状态，容量/过期沿用现有策略。测试由 `--threat-intel` 与独立 CTest 注册执行，并包含原生聚合。
- `collector_service.cpp/.h`：`ServiceCollectorSnapshot.complete` 区分完整（可为空）与失败/部分枚举，256 KiB 页按 resume handle 遍历，页数/总服务数量有界，任何失败不 diff。初始完整配置建立基线，后续比较已确认的启动类型及路径；`TrackedService` 在配置失败期间保留 last-known 元数据，首次 unknown→known 不误报。`CollectorRuntimeHealth` 加 `config_query_errors/config_unavailable_services`，最新 `source_error` 优先于旧 `config_degraded`，显式停止为 `stopped`。默认 factory 签名保持；注入采样 overload 供独立测试，不增加产品配置。
- `console/process_hunt.js`：Map 精确定位 root，最多扫描 20000 个 process 和 20000 条 event；父子关系使用同 sourceId 的规范键，不猜 PID。迭代 BFS、稳定排序、循环检查及节点/深度/事件数量上限，节点与事件各有 2 MiB 字节预算。字节预算优先保留最近事件，再恢复升序。`completeness.scope=retained_window`，扫描/遍历/字节截断或循环均给具体 reason，不能证明保留窗口之前的历史。
- 控制台 `GET /api/process-hunt` 需要 read 鉴权，参数 `processKey/maxNodes/maxDepth/eventLimit` 严格验证；响应为平面 nodes、events、扫描计数、truncated/reasons/completeness。`console/mcp/src/tools.mjs` 的 `edr_process_hunt` 复用只读 client 与参数验证并原样转发完整性。既有树/timeline API 保持兼容。具体优先级、工作代理定义、验证结果和余项见 [增量扩展记录](docs/EDR_VALUE_EXPANSION_2026-10-04.md)。

### IOC 文件热更新与回退（2026-10-05）

`ThreatIntelDetector` 构造函数增加可选 `reloadPollSeconds` 参数；`Config::threatIntelReloadPollSeconds` 对应 `threat_intel.reload_poll_seconds`，严格接受整数 0–86400，默认 0。`Enrich` 在消费者线程按 `GetTickCount64` 限频，仅对 `Inspects` 白名单事件检查；空情报也先检查再返回，因此开启轮询时可从启动缺失/损坏恢复。`main.cpp` 此时保留 detector 与 dispatch 指针；轮询关闭则保持启动装载失败禁用的行为。没有独立线程，无事件时不轮询。

`ReadFeed` 有界读取最多 4 MiB，再用 BCrypt SHA-256 对同一份缓冲区计算内容指纹。`ApplyIndicators` 完整校验非空指标集，在局部 vector 与四个 pointer index 中构造候选，最后通过 swap 一起发布。失败不改变已生效的名称、指标、索引或进程累计状态；成功清空旧累计状态。显式 `LoadIndicators` 与 `ReloadIndicatorsIfChanged` 均遵守这一契约，显式装载失败不会将正在观察的路径重定向到另一个文件。

缓存最后处理的内容指纹及其解析错误，与最后报告的读取错误分别保存；相同无效内容不重复解析，文件恢复为此前有效内容时可清除临时读取错误。文件指纹和 JSON 来自同一次读取，避免两次打开读取不同版本；运营侧建议以临时文件写完再替换，减少原位更新期间的不完整读取。4 MiB 是输入字节上限，不是情报来源可信度或外部签名验证。

`tests/threat_intel_detector_tests.cpp` 的真实临时文件回归包含失败保留、更新清空旧证据、同大小/mtime 内容替换、空/超限拒绝、读取故障恢复、自动启动恢复与配置边界。独立 `edr_threat_intel_reload_tests` 目标和同名 CTest 使用 `threat_intel_reload_test_main.cpp`，同时沿用原生聚合及 `--threat-intel` 分组；临时文件在测试退出时清理。

### CIDR IOC 索引与评分（2026-10-05）

`ThreatIntelDetector::ApplyIndicators` 接受 `ipv4_cidr` / `ipv6_cidr`。`ParseCidrKey` 严格校验地址与前缀长度，使用 Win32 `InetPtonA` 获取网络字节序地址，并由 `PrefixKey` 清除主机位；二进制键为「1 字节前缀长度 + 4/16 字节网络地址」，键长隔离 IPv4/IPv6，部分字节掩码支持 `/25`、`/65` 等前缀。同一类型的等价网段按规范化二进制键拒绝重复；`/0`、`/32`、`/128` 有明确定义。嵌入 NUL、带端口/zone 的地址、带符号或前导零的前缀均无效。

`Indicator::isCidr` 决定将 `value` 作为规范化文本还是二进制前缀键。新的 `m_byCidr` 与其 owning vector、精确索引共同在全量校验后 swap；失败保留上一版全部索引，成功清空 `m_states`。`Enrich` 对网络事件先查精确地址，再按前缀从短到长查所有网段，最多 33 次 IPv4 / 129 次 IPv6 哈希查找，不逐条扫描 feed。命中输出次序稳定，保留全部重叠 IOC 的 ID/来源/置信度。

两种网段类型的内部 `IndicatorType` 和输出 `threat_intel_ioc_types` 仍归入 `ipv4` / `ipv6`，单类基础分 65。精确地址与网段不会制造额外类别奖励；`ProcessState::peakScore` 仅保存最高基础分，每次按类别位图重新计算奖励，避免重复网络事件把 80 分逐次抬到 95/100。既有 EDR-440 无须新增规则即可告警，哈希联合证据仍可命中 EDR-439；默认关闭且不新增响应动作。

回归位于 `tests/threat_intel_detector_tests.cpp`：真实 feed 装载 + CIDR/映射地址边界、非法/重复输入、重叠证据、重复评分及跨地址族热更新。独立测试目标额外链接 `user/rule_engine.cpp`；CTest 传入生产规则绝对路径，`RunThreatIntelCidrRuleTests` 检查 EDR-440 正反例与 EDR-439 联合证据，回调仅收集告警，不执行响应。


### 进程别名的独立生命周期（2026-10-06）

`CorrelationEngine::m_identityAlias` 使用完整的 `ProcessIdentityKey` 作键，值为 `ProcessAlias{strongKey,lastSeen100ns}`，防止相同 opaque token 在另一端点或来源触发错误的身份冲突。活跃别名数受 `m_stateCapacity` 限制；新别名入表前淘汰最后强证据最旧的一项，同时间按键排序。`PurgeExpired` 独立清理超出窗口的别名，即使其 incident 仍被其他实体续期；淘汰/过期同步删除 `m_entities` 中对应 alias key。部分身份和父进程引用不延长强证据有效期。冲突产生的 `m_blockedEntities` tombstone 仍保留至重启，容量淘汰不会解除身份阻断。

`Observe` 与 `FlushExpired` 维护单调的 `m_latestTime100ns`，以此清理窗口；超出窗口的迟到事件返回空 annotation，禁止重新学习旧别名。窗口内乱序事件继续计数，incident、stage 和索引的 last-seen 取最大值，incident/stage 的 first-seen 取最小值。回归涵盖容量、独立过期、迟到事件、强证据刷新与跨端点/来源的同名别名。

## 附录 S. 分发延迟观测、triage 诊断包、Incidents 页与死键治理（2026-10-05）

### S.1 EventBus 分发延迟观测（`user/dispatch_timing.{h,cpp}` + `user/dispatch_timing_scope.{h,cpp}`）

对 `EventDispatchSink::OnEvent`（main.cpp 内联检测管道）的完整耗时做逐事件类型观测。双层设计，职责刻意分离：

- **计时层 `DispatchTimingScope`（RAII）**：在 sink 入口构造，析构（正常返回或栈展开）时用 `QueryPerformanceCounter` 差值换算微秒交给记账层；析构不抛异常，sink 抛出的异常原样传播且耗时仍被记录。null 或 disabled 的 `DispatchTiming` 下 Scope 不做任何时钟读取；内部含 steady_clock 回退路径。
- **记账层 `DispatchTiming`**：自身不计时，只接收 `RecordEvent(type, elapsedUs)`（调用方负责 QPC 测量——计时契约写在头文件注释）。逐事件类型累计 count / total_us / max_us / slow_count：64 个直索引槽覆盖类型 0..63（当前 `EDR_EVT_*` 最大 58，见 `common/edr_event.h`），类型 ≥64 折入 `other` 聚合桶而非丢弃。单写者契约：仅 EventBus 消费线程调用 `RecordEvent`；所有计数 `std::atomic`，健康线程的读取是最终一致快照（槽内各值允许彼此中间态，不撕裂）。
- **慢分发分类与告警**：单次分发严格大于非零 `slowWarnUs` 时先增加槽内 `slowCount` 和全局 `m_slowEvents`，再限频 stderr 告警。冷却跨类型共享，0 = 不限频；`m_slowWarns` 仅计实际日志，`m_slowEvents` 计全部超阈值事件。阈值为 0 时两者均不增长，但正常耗时统计仍生效。
- **健康心跳暴露**：main.cpp 在健康回调调用 `SampleDispatchTimingHealth()`，生成独立 `HealthComponent`（`name="dispatch"`）。采样器有效时 state=running，`AppendCounters()` 的十进制值转换成 uint64；null 或 disabled 时 state=disabled、`countersAvailable=false`，不输出假零。通道预算为 6 个数字前缀汇总键（`dispatch.00_total_events` / `01_tracked_types` / `02_slow_warns` / `03_omitted_types` / `04_slow_events` / `05_slow_threshold_us`，字典序恒排最前）+ 活跃 `other` 桶 + 按 max_us 降序的最慢直索引类型明细（`dispatch.T16.{count,total_us,max_us,slow_count}`）；最多输出 62 键。最多展示 14 个桶，存在 other 时包含 13 个直索引桶；剩余类型计入 `03_omitted_types`。组件不可合并到共享 counters map，以免耗尽宿主的 64 键预算。
- **配置接线（2026-10-07）**：`health.dispatch_timing` 对应 `Config::healthDispatchTimingEnable` / `healthDispatchSlowWarnUs` / `healthDispatchWarnCooldownSeconds`，默认 true / 50000 / 30；只有 health 和计时开关同时开启才构造采样器、绑定 sink 指针。阈值与冷却分别严格校验整数范围 0–60000000 / 0–86400；配置事务沿用 `LoadConfigFile` 的 candidate 发布，失败不改变已应用配置。计时关闭时消费线程无 QPC 读取。
- 测试：独立 CTest 目标 `edr_dispatch_timing_tests`（原记账/Scope 测试加真实 config/parser 与健康组件生成器），21 组，新增冷却期间的全部慢事件、阈值关闭、嵌套配置接线、旧配置默认值、数值边界/独立关闭、20 个非法配置及原子回退、显式 disabled 健康状态、数值化指标和 64 键预算；保留统计、多类型、限频、异常展开及并发计数回归。

### S.2 triage 诊断包（2026-10-07 安全收尾）

`user/triage_pack.{h,cpp}` 已通过 main.cpp 的 `--triage --out <本地目录>` 一次性入口接入；在启动采集器前退出。入口先加载指定配置，失败直接退出，随后应用 `--rules`；输入取有效配置的规则、告警、incident 和响应审计路径，固定导出 `config.json`、`rules_summary.json`、三份 `*.tail.jsonl`，最后生成 `manifest.json`。

- 配置默认脱敏：全部字符串值（含 URL、未来字符串选项）和 credential/key/password/token/secret/pin 命名字段替换为 `[REDACTED]`，保留其余结构及数字/布尔开关。配置解析失败、非对象或嵌套超过 64 层拒绝导出；没有原文回退。输出不用于还原配置。账本仍可能含敏感证据，分发前需审查。
- 目录绑定：解析本地盘路径、逐级持有无 write/delete sharing 的目录句柄，按打开对象检查 directory/reparse 属性；拒绝 UNC、设备路径、ADS、根目录和重解析祖先。新建目录和所有输出使用受保护的 owner-only DACL；不修改既有目录 ACL。允许既有账本目录，但拒绝非输入文件以及大小写不敏感的输出名或 `.tmp` 冲突。
- 文件绑定：`CREATE_NEW`、独占句柄、`fflush` + `FlushFileBuffers`，保持同一句柄经 `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=false)` 改名直至全部导出完成。错误清理使用已创建对象的 `FileDispositionInfo`，不按路径删除外来文件；manifest 最后 OS flush/rename，无 manifest 的目录不应作为成功导出使用。
- 尾窗默认 1000 行，接受 100–100000；双遍流式扫描受每份文件打开时尺寸约束，追加不进入此次窗口。超 16 MiB 的行整行省略，避免导出损坏 JSON 片段；末行无换行时补换行。config/rules 整体读取上限 64 MiB。跨文件并非一致快照，同文件并发原地改写/截断仍需在停止代理后重做采集。
- manifest v2：保留每项 `sha256/bytes/lines/missing`，新增 `config_redacted`、`scope=per_file_snapshot_tail`、`source_lines/omitted_lines/status/reason`；未配置、不存在、不可读各有原因，尾窗和超长行明确 `partial`。哈希针对实际导出内容，本地哈希不提供外部真实性锚点。
- 库级 `dryRun=true` 只读取/计数/哈希并打印计划，不写输出目录；现有 CLI 未暴露该开关。独立 `edr_triage_pack_tests` 与原生 `--triage-pack`/全量入口保留调用；20 组覆盖秘密脱敏及原配置不变、畸形/深配置拒绝、已有临时/目标保护、真实 junction 祖先拒绝、owner-only protected DACL、失败对象清理、尾窗/长行边界和独立 SHA-256 校验。
- CLI 回归：`tests/triage_cli_tests.py <edr.exe>` 含 5 个真实程序场景；配置路径与规则覆盖、秘密与哈希、源文件保留、已有包/坏配置/缺参数拒绝。CMake 检测 Python 时注册 `edr_triage_cli_tests`，当前验收树实际运行。
- Win32 契约参考：[CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)、[FILE_RENAME_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info)。

### S.3 控制台 Incidents 页（`console/public/incidents.js` + index.html 接线）

纯只读标签页，消费既有四个 incident 路由（全部 read 鉴权，`request()` + `X-API-Key: readKey`），不调用任何 mutation 端点（后端也不存在 incident 变更路由）；处置动作留在 Alerts / Response 页：

- `GET /api/incidents/summary` → 统计卡（total / open / closed / maxScore / bySeverity / tactics / malformed / source / integrity）；summary 路由拒绝一切查询参数，必须裸调。
- `GET /api/incidents?limit&offset&severity&state&host&tactic&q&min_score` → 列表（页大小 100，服务端 clamp 到 `LIMITS.queryLimit`=1000；offset 从最新结果起算）。
- `GET /api/incidents/:id` → 详情模态（含 stages 阶段列表）。
- `GET /api/incidents/:id/graph` → 攻击链纵向列表（nodes 为按首次目击排序的阶段，edges 为战术衔接）。

数据流约定：记录形状归 `console/incidents.js`（原生侧回放库）所有，页面消费 `normalizeIncident` 归一化结果；JSONL 为"后写覆盖先写"，回放侧顺序读完整文件、同 id 取最后一条定 state。`firstSeen100ns` / `lastSeen100ns` 是原生 FILETIME 100ns tick（1601 epoch），页面换算 JS epoch ms 展示。四路查询在 `incidents.jsonl` 损坏 / 不可读 / 重放受限时一致返回 503 `{error, integrity[, completeness]}`，404 / 400 同带 integrity 字段；页面把 integrity 状态拼进错误提示。

### S.4 配置死键治理（11 键，accept-but-not-consumed）

`config.cpp` 对确认无消费者的键在解析时（键仍被接受、赋值进 Config 字段并受边界校验，行为不变）打启动 stderr 注记 `[edr-config] note: <key> is accepted but not consumed ...`，让运维直接从启动日志看到"配置没起作用"：

| 死键 | 原因 / 有效替代 |
| --- | --- |
| `accessibility_hijack.dedup_window_seconds` | 检测器内置去重，无窗口参数 |
| `accessibility_hijack.state_capacity` | 检测器使用固定状态容量 |
| `golden_ticket.min_score`、`hidden_artifacts.min_score`、`input_simulation.min_score`、`wifi_cred_theft.min_score` | 检测器 ctor 无 min_score 门；生效的是 55+ house band |
| `golden_ticket.dedup_window_seconds`、`hidden_artifacts.dedup_window_seconds`、`input_simulation.dedup_window_seconds`、`wifi_cred_theft.dedup_window_seconds` | 有效键是同段的 `window_seconds`（才真正喂给检测器） |
| `auto_response.enable_kill` | 自动终止的真实门控是 `response_channel.enable_process_termination` |

### S.5 其他接线

- `user/dns_etw_parser.{h,cpp}`（并发会话交付的 DNS ETW 解析器）补进 CMakeLists 的 `EDR_USER_SOURCES`；解析器计数 9 → 10。

## 附录 T. 遥测与行为状态边界收尾（2026-10-07）

### T.1 Security 订阅与 DNS provider 契约

`security_log_subscription.h` 暴露排序的 21 个 `kSecurityLogEventIds` 和缓存结构化 XML `SecurityLogSubscriptionQuery()`；`collector_security_log.cpp` 的真实 `EvtSubscribe` 使用此查询。Windows 要求超过 20 个表达式时使用结构化查询，此处拆成三条 Path=Security 的 Select，每条至多 10 个 ID 条件。`RunTelemetryContractTests` 核对外层结构、selector 大小、无重复选择及 uint16 全空间，与真实 `ParseSecurityLogXml` 的接受集合对照，防止解析能力与生产订阅分离。

`collector_dns.cpp` 的 `OnEventRecord` 通过有界 `TdhGetPropertySize/TdhGetProperty` reader 调用 `ParseDnsEtwEvent`。每属性最多 64 KiB，名称最多 1024 UTF-16 code units，结果最多 16384；要求唯一尾部 NUL、有效 UTF-16 和 UInt32 数值宽度，异常/失败不发布半成品 Event。按已核对的本机 provider 模板支持 3008/v0、3009/v0–v2，其余版本拒绝。

两类记录均为 `DNS_QUERY`、source=`dns_etw`、时间来源=`etw_system_time`；附 `dns_event_id/dns_event_version/dns_provider_pid/dns_pid_provenance/dns_phase`。3008 为 completed，携带 `dns_query_type/dns_query_status/dns_answers`（属性存在时）及名称统计；3009 为 started，v1/v2 的非零 ClientPID 成为 Event.pid，写入 `source_pid`，否则使用 event header PID。镜像查询针对最终归因 PID，不能据此声称异步到达时的进程创建时间已可靠绑定。

3009 的 `ReportOnly` 通过 `DeliverReportOnlyEvent` 在 `EventDispatchSink::OnEvent` 入口转发并返回，位于 process tree、全部 enricher、规则与响应之前；正常上报失败仍抛异常，让 EventBus receipt 报告失败。开始事件不会进入状态累计；完成事件沿用正常分发。纯解析、真实 Reporter 注入传输与状态组合测试接入独立目标及 native 全量入口。

### T.2 进程链身份与冲突容量

LOLBin `ParentKey` 优先解析非零 `pid@creation`，要求已知 PPID 一致；opaque parent 仅接受 Sysmon/ETW 作用域，拒绝空身份、裸 PID、pid: 与 wmi/ 形式。状态按父实例保留，distinct child basename 决定计分；子进程 PID 不再作为父链键的一部分。子项过期后 `lastFlaggedCount` 随存活项数下降，允许新一轮阈值跨越。

AttackChain `InstanceKey` 使用端点 + 精确 PID/创建时间，或同端点/可信来源/PID 的 opaque identity。精确形式无需 producer 一致；无可靠身份不累计。PROCESS_STOP 纳入 `Inspects`，只删除命名实例；弱 PROCESS_START 清理同端点旧 PID 状态。EDR-134/299 回归直接加载生产 rules.json。

访问 AttackChain 实例时独立检查 last-seen 窗口，不能仅依赖节流的全表清理；窗口外证据重建状态。两个链检测器拒绝比对应实例最新证据早超过窗口的事件，窗口内乱序事件不回退 last-seen。弱 PROCESS_START 不清理时间晚于自己的实例；过旧证据不改变状态或输出累计分数。回归覆盖两次全表清理之间的过期、窗口边界与乱序，不将未来收到的证据时间倒写。

`CorrelationEngine::m_blockedEntities` 的永久冲突 tombstone 达到 state_capacity 时设置 `m_opaqueAliasesDisabled` 并记录一次 stderr 诊断；后续不学习 opaque alias，也不通过 opaque self/parent entity 合并。集合不会持续扩张，旧阻断也不会因容量淘汰失效；精确进程键与其他实体仍可使用。恢复 opaque 关联需要重启，避免忘记冲突后错误合并。

### T.3 EventBus 一致快照与健康字段

队列项保存 Event 和 steady_clock 入队时间；`SnapshotStats()` 持有总线互斥锁一次复制容量/队列/计数/在途状态，`oldestPendingMs` 只测队首排队时间。总线只有一个消费者，`inFlight` 为 0 或 1，pending 不含在途项，高水位不超过队列容量。回调在锁外执行，允许 receipt 回调读取快照。

overflowDropped 含零容量拒绝及满队列淘汰；consumerFailed 含缺少 sink 和 sink 异常；abandoned 计未启动消费线程时 Stop 清掉的待处理项。三者构成 dropped。consumed 含正常 sink 成功和语义去重成功；deduplicated 是其子集。失败事件会从语义去重缓存撤回，允许源重投。

`HealthHeartbeat::Snapshot` 一次取样输出原有 `bus_pending/bus_dropped` 及 `bus_capacity/bus_high_watermark/bus_in_flight/bus_overflow_dropped/bus_consumer_failed/bus_abandoned/bus_consumed/bus_deduplicated/bus_oldest_pending_ms`。无总线时全部为 null。独立 `edr_event_delivery_tests` 与 `edr_health_snapshot_unit_tests` 覆盖阻塞 sink、溢出、异常、无 sink、去重/失败重投、停机弃置、锁外回调、源时间异常及 JSON 边界。

## 附录 U. Bulwark 离线分析适配（2026-10-09）

`ObfuscationDetector::Finding` 新增 `hardSignal`。重复 `[char]`、反引号及多种脚本构造组合提供结构性证据；高熵、Base64 长块及符号比例仅提供统计证据。评分仍取最高单项；75+ 的 malicious 要求 hardSignal=true，soft 单独为 suspicious。编码参数改为完整参数匹配。Stamp 写入 `obfuscation_hard_signal` 字符串，软/结构证据的去重键分开，展示的 `obfuscation_text` 仍为原文本前缀。

`DnsBeaconDetector::Enrich` 先检查 DNS_QUERY，再调用无状态域名分析。DomainLabel 验证有界 ASCII 主机名、排除 IP/反向查询/被分析的 punycode 标签，并以有限国家后缀规则选择主标签；AnalyzeDomain 对标签熵、元音、辅音串、数字转换和长度组合评分。55+ 写 `dns_dga_score/signals/label`，没有 image 也可输出。随后保留既有频率累计；熵解析改为完整、有限且 <=8 的数值。旧状态仍按安静期过期，不能描述成严格滑动窗口。

字段在 `event_bus.h` 统一命名，沿现有 main 的 Enrich、RuleEngine、AlertToJsonLine/EventToJsonLine 路径传递。EDR-411/412 的 type 分别为 PROCESS_START/POWERSHELL_SCRIPT，score>=55 且 hard_signal=true；新增 EDR-513（T1027）记录软混淆，EDR-514（T1568.002）记录 60+ DGA。新规则 action=log / severity=low，不发出响应指令。启用仍用 obfuscation/dns_beacon 原开关，默认 false。

独立 `edr_bulwark_feature_tests` 运行正反例、生产规则、原 obfuscation/DNS 套件及真实 EventBus → 两检测器 → 生产规则 → AlertToJsonLine 集成；原生生产规则测试同步门控和类型分离。实现选择与限制见 [适配记录](docs/EDR_BULWARK_PORT_2026-10-09.md)。

IOC 测试 `FeedFileCleanup` 独占进程临时目录，WriteFeed 在该目录生成路径；missing-feed 删除名称时，其他测试进程不能取得同一完整路径。同叶名称、独立目录的替换/清理回归验证存活 feed；析构只 DeleteFile 已记录路径并 RemoveDirectory，不递归删除。最终全量 CTest（parallel=4）39 通过、1 权限项跳过，新功能专组及角色/控制台/MCP 门禁通过。
