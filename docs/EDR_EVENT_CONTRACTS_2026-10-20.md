# 原生日志契约、关联身份与 Syslog 健康

本阶段在现有 EventBus → Enrich → RuleEngine 流程补齐四处已启动的工作。先检查已有能力、未提交变化、源码/规则/测试与近期交付记录，优先修复实际丢失的证据，再接入现成 FILE_DELETE 消费链。没有新增外部依赖或自动响应动作。

## 优先级和实现边界

| 工作 | 价值及成本 | 修改边界 |
| --- | --- | --- |
| Security 原生字段 | 高价值、低成本；现有检测器的真实输入被丢失 | security_log_parser、专属测试、旧测试样例 |
| 提权关联可靠性 | 高价值、中成本；阻断 PID 重用误关联并执行状态上限 | privilege_escalation_detector、专属测试 |
| Syslog 可观测性 | 高价值、中成本；初始化失败和发送丢失要可见 | syslog_forwarder、heartbeat、main、专属测试 |
| Sysmon 文件删除 | 高价值、低成本；复用已有类型与 HistoryTamperDetector | sysmon_parser、进程树观察边界、专属测试 |

原工作区有大量未提交变更；初始状态、binary diff、1,094 个文件哈希及本轮修改文件的原始副本保存在 `build-edr-expand-20261020-01a15457/`。使用独立 Release 构建树。用户要求停止子代理后，由主代理直接完成代码和验收，没有继续派发。

## Security 原生字段

| ID | 处理 | 证据边界 |
| --- | --- | --- |
| 4697 | `ServiceFileName` → `service_image_path`，完整保留服务命令行 | `ImagePath` 不作为该事件的别名；缺原生字段则不虚构路径 |
| 4616 v1 | `PreviousTime/NewTime` UTC xs:dateTime → 原有 100ns 字段 | 支持无小数或 1–9 位小数；超过 7 位截到 100ns；非法日期、偏移/尾随文本拒绝 |
| 4672 | `SubjectUserName/DomainName/Sid/LogonId` → 规范账户与会话字段 | 保留原主体、`LOGON_ELEVATED`；会话被赋予权限不代表某进程使用权限 |

时间转换复用 `xml_util.h` 的转换函数，先验证年月日、时分秒并通过 Windows 时间往返核对 Gregorian 日期。原有十进制及 `0x` FILETIME 输入继续兼容。4616 v0 分离的本地化日期/时间字符串不在本阶段的新增转换范围，避免猜测日期区域格式。

三种事件均不把 System/Execution 的提供方 PID 当作行为 PID。4697 v1 的客户端元数据也没有被提升为经过验证的进程实例。4672 继续是 LOGON，不转换为 PRIVILEGE；EDR-198 只修正文案，其匹配谓词和动作不变。

本机 `Microsoft-Windows-Security-Auditing` provider 模板已只读保存为 `security-provider-templates.json`。契约同时核对微软 [4697](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697)、[4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)、[4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616) 文档。

## 提权关联

`PrivilegeEscalationDetector` 保留 `priv_esc_*`、原分值与 EDR-319。只对可评估事件工作，采用与既有 DoH/LOLBIN 相同的强身份和长度编码范围约定，使用 STL 管理状态：

- 键含 endpoint、source、PID 及 PID+创建时间或非零标准 GUID；空/冲突来源、非法端点、弱身份和 PID=0 不建立关联。
- 缺可靠身份时只写当前单事件分数；不从另一进程或另一来源借用历史信号。
- 零时间、超过墙钟五分钟的未来、创建时间晚于事件、同实例乱序不推进状态；各信号独立按配置窗口过期，窗口边界不包含旧信号。
- 插入前执行容量上限，移除最久未见的实例；不清空整张表。淘汰可能降低关联灵敏度，不代表监控完整。
- Sysmon 7 用 `image` 作为宿主、`target_image` 作为 DLL；Sysmon 10 用规范化 `granted_access`；Security 特权源用 `privilege_list`。其他既有来源沿用其字段契约。
- 权限名按完整 token 比较；访问掩码按完整 UInt32 十六进制验证。空 DLL 路径不生成侧载信号。

主机进程 basename、非标准 DLL 路径或 PROCESS_DUP_HANDLE 都是调查线索，不能单独证明进程已经提权或令牌已被窃取。单事件与关联分数不发出新的真实处置动作。

## Sysmon 23/26

订阅和 allowlist 都加入 23/26，映射既有 `FILE_DELETE`，要求有效非零 UInt32 ProcessId、Image 和 TargetFilename。复用 `file_path/target_path`、`image/actor_image`、ProcessGuid、User 和 Hashes；新增 `sysmon_file_delete_is_executable` 与仅事件 23 的 `sysmon_file_delete_archived`，保留原始值。

删除时间不作为进程创建时间；FILE_DELETE 不更新 ProcessTreeBuilder 的祖先与映像，也不为未知 PID 创建虚构根。现有 collector 的文件信誉处理对删除事件保持 not_applicable，不打开已删除/被替换的文件。`history_tamper.enable` 后，删除 ConsoleHost_history.txt 经正式 EDR-369 命中 high/alert。

23 是记录并归档，26 是只记录删除；归档标记不证明归档文件仍存在。本阶段没有安装或重新配置 Sysmon。启用 EDR 的 `enable_sysmon` 后，源侧仍须实际生成相应事件。语义核对 [Sysmon 官方文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)；Context7 的 Microsoft Defender 官方资料也确认 Windows Sysmon 文件事件解析包含 11/23/26。

## Syslog 生命周期和健康

复用 Winsock UDP 与标准线程/锁/队列，运输接口用于确定性回归，不增加第三方运行依赖。Start 同步完成 WSAStartup、地址解析、socket 和发送超时设置后才报告成功；初始化失败保留状态与错误码。地址在每次 Start 解析，运行中不自动重解析；发送无重试，成功仅表示本地接受数据报，不代表远端接收。

Start/Stop 由 Agent 串行，Enqueue/快照可并发。重复 Start 不覆盖 joinable thread，Stop 停止收新并排空，Stop 后可重新启动；零容量拒绝入队。在途项计入容量，溢出淘汰最老待发项；容量已被在途项占满时拒收新项。

`Stats` 一次加锁取样，满足 `enqueued = sent + failed + dropped + pending + inflight`；`rejected` 表示没有接收入队的调用。初始化失败计入 `startFailures`。Agent 保留启动失败对象用于健康读取，不将其显示成配置关闭。

健康 JSON 新增 `syslog_enabled/state/running`、`syslog_pending/in_flight/capacity`、`syslog_enqueued/sent/failed/dropped/rejected/start_failures/last_error`，每个键均带 `syslog_` 前缀。配置关闭时状态 disabled，数值和 running 为 null；configured=true 不等于 running=true。无新配置键。

## 测试与验证

新增四个 CTest 目标：`edr_security_log_contract_tests`、`edr_privilege_escalation_contract_tests`、`edr_sysmon_file_delete_tests`、`edr_syslog_forwarder_tests`；扩展 `edr_health_snapshot_unit_tests` 和 native suite。前三者显式传入生产规则文件。文件删除目标对全部 16 种订阅开关组合调用原生 Application/EvtQuery 验证 XPath。

实际 RED/GREEN 日志保存在独立构建目录：Security 旧映射出现 9 个失败组，提权出现 13 个失败组，文件删除出现 38 条失败检查；Syslog 对无效目的地址仍返回成功。健康字段先复现缺失，权限名完整 token 测试也先复现误报，再修复。十六进制 FILETIME 测试中的手算期望值经独立数值转换更正，没有修改生产数值解析掩盖测试问题。

专项测试覆盖原生字段冲突、非法日期与精度、4697→服务规则、4616→时间规则、Sysmon 7/10/4673 输入、实例/端点/来源隔离、弱身份、容量/窗口/乱序、FILE_DELETE→历史规则、Syslog 初始化/发送失败、零容量、排空/重启、并发快照与真实 loopback UDP。产品 `--selftest` 在开启 history_tamper/privilege_escalation 时加入合成记录验证生产分派；不删除文件、不访问 LSASS、不改变真实权限。

验收期间控制台首轮出现 5 项 `fetch failed / bad port`：Windows 的 listen(0) 分配端口可能命中 Fetch 的浏览器端口拒绝表，请求尚未到达路由。原测试文件已有一处 node:http 处理同一问题，本轮将 server.test.js 的本机 HTTP 请求统一使用该标准库，并保留 WHATWG Response 的 json/text/headers 接口。`bad-port-proof.log` 记录同一 loopback:6000 上 Fetch 拒绝而原生 HTTP 成功；没有重试、改绑端口或修改产品路由。

| 门禁 | 结果 | 证据 |
| --- | --- | --- |
| 初始 Release 基线 | 926 步，退出 0；CTest 61 pass / 1 skip；console 203/203 | baseline-build.log、baseline-ctest.log、baseline-console.log |
| 集成 Release 构建 | MSVC 14.44 / SDK 10.0.22621.0 / Ninja / EDR_IMONITOR=OFF；重编 790 步，退出 0 | final-build.log |
| 完整 CTest | 66 项：65 passed、1 skipped、0 failed；25.66 秒 | final-ctest.log |
| 控制台 | 203/203，修正测试夹具后退出 0 | final-console.log |
| 新产品配置矩阵 | 默认 13 条告警；history 14（EDR-369=1）；privilege 14（EDR-319=1）；同时启用 15（两者各 1）；Syslog 失败配置仍为 13 并显式报启动错误；五组退出 0 | product-contract-results.json、product-green.log |
| 代理定义门禁 | Cursor/Codex 各 38，无解析/元数据/模型配置差异；配置回归 9/9 | agent-config.json、agent-config-tests.log |
| Ninja 依赖 | main 219、Security parser 6、提权 detector 4、Sysmon parser 7、Syslog 3、heartbeat 8，均 VALID，相关头实际在依赖中 | final-deps.log |
| 最后增量构建及源码复核 | build 退出 0、no work；其前后 1,099 个产品源码/配置/规则/测试/脚本/CMake/代理文件哈希无差异；该快照窗口不冒充初始全量构建窗口 | final-incremental.log、source-stability.json |
| 文档及空白 | README plain gate 与 git diff --check 均退出 0；当前 521 条规则、36/167/10 个采集器/检测器/解析器、228 个 C++ 测试套件源文件 | final-readme.log、final-whitespace.log |

最终源码稳定性、Ninja 依赖与文档门禁由对应日志记录。构建、解析与 loopback 测试不等同于管理员服务、真实 Security/Sysmon 事件生成、驱动加载或 Driver Verifier 的运行环境验收。唯一跳过项 `edr_quarantine_restore_native_tests` 要求 LocalSystem 或启用的管理员令牌，当前令牌不满足；该项保留为权限跳过。
