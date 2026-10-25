# 文件保护证据与凭据监测正确性扩展

阶段开始：2026-10-21；验收收口：2026-10-22（Asia/Shanghai）。

本阶段继续当前工作区，保留开始时 215 项未提交修改。先核对 10/19、10/20 两轮交付与实际源文件，排除已实现的 CFA、任务运行/审计、DNS 交付、Sysmon 健康、Reporter 指标等能力。三个 GPT-6 Luna 工作者分别负责 Sysmon、Defender、LSASS，主代理负责架构、共享接口、CMake、规则、产品自测、审查与最终验收；独立审查子代理也统一使用 Luna。

## 本轮选择

| 优先项 | 原有缺口 | 实现与兼容性 |
| --- | --- | --- |
| LSASS 句柄观测 | class16 的 16 位 PID/handle、按进程反复读全局表、无界弱身份去重 | 复用 PHNT 扩展布局和现有 collector/health，完整身份、有界状态，每轮成功系统快照一次 |
| Sysmon 27/28/29 | 订阅与 parser 都未接入原生日志 | 沿用既有 Sysmon 通道、事件类型与正式规则，保护阻断与成功文件创建分开 |
| Defender 5007 | 已采原始 Old/New，缺少排除项语义，provider PID 被当作行为 PID | 严格原生字段、具体排除键观察、提供方身份只作元数据 |
| 进程树与事件语义 | 无父证据的普通事件覆写父链；句柄被误标成真实读取 | 生命周期建立父链，句柄使用既有访问类型，采集器独立管理去重窗口 |

不增加采集器、检测框架、事件类型、配置段或破坏性响应。新规则仅为 `alert`；原有默认关闭开关与 dry-run 门控继续适用。

## 来源与复用

- [Microsoft Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)确认 27 为 PE 创建阻断、28 为文件粉碎阻断、29 为 PE 创建检测。公开 SysmonCommon 4.90 manifest 尚无这些 ID；本机没有注册该 provider。下载官方 Sysmon ZIP，核验 `Sysmon64.exe` Authenticode 为 Valid/Microsoft Windows Publisher，仅执行 `-s` 得到 4.91 schema；未安装、注册或调整服务。原文与字段摘录在 `build-edr-value-20261021-sysmon/`。
- [Defender 5007 文档](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus#event-id-5007)与本机 provider v0 模板均只给出通用配置变化及原生 `Old Value`、`New Value`。复用 [SigmaHQ 固定版本的 5007/NewValue 排除选择逻辑](https://github.com/SigmaHQ/sigma/blob/05d1031f537e830b76da53bae2400c5814c89165/rules/windows/builtin/windefend/win_defender_config_change_exclusion_added.yml)，并在现有 parser 中收紧注册表根、类别和条目边界；没有另建扫描器或规则框架。
- 扩展句柄 ABI 复用 [PHNT 固定提交](https://github.com/winsiderss/phnt/blob/53fbbdc5b5d2b08761db1c7b26bfa8c820924356/ntexapi.h)，完整 MIT 通知保存在 `lsass_handle_state.h`。 [CompareObjectHandles](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-compareobjecthandles)用于同一内核对象比较，无需给 VM_READ-only 句柄增加查询权限。
- Context7 核对了 Windows Server/Defender 文档入口；GitHub 插件取得成熟 Sigma 选择与 PHNT 许可。线程、状态容器、测试与采集健康均复用现有 Windows/STL/项目组件，无新增 npm 依赖。

## 事件契约

| ID | 事件类型 / operation_type | 正式规则 |
| --- | --- | --- |
| Sysmon 27 | AUDIT_LOG / SYSMON_FILE_BLOCK_EXECUTABLE | EDR-534 medium/alert |
| Sysmon 28 | AUDIT_LOG / SYSMON_FILE_BLOCK_SHREDDING | EDR-535 medium/alert |
| Sysmon 29 | FILE_CREATE / SYSMON_FILE_EXECUTABLE_DETECTED | 无一般恶意告警；保留落盘事实 |
| Defender 5007 | DEFENDER / CONFIG_CHANGED + 排除键派生字段 | EDR-536 medium/alert，T1562.001 调查线索 |

Sysmon 原生 PID、Image、TargetFilename 构成核心上下文；可用的 GUID、User、Hashes、RuleName 原样保留，只有 28 有 IsExecutable 布尔。保护事件不表示文件已创建或删除，更不证明执行或恶意性。查询只对新 27..29 使用区间，在保留已有 selector 的同时避免全部可选项开启时触及 Windows XPath 复杂度限制。所有十六种组合由原生 EvtQuery/EvtSubscribe 验证语法；Application 通道语法验收不代表真实 Sysmon 通道已订阅成功。

Defender 仅从 New Value 中完整锚定 `HKLM\SOFTWARE\[Policies\]Microsoft\Windows Defender\Exclusions\Paths|Extensions|Processes\具体条目 = 非空值`，派生 `defender_exclusion_kind/entry/registry_key`。只出现于旧值、普通设置的值文本、父键、相似前缀或其他类别不派生。原生旧/新值保留，但不猜测新增、删除或策略是否最终生效。5007 的 Execution PID 进入 `defender_provider_pid`，event.pid 保持零。冲突重复字段被拒绝，完全一致的重复保持可用；共享 `EventDataHasConflicts` 为原有解析流程提供显式选择，未改变其他日志的旧 flattening 行为。

LSASS 修正旧的读取类型，输出既有 `PROCESS_ACCESS`，增加 `operation_type=LSASS_HANDLE_OBSERVED`、真实 source creation time、target creation time 与完整 handle/access；它表示句柄持有，不表示实际读内存。权限复用 `ApplyProcessAccessFields`，access_mask 与 granted_access 均为规范十六进制，并保留各权限位。目标由持有的查询句柄确认实例，与同权限 duplicate 比较内核对象；不对 VM_READ-only duplicate 强求额外查询权限，不从路径/PID 猜实例。去重以实际发布时刻为窗口锚点，抑制不延长窗口；使用单调时钟，有界 LRU 和过期清理。系统快照成功仍不证明受保护进程的全部句柄可见，健康输出保留 `coverage_degraded` 与具体计数。

ProcessTreeBuilder 只接受 PROCESS_START 更新祖先与映像；缺少启动记录的进程不从文件、访问、网络或审计事件创建父链。沿用既有 PROCESS_ACCESS 总线路径，保留每次采集器提交的观测，不叠加固定两秒内容去重。读取消费者不会从句柄观测生成 READ 阶段或读取字节突发；普通真实 PROCESS_READ 的原有行为保留。现有访问权限检测与 Credential Access 战术仍可把读取权限作为访问尝试线索，不表示成功读取。

## 验证与审查

初始快照、原始文件副本、diff 与哈希在 `build-edr-value-20261021/`；工作者证据位于同名前缀的 `-sysmon`、`-defender`、`-lsass` 目录。

基线新鲜 Release/Ninja/MSVC 构建退出 0；70 项 CTest 中 69 通过、1 权限跳过，控制台 203/203。第一次构建由开发者环境误选残缺 SDK28000 失败，固定项目已有约定的 SDK22621 后成功；没有修改产品代码掩盖工具链问题。

红绿证据：旧 Sysmon 缺新 ID 和订阅；旧 Defender 缺派生字段与 provider PID 契约；普通事件破坏父链；旧 LSASS 输出读取类型，真实生产采样测试先在 PROCESS_ACCESS 断言失败，再修正为访问类型。真实队列验证句柄、权限、目标实例及重复观测五条交付，采集器窗口另由有界状态测试约束。冲突 Old/New Value 的两种顺序先得到四项失败，随后共享冲突验证通过。独立审查还要求处理 VM_READ-only 权限、对象类型过滤和生产采样路径测试，均纳入本轮收口。

| 最终门禁 | 结果 | 证据（build-edr-value-20261021 内） |
| --- | --- | --- |
| Release 集成构建 | MSVC14.44 / Ninja / SDK22621 / EDR_IMONITOR=OFF；整合458步退出0，语义修正后增量构建退出0，最终无待编译项 | final-build.log、semantic-build.log、final-semantic-build.log、final-stable-build.log |
| 完整 CTest | 77项，76通过、1权限跳过、0失败，退出0，24.84秒；含生产采样依赖注入与本机自持句柄 ABI 探针 | final-ctest.log |
| 控制台 | 203/203，退出0 | final-console.log |
| 产品开关/脱敏矩阵 | disabled、sysmon、defender、both、all-native、raw-task-content 六组均退出0，所有命中/类型/目标元数据断言通过 | product-results.json、product-green.log |
| 代理定义 | Cursor/Codex各38，无缺失/漂移/模型问题；配置回归9/9 | final-agent-config.json、final-agent-tests.log |
| 依赖与源码 | main、LSASS collector、两parser的Ninja依赖有效；1,111个源码/配置/测试等文件在最终验收窗口差异为零；相对初始仅19个约定产品/测试路径变化，未越界 | final-deps.log、final-before.json、final-after.json、source-stability.json |
| 文档与空白 | README最终同步及git diff空白检查在最终收口实际执行 | final-readme.log、final-whitespace.log |

产品矩阵使用生产规则加一条临时只读 EDR-999 观察规则验证 Sysmon29 经真实分派可达；这条规则只在验收目录，不进入正式 rules.json。启用 Sysmon 时观察行一次，关闭时零次；正式 EDR-534/535/536 各随对应开关命中一次。一般配置变更不命中536，5007的告警PID为零且保留provider PID=9001；任务正文脱敏开关也保持原契约。

独立parser、共享集成、LSASS及最终跨模块审查均已闭环，无未解决的可行动发现。最终跨模块修复采用正确的PROCESS_ACCESS源类型及公共权限标准化，避免在既有读取检测器里增加来源特例。源快照与随后复制之间的瞬时变化可能漏采；发布事件只描述经过当前句柄验证的持有事实，不宣称证明先前快照时刻的源实例。AGENTS.md与CLAUDE.md逐字节保持初始状态。README也更正既有triage配置脱敏说明，账本尾部仍按原流程保留证据。

既有 lint 的分数区间与历史规则ID提示保持可见；534/535为保护事实，不编造攻击战术填空，相关缺战术提示为非阻塞诊断，不以门禁通过宣称没有任何warning。

## 现场边界

原生句柄探针只核验本机系统元数据 ABI 与测试自持进程句柄，不读取 LSASS 内存。真实 LSASS/PPL、Sysmon 策略阻断和 Defender 策略变更未在本轮制造；依赖已安装传感器、日志策略与进程权限的端到端覆盖仍需单独验证。生产隔离恢复的权限跳过不得计为通过。未进行服务/驱动安装、真实处置或发布；现有发行快照与本轮 dirty 工作区验证范围分别记录。
