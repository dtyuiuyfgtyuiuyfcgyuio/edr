# 目录复制权限、WMI 生命周期与日志续读诊断

阶段验收：2026-10-22（Asia/Shanghai）。

## 范围与选择

继续现有脏工作区，不清理、不暂存其他改动。初始 diff、1,164 个源码等文件的哈希及原始副本位于 `build-edr-value-20261022/`。先核对 10/19—10/21 交付，排除已完成的 DNS、CFA、任务运行、采集健康、HTTP 指标、Sysmon 27..29、Defender 排除项与 LSASS 句柄证据。发现阶段和实现、独立复核子代理均使用 GPT-6 Luna；主代理负责选型、公共接口、Security parser、CMake、规则、产品分派与最终验收，并直接复查和修正交付。

| 优先项 | 实际缺口 | 实现方式 |
| --- | --- | --- |
| Security 4662 | DCSync 只检查工具命令/脚本，没有原生目录访问证据 | 扩展现有 Security collector/parser 与 DcsyncDetector，增加 EDR-537 |
| Sysmon 19/20/21 | Sysmon 通道未订阅或解析 WMI filter/consumer/binding | 复用 Sysmon 与既有 WMI_EVENT，增加 EDR-538 创建绑定观察 |
| 日志续读诊断 | 文件/API 运行时失败被统一报为 checkpoint Corrupt | 类型化加载结果，区分不可用与损坏，保留原始错误码 |

未新增采集器、事件类型、检测框架、npm 依赖或配置段。新规则均为 medium/alert，不增加真实响应。最终为 531 条规则、36 个采集器、167 个检测器、10 个解析器、242 个测试套件源文件；新增三个独立 CTest 目标。

## 语义与部署条件

4662 订阅独立限定 DS ObjectServer 和 Control Access 位，避免纳入普通 AD 属性读取洪流。解析核对原生 provider/channel，保留主体 SID/账号、64 位 LogonId、对象、规范掩码、原始 Properties/AccessList/OperationType；System Keywords 区分成功、失败和未知。Execution PID 只保存为 `security_provider_pid`，不建立进程或父链。

DcsyncDetector 的审计分支是无状态事实派生，核对来源、类型、原生 ID、操作、DS、Control Access、结果、非机器/非系统主体及四种完整复制权限 GUID，拒绝近似/嵌入/破损 token。新增 `dcsync_audit_signal/rights`，不输出旧 critical 规则 EDR-459 所用的 score/verdict。EDR-537 同时保留成功与失败访问线索，但不证明凭据已复制；获批同步账户也可能命中。需要 `enable_security_log=true`、`dcsync.enable=true`，以及域控 Directory Service Access 审计和匹配的对象 SACL。

Sysmon 19/20/21 分别保留 filter 名称/查询/namespace、consumer 名称/类型/目标及 binding 两端引用。Operation 原样保存；未知 EventType 原文留证，以 ID 决定事件种类。EDR-538 仅对 Created binding 告警，Deleted 和未知操作仍保留遥测。没有行为 PID/GUID，不把记录加入既有 WmiPersistenceDetector 的执行关联状态。需要 `enable_sysmon=true` 且传感器实际记录 WmiEvent；这些开关默认仍关闭。

Bookmark 的 Missing 为首次续读的 Empty，Loaded 转为 Ready；内容、身份或 owner-only 信任策略不符为 Corrupt；文件 I/O、资源/API/回调异常为 Unavailable。两类失败均阻止订阅，保留检查点字节和具体操作/错误，不删除重建，也不跳到未来事件。PrepareSubscription 同样区分无效 XML 与运行时 API 故障。

## 复用与来源

- [Microsoft 4662 原生契约](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662)及本机 Security provider v0 模板；本机模板保存于 `security-provider-templates.json`。
- [SigmaHQ 非机器账户复制权限选择，固定提交](https://github.com/SigmaHQ/sigma/blob/05d1031f537e830b76da53bae2400c5814c89165/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml)，复用四种 GUID，增加精确 token、Control Access 和结果约束。未按任意 MSOL_ 名前缀屏蔽同步账户，以免仅凭名称丢失线索。
- [Microsoft Sysmon 事件定义](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)及上一阶段已验证签名的官方 Sysmon `-s` 输出 `build-edr-value-20261021-sysmon/sysmon-schema.txt`；没有安装或启动 Sysmon。本阶段不将社区推测的 EventType 枚举变成强拒绝契约。
- [SigmaHQ WMI 订阅规则，固定提交](https://github.com/SigmaHQ/sigma/blob/05d1031f537e830b76da53bae2400c5814c89165/rules/windows/wmi_event/sysmon_wmi_event_subscription.yml)，在既有事件/规则引擎内收紧为 Created binding 观察。
- [Microsoft WinEvt XPath 限制与 Band](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events)；全部 16 种 Sysmon 开关组合通过原生 EvtQuery/EvtSubscribe(Application)，并逐项断言旧可选事件没有失去开关约束。

Context7 用于核对微软目录审计部署条件；GitHub 插件用于取得固定版本的成熟规则和公开日志测试数据。没有另建日志或规则框架。

## 红绿测试与审查闭环

WMI 初次新增测试在旧解析器得到 66 项断言失败；审查后针对未知 EventType 的保留又先复现 9 项失败，再修正。DCSync 新审计信号及来源一致性分别先失败再修正。Security 专属六组测试在旧解析/订阅路径全部失败，再通过 parser、真实 EventBus、DcsyncDetector 和生产规则。

Bookmark 回归先复现运行错误被报为 Corrupt，再完成类型化分类。独立审查发现 ACL/token API 错误可能被后续 GetLastError 或 ACCESS_DENIED 覆盖；修复为在失败点保存操作/错误码，原审查者复核闭环。真实 sharing violation 与 WinEvt seam 检查具体错误码；原生 ACL API 资源故障没有独立注入 seam，仅经静态复核。

专项集成首次发现两项既有测试假设查询只有三组纯 System selector。增加 4662 专用 EventData selector 后，更新测试为四组并完整验证专用约束，仍对全部 65,536 个 ID 核对 parser/订阅一致性，未放宽可接受 ID 集。产品矩阵也先对旧 selftest 得到失败，再接入原生 XML 注入后通过。

独立 WMI 审查提出的开关逐项断言和 detector 不建立虚假关联两项测试缺口均补齐：19/20/21 × Created/Deleted/未知共九条输入使订阅状态保持零，后续匹配样例目标的进程也没有关联字段。最终跨模块只读复核无遗留可行动发现；主代理实际构建并运行最终门禁。

## 最终验收

| 门禁 | 结果 | 主证据 |
| --- | --- | --- |
| 新鲜 Release 基线 | MSVC14.44 / SDK22621 / Ninja / EDR_IMONITOR=OFF，退出0；基线 CTest 76通过、1权限跳过，控制台203/203 | baseline-build.log、baseline-ctest.log、baseline-console.log |
| 集成与最终增量构建 | 集成876步及后续 selftest/审查/测试增量均退出0 | integration-build.log、fixture-build.log、regression-build.log |
| 完整 CTest | 80项：79通过、1权限跳过、0失败，退出0，24.99秒 | final-ctest.log |
| 六项专项 CTest | Security/DCSync/WMI/bookmark及旧契约回归全部通过 | focused-ctest-green.log |
| 控制台 | 203/203，退出0 | final-console.log |
| 产品开关与脱敏矩阵 | 八组全部通过；Security源开关和DCSync检测开关独立生效，成功/失败各一次，WMI仅创建绑定告警，旧任务脱敏和传感器规则保持 | product-results.json、product-green.log |
| 代理定义 | Cursor/Codex各38，缺失/漂移/模型/解析问题均零；Python回归9/9 | final-agent-config.log、final-agent-tests.log |
| Ninja依赖 | main、Security/Sysmon parser、DCSync、bookmark均VALID并跟踪相关公共头 | final-deps.log |
| 源码、文档与空白 | 1,136个产品/配置/测试等文件在验收窗口变化为零；相对初始仅16个约定既有路径变化，另新增4个测试源文件和3份阶段文档；1,148个其他已快照路径字节不变。README普通同步与git空白检查均退出0 | source-stability.json、changed-paths.json、final-readme.log、final-whitespace.log |

产品矩阵为 disabled、sysmon、security-dcsync、security-detector-off、both、defender、all-native、raw-task-content。临时 EDR-991/994/995/996 只观察原生记录经真实分派的交付，不写入正式规则。启用对应来源后分别看到六条 4662、各一条 19/20 和三条 21；只有两个已知结果的非机器复制权限访问命中537，仅 Created binding 命中538。所有这些记录 PID为零，且没有旧 dcsync_score/verdict。相同时间与内容的重复目录访问也由真实总线回归验证保留。

## 离线原生日志验证

公开 EVTX 取自 [sbousseaden/EVTX-ATTACK-SAMPLES 固定提交](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/4ceed2f4706daf601c212a8f91c113dd85349a2c/Credential%20Access/CA_DCSync_4662.evtx)，仅作为数据读取，未执行样本。文件为69,632字节，SHA-256为 `679B2FF27AF6C932C07BF3E81391E455FAE98E69BF3AFF0F524E31AADC418131`，保存在 `build-edr-value-20261022-directory/`。

原生 EvtQuery 文件模式获得三条4662；产品同款 DS+Band256 条件获得同样三条。主代理独立核对 SHA-256 和计数，并用同一文件查询不存在的LSA对象服务器及未置位的16掩码，均为零条。它证明本文件的原生 HexInt32 正匹配和相应否定筛选，不代表所有组合掩码的现场生成均已验证。

主代理另将本次 CMake 产物中的真实 parser/detector/RuleEngine 对象链接为只读验收探针，三条原生 XML均解析成功，三条均命中537，PID/动作/严重度契约通过；日志为 `native-evtx-test.log`。探针和公开 EVTX 均仅在验收目录，不进入产品依赖或默认 CTest。

## 现场边界

唯一 CTest 跳过项为 `edr_quarantine_restore_native_tests`：当前令牌不满足 LocalSystem/启用管理员权限条件，未计为通过。未生成真实域控复制、修改对象SACL/审计策略、创建WMI持久订阅、执行真实响应、安装服务/驱动或发布新版本。离线EVTX和Application语法检查不替代真实Security/Sysmon频道、源策略与权限下的端到端验收。既有规则lint提示及CMake兼容策略弃用提示仍可见，不以门禁通过宣称零warning。

本阶段三项已选增量、接口接线、回归与审查均完成。进一步改变域控审计或Sysmon策略以验证实时覆盖，需要独立现场条件，不以额外泛化规则掩盖来源缺失。
