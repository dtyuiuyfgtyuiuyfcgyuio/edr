# 显式凭据与网络保护交付记录

验收日期：2026-10-23。范围为 Security 4648 与 Defender 1125/1126 的原生日志解析、订阅、规则和产品交付；下列验收由主代理实际执行，子代理统一使用 GPT-6 Luna。

2026-10-24 的工作区续验及 TLS/VM 脚本收尾见[后续验收记录](EDR_COMPLETION_2026-10-24.md)。本文件保留 10 月 23 日验收快照；后续控制台计数以续验记录为准。

## 实现与配置

| 原生日志 | 类型 / 操作 | 生产规则 | 含义 |
| --- | --- | --- | --- |
| Security 4648 v0 | LOGON / EXPLICIT_CREDENTIAL_LOGON | EDR-539，low/log | 显式凭据尝试，不证明登录成功或凭据有效 |
| Defender 1125 | DEFENDER / NETWORK_PROTECTION_AUDIT | EDR-540，low/log | 网络保护审计观察 |
| Defender 1126 | DEFENDER / NETWORK_PROTECTION_BLOCKED | EDR-541，medium/alert | 网络保护阻断记录，不推断 TCP 连接成败或 C2 |

复用 WinEvt、现有 parser、EventBus 和 RuleEngine，无新增依赖、采集器或配置键。`enable_security_log` 与 `enable_defender_log` 默认均为 `false`；日志源是否产生事件仍取决于 Audit Logon、Defender 策略和频道读取权限。本轮不调整系统审计或网络保护策略。

4648 严格要求原生 provider/channel、显式 Version 0、非空白目标用户及合法 SubjectLogonId；拒绝冲突重复字段。保留主体、目标账户、会话/GUID、服务器、附加信息与源地址/端口。ProcessId 按十六进制解析并限定 uint32，System/Execution PID 单独保存为 `security_provider_pid`。缺少进程字段不补造身份；没有可靠创建时间或父证据，不建立进程实例或改写父链。重复的凭据尝试逐条保留，不计入成功登录或爆破计数。

Defender 1125/1126 严格核对原生 provider/channel、拒绝冲突重复字段。`Destination` 与 `ID` 分别原样保存为 `defender_destination` 与 `defender_network_detection_id`；保留进程名称与用户。提供方 PID 只作 `defender_provider_pid`，Event.pid 为 0；不解析目的地 URL，也不生成 C2 判断。规则要求非空白目的地和正确来源、类型、事件 ID、操作，缺证据不命中。字段对应表见 [CODE_WIKI](../CODE_WIKI.md)。

## 验证命令与通过条件

证据目录：`build-edr-auth-network-20261022/`。该阶段验收已完成；以下文件由主执行线程在实际运行后核对，结果见“最终验收”。这些日志对应 2026-10-23 的源码快照，后续工作区改动需要单独复验。

| 场景 | 调用 | 二值通过条件 | 证据文件 |
| --- | --- | --- | --- |
| Release 构建 | `cmake --build build-edr-auth-network-20261022 --config Release --parallel 2` | 退出码 0 | `build-resume.log`、`final-incremental-build.log` |
| 4648 与 1125/1126 专属契约 | 在完整 CTest 中执行两个新增目标 | 两项注册测试通过、0 失败；专项行从完整日志提取 | `focused-ctest.log`、`final-ctest.log` |
| 完整回归 | `ctest --test-dir build-edr-auth-network-20261022 -C Release --output-on-failure` | 退出码 0，并单独列出权限跳过 | `final-ctest.log` |
| 产品开关与 JSONL | `node build-edr-auth-network-20261022/product-matrix.cjs` | disabled/security/defender/both 四组通过，退出 0 | `product-results.json`、`product-green.log` |
| 控制台回归 | 在 `console/` 执行 `node --test` | 203 通过、0 失败，退出 0；此后控制台源码未改 | `console-tests.log` |
| README 与空白 | `node scripts/readme_sync_check.js`；`git diff --check` | 两条命令退出码均为 0 | `final-readme.log`、`final-whitespace.log` |
| 源码边界与独立审查 | 主执行线程记录源码快照比较与审查调用 | 无未解释源码变化，无未处理阻断项 | `source-stability.json`、`review.md` |

两个新增 CTest 目标为 `edr_security_explicit_credentials_tests` 和 `edr_defender_network_protection_tests`。前者覆盖原生字段、可选值、版本/来源/重复字段拒绝、调用 PID、祖先链、真实 EventBus 重复尝试和生产规则；后者覆盖原生目的地/检测 ID、提供方身份、订阅及生产规则正反例。产品自测还将原生 XML 经解析、总线、生产分派和规则输出到 JSONL。合成 XML 与原生 provider 模板的验证不等同于现场事件触发验证。

## 来源与现场边界

- [Microsoft Security 4648 文档](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648)：事件为显式凭据登录尝试，版本 0，正常系统活动也可能产生。
- [Microsoft Evaluate network protection](https://learn.microsoft.com/en-us/defender-endpoint/evaluate-network-protection)：1125 为审计、1126 为阻断；网络保护阻断不等于 TCP 连接未建立。
- 本机模板证据：[`provider-templates.json`](../build-edr-auth-network-20261022/provider-templates.json)，记录 Security 4648 v0 与 Defender 1125/1126 的字段名称及类型。
- [实现计划](superpowers/plans/2026-10-22-edr-auth-network.md)。本轮没有现场触发 Security 4648 或 Defender 网络保护的验收声明，也没有发布或管理员响应验证声明。

## 最终验收

Release 完整构建及包含最终 parser 修正的 13 步增量构建均退出 0。工具链明确固定 MSVC 14.44 / SDK 22621 / Ninja、`EDR_IMONITOR=OFF`；首次选择不完整 SDK 28000 导致的头文件错误已保留在 `build.log`，未补造头文件。完整 CTest 共 82 项：81 通过、1 权限跳过、0 失败，退出 0，用时 81.44 秒。唯一跳过为 `edr_quarantine_restore_native_tests`，不计作通过。

产品矩阵在 `build-edr-auth-network-20261022/product-KYv4u2/{disabled,security,defender,both}/config.json`，实际产物为同一构建目录根下的 `edr.exe`。启用 Security 时 EDR-539 恰好两次，启用 Defender 时 EDR-540/541 各一次；关闭来源为零。四组均验证旧 EDR-001/004 仍产生记录，调用 PID 777 与提供方 PID 9001 分开，网络保护记录行为 PID 为零，动作和字段语义正确。旧二进制上的相同矩阵先复现新增规则全缺失，记录于 `product-red.log`。

独立测试先复现旧解析器拒绝新增 ID，再验证实现。后续 QA 先复现缺失/重复/截断 Version 与非原生别名误接受，然后修复并重跑；Security 八组场景与 Defender 全部 parser/query/rule 检查通过。记录位于 `.omo/evidence/test-qa-20261023/`，独立复核确认无未闭环问题，见 `review.md`。提出的 PID 树问题经主代理核对调用路径后撤回：相关快照只处理响应动作，本轮 log/alert 规则不进入该路径。

初始 1,171 个路径的字节快照中，仅 15 个约定既有文件发生变化，另新增两份测试和两份文档；其他 1,156 个路径字节不变。最终源码快照覆盖 1,175 个路径，验收窗口无产品源码变化、无计划外修改；收尾只更新本交付记录和计划完成状态。README 同步与 Git 空白检查均退出 0。最终数量为 534 条规则、36 个采集器、167 个检测器、10 个解析器、244 个测试源。

未修改系统审计/Defender 策略，未现场触发显式凭据登录或网络保护阻断，未安装服务/驱动、执行真实响应、提交或发布版本。保留原默认关闭开关与 dry-run 门控；现有规则 lint 的提示仍可见，不以门禁通过宣称零警告。
