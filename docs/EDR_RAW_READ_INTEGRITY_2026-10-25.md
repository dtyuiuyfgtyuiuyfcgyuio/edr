# 原始磁盘读取与检测状态完整性

验收日期：2026-10-25。先核对 AGENTS、当前源码/测试/TODO、10/24 NTLM/IOC/triage 交付记录及 dirty 状态。已有能力不重复开发；保留原工作区改动，没有提交、推送或发布。

## 本轮两批交付

第一批增加 Sysmon 9 RawAccessRead 原生遥测，并补强 Sysmon 字段冲突和 AttackChain 生命周期；第二批复查相邻状态删除路径，修复 SilverFox 的旧实例退出问题。独立审查发现的 XML 名称边界问题在同批修复并补反例。

- **原始设备读取**：`enable_sysmon=true` 时订阅原生 Sysmon 9 / Version 2。精确验证 Provider、Channel、System/EventData、字段名、非零 UInt32 行为 PID、非空白 Image/Device；GUID 可缺省，存在时须合法。映射 `AUDIT_LOG`、`SYSMON_RAW_ACCESS_READ`、`target_path`、行为进程信息及可选 User。提供方 Execution PID 不作行为身份，设备不映射为 `file_path`，不补造祖先关系。
- **生产规则 EDR-544**：low/log、T1006，仅保留调查线索。原始设备读取不证明访问了具体文件、凭据提取或恶意行为；正常备份和磁盘工具也可产生记录。沿用原采集开关和破坏性响应门控。
- **Sysmon 字段完整性**：已支持家族统一拒绝冲突的同名 Data，保留同值重复。新事件 9 另用严格的原生字段提取，拒绝 `FakeName`/`xName`/`NameSuffix`、容器外 Data 和相似来源/版本标签；其他家族保留原有字段映射行为。
- **AttackChain**：同实例 STOP 早于状态水位时忽略，防止窗口内乱序退出删除较新战术证据。正常/同时间退出仍清理。
- **SilverFox**：只有非空、归一化后匹配的实例身份，且 STOP 不早于状态水位时才退休状态。不同实例、弱身份和乱序退出保留已有证据，由正常窗口/容量机制清理。
- **文档校正**：同步 README 的规则、技术和测试事实，并纠正 CODE_WIKI 对已有 IOC 扫描哈希、文件共享及祖先目录句柄的过时描述。

没有新增依赖、采集器、检测器或驱动 ABI；继续复用 Windows WinEvt/BCrypt、现有事件、EventBus、RuleEngine 和 Alerter。规则现为 **537 条**、249 项 ATT&CK 技术，采集器 36、检测器 168、解析器 10、测试套件源 252、CTest 93。测试源数量与 CTest 注册数分别统计。

## 子代理与文件所有权

所有手动工作代理按 AGENTS 显式使用 GPT-6 Luna；最多三路并发。

| 代理 | 实际完成 | 文件/证据边界 |
| --- | --- | --- |
| telemetry | Sysmon 通用冲突检查、事件 9 订阅/映射、严格来源/字段解析及专属契约 | `user/sysmon_parser.cpp`、`tests/sysmon_parser_contract_tests.cpp`、`tests/sysmon_parser_contract_test_main.cpp` |
| runtime | AttackChain 与 SilverFox 的 STOP 回归与修复；复查同类删除路径 | `user/attack_chain_detector.cpp`、`user/silverfox_detector.cpp`、`tests/detector_tests.cpp`、`tests/silverfox_tests.cpp` |
| console | 只读 triage/审计链负面审计，未找到可复现新缺陷；控制台/MCP 全量；第一轮独立源码审查 | 未改产品源码；`.omo/evidence/edr-expand-20261025-console/`、`build-edr-expand-20261025/review-console.md` |
| final_review | 独立复核新事件、规则、回归、两种状态退休；确认字段属性误认修复 | `build-edr-expand-20261025/review-independent.md`；最终无剩余阻断发现 |
| 主代理 | 共享 main/CMake/rules、native XML→总线→生产规则→JSONL 测试、产品矩阵、审查修复、文档及总体验收 | `user/main.cpp`、`CMakeLists.txt`、`rules/rules.json`、`tests/sysmon_raw_access_tests.cpp`、`tests/sysmon_raw_access_product_tests.py`、README/CODE_WIKI/本记录 |

## 构建与验证

本轮命令、原始日志及退出码主要保存在 `build-edr-expand-20261025/`。新增 RawAccessRead 目标使用独立构建树编译验证；全产品增量构建与完整 CTest 使用已有 `build-edr-pending-20261024`，保持前日功能基线。工作代理的专项编译不与该集成树并发。MSVC 14.44、SDK 10.0.22621.0、Ninja、Release、EDR_IMONITOR=OFF，显式 `chcp 65001`。

| 验证 | 结果 | 证据 |
| --- | --- | --- |
| 进入任务时的原二进制基线 | 90 项：89 通过、1 权限跳过、0 失败 | `baseline-ctest.log` / `baseline-ctest-result.json` |
| 最终 Release 构建 | 退出 0，实际重编/链接改动模块 | `final-build-corrected.log` / `final-build-corrected-result.json` |
| 完整 CTest | **93 项：92 通过、1 权限跳过、0 失败**；89.13 秒，退出 0 | `final-ctest.log` / `final-ctest-result.json` |
| 新原生契约与交付 | 映射/反例、全部 16 组 WinEvt 查询及订阅、祖先边界、生产规则正反例、EventBus→JSONL 均通过 | `raw-data-green.log`；正式两项新 native CTest 也通过 |
| 产品矩阵 | Sysmon 开/关 × 脱敏开/关四组通过；EDR-544 开启恰好一次、关闭零次，EDR-001/004 保持 | `raw-product.log`；正式 `edr_sysmon_raw_access_product_tests` 再覆盖最终 exe |
| 既有产品兼容矩阵 | disabled/security/defender/both 四组通过，EDR-539/540/541 及行为/提供方 PID 边界保持 | `compatibility-matrix.log`、`auth-network-product-results.json` |
| 控制台 / MCP | **252/252** / **29/29**，退出 0，无失败或跳过 | `.omo/evidence/edr-expand-20261025-console/` 下日志与 result JSON |
| 角色配置 | Cursor/Codex 各 38，差异/解析/模型问题为空；9 项回归通过 | `agents.log`、`agent-tests.log` |
| 依赖 / Ninja 头依赖 | npm ls 退出 0；parser 对象 7 个依赖，状态 VALID | `dependencies-corrected.log`、`native-deps.log` |
| 文档/空白/源码范围 | README 同步与 whitespace 通过；最终哈希范围与稳定性独立记录 | `readme.log`、`whitespace.log`、`source-stability.json`、`task-boundary.json` |

`edr_quarantine_restore_native_tests` 仍为权限跳过，不计入 92 项通过。控制台审计与新增原生链路验证分别记录，不合并为真实现场部署验收。保留历史规则 ID/战术非阻断提示、ws 两个可选加速模块缺失提示与 Python 的 `<prefix>` 提示。

最终验证窗口产品源码哈希稳定。任务范围快照另观察到非本轮负责的 `docs/EDR_CAPABILITIES_2026-10-24.md` 出现，已原样保留并在 `task-boundary.json` 的 `observedUnownedDocumentation` 单列；该历史文档不作为本轮能力或测试结果的证据。新增未跟踪文件逐一执行 no-index 空白检查，退出 1 的“存在差异”与真正空白诊断分别处理，没有把 Git 行尾转换提示当作产品测试。

## 测试失败、复核与修复

1. RawAccessRead 最初使用 EventID 的非原生版本属性，原生独立 Version 正例失败；改为严格读取原生 System.Version 2。
2. 加入事件 9 的 XPath 在部分开关组合失败，已将连续 1–6 合并为等价范围。修复后全部 16 组实际 `EvtQuery`/`EvtSubscribe` 成功；旧查询测试同步检查等价集合和可选开关。
3. 第一轮源码复核指出 `FakeName`、`ChannelAlias`、`VersionAlias` 被子串 helper 误认；精确 token 和专属 EventData 提取消除该问题。主代理保留 `raw-data-red.log` 的真实失败和 `raw-data-green.log` 的通过。完全同值重复仍接受，空 GUID 被拒绝。
4. 最后保存的契约测试出现重复函数和重复测试块，最终构建明确报 C2084/C2374；主代理删除重复副本并重建，所有对应负例保留，完整 CTest 最终通过。子代理早先的 GREEN 不代替最后保存文件的集成结果。
5. 运行器直接 spawn npm.cmd 在 Windows 报 EINVAL，改用 `cmd.exe /d /c npm ls ...` 后退出 0。首次在 exe 尚未生成时运行报 ENOENT，该条属于运行器时序错误，未当作功能 RED；真正的失败另记 `raw-red-actual.log`。README 自动重写仅更新事实块，正文旧规则条数由主代理同步后重新过门禁。

## 再评估、现场阻塞与下一阶段

第二批后复查 STOP 状态删除路径，没有发现第三个检测器使用同类清理分支；console triage、客户端结果契约和审计链检查未找到可复现的新问题。没有把“未发现”表述为全仓库无缺陷，也没有为增加代码量重复增加检测器。

下一阶段优先级：

1. **P1：Sysmon 9 现场输入与过滤覆盖。** 本轮 `live-preflight.json` 确认本机没有 `Microsoft-Windows-Sysmon/Operational` 频道；当前测试证明 parser、查询 API 和产品链路，尚未证明真实驱动生成/过滤/丢失行为。需要有该来源的端点或 VM。
2. **P1：VM 管理员与驱动/真实响应验收。** 同一预检实际调用 `Get-VM sandbox-w11` 被权限拒绝；本轮未安装服务/驱动、调整审计/Sysmon 配置或执行真实响应。需要相应令牌和隔离来宾环境。
3. **P2：多源长时回放与乱序生命周期压力验收。** 两个修复有确定性实例/时间反例及完整本地回归；仍值得在真实采集延迟、重启和高负载下验证窗口与覆盖计数。
4. **P2：原生 XML 严格 helper 的渐进复用。** 其他 legacy 家族保留历史字段解析；全局同名冲突已拦截，新事件 9 的严格来源/名字边界不能当作全部 legacy 事件都完成同等强化的证据。后续按实际 provider 模板和失败样例逐族推进，避免一次性改动全部协议。

当前交付是两批本地可验证能力及修复；现场来源与 VM 权限是下一项验收的明确外部依赖。已有 dry-run 和默认关闭配置保留。

语义依据：[Microsoft Sysmon 文档](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)及 [Microsoft SysmonCommon provider manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml)，事件 9 标识原始设备读取及源进程/目标设备。
