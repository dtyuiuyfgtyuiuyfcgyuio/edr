# EDR 增量检测与可信查询交付记录（2026-10-11）

本阶段先检查现有检测器、采集器、配置、正式 CMake 列表、规则、测试、TODO 与历史交付记录，再选择实际缺口。已存在的行为学习基线、词法 DGA、DNS beacon、多账号密码喷洒、IOC 热重载和进程调查接口没有重复实现。原有 dirty 修改已保存 diff/状态/哈希，保持在工作区；本阶段没有提交或发布。

## 选择与实现

| 优先级 | 实际缺口与价值 | 实现及兼容边界 |
| --- | --- | --- |
| P1 | 单账号重复认证失败后成功登录缺少闭环 | 新增 `LogonSuccessDetector`；同来源、可选端点、规范化远端 IP、域账号及窗口关联，仅远程类型 3/10；EDR-517 高级别告警。与多账号喷洒分别启用。 |
| P2 | 已有词法 DGA/周期 beacon 无法表示高比例多样性 DNS name-error | 新增 `DnsFailureDetector`，只计状态 0/9003 的完成查询；可靠实例归因与 256 条有界滑窗；EDR-518 的 55 分记录可升级到 EDR-519 的 75 分告警。统计结果属于调查线索。 |
| P2 | lint 工具已有，但产品启动/重载未执行同一策略 | RuleEngine 对同一字节快照 lint、parse、SHA-256；坏初始规则拒绝，坏替换保留旧规则，候选变化后再尝试；非空自定义 ID 的命名政策仅在运行时降为 warning。 |
| P2 | 控制台全文件同步验链、incident 早裁剪与同步尾读降低可信查询可用性 | 审计验链异步流式读取；incident 在完整有界候选上筛选/统计/分页及查询详情；响应审计固定 EOF 异步尾读并校验文件身份。资源超限、短读、文件变化等返回 503，不发布部分可信结果。 |
| P2 | registry watcher 的部分快照可能替换可信基线，覆盖及恢复状态不明确 | 按目标完整快照原子提交；读取/枚举/配额失败保留旧基线，增加有界 HKU 动态目标协调、健康计数及恢复测试。 |

两项检测默认关闭，均复用 `Inspects → Enrich → RuleEngine → Alerter/Reporter`。没有新增真实终止、隔离或封禁动作，没有修改其他检测器的默认开关。配置严格校验整数/范围/未知键，失败不发布部分配置。具体字段、构造参数、调用边界和默认值见 README 增量章节及 CODE_WIKI 附录 W。

DNS ETW 使用新增 `ResolveProcessContext` 在同一进程句柄读取 image 和精确创建时间；创建时间晚于事件时拒绝归因，避免 PID 复用误连。退出或不可访问进程无法补造历史上下文。检测器回退只接受格式有效的 GUID；与事件矛盾的非零创建时间在任何回退前拒绝。中文映像路径按有效 UTF-8 接受。

## 代理分工与统一审查

本阶段新启用的工作及审查子代理均为 GPT-6 Luna。登录代理拥有新增登录检测器及专属测试；规则代理拥有运行时 lint，随后拥有新增 DNS 检测器及专属测试；控制台代理拥有查询实现及专属测试。主代理负责配置/字段、collector 上下文、main 分派/生命周期、全部显式 CMake 列表、生产规则、组合测试、产品 selftest、文档与最终验收。独立只读代理分别复核控制台和原生接线。

思考深度由各代理按任务风险选择分析策略；当前协作工具无法查询或在运行中调整实际 reasoning effort，所以不声称已验证具体 effort 值。

统一审查并修正了：登录作用域分隔符碰撞及成功后迟到失败重放、DNS 本地遥测缺失 endpoint 被拒、中文路径兼容、裸 PID/序列号误作可靠身份、55→75 升级被去重压制、不同名称阈值被查询量错误钳制、创建时间矛盾被 GUID 回退绕过，以及 incident 文本筛选另一个 200 项截断。修复均有行为回归；独立审查最终未留下已确认缺陷。

## 验证证据

独立构建目录 `build-edr-expansion-20261011` 使用 MSVC 14.44.35207、Windows SDK 10.0.22621.0、Ninja、Release、`EDR_IMONITOR=OFF`。正式产品与五项新增 CTest 已接线；原生测试目标所需 rule_lint 依赖逐个补齐。

| 验证 | 结果 | 仓库内证据 |
| --- | --- | --- |
| 独立完整构建 | 816 个编译/链接步骤，退出 0 | `.omo/validation-expansion-20261011/full-build.log` |
| 最终增量构建 | 最后 11 个步骤重编 triage、quarantine 及相关测试/产品，退出 0；此前 registry 与 spool 接线已重编 | `.omo/validation-expansion-20261011/full-build-final.log`、`full-build-registry-green.log` |
| 完整 CTest | parallel=4；47 项中 46 通过、1 项权限跳过，0 失败，退出 0 | `.omo/validation-expansion-20261011/ctest-final.log` |
| 控制台全量 | 171/171 通过，0 失败、0 跳过 | `.omo/validation-expansion-20261011/console-final.log` |
| 产品 selftest | 启用/禁用分别 16/13 条告警，退出 0；启用含 EDR-517/519，禁用不含两条新告警，均保留 EDR-001/004 | `.omo/validation-expansion-20261011/selftest-enabled-final.log`、`selftest-disabled-final.log`；旧产品缺新规则的 red 为 `selftest-red.log` |
| 专项 red/green | 登录、DNS、配置/生产规则、真实当前进程上下文、规则热重载与控制台边界已逐项验证 | `.omo/validation-expansion-20261011/`、`.omo/value-expansion-20261011/`；registry 专项为 `edr_registry_watch_snapshot_tests` |
| 头文件依赖/源码稳定性 | main 217、registry watcher 7、triage 4 条依赖均 VALID，triage 明确跟踪 owner_only_sd.h；构建前后 1063 个源码/配置/规则/测试/代理文件哈希无差异 | `.omo/validation-expansion-20261011/main-header-deps.log`、`collector-header-deps.log`、`triage-header-deps.log`、`source-stability.log` |
| 代理配置及测试 | Cursor/Codex 各 38，配置测试 9/9，退出 0 | `.omo/validation-expansion-20261011/agent-check.log`、`agent-tests.log` |
| README/空白门禁 | 实际执行 plain README gate，退出 0；tracked diff --check 退出 0，12 个新增代码/文档文件无空白错误 | `.omo/validation-expansion-20261011/readme-final.log`、`git-diff-check-final.log`、`whitespace-summary.log` |

`--selftest` 仅在显式启用新检测器时追加合成认证/DNS 序列，验证 EDR-517/519 从事件分派到告警的完整产品管道；默认关闭时保留原自测事件。测试配置关闭外发及自动响应，使用本阶段独立输出目录。生产规则测试另外覆盖 EDR-518/519 的 54/55/74/75/100/101 和事件类型反例。

并行工作区说明：本阶段交付期间另有 owner-only ACL、事件日志 bookmark 及 reporter spool 改动进入工作区；这些实现不归因于本阶段。主代理保留并复核现状，修正 quarantine 测试中的 SID 错误码类型，以及 owner/DACL 测试所需的 WRITE_OWNER 和先取得 metadata 句柄顺序。spool 损坏记录 fixture 同样指定 owner，并要求错误包含 invalid magic，确保测试实际进入损坏内容解析。生产 quarantine 实现没有改动。并行修改导致的编译/权限失败证据与后续回归分别保存在 `build-acl-type-red.log`、`acl-rights-green.log`、`reporter-fixture-red.log`、`reporter-fixture-green.log`；最终完整 CTest 在最后测试变更重编后执行。

用户随后要求不再启用子代理，最后一轮收尾全部由主代理执行。主代理发现验收后新增的 triage 目录 owner 固定、quarantine 测试 sidecar 权限与 owner 固定，以及四个新增角色的 effort 校验映射，保留并审查这些改动后重新构建、运行完整 CTest、两种产品 selftest 和代理配置/9 项测试。quarantine_actions.cpp 的文件哈希变化没有 Git 内容差异；仍重编了相关目标，生产隔离逻辑没有语义修改。控制台相关源码未变化，沿用本阶段已有 171/171 的全量结果。

本机非管理员；生产隔离恢复测试的权限跳过单列，不能算通过。本阶段没有加载真实驱动、执行恶意样本或进行真实攻击流量验收，用户态合成事件和当前进程上下文测试不能替代管理员采集环境验收。


### Registry watcher 完整快照与健康状态

`RegWatchCollector` 继续监视既有静态目标，并周期性枚举 HKU 中已加载用户 SID 下的四类浅层浏览器策略/扩展路径，因此不依赖当前进程 HKCU 代表交互用户。首次完整采样只建立基线，不产生新增值告警。后续每个目标独立提交完整快照：读取失败、枚举失败或候选超预算时不发布部分值并保留该目标旧基线；完整确认缺失的目标按空快照处理，之后重建时当前值会作为新增变化报告一次。HKU 集合枚举失败时保留原动态目标及基线，且该周期遇到缺失路径也不清空其基线；只有完整枚举才能移除已卸载 SID 的目标。

默认上限为 2080 个总目标（其中最多 2048 个动态目标）、每目标最多 4096 个值、总计最多 65536 个值、每目标 payload 16 MiB、所有保留快照 payload 合计 64 MiB；一次值枚举最多扫描 16384 项。超过任一限制会拒绝该目标候选，保留既有快照。健康状态通过 atomics 发布：`configured_targets`、`active_watches`、`missing_targets`、`current_read_failures`、`current_notification_arm_failures` 及累计 `read_failures`、`notification_arm_failures`。配置及活动计数指静态通知目标，缺失和读取失败计数同时覆盖动态目标。运行中存在当前读取/arm 错误、缺失目标或活动 watch 少于配置目标时为 `degraded`；恢复周期可清除当前错误/缺失计数但累计失败保留。没有当前降级条件时保留 `starting` 或已有 `source_error`，不擅自改为 running；停止时活动 watch 计为 0。

新增 CTest `edr_registry_watch_snapshot_tests` 覆盖独立目标基线、失败后恢复、缺失/重建、动态 HKU 枚举失败与卸载协调、聚合配额、健康计数、停止状态及临时 HKCU 完整读取/扫描超限。

## 本阶段边界

响应审计 append 仍沿用既有同步写入契约。改为异步需要先约定操作响应何时可以确认落盘、并发队列顺序及停机冲刷；只替换成 Promise 会改变审计可靠性。incident 达到已有持久化上限后会明确报告 truncated/dropped，链安全轮转还需要保留策略、跨段验证/查询及故障恢复格式。外部审计信任锚缺少可信服务/信任根，驱动/管理员实际采集验收也需要对应环境。本阶段的只读查询保留完整性与资源上限，不把有限尾窗口当作全历史验证。

查询读取复用 Node 官方 FileHandle API，参考 [Node.js fs 文档](https://github.com/nodejs/node/blob/main/doc/api/fs.md)（经 Context7 核对）；DNS 状态 9003 的语义参考 [Microsoft Windows DNS 错误码](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--9000-11999-)。
