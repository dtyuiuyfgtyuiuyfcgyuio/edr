# EDR 增量能力实施计划

**目标：** 在保留当前未提交实现的基础上增加可验证的检测闭环、统一规则校验及可扩展的可信查询。

**授权与约束：** 用户明确要求主动选择、直接实现、测试及集成；主代理负责架构和共享接线，子代理全部使用 GPT-6 Luna。保留现有架构、公共组件及 dirty 工作；不提交或发布。各子代理按复杂度选择分析深度，当前工具没有运行中调整模型 effort 的接口。

**架构：** 继续使用 Inspects → Enrich → RuleEngine → Alerter/Reporter。检测功能 opt-in、仅 alert/log。规则对同一读取快照 lint/parse 后原子发布。控制台复用既有异步完整历史验链与稳定文件快照，不降低完整性门控。

## 当前证据及优先级

- 已有行为基线、词法 DGA、DNS beacon、失败登录计数，排除重复实现。
- P1/P2：多次失败后同源同账号远程成功登录尚无闭环；需要端点/来源、域账号、时间窗口及本地地址过滤。
- P2：lint CLI/CTest 已实现，但规则加载/热重载仍未执行 lint policy errors。
- P2：审计验链 HTTP 接口仍同步全文件读取；incident 回放完整但输出 1000 条上限造成过滤、统计及详情不完整。
- P2 后续已实施：DNS name-error 比例及高多样性失败查询，新增可靠进程归因采集、两档规则与专属测试。同步响应审计尾读异步化也已纳入本阶段。
- P2 最终缺口复核追加：registry watcher 读取失败的候选曾替换有效基线，且目标覆盖健康不明确；按目标完整提交，失败保留旧基线，增加健康状态与专属故障/恢复测试。

## 文件所有权与接口

- 登录代理：新增 user/logon_success_detector.h/.cpp 与专属 tests/logon_success_detector_tests.cpp；提交配置/输出字段/构造/分派接线契约。共享 config/event/main/CMake/rules 由主代理修改。
- 规则代理：user/rule_engine.cpp 及 tests/rule_engine_reload_tests.cpp；需要 user/rule_lint.cpp 依赖的正式源列表由主代理补齐。运行时命名格式 bad_id 为 advisory，以保留既有非空自定义 ID；其余 errors 拒绝，warnings 保持兼容。出厂 CLI 的命名格式校验仍严格；lint 不替代完整 runtime schema parser。
- 查询代理：console/server.js、console/incidents.js 及相关专属 Node 测试。完整状态最多 50000、有界文件/记录扫描；列表筛选和分页前不裁剪，详情可访问完整可信状态；summary/total 在完整候选上计算。审计验链只返回已验证稳定快照。
- 主代理：共享接线、生产规则及正反例、README/CODE_WIKI、集成验收。
- DNS 代理：新增 user/dns_failure_detector.h/.cpp 与 tests/dns_failure_detector_tests.cpp，窗口 256 条上限、可靠进程实例、状态 0/9003 严格语义，55→75 可升级；source/可选 endpoint 按长度前缀隔离。共享接线和 ResolveProcessContext/collector_dns 由主代理修改。
- 登录代理复用承担 registry watcher：仅 collector_reg_watch.cpp/.h 与新增 registry_watch_snapshot_tests.cpp；checked reader/目标基线更新 helper 与生产共用，公共 collector 层不重构，CMake/文档由主代理接线。默认限制 2080 个总目标、2048 个动态目标、每目标 4096 值、总计 65536 值、每目标 16 MiB、总 payload 64 MiB，单次最多枚举 16384 项；失败/超限不提交部分快照。完整采样后动态 HKU 集合才可协调卸载；集合失败保留旧目标和缺失目标基线。

## 测试与验收

- [x] 保存基线 diff/源码哈希；建立独立 MSVC 14.44/Ninja Release 构建。
- [x] 已实现任务先写失败行为回归，再最小实现，记录 red/green。
- [x] 登录：跨 IP/账号/域/端点、时间窗/迟到/未来、重复成功/本地地址、容量与禁用反例。
- [x] 规则：初次 lint error 拒绝、warning/历史 ID 兼容、坏替换保留旧行为、修正后可重载；保持文件内容快照一致。
- [x] 查询：超过 1000 个状态的 total/summary/过滤/详情/分页，流式验链资源边界与事件循环让出、坏链、断尾和变更快照。
- [x] 主代理统一复核已实现检测/查询质量、安全、性能和契约；子代理独立复核并确认修正。
- [x] registry watcher：完整/缺失/失败候选与独立目标、HKU 集合失败/恢复、临时 HKCU 真读取、健康计数（CTest `edr_registry_watch_snapshot_tests`）。
- [x] 独立完整构建 816 步，退出 0；最终增量重编 11 步，退出 0；Node 全量 171/171，0 失败、0 跳过；最新代理配置 38/38 + 9/9。
- [x] 完整 CTest：47 项中 46 通过、1 权限跳过，退出 0；最新产品 selftest 启用/禁用均通过；main/registry 依赖有效；1063 个相关文件的最终构建前后哈希一致。
- [x] README 同步及 git diff --check：实际 plain gate 与 tracked diff check 退出 0，新增代码/文档另行检查无空白错误。
- [x] 权限跳过及未实测采集环境单独报告，不能算通过：`edr_quarantine_restore_native_tests` 因权限跳过；无驱动加载、真实恶意样本或真实攻击遥测验收。

## 进度

本阶段实现、审查、整合与验收已完成。检测、查询和 registry watcher 可靠性已通过构建、完整 CTest、控制台与产品自测。并行进入的 ACL 测试变更已统一修复、复核和重编，源码稳定性已确认，文档及空白门禁通过。权限限制和未实测采集环境单列，完整交付证据见 `docs/EDR_VALUE_EXPANSION_2026-10-11.md`。

最后一轮遵循用户“不再开子代理”的要求，由主代理独立核对验收后的 triage/sidecar/代理校验改动，重编 11 步后重跑完整 CTest、两种 selftest 与代理配置测试；最终证据对应当前源码。
