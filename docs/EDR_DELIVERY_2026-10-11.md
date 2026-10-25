# EDR 行为学习基线交付记录（2026-10-11）

本次承接已经开始但尚未完成的行为基线工作，并复查当前源码、旧交付记录和独立 IDA/Lumina 会话。此前已完成的检测扩展、控制台 WebSocket 修复及 GitLab 发布没有重复实施。当前工作区原有修改与工具文件保留；本次没有提交或发布新的版本。

## 实现与接线

`BehaviorBaselineDetector` 已接入 `Inspects → Enrich → RuleEngine` 管道、配置、生产构建和两个 CTest 目标。默认关闭，按映像文件名学习子进程、写目录及连接端点；训练结束后冻结集合，类别偏离分别为 40/30/30 分。EDR-515 对 55–74 分记录，EDR-516 对 75–100 分告警。偏离属于调查线索，同名程序与合法升级可能产生偏离，规则不请求破坏性响应。

状态容量、每类观察集合及文件大小均有上限。年龄失效会清空旧观察重新训练；迟到与超过本机时间 300 秒的未来事件不会修改状态。持久化保留精确 100ns 事件游标与污染标记，拒绝损坏候选的整体加载，保存使用独占的唯一临时文件、flush 和原子替换。旧版缺少精确游标的文件迁移到保存秒末，可能跳过不足一秒的新事件；详见 CODE_WIKI。

配置加载严格检查类型、整数范围与嵌入 NUL，并保持失败原子性。污染保护依赖 `behavior_enrich.enable=true` 提供 `chain_score`；仅开启基线时启动日志提示缺少该输入。写目录学习需要带映像归因的 FILE_CREATE（例如 Sysmon Event ID 11），缺少映像的回退遥测会跳过。非空基线路径的父目录须已存在并由可信管理员保护，空路径仅在内存运行。正常停止与产品自测均在消费线程退出后保存。

## 当前验证证据

独立 Release 构建目录为 `build-edr-continuation-20261011`，配置使用 MSVC 14.44、Ninja、Windows SDK 10.0.22621.0 与 `EDR_IMONITOR=OFF`。全部构建 798 步退出 0；最终增量 7 步重新编译最后的检测器及边界测试改动，退出 0。现有其他模块仍有非阻塞 MSVC 警告，不属于本次修复结果。

| 验证 | 当前结果 | 证据（仓库内相对路径） |
| --- | --- | --- |
| 全量及最终增量构建 | 两次退出 0 | `.omo/validation-20261011/full-build.log`、`full-build-final.log` |
| 完整 CTest | 注册 42 项；41 通过、1 权限跳过、0 失败；退出 0 | `.omo/validation-20261011/ctest-final.log` |
| 行为基线核心/边界 | 两个目标通过；边界覆盖 13 场景 | CTest 日志及 `baseline-legacy-green.log` |
| 控制台 | 163/163 通过，0 跳过；包含六项 WebSocket 回归 | `.omo/validation-20261011/console.log` |
| 产品自测 | 默认关闭、内存、保存、重载、污染输入开启、健康关闭六种配置均退出 0 | `.omo/validation-20261011/selftest-matrix-1791694431183/results.json` 与各配置日志 |
| Ninja 头文件依赖 | main 对象有 215 项有效依赖，包含 config/event_bus/behavior_baseline 三个头 | `.omo/validation-20261011/main-header-deps.log` |
| 源码稳定性 | 构建前后核对 13 个功能源码/配置/规则/测试文件，SHA256 无变化 | `.omo/validation-20261011/source-final-before-build.json`、`source-final-after-tests.json` |
| 代理定义与测试 | Cursor/Codex 各 38 个，无缺失/正文差异/模型或 effort 问题；配置测试 9/9，均退出 0 | `.omo/validation-20261011/agent-check-final.log`、`agent-tests-final.log` |
| README 与空白门禁 | 普通 README 检查与 `git diff --check` 均退出 0 | `.omo/validation-20261011/readme-final.log`、`git-diff-check-final.log` |

`edr_quarantine_restore_native_tests` 要求的生产隔离恢复权限不满足，CTest 将其标记为跳过；这不是通过。此次验证未加载真实驱动，也未执行恶意样本。用户态构建、合成事件和静态规则验证不能替代真实采集环境验收。

## 代理协作与剩余外部阻塞

本次新派发子代理均显式使用 GPT-6 Luna，主代理串行处理共享接线并整合验证。Cursor/Codex 定义均为 38 个，新增行为基线、持久化完整性复核、规则 lint 启动门禁和控制台流式查询四个角色。定义检查与配置测试只证明配置一致性，不证明当前会话已经加载这些角色。

已修正两处职责重叠：行为基线角色直接拥有检测器与专属测试，配置/规则/事件及共享接线提交契约与请求交主代理安排；新 lint 角色负责启动策略、专属测试与方案，既有规则校验门禁角色负责 lint 实现、正式目标和 CI/CTest。Markdown 与 TOML 正文同步。Python 启动仍提示库前缀信息，但检查与测试退出码均为 0。

本机独立 IDA MCP 会话已恢复，`127.0.0.1:13339` 的 `server_health` 再次返回 `status=ok`，自动分析和 Hex-Rays 就绪。外部 `lumina.hex-rays.com:443` 客户端仍报 `lumina: bad signature`，未取得客户端，也未完成有效的 `pull_md` 或匹配验证。现有官方配置与本机证据没有给出可验证的本地修复；此项保留为外部阻塞。原静态分析报告保留，样本未执行，未 Push metadata。
