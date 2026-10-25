# EDR 采集可靠性与账本查询容量交付记录

**实施日期：** 2026-10-12；**最终验收日期：** 2026-10-14。

**范围：** 账户、共享、监听、防火墙与文件完整性采集；控制台账本查询并发准入。
**最终状态：** 实现、审查和集成完成。Release build、CTest、Node、双配置产品 selftest、agent 校验及源码稳定性验证通过；权限跳过项单列。README 同步和空白门禁的最终结果见下文。

## 实现内容

本阶段复用现有事件管线、配置键、规则与采集开关，没有新增配置键或检测规则。所有采集器按完整快照更新各自基线；首次完整结果仅用于初始化。

| 能力 | 行为 |
| --- | --- |
| 本地账户与组 | `NetUserEnum` 用户域与各配置组独立分页、验证和提交。失败及组 Missing 保留对应域基线；完整用户/组快照才参与 diff。健康分别报告当前完整、Missing、Failed、Pending 域以及可用性。 |
| SMB 共享 | `NetShareEnum` 有界分页，所有页完整才提交。失败、空的 `ERROR_MORE_DATA` 页、循环游标、重复共享名或预算超限保留旧基线；完整空集能产生 removal，后续轮询继续运行。 |
| TCP/UDP 监听 | TCP4、UDP4、TCP6、UDP6 四个独立完整快照；事件提供 `listener.address_family`。端点以地址、IPv6 scope、端口、PID 和可靠进程创建时间识别。`A → unknown → A` 静默，`A → unknown → B` 使用旧上下文报告 remove、新上下文报告 add。语义完全相同的原生重复项折叠；上下文冲突则拒绝该域候选。 |
| Windows 防火墙规则 | 对注册表快照设置枚举数、单值和总 payload 上限；读取前后比较 value count 与 FILETIME，发现变化最多重试 8 次。失败保留基线；明确 Missing 是完整空集。原始注册表值变化即使解析后字段相同也产生 modified。 |
| 文件完整性（FIM） | 固定监控路径；`GetFileReputation` 在同一文件句柄上取得身份并计算 SHA-256。只有 `ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND` 是 Missing；权限、读取、身份和散列错误及 oversized 都保留既有基线。健康字段分别显示当前失败和当前超限未覆盖数。 |
| 历史账本查询 | `/api/audit/chain/verify` 与四条 incident 查询路由按每个 `createRuntime()` 共享两个执行槽。鉴权和参数验证先执行；超额请求立即返回 HTTP 503、`code=ledger_query_busy` 与 `Retry-After: 1`，不排队、不缓存、不合并扫描。成功、提前返回及异常路径都释放槽位。 |

五个采集器接入现有采集器健康心跳；具备健康快照接口的采集器实现从 19 个增至 24 个，运行时仅报告实际启动的组件。其开关及轮询设置继续使用 `config/edr.config.json` 中已有的 `enable_local_account_monitor`、`local_account_poll_ms`、`local_account_watch_groups`、`enable_share_monitor`、`share_poll_ms`、`enable_listener_monitor`、`listener_poll_ms`、`enable_firewall_monitor`、`firewall_poll_ms`、`enable_fim_monitor`、`fim_poll_ms`、`fim_max_file_bytes` 与 `fim_watch_files`。

分页读取无法提供跨页事务快照。只有所有页成功、游标前进、数据验证通过且满足资源预算时，候选快照才替换基线。payload/节点计费是保守估算，不是进程 RSS 测量。分页及 buffer 释放约定已核对 [NetShareEnum 官方文档](https://learn.microsoft.com/en-us/windows/win32/api/lmshare/nf-lmshare-netshareenum)；异步文件句柄关闭与并发边界通过 Context7 核对 [Node.js fs 官方文档](https://github.com/nodejs/node/blob/main/doc/api/fs.md)。

## 验收矩阵

最终集成构建复用隔离目录 `build-edr-expansion-20261011`。主代理在 2026-10-12 记录初轮 743 步构建和最后 32 步增量构建均退出 0；最终构建日志显示 exit 0。

| 检查 | 结果 | 证据 |
| --- | --- | --- |
| Release build | exit 0；最后增量 32 步包含本阶段采集器和专属测试编译，以及 `edr.exe` 重链接 | `.omo/validation-expansion-20261012/final-build.log` |
| CTest | 54 项中 53 pass、1 skip、0 fail；进程 exit 0 | `.omo/validation-expansion-20261012/final-ctest.log` |
| Web 控制台 | 182/182 pass，0 fail、0 skip | `.omo/validation-expansion-20261012/final-console.log` |
| 启用配置 selftest | exit 0，16 条告警，包含 EDR-517 与 EDR-519 | `.omo/validation-expansion-20261012/selftest-final-enabled-1791809076356/results.json` |
| 禁用配置 selftest | exit 0，13 条告警 | `.omo/validation-expansion-20261012/selftest-final-disabled-1791809077129/results.json` |
| Agent 配置 | Cursor/Codex 各 38 个；缺失镜像、元数据差异、模型/effort 问题和解析错误均为 0 | `.omo/validation-expansion-20261012/final-agents.json` |

`edr_quarantine_restore_native_tests` 因运行进程缺少该生产隔离恢复测试要求的权限而被 CTest 标记为 skipped。这一项是跳过，不是通过；其余 53 项通过。

## 原生与临时 fixture 边界

- SMB 原生 smoke 只读查询本机共享：观察到 5 个共享，完成 2 次快照，0 个源错误。没有创建、修改或删除共享。证据目录：`.omo/validation-expansion-20261012/share-probe/`。
- Listener native smoke 读取完整 TCP/UDP IPv6 表，并对 loopback IPv6 TCP 与 UDP socket 做创建、读取和清理；它未生成攻击流量。证据：`.omo/validation-expansion-20261012/listener-final.log`，记录 18 个 listener 测试组和 smoke 通过。
- 本地账户 native read 只读枚举用户并检查唯一不存在组；未修改账户或组。
- FIM 使用临时目录内的测试文件和受控查询 seam；防火墙测试使用临时 HKCU 注册表 fixture。它们没有改动生产文件或系统防火墙规则。
- 未加载内核驱动、未执行真实攻击或恶意样本。定向和产品 selftest 结果不证明生产主机上的驱动、管理员采集或攻击链行为。
- FIM 查询同步运行在 collector worker 上。`Stop()` 设置停止标志并 join；若单次 `GetFileReputation` 调用阻塞，Stop 不能取消它，需等待此调用返回。

## 源码快照与最后收口

2026-10-14 续接核对了 1073 个源码、配置、规则、测试和 agent 文件，与 2026-10-12 的 `.omo/validation-expansion-20261012/final-before.json` 快照一致。收口时仅将两个新增测试文件末尾的 CRLF 统一为 LF，重新编译两个测试目标并重跑完整 CTest。最终构建及验收前后文件数均为 1073，哈希差异为 0，证据为 `.omo/validation-expansion-20261014/source-stability.json`。范围不包含文档、构建产物、vendor/node_modules 与运行日志。

当日复核日志集中于 `.omo/validation-expansion-20261014/`：`final-build.log`（Release 两个测试目标重编、exit 0）、`ctest.log`（53 pass / 1 权限 skip）、`console-full-20261014-124404.log`（182/182、exit 0）、`selftest-enabled.log` / `selftest-disabled.log`（16/13 告警、exit 0）、`agents.json`（38/38）、`agent-tests.log`（9/9）。Ninja 依赖记录中 main 对象有 217 个有效依赖，原生共享读取测试有 7 个有效依赖并包含其实际被测实现。最终文档及空白门禁见 `readme.log`、`tracked-whitespace.log`、`new-whitespace.log`。

`node scripts/readme_sync_check.js` 和 tracked `git diff --check` 均退出 0；12 个新增源/测试/文档文件另行检查无空白错误。README 事实与生成日期已同步至 2026-10-14，计划中所有当前可完成项均已勾选。
