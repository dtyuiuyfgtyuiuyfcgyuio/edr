# EDR 分阶段实施记录 — 2026-10-28

实施对象为 `C:\Users\111\edr`，基线 HEAD `484ebf5`，保留审查时已有 dirty 文件。按[实施计划](superpowers/plans/2026-10-28-edr-project-remediation.md)由主对话独立实施，不启动子代理，不提交或发布。原始[审查报告](EDR_PROJECT_AUDIT_2026-10-28.md)保留为当时快照，当前状态以本记录和计划进度为准。

## T1 / E28-01：摄取持久化确认

### 实现

- events 和 alerts/Falco 均在 append、fsync、close 成功后才更新去重、内存窗口与进程索引；失败请求不再污染成功状态。
- append-open 失败未写入当前记录，可在修复权限/容量后重试；部分 write、fsync 或 close 失败时结果不确定，对相应账本锁存错误，重复请求也不得以 dedup 返回成功。
- 摄取写入前核对同一描述符上的末字节。旧尾记录没有提交换行则拒绝追加，保留原字节，不自动补换行、清空或截断。
- `GET /api/stats` 新增 `ingest_storage`，分列 `alerts/events` 的 `state: ready|recovery_required` 和 `error_code`；错误仅返回逻辑状态/代码，不向 HTTP 客户端暴露绝对路径。
- 不确定写入时返回 `503 code=ingest_storage_unavailable`。故障隔离到当前账本；恢复需要停止实例、核验和必要修复，再重启，不新增绕过开关。
- 若 write 与 close 同时失败，保留首个错误。已有通用 append 路径仍显式抛错。

### 验证

证据：`.omo/evidence/edr-remediation-20261028/`。初始服务端副本、dirty 状态与哈希见 `baseline.json` / `console__server.js.before`。

| 检查 | 结果 | 原始证据 |
| --- | --- | --- |
| 正式 HTTP 故障矩阵 | 原实现 22/22 失败；修复后通过。覆盖三条路由、打开/写入/部分写入/fsync/close/双重失败、残尾、批次持久前缀 | `t1-baseline-red.log`、`t1-green.log` |
| WinHTTP/Reporter/spool 联调 | 原实现 2/2 失败；修复后 2/2 通过。真实 POST 重试成功要求接收端存在记录；接收端结果不确定则发送端保留 spool | `t1-native-red.log`、`t1-native-green.log` |
| 控制台完整回归 | 325 项：324 通过、1 原生管道测试因未设置 EDR_BIN 跳过、0 失败；Reporter 探针已显式提供 | `console-t1-final.log` |
| 增量 Release 构建 | 退出 0，沿用本聊天独立构建树，新增生产 Reporter 探针；未重建或加载驱动 | `build.log` |
| 完整 CTest | 99 项：98 通过、1 权限跳过、0 失败，退出 0；120.91 秒。原生管道 Node 子测试仍因 EPERM 跳过，不能计作管道动作通过 | `ctest-t1.log` |
| 产品 selftest | 退出 0，13 条有效告警，含 EDR-001/EDR-004，独立输出 | `t1-selftest.log` |
| README/空白/自审 | 同步、git diff --check 通过；按用户要求由主对话自审，没有独立代理复核 | `readme-t1.log`、`whitespace-t1.log`、`progress.md` |

最初 Falco 测试夹具缺少 source/hostname/tags，已修正；保留首轮日志，并使用原始服务端副本重新跑完有效的 22 项 RED，避免将输入校验失败误当成存储回归证据。baseline-loader 只在测试 worker 内装载原始模块，不替换工作区产品文件。

## T2 / E28-04、E28-05：有界启动恢复与错误分类

复用既有同步尾读 helper；删除普通账本全量读取与吞错实现。alerts/events/triage 每账本 16MiB 读取窗、至多一个前置边界字节、512KiB 单行限制和现有条数限制；最早/最新顺序保持与原文件一致。只有提交换行结束的记录进入恢复。相同描述符与命名路径的前后元数据变化、短读和权限错误拒绝初始化；不存在的文件明确报告 missing。

`/api/stats.recovery` 分列 complete/partial/missing、截断、JSON/UTF-8/字段错误和预算。权限失败不再映射为正常零条；代价是该实例会暂时停止提供其他健康查询，直到核验账本后重新启动。retro hunt 的初始 stat 只容忍 ENOENT，目录与 EACCES 等错误显式失败。

| 检查 | 结果 | 证据 |
| --- | --- | --- |
| 恢复专项 | 12 项通过；原实现 11 项失败、1 项已有 Unicode 行边界行为通过；语义非法记录另保留从 complete 到 partial 的 RED | `t2-baseline-final-red.log`、`t2-semantic-red.log`、`t2-green.log` |
| 读取/竞态边界 | 覆盖真实字节计数、恰好行边界、parseable 残尾、空文件/缺文件、EACCES、短读、追加变化、命名路径身份变化、UTF-8 与合法大记录 | `t2-green.log` |
| 定向回归 | 恢复 + server + retro hunt 共 93 通过、0 失败 | `t2-green.log` |
| 控制台完整回归 | 337 项：336 通过、1 原生管道子测试因未设置 EDR_BIN 跳过、0 失败；真实 Reporter 联调两项已执行 | `console-t2-final.log` |
| 只读 MCP | 29/29 通过 | `mcp-final.log` |

T2 仅修改 Node 读取路径和测试，没有修改原生产品源码。T1 的完整 99 项 CTest、Release 和产品 selftest 记录保留；最终控制台全量重新执行了真实 Reporter/WinHTTP/spool 联调。没有把重复运行未变更的原生测试计作新增功能证据。

## 其他任务

**再次验收（2026-10-28）：** 本批 T1/T2 功能、Release、全量 CTest/控制台、MCP 和文档门禁重跑通过；额外增加原生告警到 Node 的独立验链后，发现历史已存在的 AC28-01 数字规范化不兼容，综合验收暂不通过。13 条可解析告警不代表 13 条跨语言验链通过。详见[本次验收记录](EDR_ACCEPTANCE_2026-10-28.md)。

T3～T13 尚未在本记录中验收；Sysmon/驱动/权限/安装等现场状态继续按原审查区分。首批本地修复不替代现场验收，也不表示整份计划已全部完成。
