# Sysmon EventID 9 生产订阅观测 — 2026-10-27

## 基线与本轮边界

实施目录为 `C:\Users\111\edr`，开始时 HEAD 为 `484ebf5`，包含其他任务的未提交改动。本轮保留它们；原始 diff、状态及目标文件哈希保存于 `.omo/evidence/edr-sysmon-observe-20261027/`。

`35691f9` 已包含 Sysmon RawAccessRead 解析、查询和 EDR-544；已有未提交实现又修复了 `ERROR_TIMEOUT`/耗尽区分与 ResetEvent 竞态，并覆盖九个生产 collector 场景。本轮扩展这些实现，不修改解析契约或生产规则。

2026-10-25 的 `.omo/evidence/edr-live-20261025/sysmon-live-result.json` 显示原始读取触发退出 0，但生产探针的 events/pushed/EDR-544 均为 0，render/parse/source/queue 错误也为 0。独立日志已保存 PID 10880 的原生 EventID 9。旧探针没有保存后来的来源扩展计数，因此该证据只确认来源生成及零交付，尚未定位订阅、唤醒或拉取中的具体断点。

## 生产观测与构建

设置环境变量后启动同一生产采集器：

```powershell
$env:EDR_SYSMON_TRACE = '1'
# 正常启动 edr；将 stderr 重定向到本次独立证据文件。
```

详细诊断默认关闭；健康计数始终可见。生产模式仍为 pull，callback 为 null，单一线程读取本订阅。JSONL 用运行标识、时间、线程、阶段、API 返回/错误和原生 EventID/EventRecordID 关联订阅、wait、next、reset、render、queue、parse、bus 和 close。stderr 同时保留既有文本日志；只把以 `{` 开始且 `component="edr-sysmon"` 的记录作为本组件结构化诊断，不把整条 stderr 流假定为纯 JSONL。日志不含完整 XML。诊断不补读、不切换订阅模式、不重订阅。健康输出合并通用与扩展计数，同名字段以通用值为准，保留 64 项截断上限。

来源计数包括 `subscribe_attempts/successes/failures`、`wait_calls/wakes/timeouts/failures`、`provider_wakes/stop_wakes`、`next_calls/batches/drained/no_more_items/timeouts/errors`、`reset_successes/failures`、`rendered/queued/pushed`、`pull_ready`、`trace_errors/close_errors` 和 `last_source_error`。`next_drained` 是拉取记录数，不是耗尽次数；预期的 EvtNext FALSE/ERROR_TIMEOUT 与 FALSE/ERROR_NO_MORE_ITEMS 保留原始返回和错误码，但不增加来源故障。计数在同一 collector 对象内累计，显式重启清除本次失败状态；`pull_ready` 也累计，因此 readiness 同时检查 running/state。诊断系统属性读取或诊断句柄关闭失败只增加 trace_errors，不改变事件交付结果。

手动探针需显式构建，不随默认目标构建，也不注册为 CTest：

```powershell
cmake --build build-edr-sysmon-observe-20261027 --config Release --target edr_sysmon_live_probe
```

构建使用 C++17、MSVC 14.44、Windows SDK 10.0.22621.0、Ninja、Release、`EDR_IMONITOR=OFF` 和 `BUILD_TESTING=ON`。探针直接链接生产 collector；独立 push callback 对照使用相同查询和独立句柄，不读取生产 pull 的结果集。callback 的借用事件句柄只在回调内读取，由 WinEvt 管理生命周期。

## 来宾复验步骤与判读

在已经安装 Sysmon、记录 RawAccessRead 且当前用户具有频道读取权限的来宾内运行。准备本次构建的探针、正式规则和既有 `raw_read.exe`；不安装或重配置 Sysmon，不加载驱动或改变安全产品策略。

```powershell
.\scripts\verify_sysmon_delivery.ps1 `
  -ProbeExe 'C:\edr\edr_sysmon_live_probe.exe' `
  -RulesPath 'C:\edr\rules\rules.json' `
  -OutputDirectory 'C:\edr-evidence\sysmon9-new-run' `
  -DurationSeconds 15 `
  -TriggerExe 'C:\edr\raw_read.exe'
```

输出目录必须是本次空目录。runner 等待两个订阅和生产 pull 线程 ready 后执行显式指定的触发器，保存 UTC 窗口、触发器输出/退出码、频道状态、并行 EDR 进程、独立查询 XML/RecordID、callback、生产 stderr、业务事件、告警、健康、总线统计与最终摘要。`artifacts/` 保存原生探针输出，目录根保存 runner.json 和两个进程的 stdout/stderr。未指定触发器时可在 ready 后从另一终端人工触发，禁止把未生成事件的空窗口当作成功。

runner 对同一 EventRecordID 求独立原生日志、push callback、生产 bus trace 的交集；有触发器时再约束触发 PID 及触发开始/结束 UTC，避免其他进程、PID 重用和观察结束后的事件提供假成功。summary.json 分列 collection_ok、rule_ok、实际 EDR-544/生产 EventID 9 数量及计划退出码；runner.json 另保存真实进程退出码及可用性。ready 超时在终止并等待子进程后记录；证据读写/解析错误不会被空数组或成功结论掩盖。另记录 System 104/Security 1102 清空日志观测及频道前后状态，读取受权限限制时明确返回不完整证据。

| 证据 | 可确认结论 |
| --- | --- |
| EvtSubscribe 失败 | 保存原始错误，按频道、查询、权限、bookmark 分流 |
| 订阅成功，只有 wait timeout | 未观察到通知；先验证 ready 后的源记录及查询是否匹配 |
| wait 唤醒，next 返回 timeout/错误 | 故障调查进入唤醒后的拉取阶段；timeout 不等于耗尽 |
| next 有记录，后续阶段计数停止 | 按 EventRecordID/本次事件序号定位 render、queue、parse 或 bus |
| 独立 callback 有同一记录，生产未交付 | 缩小到生产 pull 路径，但不足以单独断言具体根因 |
| 生产交付 EventID 9，EDR-544 为零 | 采集与规则分别报告，继续检查规则输入/命中，不重写解析器来掩盖订阅问题 |

对照实际查询、订阅 flags、启动 UTC、进程 PID、RecordID 和日志清空/配置变化。多个订阅各有结果集；禁止多个线程共同消费同一生产订阅句柄。只记录并行消费者，不因同时存在其他 EDR 就推断其“抢走”事件。

## 本机验证与待验

本机命令与原始输出位于 `.omo/evidence/edr-sysmon-observe-20261027/`。

| 检查 | 状态/证据 |
| --- | --- |
| 健康计数合并回归 | RED：通用 events_pushed 被覆盖；GREEN：合并后通过，含既有容量/可用性测试；`health-red.log`、`health-green.log` |
| 控制台全量 | 300 通过、1 跳过、0 失败；`console.log` |
| Release 默认目标及独立探针 | 构建退出 0；`build-full.log`、`build-final.log`、`build-test-final.log` |
| 原生专项 | collector、health、RawAccessRead、parser 四项通过；`targeted-corrected.log`；collector 最新独立运行 failures=0，`collector-green.log` |
| collector 历史对照与稳定性 | 当前测试对 hash 核实的原 collector 编译后 failures=110；正式实现 failures=0，连续 20 次通过；`collector-baseline-red.log`、`collector-repeat-final.log` |
| 完整 CTest | **98 项：97 通过、1 权限跳过、0 失败**，43.89 秒；`ctest-final.log`；跳过项为 edr_quarantine_restore_native_tests，不计入通过数 |
| 产品 selftest | 退出 0；`selftest.log`；使用原生 XML 注入，不是现场来源证明 |
| 探针离线契约 | **5/5**：参数、缺规则、非空目录及文件路径；未创建真实订阅，`probe-contract-green.log` |
| Windows PowerShell 5.1 runner | 六项记录交集契约、受控进程正例、畸形证据和 ready 超时/退出清理通过；`runner-red.log`、`runner-green.log`；WinEvt 在系统边界被受控数据替换 |
| 空白检查、只读审查 | 空白检查退出 0；独立 Luna 只读审查的具体问题已修复并由回归核实，`whitespace.log`、`progress.md` |
| README 同步 | 收尾执行 node scripts/readme_sync_check.js；结果保存为 readme.log |
| 原来宾 EventID 9 同窗口复验 | **待验**：本轮未启动或操作来宾 |

本机注入测试只能证明真实 collector 的边界处理与诊断逻辑。原来宾生产断点、Sysmon 配置/权限及端到端交付仍需上述现场证据；驱动签名、Verifier 和安全产品行为不在本轮验收范围。

本轮保留了首轮失败：原生总测试仍断言来源计数替换通用计数，已按确认的新契约更新；USB 测试先观察到提交、后观察到丢弃的时间差造成竞态，测试改为等待实际丢弃计数。Sysmon 正常输入夹具同样需要控制源交付速率，避免把生产 try-lock 队列的显式丢弃当成正常交付断言；停止竞态则按 rendered=queued+dropped、queued=pushed 验证。上述修改只校正测试的同步和契约，不放宽生产丢弃或修改检测规则。

离线工具测试可单独重复运行：

```powershell
py -3.12 -X utf8 tests/sysmon_live_probe_contract_tests.py build-edr-sysmon-observe-20261027/edr_sysmon_live_probe.exe
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/sysmon_live_runner_tests.ps1
```

API 契约依据：[EvtSubscribe](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe)、[EvtNext](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtnext)、[EVT_SUBSCRIBE_CALLBACK](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nc-winevt-evt_subscribe_callback)。
