# AC28-01：告警时间戳的精确编码与历史兼容

范围：原生 `Alerter` → 告警 JSONL → Node `verifyFileStream`，以及相同字节的原生重启续链。保留 [2026-10-28 验收原件](EDR_ACCEPTANCE_2026-10-28.md)及 `.omo/evidence/edr-t1t2-acceptance-20261028/` 原始证据。本次证据使用独占目录 `.omo/evidence/ac28-01-20261030/`。起点 HEAD 为 `8888899787f3d7f6898d62e6becab263fd0c63b5`；保留已有 README、iMonitorSDK 与两份 10-29 审查/计划改动。

## 根因与协议

旧告警输出 `ts_100ns:134376660920188499`。jsonlite/JSON.parse 都先转换为 double：C++ 整数格式化为 `134376660920188496`，Node 最短往返十进制为 `134376660920188500`。两者哈希输入不同；即使偶尔匹配，该 double 的多个原始低位取值仍会共享哈希，不能认证原始 tick。

复用 `EventToJsonLine` 的十进制字符串编码与已有 jsonlite/BCrypt/Node crypto、JSON、流式 verifier；无需新增整数解析或规范化依赖。

| 内容 | 唯一契约 |
| --- | --- |
| 新告警 `ts_100ns` | 所有 uint64 值均为规范无符号十进制字符串（`0` 或无前导零的正整数字符串）；不经过 double；覆盖至 `18446744073709551615` |
| 普通整数与 `chain_seq` | 保持 JSON number；整数绝对值不超过 `9007199254740991`；序号从 1 连续递增，耗尽拒绝写入 |
| payload 与链哈希 | 保持既有排序键、字符串转义、三项链公式；类型是哈希内容的一部分。`"123"` 与 `123` 不相等 |
| 格式识别 | 由 JSON 类型直接辨识；不新增算法版本，不尝试多种数字格式化算法 |
| 不安全数值 | 已有链内任何不安全整数或非有限 number 在哈希前拒绝；Node 返回 `valid:false`/`status:broken` 及明确整数兼容问题，原生 Open 失败；不等价于判定原件被篡改 |

## 历史兼容与操作边界

| 历史内容 | Node | 原生告警续写 |
| --- | --- | --- |
| 完整、安全 number 旧链 | 正常验证 | 验证全部历史后沿原序号/前驱追加字符串新记录，旧字节保持不变 |
| 完整、字符串时间戳新链 | 正常验证 | 正常续链 |
| 不安全 number 旧链（包括恰好能匹配旧哈希的值） | 明确拒绝，仍使用 broken 状态以保持现有读取门控 | 拒绝，保持文件字节不变 |
| 无链字段的连续旧前缀 | `legacy`，不声称已认证；其后新链为 `mixed` 且计入 `legacyPrefix` | 保留旧前缀，从序号 1/零前驱开始，之后必须逐条带链 |
| 改动、缺字段、断尾、链中插入无链行 | 拒绝 | 拒绝 |

不安全 number 的低位已被旧算法丢弃。本次不自动转换旧文件、重算旧链、修补断尾或降格为无链记录。运维应保留原文件及其来源哈希，显式选择新的告警路径开始新链；新文件不继承旧文件的完整性结论。本次不实现迁移工具。

告警 ingest 已接受精确字符串并以 BigInt 转换为 ISO 展示时间，字段值继续传入 Reporter/sink。incident/stage 的数值时间戳和历史 response outcome 身份兼容属于 10-29 计划的独立剩余范围，本次不将 E29-01/E29-16 或整体项目验收标为关闭。共享 Node 门控适用于所有账本：当前原生 incident writer 仍输出不安全 FILETIME number，这类链会被明确判为 broken，现有 incident 查询门控返回 503；本次没有把这些历史读取标为正常或已修复。

## 实施及验证清单

- [x] 用真实原生 writer 固化旧链字节夹具，建立能复现 AC28-01 的失败回归。
- [x] 告警输出精确字符串；两端拒绝不安全整数历史，保持安全旧链和无链前缀行为。
- [x] 跨进程重启、2^53 两侧/相邻低位/uint64 上界、Unicode/转义值、单 tick/字段/序号/断尾篡改回归通过。
- [x] 新产品 selftest 所有告警通过 verifyFileStream，受控篡改失败；旧验收原件保持不变。
- [x] Release、适用原生/控制台全量、README/agent/空白门禁通过，记录权限跳过及验证边界。

测试使用真实 `Alerter::Open/OnAlert`，不是 Node 合成记录模拟原生格式。`tests/fixtures/alert_chain_v1_*.jsonl` 由修复前 probe 产生，具体来源和哈希见本次证据。CTest `edr_alert_chain_cross_language_tests` 向 Node 注入本次构建的 `EDR_ALERT_CHAIN_PROBE`，缺二进制是失败；手工控制台全量需同样设置该环境变量。

历史夹具由本次 `tests/alert_chain_probe.cpp` 的初始版本链接起点 HEAD 的 `user/alerter.cpp` 生成（关闭脱敏和 Event Log，调用真实 Open/OnAlert；原始 exe/source 保存在证据目录）。SHA-256 如下，`.gitattributes` 将这些文件标为 `-text`，避免 Git 改变原始字节：

| 文件（`tests/fixtures/`） | 原始 `ts_100ns` number | SHA-256 |
| --- | --- | --- |
| `alert_chain_v1_safe.jsonl` | `9007199254740991` | `df5794259f487d0dd4f04361041f4e9452507a960572bd6062eaaaef8e88969f` |
| `alert_chain_v1_unsafe.jsonl` | `134376660920188499` | `35bb285afc14f27f4b181e9d24c99e5e2d0a366abec5762749b338e51bb005a3` |
| `alert_chain_v1_unsafe_matching.jsonl` | `9007199254740992` | `399a626eebf09f26f5c55c86cca70a36f812bc17f0ea6bc2cf606403501def1d` |

负对照 `historical-baseline.json` 使用起点 HEAD 的 Node 模块和修复前原生 exe：原始 `9007199254740992` 与只修改该字段为 `9007199254740993` 的副本，两端均接受（相同 double）。正式回归要求两份副本均明确拒绝不兼容编码。

## 本次验收结果

**AC28-01 的原生告警范围已关闭。** 新 writer 的精确时间戳、全量跨语言验链、重启续链与篡改拒绝均通过；旧不安全 number 历史被明确识别为不兼容，未重写原件。此结论不关闭整个 10-29 R1、E29-01/E29-16 或项目整体验收。

下表日志均位于 `.omo/evidence/ac28-01-20261030/`：

| 门禁 | 实际结果 | 证据 |
| --- | --- | --- |
| 失败回归 | 修复前 27 项中 7 失败，捕获 writer 数值格式及 unsafe 接受问题 | `regression-red.log` |
| 独立 Release | MSVC 14.44 / SDK 22621 / Ninja / Release / iMonitor OFF；完整编译退出 0，最后一次探针修改补编退出 0 | `toolchain.log`、`configure.log`、`build.log`、`build-final.log` |
| 跨语言与 Node 单元专项 | **27/27 通过，0 跳过**；含五项真实 native integration（两种重放入口） | `regression-green.log` |
| 产品 selftest | 退出 0；**13/13 告警全部 `status:verified`**，时间戳均为字符串，含 EDR-001/004 | `selftest.log`、`selftest-result.json`、`selftest-chain.json` |
| 产品实际篡改 | 只改第一条时间戳 1 tick，Node 第 1 行拒绝，原生 Open 退出 2 | `selftest-tamper-chain.json`、`selftest-tampered.jsonl` |
| 原生完整 CTest | 100 项：**99 通过、1 权限跳过、0 失败**，退出 0，128.92 秒；新跨语言 CTest 实际执行通过 | `ctest.log`、`build/Testing/Temporary/LastTest.log` |
| 控制台完整测试 | 344 项：**343 通过、1 权限跳过、0 失败**，退出 0；三个原生二进制环境变量均设置 | `console.log` |
| 历史原件与用户文档 | 10-28 两份原始证据、10-29 两份用户审查/计划共 4 文件 SHA-256 前后一致；原 13 条全部明确报 unsafe integer | `preserved-before.json`、`preserved-after.json`、`historical-acceptance-chain.json` |
| 文档及配置门禁 | README 实际重扫同步通过；Cursor/Codex 38/38 配置无差异；空白检查退出 0 | `readme-final.log`、`agents.json`、`whitespace-final.log` |

权限与现场边界：CTest 的 `edr_quarantine_restore_native_tests` 因缺少 LocalSystem/已启用管理员令牌而跳过；控制台及 CTest 内的真实 response pipe 子测试因 EPERM/DACL 跳过。IOC sweep 的 junction/file-symlink 子断言因本机未能创建链接而跳过（见 LastTest.log），不能作为相应路径的现场证明。新增原生告警回归不受这些跳过影响。既有编译器未使用/宏重定义警告及历史规则编号警告继续保留；未加载驱动、操作 VM、执行真实响应或外发产品 selftest 告警。

首轮集成运行曾因正在构建时修改了原本 up-to-date 的 probe 源文件而返回旧 usage（`regression-stale-probe.log`）；随后按源码/对象时间戳定位并重新编译该 TU，最终全量门禁使用更新后的二进制。该构建坑位已同步 CLAUDE.md，没有放宽测试或绕过入口。所有代码实现由主代理集成，独立审计角色只读复核告警契约、构建角色独立运行控制台全量；角色配置与真实采样模型的验证分开记账。
