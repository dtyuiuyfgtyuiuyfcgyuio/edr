# T1/T2 复验与审计完整性阻塞 — 2026-10-28

## 验收结论

**综合验收暂不通过。** T1/T2 的本地功能、构建及文档门禁通过；新增的原生告警 → Node 独立验链门禁失败，发现历史已存在的数字规范化不兼容问题 AC28-01。不能将 13 条可解析告警等同于 13 条通过跨语言验链的告警。

本轮由主对话独立验收，没有子代理，没有修改产品实现、加载驱动、操作 VM、执行真实响应、提交或发布。源目录是 `C:\Users\111\edr` 的当前 dirty 工作区，HEAD `484ebf58ddc26265220961bf2fb097bbc1d0d1aa`。T3～T13 仍未验收。

证据目录：`.omo/evidence/edr-t1t2-acceptance-20261028/`。源/测试/文档共 1182 个文件在整个测试窗口前后哈希一致，随后仅新增/更新本次验收文档及 README 链接。

## 实际重跑结果

| 门禁 | 本轮结果 | 证据 |
| --- | --- | --- |
| Release 构建 | 退出 0；本聊天独立 MSVC 14.44 / SDK 22621 / Ninja / Release / iMonitor OFF 构建树增量检查，no work to do；不宣称本轮重新全编 | `toolchain.log`、`build.log` |
| 控制台全量 | 337 项：336 通过、1 管道 DACL/EPERM 跳过、0 失败；已同时提供 EDR_BIN 与 EDR_REPORTER_PROBE，不是因缺 exe 跳过 | `console.log` |
| 关键功能 | T1 HTTP 故障 22 项、T2 恢复 12 项、真实 Reporter/WinHTTP/spool 2 项均执行并通过，包含在控制台全量中 | `console.log` |
| 原实现负对照 | HTTP/恢复共 34 项中 33 失败、1 项原有 Unicode 行边界行为通过；真实 Reporter 对照 2/2 失败，证明新回归能检测原缺陷 | `original-red.log`、`native-original-red.log` |
| 完整 CTest | 99 项：98 通过、1 权限跳过、0 失败，退出 0，124.97 秒 | `ctest.log` |
| CTest 内部跳过 | `edr_quarantine_restore_native_tests` 明确 skipped；管道 Node 子测试因 EPERM 跳过；IOC junction/file-symlink 子断言受本机环境限制跳过，不计为对应现场能力通过 | `ctest-verbose.log` |
| 产品 selftest | 退出 0，13 条可解析告警，含 EDR-001/004；独立文件，关闭外部上报和真实响应 | `selftest.log`、`selftest-result.json` |
| 只读 MCP | 29/29 通过 | `mcp.log` |
| README / agent / 空白 | README 同步通过；Cursor/Codex 各 38 个配置且无差异；git diff --check 通过。历史规则编号警告仍保留 | `readme.log`、`agents.log`、`whitespace.log` |
| **原生告警独立验链** | **失败**：13 条中 12 条 chain_hash 不匹配，首次失败为第 1 行；链序号与前驱检查不替代 payload 哈希核对 | `selftest-chain.json` |

## 阻塞项 AC28-01 / P1：原生与 JS 的数字规范化不一致

### 实现依据

- `user/alerter.cpp:456` 把 `ts_100ns` 写为 JSON number。Windows FILETIME 量级超过 JS 安全整数范围。
- `user/alerter.cpp:51` 在计算稳定 JSON 时，先经 jsonlite 的 double，再对整数执行 `(long long)` 与 `std::to_string`。
- `console/audit_chain.js:25` 的稳定 JSON 使用 `JSON.stringify(number)`，会输出该浮点值可往返表示的较短十进制文本。
- 两端哈希输入字节不一致。诊断不是对日志被篡改的认定，也不是 T1/T2 修改了审计协议。

### 确定性证据

本轮第一条记录：

| 表示 | 十进制文本 |
| --- | --- |
| 原始 JSON 的 ts_100ns | `134376660920188499` |
| JS JSON.stringify 对解析后数值的输出 | `134376660920188500` |
| 同一 IEEE-754 值转成整数的精确文本，即 C++ 本例写入哈希的形式 | `134376660920188496` |

仅用于诊断地重现 C++ 本例的整数格式化后，13/13 个原生哈希匹配；JS 现行格式仅 1/13 匹配。原始文件保持不变，没有把诊断算法接入生产验链或作为成功兜底。详细逐行结果为 `canonical-number-diagnosis.json`。

再次读取本聊天最早的审查 selftest 与 T1 selftest，现行 Node 验链同样失败，各 13 条、首次失败为第 1 行。因此这是先前已存在、此次独立完整性检查暴露的兼容性问题；T1/T2 功能回归通过不能关闭它。

### 修复方向与关闭条件

1. 先定义精确整数的编码契约。优先复用 `user/alerter.cpp:516` 的事件序列化做法，把原生 uint64 时间戳以十进制字符串传递，避免自行扩写数字规范化算法。
2. 对现有历史的类型与链格式兼容性做显式评估；保留原件，不自动重算历史链，不以多个算法试到成功来掩盖主协议不一致。
3. 增加真实原生 writer → JSONL → Node verifyFileStream 回归，覆盖大于 2^53 的不同低位时间戳、精确字符串、重启续链和实际篡改。
4. 关闭条件：新 selftest 的 13 条全部跨语言验链 valid，受控单字符/时间戳改动仍被拒绝；历史日志兼容状态有明确结论，原生重启/审计和控制台全量回归通过。

本轮止于验收与定位，没有未经上述兼容性设计就修改审计格式。实施范围及已有结果见[实施记录](EDR_REMEDIATION_2026-10-28.md)。
