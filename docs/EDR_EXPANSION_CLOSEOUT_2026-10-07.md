# EDR 遥测与行为关联收尾记录（2026-10-07）

本记录对应 2026-10-05 开始、2026-10-07 继续完成的扩展批次。续接阶段由主代理完成，未启动子代理。复用现有 Event、单消费者分发、检测器配置、规则、Reporter 与健康组件，保留工作区原有修改；未提交或推送。

## 检查与优先级

已检查采集/解析/检测/规则/分发/响应/测试接线、TODO 和历史失败记录。最终源码事实为 505 条规则、36 个采集器、164 个检测器、10 个解析器、201 个测试套件源文件、50 条控制台路由。套件源文件数与 CTest 注册项数不同。

| 优先级 | 确认缺口与价值 | 完成结果 | 实现与回归 |
| --- | --- | --- | --- |
| P0 | Security 解析器已有能力缺少订阅输入；修复成本低，直接恢复检测可达性 | 共享 21 个 ID 的结构化查询，每条 selector 最多 10 个 ID；补齐 4768、4616、4728、4732、4756、4719、1104 | `security_log_subscription.h`、`collector_security_log.cpp`；查询结构/上限/无重复选择及全部 65536 个 ID 与真实解析器对照 |
| P0 | DNS provider schema/版本/PID 归因不可靠，开始与完成可能重复累计 | 真实 TDH 回调使用有界纯解析器；3008/v0 完成正常评估，3009/v0–v2 开始仅上报；ClientPID 回退可解释 | `dns_etw_parser.*`、`collector_dns.cpp`、`telemetry_delivery.*`、main 分发入口；字段、版本、归因、UTF-16、宽度、异常和转发测试 |
| P0 | LOLBin 兄弟进程未按共同父实例聚合，攻击链只按 PID 会继承旧证据 | 强父/进程实例键、可信 opaque 来源作用域、停止清理、弱身份隔离、独立窗口检查、乱序保护 | 两个 chain detector；生产 EDR-299/134 正反例、复用/来源/端点/生命周期/容量/时间窗口回归 |
| P1 | 部分身份与父身份不能可靠连接精确实例，冲突永久集合缺少容量上限 | 复用已接线的关联引擎，保留有界别名生命周期；冲突达到容量后停用 opaque 关联，精确身份仍可关联 | `correlation_engine.*`；partial/full 到达顺序、父引用、冲突、容量、过期、迟到及合并回归 |
| P1 | 总丢失计数不足以定位队列压力、消费错误和停机损失 | 一致快照、九项新增心跳指标、单调排队年龄、锁外 receipt 回调 | `event_bus.*`、`health_heartbeat.cpp`；阻塞消费、溢出、失败重投、语义去重、弃置、无总线与 JSON 边界 |

未新增重复检测模块或规则 ID。检测/采集仍使用现有开关；响应配置及默认 dry-run 安全门控保持原有策略。冲突容量耗尽的保守处理会降低 opaque 关联覆盖率，记录一次诊断日志，重启后重新建立状态。

## 回归与验收

构建目录为 `build-edr-closeout-8c27-20261007`，MSVC 14.44、Windows SDK 10.0.22621.0、Ninja、Release、`EDR_IMONITOR=OFF`。共享目录发生构建锁冲突后改用此独立目录，未终止其他会话进程。修正中文 MSVC/Ninja 编码后执行 `cmake --fresh` 和 787 步全量重建；main.obj 的头文件依赖从 0 恢复为 214。最后的 Security 头文件修改自动触发 collector 和两套契约测试的三条 TU 重编译、三条链接步骤；最终构建确认 `no work to do`。

| 检查 | 结果 | 可复核日志（仓库相对路径） |
| --- | --- | --- |
| 完整 Release 构建与最后重编译 | 均退出 0，头文件依赖正确记录 | `.omo/edr-expand-20261007/full-build-deps-fixed.log`、`final-build-deps-fixed.log`、`build-final-current.log` |
| 全量 CTest | **38 通过、1 权限跳过、0 失败**；最终 33.50 秒，退出 0 | `.omo/edr-expand-20261007/ctest-final.log`、构建目录 `Testing/Temporary/LastTest.log` |
| 原生生产规则分组 | `--detection-rules` 退出 0 | `.omo/edr-expand-20261007/detection-rules-final.log` |
| 控制台全量测试 | **157/157**，0 失败/跳过，退出 0 | `.omo/edr-expand-20261007/console-final.log` |
| 产品自测 | configured、timing-disabled、health-disabled、legacy 四场景退出 0；每场景实际产生 EDR-001、EDR-004 和 incident 记录 | `.omo/edr-expand-20261007/selftest-final-deps.log`、`selftest-final-deps/results.json` |
| 文档事实门禁与空白检查 | `readme_sync_check.js`、`git diff --check` 退出 0 | `.omo/edr-expand-20261007/readme-final.log`、`diff-check-final.log` |

新增独立测试目标 `edr_behavior_contract_tests`、`edr_telemetry_contract_unit_tests`、`edr_health_snapshot_unit_tests`；遥测契约也进入原生全量调用与 `--telemetry-contract` 分组。原有事件交付、健康及关联 CTest 保持接线。

验收期间其他会话更新了 triage 相关源码，已保留并重新构建/执行完整 CTest 与四场景产品自测；fresh 配置还发现 Python 解释器，纳入条件注册的 `edr_triage_cli_tests`。最终四场景产品自测前后 945 个产品、配置、规则、控制台和测试文件的 SHA-256 一致，见 `source-before-final.json`、`source-after-final.json`、`source-stability-final.log`；不以之前的测试结果覆盖后续源码变化。

此次修复保留了失败再通过的证据：冲突缓存容量回归先出现错误合并；ReportOnly 转发缺少实现时链接失败；攻击链的实例在全局清理间隙过期后仍输出旧分数；过旧的 LOLBin 子事件触发错误阈值。对应日志为 `behavior-red-test.log`、`contract-red-isolated.log`、`window-red-test.log`、`window-lolbin-red-test.log`，修复后 `contract-green-test.log`、`window-green-test.log` 和最终 CTest 通过。

全量构建仍包含其他模块的编译警告，生产规则 lint 仍有非阻塞兼容/分值/元数据提示；本批未对这些模块做大范围改写。新增链测试的整数窄化警告已消除，最后的重编译日志没有 warning/error 条目。

Security 查询遵循 [EvtSubscribe 的表达式约束](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe)。额外只读探针导出一条现有 Application 记录到私有 EVTX，将生产 selector 的 Path 绑定到 [Windows 规定的 file URI](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/89a53696-045d-4616-9c13-07550075d2e5)，由真实 `EvtQuery` 成功解析三条 selector；日志 `security-offline-query.log` 记录 `offline_structured_query_error=0`。这验证查询结构与表达式，不代替 Security 实时订阅或事件覆盖测试。

## 总线开销观测

以批次开始前保存的 `event_bus.{h,cpp}` 和最终版本分别编译相同 `/O2` 微基准，每种形态各运行 7 次、每次 50000 条，容量 50001，测入队至 Stop 排空的中位数；使用计数 sink 和零源时间戳，不含规则、磁盘、网络或语义去重缓存成本。两版本均完整消费且没有丢失。

| 事件形态 | 原始中位数 | 新版中位数 | 新版吞吐 | 每事件增加 |
| --- | --- | --- | --- | --- |
| 空字段事件 | 17.009 ms | 23.296 ms | 约 214.6 万条/秒 | 约 0.126 μs |
| 四字段网络事件 | 50.085 ms | 58.519 ms | 约 85.4 万条/秒 | 约 0.169 μs |

新增单调时钟及一致记账有实际开销；四字段用例总耗时增加约 16.8%。这只证明本机微基准的成本量级，不代表完整检测管道吞吐或生产容量承诺。探针与两版构建/运行日志在 `.omo/edr-expand-20261007/bus-perf.cpp`、`perf-*-build.log`、`perf-*.log`。

## 验证边界与继续验证条件

- `edr_quarantine_restore_native_tests` 返回 77，因为当前 token 不是 LocalSystem 或启用的 Administrators token；CTest 明确跳过。普通隔离恢复测试已通过。完成严格生产 ACL 验证需要对应权限的测试环境。
- DNS provider 模板已通过本机只读查询核对；解析器与合成 TDH 回调探针覆盖生产字段路径。本批没有开启真实 ETW 会话或修改系统审计策略，因此未证明不同 Windows 版本上的实时采集可用性。继续端到端验证需要管理员测试机、适当审计策略及实际事件输入。
- 直接只读查询 Security 频道返回 Win32 错误 5（拒绝访问），见 `security-native-query.log`。离线查询探针绕过频道 ACL 完成语法验证；实时 Security 订阅验证仍需要该频道读取权限。
- 本轮构建关闭 iMonitor，未编译/加载内核驱动，未对业务进程或实际主机执行网络阻断、终止或隔离。响应函数沿用现有测试对 fakes、专用测试子进程及临时文件验证；生产环境响应验证需要对应 SDK、权限、驱动签名及隔离 Windows 测试环境。
- 长时间运行、真实事件洪峰及全检测器组合的资源/性能验证仍需专门负载场景。当前有界缓存、异常与容量回归不能代替 soak test。

本批未完成的源码接线、测试注册、已确认边界修复与文档同步已经收尾；上述内容是尚未执行或受权限限制的验证，不把跳过项计为通过。
