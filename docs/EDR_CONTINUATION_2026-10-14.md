# EDR 续接：采集器可靠性（2026-10-14）

## 范围与当前实现契约

本阶段已完成 USB、关键进程与 hook 持久化扫描的可靠性收尾，并集成三个专属 CTest 目标。采集失败保留可靠状态；真实新增、替换和修改继续产生原有事件。主代理完成源码复核、独立复核问题修正及正式门禁，保留原有 dirty 工作，未提交或发布。

| 模块 | 当前源码契约 |
| --- | --- |
| USB (`user/collector_usb.cpp`) | 只观察 `DRIVE_REMOVABLE` 逻辑盘。每个盘符分别报告 Failed、Missing、Present；元数据只查询一次，并要求卷 GUID/盘符集在读取前后稳定。metadata unknown 保留上次已知身份。可靠的 8 位十六进制卷序列号变化对同盘符产生 remove + add。健康计数包含当前失败盘、待建基线盘、元数据未知盘及盘符集完整性。卷序列号是卷标识字段，不代表设备硬件序列号。 |
| 关键进程 (`user/collector_critical_process.cpp`) | 仅完整且有界的 Toolhelp 快照推进缺席阈值和恢复状态；快照失败保留之前状态。配置只接受有效 UTF-8 映像 basename，拒绝完整路径、NUL、无效 UTF-8 和超限输入。 |
| Hook 扫描 (`user/collector_hook_scan.cpp`) | IFEO 读取 image 子键下的命名 `Debugger` 值；HKCU COM 读取 `InprocServer32` / `LocalServer32` 默认值。IFEO 与 COM 根及目标隔离；查询失败、截断或稳定性校验失败保留基线且不发候选。首次完整快照只为此前未知的初始基线 seed；根基线已建立后新增 IFEO/CLSID 目标及其中的新值需要产生 `REG_WRITE`。完整 Missing 才清除对应旧基线，清除不生成删除事件；Missing 后重建仍需作为新增报告。读取及留存预算对目标和值/字节累计计费，也计算空目标节点。 |

三者均提供健康快照。`Stop()` 等待已开始的同步源查询完成后 join worker；USB 和关键进程查询返回后再检查停止标志，丢弃停止期间返回的候选。重启重新建立本次状态，累计健康计数保留。USB 线程错误模式守卫保留并恢复旧标志，设置失败时跳过卷信息调用。原生 hook fixture 使用 PID/tick/counter 唯一根，只有独占新建成功才取得清理所有权，并以 RAII 关闭句柄和清理。

CTest 注册名为 `edr_usb_collector_tests`、`edr_critical_process_collector_tests` 和 `edr_hook_scan_collector_tests`。测试不实际插拔介质、不终止真实关键进程、不修改生产注册表。当前扫描为 219 个 C++ 测试套件文件、57 个 CTest 注册目标、27 个提供健康快照的采集器；源/config/rule/test/agent 哈希范围共 1076 个文件。规则仍为 512 条、最高 EDR-519，采集器 36、检测器 167、解析器 10。

## 验收记录

下列日志均位于 `.omo/validation-continuation-20261014/`。最终构建采用 MSVC 14.44、Windows SDK 10.0.22621.0、Ninja、Release、`BUILD_TESTING=ON`、`EDR_IMONITOR=OFF`。主代理独占复用 `build-edr-expansion-20261011`，在 UTF-8 开发者环境构建。

| 门禁 | 当前状态 | 最终证据 |
| --- | --- | --- |
| 专属测试 RED/GREEN | 行为失败已复现，修正后私有套件及正式 CTest 通过 | 见下方回归证据；缺少 API 的早期编译 RED 不算行为证明 |
| Release 主构建 | 退出 0，最终测试清理后重新编译两个变化的测试对象 | `integration-build-initial.log`、`integration-build-before-test-cleanup.log`、`integration-build-final.log` |
| 完整 CTest | 退出 0；57 项中 56 pass、1 permission skip、0 fail；并发 4 | `ctest.log`，37.55 秒 |
| Ninja 真实依赖 | main 218、USB 5、关键进程 6、hook 5 个依赖，全部 VALID | `native-deps.log` |
| README plain sync gate | 退出 0；扫描事实一致 | `readme.log`；实际运行 `node scripts/readme_sync_check.js` |
| 构建前后哈希一致性 | 1076 个文件，0 差异 | `final-before.json`、`final-after.json`、`source-stability.json` |
| 产品 selftest | 启用/禁用均退出 0，分别 16/13 条告警；原有规则仍命中，EDR-517/519 按开关出现/消失 | `selftest-enabled.log`、`selftest-disabled.log` |
| 控制台 | 本轮重新运行，182/182 pass、0 skip | `console-full.log` |
| Agent 配置 | Cursor/Codex 38/38，无模型/元数据差异；9 个配置检查测试通过 | `agents.json`、`agent-tests.log` |
| 工作树 whitespace | tracked 检查退出 0；新增文件检查无 whitespace 错误 | `tracked-whitespace.log`、`new-whitespace.log` |

本轮开始前 1073 个相关文件与上一阶段最终快照一致，避免重复实施；之后实际改变的源范围仅为三对采集器 cpp/h、共享健康 helper、CMake 和三个新增测试文件，共 11 个路径。最终前后哈希范围为 `user/tests/config/rules/console/scripts`、Cursor/Codex agents 与 CMake，排除构建产物、依赖和文档。最后两处测试同步对象声明顺序清理后重新取基线、构建并运行完整 CTest；早期快照不冒充最终稳定性证据。

## 行为回归证据

USB 的独立盘符、非法序列号、fatal Stop、重新建立基线都有旧行为 RED；重启当前状态和停止期间返回的查询候选也有专属 RED/GREEN，日志在 `usb-tests/`。最后整套私有 GREEN 为 `usb-tests/usb-final-green.log`，正式 `edr_usb_collector_tests` 通过。主代理为阻塞查询测试补充异常路径 release/join guard，完整 CTest 验证最终版本。

关键进程失败被当作空集合的行为在 `critical-legacy-red-run.log` 复现；配置目录路径错误在 `critical-config-behavior-red-run.log` 复现；停止期间迟到候选在 `critical-stop-red-final-run.log` 复现。修正后 `critical-stop-green-final-run.log` 和正式 `edr_critical_process_collector_tests` 通过。

Hook 的命名 Debugger、畸形根错误清基线、重复全表计费、新目标被静默漏报，分别有 `hook-ifEO-red.log`、`hook-review-malformed-red.log`、`hook-review-linear-red.log`、`hook-latest-red.log`。原生自有 HKCU fixture 还证明合法 UTF-16 值转换后可能超过 UTF-8 限额：初始拒绝后首次可靠恢复应静默建立基线，后续真实变化才发事件；`hook-initialreject-red.log` 记录旧行为失败，`hook-initialreject-final.log` 和正式 `edr_hook_scan_collector_tests` 验证修复。

缓存 charge 消除了逐目标重算全基线的 O(N²) 预算步骤；10,000 个目标的测试检查候选计费工作量，不把它当作完整扫描的性能 benchmark。保守节点计费限制逻辑预算，不是进程 RSS 上限。

## 验收边界

`edr_quarantine_restore_native_tests` 返回 77，缺少 LocalSystem 或启用的 Administrators token，无法运行生产 SYSTEM/Administrators-only 隔离 ACL 用例；此项是跳过，未算通过。普通用户隔离恢复测试仍通过。USB 原生用例为只读逻辑盘扫描，关键进程为只读枚举，hook 为独占自有 HKCU 树；这些证据不代表真实介质插拔、生产持久化植入、驱动加载或 Driver Verifier 验收。

沿用的 CMake CMP0149 deprecation 和既有非 EDR-XXX 规则 ID 提示不阻塞门禁，本阶段未改其契约。外部可信锚点 F20 保持用户已暂缓状态。上一阶段记录 `docs/EDR_VALUE_EXPANSION_2026-10-12.md` 保留为历史证据，本轮门禁使用本记录所列日志。

原生接口语义校对：[GetLogicalDrives](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getlogicaldrives) 的零返回是失败；[GetVolumeInformationW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw) 的序列号属于卷，非设备硬件序列号。
