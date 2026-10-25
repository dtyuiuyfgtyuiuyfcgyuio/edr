# 检测窗口、订阅交付与历史证据读取

日期：2026-10-25。本批是在已有能力上的增量修复，按当前源码和测试复现选题。保留进入任务时的 triage、响应通道、Sigma、事件轮转及其他未提交工作；未提交、推送或发布。

## 审查与优先级

先检查 AGENTS、dirty 状态、README、源码结构、TODO、近期交付和原有测试。原始磁盘读取、NTLM 4776、IOC 扫描与回溯狩猎已经存在，不重复实现。优先级和文件所有权见[计划](superpowers/plans/2026-10-25-edr-detection-delivery-history.md)。

三名实现代理均显式指定 GPT-6 Luna，自行依据任务复杂度展开分析：telemetry 拥有 Sysmon collector 与专属测试；detection 拥有两个检测器及专属测试；console 拥有历史读取模块及专属测试。主线程拥有 CMake、跨层集成测试、审查、文档和最终验收。

## 本批交付

实现、精确边界及最终测试结果在验收后填写；此占位内容不表示已验收。

## 基线与证据

统一证据目录：`.omo/evidence/edr-next-20261025/`；独立构建树：`build-edr-next-20261025/`。构建使用 MSVC 14.44、SDK 10.0.22621.0、UTF-8、Ninja、Release、EDR_IMONITOR=OFF。

进入任务时原二进制 unrestricted CTest 共 95 项，94 通过、1 跳过、0 失败；`edr_quarantine_restore_native_tests` 的权限跳过独立列明。受限令牌第一次运行的注册表、ACL、网络 API 失败保留在 `baseline-ctest.log`，恢复权限后 `baseline-ctest-unrestricted.log` 通过。并发开发期间的 `baseline-console-complete.log` 包含 console 代理新写出的真实 RED 测试，不当作未修改代码的基线或最终结果。

## 现场边界与下一阶段

本批不操作 VM、安装驱动、改变审计策略或执行真实响应。此前文档中的 Sysmon9 现场零交付观察与本次确定性 timeout 回归是不同证据；测试通过不证明已定位或修复原 VM 故障。现场复验需要对齐订阅启动、触发与读取窗口，并记录本批新增健康计数。

Windows pull subscription 的结果耗尽与超时处理依据 [Microsoft 订阅文档](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events)和 [EvtNext API](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtnext)。
