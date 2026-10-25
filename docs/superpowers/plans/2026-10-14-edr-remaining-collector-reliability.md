# EDR 遗漏采集器可靠性收尾

**目标：** 继续修复已确认的 USB、关键进程与 hook 扫描缺口，避免采集失败触发虚假状态变化。

**授权与范围：** 用户要求继续自主实施、并行处理、统一审查和验收。保留所有 dirty 工作，不提交或发布。上一阶段计划已经完成；F20 外部可信锚点由用户明确暂缓，本轮不重开。

## 独立任务与所有权

- USB 代理：collector_usb.cpp/.h、usb_collector_tests.cpp。全局盘符集合和每盘符观察区分失败/缺失/存在，元数据单次获取、可靠序列号变化识别替换，失败保留历史；公共去重是否适用必须按实际进程身份门控验证。
- 关键进程代理：collector_critical_process.cpp/.h、critical_process_collector_tests.cpp。完整进程快照才更新缺席阈值与恢复状态，失败不能变成所有进程缺席。
- hook 代理：collector_hook_scan.cpp/.h、hook_scan_collector_tests.cpp。IFEO 与 COM 独立完整基线；IFEO 必须读取命名 Debugger 值，COM 读取 server 默认值；失败和容量截断不发布候选。
- 主代理：CMake 注册、共享接口及质量复核、README/CODE_WIKI/施工文档和最终验收。独立实现完成后安排只读复核，修正真问题再冻结。

## 验收

- [x] 上阶段 1073 个源/config/rule/test/agent 文件与最终快照一致，已完成项不重复实施。
- [x] 源码核对与只读审计确认三项当前可实施缺口；确定正确 startup 来源为事件驱动，不混入轮询任务。
- [x] 各代理记录真正行为失败及通过证据，补失败恢复、完整空集、字段契约、身份变化、容量、原生读取及生命周期回归。
- [x] 主代理审查源码及接口，对发现的问题直接修正或重新派发；独立复核发现问题均处理。
- [x] 正式 Release 构建、完整 CTest（56 pass/1 permission skip）、产品启用/禁用 selftest（16/13）；本轮控制台重新运行 182/182。
- [x] README 事实/日期与 CODE_WIKI 同步，实际 plain gate 与 tracked/new-file whitespace 检查无错误。
- [x] 构建前后 1076 个相关文件哈希一致；权限跳过、真实设备/驱动和外部环境限制单列。

USB 只覆盖现有 DRIVE_REMOVABLE 逻辑盘，卷序列号不等于硬件序列号；不通过插拔真实介质或变更生产注册表验证。关键进程测试不终止系统进程，hook 原生测试只使用自有 HKCU 临时树。
