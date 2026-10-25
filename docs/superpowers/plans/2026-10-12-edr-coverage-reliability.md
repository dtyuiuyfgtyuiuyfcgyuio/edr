# EDR 采集覆盖与历史查询容量

**目的：** 提高账户、共享、监听、防火墙和文件完整性采集在分页、临时错误和空结果下的基线可靠性，并限制控制台完整历史查询的并发资源。

**范围：** 复用已有事件类型、配置键、规则和启停开关。采集器只在完整快照成功后更新对应基线，第一次完整采样只建立基线。查询准入按控制台 runtime 实例计数。保留仓库原有 dirty work；本阶段不执行账户/共享变更或响应动作。

## 实现状态

- 本地账户/组：用户域与每个组独立分页、校验和提交；失败及 Missing 组保留对应基线，并通过健康状态暴露当前覆盖缺口。
- SMB 共享：有界 `NetShareEnum` 分页；只有完整快照替换基线，完整空集继续监控并可报告移除，失败保留旧基线。
- 网络监听：TCP/UDP IPv4/IPv6 四域独立快照；事件提供 `listener.address_family`。进程实例未知不擦除既有身份，可靠确认 PID 复用时按保存上下文报告移除/新增；合法原生重复行折叠。
- 防火墙：有界注册表快照，核对读取前后的 value count 和 FILETIME，最多重试 8 次；Missing 表示完整空集，原始值改变会报告 modified。
- FIM：固定配置路径、通过 `GetFileReputation` 同句柄取得文件身份和摘要；仅明确 not-found 表示 Missing。失败与超限保留已有基线，并通过健康状态表达未覆盖项。同步查询不可取消，Stop 需等待进行中的一次查询返回。
- 控制台：五条全历史只读路由在每个 runtime 内共享两个执行槽；满载立即返回 503、`ledger_query_busy` 和 `Retry-After: 1`，不排队、不缓存或合并查询。

分页 API 不提供跨页事务快照；仅当所有页成功、游标有进展且数据通过边界校验时才提交候选。容量计费是实现定义的保守 payload/节点估算，不等同进程 RSS。

## 2026-10-12 集成验收

- [x] 隔离 Release build 退出码 0：首轮构建 743 步，随后增量 32 步；复用 `build-edr-expansion-20261011`。证据：`.omo/validation-expansion-20261012/final-build.log`。
- [x] CTest 54 项：53 通过、1 跳过、0 失败，退出码 0。跳过项为 `edr_quarantine_restore_native_tests`，因当前进程不满足生产隔离恢复测试要求的权限；跳过不是通过。证据：`.omo/validation-expansion-20261012/final-ctest.log`。
- [x] Web 控制台 182/182，0 失败、0 跳过。证据：`.omo/validation-expansion-20261012/final-console.log`。
- [x] 启用配置产品 selftest 退出码 0，生成 16 条告警，含 EDR-517 与 EDR-519。证据：`.omo/validation-expansion-20261012/selftest-final-enabled-1791809076356/results.json`。
- [x] 禁用配置产品 selftest 退出码 0，生成 13 条告警。证据：`.omo/validation-expansion-20261012/selftest-final-disabled-1791809077129/results.json`。
- [x] Agent 配置 Cursor/Codex 各 38 个，无缺失、元数据差异、effort 问题或解析错误。证据：`.omo/validation-expansion-20261012/final-agents.json`。
- [x] 2026-10-14 续接盘点将 1073 个源码、配置、规则、测试和 agent 文件与 `.omo/validation-expansion-20261012/final-before.json` 对照，未发现差异。此结果是续接时与 10-12 构建前快照一致的证据，不代表构建前后哈希比较。

原基线 47 CTest 的 46 pass/1 permission skip 和 Node 171/171 仅描述增量前基线。最终集成验收以本节日志为准。

## 平台验证范围与限制

- SMB native smoke 只读本机共享表：5 个共享、2 次完整快照、0 个源错误；未创建、修改或删除共享。证据位于 `.omo/validation-expansion-20261012/share-probe/`。
- Listener smoke 对全表做只读读取，并在 loopback 创建/清理 TCP 与 UDP IPv6 socket；未执行真实攻击流量。最终日志记录 18 个 listener 测试组及 native smoke：`.omo/validation-expansion-20261012/listener-final.log`。
- FIM 的原生文件用例仅在临时目录创建、重写和移除 fixture；防火墙用例仅操作临时 HKCU 注册表 fixture。它们不修改系统防火墙策略或受保护的生产文件。
- 本阶段没有加载真实内核驱动，也没有运行真实攻击或恶意样本。原生/合成回归不等于生产主机覆盖验证。
- FIM 的 `GetFileReputation` 在一次同步查询中打开文件、校验身份并散列。`Stop()` 会置停止标志并 join 工作线程，但无法中断正在执行的文件查询；最坏情况下须等待该调用返回。

## 主代理最后收口

- [x] 集成 Release build、全量 CTest、Node、双配置产品 selftest 和 agent 配置检查已完成。
- [x] 2026-10-14 构建及验收前后，1073 个相关文件哈希差异为 0（source-stability.json）；Ninja main 与原生共享读取测试依赖有效。
- [x] 2026-10-14 主代理实际运行 README plain 检查及 `git diff --check`，退出 0；12 个新增源/测试/文档文件另行检查无空白错误。README 日期及健康实现数已统一复核。
