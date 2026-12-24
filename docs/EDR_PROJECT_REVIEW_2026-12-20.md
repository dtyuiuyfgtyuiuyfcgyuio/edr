# EDR 全面审查与验证记录 · 2026-12-20

**决策建议**　先并行处理注册表回调容量、前端事件绑定和模拟执行的模式校验，再恢复依赖进程身份的剧本功能。发布前还要解决处置失败后的残留状态、卸载取消与重启维护、文件过滤契约等问题。此轮交付审查和[统一开发计划](superpowers/plans/2026-12-20-edr-verified-backlog.md)，产品逻辑未变。

| 优先级 | 数量 | 决策 |
|---|---:|---|
| P0 | 3 | 阻断相关驱动和控制台候选版本发布，混合模式下暂停使用进程剧本 |
| P1 | 17 | 影响目标正确性、数据可达性、可靠性或发布资格，按启用范围设发布门槛 |
| P2 | 10 | 补准确性、容量、运行状态和测试证据，有明确依赖的随前序任务完成 |

共 30 个工作项，按共同根因或共享验收归组。V05 是验收缺口。P1 中涉及选装驱动、真实动作、共享目录的结论均带条件。**未观察到真实误删、挂起、主机隔离或驱动故障。**

## 1. 范围与基线

- 本地时间 12 月 19 日开始，20 日复核。目录 `C:\Users\111\edr`，分支 `codex`，提交 `43675f14a0792dbf5da284844b97a880f60f7892`，起始 Git 工作区干净。构建中断后续跑，文档落盘前两次 `scripts/build_provenance.js snapshot` 对 1,371 项输入得到同一摘要 `7b2c051cc52d0a84fa4a264d09f54a0a959354c2a2ebe13e9de9ba4b1d2fce78`。脚本有范围过滤，摘要包含文档，另记 iMonitorSDK 子模块 `3f3d8774`。此次文档变更会更新摘要。
- 另一个发布分支 `codex-edr-release-reliability` 指向 `3d7aa04`，与当前分支未找到共同祖先，旧工作目录不存在。未将其改动、安装记录或测试计入本次验收。下次实施前若找到可恢复的成果，先逐文件比较并移植相关测试。
- 六个专项分别核查采集检测、响应审计、构建交付、驱动、控制台、传输。主审复核跨模块调用、历史计划、原生与 Node 反例、构建和回归，按影响去重。计数来自 README 同步扫描，36 个采集器、170 个检测器、10 个解析器、539 个唯一规则 ID、250 个技术标签、303 个配置顶层键、184 个段、59 条控制台路由、267 个测试套件。扫描计数与实际启用率、行覆盖率分开处理。
- 证据等级 **实测** 指当前源码或产物配合合成数据、临时账本、假客户端的结果。**静态** 指沿生产路径与测试确认条件，尚未观察现场影响。**缺证** 指现有测试不能作出相应承诺。行号均按本次产品基线。表中最后一列给出计划任务，可按编号追踪。

### 补充核对与优先级调整

收尾期间工作区出现另一份 12 月 19 日审查稿。以下两项依据该稿的线索复核当前生产代码，按潜在影响列入发布阻断。没有执行攻击、驱动压力复现或浏览器注入，也不据此断言权限提升或实际受害。

| 编号 | 证据与条件 | 影响与处理方向 | 任务 |
|---|---|---|---|
| S01 · P0 | **静态** `driver/reg_notify.c:189–226` 取得注册表键名后验证非空、字符对齐和兴趣范围，写入固定长度事件缓冲区前缺目标容量检查。`driver/driver_entry.c:371` 注册回调，`driver/policy.c:44` 初始启用注册表 | 存在内核越界写风险。按[微软驱动安全检查表](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)在首次写入前检查完整记录预算，所有后续计算保持有界，覆盖所有变体 | T18 |
| S02 · P0 | **静态** `console/public/index.html:997,1594,2258` 的端点和证据按钮把数据拼入内联事件程序。来源字段可由接收路径传入（`console/server.js:305–339,1332–1341`） | HTML 编码不足以约束事件代码上下文，操作员点击时有脚本执行风险。按 [OWASP DOM 防护建议](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)分离数据、显示和事件绑定 | T19 |

## 2. 响应安全与证据

| 编号 | 证据与条件 | 影响与处理方向 | 任务 |
|---|---|---|---|
| R01 · P0 | **实测** `console/server.js:3237–3281` 以全局模式判断模拟派发。原生 `user/response_server.cpp:2045–2059,2250–2284,2600–2604` 的全局值只描述终止，挂起与恢复独立。已验证告警、控制台模拟、全局模拟时，挂起能力为真实、缺失两种情况均调用假客户端 1 次，事后显示 `native_not_ready` | 可能超出操作者预期。直接路由已有逐动作判定（`server.js:2225–2248`），剧本未复用。发布先验证零误派发。默认响应通道与真实开关均关闭 | T01 |
| R02 · P1 | **静态** `user/response_actions.cpp:240–255,310–312,1491–1555` 单独打开并关闭哈希句柄，后取对象身份再开删除句柄。读取失败也会结束循环并完成前缀摘要 | 文件内容和实际对象可能不一致。已有最终句柄校验及晚期替换测试（`tests/native_tests.cpp:7064–7091,7440–7484`），需从计算摘要起保留同一对象并拒绝读错 | T02 |
| R03 · P1 | **静态** `user/response_actions.cpp:539–577,724–785,1173–1178,1410–1420` 内部暂停后终止失败没有回收该层，树恢复忽略返回值。部分线程操作成功即返回成功 | 失败可能留下暂停，后续步骤可能拿到错误成功状态。按本次获得的线程句柄和暂停增量核算，显式区分部分结果 | T03 |
| R04 · P1 | **静态** `user/response_actions.h:31–33`、`user/response_actions.cpp:1043–1061,1230–1234` 只为非根父节点查询映像，直接子节点得到空值，查询失败也为空 | 配有父映像保护的树动作可能遗漏应跳过对象。根映像可从已核实的实例复用，身份不明必须停止对应子动作 | T03 |
| R05 · P1 | **实测** `console/response_client.js:110–119,142–146,277–292`、`console/server.js:2105–2119,2550–2559`。真实模式假客户端在就绪、动作两个阶段分别断开，业务调用数 0、1，均返回 503 和 `outcome_unknown`，都无请求 ID。另 `response_statuses.js:123–134` 缺原生删除结果 `identity_changed`、`identity_check_failed`，两者都被判无效，`hash_mismatch` 正常 | 区分探测和动作，每次只关联业务请求 ID。对照 `user/response_actions.cpp:1512,1535,1548–1552` 建独立跨端样本，避免用同一 JS 名单生成输入与期望 | T04 |
| R06 · P1 | **实测** `user/collector_proc_etw.cpp:302,346` 已有创建时间。同一事件经 `user/alerter.cpp:469–503,548–549`，事件 JSON 含精确 `start_time`，告警 JSON 缺创建时间。`console/server.js:305–339,3225–3235` 仅取创建时间键 | 依赖原生告警自动填目标的剧本会拒绝缺失身份。现测例 `console/playbooks.test.js:201–225` 手工填入该值。先修 R01，再贯通可信创建时间，保留缺失拒绝 | T04 |
| R07 · P1 | **静态和现有回归** `user/response_actions.cpp:1101–1145` 允许隔离成功后快照失败，`tests/native_tests.cpp:7379–7391` 已覆盖此结果。`user/response_server.cpp:1439–1450`、`user/auto_responder.cpp:232–268` 未保留隔离阶段。结果结构 `response_actions.h:60,92` 默认已审计 | 仅看到快照失败可能漏掉已隔离事实。区分未尝试、已持久化、失败和未知，重启查询保持一致，不自动重试或解除隔离 | T04 |

## 3. 采集、检测与规则

| 编号 | 证据与条件 | 影响与处理方向 | 任务 |
|---|---|---|---|
| D01 · P1 | **实测** `user/main.cpp:525,618–621,786–870,990,1082–1085,1216–1224` 中 170 个增强条件和内层调用，外层只列 167 个。直接调用生产 `EventDispatchSink`，分别单开 SvcPathAbuse、ServiceDllHijack、HostProfile 时命中 0/0/0，加上 SilverFox 命中 1/1/3（EDR-359、400、446/474/445） | 三者都已构造和接线。出厂启用的 SilverFox 或其他适用增强器能掩盖问题。`tests/detection_delivery_pipeline_tests.cpp:70–74` 自建 sink 未覆盖这一层 | T05 |
| D02 · P2 | **实测** `user/c2_beacon_detector.cpp:90–101,132–165`、`ransom_burst_detector.cpp:110–117,143–163` 使用空闲期清组。10 秒窗口在 1、7、13 秒输入，第三次仍得分 20、计数 3。相同 PID 和映像但创建时间不同仍跨实例累计，PortScan 也计到 2（`port_scan_detector.cpp:173`） | **静态** `lateral_movement_detector.cpp:122–130,159–179` 还有相同分组和空闲清组。C2 端点、扩展名、横向地址集合缺内部预算。复用 DNS 实例契约和端口逐观察过期，保留无 PID 目录语义 | T06 |
| D03 · P2 | **实测** `user/config.cpp:166,4768–4770,5245–5261` 接受拼错的顶层键和 5–1024 的端口阈值。`user/port_scan_detector.cpp:31,191–212` 每目标上限 256。输入 1,024 个不同端口，阈值 20/256 命中 EDR-294，257/1024 都不命中 | 对未识别配置和不可表示的阈值给出明确诊断。默认端口检测关闭，默认阈值 20。保留有意兼容键及只读工具兼容性 | T05 |
| D04 · P2 | **实测** `rules/rules.json:9015–9342` 对四个分数分别只填 55，生产引擎 `user/rule_engine.cpp:425–445` 分别命中 EDR-416–419、420–423、424–428、429–433 全组，单项信号支持不了各自描述。另 `user/rdp_parser.cpp:93–127`、`rdp_chain_detector.cpp:116–142` 同用户缺地址加一个地址得 55 分并命中 EDR-301，重复同一地址无命中 | 复用现有 signals 细分，保留真实多命中。EDR-119/130 谓词也相同，待确认兼容用途，未判定应删除。RDP 只累计确证来源 | T07 |
| D05 · P1 | **实测** `user/event_bus.cpp:94–96,185–187,261–281,451–459` 同源同实例同路径 100 毫秒内两个不同记录号的创建，第二条被判重。生产 Sysmon 记录字段见 `collector_sysmon.cpp:708` | 独立操作可能获成功回执却未到检测。探针使用通用记录号，生产字段名需另做端到端回归。仅在能证明同一操作时去重 | T08 |
| D06 · P1 | **静态** `user/collector_security_log.cpp:50,103–113,162–194`、TaskScheduler/WMI/Privilege/PowerShell/Defender/RDP 的拉取循环未逐批检查停止，持续可读时可能推迟退出。Security、TaskScheduler、WMI、Privilege、PowerShell、Sysmon、ImageLoad 创建工作线程的异常路径不完整，`main.cpp:4272–4282` 未集中处理 | 复用 `collector_sysmon.cpp:513–563` 的停止和超时复查、Defender/RDP 启动清理。未在现场复现卡死 | T09 |
| D07 · P2 | **静态和现有回归** `user/event_bus.cpp:339–386` 的 false 可能是驱逐旧项或拒收本项。后者见 `tests/event_delivery_tests.cpp:223–240`。`collector_sysmon.cpp:723–734` 对两者都计推送成功，另见 `collector_security_log.cpp:273–281` | 全局丢弃计数及失败回执已有，来源成功时间可能失真。覆盖页还需区别配置启用、被替代、无健康快照、已观测字段。见 `user/main.cpp:3925–3963`、`console/technique_config_map.js` | T08、T09 |

## 4. 交付、查询与容量

| 编号 | 证据与条件 | 影响与处理方向 | 任务 |
|---|---|---|---|
| Q01 · P1 | **实测** `console/audit_chain.js:811–851` 用进程内缓存尾状态。两个本地 Node 写者共用临时账本，同步至写前再放行，均写出序号 1，第 2 行验链失败 | 仅发生在共享目录或重启重叠等条件。应先建立写者归属，再恢复并追加。单进程队列不足以约束另一进程 | T10 |
| Q02 · P2 | **静态** 同文件 `87–108,262,827–835` 首写或缓存失效时同步全文验链。`346–401,503–506` 部分读取预算 256 MiB、20 万条，而 `config/edr.config.json:10–15` 每类保留配额 4 GiB | 保留原件不保证低延迟查询。明确不可用原因和恢复时间，复用已存在的流式验链与检查点。超限拒绝是正确保护 | T10 |
| Q03 · P1 | **入口实测、队列静态** `console/server.js:37–38,251–263` 单字段 8,192 字符返回 200，8,193 返回 400。Hook Scan 允许更大值（`user/collector_hook_scan.h:57`、`.cpp:617–630`）。`user/reporter.cpp:250–266,270–336` 将非 2xx 都转为失败并保留同一在途项 | 永久拒收会挡住同通道后继项。告警、事件队列独立。**出厂 JSON 开启本机 Reporter、关闭 spool**（`config/edr.config.json:375–387`），与 C++ 空配置默认值不同。需明确拒收证据和重试分类 | T11 |
| Q04 · P2 | **实测** 同一来源同一告警首次和连续重投的 dedup 为 false、true，接收端重启后再投为 false。`console/server.js:1049–1058,1264–1290` 恢复了历史但未恢复告警索引。**静态** `user/reporter.cpp:89–110,275–290`、`syslog_forwarder.cpp:68–79,225–236` 停机分别提前退出和逐条发送，`main.cpp:4234–4259` 先停心跳 | 至少一次投递存在重复窗口。无 spool 的未确认项和慢 Syslog 的停止耗时缺最终核算，未实测卡死 | T11 |
| Q05 · P1 | **实测** 用 10,000 条小记录初始化再新增 1 条，按规则仍能查到第 2 条（200、1 条），按该 caseId 查询 activity 却为 404。`console/server.js:1288–1289,1387–1391,1646–1679,1730–1733` 内存缩至 5,000，列表读取验链窗口 | 可见案件无法一致分诊。统计、单项、批量和时间线需要明确各自窗口，复用一次有界快照及现有不完整提示 | T12 |
| Q06 · P1 | **实测** `user/process_tree_builder.cpp:39–73,111–130` 传最大深度 0 仍返回孙节点，递归无访问集合。只观察开始、以 PID 建索引。`user/main.cpp:2244` 用于证据快照。另 `console/server.js:1798–1808` 构造整棵树，`console/mcp/src/tools.mjs:535–552` 只截根数组 | 两条独立实现都需深度、总节点和完整性语义。原生环风险由源码推断，未触发崩溃。MCP 单根带子节点限 1 仍超限，需区分库存缺失、输出截断 | T13 |
| Q07 · P2 | **静态和现有回归** `console/incidents.js:386–394` 降序，`server.js:2993–3002` 从头分页，`server.test.js:272–286` 验证首条最新。`console/mcp/src/tools.mjs:40–41,604–613`、`console/mcp/README.md:106–110` 仍引导从最旧端翻页 | 分析者可能错过新事件。只同步 MCP 说明与测试，保留正确的服务端排序 | T12 |

## 5. 驱动、安装、测试与发布

| 编号 | 证据与条件 | 影响与处理方向 | 任务 |
|---|---|---|---|
| K01 · P1 | **静态** MINIFILTER/ALL 的 `driver/minifilter_skeleton.c:283–302,461–467,567–568` 以低四位判断创建动作，CREATE 与 SET_INFORMATION 返回 QueryOpen 专用状态。[WDK 参数](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/flt-parameters-for-irp-mj-create)规定动作位于高八位，[回调契约](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nc-fltkernel-pflt_pre_operation_callback)限制了该返回值。另 `driver/policy.c:237–274` 仅按字符前缀，`common/edr_policy_engine.h:226–265` 才检查路径分隔符 | 创建事件筛选与阻断结果不可靠，同名前缀可能误匹配。阻断默认关闭。`tests/driver_protocol_tests.cpp:570–578` 仅测共享函数。核对实际回调和最终文件状态 | T14 |
| K02 · P2 | **静态** `user/collector_driver.cpp:66–76,126–142` 首次打不开直接退出，重试只在已启动线程中。`user/main.cpp:3971–3982,4272–4282` 启动时一次发布，未保留启动失败的 collector。`driver/policy.c:36–46` 重载会初始化状态 | 设备晚到或重载后采集、策略、自保护可能不同步。已有代际同步逻辑可复用，需增加重连确认及可观测性 | T14 |
| V01 · P1 | **静态** `packaging/windows/edr.iss:192–199` 在 InitializeUninstall 调 Uninstall，[Inno Setup 6.7.3 事件顺序](https://github.com/jrsoftware/issrc/blob/is-6_7_3/Projects/Src/Setup.Uninstall.pas#L680-L720)表明此时交互确认尚未发生。`setup.ps1:395–414,585–597` 已移除系统对象并提交，`maintenance.ps1:373` 未列出载荷文件 | 用户随后取消也可能已停止或删除服务。已有系统对象失败补偿，仍缺覆盖确认及文件阶段的事务边界 | T15 |
| V02 · P1 | **模拟实测** `maintenance.ps1:76–100,248–257,308–327,398–400` 注册开机 Recover，`setup.ps1:568–577,599–605` 将正常等待重启也交给恢复。复用 `tests/installer_maintenance_tests.ps1:86,171–200` 的假 SCM，模拟驱动已停后补一次 Recover，结果为 Start=1、Running、日志已删除 | 计划内维护窗口可能被撤销。交接还存在先删旧日志再建新日志的空隙。实际准备阶段是 demand(3) 和 awaiting_reboot。未重启本机 | T15 |
| V03 · P2 | **实测** `tests/edr_pipeline_load_test_main.cpp:194–203,221–232,418–427,498–514` 的 quick 两次各消费 200。生产规则落盘和尝试投递各 16 次，换仅含 EDR-294 的合法规则后两者均 0、p95 显示 0，退出码仍为 0 | 快测无法识别关键阶段失效。使用注入发送器，留存样本不代表全检测图、真实磁盘压力或远端吞吐。先补正确性守恒再测性能 | T16 |
| V04 · P2 | **静态** `scripts/ci_windows.ps1:85–92,161–175` 执行 12 项，`scripts/build_provenance.js:10,61–96` 仅强制 10 项，遗漏 agents-tests 和 provenance-tests。`CMakeLists.txt:1179–1262` 的 6 个 Python 和 5 个 Node 用例受环境控制。CI 使用的 [CTest JUnit 输出](https://cmake.org/cmake/help/latest/manual/ctest.1.html#cmdoption-ctest-output-junit)要求 3.21+，普通构建最低 3.20 | 部分验证消失后清单仍可能通过。离线 Sysmon 探针测试本轮单独跑过，应纳入必测项。保留旧清单可辨识性 | T00 |
| V05 · P1 | **缺证** `.gitlab-ci.yml:9–16,36–50` 有 iMonitor 双配置与手动严格门禁。`packaging/windows/build_installer.ps1:18–20` 显式阻止 Production，`scripts/sign_driver.ps1:26–40` 面向测试签名 | 缺同制品管理员、四驱动变体、Verifier、重启、安装中断、签名及发布证据。保留阻断至正式验收通过 | T17 |

## 6. 本轮实际执行与限制

| 检查 | 观察结果 |
|---|---|
| 用户态构建 | MSVC 14.44、CMake 4.4、Ninja、Release、iMonitor OFF、BUILD_TESTING ON。默认 10.0.22621.0 缺 Windows.h 和 kernel32.lib，显式选择已安装的 10.0.28000.0。独立构建及 Sysmon probe 链接通过，main.obj 有 231 条可用头依赖。WDK 10.0.26100.0 缺内核头和导入库，CMake 跳过驱动，未跑完整发布 CI |
| CTest | 116 项，114 通过、0 失败、2 跳过，162.27 秒。跳过为 edr_response_channel_integration_tests、edr_quarantine_restore_native_tests，当前令牌未提升。IOC sweep 另有内部 junction 断言因本机权限跳过 |
| 控制台含 MCP | Node 24.18.0，以本次编译的 3 个跨语言探针及 edr.exe 执行。Node 汇总 483 项、482 通过、0 失败、1 跳过。JUnit 将其中 5 个父级测试表示为 testsuite，另有 478 个 testcase。跳过原因是响应管道 EPERM。与 CTest 有交集，数量不相加 |
| 规则、脚本、离线验收 | 生产 lint 539 条，0 错误，27 警告（17 bad_mitre、8 band_leak、2 legacy_id）。selftest 成功，告警探针重开得到序号 13。Sigma 转换 113、管道 4、离线 Sysmon probe 5、Syslog 22、代理配置测试 9、provenance 13 均通过。38/38 代理配置、Sysmon runner、安装维护模拟通过。复用本机 Python 3.12 / PyYAML 6.0.3 环境与已装 Node 依赖，未做全新依赖安装 |
| 反例 | 生产分派、配置、窗口、规则、序列化、模拟响应、双写、接收重启、查询窗口、模拟维护重启和快测负例均单独取证。探针返回 0 代表成功获得观察结果。问题修复后应将反例转成断言并反转预期 |

本机证据在 `build-review-20261219-43675f1/`，属于被忽略的工作目录。源码及构建见 `source-before.json`、`source-recheck.json`、`configure.log`、`build.log`、`resume.log`。门禁见 `review-ctest.xml`、`review-console.xml`、`gates-review.json`、`lint-production.log`。复核脚本与结果同目录保存，重点看 `review_prior.log`、`review_current.log`、`response-results.log`、`writer.log`、`window.log`、`maintenance-recover.log` 和 `load-{production,no-hit}/`。报告已列关键输入与输出，其他检出目录不会自带这些本地文件。

## 7. 旧任务清账与排除项

按[上版计划](superpowers/plans/2026-11-21-edr-review-development-plan.md)的实际行为核对，未用历史复选框推断进度。

| 旧编号 | 当前判定 | 本次承接 |
|---|---|---|
| T00 | 本次完成快照、反例和基线，正式门禁仍缺 | T00、各专项回归 |
| T01、T02、T03–04 | 深度限制、删除对象绑定、线程恢复仍未闭合 | T13、T02、T03 |
| T05–06、T07、T08 | 实例与窗口、操作去重、顶层解析仍有反例 | T06、T08、T05 |
| T09–11 | 双写可复现。原生分段/检查点、配额和预留已存在，补写者独占与可服务范围 | T10 |
| T12、T13、T14 | 静态 coverage、负载程序、CI 均存在，缺运行证据和同制品现场验证 | T09、T16、T17 |
| T15、T16 | 条件任务。Tray 有实现与独立测试，产品尚未承诺随包交付。PID-only IOCTL 未用于主响应（`common/edr_ioctl.h:53`、`user/response_actions.cpp:573`） | 保持现状，不为补齐清单启用旧动作 |

补充交叉核对还确认以下范围，已并入现有任务，不重复计数。

- **T00、T17**　`deploy/vm_package/rules/rules.json` 仅有 129 条，实际主库为 539 条。`deploy/deploy_to_vm.ps1:40–43` 的源清单引用相对路径，不能直接推定所有部署均使用旧包。冻结候选时核对载荷而非目录名。另 `driver/ob_notify.c:20` 引用了 `protected_access.h`，`CMakeLists.txt:1894–1903` 显式依赖未包含它，应验证增量编译。
- **T05**　`user/config.cpp:440–441` 和 `user/main.cpp:4026` 传递 USB 去重窗口，`user/collector_usb.cpp:226–230` 明确为兼容保留签名，当前按状态变化上报。应注明兼容语义，避免重新压掉短时间内的真实插拔。
- **T14**　`common/edr_policy_engine.h:36–48` 与 `driver/policy_validate.h:136–143` 的特殊 IPv4 集合不同，存在用户态预检与内核整表接纳不一致的风险。
- **T17**　`user/host_isolation.cpp:36–40,141–156,168–188` 两个方向都使用[本地传输端口条件](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-)。配置仅描述保留开放端口。业务期望是本地服务还是远端目的端口仍需明确，暂不定性为已经证实的隔离失效。

无需重建 EventBus 字节预算、Reporter 在途项与 spool、规则指纹热重载、incident 生命周期、隔离恢复句柄校验、审计分段和已有验链读取。WFP 主机隔离已有实现（`user/host_isolation.cpp`），现场有效性另验。没有将历史包、跳过的权限用例、规则数或测试套件数换算成现场通过率。没有实测行/分支覆盖率，也未执行真实响应、安装卸载、内核加载、重启、签名或发布。
