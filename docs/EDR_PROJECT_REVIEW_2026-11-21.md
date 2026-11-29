# EDR 当前项目全面审查（2026-11-21）

审查于 2026-11-20 启动，2026-11-21（Asia/Taipei）收口。三路子代理均明确指定 `gpt-6.1-sol / high`：功能与架构、稳定性与性能、安全性与测试。主代理独立核对关键源码、运行反例、去重并制定[统一开发计划](superpowers/plans/2026-11-21-edr-review-development-plan.md)。本轮完成调查与规划，没有修复产品代码，没有执行真实处置、驱动/服务操作、安装或发布。

## 审查基线和可信范围

- 工作区 `C:\Users\111\edr`，分支 `codex`，HEAD `8888899787f3d7f6898d62e6becab263fd0c63b5`。存在大量既有修改和未跟踪文件；结论针对所捕获的工作树，不能替换成 HEAD/远端代码结论。原有修改全部保留。
- 审查开始时 `sourceSnapshot` 捕获 1370 个源/配置/测试/文档文件，摘要 `3a2628356421f423273c9c37adfb5e28169c6669c62ba0558c6d3be0f624146a`。与 2026-11-15 的最终验收快照比较，文件差异为 0；源码、门禁日志、用户态制品与 ALL 驱动制品的 provenance verify 返回 `valid:true`。
- 上述校验发生于新增本报告、计划和 README 文档链接之前。文档新增后完整 source digest 会改变，原 manifest 不再是最终文档树的当前证明；不改写历史 manifest。收尾另存 source-after 和差异清单，核对产品代码未变。
- 当前扫描：36 个采集器、170 个检测器、10 个解析器、539 条唯一规则、250 个技术标签、303 个顶层配置键/184 个段、59 条控制台路由。计数不代表全部默认启用、真实可达或现场有效。
- 这是模块级全面审查与风险取样，不是每一行代码的形式证明；没有行/分支覆盖率数据，不用测试套件个数代替覆盖率。

证据目录为 `.omo/evidence/20261120-project-review/`。三份原始调查是 `function-architecture.md`、`reliability-performance.md`、`security-tests.md`；主代理的取舍和优先级以本报告为准。

## 当前已有能力，避免重复开发

采集器、类型分派、检测增强、规则匹配、告警、incident 生命周期和查询链路均已存在；所有检测器类都能找到 main 接线引用，但此静态结果不等于每条规则端到端可达。dispatch/进程树已在总线启动前接线，原有启动顺序问题已有回归。

EventBus 已有条数、总字节、单事件预算和明确的消费回执/丢弃指标。Reporter 已有稳定 in-flight 身份、持久 spool、flush 后原子发布、重试以及 ACK 删除失败停止；本次 13 项原生/JS 集成直接验证真实 probe 的交付与故障边界。三类原生账本已有分段、热保留、原件归档、每类默认 4GiB 配额、80% 预警、响应 outcome 预留和 pending attempt 保护。

真实响应默认 dry-run，独立开关、进程创建时间/文件身份、系统路径/self 保护、持久 attempt→证据→动作→outcome 以及 playbook 失败停止已经实现。隔离/恢复存在保留句柄、hash/FileId、sidecar 和重解析点防护。控制台有角色 key、公开绑定传输策略、响应管道有 SYSTEM/Administrator DACL。下面的问题发生在这些保护内部的具体边界，不应概括成“没有鉴权/没有目标校验”。

## 主代理确认的问题清单

优先级含义：P1 为真实响应/证据完整性/进程稳定性修复优先项；P2 为正确性、容量或运维可信度问题；P3 为需收益证明的后续改善。以下 11 项中有 4 项 P1、7 项 P2。静态控制流和竞态证据不冒充真实破坏性动作已经复现。

### R01 / P1：进程树导出忽略深度并缺少环约束

`user/process_tree_builder.cpp:111` 接收 depth/maxDepth，`:130` 递归时没有边界或 visited。树按 PID 覆盖；PID 重用可留下 A→B→A。`user/main.cpp:2244` 的响应前快照可调用该路径，需进程树和相应功能启用。

主代理编译当前源码探针，`GetProcessTreeJson(root,0)` 仍包含两层后代（`review-probe.log`）。环导致无界递归/栈溢出是源码推导，本轮没有故意触发崩溃。修复需有界输出、显式不完整状态和实例生命周期；仅 catch 异常或返回完整空树不能建立正确性。对应 T01，约 1–2 人日。

### R02 / P1：删除请求的 hash 没有绑定最终文件对象

`user/response_actions.cpp:240` 通过可共享写/删除的独立句柄哈希，`:251` 关闭；`:1491` 校验 hash 后，`:1508` 才按路径取期望 FileId，`:1530` 再开删除句柄。A 的 hash 通过后到首次 FileId 绑定前换成 B，后续身份检查可绑定 B。相同 FileId 的内容改写也未被该 hash 句柄约束。

这是已独立核读的静态竞态，未执行真实误删。现有 audit 后替换/最终句柄绑定测试不覆盖这个更早窗口。复用 quarantine 的同句柄模式和 BCrypt，保持对象、hash、路径策略与动作一致。对应 T02，约 1–2 人日。

### R03 / P1：终止升级失败可能遗留未报告的暂停

`user/response_actions.cpp:539`–`:547` 在 Native Terminate 内部执行 Suspend，忽略其结果；后续 terminate/job 均失败后 `:577` 返回 false，未恢复本次暂停。外层显式树暂停恢复只追踪自己的那一层。即使请求未要求前置暂停，终止失败仍可能改变目标状态。

控制流已确认，真实主机影响未执行。修复需记录本次线程暂停增量、退出确认、恢复结果并准确审计；恢复失败必须是明确 partial/unknown，不能继续报告普通 terminate_failed。对应 T03，约 1–2 人日。

### R04 / P2：部分线程操作成功即报告整进程已暂停/恢复

`user/response_actions.cpp:724`–`:751`、`:766`–`:785` 只要求成功线程数大于 0；`:1410`–`:1420` 将 bool true 映射为 suspended/resumed。多线程一成一败会把部分执行宣称为完整成功。该问题与 R03 的失败回滚独立，但应共用可注入线程操作层收口。

需明确稳定线程集/新生退出线程语义、逐线程计数和 partial/unknown 的 native/JS/playbook/UI 状态。对应 T04，依赖 T03，增量约 1 人日；合计 T03–T04 约 2–3 人日。

### R05 / P2：C2Beacon/RansomBurst 的空闲累计与窗口语义不符

`user/c2_beacon_detector.cpp:90` 按 endpoint 最后活动过期，`:143`–`:152` 累加旧 count；`user/ransom_burst_detector.cpp:110`、`:152`–`:155` 按 key 空闲清空整个历史。持续小流量能把远超窗口的历史累计到阈值，flagged 又可能长期不重新武装。

主代理探针 window=10s、事件在 1/7/13s、阈值 3：窗口最多两条，第三条仍输出 beacon_score=20 和 burst_count=3。对应 T06，与 R07 同时设计观察预算，约 2–3 人日。

### R06 / P2：三类检测器把不同进程实例合并

`user/c2_beacon_detector.cpp:132`、`user/ransom_burst_detector.cpp:143`、`user/port_scan_detector.cpp:173` 仅按 PID+映像 basename 分桶，忽略已存在的 processIdentity/processStartTime100ns。

主代理输入同 PID/同 basename、不同创建时间和 identity 的 A/B：C2/Ransom/PortScan 分别错误累计为 2。会产生跨实例误报或继承 flagged 抑制。复用 DNS beacon/关联器的强身份契约，缺身份明确表示覆盖受限。对应 T05，约 1–2 人日。

### R07 / P2：顶层 key 容量没有限制内部观察集合

`user/c2_beacon_detector.h:44` 的 endpoint map、`user/ransom_burst_detector.h:57` 的 extensions set 没有每实例/全局预算。state_capacity 只限制最外层 key。Ransom 持续活动还会因 R05 长期保留扩展名。

源码确认缺少预算；本轮没有测量实际内存峰值或崩溃阈值。复用 DNS/PortScan 的观测预算原则，容量压力须有可见驱逐/覆盖下界，不能声称完整。对应 T06，成本已计入窗口修复。

### R08 / P2：文件语义去重压缩了独立操作

`user/event_bus.cpp:94`、`:185` 的 FILE_CREATE/DELETE key 只有路径及通用进程身份；`:261`–`:281` 不使用原始操作 ID，仅按 2 秒近邻判重。`:451`–`:459` 被去重事件直接确认成功，不进入 sink。

主代理同一 sysmon/实例/路径、不同 event_record_id 的两条 create，得到 first_duplicate=0、second_duplicate=1。create→delete→recreate 可丢第二次 create 的检测观察。不要以重复内容代替同一操作证明；复用注册表/DNS 已保留独立操作的原则。对应 T07，约 1–2 人日。

### R09 / P2：未知顶层配置被静默接受

`user/config.cpp:166` 的 ApplyValue 逐项找已知键；`:5254`–`:5261` 提交 candidate 前不检查未知顶层键。段内已有严格检查，顶层拼写错误却成功加载并保留默认关闭。

主代理 `{"c2_becon":{"enable":true}}` 得到 accepted=1、空 error。出厂 303 个键均有解析引用，不是出厂死键问题。需单一权威 schema 和明确旧键兼容政策，诊断完整键路径且保持原子配置提交。对应 T08，约 1–2 人日。

### R10 / P1（多实例条件）：Node 审计并发写出分叉链

`console/audit_chain.js:822`–`:851` 以 a+ 打开，进程内 Map 保存尾部状态，没有跨进程独占。两个不同端口的控制台共用 dataDir 或重启重叠时，都能先验证同一尾再分别追加。

主代理使用真实两个 Node 子进程，在各自验证后、实际写前设置 barrier；放行后两条记录均 chain_seq=1，验链在第 2 行失败（`audit-writer-race.log`）。append 位置原子性没有把“读取状态→计算序号→持久写”变成事务。对应 T09，约 1–2 人日；单写者常态不受此反例影响。

### R11 / P2：审计冷写同步全文验链，没有工作量上限

`console/audit_chain.js:89`–`:108`、`:827`–`:835` 在首次/缓存失效追加时调用 verifyFile→readFileSync，读全文、split、JSON 解析并维护序号集。`console/server.js:447`–`:449` 在请求路径同步调用；读侧扫描预算不覆盖该 writer。

主代理确认调用链和预算缺失；子代理的小型内存探针时间不作为生产磁盘性能证据。需启动就绪前流式恢复、明确容量拒绝和 writer 所有权，保留损坏历史拒绝。对应 T10，依赖 T09，约 2–4 人日。

## 能力缺口与尚未完成的验收

### G01：长期审计的可服务范围小于原件保留配额

`console/audit_chain.js:346`–`:401` 对原生响应归档证明设置 256MiB/200k 预算；超预算明确 semantic unavailable。原生每类默认 4GiB，响应重启还会重放归档请求状态。原件保留、超限拒绝都是已有正确保护；缺少的是保留/归档查询/恢复时间目标与可验证扩展方案，不是要求跳过验链。对应 T11，约 3–6 人日加容量验收。

### G02：配置覆盖未完全连接实际运行来源

已有 `/api/rules/coverage`、`console/technique_config_map.js` 和健康接口；它们仍不能统一证明“规则→增强器→依赖来源→实际数据/字段就绪”。iMonitor 启动成功会改变其他来源启动分支；其持续失活尚无完整现场证据。不要重复建设静态 coverage 页面，也不自动切换源掩盖失活。对应 T12，约 2–3 人日。

### G03：进程树只是开始事件缓存，完整性边界未表达

树没有初始化枚举既有进程、缺少完整 STOP 生命周期，按 lastSeen 修剪可能移除仍活跃的长生命周期进程。未知、已退出、未观察、被驱逐需要区分；现有 system_snapshot 是另一项能力，不能据此声称完全没有进程快照。对应 T01 的后续子任务，增量约 1–2 人日。

### G04：全生产图、慢盘/离线和停止时间尚缺同制品测量

已有 1800s/100eps 合成基线，但只覆盖 EventBus→NTLM→RuleEngine→Alerter→Reporter；不含真实采集器、全部启用 detector、远程投递。同步耐久写和 EventBus::Stop 的 drain 语义可能反压，未量化前不报死锁/吞吐故障。缺少触及分支的覆盖率基线。对应 T13，约 2–3 人日；先测后优化。

### G05：现场与发布认证仍未完成

历史 manifest `local_gates=passed`，`field/publication=not_attested`；历史 CTest 116 项中 114 通过、2 权限相关跳过，历史 console 483 项中 482 通过、1 响应管道跳过。历史制品校验通过不补足管理员 native、WFP 重启持久化、Verifier、四驱动变体、签名及安装中断矩阵。

当前 Production installer 显式阻断是正确门槛。对应 T14，约 3–7 人日及环境等待；先修 R01–R04/R10，再冻结同一制品按已有验收文档执行。

### G06：Tray 未形成正式 CI/制品/安装包闭环

独立 .NET/launcher 测试已有，tray 未入当前总 CI、provenance 和 installer payload，文档已披露。先确定是否作为正式交付组件，再接入现有测试/单独 release manifest；不重新实现托盘。对应条件任务 T15，约 1–2 人日。

### G07：PID-only 内核 kill 不符合实例响应契约

`common/edr_ioctl.h:53`、`driver/ioctl.c:189` 的 PID-only 请求缺创建时间。提升管理员可直接提交陈旧 PID；这不是普通用户绕过设备 DACL 的实证提权。`user/response_actions.cpp:573` 明确不调用该路径，当前主响应已规避。

保持停用；只有产品决定重新接入才实施版本化实例协议、统一策略与审计。对应条件任务 T16，约 2–4 人日及 VM；不把“重新打开 PID-only kill”当作补齐能力。

## 后置改善

- O01 / P2 对外或 P3 本地：WebSocket 显式认证消息和连接配额。`console/server.js:4150` 未覆盖库默认 payload 上限，5s 认证窗口已有。复用 `ws` 参数和既有 malformed-frame 测试，先做有限资源验收。
- O02 / P3：巨型 main/config/字段目录的接线单一事实来源。当前没有证实未接线 detector；先建立契约测试再考虑注册描述符，避免全面重构与本轮缺陷修复混杂。
- O03 / P3：规则匹配性能和正则资源模型。看到 std::regex/线性扫描不足以判定 ReDoS。由 T13 量化，再评估成熟引擎/索引；保持命中集合和热重载契约。

## 排除、降级与交叉验证

1. Reporter 拒收后仍本地检测符合“双成功才ACK”契约。Forget 不等于本次运行自动重投；bookmark 首次失败锁存 Gap。因此“必然重复计数/响应”证据不足，排除为确定 bug，保留跨重启幂等场景。
2. 旧报告的“没有 spool/没有审计分段/没有容量与 outcome 预留/启动晚接线/没有 incident 生命周期”已失效，本次不再计划重复实现。
3. retained_range/超预算拒绝不是账本完整性绕过；不把只读 snapshot_changed 保护写成静默丢记录。
4. 默认关闭、保守来源优先、tray 明示后置均不直接计为缺陷。规则/ATT&CK 标签数不作为覆盖承诺。
5. 本轮未确认新的无鉴权管理路由、隔离恢复对象绕过或驱动生命周期故障。静态检查未发现不等于现场已经证明。

## 实际验证结果

- `npm.cmd test`（console 当前源）：483 tests，469 pass，0 fail，14 skip。其 13 项原生 probe 跳过随后设置已校验的 EDR_ALERT_CHAIN_PROBE/EDR_INCIDENT_CHAIN_PROBE/EDR_REPORTER_PROBE 单独重跑，13 pass、0 skip；剩余响应管道权限场景仍未通过本轮现场验收。
- 已校验同源码 native binary：`--response-identity`、`--telemetry-delivery` 均 exit 0。它们不覆盖 R02–R04 的 native 内部竞态/部分线程反例，不能据此否认发现。
- 独立 C++ 探针编译和运行 exit 0，输出五类反例。初次探针缺 NOMINMAX 编译失败，补齐与项目相同宏后成功；这是探针构建设置问题，不是项目构建故障。最终源码和日志保留于证据目录。
- 双 Node writer 控制交错实验 exit 0，输出 brokenAt=2、重复 chain_seq；此 exit 0 表示反例实验完成，不表示账本有效。
- README 同步检查 exit 0；Cursor/Codex 38/38 配置校验 exit 0；收尾再次检查文档。
- 历史完整 manifest 重新 verify 成功；本轮没有重跑完整 CTest、完整本机构建、VM/管理员/生产发布矩阵。

## 规划决定与预计成果

统一计划共 17 个主任务 T00–T16，另有 O01–O03 后置改善。T00–T14 构成核心修复、覆盖和验收路径；T15/T16 取决于明确的交付需求。工时为工程量估计，不是日历承诺：核心实现与本地验证约 17–32 人日，容量/现场矩阵另约 6–13 人日；存在并行，但共享入口必须串行，环境和签名等待另计。

预计产出：11 个问题各自的回归证据与修复、可信的运行覆盖与容量状态、同源码/制品的本地门禁与性能数据、独立的现场认证。当前交付仅为审查、问题清单、实施顺序和验收合同，所有开发任务仍待执行。
