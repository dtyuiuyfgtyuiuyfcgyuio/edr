# EDR 正确性与交付完整性开发计划（2026-12-19）

> **For agentic workers:** 执行时按任务逐项实施并复核。本文任务自 2026-12-20 起执行，复选框用于跟踪；状态以文末“执行状态台账”为准。

**Goal:** 修复当前审查确认的 2 个安全漏洞与 6 个核心功能缺陷，收口检测、配置、驱动与审计的正确性，统一分支与发布线，用同一源码与制品完成分层验收。

**Architecture:** 保留 collector → 单消费者 EventBus → 增强器 → RuleEngine → 告警/incident/Reporter 主链路。先修对象、时间、实例与持久写的不变式，再补运维状态和现场认证。复用仓内已有的 quarantine 保留句柄模式、DNS/PortScan 的预算原则、流式验链、分段格式、健康接口、测试与 CI。

**Tech Stack:** Windows C++17/MSVC/WDK、Win32/BCrypt/WFP、Node.js/Express/ws、CMake/CTest、PowerShell。

**Spec:** [2026-12-19 全面审查](../../EDR_PROJECT_REVIEW_2026-12-19.md)。本计划取代 [2026-11-21 计划](2026-11-21-edr-review-development-plan.md)：那份计划的 17 项任务全部未启动，其有效内容（T01–T14）已并入本文并保留原编号以便追溯。11-07 计划与 11-14 计划遗留的现场项全部并入 E1。

## 用户裁决（2026-12-20）

1. **主干方向**：以 `codex` 为主干；把发布线 `release/1.4.2026.1126` 的增量回灌到 `codex` 之后，从 `codex` 重新发布 `main`。重写远端 `main` 历史前须再次向用户确认。
2. **执行模型**：沿用“主代理加角色提示词”，不修改 38 个角色配置里钉死的模型名。
3. **Tray**：不纳入正式交付，只修“受保护”状态的误报。
4. **PID-only 内核 kill**：保持停用，只做最小加固（拒绝受保护进程），不做实例协议。
5. **覆盖增强与严重度校准**：排在阶段 B 之后，作为独立批次，不阻塞发布。
6. **落盘**：审查报告与本计划写入 `docs/`。

## 与并行计划的交接（2026-12-20）

工作区同时存在另一个会话写出的 [12-20 审查](../../EDR_PROJECT_REVIEW_2026-12-20.md)与[分阶段开发计划](2026-12-20-edr-verified-backlog.md)。两份审查独立完成，对注册表回调越界与前端事件绑定两个 P0 的结论一致。12-20 审查另有 30 个工作项（如三个检测器单独启用时生产分派不调用、模拟模式的派发判定、安装器卸载确认等），并已在 `build-review-20261219-43675f1/` 取得第一手本地门禁结果；12-19 审查另有分支分叉、ATT&CK 标签缺口与 11-01 台账核销。

合并原则：同一责任人的任务只实施一次，验收证据共用，工时不相加。12-20 计划已先期开始代码修复，分工如下：

| 12-20 计划 | 本计划 | 实施方 |
| --- | --- | --- |
| T00、T18、T19 | N00、A1、A4 | 12-20 计划，进行中 |
| T02–T04、T13 | A5–A7 | 12-20 计划 |
| T05–T09 | B1–B4、C2 | 12-20 计划 |
| T10–T12、T16 | A9、B6、C1、C3 | 12-20 计划 |
| T14 | A2、A8、A10 的构建依赖部分 | 12-20 计划 |
| T15、T17 | E1 | 12-20 计划；现场矩阵与其 T17 合并 |
| 无对应任务 | D1、D2、D3、D4 | 本计划（12-20 计划明确单列给本计划） |
| 未排期或明确后置 | A3、B5、Tray 状态修正、A10 的 kill 接口加固、B7 的 WebSocket 重连与限流 | 本计划 |

A3 在 12-20 审查中被认为需要先确认“允许端口”的方向语义；用户已确认本计划，按出站层不再按本地端口豁免实施。

为避免两个会话同时改同一文件，本计划一侧遵守：只动上表后两行的任务；改动前先看 `git status` 确认目标文件未被对方修改；`console/server.js`、`console/public/index.html`、`tests/native_tests.cpp`、`tests/quarantine_restore_tests.cpp`、`CMakeLists.txt`、`driver/` 与 `user/response_*` 在 12-20 计划完成对应任务之前不碰，因此 D1 中涉及这些文件的回灌项与 B7 顺延。

## 全局约束

- 保留当前工作树与历史证据；不 reset/clean/stash 覆盖他人工作。
- 所有行为改动先形成能失败的反例，再修复、通过正反例、独立复核。不能用当前绿灯否认尚未覆盖的错误路径。
- 任何代码变更均同步 README；内部契约更新 CODE_WIKI；构建坑位更新 CLAUDE。每次收尾执行 `node scripts/readme_sync_check.js`，退出码非 0 不算完成。
- 默认 dry-run、真实动作独立开关、“身份 → 持久 attempt → 证据 → 动作 → outcome”的顺序保持。未知或部分状态明确传播并停止后续依赖动作。
- 优先复用仓内已验证路径和平台 API。新依赖固定版本、记录许可证与支持平台。
- 源码、本地门禁、现场、发布五种状态分开记录。跳过的项目不计通过。
- 本计划不把全仓重构、为数量扩充规则、重新启用 PID-only kill 或移除 Production 阻断作为任务。
- 共享入口（`user/main.cpp`、`user/config.*`、`user/event_bus.*`、`CMakeLists.txt`、`tests/native_tests.cpp`、`rules/rules.json`、`console/server.js`）只由主代理串行接线。

## 阶段、顺序与依赖

阶段 0 建立基线并准备反例；阶段 A 修安全与核心缺陷，同时进行分支治理；阶段 B 收口正确性；阶段 C 补运维可信；阶段 E 用同一制品做现场认证。

```mermaid
flowchart TD
  N00["N00 基线与反例"] --> A1["A1 注册表回调溢出"]
  N00 --> A2["A2 Minifilter 创建判定"]
  N00 --> A3["A3 隔离出站豁免"]
  N00 --> A4["A4 前端 XSS"]
  N00 --> A5["A5 进程树有界化"]
  N00 --> A6["A6 删除同句柄绑定"]
  A6 --> A7["A7 终止副作用与线程结果"]
  A2 --> A8["A8 策略引擎统一"]
  A1 --> A10["A10 驱动构建加固"]
  N03["N03 选型"] --> A9["A9 审计写者独占"]
  A4 --> B7["B7 控制台加固"]
  A9 --> B7
  A9 --> B6["B6 流式启动恢复"]
  B1["B1 强实例归因"] --> B2["B2 真窗口与预算"]
  B6 --> C1["C1 长期容量"]
  B1 --> C2["C2 实际覆盖状态"]
  B4["B4 配置 schema"] --> C2
  C1 --> C3["C3 全图测试与性能"]
  C2 --> C3
  C3 --> E1["E1 同制品现场认证"]
  N00 --> D1["D1 发布线回灌"]
  D1 --> D2["D2 主干与发布流程"]
```

可并行的三条线，每条线内部串行：

- 驱动线：A1 → A2 → A8 → A10
- 响应线：A3；A5；A6 → A7；B1 → B2
- 控制台线：A4 → A9 → B7 → B6

治理线（D1–D4）由主代理内联处理，阶段 0 之后即可与阶段 A 并行。B3、B4、B5 不依赖阶段 A，可在响应线空闲时插入。

## 阶段 0：冻结与前置

### N00：基线与反例

**Owner:** 主代理 + build-verifier；**成本:** 0.5–1 人日；**依赖:** 无。

- [x] 记录基线：`codex@43675f1`，工作树干净，`readme_sync_check` 与 agent 配置检查退出码 0，控制台 + MCP 482 项 468 通过 0 失败 14 跳过。
- [x] 核对本机构建环境（结果见“执行约束”）。
- [ ] 在独占构建树 `build-plan-20261220` 完成用户态构建并跑一遍 CTest，取得第一手基线。
- [ ] 为 A1–A6 各写一个当前会失败的回归用例。

**验收:** 基线数字可追溯；每个待修缺陷对应一个失败用例。

### N01：执行模型

按裁决 2 沿用“主代理加角色提示词”，无需改动角色配置。

### N02：配置 schema 与跨进程独占的选型记录

**Owner:** 主代理；**成本:** 并入 N00。

- [ ] `user/config.*` 的 schema 校验实现：核对成熟实现、许可证、MSVC/CMake 支持、离线固定版本，以及与现有原子 candidate 提交的配合。
- [ ] `console/audit_chain.js` 的跨进程独占实现：硬条件是从历史恢复前持有到最后一次 durable append 之后，不同端口或路径别名共用同一目录时仍互斥，崩溃可恢复。纯进程内 Map 或未证明的 mtime 租约不合格。

**验收:** 每项形成一份选型记录，明确一项选择。未满足准入条件的候选不进入 A9 与 B4。

## 阶段 A：安全修复

### A1 / P0：注册表回调溢出

**Owner:** driver-specialist；wire-contract reviewer 只读复核；**成本:** 0.5–1 人日；**依赖:** N00。

**修改:** `driver/reg_notify.c`；新增可测的打包逻辑头文件与其用户态契约测试（沿用 `driver/policy_validate.h` 的做法）；`CMakeLists.txt` 注册测试由主代理串行完成。

- [ ] 先把 N00 的反例落成正式测试：键路径分别为恰好填满、超出 1 个字节、远超缓冲三种长度。
- [ ] 截断 `nameBytes` 到缓冲容量，置 `EDR_FLAG_TRUNCATED`；`available` 的计算改为先比较再相减，消除下溢。
- [ ] 审计其他回调的定长拷贝：`image_notify.c` 已用 `CopyUnicodeBounded`，记录结论。
- [ ] 四个驱动变体重建链接，`edr_driver_protocol_tests` 通过。

**验收:** 任意长度的键路径都不越界；被截断的事件带 TRUNCATED 标志且用户态解析器能读；无其他回调存在同类无界拷贝。

### A2 / P1：Minifilter 创建判定与拒绝返回

**Owner:** driver-specialist；**成本:** 0.5–1 人日；**依赖:** N00，与 A1 同一 owner 串行。

**修改:** `driver/minifilter_skeleton.c`；新增纯逻辑头文件（参考 `driver/wfp_classify_policy.h`）与契约测试。

- [ ] 反例：`Options` 的高 8 位分别为 FILE_OPEN、FILE_CREATE、FILE_OPEN_IF、FILE_OVERWRITE_IF、FILE_SUPERSEDE，低 24 位取各种组合，断言只有创建类才进入拦截与遥测路径。
- [ ] 按 `(Options >> 24) & 0xFF` 取创建方式；两处拒绝分支返回 `FLT_PREOP_COMPLETE`。
- [ ] 更新 README 对 minifilter 拦截语义的描述。

**验收:** 普通打开不再产生创建遥测，也不触发文件阻断；所有创建类操作都被覆盖；契约测试覆盖上述组合。

### A3 / P1：主机隔离出站豁免

**Owner:** response-specialist；system-path/target-identity reviewer 只读复核；**成本:** 0.5–1 人日；**依赖:** N00。

**修改:** `user/host_isolation.cpp`、`tests/host_isolation_tests.cpp`、README。

- [x] 反例：出站 `ALE_AUTH_CONNECT` 层不得出现 `FWPM_CONDITION_IP_LOCAL_PORT` 条件；本地端口等于任一允许端口时出站连接仍被阻断。规则层已由 `edr_host_isolation_tests` 断言（旧形态下绑定 3389 可出站、新形态被阻断）；绑定允许端口的实机连接验证仍待 VM。
- [x] 入站 `ALE_AUTH_RECV_ACCEPT` 层保留本地端口豁免；出站层只豁免管理地址与回环。若确需出站放行，使用远端地址与远端端口条件。未新增出站放行。
- [x] 现有测试只覆盖参数解析，补规则构造断言。规则模型抽到 `user/host_isolation_rules.h`，新增出站、入站、地址族、旧形态与读回匹配五组用例。
- [x] 修正 README 中“破坏性操作默认 dry-run”对主机隔离的表述：隔离没有 dry-run 模式，靠默认关闭约束。

**实施记录（2026-12-20）：** 超出原计划的一项是读回兼容。读回按完整规则集比对，若只认新形态，升级前已隔离的主机会被判为 `state_unknown` 且无法经代理解除。现在读回先比对当前形态，再比对升级前的旧形态，两者完整的规则集都可识别和解除；新旧混合、缺条、重复或被改动的规则集仍被拒绝。升级前已隔离的主机沿用旧的出站规则，需解除后重新隔离才应用新形态；状态 JSON 暂不区分两种形态，该字段待可改 `user/response_server.*` 时补。

**验收:** 绑定允许端口的出站连接被阻断；管理通道行为不变；README 表述与实现一致。

### A4 / P0：前端存储型 XSS

**Owner:** console-api-specialist；**成本:** 0.5–1 人日；**依赖:** N00。

**修改:** `console/public/index.html`、`console/check_html_js.js`。

- [ ] 反例：含单引号的 `sourceId` 与证据路径进入端点表与告警详情后，页面不得生成可执行的内联脚本。
- [ ] 4 处汇点（`:788`、`:899`、`:1594`、`:2258`）改为 `data-*` 属性加 `addEventListener`。
- [ ] 在 `check_html_js.js` 增加静态规则：内联事件处理器不得包含模板插值。
- [ ] 评估 CSP：移除全部 36 处内联处理器后可启用 `script-src 'self'`；若本批次不做，记入后置项并说明原因。

**验收:** 静态规则对修复前的文件报错、修复后通过；控制台套件全绿；手动核对 4 处按钮仍可用。

### A5 / P1：进程树有界化（原 T01）

**Owner:** response-specialist；target-identity reviewer 只读复核；**成本:** 2–4 人日；**依赖:** N00。

**修改:** `user/process_tree_builder.cpp/.h`、`tests/process_tree_observation_tests.cpp`；`user/main.cpp` 快照消费者与 `CMakeLists.txt` 由主代理串行接线。

- [ ] 测试先行：深度 0/1/5、未知根、长链、自环、双节点环、同 PID 新创建时间、旧实例迟到事件。
- [ ] `BuildNodeJsonLocked` 让 `depth`/`maxDepth` 真正生效，加入访问集合与节点总量上限；结果带明确的 completeness 与截断原因。
- [ ] 树关系绑定进程实例；`PROCESS_STOP` 与缓存驱逐不影响新实例。
- [ ] 启动时复用现有进程清单枚举既有进程，失败时标记未观测范围。
- [ ] 快照消费者对不完整的树记录原因，不把它当作“没有后代”的依据。

**验收:** 所有输入有界终止；`maxDepth` 的承诺成立；PID 复用不形成跨实例环；响应前快照不因异常树崩溃。

### A6 / P1：删除同句柄绑定（原 T02）

**Owner:** response-specialist；target-identity、quarantine reviewer 只读复核；**成本:** 1.5–2.5 人日；**依赖:** N00。

**修改:** `user/response_actions.cpp/.h`、`tests/native_tests.cpp` 中 delete 相关用例（主代理串行）；复用 `user/quarantine_actions.cpp` 的保留句柄与哈希模式。

- [ ] 反例：哈希期间、哈希后首次身份前、attempt 中、删除前分别注入换文件、同 FileId 改写、截断、读失败。
- [ ] 打开目标时排除并发写与替换；从此保留句柄验证哈希、FileId、实际路径与受保护策略，持有到动作完成。
- [ ] 顺带修复 `ContainsWhitelistToken`（`:59-69`）的子串匹配，改为按 basename 或路径边界匹配，并补用例。
- [ ] 保持无哈希的手动请求原有策略；自动请求不降级为弱校验。

**验收:** 被删除的对象始终与请求的哈希和身份一致；失败时 attempt/outcome 可解释且没有新对象被删；白名单不再被子串命中。

### A7 / P1：终止副作用与部分线程结果（原 T03、T04）

**Owner:** response-specialist；**成本:** 2–3 人日；**依赖:** A6（文件所有权）。

**修改:** `user/response_actions.cpp/.h`、`user/response_server.cpp`、`console/response_statuses.js`、`console/response_client.js`、`console/playbooks.js` 及对应测试。

- [ ] 反例：直接终止失败 → 部分或全部暂停 → 后续终止与 job 均失败，证明失败路径留下残余暂停。
- [ ] 每次内部暂停记录本次成功线程与计数增量；终止未确认退出时恢复本次增量；恢复失败显式带 partial/unknown。
- [ ] Suspend/Resume 返回完整、部分、失败、未知四种结果及线程计数；两线程一成一败不得报告完整成功。
- [ ] 新状态贯穿原生、审计语义、JS、playbook 与界面；旧状态兼容，未知字符串不落入成功分支。

**验收:** 失败的终止要么不留下本次暂停，要么准确报告残余影响并停止后续动作；部分结果不被当作成功。

### A8 / P2：策略引擎统一

**Owner:** driver-specialist；wire-contract reviewer 只读复核；**成本:** 1–2 人日；**依赖:** A2（同一 owner）。

**修改:** `driver/policy.c`、`driver/policy_validate.h`、`common/edr_policy_engine.h`、`tests/driver_protocol_tests.cpp`。

- [ ] 反例：规则 `Tools` 不应命中 `ToolsBackup`；含 127.x 规则的策略表在用户态与内核得到一致的结论。
- [ ] 内核改用共享引擎的匹配与校验，删除 `policy.c` 中的独立实现；特殊地址规则只保留一份定义。
- [ ] 若校验收紧会影响既有合法策略，先给出迁移说明，不静默拒绝。

**验收:** `edr_policy_engine.h` 自述的“唯一事实来源”成立；协议测试覆盖分量边界与特殊地址。

### A9 / P1（多实例条件）：审计写者独占（原 T09）

**Owner:** console-audit owner；audit-integrity reviewer 只读复核；**成本:** 1.5–2.5 人日；**依赖:** N02 选型。

**修改:** `console/audit_chain.js`、`console/server.js` 生命周期、专属并发测试；必要依赖经主代理确认。

- [ ] 在任何账本写入与 HTTP ready 之前取得写者所有权；第二写者明确启动失败。
- [ ] 复用 11-21 的双进程 barrier 反例作为正式测试，另测正常关闭、崩溃、重启重叠、路径别名与坏链。
- [ ] 同时统一 ingest 账本的失败语义：吸收发布线 6836cc3 的 Windows 回滚修复，或保留 `codex` 的 `recovery_required` 状态机，二选一并写明理由。

**验收:** 并发时只有一个写者被接纳，不产生重复的 seq/prev；非所有者写入前失败。

### A10 / P2：驱动构建加固

**Owner:** build-verifier + driver-specialist；**成本:** 0.5–1 人日；**依赖:** A1。

**修改:** `CMakeLists.txt` 驱动编译行与 `DEPENDS`、`driver/kill_process.c`、`driver/driver_entry.c`。

- [ ] 评估并加入优化选项；`driver/driver_entry.c:59-78` 的逐字节 memcpy/memset 改为字长拷贝。
- [ ] `DEPENDS` 补上 `driver/protected_access.h` 与 `common/edr_policy_engine.h`。
- [ ] PID-only kill 接口拒绝已登记的受保护进程（按裁决 4，保持停用，不做实例协议）。

**验收:** 四变体重建通过；改动上述头文件会触发重编译；kill 接口对受保护进程返回拒绝。

## 阶段 B：正确性

### B1 / P2：强实例归因（原 T05）

**Owner:** detection-specialist；telemetry-contract reviewer 只读复核；**成本:** 1–2 人日；**依赖:** 无。

**修改:** `user/c2_beacon_detector.*`、`user/ransom_burst_detector.*`、`user/port_scan_detector.*` 及三套测试。

- [ ] 复用 DNS beacon 与关联器的 PID+创建时间、来源限定的 opaque identity 契约。
- [ ] 测试同 PID 不同创建时间、同实例不同路径、旧实例迟到记录、跨源相同实例、缺身份。
- [ ] flagged 状态、计数与容量按实例划分；规则字段名与分值带不变。

**验收:** 同 PID 的两个实例不合并；同实例的合法证据仍聚合；缺身份不产生跨实例的确定结论。

### B2 / P2：真滑动窗口与观察预算（原 T06）

**Owner:** detection-specialist；**成本:** 2.5–3.5 人日；**依赖:** B1。

**修改:** C2/Ransom 检测器与专属测试；`user/correlation_engine.cpp`、`user/alerter.cpp`；新增预算键由主代理接线。

- [ ] 反例：window=10s、事件在 1/7/13s、阈值 3，不得告警。
- [ ] 按窗口内实际观察计数，不再以最后活动时间代替；阈值降下后重新武装。
- [ ] 定义每实例与全局的观察/字节上限，驱逐有计数并标记 coverage-limited。
- [ ] 关联引擎实体表加上限；告警因配额被拒时累加丢弃计数并进入健康指标。

**验收:** 旧反例不告警；真实突发可达且可重新武装；状态不超声明预算。

### B3 / P2：文件操作去重保留独立记录（原 T07）

**Owner:** telemetry-contract owner；**成本:** 1–2 人日；**依赖:** 无。

**修改:** `user/event_bus.cpp/.h`、`tests/event_delivery_tests.cpp`。

- [ ] 反例：同一来源、同一实例、同一路径、不同 record id 的两条 create 都要进入 sink。
- [ ] FILE_CREATE/DELETE 不再仅凭 2 秒近邻判重；同原始 record 的重投仍可去重。
- [ ] 回执、丢弃与去重计数守恒。

**验收:** create → delete → recreate 不丢第二次 create 的检测观察。

### B4 / P2：配置 schema 与死键处置（原 T08）

**Owner:** config owner（主代理串行）；**成本:** 1.5–2.5 人日；**依赖:** N02 选型。

**修改:** 新建权威 schema；`user/config.cpp/.h`、配置测试、README 配置表。

- [ ] 反例：`{"c2_becon":{"enable":true}}` 必须明确失败并给出完整键路径。
- [ ] 采用 N02 选定的实现，`additionalProperties:false` 加明确的兼容键清单；schema 不补默认值。
- [ ] 处置死键：`usb_dedup_window_ms` 移除或让采集器真正消费；`firewall_tamper.window_seconds`/`state_capacity` 与四个 `min_score` 明确为兼容弃用。
- [ ] 错误配置不部分提交。

**验收:** 错键明确失败；合法配置行为与改前一致；README 配置表与实际生效一致。

### B5 / P2：规则覆盖与描述对齐

**Owner:** detection-specialist；rule-regression reviewer 只读复核；**成本:** 0.5–1 人日；**依赖:** 无。

**修改:** `user/scheduled_task_detector.cpp`、`user/firewall_tamper_detector.cpp`、`user/accessibility_hijack_detector.cpp`、`rules/rules.json` 及对应测试。

- [x] EDR-545：为“删除阻断规则”（35 分）与非敏感端口放行（50 分）决定是降阈值、拆 log 级规则，还是修正注释。决定：修正注释，阈值不动。降到 50 会让每个安装程序新增的入站放行规则都告警；“删除阻断规则”值得单独一条低级别规则，但需要新规则 ID 与计数联动，为避免与并行会话撞号，列为后续候选。
- [x] EDR-546：45 分的“可疑路径任务创建”同上。决定：修正注释，阈值不动；45 分只进入 `scheduled_task_signals`。
- [x] scheduled task 的两档 verdict 按 ≥75 MALICIOUS 分级，同步修改 `tests/scheduled_task_detector_tests.cpp` 的断言。没有规则匹配 verdict 字段。
- [x] 写 `rules.json` 之前先现扫最大 ID，防止并发会话撞号。现扫结果最大为 EDR-546，本轮未新增 ID。

**实施记录（2026-12-20）：** EDR-451 的注释一并更正：补上此前遗漏的 60 分“辅助程序落地到可写目录”信号，并写明规则只在 70 分及以上告警。三个检测器的测试补了低于阈值信号不带 verdict 的断言。验证：`edr_native_tests` 全量通过，规则 lint 539 条、0 错误、27 警告，与修改前一致。

**验收:** 每条规则的注释与实际可达的信号一致；没有低于阈值却声称覆盖的分支。

### B6 / P2：审计写者有界流式恢复（原 T10）

**Owner:** console-audit owner；**成本:** 2–4 人日；**依赖:** A9。

- [ ] 恢复移到 HTTP 可写 ready 之前，设置字节/记录/单行/内存预算。
- [ ] append 不再在请求内同步全文扫描；外部变化或所有者异常进入不可写状态。
- [ ] 测超过 200k 记录、超过 256MiB、外部变更、冷启动并发请求、fsync 失败。

**验收:** 冷恢复内存受限；未就绪时动作明确拒绝；轻量 API 不被整本解析阻塞。

### B7 / P2：控制台加固

**Owner:** console-api-specialist；**成本:** 2.5–4 人日；**依赖:** A4、A9（同一 owner 串行）。

**修改:** `console/public/index.html`、`console/server.js`、`console/technique_config_map.js`、`console/response_statuses.js` 及测试。

- [ ] WebSocket：重连前摘掉旧连接的 `onclose`，按关闭码决定是否重连并加退避；服务端设置 `maxPayload` 与认证前连接配额。
- [ ] 鉴权失败节流与请求级限流，沿用现有查询并发限制的风格。
- [ ] `/api/health` 拆为仅存活的公开探针与需要 read 角色的详细健康接口。
- [ ] 情报查询加超时与格式校验，按 key 隔离缓存。
- [ ] triage、similar、activity 以账本验证快照定位告警，或让列表与处置共用同一窗口。
- [ ] 为 `technique_config_map.js` 与 `response_statuses.js` 补专属测试。

**验收:** 每项有正反例；控制台套件全绿；对外部署场景下未鉴权请求不能长期占用资源。

## 阶段 C：运维可信

### C1 / P2：长期保留、归档查询与容量合同（原 T11）

**Owner:** audit-chain-recovery + console-query owner；**成本:** 3–6 人日加容量运行；**依赖:** B6。

- [ ] 先写容量合同：原件保留上限、热查询范围、归档调查入口、响应 requestId 保留、启动时间与查询延迟目标。
- [ ] 在现有分段与 retained_range 上实现可验证的分批归档查询与恢复状态。
- [ ] 小配额先跑完事务故障，再按接近配额与多段运行，记录扫描字节、启动时间、RSS、查询 p95。

**验收:** 查询范围与语义信任准确；超过声明容量时显式不可用；任一归档篡改或错 checkpoint 都拒绝信任。

### C2 / P2：运行覆盖状态接入实际来源（原 T12）

**Owner:** telemetry-contract + console-api；**成本:** 2–3 人日；**依赖:** B1、B4。

**修改:** `console/technique_config_map.js`、`/api/rules/coverage`、`user/collector_runtime_health.h`、`user/health_heartbeat.cpp`、`user/collector_imonitor.*`。

- [ ] 补规则 → 增强字段 → 检测器 → 依赖来源的映射。
- [ ] 区分 disabled、requested-but-not-started、source-failed、running-unobserved、field-incomplete、observed-ready、budget-limited；健康心跳接入各来源的运行状态。
- [ ] iMonitor 启动后的失活可观测，不自动切换来源。

**验收:** 操作员能区分“配置已开”与“覆盖已证实”；不重复创建平行的 coverage 页面。

### C3 / P2：全图测试与性能证据（原 T13）

**Owner:** build-verifier；**成本:** 2–3 人日及长测；**依赖:** A1–A10、B1–B7、C1、C2。

- [ ] 建立按改动模块与错误分支的测试矩阵；本轮每个反例都由门禁实际执行。
- [ ] 复用 `scripts/measure_edr_load.ps1` 测 quick、1800s/100eps 基线、过载、断连；增加完整启用图、慢盘、spool 满、重启重放与关机 drain。
- [ ] 覆盖率采集优先复用发布线的 `scripts/collect_cpp_coverage.ps1`，不新写工具。
- [ ] 最后一次本地门禁必须晚于所有改动；此后冻结源码与制品进入 E1。

**验收:** 证据可重放；全部新反例入 CI；跳过项逐一列出。

## 阶段 D：分支与治理

### D1：发布线增量回灌

**Owner:** 主代理 + build-verifier；**成本:** 1–1.5 人日；**依赖:** 无，阶段 0 之后即可开始。

逐项评估 `release/1.4.2026.1126` 相对 `main` 的提交，把采纳的改动移植到 `codex`。发布线与 `codex` 没有共同祖先，提交 4d3b78b、14166a4、d98e51e、6836cc3、3d7aa04 是 `codex` 缺少的增量；其中只存在于发布线的文件共 14 个。

已采纳（2026-12-20，本地门禁通过）：

- [x] `scripts/check_rule_lint_baseline.py`、`scripts/test_rule_lint_baseline.py`、`scripts/rule_lint_warning_baseline.json`：基线按本主干重建为 27 键——去掉已改写的 `EDR-462/band_leak`，新增 `EDR-534/535/539/540/541` 的 `bad_mitre`，并更正 `EDR-294`、`EDR-314B` 引用的测试行号。5 项单元测试通过，门禁报 “27 warnings, 27 known warning keys”；用发布线的旧基线作反例时报出这 5 项。
- [x] `scripts/collect_cpp_coverage.ps1`、`scripts/collect_portable_cpp_coverage.sh` 与 `docs/RULE_LINT_AND_CPP_COVERAGE.md`：只做语法校验（PowerShell 解析 0 错误、`bash -n` 通过）。本机没有 OpenCppCoverage，未实跑。
- [ ] 把基线门禁接入 `scripts/ci_windows.ps1`：待 12-20 计划完成其验证类任务后串行接线。

评估后顺延：

- `tests/windows_test_paths.h`（14166a4 中名为 `quarantine_test_paths.h`）与 d98e51e：消费者是 `tests/native_tests.cpp` 与 `tests/quarantine_restore_tests.cpp`，都在并行会话的修改范围内。头文件单独入库没有消费者，随消费者一并回灌。
- `user/worker_thread_startup.h`：`codex` 的 7 个采集器仍是裸 `m_workers.emplace_back(...)`，线程创建中途失败时，已创建的可结合线程会随 vector 析构触发 `std::terminate`。回灌需同时改 7 个采集器与 `tests/event_delivery_tests.cpp`，是共享文件回灌里优先级最高的一项。
- `user/webhook_notifier.cpp`：`codex` 仍把目标 URL 与原始异常文本写入日志（`delivery failed (url=%s): %s`），发布线已去除。回灌时需连同新增测试注册 CMake。
- [ ] `console/server.js` 的 ingest 账本回滚修复（6836cc3）与 MCP 分页修正——待 12-20 计划停止改动该文件后，与 A9 一并决策。
- [ ] `.github/workflows/edr-ci.yml` 与 `windows-release.yml`：前者对任意分支的 push 触发，构建参数与 CTest 跳过白名单（只允许 `edr_quarantine_restore_native_tests`）按发布线写死，且不调用 `scripts/ci_windows.ps1`。原样采纳会得到第二份 CI 定义，并在首次运行时因跳过集合不一致而失败。随 D2 调整后入库，在此之前 `.gitignore` 的 `/.github/` 不改。
- [ ] `packaging/windows/build_release_package.ps1`、`release_verification.md` 与 `docs/RELEASE_1.4.2026.1126.md`：打包脚本固定复用 v1.3.2026.1020 的已签名 `edrdrv.sys`，依赖 `.omo/installer-20261018/build-result.json`、Inno Setup 6.7.3 与固定版本 Node，并会实际执行安装、修复与卸载。它没有绕过 Production 阻断；与 `codex` 的 `build_installer.ps1` 参数是否兼容尚未核对，随 D2/D3 处理。

**验收:** 每个提交有采纳或拒绝的结论与理由；采纳的改动通过本地门禁。

### D2：主干与发布流程

**Owner:** 主代理；**成本:** 0.5–1 人日；**依赖:** D1。

- [ ] 确认 `codex` 包含 `main` 与发布线的全部有效内容。
- [ ] 向用户再次确认后，从 `codex` 重新发布 `main`。
- [ ] 在 README 写明主干与发布分支的关系。

### D3：部署包过期

**Owner:** build-verifier；**成本:** 0.25 人日。

- [ ] `deploy/vm_package` 的规则与配置改为由候选构建生成，或停止跟踪并说明来源。

### D4：仓库卫生

**Owner:** 主代理；**成本:** 0.5–1 人日。

- [ ] 删除无引用的根目录杂物与运行时产物；`tests/behavior_baseline_detector_tests.cpp` 改为写临时目录。
- [ ] `_g3_run.js`、`_rf_run.js`：移入 `scripts/` 并更新 `CLAUDE.md` 引用。
- [ ] 根级历史计划文档移入 `docs/`，同步 7 个驱动源文件注释与 CODE_WIKI 中的引用。
- [ ] `tests/debug_alloc.cpp`：确认无引用后删除。
- [ ] 清理失效 worktree 与已完全并入的本地分支。
- [ ] README 顶部“当前实施计划”与 R22 段落的历史表述。

## 阶段 E：现场认证

### E1 / 发布门槛：同制品现场认证（原 T14）

**Owner:** 主代理统筹，driver/response/build 专项执行；**成本:** 3–7 人日，环境与签名等待另计；**依赖:** C3。

**依据:** `docs/EDR_BASELINE_ACCEPTANCE_2026-11-14.md`，不新建平行验收框架。

- [ ] 固定候选源码、程序、驱动与配置哈希，在可恢复的专用 VM 上核对管理员权限、checkpoint、管理恢复通道与签名条件。
- [ ] 跑 `-RequireNativeResponse`，两个必需的原生测试不跳过。
- [ ] IPv4/IPv6 隔离与管理通道、崩溃与重启后的隔离保持、isolate → snapshot → terminate 顺序各有原始证据。
- [ ] Sysmon EventRecordID 贯穿来源到规则的闭环；iMonitor OFF/ON 矩阵。
- [ ] NONE/MINIFILTER/WFP/ALL 四变体构建、Verifier 与签名验证。
- [ ] 安装、升级、修复、卸载及每个中断恢复点。

**验收:** 所有必需场景通过且无未解释的跳过；证据完整前不解除 Production 打包阻断。

## 后置项（不阻塞发布）

- 界面入口：恢复隔离、相似告警、轮转事件历史优先；其次是狩猎导出、ATT&CK Navigator 层、新建 playbook。
- ATT&CK 覆盖增强：USB 外传（T1052.001）、打包归档与数据暂存（T1560、T1074）、云存储外传（T1567.002）、外部代理与域前置（T1090.002/.004）等，先由 rule-coverage-analyst 核对哪些已被未打标签的规则覆盖。
- 严重度校准：high 占 60%。
- CSP：移除全部内联事件处理器后启用。
- O02（接线单一事实来源）与 O03（规则匹配性能）：C3 测量后评估。
- Tray 交付与 PID-only kill 实例协议：按裁决 3、4 不做。

## 复用依据

- 文件对象、哈希与动作：复用 `user/quarantine_actions.cpp` 的保留句柄与 BCrypt 模式。
- 时间窗与资源预算：复用 DNS beacon 与 PortScan 的仓内约束，不引入通用流处理平台。
- 流式 I/O：复用 `verifyFileStream` 与 Node 文件系统 API。
- 驱动纯逻辑测试：沿用 `driver/policy_validate.h` 与 `driver/wfp_classify_policy.h` 的做法，把判定逻辑抽成可在用户态编译的头文件。
- 覆盖率采集：复用发布线的 `scripts/collect_cpp_coverage.ps1`。
- 负载测量：复用 `scripts/measure_edr_load.ps1` 与现有 load 目标。

## 成本、追踪和最终成果

核心路径估计约 34–62 人日：阶段 0 0.5–1，阶段 A 10.5–19，阶段 B 11–20，阶段 C 7–12，阶段 D 2–3，阶段 E 3–7。这是工程量估计，不是日历承诺；三条线可并行，但同时最多运行两个子代理。

进度账本对每项保存输入快照、状态、变更文件、失败与通过证据、复核结论以及跳过与阻塞原因。状态取值：未开始 / 反例已复现 / 实现中 / 本地通过 / 现场待验 / 完成。

最终成果：两个安全漏洞与六个核心缺陷的回归与修复；策略、配置、检测与审计的可信状态；统一后的分支与发布线；匹配新源码的完整本地门禁；独立的现场认证证据。

## 执行约束

- 本环境同时只能运行 2 个子代理，一次派出 3 个时第三个立即失败。治理、文档与日志类排查由主代理内联完成更划算。
- 38 个角色配置钉死的模型在当前环境不存在，按角色派发时把职责写进提示词。
- 代码行比对不要用 bash 逐行循环，一次读进内存处理。
- **本机构建环境（2026-12-20 发现）**：`C:\Program Files (x86)\Windows Kits\10` 在 2026-12-13 被改动。SDK 10.0.22621.0 只剩 `ucrt`，`um`、`shared` 头与 `kernel32.lib` 等库缺失；10.0.26100.0 缺 `ucrt.lib`；三个版本下都没有 WDK 的内核头与 `ntoskrnl.lib`。同时新增了 VS 2026 Build Tools 18.13（工具集 14.52，`D:\daili\.toolchains\vs-buildtools-2026`），`vswhere -latest` 现在选中它。
  - 用户态：VS 2022 BuildTools（MSVC 14.44）加 SDK 10.0.28000.0 可以配置，需要显式传 `-DCMAKE_SYSTEM_VERSION=10.0.28000.0`；`scripts/ci_windows.ps1` 的默认 `-WindowsSdk 10.0.22621.0` 在本机不再可用。
  - 驱动：WDK 缺失，本机当前无法编译 `edrdrv.sys`。A1、A2、A8、A10 的内核编译验证须在恢复 WDK 之后进行；在此之前这些改动只能做纯逻辑的用户态测试，并在台账中标注“未编译验证”。
  - 恢复 WDK 与确定新的 SDK 钉定版本需要用户决定。
  - 托盘：本机没有 .NET SDK（只有 10.0.12 运行时），`dotnet build` 与 `dotnet run` 不可用。可用 VS 2022 BuildTools 的 Roslyn `csc.exe` 对照 `C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.12` 与 `Microsoft.WindowsDesktop.App\10.0.12` 中的托管程序集编译，再用 `dotnet <测试程序集>.dll` 运行；引用列表须排除这两个目录里的原生 DLL。
  - `um\fwpmu.h` 没有包含保护，同一编译单元引入两次会重定义全部 WFP 类型与 GUID；依赖它的头文件不能自行引入它。

## 执行状态台账

| 任务 | 状态 | 证据与落点 |
| --- | --- | --- |
| 落盘 | 完成（2026-12-20） | `docs/EDR_PROJECT_REVIEW_2026-12-19.md`、本文件、README“相关文档”入口 |
| N00 基线 | 完成 | 基线数字见审查报告；第一手 CTest 与控制台结果由 12-20 计划在 `build-review-20261219-43675f1/` 取得，本计划不重复构建 |
| A1、A2、A4–A9、B1–B4、B6、C1–C3、E1 | 由 12-20 计划实施 | 见“与并行计划的交接” |
| A3 主机隔离出站豁免 | 完成（2026-12-20），实机验收待 VM | `user/host_isolation_rules.h`、`user/host_isolation.cpp`、`tests/host_isolation_tests.cpp`；`host_isolation.cpp` 在 `edr`、`edr_host_isolation_tests`、`edr_native_tests`、`edr_response_triage_tests` 四个目标下 `/W4` 零警告，9 组单测通过 |
| A10 kill 接口加固 | 阻塞 | 本机缺 WDK，`driver/` 无法编译；待恢复 WDK |
| B5 规则覆盖与描述对齐 | 完成（2026-12-20） | 三条规则只改注释，阈值与 ID 不变；快速删除任务 verdict 记 MALICIOUS；lint 539/0/27，`edr_native_tests` 通过 |
| B7 控制台加固余项 | 顺延 | 待 12-20 计划停止改动 `console/server.js` 与 `console/public/index.html` |
| Tray 状态修正 | 完成（2026-12-20），未启动窗口 | `console/tray/AgentServiceProbe.cs`、`ProtectionStatus.cs`、`Form1.cs` 与 8 项新测试；Roslyn 编译零警告、17 项托盘测试通过，并用名为 `edr.exe` 的假进程复现了旧判据为真、新判定为 Danger。本机无 .NET SDK，未执行 `dotnet build` |
| D1 发布线回灌 | 部分完成（2026-12-20） | lint 基线三件与覆盖率脚本已入库并通过本地门禁；其余 7 项的结论见 D1 一节 |
| D2 主干与发布流程 | 未开始 | 重新发布远端 `main` 前需用户再次确认 |
| D3 部署包 | 阻塞 | 由构建产物重新生成需要驱动，本机缺 WDK；“停止跟踪”属删除跟踪文件，未做 |
| D4 仓库卫生 | 未开始 | 本轮未删除或移动任何跟踪文件；3 个失效 worktree 均为 prunable，其余项涉及共享引用，待并行会话结束后处理 |
