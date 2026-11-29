# EDR 收口审查与执行报告 — 2026-10-31

对象：`C:\Users\111\edr`；分支 `codex`；基线 HEAD `8888899`（10-28）。
本报告取代 10-30 审查的"当前状态"地位（旧件保留原件），与 10-30 统一计划（R1–R20）及
Addendum（R21–R26）构成当前入口。本批为收口执行批：R2 分叉合流、断点修补、全量门禁与
文档同步；未 push、未发布。

## 一、结论

统一计划的实施已由多个并发会话大量完成。本批将其收敛为全量门禁通过的一致状态，处置了
R2 分叉、孤儿测试与文档断点。唯一未完成的计划动作是**分批提交**：被 Mimosa 预提交安全
扫描拦截（第五节），需用户处置后按第七节批次表机械执行。

## 二、R2 分叉合流（E29-02）

- 评审并行 worktree `audit-r1-r2`（同 HEAD、0 提交、36 文件）的 R1+R2 实现，只移植 R2 信任层；
  其 E29-16"唯一规则重建接受"语义与主体树"双端拒绝"冲突，保留后者（native+Node+测试齐备，
  与计划 R1 Interfaces 一致）。
- 合流产物：
  - `console/audit_chain.js`：verifyFileStream 成功结果新增 `snapshot:{id,bytes}` 身份；
    `onRecord` 第三参携带 `{start,fileBytes}` 字节区间。
  - 新增 `console/verified_ledger.js`：同一次全历史验证扫描中环形保留有界尾窗，返回
    chain_trust / completeness / snapshot / records。
  - `console/server.js`：`/api/alerts`、`/api/alerts/:caseId/timeline`、`/api/export/alerts`、
    `/api/response/audit` 改走同一验证读路径；broken/unreadable/超预算统一 503
    `ledger_unavailable` 且不携带普通记录；timeline 锚定同一快照并标注
    `unverified_sources:['events']`；CSV 出口附 `X-EDR-Chain-Trust` 等响应头。
  - `public/index.html`：内联信任状态（labels / 清空旧证据 / WS 实时记录置 unknown），
    逻辑源为 `public/ledger_trust.js` 模块（测试 require；页面运行时用内联，见三.3）。
- 测试：移植 fork 契约 `ledger_readback.test.js`（9 条）；并发会话经三轮迭代独立收敛到
  同一架构（`alerts_trust_boundary.test.js`），双方对齐。
- **playbook 门控语义（最终裁决，8 个测试约束同时满足）**：
  双点位门控——(a) 真实旗标启用的步骤在步骤入口（目标身份校验之前）拦截；
  (b) 任何实际派发点（含 terminate/suspend/resume 的 dry-run 派发）无条件要求 verified；
  (c) 无旗标+身份缺失止步于既有 target_invalid，不误伤 dry-run 工作流测试。
  503 码 `untrusted_alert_evidence`。
- 附注：E29-16 另一种可辩护语义（fork 的"唯一规则重建接受"）已评估，未采用；记录在案。

## 三、本批新增发现与处置

1. **E30-05 重新分类**：`tests/firewall_tamper_detector_tests.cpp` 与
   `tests/scheduled_task_detector_tests.cpp` 引用的 `FirewallTamperDetector` /
   `ScheduledTaskDetector` 类本身不存在（无头文件、无实现、无 kFirewallTamperScore /
   kScheduledTaskScore 事件字段）。不是"测试未接线"，而是**检测器未实现（测试先行产物）**。
   已放弃本批接线（会破坏构建）；归入第四节未实现功能清单。
   > **2026-10-31 销账**：两个检测器已由后续会话完整实现并接线——`user/firewall_tamper_detector.*`、
   > `user/scheduled_task_detector.*`，main.cpp:2654/2660 挂接 dispatch，CMakeLists 110-111/462-463
   > 编译并注册测试，config 键 `firewall_tamper.*` / `scheduled_task.*`（config.cpp:1129/1149），
   > 规则 EDR-545/546（rules.json:11268/11280），测试已入 native_tests runner。经全量门禁验证，
   > 本项从未实现清单移除。
2. **E30-15（新，已修）**：`scripts/ci_windows.ps1` 三处本机适配——vswhere 实例发现为空
   时回退标准 BuildTools 路径；PS5.1 吞内嵌引号致 `node -p` 探测失败，改 `node --version`
   解析；sigma 门禁净化继承的 PYTHONPATH 并对 py stderr 降级。六次 CI 迭代后全绿。
3. `console/public/ledger_trust.js` 为模块化中间产物：index.html 运行时用内联实现，
   模块仅被 `ledger_trust.test.js` 与 `alerts_trust_boundary.test.js` require。保留，
   后续会话可决定移除或恢复模块化。
4. 并发会话在本批期间落地 R11（`user/audit_segment_manifest.h` + contract tests + CTest）
   与 R19（`user/image_path_policy.h` + detector/collector 改动），并通过同一门禁；
   本批让位不重复实施（避免同文件碰撞）。
5. E30-06：`readme_sync_check.js` 解析器计数正则与 SF-*/历史兼容 ID 误报已修，门禁 PASS。
6. E30-07：CLAUDE.md 构建段（D:\BT2 矛盾、`_wb_*` 僵尸引用）与 AGENTS.md build-verifier 行
   更新至 `scripts/ci_windows.ps1`。
7. R16 实施决定入册：统一计划 R16 节追加实施决定——四条出口全部单元格文本化（比计划
   "数值保留 number"更保守），保留为已验收实现；目标表格应用打开行为现场待验。
8. alerter.cpp 与 incident_store.cpp 的 2^53-1 chain_seq 耗尽守卫已由并发会话对称实现，
   核对无需改动。

## 四、剩余工作项（更新后）

1. **未实现功能**：（2026-10-31 更新）原列 `FirewallTamperDetector` / `ScheduledTaskDetector`
   已实现并接线（见第三节 E30-05 销账注记），当前无未实现检测器。R7/R13 现场验证需 VM/提权；
   R14 负载基线、R20 源码快照交付（需推送授权）、R22–R26、P3 配置键治理继续开放。
2. **并发在途（门禁已含其当前状态）**：R11 审计分段（E29-09 保持 open——分段保留/恢复
   生命周期未完）；R19 路径策略 detector 接线已完成（与第十节晚间增量一致，正反例矩阵在
   detector 测试内，见 159-161 行）。
3. **提交阻断处置**（第五节）与随后的 7 批次提交（第七节）。
4. worktree 退役（第六节，挂起待用户）。

## 五、提交阻断说明（需用户处置）

Mimosa 预提交扫描（L3）在 commit 前发现 393 个"硬编码凭据"高危，集中于
`console/server.test.js` 等 console 测试的夹具 key（`EDR_READ_API_KEY:'reader'`、
`x-api-key:'admin-key'` 等）。人工核对：全部为测试夹具合成 key，真实服务密钥均从环境
变量注入，仓库内不存在真实凭据；扫描器无法区分测试夹具与真实凭据。本批不绕过安全门禁，
提交挂起。可选路径：

1. 扫描器策略：为测试文件中的合成 key 模式建立 allowlist（保持非测试文件完整覆盖）；
2. 或将测试夹具 key 改为环境变量注入（约 393 处改动，降低测试确定性，不推荐）；
3. 或由用户在受信任环境自行执行第七节批次 commit（不 push）。

## 六、worktree 退役 — 挂起

R2 合流已完成且主体树门禁全绿。fork 侧仍有其独立验收证据目录
（`.omo/evidence/edr-r1-r2-20261030/`）。`git worktree remove` 对脏 worktree 需 --force，
可能丢失 fork 本地证据；保留现状待用户决定。如确认无需 fork 证据，执行：

```
git worktree remove --force "C:\Users\111\.codex\worktrees\audit-r1-r2\edr"
```

## 七、提交批次表（门禁通过树 → 7 个 commit，仅 commit 不 push）

以下划分基于门禁通过时的树快照；执行时若并发会话恢复活跃，先快照再提交。

- **批次 1** `fix(audit): incident/告警精确整数协议与旧 response 双端拒绝收口（R1/E29-16/AC28-01）`
  文件：`user/alerter.cpp`、`user/incident_store.cpp`、`user/correlation_engine.cpp`、
  `user/response_server.cpp/.h`、`tests/incident_chain_probe.cpp`、`tests/alert_chain_probe.cpp`、
  `tests/fixtures/`、`.gitattributes`、`.gitignore`、`console/audit_chain.js`(+test)、
  `console/incidents.js`(+stream/ui tests)、`console/audit_chain_native.integration.test.js`、
  `console/incident_chain_native.integration.test.js`、`tests/response_stream_replay_tests.cpp`
- **批次 2** `fix(driver): 注销失败逆序清理契约与首错保留（R6/E29-03）`
  文件：`driver/*`（9 个改动文件）、`driver/lifecycle_cleanup.h`、
  `tests/driver_lifecycle_contract_tests.cpp`(+`_test_main.cpp`)
- **批次 3** `feat(console): 同快照链信任读侧、有界进程索引与狩猎预算收口（R2/R3/R4/R5/R12/R16/R17）`
  文件：`console/server.js`(+test)、`console/verified_ledger.js`、`console/ledger_readback.test.js`、
  `console/ledger_trust.test.js`、`console/public/ledger_trust.js`、
  `console/alerts_trust_boundary.test.js`、`console/process_inventory.js`(+2 tests)、
  `console/csv_export.js`(+test)、`console/retro_hunt.js`(+budget/segments/route/history tests)、
  `console/events_rotation.js`、`console/process_hunt.integration.test.js`、
  `console/public/index.html`、`console/public/incidents.js`、`console/public/retro_hunt.js`、
  `console/system_status_ui.test.js`、`console/coverage_export_ui.test.js`、`console/playbooks.test.js`
- **批次 4** `feat(mcp): 官方 SDK 迁移、同 id isError 响应与协议协商（R18/E30-01/02）`
  文件：`console/mcp/`（package.json、package-lock.json、src/server.mjs、test/server.test.mjs、README.md）
- **批次 5** `build(ci): GitLab CI 门禁、SDK submodule 与同源构建清单（R8/R9/R10/E30-06/15）`
  文件：`.gitlab-ci.yml`、`.gitmodules`、`scripts/ci_windows.ps1`、`scripts/build_provenance.js`、
  `tests/build_provenance.test.js`、`packaging/windows/build_installer.ps1`、
  `scripts/readme_sync_check.js`
- **批次 6** `feat(edr): preaction 证据快照、审计分段清单与检测器路径策略基线（并发批次）`
  文件：`user/preaction_snapshot.cpp/.h`、`tests/preaction_snapshot_tests.cpp/.h`、
  `tests/preaction_snapshot_test_main.cpp`、`user/audit_segment_manifest.h`、
  `tests/audit_segment_manifest_contract_tests.cpp`、`user/image_path_policy.h`、
  `user/process_hollowing_detector.cpp`、`user/collector_proc_etw.cpp`、
  `tests/process_hollowing_detector_tests.cpp`、`user/main.cpp`、
  `user/system_snapshot.cpp/.h`、`CMakeLists.txt`（共享接线并入本批）
- **批次 7** `docs: 收口审查报告与任务台账更新（R15/E29-15）`
  文件：`README.md`、`CODE_WIKI.md`、本报告、统一计划的 checkbox/状态更新
- **不提交**：`.zcode/plans/`、`iMonitorSDK` 嵌套 dirty、`build-ci-converge/`、`.omo/`
  （工具状态/构建产物，AGENTS.md 例外）。

## 八、门禁复现

```
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ci_windows.ps1 -BuildDir build-ci-converge -IMonitor OFF
```

结果（本批最终一次）：provenance 通过；构建 1160 目标退出 0；CTest **104/104**；console
**407 通过/0 失败/1 权限跳过**；Sigma 通过（skipped=1）；readme/agent/diff-check/provenance
单测全部退出 0；验收产物 `build-ci-converge/acceptance-6d2cb536…/`（build-manifest.json、
JUnit XML）。`alert_chain/incident_chain` 跨语言测试由 CTest 注入 probe 路径实际执行。

## 九、边界与自审

- 全量门禁通过不等于现场验收完成：R7/R13 现场矩阵仍待 VM；R16 目标表格应用行为现场待验；
  本批未加载驱动、未执行真实响应、未 push。
- 提交批次表为机械执行清单；报告与 README/统一计划的状态更新在批次 7 落盘。
- 本报告与 README/统一计划的状态更新构成 R15（E29-15）本批的执行。

## 十、2026-10-31 晚间增量（第三轮审查执行批）

两路并行只读调查（并发进展核对 + 开放项逐项复核）确认本报告第一至九节结论在当日晚仍成立；
以下为净变化与执行批动作。**提交阻断未解除**（allowlist 未配置，批次 1 试探提交仍被拦
377 个夹具 key 假阳性，已按计划第 4 步停止提交、恢复暂存区）。

**并发会话推进（勿重复开发）：** R19 detector 接线完成——`user/process_hollowing_detector.cpp`
弃用硬编码 System32 前缀表改用 `user/image_path_policy.h`（`ClassifyImagePath`，kUnknown
fail-open），collector 删除伪路径 fallback，正反例矩阵在 detector 测试内；R11 实现层完成——
Node 侧镜像 `console/audit_segments.js`（三态 fail-closed 协议，与 C++ 契约测试共享 fixture）
落地并通过门禁，**但生产写侧与读侧接线均未开始，E29-09 保持 open**（接线应与写侧同批，
避免永不触发的死读路径，本批未接线）；R14 quick 场景实测留证；E30-06/07 闭合（残留：
`readme_sync_check.js` checkCount 对正文零匹配仍静默，有事实快照块兜底）；R23 大部分完成
（vc_redist/session-ses/compile_commands 已移出跟踪，`port_scan_detector.i` 仍跟踪）。

**R22 执行批（本批 + 并发批次）：** E30-08 由本批完成——`driver/reg_notify.c` 热路径
零分配化（`CmCallbackGetKeyObjectIDEx` 取 CM 管理键名，兴趣过滤先于任何分配，非兴趣键
零分配退出；`edrdrv.sys` 链接验证通过，现场 Verifier 仍归 R13）。E30-09（SET_POLICY 访问位
`FILE_WRITE_ACCESS`）、E30-10-3（auto_responder 溢出丢弃补 `queue_dropped` 审计 follow-up）、
E30-10-4（response listener 失败经 `MarkListenerFailure` 记账）由并发批次同日修复（本侧
file:line 复核确认）。`driver/policy.c` pin/mask 失败计数与 `driver/event_queue.c` 损坏槽位
计数在本节落笔时仍在途（并发批次所有），R22 保持 partial。

**R14 执行批：** 发现并修复新负载探针的 null 期望解析缺陷
（`tests/edr_pipeline_load_test_main.cpp`：`expect_reporter_drops`/`expect_delivery_failure`
接受 fixture 的 `null`（-1 = 不断言），注入与断言点同步三态化）。**四场景全部实测留证
`.omo/evidence/r14-load-20261031/`**：disconnect exit 0；overload exit 0（300s/10000evt/s
实跑 10000.235/s，总线 8192 满载淘汰 2,183,112，push p50 0.007ms/p95 0.014ms）；baseline
exit 0（1800s/100.000 evt/s，bus/reporter 双零丢弃，push p95 0.167ms，push→persist p95
6.7ms，RSS 峰值 17.7MB）。首轮 baseline/overload 曾被并发构建负载中途终止（exit 127），
探针修复后补跑完成；数值受主机并发负载影响，不作生产外推，不据此宣称现场采集覆盖
（R7/R13 仍负责现场）。

**仍然开放（2026-10-31 复核更新）：** R24 四模块测试、R26 控制台小项、P3 配置键治理、
R7/R13 现场（需 VM）、R20（需推送授权）、worktree 退役（挂起）。E30-05 已由并发会话
实现并销账（见第三节销账注记），不再列入开放项。
