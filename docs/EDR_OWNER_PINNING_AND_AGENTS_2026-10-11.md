# 属主钉定修复与子代理扩充记录（2026-10-11）

本轮在共享工作区并行推进，包含三部分：新增「行为学习基线」检测能力（与并行会话共同落地）、
修复提升态下 5 个 CTest 全红的对象属主缺陷、项目子代理由 34 个扩充到 38 个。

## 1. 行为学习基线（behavior_baseline，默认关闭）

`user/behavior_baseline_detector.{h,cpp}` 按映像文件名学习三类观测并只在训练窗口结束后
标记偏离：PROCESS_START 以 `parent_image` 为键学习子映像，FILE_CREATE 以 `image` 为键学习
写入目录（`target_path` 回退 `file_path`），NET_CONNECT 学习 `dst_ip[:dst_port]` 端点。
偏离分值：新子进程 40、新写入目录 30、新端点 30，封顶 100；默认 `min_score=55` 下单类
（最高 40）永不独立成警，需两类以上同时偏离。事件自带新标记、分数过线且过去重窗才写字段
（`behavior_baseline_score/_signals/_image/_state/_new_child/_new_dir/_new_endpoint`）。

- 训练期内只学习；基线冻结后不再学习，环境变化交由 `max_age_days` 漂移重训或删除基线文件。
- 污染防护：PROCESS_START 携带 `chain_score >= pollution_score`（默认 75，依赖
  `behavior_enrich`）时冻结该键后续学习。
- 持久化：可选 JSON（默认 `%ProgramData%\EDR\behavior_baseline.json`，空路径仅内存）；保存走
  独占唯一临时文件 + `FlushFileBuffers` + `MoveFileEx(REPLACE_EXISTING|WRITE_THROUGH)`；
  加载对不可读/非 JSON/版本不符/结构非法/超限一律整体拒绝，过期（超过 `max_age_days`）
  从空状态重训。
- 规则：EDR-515（55–74，medium/log，调查用）与 EDR-516（75+，high/alert），
  MITRE 标注 T1059/T1005/T1071 仅作调查方向；均不请求终止、隔离或删除。
- 接线沿用 `Inspects → Enrich → RuleEngine` 单消费管道，`bus.Stop()` join 消费者后于
  关停路径保存基线；默认 `enable=false`，真实响应开关不变。

## 2. 提升态对象属主缺陷修复（本轮全量 CTest 由 5 红转 0 红）

**根因**：Windows 对提升（elevated）令牌新建对象的默认属主是 `BUILTIN\Administrators`
而非当前用户。产品多处「创建后再校验对象属主 == 令牌用户」，导致 `edr_event_log_bookmark_tests`
（line 278 `store.Open()`）、`edr_reporter_spool_tests`（line 163 `reporter.Start()`）、
`edr_quarantine_restore_tests`（`owner_matches=0` / `metadata_invalid win32=5`）及其
telemetry-delivery 原生分组在本机全部失败。已用 HEAD 纯净 worktree 复现确认与本次功能改动无关。

**修复**：新增共享助手 `user/owner_only_sd.h`（`CreateOwnerOnlyDescriptor()` /
`CreateOwnerPinnedDescriptor(daclSddl)`），把令牌用户 SID 渲染进 SDDL 属主字段生成
`O:<user-sid>D:P(A;;FA;;;OW)`；接入点：`event_log_bookmark.cpp`（目录与 checkpoint）、
`reporter_spool.cpp`（spool 目录、锁文件、spool 记录、setAcl 四处）、`incident_store.cpp`、
`triage_pack.cpp`（临时文件与输出目录）。测试侧预建同类对象同步钉属主：
`event_log_bookmark_tests.cpp`（TempPath / SetWeakDirectoryDacl / rename 三处）、
`telemetry_delivery_integration_tests.cpp`（Fixture）、`reporter_spool_tests.cpp`
（CreateOwnerPinnedDirectory）、`quarantine_restore_tests.cpp`（ApplyCurrentUserTestAcl 增加
`OWNER_SECURITY_INFORMATION` 与 `WRITE_OWNER`，WriteFileAtomic 写完即应用测试 ACL 并补齐句柄权限）。

保持的安全属性：SetWeakDirectoryDacl 仍注入弱 DACL（隔离验证「拒绝弱 DACL」）；spool 的
unowned `keep.txt` 保持外来属主（隔离验证「忽略外来文件」）；DACL 语义一律不变，仅前置属主。

## 3. 子代理扩充（34 → 38，双端镜像）

新增 4 个角色（`.cursor/agents/*.md` 与 `.codex/agents/*.toml` 各 38 个，职责正文逐字一致）：

| 角色 | effort | 职责 |
| --- | --- | --- |
| `edr-behavior-baseline-specialist` | high | 行为基线的训练/冻结/偏离窗口/污染语义 |
| `edr-baseline-persistence-integrity-reviewer` | xhigh | 只读复核基线文件原子替换、漂移与 fail-closed 加载 |
| `edr-rule-lint-gate-specialist` | high | 把 `rule_lint` 接入启动与 CI 门禁（缺口 D06） |
| `edr-console-query-streaming-specialist` | high | incident/审计查询有界流式读取（缺口 A06/A07） |

AGENTS.md 编制段落、路由表与协作流转已同步；`agent_config_check.py` 建议将 4 个新角色
的 effort 钉进 ROLE_EFFORT（当前脚本对未钉角色只在 high/xhigh 白名单内放行）。本会话派发的
复核子代理按主会话模型 `opencode/step-5-preview-free` 运行（项目 Codex 静态角色仍为
gpt-6-luna， parity 校验不变）。

## 4. 验证

| 检查 | 结果 |
| --- | --- |
| 全量构建（MSVC 14.44、Ninja、Release、`EDR_IMONITOR=OFF`，独立目录 `build-bb-20261011`） | exit=0 |
| 全量 CTest | **47/47 通过**，0 失败，18.77s |
| 行为基线两套件（`edr_behavior_baseline_tests` + `edr_behavior_baseline_edge_tests`） | 通过（训练/冻结/聚合/窗口/去重/阈值/容量/污染/持久化/乱序/并发保存） |
| 修复前 5 个红色测试 | 全部转绿 |
| `node scripts/readme_sync_check.js` | PASS（509 规则、165 检测器、204 测试套件、38/38 角色） |
| `py -3.12 scripts/agent_config_check.py` | 38/38，缺失镜像 0、漂移 0、effort 问题 0 |

## 5. 边界与未验证项

- 修复在本机提升交互式令牌下验证；未在非提升用户、SYSTEM 服务或 LocalSystem 恢复项
  （`edr_quarantine_restore_native_tests` 需相应权限）下复跑。
- 未加载内核驱动、未启用任何真实响应；行为基线默认关闭，生产开启前需按环境训练。
- 行为基线的同名不同路径程序共享基线的语义边界已在文档注明，未做路径级区分。
- 本轮未提交或推送任何改动；工作区仍有并行会话的其他未提交工作，合并前需统一全量门禁。
