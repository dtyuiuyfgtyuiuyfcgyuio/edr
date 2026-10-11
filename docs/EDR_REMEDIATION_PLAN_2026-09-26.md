# EDR 缺口修复实施计划

**目标**：形成有证据的功能缺口清单，持续落地检测、响应、审计和遥测完整性修复，并集成项目级专责子代理。
**架构**：沿用 C++17 Event/Alert 与同步响应执行器、Node.js JSONL 链、项目级 Markdown 代理定义。保持默认 dry-run 和已有显式授权。
**说明**：本计划记录用户已授权的跨模块工作，不要求新增自动处置范围；未修项继续保留在 EDR_GAP_REVIEW_2026-09-26.md。

## 任务

- [x] 审查检测、响应、日志和遥测生命周期；每项记录优先级、路径证据与验证限制。
- [x] D01：在生产规则测试中先复现 mixed-case Run 漏报、Runaway 误报，再收紧 EDR-004 的 regex；运行 --detection-rules。
- [x] R01：先复现策略/审计拒绝前快照执行，再把 callback 移到单进程/树执行器的耐久 attempt 后；失败停止，成功路径保留。
- [x] R02：先复现无 SHA256 自动删除下发，再在 AutoResponder 以 hash_unavailable 停止；验证有哈希路径继续执行。
- [x] A01：先复现 parseable JSONL 无换行被判完整，再统一文件校验的 incomplete-tail 判定；运行完整 console npm test。
- [x] G01/G02：只解除代理 Markdown 忽略，恢复仅 comments 损坏且逻辑不变的 79 条原文；验证 git 可见性与 JSON 解析。
- [x] 新增三份 `.cursor/agents/` 定义及 AGENTS.md 路由表，明确输入输出、文件所有权、失败交接。
- [x] 最终复核共享源码的原生全量测试、控制台测试、git diff --check 和 README 门禁，记录真实结果。
- [x] D04：为规则热重载加入 SHA-256 内容指纹；同 mtime/大小替换仍重载，失败内容保留旧规则并支持后续重试。
- [x] A02：告警、incident、响应账本启动时逐行验链，校验序号/前链/载荷哈希并对断尾与篡改 fail-closed；保留连续 legacy 前缀兼容。
- [x] T01/T02：公开 Reporter 队列深度与丢弃计数，并由健康心跳输出，保持只读、非阻塞和默认响应权限不变。
- [x] 新增三份规则重载、上报健康、原生审计回放子代理定义，项目代理总数增至 27。

## 文件所有权

- 检测实现：rules/rules.json 的 EDR-004、tests/native_tests.cpp 的生产规则测试。
- 响应实现：user/auto_responder.cpp、user/response_actions.cpp/.h、TestAutoResponderGating 局部测试。
- 审计实现：console/audit_chain.js、console/audit_chain.test.js。
- 主代理：AGENTS.md、README.md、CODE_WIKI.md、.gitignore、docs 与独立 Canvas 报告。

## 门禁命令

```powershell
cmake --build build-response-agent --target edr_native_tests
# 必须在 build-response-agent 目录运行，规则路径按现有测试约定解析
.\edr_native_tests.exe
npm test --prefix console
node scripts\readme_sync_check.js --fix
node scripts\readme_sync_check.js
git diff --check
```

构建环境：VS2022 BuildTools，MSVC 14.44.35207，Windows SDK 10.0.22621.0。测试仅使用合成事件、临时文件和受控子进程；不执行恶意样本或启用生产主机真实响应。

## 实测结果

- `cmake --build build-response-agent --target edr_native_tests`：退出码 0。
- 在 `build-response-agent` 工作目录运行 `edr_native_tests.exe`：退出码 0，`native tests passed`；`--detection-rules` 与 `--auto-response` 专项均退出码 0。
- `npm test --prefix console`：76/76 通过。
- `ctest --test-dir build-response-agent --output-on-failure`：6/6 通过（23.41 秒）；其余 5 个 CTest 目标在同一 MSVC/SDK 环境构建退出码 0。
- `node scripts\readme_sync_check.js --fix` 后再次检查：PASS；历史规则 ID 格式警告是非阻塞既有项。
- `git diff --check`：退出码 0；仅输出 CRLF 转换提示。
- `.cursor/agents/*.md`：27 份 frontmatter 与职责/触发/协作字段检查均通过；Git 忽略规则已放行该目录的 Markdown。

一次全量原生测试采用 PowerShell 输出重定向后长时间无输出，进程保持存活，已停止；同一构建直接运行完整可执行文件在 9.69 秒内退出 0。保留此差异作为验证环境记录，不将被中止的运行计为通过。

## 2026-09-26 续作门禁

- D02/D03/D05：EDR-003/EDR-003-KILL 改仅告警；EDR-002 约束 PROCESS_START 与 icase basename；RuleEngine 拒绝重复 ID，热重载失败保留旧规则。`TestEarlyRuleSafety` 和 `TestDuplicateRuleIdRejectedWithoutReplacingRules` 测试先红后绿。
- R04：实际 Windows/KnownFolder 根保护路径；`--response-path` 受控 D 盘、边界和无效路径测试先红后绿，真实非 C 盘安装未验。
- A03：四个 incident 只读路由使用已验证快照，损坏、断尾、不可读返回 503；missing/legacy/mixed 显式状态，保持 read 角色。控制台回归覆盖篡改、旧前缀和断尾。
- 新增三个项目代理：规则动作安全复核、系统路径策略、incident 回放完整性。`.cursor/agents/*.md` 随 Git 可见，定义触发、输入、输出与交接。
- MSVC Release 构建 `build-rules-closeout-0926` 六个 CTest 目标成功；`ctest --test-dir build-rules-closeout-0926 -C Release --output-on-failure` **6/6**，`npm test --prefix console` **79/79**。
- README 事实快照重生成后，`node scripts\readme_sync_check.js` PASS（仅历史非标准 ID 警告）；`git diff --check` 退出码 0；27 份 agent frontmatter 和职责/触发/协作字段检查通过。
- 产品 `edr.exe` Release 构建退出码 0；`--selftest` 启动被 Windows 安全软件拒绝（“文件包含病毒或潜在的垃圾软件”），未执行，不能记为通过，也未尝试改名或绕过。该环境限制同步记录于 `CLAUDE.md`。

## 2026-10-01 续作门禁

- D04：`edr_rule_engine_reload_tests.exe` 覆盖同 mtime/大小替换、解析失败保留和后续重试，Release 构建与测试通过。
- A02：`tests/audit_chain_recovery_tests.cpp` 已并入 `edr_native_tests`，覆盖三类原生账本损坏；完整 Release `edr_native_tests.exe` 输出 `native tests passed`。
- T01/T02：`edr_native_tests.exe --telemetry-metrics` 验证队列溢出计数和心跳字段；主代理把告警与事件 Reporter 注入 HealthHeartbeat。
- 当前收口：`ctest --test-dir build-rules-closeout-0926 -C Release --output-on-failure` **7/7**，`npm test --prefix console` **104/104**，`node scripts\readme_sync_check.js` PASS（仅历史非标准规则 ID 警告），`git diff --check` 退出码 0。
- 构建过程中首次 `/m:2` 链接遇到并发对象文件缺失，随后 `/m:1` 重建成功；该瞬时竞态不计为最终失败。
