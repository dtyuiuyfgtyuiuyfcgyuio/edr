# EDR 工作区约定

> **改完必须更新 README**：本工作区的所有 AI Agent 行为约束（含“任何源码/规则/配置改动后必须同步 `README.md` 并跑
> `node scripts\readme_sync_check.js` 门禁”）定义在 [`AGENTS.md`](AGENTS.md)，那是唯一权威副本。本文件只记构建/验证的技术坑位。

## 构建与验证

- Windows C++17 agent，CMake/NMake/MSVC。构建前：`call D:\BT2\VC\Auxiliary\Build\vcvarsall.bat amd64 10.0.22621.0 >nul`。
- 生产构建树是 `build\`（Release）。`shell` 对带空格的 `"NMake Makefiles"` 会拆参数；复用已配置的 `build`，或设 `CMAKE_GENERATOR=NMake Makefiles`。
- CMake 4.4 新建 NMake 构建树时，TryCompile 子进程可能无法从 PATH 解析缓存中的裸 `nmake`（即使 `vcvarsall` 后 `where nmake` 正常），表现为 `cmake -E env ... nmake: no such file or directory`。配置独立构建树时显式传 `-DCMAKE_MAKE_PROGRAM=D:/BT2/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/nmake.exe`；不要用带尾随空格的 `set CMAKE_GENERATOR=NMake Makefiles && ...`。
- 仓库根没有 `.git`。
- 验证：
  - `build\edr_native_tests.exe --credential-detectors`
  - `ctest --test-dir build --output-on-failure`
  - `build\edr.exe --selftest --config config\edr.config.json --rules rules\rules.json`
  - `npm test`（在 `console\`）
- Release 聚焦测试若在 `std::runtime_error` 展开时出现 `0xC0000005`，用 `build-debug` 看真实断言；不要先当内存破坏盲目重试。
- **头文件改动后不要信任 NMake 增量构建**：中文 locale 的 `/showIncludes`（"注意: 包含文件:"）曾使部分 TU 的 `.d` 依赖文件缺失头文件（如 `config.h`），头文件改了但依赖它的 `.obj` 不重编译 → 新旧 ABI 混链 → `Config`/`Event` 布局错配 → 运行期 `bad_alloc`/`0xC0000409`/`0xC0000005`（2026-08-08 与 08-19 两次踩中，均表现为"今天构建崩、旧二进制正常"）。改 `.h` 后执行 `cmake --build build --target clean` 再重建相关目标。判断方法：崩溃栈含 `Config::Config` 字符串构造 `bad_alloc` 后展开析构 AV，或比对 `build\CMakeFiles\<target>.dir\**\*.obj` 时间戳与 `.h` mtime。

## 凭据检测

- `password_spray` / `kerberoast_burst` 默认关闭，且依赖 `enable_security_log=true`。
- 新增的 `acl_abuse` / `cred_file_hunt` / `hive_copy` / `ticket_cache_abuse` / `input_simulation` / `office_persist` / `shortcut_persist` / `indirect_exec` 也默认关闭；`acl_abuse` 负责 `icacls` / `takeown` / `cacls` / PowerShell ACL 变更，`cred_file_hunt` 负责递归密码/密钥文件搜寻，`hive_copy` 负责 `reg save` / `reg export` / `esentutl` / hive 文件拷贝，`ticket_cache_abuse` 负责 `kerberos::ptt` / `Rubeus ptt` / `klist purge` / `.kirbi` ticket 文件，`input_simulation` 负责 synthetic input / SendInput 爆发，`office_persist` 负责 T1137 VBA/COM/WLL/XLSTART，`shortcut_persist` 负责 T1547.009 Startup `.lnk`/`.url`，`indirect_exec` 负责 T1202 forfiles/pcalua/ieexec/conhost/ftp。
- Security collector 多 worker，源时间可乱序。检测器按关联键拒绝时间回退，禁止借用未来证据。
- `dedup_seconds=0` 表示关闭冷却。
- 密码喷洒 episode 只在阈值上升沿重新武装；过期后重复失败不会延长成功跟随窗口。
- 4769 解析优先标准 XML 名：`TargetUserName` / `TargetDomainName` / `IpAddress` / `Status`；旧别名仅作回退。
- Kerberoast 只可靠过滤独立 `krbtgt` / 账户形式 `$` 值，不声称能识别全部机器 SPN。

## Console 响应审计

- `GET /api/response/audit` 管理员只读。
- 有界尾部扫描（默认 16 MiB / 20000 条）。
- `outcome_unknown` 禁止盲目重试；同一动作/目标必须人工确认后才能再提交。

## 安全日志检测器族约定（2026-08-21）

- 管道模式：`security_log_parser` 新增 EventID → 类型化事件 → 检测器按 `*_score` 打标 → 规则用 house regex `"^(?:5[5-9]|[6-9][0-9]|100)$"` 匹配 55+。判定阈值统一 ≥55 SUSPICIOUS / ≥75 MALICIOUS；**55 分以下不写 verdict 字段**——测试若在低分断言 verdict 会以裸 `.at()` 抛 out_of_range。
- **house regex 曾有真 bug（2026-08-27 修）**：旧写法 `^(?:[5-9][0-9]|100)$` 里的 `[5-9][0-9]` 会匹配 **50–54**，与所有规则注释宣称的「55+ alerted」不符——即 50–54 分本应静默却一直告警，98 条规则全部受影响。正确写法把十位为 5 的情形单拆：`^(?:5[5-9]|[6-9][0-9]|100)$`。是并发会话新加的 `TestRecentScoreBandProductionRules`（显式测 54 边界）暴露的——旧 `assertRule` 只测 90 与 40，正好跨过这个洞。
- **批量替换该正则前必须逐条确认意图阈值**：EDR-135 注释写的是「chain score of at least 50」，属 50+ 例外，被一并替换后 `chain_score=50` 不再命中（`detector_tests.cpp` 的 `TestRuleEdr135Pipeline` 抓到）。例外规则一律把下界明写为 `5[0-9]` 而非含糊的 `[5-9][0-9]`，并在 comments 里注明「deliberately 50+, not the 55+ house band」。
- 静默套件排障：`*_tests.cpp` 的 CHECK 宏参数里求值 `.at()` 时，字段缺失会抛出无行号信息的 `invalid map<K,T> key`，无法定位套件。`native_tests.cpp` 的 detection-rules 路径已用 `RUN_SUITE(suite)` 包装打印套件名——最后一个打印的套件即嫌疑者。
- 新增安全日志事件时先确认 XML EventData 字段名（如 4616 用 `PreviousTime`/`NewTime`，支持十进制与 `0x` 十六进制 FILETIME）。
- 测试事件构造器必须显式设 `ts100ns`，否则检测器的 FILETIME-now 回退会让窗口/过期测试不可复现。

## 工具链坑位（2026-08-21）

- PowerShell 5.1 `Set-Content -Encoding UTF8` 写出带 BOM 的 UTF-8，edr 配置解析报 `json parse error at offset 0`；写配置文件用 `[IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))`。
- 后台子代理会话失败重试曾把主会话已写入的共享文件改动整体回滚（event_bus.h/config.h/main.cpp/CMakeLists/native_tests/rules.json 全部丢失，仅最后编辑的两个文件幸存）。取消失败的代理后、重建前，务必重新 grep 全部共享文件锚点确认编辑仍在。

## 新检测器接线清单（2026-08-23 轮验证有效）

- 一个新检测器完整接线共 9 处：新 .h/.cpp、event_bus.h 字段常量、config.h 字段 + config.cpp 解析段（数组用 `for (const Value& item : v->array)` + `item.type != Type::String`；size_t 用 `BoundedUInt` 强转，无 BoundedSize）、main.cpp（include / dispatch 指针 / Inspects 常量 / OR 链 / Enrich 调用 / 构造块 / unique_ptr 成员 / 工厂前置声明 / StartCollector）、CMakeLists 两个目标（edr 的 EDR_USER_SOURCES 与 edr_native_tests 的显式列表）都要加源文件。
- 生产规则测试（TestXxxProductionRules）的模式：**手动预置 `*_score` 字段**再喂 RuleEngine，验证规则正则分数带（含 <55 不命中边界）；不要指望 RuleEngine 调检测器打分——打分归单测套件管。
- 规则文件尾部结构：最后一条规则后直接 `]\n}`，追加规则在末条 `}` 后加逗号续写。
- 金丝雀/T1546 检测器已按此落地：EDR-339（canary_score）/EDR-340（hook_persist_score），配置段 `canary.*`、`hook_scan.*`、`hook_persistence.*`，console 新增 `/api/rules/coverage` + Coverage 页（catalog 由 EDR_RULES_PATH 或 dataDir 相对路径解析，mtime 缓存）。
- 2026-08-23 第二轮（task_abuse/masquerade/health）：EDR-341/342。双扩展名匹配的正确写法是 `name.find(".pdf." + "exe")`（外层扩展名带尾点、内层裸扩展名拼接后 find）——用 `EndsWith(name, ".pdf.")` 做守卫永远不命中（名字以 .exe 结尾），内层再带前导点会拼出 `.pdf..exe` 双点同样失配；两个 bug 都以「套件内裸 `.at()` 抛 invalid map key」的形式暴露。
- 新套件调试惯例固化：每个测试块前加 `std::fprintf(stderr, "[xxx] TestName\n")`、结尾加 `[xxx] all passed`——其他老套件都有，新套件漏掉会让「最后打印的套件即嫌疑者」定位法失准。
- 并发会话教训（2026-08-23）：多个会话同时改 rules.json/CMakeLists/README 时，编辑前必须重新读目标段（本轮 README 特性清单被 DoH/AV 篡改会话插行导致 oldString 失配两次）；rules.json 追加式编辑天然低冲突，但规则计数与最大 ID 要在写文档时重新扫描确认（342→346 被并发推进）。

## 命令面/注册表面检测契约（2026-08-23 第三轮：EDR-344/345/346）

- **POWERSHELL_SCRIPT 事件体只在 `field::kScriptBlockText`**（powershell_parser.cpp / powershell_reassembler.cpp），绝不在 kCommandLine/kImage。命令面检测器（av_tamper/timestomp/lsass_dump 等）取文本顺序必须是 kCommandLine → （PS_SCRIPT 类型时）kScriptBlockText → kImage 回退；测试的 ScriptEvent 助手也必须把体放 kScriptBlockText——放 kCommandLine 会让「PS 面全盲」缺陷被测试掩盖。
- **REG_WRITE 双形状**：driver/imonitor 形状 kRegKey=裸键路径、kRegValue=值名；sysmon/reg_watch/reg_baseline 快照形状 kRegKey=含值名完整路径、kRegValue=数据。按值名匹配的检测器要同时匹配「kRegValue 本身」与「kRegKey 的最后路径组件」（如 DisableAntiSpyware / UseLogonCredential 两形状都要命中）。
- 启发式赋值检测（`.lastwritetime =` 类）只允许属性结尾到 `=` 之间出现空白/`]`，不能是「同行任意后置 `=`」——否则 `-eq` 比较、管道块后无关赋值全误报。
- lsass `.dmp` 输出命名启发式对纯文件引用动词（copy/move/dir/type...）降为 60 分 suspicious（"referenced" 非 "written"）——下游处理已存在 dump 不是 dump 行为本身。
- 测试内多检测器实例复用变量时注意 min_score 隔离：60 分用例配 min_score=55 会打标，紧随的「应被抑制」断言要用独立高阈值实例。

## 并发会话构建隔离（2026-08-25 第四轮教训：etw_script/amsi_bypass = EDR-367/368）

- **两个会话共用 `build\` 树并发构建必然互踩**：本轮实锤三种症状——①exe 链接后对方又改 event_bus.h/config.h → 新旧 ABI 混链 → `--detection-rules` 裸 `bad allocation`（selftest 正常即二进制问题，先跑 selftest 分辨规则文件 vs 二进制）；②objects1.rsp 陈旧缺新源条目 → LNK2019 未解析符号（显式 `cmake -S -B` 重新 configure 解决）；③compiler_depend.make 被写入数千 NUL 字节 → NMake U1076「行太长」（正则查空格查不到，要按字符码 <33 查）。**根治=每会话独立构建树**（本轮起用 `build-sisyphus`，配置同 build：NMake+Release+vcvars 22621）。
- **rules.json 撞号竞态**：两会话都按「扫 max 再 +1」取号时，先取的号会被后扫的会话覆盖占用（本轮 363/364 写入后被改号为 366/367 又与 ticket_cache 撞 366）。收敛办法：把冲突方之一改到当前真 max+1（368），并用「match 字段名」而非 ID 定位自己的规则；全局 Replace ID 前必须 grep 确认所有出现处归属（误伤对方 assertRule 一例已回退）。
- **子代理回滚吃掉 include**：native_tests.cpp 有 Run 调用但缺对应 #include（测试 .h/.cpp 都在）——项目记忆里回滚教训的又一形态。症状是 C3861 找不到标识符而磁盘文件齐全。
- **npos 毒化模式**（accessibility_hijack 两连 bug）：`std::max(rfind(A), rfind(B))` 当 B 缺席时 npos(SIZE_MAX) 恒胜出 → 永远 miss；信号选择用原始大小写 key 找小写针串同理恒假。多标记查找写 `(a != npos) ? a : b`，大小写不敏感匹配一律对 lowered 副本做。
- **测试不要构造生产不可能的事件形态**：给 PS_SCRIPT 事件塞 kCommandLine 文本再断言「不该命中」违背房屋契约（该形态不存在）；等价且真实的写法是无体 PS_SCRIPT 事件断言静默 + PROCESS_START 命令面命中。
- 独立探针验证法：被并发会话的失败套件阻塞时，`cl /std:c++17 /EHsc /I..\user /I..\common probe.cpp 我的检测器.cpp 我的测试.cpp` 单独验证自己交付物，不等全量绿。探针用完即删。
