# EDR 持续扩展交付记录

状态：当前环境可完成的实现、交叉复核与集成验证已收口。项目 `C:\Users\111\edr`，分支 `edr-phase1-correctness`；保留初始未提交工作，没有提交、推送、合并或部署。优先级与历史缺陷依据见 [29 项审查清单](EDR_GAP_REVIEW_2026-10-03.md)，本文区分本轮交付与环境验收，不将本地通过解释为全部环境能力已验收。

## 功能点与验收

| 编号 / 优先级 | 交付内容 | 当前验收状态 |
| --- | --- | --- |
| F01 / P1 | 固定宽度 IOCTL、共享 decoder、内核目标对象绑定与构建接线 | 协议和实际驱动构建通过；加载/Verifier 待授权测试 VM |
| F02 / P1 | incident 新旧文件 protected DACL 查询验证 | 专组通过 |
| F03 / P1 | 动作/审计状态分离、pending/write-failure readiness 阻断 | 专组及控制台通过 |
| F04/F05 / P1 | 树计划 PID/创建时间、句柄动作、对象绑定删除 | 身份反例及受控测试通过 |
| F06 / P1 | 全历史流式验链、有界最近请求状态、严格 UTF-8/安全序号 | 大文件、断尾、pending/损坏和数值反例通过 |
| F07 / P2 | 稳定 in-flight/匹配 ACK/正确溢出与异常重试 | 专组通过；启动失败、停止期间、ACK 删除失败均拒绝新项并输出真实运行状态 |
| F08 / P2 | 128-bit 随机 engine ID 与失败拒绝碰撞 | 关联专组通过 |
| F09/F29 / P2 | 端点范围与精确进程实例 canonical identity | 端点/跨源/重用专组通过；不猜测低精度来源时间 |
| F10/F11/F12 / P2 | 完整候选排序、newest 分页、异步有界稳定快照查询 | Node 专组与全量通过 |
| F13/F27 / P2 | 告警 retained HANDLE、protected ACL、WriteFile+OS flush | 故障注入及实际文件专组通过 |
| F14/F15 / P2 | 真实采集器状态、源损失、队列/账本/spool、禁用与未知语义 | 17 个 collector 有实现；补修健康 JSON 非法 UTF-8，256/64/4096 边界、故障隔离、替换字符和 NUL 往返均通过 |
| F16 / P2 | opt-in Event Log 连续消费前缀 bookmark、strict gap/reset | helper、目录重命名阻断、PowerShell 分片/tombstone 及实际 Reporter/EventBus/规则/bookmark 组合通过；拒绝与异常不越过消费前缀 |
| F17 / P2 | 有界受保护持久 spool、URL 绑定、ACK 删除和重启 | 最终专项通过，含 URL/路径变更、凭据轮换与旧格式保留反例 |
| F18 / P2 | 独立规则 lint CLI、生产 CTest 与精确 legacy 兼容 | 专组和生产门禁通过 |
| F19 / P2 | 管理员 sourceRequestId 恢复、V2 DPAPI/身份/hash/DACL/无覆盖 | fake、当前用户真实临时文件重启/恢复/冲突测试及独立复核通过；严格权限专组需提升权限 |
| F20 / P2 | 外部可信审计锚点 | 用户明确保留外部集成待办，没有服务/信任根 |
| F21–F24 / P2 | 七新角色、三镜像、显式 Luna、34/34 解析/分发门禁 | 9 项配置反例与实际集合通过；原生试运行受项目层禁用和只读执行策略限制，未宣称全部角色已加载 |
| F25/F26 / P2 | 生产三角色密钥、直接 TLS/数字 loopback 代理边界 | 最终 Node 142/142 通过，含真实证书信任与鉴权握手 |
| F28 / P2 | incident 写失败锁存、capacity_reached/truncated/dropped | 专组通过；per-instance cap，没有自动轮转 |

## 七个新增可复用子代理

每个角色在 `.cursor/agents/*.md` 与 `.codex/agents/*.toml` 同文定义，Codex 配置显式 `gpt-6-luna`。工作会话亦通过工具显式选择 Luna。完整 owned files/禁止事项/交接约定见 [AGENTS](../AGENTS.md) 与 [协作设计](superpowers/specs/2026-10-03-edr-continuous-operations-design.md)。

| 角色 / effort | 职责与触发 | 输入 | 输出与协作 |
| --- | --- | --- | --- |
| edr-response-wire-contract-reviewer / xhigh | 响应 ABI、帧和 capability 变更时只读复核 | common/driver/native/JS 契约与正反例 | 契约矩阵、首个失配、验收要求 → driver/response/audit/build |
| edr-response-target-identity-reviewer / xhigh | 树终止、删除、恢复的对象绑定 | PID/创建时间、句柄、file ID、平台 fakes | 身份不变式、竞态反例、拒绝策略 → response/quarantine/reconciliation |
| edr-console-ledger-scalability-specialist / high | incident 查询容量、排序、分页及 I/O | 稳定验链快照、API 参数、容量样例 | completeness/排序/回归 → console API；链协议交 audit |
| edr-transport-reliability-specialist / xhigh | 慢 POST、溢出、重试、ACK 与 spool | 队列/在途身份、磁盘容量、接收去重 | 交付状态、稳定记录、丢失计数 → health/telemetry-loss |
| edr-rule-validation-gate-specialist / high | lint、历史规则 ID、评分和正式门禁 | 规则、lint 报告、覆盖与构建目标 | warning/error 策略与反例 → regression/integration/build |
| edr-telemetry-replay-specialist / xhigh | Event Log 重启、清空、旧/损坏 bookmark | 八类 collector、channel/record ID、消费确认 | 独立订阅 checkpoint、gap/reset 与分片回归 → telemetry-contract/loss |
| edr-agent-config-verifier / high | 新角色、模型、effort、镜像和分发变化 | MD/TOML、路由、Git ignore、派发工具 | 真实解析结果、发现差异、验证限制 → 主代理/docs/build |

主代理串行拥有共享 CMake/main/Config/Event 和文档；三个工作代理在四并发槽内复用，独立文件并行，实现后互换只读复核。没有以文件存在证明当前会话自动加载，也没有将并发模型指示仅写在提示词里。

## 实际验证证据

以下为 2026-10-04 最终源码的运行证据。构建使用 Visual Studio Release，`BUILD_TESTING=ON`、`EDR_IMONITOR=OFF`，由主代理统一构建共享目录。

| 命令 / 验证 | 结果 |
| --- | --- |
| `cmake --build build-rules-closeout-0926 --config Release --parallel 1` | 退出码 0，产品及全部默认测试目标编译链接通过 |
| `cmake --build build-rules-closeout-0926 --config Release --target edrdrv --parallel 1` | 退出码 0；此前同一源码的实际内核编译链接通过，本次显式目标检查通过；未加载驱动 |
| `ctest --test-dir build-rules-closeout-0926 -C Release --output-on-failure --timeout 180` | 退出码 0；28 注册、27 Passed、1 Skipped、0 Failed，10.48 秒 |
| `Release/edr_native_tests.exe --health-snapshot` / `--telemetry-delivery`（构建目录） | 各退出码 0；加强后的所有断言也由最终聚合及两个 CTest 专组实际运行 |
| `Release/edr_native_tests.exe --powershell`（构建目录） | 退出码 0，包含精确 tombstone、分片资格边界和并发/总线回归 |

跳过项为 `edr_quarantine_restore_native_tests`：当前 token 不是 LocalSystem 或启用的 Administrators，返回 77；没有将严格生产 DACL 正例计入通过。

- `npm test`（console）：142/142，退出码 0，含真实 CA 信任握手与生产三角色鉴权。
- `py -3.12 -m unittest discover -s tests -p agent_config_check_tests.py`：9/9，退出码 0；实际角色扫描 Cursor/Codex 各 34，缺失/模型/正文/解析问题集合均空。
- Reporter 生命周期、查询参数 URL、健康失败状态、URL 配置、ACK 故障注入、bookmark 与临时文件恢复专项通过。PowerShell 并发测试复现了共享条件变量的单通知死锁，改为通知所有等待者后专项及最终聚合通过。
- 产品 `edr.exe --config <临时配置> --selftest`：退出码 0，新建独立告警文件包含全部 13 个预期规则 ID；响应、上报、AMSI、关联均关闭，没有执行真实处置。
- `node scripts/readme_sync_check.js --fix` 实际通过：505 规则、248 技术标记、36 collector、164 detector、9 parser、196 测试套件文件、49 路由、34/34 角色；正式无修复检查见续验收口记录。文件/标记数量不代表动态覆盖率。
- `git diff --check` 退出码 0；交付/审查/spec/plan 的本地链接和冲突标记检查通过。LF→CRLF 提示与既存规则 ID 格式兼容提示不属于测试失败。

详细构建、CTest、RED/GREEN、独立复核与自测新产物保存在忽略的 `.superpowers/sdd/2026-10-03-edr-phase1-correctness/`；可交付记录保存在本文件与相关文档，不仅存在于临时日志。

## 续验补齐与本轮工作代理

先对既有成果、未运行验收和历史复核记录去重，再将三个剩余问题拆开并行；工作代理均为 `gpt-6-luna` / `high`，主代理维护共享入口与唯一构建树。

| 工作代理 | 职责与触发 | 输入 | 输出与协作 |
| --- | --- | --- | --- |
| `health_remaining_validation` | 健康边界/未知/异常验收缺口 | HealthHeartbeat、collector/Reporter 快照和先前检查点 | UTF-8 修复、原生健康契约测试 → 主代理接线与 delivery 只读复核 |
| `delivery_receipt_integration` | 生产 Dispatch 到消费确认/书签缺少组合测试 | EventBus、Reporter/spool、RuleEngine、bookmark/token group | 共用 `DeliverTelemetryEvent` 与四场景集成测试 → 主代理串行替换入口，health 只读复核 |
| `agent_runtime_discovery` | 配置静态通过仍缺实际发现证据 | 本机 CLI/schema、角色文件、官方加载文档 | 有依据的运行验证方案与限制 → 主代理执行有界只读试运行；不改产品或自行多派发 |

- F14/F15 新复现的 P2 缺陷：健康动态字符串含非法 UTF-8 时，原 JSON 会输出非法编码，监控端可能丢弃整条健康记录。先记录严格 UTF-8 RED，再局部修复并验证替换、码点边界和字段保留；独立复核指出的清空退化/NUL 测试缺口也已补齐并复核通过。
- F07/F16 的组合验收使用生产入口共用函数和实际 Reporter/总线/规则/bookmark；持久队列接收、分组 ReportOnly、容量拒绝后仍检测、检测异常、Reporter 启动失败均实测。负 receipt 保持 checkpoint 在之前的连续位置。
- 最终产品自测产生独立新文件 `selftest-remaining-04457f8386f9439a8f6a84e410239038.jsonl`：退出 0、13 行/13 个唯一预期规则、缺失集合为空；所用配置关闭响应、上报、AMSI 与关联。
- Node/Python 实现与测试本次未修改，142/142 和 9/9 是此前同日的已核验结果；本次重新构建产品/默认目标并运行全部 28 项 CTest，不用旧聚合结果替代两个新增场景。
- README 正式无修复检查退出 0，事实快照为 505/248/36/164/9/196/49 和 34/34 角色；`git diff --check` 退出 0，五份交付文档的 26 个本地链接与冲突标记检查通过。

## 原生角色试运行的实际边界

本机 CLI 为 0.160.0。三个有界临时会话均用 Luna/high、只读及禁止审批提示，未改全局信任设置或项目模型；每次仅要求一个自定义 verifier，保留 JSONL 和 stderr，并检查实际工具证据而非 CLI 退出码。

| 配置条件 | 实际观察 | 可得结论 |
| --- | --- | --- |
| `--ignore-user-config`，仅目录角色 | router 明确 `unknown agent_type 'edr-agent-config-verifier'`，没有子代理完成证据 | 本次配置上下文未接受该角色，不证明角色 TOML 格式有错 |
| 同条件加会话 `projects.<repo>.trust_level=trusted` | 相同 unknown 拒绝 | 该临时设置没有解决实际加载条件 |
| 再加会话 `agents.<role>.config_file` 指向现有 TOML | unknown 消失；随后读取 AGENTS/TOML 的 shell 请求被策略拒绝；JSONL 缺少可核验 receiver/model/effort 元数据 | 仅表明声明式角色条件改变了结果，不能声称真实加载和子代理任务验收完成 |

另行执行无模型的 `app-server config/read(cwd=repo,includeLayers=true)`，只保存筛选后的元数据，不输出完整配置。项目 `.codex` 层实际标为禁用，理由要求将 `c:\users\111\edr` 在 `C:\Users\111\.codex\config.toml` 中设为受信任；会话覆盖层虽存在，未使项目层启用。该 app-server 不能使用 exec 的 `--ignore-user-config`，所以此结果诊断项目加载条件，不能冒充同一会话的角色目录证明。

官方 [子代理定义](https://learn.chatgpt.com/docs/agent-configuration/subagents) 支持独立 `.codex/agents/*.toml`，[配置参考](https://learn.chatgpt.com/docs/config-file/config-reference) 说明未受信任项目跳过项目配置层。本轮不据上述拒绝新增重复永久角色注册表；34/34 文件解析、职责镜像和显式 Luna 工作代理均已核验，原生自动发现/实际线程模型元数据仍需已启用项目层且允许只读工具的会话验收。

## 明确边界

- F20 已由用户保留外部集成；本地哈希链、CRC、DPAPI 不能证明抵抗控制运行身份后的全历史重写。
- spool 为至少一次交付，接收端有界内存去重不能提供跨控制台重启的恰好一次；URL 必须精确相同，凭据可轮换。旧未绑定 EDR-SPOOL-1 文件保留且拒绝自动恢复。
- EventBus receipt 表示 sink 正常返回/成功去重以及已配置事件 Reporter 接受；不表示所有异步外部 sink 耐久化。检测在 Reporter 拒绝时继续，checkpoint 不能向前跳过失败项。
- 未接入来源健康明确 unsupported，未提供 loss 数据时不输出假零；真实高流量 ETW、Event Log 清空/轮转、生产 TLS 代理仍需部署环境验收。
- 17 个健康来源具体为 Sysmon/Security/PowerShell/WMI/TaskScheduler/Defender/Privilege/RDP、proc_etw/net_etw/dns/image_load/named_pipe，以及 driver/file_fallback/net_fallback/proc_poll；不将 36 个 collector 源文件数解释为健康覆盖数。driver 丢失计数需实际 STATS 后才有值，显式标注 32 位且允许回绕。
- checkpoint 在单次 load/save/replace 期间禁止已验证祖先及叶目录重命名。配置父目录和运行身份仍是信任边界；具有父目录删除权的主体可在进程不运行期间移除目录，本地 CRC/owner-only 叶 ACL 无法提供外部缺失证明。
- 恢复默认 dry-run，需管理员与既有 quarantine real 门控。DPAPI 使用机器范围，DACL 是访问边界；当前用户测试适配器只改临时目录 ACL，不能替代 SYSTEM/Administrators 原生边界验收。完整原生正例需管理员或 LocalSystem。
- 不精确来源身份保持 provider scope；没有把 Sysmon 毫秒时间扩充为精确 FILETIME。driver load/Verifier 未执行；新会话角色试运行已执行但受上述配置/策略限制，未完成验收。本机 token 为 Medium，管理员 SID 仅 deny-only；Hyper-V 查询也实际因权限不足拒绝，不能在当前身份下开展驱动 VM 验收。
