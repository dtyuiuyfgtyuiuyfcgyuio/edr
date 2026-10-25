# Bulwark 能力适配（2026-10-09）

本阶段参考本机 `C:\Users\111\-Bulwark`，在现有 C++17 EDR 检测器内实现离线分析。参考项目只读，工作区原有成果保留；本轮由主代理开发和复核，未启动子代理。

## 功能对照与优先级

| 功能 | 优先级 | 当前项目差异、价值与成本 | 本阶段结果 |
| --- | --- | --- | --- |
| 命令混淆的结构性证据 | P1 | 已有熵/Base64/转义检测，缺少字符码强转、反引号与多构造组合；扩展现有检测器即可补足，成本低 | 已实现重复 `[char]`、重复反引号及 join/replace/ScriptBlock/reflection/reverse/Invoke 组合 |
| 统计证据与结构性证据分开处理 | P1 | 长 Base64 和高熵原先直接产生 malicious，正常浏览器参数有误报风险；已有两个规则也未区分命令与脚本 | 已增加 `obfuscation_hard_signal`，修正 EDR-411/412 的事件类型门控；纯统计证据归 EDR-513 低级别记录 |
| DGA 域名多指标分析 | P2 | DNS 已有整体熵及查询频率，缺少可解释的域名标签特征；无需增加采集器或持久状态 | 已实现标签熵、元音比例、辅音串、字母数字交错、长标签组合；EDR-514 低级别记录 |
| 行为学习基线 | P2 | 已有 `security_baseline` 配置检查，未等同于 Bulwark 的子进程/目录/网络行为学习；需训练、污染防护、持久化和漂移策略 | 留作独立功能阶段，不混入本次词法检测 |
| 勒索诱饵、C2 周期、IOC 规则 | 已有重叠 | 项目已存在 honeypot/ransom/C2Beacon/ThreatIntel 及 IOC 热更新路径 | 复用已有能力，未重复添加同类检测器 |

2026-10-11 后续阶段已实现上表暂缓的行为学习基线：默认关闭，包含训练/冻结、污染保护、漂移重训和原子持久化，接入 EDR-515/516。该后续阶段的验证与运行边界见 [交付记录](EDR_DELIVERY_2026-10-11.md)。本页其余结果仍描述 2026-10-09 的词法检测阶段。

参考实现为 `cpp/shared/src/engine/CommandObfuscationAnalyzer.cpp` 和 `DgaDomainAnalyzer.cpp`。仅适配分析方法及证据分类，未引入 Qt、Bulwark 驱动、云信誉查询、自动上传或其阻断策略。

## 命令与脚本混淆

`user/obfuscation_detector.cpp` 沿用构造参数、评分阈值和单消费者线程调用模式。

| 新增或调整的证据 | 分数 / 判定 |
| --- | --- |
| 至少两次 `[char]` 强转 | 80，结构性 |
| 至少三个反引号 | 85，结构性 |
| 至少两类 join、replace、ScriptBlock、反射程序集、数组反转、Invoke 构造 | 85，结构性 |
| 编码命令参数 | 90；按完整参数识别 `-enc`、`-encodedcommand`、`-encc` 及对应 `/` 前缀；大小写不敏感，避免 `-encode-file` / `--encryption-key` 前缀误匹配 |
| 既有长 Base64 / 高熵 / 符号比例 | 分数沿用 80 / 75 / 60，但单独出现只写 suspicious 和 hard_signal=false |

结构性证据达到 75 才写 malicious；此词仍是启发式分类，不是确认入侵。最高分算法保持原样，已有编码、caret/引号拼接、环境变量子串仍属于结构性证据。`obfuscation.min_score` 在输出前生效。去重保持规范化文本前 160 字符及原窗口/容量机制，但软证据和结构性证据使用不同去重键，避免低可信记录压掉后续结构性发现。`obfuscation_text` 保持原文本前缀，不包含内部键前缀。

EDR-411 仅匹配 PROCESS_START，EDR-412 仅匹配 POWERSHELL_SCRIPT，二者均要求 score>=55 与 hard_signal=true；新增 EDR-513 仅记录 score>=55、hard_signal=false 的这两类事件。新规则 action=log、severity=low，原规则 action=alert；均不发出 terminate/kill/delete_file 指令。

编码参数接口依据 [Microsoft about_PowerShell_exe](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1)：参数大小写不敏感，`cmd.exe` 调用支持 `-` 或 `/` 前缀。这里只分析采集到的文本，不运行参数或脚本。

## DNS DGA 证据

`user/dns_beacon_detector.cpp` 复用 `dns_beacon.enable`，先做无状态词法分析，再进入原有频率累计。没有映像的 DNS 事件也能取得词法证据；已有频率累计仍要求映像归因。域名判定不改变 `dns_beacon_high_entropy_count` 的意义。

输入仅为 `dns_query_name`，接受 ASCII DNS 主机名、大小写和一个尾部点；主机名最多 253 字符（含尾点输入最多 254），每标签最多 63。拒绝空标签、首尾连字符、URL、IP、反向解析以及被分析标签的 `xn--` 编码。仅分析后缀前的主标签，避免把 CDN/正常域名的随机子域直接计为 DGA。支持 `co/com/net/org/gov/edu/ac` 加两字符国家后缀的有限启发式，不宣称完整 Public Suffix List；不采用整片 CDN 后缀信任白名单。

核心字符至少 8 个，纯数字标签不计分。标签熵 >=4.0 加 30、>=3.6 加 18；元音比例 <=0.18 加 24、<=0.26 加 12；连续辅音 >=6 加 16；数字比例 >0.2 且至少 3 次字母数字转换加 12；长度 >=14 且熵 >=3.6 加 8。合计至少 55 时输出，最高 100。

| 字段 | 内容 |
| --- | --- |
| `dns_dga_score` | 十进制分数字符串 |
| `dns_dga_signals` | 逗号分隔的实际命中信号名 |
| `dns_dga_label` | 参与分析的规范化原标签 |
| `obfuscation_hard_signal` | 字符串 `true` / `false`，不是 JSON 布尔值 |

EDR-514 对 DNS_QUERY 且 dns_dga_score=60..100 生成低级别 log，映射 T1568.002。词法模式只提供软证据，正常随机域名仍可能匹配；不会据此请求隔离或终止。DNS Enrich 自身检查事件类型，熵字段须完整解析、有限且不超过 8，`inf/nan/4.0junk/9` 不增加高熵累计。

原有 beacon 状态按 PID+映像 basename 或映像 basename 归因，并以安静期过期，尚非严格滑动窗口/精确进程实例绑定；这些已有边界未扩展成本次 DGA 的关联保证。短域名、国际化域名、特殊公共后缀和子域 DGA 也不属于本次覆盖范围。

## 接线、配置与验证

接线继续使用 `main.cpp` 的 Inspects → Enrich → RuleEngine → Alerter/Reporter 路径；字段集中于 `user/event_bus.h`，通用 JSON 序列化自动携带它们，无需新增公共线格式。既有开关默认 false；默认配置和响应 dry-run 不变。

新增独立目标与 CTest `edr_bulwark_feature_tests`：命令/脚本正反例、Chromium 风格统计误报、完整参数边界、软→结构证据去重升级、DGA 正常/异常/畸形/边界、无归因/禁用/错误事件类型、非法熵、生产规则和 EventBus → 两检测器 → 生产规则 → 告警 JSON 序列化。既有 obfuscation/DNS 测试仍运行，原生生产规则用例同步类型和证据门控。

```powershell
cmake --build build-edr-solo-20261007 --parallel 6
ctest --test-dir build-edr-solo-20261007 --output-on-failure --parallel 4
node scripts/readme_sync_check.js
```

IOC 并行测试中出现过一次启动 feed 恢复失败，单独重跑通过。检查发现既有三路套件都使用系统临时目录的 `edr` 文件名前缀，缺失 feed 用例会主动释放名称，而清理列表仍保留它。已将每个测试进程的 feed 放入 CreateDirectory 独占的临时目录；新增相同叶文件名、独立目录清理的回归，防止其他套件取得已释放名称后干扰在测文件。测试只清理自己记录的文件并 RemoveDirectory，不递归删除目录。

验收日志置于 `.superpowers/sdd/2026-10-09-bulwark-port/`。本轮未执行任何样本、真实处置或驱动加载。

| 最终验收 | 实际结果 |
| --- | --- |
| Release 全目标构建 | exit=0；公共 Event 字段触发全量重编，后续源码更新也完成对应目标重编 |
| 全量 CTest，parallel=4 | 40 项注册，39 通过、1 管理员原生恢复项返回 77 并跳过，0 失败，exit=0 |
| 新功能与生产规则集成 | `edr_bulwark_feature_tests` 通过；原生全量含旧检测器及修改后的规则门控 |
| 产品原配置自测 | exit=0，13 条预期规则均命中，13 个分发事件 |
| 产品启用新分析路径 | 显式开启两个已有开关，exit=0，14 条记录；真实 main 路径生成 EDR-411/hard_signal=true，内置随机子域样例未误记 EDR-514 |
| IOC 并行隔离 | 全量运行中 3 个测试进程、328 个临时路径，全部在各自独占目录，跨进程共享路径为 0 |
| 控制台 / MCP | 157 / 29 项通过，0 失败 |
| 角色配置 | 配置校验通过，Python 回归 9 项通过；本轮没有加载或派发子代理 |
| README 正式门禁 | `node scripts/readme_sync_check.js` exit=0；507 条规则、164 检测器、36 采集器、10 解析器、202 测试文件 |

前置 RED 记录覆盖浏览器统计误判、缺失 DGA 输出、`--joiner/--replace-file` 构造边界；修改后相同回归均通过。Ninja 外部 IDE 路径在后续构建时失效，已在 UTF-8 开发者 shell 改用 Visual Studio 自带工具重新构建；不以失效构建或旧二进制的输出作为最终验收。
