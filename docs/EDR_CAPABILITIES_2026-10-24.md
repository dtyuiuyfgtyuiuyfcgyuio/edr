# 能力扩展交付：回溯狩猎 / 只读 triage / IOC 清查 / Sigma 导入 / Navigator 导出

记录日期：2026-10-24（首批），2026-10-25 增补第二批（狩猎历史持久化与 UI、进程映像核查、Sigma 管道门禁）、第三批（triage_file 内容模式扫描、events 轮转、真实管道联调测试、Sigma 按字段 OR 合并）与第四批（triage 操作面板 UI）。本轮在 10-23/10-24 既有交付（Security 4648、Defender 1125/1126、TLS/VM 收尾）之上新增能力，由并行子代理实现、主代理串行接线共享文件并统一验收。同窗口另有一个并发会话交付了行为基线、NTLM 凭据验证检测器（EDR-542/543）、Sysmon RawAccessRead（EDR-544，T1006）、ioc-sweep 目录数上限加固与驱动启动阶段记录（提交 35691f9 / 3040e57 / b2f9604），并在第四批窗口并行实现狩猎导出路由与 triage 进程签名增强（见下）；本文按归属记录。

## 第四批（2026-10-25 增补三）

| 能力 | 归属 | 契约 / 入口 | 回归 |
| --- | --- | --- | --- |
| Remote triage 操作面板 | 本会话主代理 | 控制台新页签（`public/triage_panel.js` + index.html 接线）：进程表（maxResults 1..200、signature 徽标配色、容忍字段缺席）、连接表（1..512）、文件核查表单（路径/期望 SHA-256/模式文本框，客户端先行校验），200 行渲染上限，全量转义；admin key 走既有 setAdminKey 内存同步 | `console/triage_panel.test.js`（5 项纯函数）+ `check_html_js` |
| 狩猎结果导出 | 并发会话 | `GET /api/hunt/retro/:huntId/export`（read）：内存命中导出完整结果（`source:'memory'`），历史命中导出摘要 + `matches_note`（`source:'history'`），ID 先行校验 `^hunt-[A-Za-z0-9-]{1,64}$`，JSON 附件头 | 其会话内验证（路由已落地，本会话复核路由实现与契约一致） |
| triage 进程签名增强 | 并发会话声明契约 + 本会话主代理补全实现 | `include_signature` 选择加入（WinVerifyTrust 按路径验签，每请求上限 100 次，词表 trusted/unsigned/untrusted/expired/revoked/unknown/not_checked，空映像与超限条目 not_checked）；控制台 `GET /api/response/triage/processes?include_signature=true`；UI 面板默认开启并渲染徽标 | 原生解析矩阵/enrichment 次序与上限/信封发射/真实平台词表校验 + 客户端与路由测试 |
| ioc-sweep 模式指标 | 并发会话声明契约 + 本会话主代理补全实现 | feed 新增 `type:"pattern"`（2..512 偶长 hex）；单遍读取同时喂哈希与模式匹配（跨 64KiB 分块携带、非重叠前向）；sha 或模式任一命中入选，报告行带 `pattern_ids`；汇总仅在有模式时追加 `pattern_indicators`/`pattern_matches` | 端到端（含 64KiB 边界跨块标记）、拒绝矩阵、pattern-only feed、CLI 报告 |

**第四批过程记录**：子代理配额被并发会话占满（四次派发全部 `model concurrency limit exceeded`），第四批全部由主代理串行实现。并发会话两度将共享树置于声明未定义的链接失败状态（`NativeTriagePlatform::VerifySignature` LNK2001；`RunIocSweep` 6 参重载歧义 C2668 + LNK2019），本会话按其头文件声明的完整契约补全两处实现并解除阻塞（对方若落自有版本，git 冲突可见且小）。UI 面板曾以 POST 调用 GET 路由——在路由接线时发现并改为 GET+query。最终联合验收：Release 构建退出 0；CTest **97 项全过**（1 权限跳过）；控制台 **300/301 通过 0 失败**（1 为 integration 设计内跳过；并发会话的历史契约测试亦已由其修复通过）；README 门禁 PASS。

## 第三批（2026-10-25 增补二）

| 能力 | 实现 | 契约 / 入口 | 回归 |
| --- | --- | --- | --- |
| triage_file 内容模式扫描 | 主代理实现：`user/response_triage.{h,cpp}`（`ScanFileForPatterns` 流式非重叠前向扫描、跨 64KiB 分块携带尾巴、每模式计数上限 1000、扫描失败置 `pattern_scan_failed` 不毁哈希结果）+ `response_server.cpp` 解析/解码 + 客户端与路由 | 请求 `target.patterns`：1..8 条 hex（每条 2..128、偶长、大小写不敏感），任一非法整体拒绝；响应 `pattern_hits`（仅命中>0，`index`/`hits≤1000`） | `edr_response_triage_tests` 扩展（解析矩阵、跨块命中、`"aa"/"aaa"` 非重叠语义、1500 次→1000 截断、与期望哈希并存、扫描失败降级、真实平台路径）+ `console/response_triage_client.test.js`（9 项） |
| events.jsonl 有界轮转 | `console/events_rotation.js` + `server.js` 追加前同步检查 | `EDR_EVENTS_ROTATE_BYTES`（缺省 64MiB、`0` 关闭、64KiB..1024MiB）/`EDR_EVENTS_ROTATE_KEEP`（缺省 2、1..10）；移位式换名、活动文件最后、失败按原因码记一次不丢追加；读路径只看活动文件；非法值启动即 `RangeError` | `console/events_rotation.test.js`（10）+ `events_rotation_route.test.js`（4，真实 ingest 触发轮转） |
| 真实管道端到端联调 | `console/response_channel.integration.test.js`（CTest `edr_response_channel_integration_tests`，`EDR_BIN` 注入产物） | 拉起真实 `edr.exe`（唯一管道名、随机密钥、破坏性全关、临时目录隔离），`ResponseClient` 真实轮询就绪后走 triage 三动作 + 审计链回读（attempt/outcome 配对、`chain_prev/chain_hash` 连续、not_found outcome）；管道 DACL 仅提权 SYSTEM/管理员可连，非提权运行真实探测 20s 后干净跳过 | CTest 通过（本环境为设计内跳过路径；配置接受、就绪标记、账本创建、进程清理已在现场验证） |
| Sigma 按字段 OR 合并 | `scripts/sigma_to_edr.py` `merge_or_terms_by_field` | DNF 各分支按字段分组，字段集合一致且构成完整逐字段叉积时每字段一条 regex 备选（逐备选独立锚定）+ `condition:"all"`；跨字段集 / 部分叉积 / CI+CS 混用仍报错 | `tests/sigma_to_edr_tests.py` 113 项（+9、2 个原失败用例转成功）；样例 05 恢复富化形式；管道门禁 0 lint 错误 |

**联调发现（记录为产品边界而非缺陷）**：`user/response_server.cpp:2077` 管道 DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` 只允许提权 SYSTEM/管理员客户端；本会话为 UAC 过滤令牌，数据面无法连通。测试将其实现为确定性跳过（命名错误码），提权 ctest 下全量执行。

## 第二批（2026-10-25 增补）

| 能力 | 实现 | 契约 / 入口 | 回归 |
| --- | --- | --- | --- |
| 狩猎历史持久化 + UI | `console/retro_hunt_history.js`（512KiB 尾部有界读、完整行解析、坏行跳过、按 `hunt_id` 去重保最后）+ `console/server.js` 合并语义 + `console/public/retro_hunt.js` 页签 | `GET /api/hunt/retro` 合并内存环形与持久化账本（内存优先，`source: 'memory'|'history'`，上限 20）；详情路由内存未命中回退持久化摘要（无 matches）。UI 为 index.html 的 Retro Hunt 页签（`/?view=retro_hunt`）：`[prefix:]value` IOC 语法、32/128/512MiB 选择、截断横幅、200 行有界匹配表、历史表 | `console/retro_hunt_history.test.js`（10）+ `retro_hunt_route.test.js` 增加重启场景 |
| 进程映像 IOC 核查 | `user/ioc_sweep.cpp` 增量：`IIocProcessSource` seam + `RunIocProcessCheck`；`main.cpp` 接 `--ioc-processes` | Toolhelp32 一次快照（上限 4096，pid 0 跳过），仅 `PROCESS_QUERY_LIMITED_INFORMATION` 打开；从磁盘对映像只读哈希（>64MiB → `too_large` 未验证记录；不覆盖纯内存注入）；与目录扫描共用 CLI 与 JSONL 报告（`kind:"file"/"process"`），stdout 追加 `processes_seen`/`process_images_hashed`/`process_matches` | `edr_ioc_sweep_tests` 扩至 27 组（含伪造枚举、上限、取消、桶一致性）；CLI 产品测试 `edr_ioc_sweep_cli_tests`（并发会话注册）通过 |
| Sigma 导入管道门禁 | `tests/sigma_samples/`（6 个样例）+ `tests/sigma_pipeline_tests.py` + CTest 注册 | 样例转换 → `validate_edr_rule` 校验 → 合并后 `edr_rule_lint`（0 错误、0 bad_id，SF-9xx 带）；含不支持构造负例（`|base64` 显式报错不落盘）与字节确定性检查 | CTest `edr_sigma_pipeline_product_tests`（#44 Passed）；`tests/sigma_to_edr_tests.py` 104 项不回归 |

已发现的转换器限制（记录给转换器后续增强）：单字段 OR 值列表与其他字段约束做 AND 时（如 `(a|b) AND c` 跨两字段），转换器报错而非展开 DNF 合并——样例 05 已改为最近的支持构造并在样例头注释说明。

## 第一批（2026-10-24）

## 新增能力与实现边界

| 能力 | 实现 | 入口 / 契约 | 回归 |
| --- | --- | --- | --- |
| 回溯 IOC 狩猎 | `console/retro_hunt.js`（纯模块）+ `console/server.js` 三条路由 | `POST /api/hunt/retro`（admin，`{iocs, max_bytes?}`，IOC ≤500：sha256/domain/ipv4/ipv6/cidr4/cidr6，规范化查重）；`GET /api/hunt/retro`（read，最近 20 次摘要）；`GET /api/hunt/retro/:huntId`（read，完整结果）。流式扫描 `events.jsonl`（`fs.createReadStream`+readline，不阻塞事件循环），字节预算按完整行边界截断、墙钟超时 10s、500 匹配上限、单行 2MiB 上限；并发 2，满载 `503 code=retro_hunt_busy`。每次狩猎追加摘要到 `retro_hunts.jsonl`（失败不影响响应）；响应只含基名不回显绝对路径 | `console/retro_hunt.test.js`（16）、`console/retro_hunt_route.test.js`（6） |
| 只读远程 triage | `user/response_triage.h/.cpp`（平台 seam + `NativeTriagePlatform`）+ `user/response_server.h/.cpp` 解析与分派 + `console/response_client.js` 三方法 | 管道动作 `triage_processes`（Toolhelp32 一次快照，仅 `PROCESS_QUERY_LIMITED_INFORMATION`，扫描上限 4096、结果 ≤200、按创建时间降序）、`triage_connections`（`GetExtendedTcp/UdpTable`，≤512，tcp 后 udp 确定性排序）、`triage_file`（`FILE_READ_DATA|FILE_READ_ATTRIBUTES` + `FILE_FLAG_OPEN_REPARSE_POINT`，拒绝目录/重解析/设备/UNC，>64MiB `file_too_large`，句柄上算 SHA-256，可选期望哈希返回 `hash_matched`）。三类动作 dry-run 与 real 均真实执行（只读无破坏性），不使用 dry-run 门控；attempt/outcome 经 `ResponseAuditLedger`（AttemptAction/OutcomeAction）进哈希链，不触碰 `pendingAction_`；审计写入失败保留 `audit_written:false` 不阻断查询；响应体 15KiB 预算超出置 `truncated`。控制台 `POST /api/response/triage/processes|connections|file`（admin），动作词表并入 `console/response_statuses.js`（`RESPONSE_AUDIT_STATUSES_BY_ACTION` 新增三组） | `edr_response_triage_tests`（13 组：解析正反例、伪造平台、真实临时文件哈希、审计链推进、pending 共存、replay 不执行） |
| IOC 文件清查 CLI | `user/ioc_sweep.h/.cpp` + `user/ioc_sweep_sha256.h`（独立 FIPS 180-4 流式哈希；既有 BCrypt 实现不可复用为自由函数） | `edr.exe --ioc-scan <path>`（可重复）`--ioc-feed <feed.json>`（threat_intel 形状只取 sha256 子集，4MiB 上限）`--ioc-report <out.jsonl>`（可选，截断重写）`--ioc-max-files N`（默认 20000）`--ioc-max-mb N`（默认 64）。迭代遍历、显式栈、深度/文件数/大小上限，重解析点与 UNC 默认拒绝、设备路径一律拒绝，只读打开（`FILE_READ_DATA`，共享 READ|DELETE），错误采样前 10 路径；stdout 一行 JSON 汇总；退出码 0=扫描完成、2=参数/feed/报告路径无效。不读配置、不进告警链、不执行响应 | `edr_ioc_sweep_tests`（19 组：已知哈希向量、feed 正反例与合并、上限/取消/深度/重复/Unicode 路径/CLI 退出码） |
| Sigma 子集导入 | `scripts/sigma_to_edr.py`（stdlib，PyYAML 可选，缺失时内置 mini-YAML 并在超集处报错） | `py -3.12 scripts/sigma_to_edr.py rule.yml [--out out.json] [--id-start NNN] [--existing rules/rules.json] [--keyword-field F]`。支持 `contains[/all]`/`endswith`/`startswith`/`re`/exists、通配符 glob→锚定 regex、值列表与选择列表隐式 OR、`1 of`/`all of`/and/or/not（De Morgan 展开）；引擎扁平 `all`/`any` 无法表达的结构（如 OR 分支各自约束多字段、`N of` N≥2、`|base64*`）直接报错不输出弱化规则。`level`→severity 字符串；`attack.t*` 标签→`mitre_attack`/`mitre_tactic`；ID 默认 `SIG-<hash8>`（运行时可加载，lint 报告 bad_id），`--id-start` 分配 `SF-NNN` 并对 `--existing` 去重 | `tests/sigma_to_edr_tests.py`（104，含 PyYAML 缺席时干净跳过）；样例输出经 `edr_rule_lint` 0 错误 0 警告 |
| ATT&CK Navigator 导出 | `console/navigator_layer.js` + `console/server.js` 路由 | `GET /api/rules/coverage/navigator`（read）：复用 coverage 路由的 sha256 校验缓存，输出 Navigator layer v4.5 JSON（techniqueID=去重后的 `mitre_attack` 值，score=覆盖规则数，梯度按数据自适应；空目录/`{rules:null}` 返回空层不抛错，不修改共享缓存文档） | `console/navigator_layer.test.js`（7） |

## 接线与共享文件变更（主代理串行完成）

- `CMakeLists.txt`：`EDR_USER_SOURCES` 增加 `user/ioc_sweep.cpp`、`user/response_triage.cpp`（native_tests 聚合目标同步增加后者）；新增 CTest 目标 `edr_ioc_sweep_tests`、`edr_response_triage_tests`（后者链接 iphlpapi/bcrypt/advapi32/ws2_32/crypt32/wintrust/user32，与响应区一致）。
- `user/main.cpp`：`--ioc-scan` 系列参数（`action='C'`，与 `--triage` 等单动作互斥）、`--help` 文本、`wmain` 的 `'C'` 分支调用 `RunIocSweepCli`。
- `console/server.js`：retro-hunt 三路由（子代理直接实现）；triage 三路由（统一 `triageRoute` 工厂，admin，通道未就绪 `503 not_ready`、原生拒绝 `502`、不可用 `503 native_unavailable`/`outcome_unknown`）；navigator 路由；`RESPONSE_AUDIT_ACTIONS` 增加三个 triage 动作。
- `console/response_statuses.js`：新增 `TRIAGE_PROCESSES/CONNECTIONS/FILE_NATIVE_STATUSES` 并入 `RESPONSE_AUDIT_STATUSES_BY_ACTION`；`console/response_client.js` 改从共享词表导入。
- `README.md` / `CODE_WIKI.md`：能力段落、`--ioc-scan` 用法与参数表、路由表与事实快照（由 `node scripts/readme_sync_check.js --fix` 重新生成）。

## 验收结果

所有命令从仓库根执行；构建树为既有 `build-edr-auth-network-20261022`（Ninja / Release / MSVC 14.44 / SDK 10.0.22621.0 / `EDR_IMONITOR=OFF`）。本轮窗口内有一个并发会话同树交付行为基线、NTLM 检测器、Sysmon RawAccessRead 与 ioc-sweep 目录上限加固（其 `edr_sysmon_parser_contract_tests.cpp` 曾短暂中断全量构建一次，修复后全绿），下表为 2026-10-25 两批改动全部落盘后的联合验收。

| 检查 | 命令 / 场景 | 结果 |
| --- | --- | --- |
| Release 全量构建（批三后） | `cmake --build build-edr-auth-network-20261022 --config Release --parallel 2` | 退出 0（含 `edr.exe`、`edr_native_tests.exe`、全部新增目标） |
| 完整 CTest（批三后） | `ctest --test-dir build-edr-auth-network-20261022 -C Release --output-on-failure` | **95 项全部通过**、1 项权限跳过（`edr_quarantine_restore_native_tests`）、0 失败，退出 0；`edr_sigma_pipeline_product_tests`（#44）、`edr_response_channel_integration_tests`（#45，本环境为 DACL 设计内跳过路径）、`edr_ioc_sweep_tests`（#49）、`edr_response_triage_tests`（#50，含 patterns）均通过 |
| 控制台全量（批三后） | `node --test`（console 目录） | **282 通过、0 失败、1 跳过**（integration 套件内跳过；含 events_rotation 两套、response_triage_route/client） |
| Sigma 转换器（批三后） | `py -3.12 tests/sigma_to_edr_tests.py` | 113 测试 OK（1 项 PyYAML 缺席跳过） |
| 独立 triage 自检 | `build-triage-pat-20261025\rsp.exe` | `response triage tests passed`（含全部 patterns 用例），退出 0 |
| `--ioc-scan` 端到端冒烟 | 临时目录 + 精确字节夹具（`abc` 的 SHA-256）+ `--ioc-report` | `matches:1`，报告行含正确路径 / 大小 / 哈希 / `ioc_ids:["TI-1"]`，退出 0 |
| `--ioc-processes` 端到端冒烟 | 同夹具 + `--ioc-processes` | `processes_seen:379, process_images_hashed:146, process_matches:27`（本机 27 条 >64MiB 未验证映像），退出 0 |
| README 门禁 | `node scripts/readme_sync_check.js` | **PASS**（事实快照由 `--fix` 重生成；仅历史 SF 编号警告，非阻塞） |

规则总数（含并发会话新增的 EDR-542/543/544）以 README 事实快照块为准；本批两轮能力均未新增规则、未新增配置键、未改动 `rules/rules.json`。

## 验证边界

- 回溯狩猎的匹配质量取决于 `events.jsonl` 的实际字段（以 `dst_ip`/`domain`/`sha256` 等键为候选）；不重构历史格式、不做子域枚举之外的情报价源联网查询。
- 只读 triage 动作在本轮仅通过伪造平台与真实临时文件验证；真实命名管道端到端（原生 agent ↔ 控制台）需要本机启动 `edr.exe` 与开启 `EDR_RESPONSE_CHANNEL_ENABLE` 的控制台，本轮未执行真实处置通道联调。
- `triage_file` 拒绝重解析点的路径已用真实 symlink 验证（主机允许创建 symlink 的场景）；junction 场景未覆盖。
- IOC 清查在真实主机目录上的性能未压测；默认上限（20000 文件 / 64MiB 单文件）保证有界。
- Sigma 导入为子集转换器：不可表达结构显式报错；导入规则需人工复核后再合并进 `rules/rules.json`。
- 全部响应/清查能力默认无破坏性；未安装服务/驱动、未执行真实响应、未提交或发布版本。
