# DNS 异常通信检测增强交付记录

本阶段按用户批准的范围，补齐现有 DNS beacon 的真实滑动窗口、可靠进程实例隔离和告警分档升级。2026-10-14 开始，2026-10-16 续接并完成。保留工作区此前的所有 dirty 工作，改动仍在本地工作区。

## 最终行为

- `DnsBeaconDetector` 使用事件时间窗口 `(当前事件时间 - window_seconds, 当前事件时间]`，分别维护查询量与高熵查询量；两项阈值同时满足才输出分数。
- 关联键由可选 endpoint、source 和 PID/精确创建时间或有效非零 GUID 组成。缺少 endpoint 的本机事件可正常使用；裸 PID、仅映像名和矛盾出生时间不参与累积。映像为可选展示字段，合法路径别名及缺失不会拆分同一可靠实例。
- 首次达到阈值及跨入 10、20 分档时输出 `dns_beacon_score`；同档及降档抑制。窗口不再满足阈值时重新武装，全部旧观测过期也能重新触发单查询阈值。
- ReportOnly、明确未完成、零时间及超过墙钟五分钟的事件不分析；已留存实例的乱序事件不会倒退窗口。无可靠身份的合格查询仍可产生独立 DGA 词法证据。
- 全局最多保留 100,000 条观测，另受实例数量限制。预算已满时优先驱逐其他最久未观察的完整实例；仅当前实例占用预算时丢弃最旧观测。截断后计数为下界，未过期的丢弃证据阻止因计数下降提前重新武装。被完整驱逐的实例再次出现时重新积累。两项阈值各自的 100,000 配置上限仍可由单实例达到。

配置键、构造器、事件字段和规则 ID 沿用既有接口；默认仍关闭。EDR-244 的 10–19 分、EDR-243 的 20–100 分及 medium/high、action=alert 保持原值，仅纠正规则注释的旧 log 描述。统计异常不证明恶意通信，规则不发出破坏性响应。

实际修改范围为两份 detector 源文件、两个现有测试文件、两条规则的 comments、README、CODE_WIKI 与本记录。main、config、EventBus 和 CMake 接线复用现有实现。源码事实仍为 512 条规则、最高 EDR-519、167 个检测器、36 个采集器、219 个 C++ 测试套件文件及 57 个 CTest 注册目标。

## 失败与修复证据

日志目录为 `.omo/validation-dns-beacon-20261014-775f/`。`before/` 和 `before-dirty.patch` 保存了任务开始时的相关文件与 dirty 基线。

- `integration-red.log` 使用任务前 detector 快照运行新增生产规则测试，复现 10→20 升级失败；`selftest-before-fix.log` 另记录旧产品只产生 EDR-244 的结果。
- `detector/red-run.log` 记录旧实现对窗口、身份、元数据和升级回归的失败。早期测试中有两处时间前提不正确，已校正；不能把所有早期失败都归因为产品问题。
- `detector/review-red-run.log` 复现本机无 endpoint 被拒、单查询阈值完整过期后不能重新触发、畸形双尾点名称进入 DGA 的问题。修复后的 `detector/final-green-run.log` 通过。
- 独立复核指出 image 不应拆分可靠身份；`detector/image-red-run.log` 实际复现路径别名导致漏计，`detector/image-green-run.log` 验证最终 25 个专属用例全部通过，包括缺失 image、GUID 规范化及两项 100,000 阈值。

最终只读复核确认没有遗留的已确认缺陷。复核者未执行测试；全部构建和运行结果由主代理核对。

## 最终验收

独立构建树为 `build-edr-dns-beacon-20261016-775f`，使用 MSVC 14.44、Windows SDK 10.0.22621.0、Ninja、Release、BUILD_TESTING=ON、EDR_IMONITOR=OFF。在 UTF-8 开发者环境配置和构建。

| 门禁 | 最终结果 | 证据 |
| --- | --- | --- |
| Release 构建 | 退出 0；最终 10 步重编 detector、两个测试目标和 main，重链接产品 | `build-reviewed.log`、`build-reviewed-exit.txt` |
| 完整 CTest | 57 项中 56 pass、1 permission skip、0 fail；退出 0，24.65 秒 | `ctest-reviewed.log`、`ctest-reviewed-exit.txt` |
| DNS 专属用例 | 最终 25 项通过，并由正式 native/Bulwark 目标重复覆盖 | `detector/image-green-run.log`、完整 CTest |
| 产品 selftest | 三种配置全部退出 0；升级配置按顺序产生 EDR-244/243，默认 50/20 阈值只产生 EDR-243，关闭时两条均不产生 | `selftest-reviewed.log` 及三个自测目录的 `results.json` |
| 控制台 | 182 pass、0 fail、0 skip | `console.log` |
| Agent 配置 | Cursor/Codex 38/38，模型/元数据差异和解析错误均为 0 | `agents.json`、`agents-exit.txt` |
| Ninja 依赖 | main 218、detector 4、专属测试 4、Bulwark 测试 8；均 VALID，均记录 detector 头文件 | `native-deps-reviewed.log` |
| 源码稳定性 | 最终构建和测试前后 1076 个源码/config/rule/test/agent 文件，0 差异；文档不在此哈希范围内 | `reviewed-before.json`、`reviewed-after.json`、`reviewed-source-stability.json` |
| README 与 whitespace | plain README gate 和 tracked/untracked whitespace 检查通过 | `readme-final.log`、`whitespace-final.log` |

产品自测复用已有的 DNS failure 合成序列注入通道，分别产生 25/50 条查询以验证 beacon；这不构成新的运行时依赖。它们在采集器启动前退出，没有发送实际 DNS 查询。三种配置分别产生 16、15、14 条总告警，EDR-001/004 均仍命中。

`edr_quarantine_restore_native_tests` 因进程缺少生产 SYSTEM/Administrators-only 隔离 ACL 用例要求的 LocalSystem 或启用的 Administrators token 返回 77，是跳过而非通过。当前验证不代表真实恶意通信、线上 DNS 采集覆盖或驱动加载/Verifier 验收。观测/实例预算是逻辑上限，不是进程 RSS 上限；容量驱逐和截断可能降低检测覆盖。
