# 显式凭据与网络保护证据实现计划

**目标：** 在现有事件采集、解析、规则与产品自测中补齐 Security 4648 和 Defender 1125/1126。

**设计：** 复用 Windows WinEvt、现有 parser、EventBus 与 RuleEngine，不增加采集器、依赖或配置。4648 是显式凭据登录尝试，单独操作名，不计入成功登录或爆破计数。Defender 1125 为审计、1126 为阻断，保留原始目的地和检测 ID，不推断网络连接成功。

**约束：** 保留脏工作区；主代理负责公共字段、Security parser、订阅、总线、规则、CMake、main 和文档。Luna 工作者分别只拥有 Defender parser/相关测试和 Security 专属测试。默认开关与真实响应门控保持现有值。来源字段、冲突字段、无进程实例证据和数据交付必须明确验证。

## 工作项

- [x] 增加两个独立 CTest。对旧解析器运行测试，确认缺失的原生日志解析和交付确实失败。
- [x] Security 4648 严格核对 provider/channel、版本、SubjectLogonId、目标用户、hex ProcessId；只用原生字段。服务 PID 单独保留；没有创建时间或父证据时不创建实例身份或父链。保留重复审计记录。
- [x] Defender 1125/1126 使用原生 Destination、ID、Process Name、User；Execution PID 仅元数据。沿用 DEFENDER 事件和 enable_defender_log。
- [x] 生产规则 EDR-539 为 low/log 的凭据尝试观察；EDR-540 为 low/log 网络保护审计；EDR-541 为 medium/alert 网络保护阻断。来源、类型、ID、操作和必要字段全部限定。
- [x] 增加 --selftest 原生 XML 输入和产品开关矩阵，证明解析、总线、生产分派、规则及 JSONL 输出的完整路径。
- [x] 独立代码审查；修复具体发现；Release 构建、完整 CTest、控制台测试、README 同步、空白与源码边界检查。更新 README/CODE_WIKI 和交付记录。

## 参考与验收边界

4648 字段依据 Microsoft Learn 的 event-4648 与本机 Security provider v0 模板。1125/1126 依据 Microsoft Defender 网络保护文档与本机模板。复用现有成熟 WinEvt/解析和规则基础设施；通用观察不套用恶意行为结论。现场审计策略与网络保护策略不由本任务更改。未将合成 XML 的产品链路验证写作现场触发验证。
