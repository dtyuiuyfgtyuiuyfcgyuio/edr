namespace EdrTray;

internal enum AgentServiceState
{
    Unknown,
    Running,
    NotRunning
}

internal enum ProtectionLevel
{
    Nominal,
    Warning,
    Danger
}

internal sealed record ProtectionText(string Title, string Subtitle, ProtectionLevel Level);

/// <summary>
/// Chooses the protection card text from what the tray actually observed. A process named
/// edr is a hint only; the service state is the evidence, and no outcome claims that the
/// device is protected.
/// </summary>
internal static class ProtectionStatus
{
    public static ProtectionText Evaluate(
        AgentServiceState service,
        bool agentProcessPresent,
        bool consoleConnected,
        string connectionMessage)
    {
        switch (service)
        {
            case AgentServiceState.Running:
                return new ProtectionText(
                    "EDR 服务运行中",
                    consoleConnected
                        ? "EDR 服务正在运行，管理控制台可以访问。检测是否生效以控制台的健康与覆盖页为准。"
                        : string.IsNullOrWhiteSpace(connectionMessage)
                            ? "EDR 服务正在运行，尚未连接到管理控制台。"
                            : $"EDR 服务正在运行；{connectionMessage}",
                    consoleConnected ? ProtectionLevel.Nominal : ProtectionLevel.Warning);
            case AgentServiceState.NotRunning:
                return new ProtectionText(
                    "需要检查 EDR 防护",
                    agentProcessPresent
                        ? "存在名为 edr 的进程，但 EDR 服务未处于运行状态；进程名不能证明防护生效。"
                        : "EDR 服务未处于运行状态，请确认 EDR Agent 服务已经启动。",
                    ProtectionLevel.Danger);
            default:
                return new ProtectionText(
                    "无法确认 EDR 服务状态",
                    agentProcessPresent
                        ? "无法查询 EDR 服务，仅检测到名为 edr 的进程；进程名不能证明防护生效。"
                        : "无法查询 EDR 服务的状态，请确认 EDR Agent 服务已经启动。",
                    ProtectionLevel.Warning);
        }
    }

    public static string ServiceStateText(AgentServiceState service)
    {
        return service switch
        {
            AgentServiceState.Running => "运行中",
            AgentServiceState.NotRunning => "未运行",
            _ => "无法确认"
        };
    }
}
