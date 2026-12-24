using EdrTray;
using System.Net;
using System.Net.Sockets;
using System.Text;

var failures = new List<string>();

Check("HTTP permits literal IPv4 loopback", () =>
{
    using var client = new EdrApiClient("http://127.0.0.1:8080", "secret");
    Equal("http://127.0.0.1:8080/", client.BaseAddress.AbsoluteUri);
});

Check("HTTP permits localhost", () =>
{
    using var client = new EdrApiClient("http://localhost:8080", "secret");
    Equal("localhost", client.BaseAddress.DnsSafeHost);
});

Check("HTTP permits IPv6 loopback", () =>
{
    using var client = new EdrApiClient("http://[::1]:8080", "secret");
    Equal("::1", client.BaseAddress.DnsSafeHost);
});

Check("HTTP rejects non-loopback names without echoing configuration", () =>
{
    const string url = "http://console.example.invalid:8080/private?token=secret";
    var exception = Throws<ArgumentException>(() => new EdrApiClient(url, "secret"));
    True(!exception.Message.Contains("console.example.invalid", StringComparison.OrdinalIgnoreCase));
    True(!exception.Message.Contains("secret", StringComparison.OrdinalIgnoreCase));
});

Check("HTTPS accepts a normal non-loopback console", () =>
{
    using var client = new EdrApiClient("https://console.example.invalid:8443", "secret");
    Equal("https://console.example.invalid:8443/", client.BaseAddress.AbsoluteUri);
});

Check("invalid URL rejects before any HTTP request", () =>
{
    var exception = Throws<ArgumentException>(() => new EdrApiClient("http://example.invalid", "secret"));
    True(exception.Message.Contains("HTTP", StringComparison.Ordinal));
});

Check("valid correction can follow a rejected URL without retaining its secret", () =>
{
    using var client = new EdrApiClient("http://127.0.0.1:8080", "old-key");
    Throws<ArgumentException>(() => client.Configure("http://console.example.invalid", "candidate-key"));
    Equal("http://127.0.0.1:8080/", client.BaseAddress.AbsoluteUri);
    Equal("old-key", client.ApiKey);
    client.Configure("https://console.example.invalid:8443", "replacement-key");
    Equal("https://console.example.invalid:8443/", client.BaseAddress.AbsoluteUri);
    Equal("replacement-key", client.ApiKey);
});

Check("tray accepts the launcher's resolved URL argument", () =>
{
    const string url = "https://[::1]:9443/";
    Equal(url, EdrTray.Program.GetConsoleUrl([$"--console-url={url}"]));
});

Check("redirects do not forward the API key to a different instance", () =>
{
    using var origin = new TcpListener(IPAddress.Loopback, 0);
    using var destination = new TcpListener(IPAddress.Loopback, 0);
    origin.Start();
    destination.Start();
    using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    var targetRequests = 0;
    var target = Task.Run(async () =>
    {
        try
        {
            using var socket = await destination.AcceptTcpClientAsync(cancellation.Token);
            Interlocked.Increment(ref targetRequests);
            using var stream = socket.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        }
        catch (OperationCanceledException) { }
    });
    var source = Task.Run(async () =>
    {
        using var socket = await origin.AcceptTcpClientAsync(cancellation.Token);
        using var stream = socket.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        while (await reader.ReadLineAsync(cancellation.Token) is { Length: > 0 }) { }
        var port = ((IPEndPoint)destination.LocalEndpoint).Port;
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
    });
    try
    {
        using var client = new EdrApiClient($"http://127.0.0.1:{((IPEndPoint)origin.LocalEndpoint).Port}", "private-key");
        Throws<EndpointApiException>(() => client.GetSnapshotAsync(cancellation.Token).GetAwaiter().GetResult());
        Equal(0, Volatile.Read(ref targetRequests));
    }
    finally
    {
        cancellation.Cancel();
        source.GetAwaiter().GetResult();
        target.GetAwaiter().GetResult();
    }
});

Check("no tray outcome claims the device is protected", () =>
{
    foreach (var service in Enum.GetValues<AgentServiceState>())
    {
        foreach (var processPresent in new[] { false, true })
        {
            foreach (var consoleConnected in new[] { false, true })
            {
                var text = ProtectionStatus.Evaluate(service, processPresent, consoleConnected, string.Empty);
                True(!text.Title.Contains("受到保护", StringComparison.Ordinal));
                True(!text.Subtitle.Contains("受到保护", StringComparison.Ordinal));
            }
        }
    }
});

Check("a process named edr does not count as a running agent", () =>
{
    foreach (var consoleConnected in new[] { false, true })
    {
        var notRunning = ProtectionStatus.Evaluate(AgentServiceState.NotRunning, true, consoleConnected, string.Empty);
        Equal(ProtectionLevel.Danger, notRunning.Level);
        Equal("需要检查 EDR 防护", notRunning.Title);
        True(notRunning.Subtitle.Contains("进程名不能证明防护生效", StringComparison.Ordinal));

        var unknown = ProtectionStatus.Evaluate(AgentServiceState.Unknown, true, consoleConnected, string.Empty);
        Equal(ProtectionLevel.Warning, unknown.Level);
        Equal("无法确认 EDR 服务状态", unknown.Title);
    }
});

Check("only a running service with a reachable console is nominal", () =>
{
    Equal(ProtectionLevel.Nominal, ProtectionStatus.Evaluate(AgentServiceState.Running, false, true, string.Empty).Level);
    Equal(ProtectionLevel.Warning, ProtectionStatus.Evaluate(AgentServiceState.Running, false, false, "无法连接管理控制台。").Level);
    Equal(ProtectionLevel.Danger, ProtectionStatus.Evaluate(AgentServiceState.NotRunning, false, true, string.Empty).Level);
    Equal(ProtectionLevel.Warning, ProtectionStatus.Evaluate(AgentServiceState.Unknown, false, true, string.Empty).Level);
});

Check("a running service keeps the connection message without inventing one", () =>
{
    var offline = ProtectionStatus.Evaluate(AgentServiceState.Running, false, false, "无法连接管理控制台。");
    True(offline.Subtitle.EndsWith("无法连接管理控制台。", StringComparison.Ordinal));
    var blank = ProtectionStatus.Evaluate(AgentServiceState.Running, false, false, "  ");
    True(!blank.Subtitle.Contains('；'));
});

Check("service state text names the service result", () =>
{
    Equal("运行中", ProtectionStatus.ServiceStateText(AgentServiceState.Running));
    Equal("未运行", ProtectionStatus.ServiceStateText(AgentServiceState.NotRunning));
    Equal("无法确认", ProtectionStatus.ServiceStateText(AgentServiceState.Unknown));
});

Check("only SERVICE_RUNNING counts as a running service", () =>
{
    Equal(AgentServiceState.Running, AgentServiceProbe.FromStatus(AgentServiceProbe.ServiceRunning));
    foreach (var state in new[]
             {
                 AgentServiceProbe.ServiceStopped, AgentServiceProbe.ServiceStartPending,
                 AgentServiceProbe.ServiceStopPending, AgentServiceProbe.ServiceContinuePending,
                 AgentServiceProbe.ServicePausePending, AgentServiceProbe.ServicePaused
             })
    {
        Equal(AgentServiceState.NotRunning, AgentServiceProbe.FromStatus(state));
    }
    Equal(AgentServiceState.Unknown, AgentServiceProbe.FromStatus(0));
});

Check("the agent service name matches the installer", () => Equal("edr", AgentServiceProbe.AgentServiceName));

Check("the service probe answers for this machine without throwing", () =>
{
    Equal(AgentServiceState.NotRunning, AgentServiceProbe.Query("EdrDoesNotExist-" + Guid.NewGuid().ToString("N")));
    var state = AgentServiceProbe.Query(AgentServiceProbe.AgentServiceName);
    True(Enum.IsDefined(state));
    Console.WriteLine($"INFO agent service state on this machine: {state}");
});

if (failures.Count > 0)
{
    foreach (var failure in failures) Console.Error.WriteLine($"FAIL {failure}");
    return 1;
}

Console.WriteLine("All tray tests passed.");
return 0;

void Check(string name, Action test)
{
    try { test(); Console.WriteLine($"PASS {name}"); }
    catch (Exception exception) { failures.Add($"{name}: {exception.Message}"); }
}

static void Equal<T>(T expected, T actual)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
        throw new InvalidOperationException($"Expected '{expected}', got '{actual}'.");
}

static void True(bool condition)
{
    if (!condition) throw new InvalidOperationException("Expected condition to be true.");
}

static TException Throws<TException>(Action action) where TException : Exception
{
    try { action(); }
    catch (TException exception) { return exception; }
    throw new InvalidOperationException($"Expected {typeof(TException).Name}.");
}
