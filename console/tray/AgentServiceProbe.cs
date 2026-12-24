using System.Runtime.InteropServices;

namespace EdrTray;

/// <summary>Reads the EDR Agent service state from the Service Control Manager.</summary>
internal static class AgentServiceProbe
{
    public const string AgentServiceName = "edr";

    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ErrorServiceDoesNotExist = 1060;

    public const uint ServiceStopped = 0x00000001;
    public const uint ServiceStartPending = 0x00000002;
    public const uint ServiceStopPending = 0x00000003;
    public const uint ServiceRunning = 0x00000010;
    public const uint ServiceContinuePending = 0x00000005;
    public const uint ServicePausePending = 0x00000006;
    public const uint ServicePaused = 0x00000007;

    public static AgentServiceState Query(string serviceName)
    {
        var manager = OpenSCManagerW(null, null, ScManagerConnect);
        if (manager == IntPtr.Zero)
        {
            return AgentServiceState.Unknown;
        }

        try
        {
            var service = OpenServiceW(manager, serviceName, ServiceQueryStatus);
            if (service == IntPtr.Zero)
            {
                // Only "service does not exist" is a definite answer; access denied and
                // other failures leave the state unknown.
                return Marshal.GetLastWin32Error() == ErrorServiceDoesNotExist
                    ? AgentServiceState.NotRunning
                    : AgentServiceState.Unknown;
            }

            try
            {
                return QueryServiceStatus(service, out var status)
                    ? FromStatus(status.CurrentState)
                    : AgentServiceState.Unknown;
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    public static AgentServiceState FromStatus(uint currentState)
    {
        // Starting, stopping and paused are all reported as not running: the agent is not
        // processing events in those states.
        return currentState switch
        {
            ServiceRunning => AgentServiceState.Running,
            ServiceStopped or ServiceStartPending or ServiceStopPending or ServiceContinuePending
                or ServicePausePending or ServicePaused => AgentServiceState.NotRunning,
            _ => AgentServiceState.Unknown
        };
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr OpenServiceW(IntPtr serviceManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
