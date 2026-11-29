#include "guard_service.h"

#include <windows.h>

#include <array>
#include <cstdio>
#include <string>

namespace {
constexpr wchar_t kGuardServiceName[] = L"EDR-Guard";
constexpr wchar_t kTargetServiceName[] = L"edr";
constexpr wchar_t kGuardDisplayName[] = L"EDR Recovery Guard";
SERVICE_STATUS_HANDLE g_status_handle = nullptr;
SERVICE_STATUS g_status{};
HANDLE g_stop_event = nullptr;
SRWLOCK g_status_lock = SRWLOCK_INIT;

void Report(DWORD state, DWORD error = NO_ERROR) {
    AcquireSRWLockExclusive(&g_status_lock);
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = error;
    g_status.dwControlsAccepted = state == SERVICE_RUNNING
                                      ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
                                      : 0;
    g_status.dwWaitHint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING
                              ? 10000
                              : 0;
    g_status.dwCheckPoint = (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
                                ? g_status.dwCheckPoint + 1
                                : 0;
    if (g_status_handle) SetServiceStatus(g_status_handle, &g_status);
    ReleaseSRWLockExclusive(&g_status_lock);
}

void Log(WORD type, DWORD event_id, const wchar_t* message) {
    HANDLE source = RegisterEventSourceW(nullptr, kGuardServiceName);
    if (!source) return;
    ReportEventW(source, type, 0, event_id, nullptr, 1, 0, &message, nullptr);
    DeregisterEventSource(source);
}

void WINAPI ControlHandler(DWORD control) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        Report(SERVICE_STOP_PENDING);
        if (g_stop_event) SetEvent(g_stop_event);
    } else if (control == SERVICE_CONTROL_INTERROGATE && g_status_handle) {
        AcquireSRWLockShared(&g_status_lock);
        SetServiceStatus(g_status_handle, &g_status);
        ReleaseSRWLockShared(&g_status_lock);
    }
}

class ScHandle {
public:
    explicit ScHandle(SC_HANDLE value = nullptr) : value_(value) {}
    ~ScHandle() { Close(); }
    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    SC_HANDLE get() const { return value_; }
    void Close() {
        const DWORD error = GetLastError();
        if (value_) { CloseServiceHandle(value_); value_ = nullptr; }
        SetLastError(error);
    }
private:
    SC_HANDLE value_;
};

void CALLBACK ServiceStatusNotification(PVOID parameter) {
    auto* notification = static_cast<SERVICE_NOTIFY_2W*>(parameter);
    *static_cast<bool*>(notification->pContext) = true;
}

bool SubscribeStatusChange(SC_HANDLE service, SERVICE_NOTIFY_2W* notification,
                           bool* delivered, DWORD currentState, DWORD* error) {
    *notification = {};
    notification->dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    notification->pfnNotifyCallback = ServiceStatusNotification;
    notification->pContext = delivered;
    const DWORD rc = NotifyServiceStatusChangeW(service, (
        SERVICE_NOTIFY_STOPPED | SERVICE_NOTIFY_START_PENDING |
        SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_STOP_PENDING |
        SERVICE_NOTIFY_PAUSED | SERVICE_NOTIFY_CONTINUE_PENDING |
        SERVICE_NOTIFY_PAUSE_PENDING) & ~(1u << (currentState - 1)),
        reinterpret_cast<SERVICE_NOTIFYW*>(notification));
    if (rc != ERROR_SUCCESS) {
        if (error) *error = rc;
        return false;
    }
    return true;
}

bool RunMonitor() {
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.get()) return false;
    /* Declared before the service handle so cancellation closes the handle
       before the notification buffer's lifetime ends. */
    SERVICE_NOTIFY_2W notification{};
    bool delivered = false;
    ScHandle target(OpenServiceW(manager.get(), kTargetServiceName,
        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START));
    if (!target.get()) return false;
    DWORD error = ERROR_SUCCESS;
    // Closing the subscription cancels it before its stack buffer is destroyed.
    struct CancelNotification {
        ScHandle& service;
        ~CancelNotification() {
            const DWORD error = GetLastError();
            service.Close();
            while (SleepEx(0, TRUE) == WAIT_IO_COMPLETION) {}
            SetLastError(error);
        }
    } cancel{target};
    edr::guard::MonitorPolicy policy;
    bool pending = false;
    for (;;) {
        if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) return true;
        if (delivered) {
            delivered = false;
            pending = false;
            if (notification.dwNotificationStatus != ERROR_SUCCESS) {
                SetLastError(notification.dwNotificationStatus);
                return false;
            }
        }
        edr::guard::ServiceSnapshot snapshot{};
        if (!edr::guard::QueryServiceSnapshot(target.get(), &snapshot, &error)) {
            Log(EVENTLOG_ERROR_TYPE, 2002, L"Could not query EDR service state");
            SetLastError(error);
            return false;
        }
        if (!pending) {
            SERVICE_STATUS_PROCESS status{};
            DWORD bytes = 0;
            if (!QueryServiceStatusEx(target.get(), SC_STATUS_PROCESS_INFO,
                    reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytes)) return false;
            if (!SubscribeStatusChange(target.get(), &notification, &delivered,
                                       status.dwCurrentState, &error)) {
                SetLastError(error);
                return false;
            }
            pending = true;
            // Requery after arming to cover changes during registration.
            if (!edr::guard::QueryServiceSnapshot(target.get(), &snapshot, &error)) {
                SetLastError(error);
                return false;
            }
        }
        const ULONGLONG now = GetTickCount64();
        if (policy.Observe(snapshot, now).action == edr::guard::MonitorAction::kStart) {
            policy.RecordStartAttempt(now);
            if (StartServiceW(target.get(), 0, nullptr)) {
                Log(EVENTLOG_WARNING_TYPE, 2003, L"EDR service restart requested by guard");
            } else {
                error = GetLastError();
                if (error != ERROR_SERVICE_ALREADY_RUNNING &&
                    error != ERROR_SERVICE_CANNOT_ACCEPT_CTRL &&
                    error != ERROR_SERVICE_REQUEST_TIMEOUT) {
                    // Keep the same monitor and its retry budget on start failure.
                    Log(EVENTLOG_ERROR_TYPE, 2004, L"EDR service restart request failed");
                }
            }
        }
        const DWORD wait = WaitForSingleObjectEx(g_stop_event, 1000, TRUE);
        if (wait == WAIT_OBJECT_0) return true;
        if (wait == WAIT_FAILED) return false;
    }
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_status_handle = RegisterServiceCtrlHandlerW(kGuardServiceName, ControlHandler);
    if (!g_status_handle) return;
    g_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stop_event) {
        Report(SERVICE_STOPPED, GetLastError());
        return;
    }
    Report(SERVICE_START_PENDING);
    Log(EVENTLOG_INFORMATION_TYPE, 2000, L"EDR recovery guard starting");
    Report(SERVICE_RUNNING);
    const bool ok = RunMonitor();
    const DWORD error = ok ? NO_ERROR : GetLastError();
    Log(ok ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_ERROR_TYPE, 2005,
        ok ? L"EDR recovery guard stopped" : L"EDR recovery guard failed");
    CloseHandle(g_stop_event);
    g_stop_event = nullptr;
    Report(SERVICE_STOPPED, error);
}

std::wstring Quote(const std::wstring& value) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t ch : value) {
        if (ch == L'\\') { ++slashes; continue; }
        if (ch == L'\"') {
            result.append(slashes * 2 + 1, L'\\');
            result.push_back(ch);
            slashes = 0;
            continue;
        }
        result.append(slashes, L'\\');
        slashes = 0;
        result.push_back(ch);
    }
    result.append(slashes * 2, L'\\');
    result.push_back(L'\"');
    return result;
}

bool InstallService() {
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE));
    if (!manager.get()) return false;
    wchar_t module[32768]{};
    const DWORD length = GetModuleFileNameW(nullptr, module, static_cast<DWORD>(std::size(module)));
    if (length == 0 || length >= std::size(module)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return false;
    }
    std::wstring command = Quote(std::wstring(module, length)) + L" --service";
    ScHandle service(CreateServiceW(manager.get(), kGuardServiceName, kGuardDisplayName,
        SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS |
            SERVICE_START | SERVICE_STOP | DELETE,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        command.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr));
    if (!service.get()) return false;
    SERVICE_DESCRIPTIONW description{const_cast<LPWSTR>(
        L"Restarts the EDR agent after an unexpected service failure")};
    DWORD error = ERROR_SUCCESS;
    if (!ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_DESCRIPTION, &description)) {
        error = GetLastError();
        DeleteService(service.get());
        SetLastError(error);
        return false;
    }
    if (!edr::guard::ConfigureRecoveryPolicy(service.get(), &error)) {
        DeleteService(service.get());
        SetLastError(error);
        return false;
    }
    return true;
}

bool StopAndDeleteService() {
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.get()) return false;
    ScHandle service(OpenServiceW(manager.get(), kGuardServiceName,
        SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE));
    if (!service.get()) return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    SERVICE_STATUS status{};
    ControlService(service.get(), SERVICE_CONTROL_STOP, &status);
    for (unsigned i = 0; i < 30; ++i) {
        SERVICE_STATUS_PROCESS process{};
        DWORD bytes = 0;
        if (!QueryServiceStatusEx(service.get(), SC_STATUS_PROCESS_INFO,
                reinterpret_cast<LPBYTE>(&process), sizeof(process), &bytes)) return false;
        if (process.dwCurrentState == SERVICE_STOPPED) return DeleteService(service.get()) != FALSE;
        Sleep(500);
    }
    SetLastError(ERROR_SERVICE_REQUEST_TIMEOUT);
    return false;
}

bool ConfigureBothServices() {
    ScHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!manager.get()) {
        std::fwprintf(stderr, L"OpenSCManagerW failed: %lu\n", GetLastError());
        return false;
    }
    constexpr DWORD access = SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_START;
    ScHandle agent(OpenServiceW(manager.get(), kTargetServiceName, access));
    if (!agent.get()) {
        std::fwprintf(stderr, L"OpenServiceW(edr) failed: %lu\n", GetLastError());
        return false;
    }
    ScHandle guard(OpenServiceW(manager.get(), kGuardServiceName, access));
    if (!guard.get()) {
        std::fwprintf(stderr, L"OpenServiceW(EDR-Guard) failed: %lu\n", GetLastError());
        return false;
    }
    DWORD error = ERROR_SUCCESS;
    DWORD rollback_error = ERROR_SUCCESS;
    if (!edr::guard::ConfigureRecoveryPoliciesTransactionally(
            agent.get(), guard.get(), &error, &rollback_error)) {
        std::fwprintf(stderr, L"Recovery policy update failed: %lu", error);
        if (rollback_error != ERROR_SUCCESS)
            std::fwprintf(stderr, L"; rollback also failed: %lu", rollback_error);
        std::fwprintf(stderr, L"\n");
        return false;
    }
    return true;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && wcscmp(argv[1], L"--install-service") == 0)
        return InstallService() ? 0 : 1;
    if (argc == 2 && wcscmp(argv[1], L"--uninstall-service") == 0)
        return StopAndDeleteService() ? 0 : 1;
    if (argc == 2 && wcscmp(argv[1], L"--configure-recovery") == 0)
        return ConfigureBothServices() ? 0 : 1;
    if (argc == 2 && wcscmp(argv[1], L"--service") == 0) {
        SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(kGuardServiceName), ServiceMain},
                                         {nullptr, nullptr}};
        return StartServiceCtrlDispatcherW(table) ? 0 : 1;
    }
    std::fwprintf(stderr, L"usage: edr_guard.exe --install-service | --uninstall-service | --configure-recovery\n");
    return 2;
}
