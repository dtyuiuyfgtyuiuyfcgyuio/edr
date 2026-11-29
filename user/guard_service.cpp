#include "guard_service.h"

#include <algorithm>
#include <string>
#include <vector>

namespace edr::guard {

MonitorDecision MonitorPolicy::Observe(const ServiceSnapshot& snapshot,
                                       uint64_t now_ms) {
    switch (snapshot.state) {
    case ServiceState::kRunning:
        m_seen_running = true;
        m_stop_requested = false;
        m_failure_since_ms = 0;
        return {MonitorAction::kIgnore};
    case ServiceState::kStopPending:
        m_stop_requested = true;
        m_failure_since_ms = 0;
        return {MonitorAction::kIgnore};
    case ServiceState::kStartPending:
    case ServiceState::kOther:
        return {MonitorAction::kWaitForScm};
    case ServiceState::kStopped:
        if (!m_seen_running || m_stop_requested ||
            (snapshot.win32_exit_code == 0 && snapshot.service_exit_code == 0)) {
            m_seen_running = false;
            m_failure_since_ms = 0;
            return {MonitorAction::kIgnore};
        }
        if (m_failure_since_ms == 0) m_failure_since_ms = now_ms;
        if (now_ms - m_failure_since_ms < kScmRecoveryGraceMs)
            return {MonitorAction::kWaitForScm};
        if (m_have_attempt && now_ms - m_last_attempt_ms < kStartAttemptBackoffMs)
            return {MonitorAction::kWaitForBackoff};
        size_t active = 0;
        for (size_t i = 0; i < m_attempt_count; ++i) {
            if (now_ms - m_attempts[i] < kAttemptWindowMs) ++active;
        }
        return {active >= kMaxAttemptsPerWindow
                    ? MonitorAction::kWaitForBackoff
                    : MonitorAction::kStart};
    }
    return {MonitorAction::kWaitForScm};
}

void MonitorPolicy::RecordStartAttempt(uint64_t now_ms) {
    std::array<uint64_t, 3> current{};
    size_t count = 0;
    for (size_t i = 0; i < m_attempt_count; ++i) {
        if (now_ms - m_attempts[i] < kAttemptWindowMs)
            current[count++] = m_attempts[i];
    }
    if (count == current.size()) {
        std::move(current.begin() + 1, current.end(), current.begin());
        --count;
    }
    current[count++] = now_ms;
    m_attempts = current;
    m_attempt_count = count;
    m_last_attempt_ms = now_ms;
    m_have_attempt = true;
}

uint32_t MonitorPolicy::NextWakeDelayMs(uint64_t now_ms) const {
    if (m_failure_since_ms == 0) return INFINITE;
    const uint64_t grace_elapsed = now_ms - m_failure_since_ms;
    if (grace_elapsed < kScmRecoveryGraceMs)
        return static_cast<uint32_t>(kScmRecoveryGraceMs - grace_elapsed);
    if (m_have_attempt && now_ms - m_last_attempt_ms < kStartAttemptBackoffMs)
        return static_cast<uint32_t>(kStartAttemptBackoffMs -
                                     (now_ms - m_last_attempt_ms));
    size_t active = 0;
    uint64_t oldest = UINT64_MAX;
    for (size_t i = 0; i < m_attempt_count; ++i) {
        if (now_ms - m_attempts[i] < kAttemptWindowMs) {
            ++active;
            oldest = std::min(oldest, m_attempts[i]);
        }
    }
    if (active >= kMaxAttemptsPerWindow)
        return static_cast<uint32_t>(oldest + kAttemptWindowMs - now_ms);
    return 0;
}

#ifdef _WIN32
namespace {
struct RecoverySnapshot {
    DWORD reset_period = 0;
    std::wstring reboot_message;
    std::wstring command;
    std::vector<SC_ACTION> actions;
    BOOL on_non_crash = FALSE;
};

void ReportError(DWORD value, DWORD* output) {
    if (output) *output = value;
    SetLastError(value);
}

bool QueryFailureActions(SC_HANDLE service, SERVICE_FAILURE_ACTIONSW** actions,
                         std::vector<unsigned char>* storage, DWORD* error) {
    DWORD needed = 0;
    QueryServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS,
                         nullptr, 0, &needed);
    DWORD query_error = GetLastError();
    if (query_error != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
        ReportError(query_error, error);
        return false;
    }
    storage->resize(needed);
    if (!QueryServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS,
                              storage->data(), needed, &needed)) {
        ReportError(GetLastError(), error);
        return false;
    }
    *actions = reinterpret_cast<SERVICE_FAILURE_ACTIONSW*>(storage->data());
    return true;
}

bool QueryRecoverySnapshot(SC_HANDLE service, RecoverySnapshot* result,
                           DWORD* error) {
    std::vector<unsigned char> storage;
    SERVICE_FAILURE_ACTIONSW* config = nullptr;
    if (!QueryFailureActions(service, &config, &storage, error)) return false;
    result->reset_period = config->dwResetPeriod;
    if (config->lpRebootMsg) result->reboot_message = config->lpRebootMsg;
    if (config->lpCommand) result->command = config->lpCommand;
    if (config->cActions && !config->lpsaActions) {
        ReportError(ERROR_INVALID_DATA, error);
        return false;
    }
    if (config->cActions)
        result->actions.assign(config->lpsaActions,
                               config->lpsaActions + config->cActions);

    SERVICE_FAILURE_ACTIONS_FLAG flag{};
    DWORD needed = 0;
    if (!QueryServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            reinterpret_cast<LPBYTE>(&flag), sizeof(flag), &needed)) {
        ReportError(GetLastError(), error);
        return false;
    }
    result->on_non_crash = flag.fFailureActionsOnNonCrashFailures;
    return true;
}

bool ApplyRecoverySnapshot(SC_HANDLE service, const RecoverySnapshot& snapshot,
                           DWORD* error) {
    SERVICE_FAILURE_ACTIONSW config{};
    config.dwResetPeriod = snapshot.reset_period;
    config.lpRebootMsg = snapshot.reboot_message.empty()
                             ? nullptr
                             : const_cast<LPWSTR>(snapshot.reboot_message.c_str());
    config.lpCommand = snapshot.command.empty()
                           ? nullptr
                           : const_cast<LPWSTR>(snapshot.command.c_str());
    config.cActions = static_cast<DWORD>(snapshot.actions.size());
    config.lpsaActions = snapshot.actions.empty()
                             ? nullptr
                             : const_cast<SC_ACTION*>(snapshot.actions.data());
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &config)) {
        ReportError(GetLastError(), error);
        return false;
    }
    SERVICE_FAILURE_ACTIONS_FLAG flag{snapshot.on_non_crash};
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)) {
        ReportError(GetLastError(), error);
        return false;
    }
    return true;
}
} // namespace

bool ConfigureRecoveryPolicy(SC_HANDLE service, DWORD* error) {
    if (!service) {
        ReportError(ERROR_INVALID_HANDLE, error);
        return false;
    }
    SC_ACTION actions[kRecoveryActions.size()]{};
    for (size_t i = 0; i < kRecoveryActions.size(); ++i) {
        actions[i].Type = SC_ACTION_RESTART;
        actions[i].Delay = kRecoveryActions[i].delay_ms;
    }
    SERVICE_FAILURE_ACTIONSW config{};
    config.dwResetPeriod = kRecoveryResetPeriodSeconds;
    config.cActions = static_cast<DWORD>(kRecoveryActions.size());
    config.lpsaActions = actions;
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &config)) {
        ReportError(GetLastError(), error);
        return false;
    }
    SERVICE_FAILURE_ACTIONS_FLAG flag{};
    flag.fFailureActionsOnNonCrashFailures = TRUE;
    if (!ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)) {
        ReportError(GetLastError(), error);
        return false;
    }
    return VerifyRecoveryPolicy(service, error);
}

bool VerifyRecoveryPolicy(SC_HANDLE service, DWORD* error) {
    if (!service) {
        ReportError(ERROR_INVALID_HANDLE, error);
        return false;
    }
    std::vector<unsigned char> storage;
    SERVICE_FAILURE_ACTIONSW* config = nullptr;
    if (!QueryFailureActions(service, &config, &storage, error)) return false;
    if (config->dwResetPeriod != kRecoveryResetPeriodSeconds ||
        config->cActions != kRecoveryActions.size() || !config->lpsaActions) {
        ReportError(ERROR_INVALID_DATA, error);
        return false;
    }
    for (size_t i = 0; i < kRecoveryActions.size(); ++i) {
        if (config->lpsaActions[i].Type != SC_ACTION_RESTART ||
            config->lpsaActions[i].Delay != kRecoveryActions[i].delay_ms) {
            ReportError(ERROR_INVALID_DATA, error);
            return false;
        }
    }
    DWORD needed = 0;
    QueryServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                         nullptr, 0, &needed);
    DWORD query_error = GetLastError();
    if (query_error != ERROR_INSUFFICIENT_BUFFER || needed < sizeof(SERVICE_FAILURE_ACTIONS_FLAG)) {
        ReportError(query_error, error);
        return false;
    }
    SERVICE_FAILURE_ACTIONS_FLAG flag{};
    if (!QueryServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                              reinterpret_cast<LPBYTE>(&flag), sizeof(flag), &needed)) {
        ReportError(GetLastError(), error);
        return false;
    }
    if (!flag.fFailureActionsOnNonCrashFailures) {
        ReportError(ERROR_INVALID_DATA, error);
        return false;
    }
    ReportError(ERROR_SUCCESS, error);
    return true;
}

bool ConfigureRecoveryPoliciesTransactionally(SC_HANDLE first, SC_HANDLE second,
                                               DWORD* error,
                                               DWORD* rollback_error) {
    if (!first || !second) {
        ReportError(ERROR_INVALID_HANDLE, error);
        return false;
    }
    RecoverySnapshot first_before, second_before;
    DWORD failure = ERROR_SUCCESS;
    if (!QueryRecoverySnapshot(first, &first_before, &failure) ||
        !QueryRecoverySnapshot(second, &second_before, &failure)) {
        ReportError(failure, error);
        return false;
    }
    if (ConfigureRecoveryPolicy(first, &failure) && VerifyRecoveryPolicy(first, &failure) &&
        ConfigureRecoveryPolicy(second, &failure) && VerifyRecoveryPolicy(second, &failure)) {
        ReportError(ERROR_SUCCESS, error);
        if (rollback_error) *rollback_error = ERROR_SUCCESS;
        return true;
    }

    DWORD restore_second = ERROR_SUCCESS;
    DWORD restore_first = ERROR_SUCCESS;
    const bool second_ok = ApplyRecoverySnapshot(second, second_before, &restore_second);
    const bool first_ok = ApplyRecoverySnapshot(first, first_before, &restore_first);
    const DWORD restore_failure = !second_ok ? restore_second :
                                  !first_ok ? restore_first : ERROR_SUCCESS;
    if (rollback_error) *rollback_error = restore_failure;
    ReportError(failure, error);
    return false;
}

bool QueryServiceSnapshot(SC_HANDLE service, ServiceSnapshot* snapshot,
                          DWORD* error) {
    if (!service || !snapshot) {
        ReportError(ERROR_INVALID_PARAMETER, error);
        return false;
    }
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes = 0;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                              reinterpret_cast<LPBYTE>(&status), sizeof(status),
                              &bytes)) {
        ReportError(GetLastError(), error);
        return false;
    }
    ServiceState state = ServiceState::kOther;
    switch (status.dwCurrentState) {
    case SERVICE_STOPPED: state = ServiceState::kStopped; break;
    case SERVICE_START_PENDING: state = ServiceState::kStartPending; break;
    case SERVICE_RUNNING: state = ServiceState::kRunning; break;
    case SERVICE_STOP_PENDING: state = ServiceState::kStopPending; break;
    default: break;
    }
    *snapshot = {state, status.dwWin32ExitCode, status.dwServiceSpecificExitCode};
    ReportError(ERROR_SUCCESS, error);
    return true;
}
#endif

} // namespace edr::guard
