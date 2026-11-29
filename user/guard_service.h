#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#ifdef _WIN32
#include <windows.h>
#endif

namespace edr::guard {

enum class RecoveryActionKind { kRestart };
struct RecoveryAction {
    RecoveryActionKind kind;
    uint32_t delay_ms;
};

/* Shared SCM recovery policy for the agent and its independent guard. */
inline constexpr std::array<RecoveryAction, 3> kRecoveryActions{{
    {RecoveryActionKind::kRestart, 5000},
    {RecoveryActionKind::kRestart, 15000},
    {RecoveryActionKind::kRestart, 60000},
}};
inline constexpr uint32_t kRecoveryResetPeriodSeconds = 86400;

enum class ServiceState { kStopped, kStartPending, kRunning, kStopPending, kOther };
enum class MonitorAction { kIgnore, kWaitForScm, kWaitForBackoff, kStart };
struct ServiceSnapshot {
    ServiceState state;
    uint32_t win32_exit_code;
    uint32_t service_exit_code = 0;
};
struct MonitorDecision {
    MonitorAction action;
};

/*
 * Does not start a service on initial observation. It only repairs a service
 * that this guard observed running and then observed fail with a nonzero exit.
 * STOP_PENDING and clean STOPPED both suppress recovery.
 */
class MonitorPolicy {
public:
    MonitorDecision Observe(const ServiceSnapshot& snapshot, uint64_t now_ms);
    void RecordStartAttempt(uint64_t now_ms);
    uint32_t NextWakeDelayMs(uint64_t now_ms) const;

private:
    bool m_seen_running = false;
    bool m_stop_requested = false;
    uint64_t m_failure_since_ms = 0;
    uint64_t m_last_attempt_ms = 0;
    bool m_have_attempt = false;
    std::array<uint64_t, 3> m_attempts{};
    size_t m_attempt_count = 0;
};

/* Exceeds the last SCM recovery delay (60s) with scheduling margin. */
inline constexpr uint64_t kScmRecoveryGraceMs = 90000;
inline constexpr uint64_t kStartAttemptBackoffMs = 5000;
inline constexpr uint64_t kAttemptWindowMs = 600000;
inline constexpr size_t kMaxAttemptsPerWindow = 3;

#ifdef _WIN32
bool ConfigureRecoveryPolicy(SC_HANDLE service, DWORD* error = nullptr);
bool VerifyRecoveryPolicy(SC_HANDLE service, DWORD* error = nullptr);
bool ConfigureRecoveryPoliciesTransactionally(SC_HANDLE first, SC_HANDLE second,
                                               DWORD* error = nullptr,
                                               DWORD* rollback_error = nullptr);
bool QueryServiceSnapshot(SC_HANDLE service, ServiceSnapshot* snapshot,
                          DWORD* error = nullptr);
#endif

} // namespace edr::guard
