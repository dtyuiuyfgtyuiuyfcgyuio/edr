#include "self_protection_client.h"

#include "../common/edr_ioctl.h"

#include <cwchar>
#include <utility>

namespace edr {
namespace {
constexpr uint64_t kAttempted = 1ull << 0;
constexpr uint64_t kHealthy = 1ull << 1;
constexpr uint64_t kCallbackRegistered = 1ull << 2;
constexpr uint64_t kCurrentProcessProtected = 1ull << 3;
constexpr unsigned kErrorShift = 32;

void LogTransition(const SelfProtectionSnapshot& snapshot) {
    HANDLE source = RegisterEventSourceW(nullptr, L"EDR-Agent-Service");
    if (!source) return;
    wchar_t message[192]{};
    const WORD type = snapshot.healthy ? EVENTLOG_INFORMATION_TYPE
                                       : EVENTLOG_WARNING_TYPE;
    const DWORD event_id = snapshot.healthy ? 1011 : 1010;
    if (snapshot.healthy) {
        std::swprintf(message, sizeof(message) / sizeof(message[0]),
            L"EDR driver self-protection is available (callback=%u, process=%u)",
            snapshot.callback_registered ? 1u : 0u,
            snapshot.current_process_protected ? 1u : 0u);
    } else {
        std::swprintf(message, sizeof(message) / sizeof(message[0]),
            L"EDR driver self-protection probe failed (error=%lu, callback=%u, process=%u)",
            snapshot.error, snapshot.callback_registered ? 1u : 0u,
            snapshot.current_process_protected ? 1u : 0u);
    }
    LPCWSTR strings[] = {message};
    ReportEventW(source, type, 0, event_id, nullptr, 1, 0, strings, nullptr);
    DeregisterEventSource(source);
}
}

SelfProtectionClient::SelfProtectionClient(std::chrono::milliseconds retry_interval)
    : m_retryInterval(retry_interval < std::chrono::milliseconds(1)
                          ? std::chrono::milliseconds(1)
                          : retry_interval),
      m_packedStatus(static_cast<uint64_t>(ERROR_IO_PENDING) << kErrorShift) {}

SelfProtectionClient::~SelfProtectionClient() { Stop(); }

bool SelfProtectionClient::Start(Probe probe) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_started) return false;
    m_started = true;
    m_stopping = false;
    m_probe = probe ? std::move(probe) : Probe(&SelfProtectionClient::ProbeDriver);
    try {
        m_worker = std::thread(&SelfProtectionClient::Run, this);
    } catch (...) {
        m_started = false;
        m_probe = {};
        return false;
    }
    return true;
}

void SelfProtectionClient::Stop() noexcept {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_started) return;
        m_stopping = true;
    }
    m_wake.notify_all();
    if (m_worker.joinable()) m_worker.join();
    std::lock_guard<std::mutex> lock(m_mutex);
    m_probe = {};
}

SelfProtectionSnapshot SelfProtectionClient::Snapshot() const noexcept {
    const uint64_t packed = m_packedStatus.load(std::memory_order_acquire);
    return {
        (packed & kAttempted) != 0,
        (packed & kHealthy) != 0,
        (packed & kCallbackRegistered) != 0,
        (packed & kCurrentProcessProtected) != 0,
        static_cast<DWORD>(packed >> kErrorShift),
    };
}

void SelfProtectionClient::Store(const SelfProtectionSnapshot& snapshot) noexcept {
    uint64_t packed = static_cast<uint64_t>(snapshot.error) << kErrorShift;
    if (snapshot.attempted) packed |= kAttempted;
    if (snapshot.healthy) packed |= kHealthy;
    if (snapshot.callback_registered) packed |= kCallbackRegistered;
    if (snapshot.current_process_protected) packed |= kCurrentProcessProtected;
    const uint64_t previous = m_packedStatus.exchange(packed, std::memory_order_acq_rel);
    const bool changed = previous != packed;
    if (changed && snapshot.attempted) LogTransition(snapshot);
}

void SelfProtectionClient::Run() {
    for (;;) {
        Probe probe;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopping) return;
            probe = m_probe;
        }
        SelfProtectionSnapshot result;
        try {
            result = probe();
        } catch (...) {
            result = {};
            result.attempted = true;
            result.error = ERROR_UNHANDLED_EXCEPTION;
        }
        result.attempted = true;
        result.healthy = result.healthy && result.callback_registered &&
                         result.current_process_protected && result.error == ERROR_SUCCESS;
        Store(result);

        std::unique_lock<std::mutex> lock(m_mutex);
        if (m_wake.wait_for(lock, m_retryInterval, [this] { return m_stopping; }))
            return;
    }
}

SelfProtectionSnapshot SelfProtectionClient::ProbeDriver() {
    SelfProtectionSnapshot result{};
    HANDLE device = CreateFileA(EDR_USERMODE_PATH, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        result.error = GetLastError();
        return result;
    }

    DWORD bytes = 0;
    if (!DeviceIoControl(device, IOCTL_EDR_REGISTER_PROTECTED_PROCESS,
                         nullptr, 0, nullptr, 0, &bytes, nullptr)) {
        result.error = GetLastError();
        CloseHandle(device);
        return result;
    }

    EDR_PROTECTION_STATUS_V1 status{};
    if (!DeviceIoControl(device, IOCTL_EDR_QUERY_PROTECTION,
                         nullptr, 0, &status, sizeof(status), &bytes, nullptr)) {
        result.error = GetLastError();
        CloseHandle(device);
        return result;
    }
    CloseHandle(device);

    if (bytes != sizeof(status) || status.version != EDR_PROTECTION_STATUS_VERSION ||
        status.size != sizeof(status)) {
        result.error = ERROR_INVALID_DATA;
        return result;
    }
    result.callback_registered = status.callback_registered != 0;
    result.current_process_protected = status.current_process_protected != 0;
    result.error = result.callback_registered && result.current_process_protected
                       ? ERROR_SUCCESS
                       : ERROR_SERVICE_NOT_ACTIVE;
    result.healthy = result.error == ERROR_SUCCESS;
    return result;
}

} // namespace edr
