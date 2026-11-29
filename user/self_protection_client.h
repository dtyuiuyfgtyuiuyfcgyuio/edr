#pragma once

#include <windows.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>

namespace edr {

struct SelfProtectionSnapshot {
    bool attempted = false;
    bool healthy = false;
    bool callback_registered = false;
    bool current_process_protected = false;
    DWORD error = ERROR_IO_PENDING;
};

class SelfProtectionClient {
public:
    using Probe = std::function<SelfProtectionSnapshot()>;

    explicit SelfProtectionClient(
        std::chrono::milliseconds retry_interval = std::chrono::seconds(30));
    ~SelfProtectionClient();
    SelfProtectionClient(const SelfProtectionClient&) = delete;
    SelfProtectionClient& operator=(const SelfProtectionClient&) = delete;

    bool Start(Probe probe = {});
    void Stop() noexcept;
    SelfProtectionSnapshot Snapshot() const noexcept;

private:
    void Run();
    static SelfProtectionSnapshot ProbeDriver();
    void Store(const SelfProtectionSnapshot& snapshot) noexcept;

    const std::chrono::milliseconds m_retryInterval;
    std::atomic<uint64_t> m_packedStatus;
    std::mutex m_mutex;
    std::condition_variable m_wake;
    bool m_stopping = false;
    bool m_started = false;
    Probe m_probe;
    std::thread m_worker;
};

} // namespace edr
