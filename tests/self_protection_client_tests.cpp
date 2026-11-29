#include "self_protection_client.h"

#include <atomic>
#include <cassert>
#include <chrono>
#include <thread>

namespace {
bool WaitForHealthy(edr::SelfProtectionClient& client) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < deadline) {
        if (client.Snapshot().healthy) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}
bool WaitForFirstFailure(edr::SelfProtectionClient& client) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto state = client.Snapshot();
        if (state.attempted && !state.healthy) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return false;
}
}

int main() {
    std::atomic<unsigned> calls{0};
    edr::SelfProtectionClient client(std::chrono::milliseconds(20));
    const bool started = client.Start([&calls] {
        const unsigned call = ++calls;
        if (call == 1) {
            return edr::SelfProtectionSnapshot{true, false, false, false,
                                               ERROR_SERVICE_NOT_ACTIVE};
        }
        return edr::SelfProtectionSnapshot{true, true, true, true, ERROR_SUCCESS};
    });
    assert(started);
    assert(!client.Start([] { return edr::SelfProtectionSnapshot{}; }));
    assert(WaitForFirstFailure(client));
    const auto failed = client.Snapshot();
    assert(failed.attempted && !failed.healthy);
    assert(failed.error == ERROR_SERVICE_NOT_ACTIVE);
    assert(WaitForHealthy(client));
    const auto healthy = client.Snapshot();
    assert(healthy.attempted && healthy.healthy);
    assert(healthy.callback_registered && healthy.current_process_protected);
    assert(healthy.error == ERROR_SUCCESS);
    assert(calls.load() >= 2);

    const auto stop_start = std::chrono::steady_clock::now();
    client.Stop();
    assert(std::chrono::steady_clock::now() - stop_start < std::chrono::milliseconds(250));
    const unsigned after_stop = calls.load();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    assert(calls.load() == after_stop);
}
