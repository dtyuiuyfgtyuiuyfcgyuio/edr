#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <utility>

namespace edr {

// Owned by the fetch worker. Only the health counters are read concurrently.
class DriverPolicySession {
public:
    explicit DriverPolicySession(std::function<bool()> publish)
        : publish_(std::move(publish)) {}

    void Connected() noexcept {
        confirmed_.store(false);
        retryAt_ = 0;
        connected_.store(true);
    }
    void Disconnected() noexcept {
        confirmed_.store(false);
        connected_.store(false);
    }
    void Poll(uint64_t now) noexcept {
        if (!connected_.load() || !publish_ || confirmed_.load() || now < retryAt_) return;
        bool accepted = false;
        try { accepted = publish_(); } catch (...) { accepted = false; }
        confirmed_.store(accepted);
        if (!accepted) {
            ++errors_;
            retryAt_ = now + 30000;
        }
    }
    bool IsConnected() const noexcept { return connected_.load(); }
    bool Confirmed() const noexcept { return confirmed_.load(); }
    uint64_t Errors() const noexcept { return errors_.load(); }

private:
    std::function<bool()> publish_;
    uint64_t retryAt_ = 0;
    std::atomic<bool> connected_{false};
    std::atomic<bool> confirmed_{false};
    std::atomic<uint64_t> errors_{0};
};
} // namespace edr
