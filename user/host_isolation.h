#pragma once
#ifndef EDR_HOST_ISOLATION_H
#define EDR_HOST_ISOLATION_H

#include <cstdint>
#include <string>
#include <mutex>

namespace edr {

struct HostIsolationStatus {
    bool known = false;
    bool isolated = false;
    std::string error;
    std::string managementIp;
    std::string allowedPorts;
    uint64_t isolatedSinceMs = 0;
    uint64_t elapsedMs = 0;
};

enum class HostIsolationChange { Confirmed, Rejected, Unknown };

class HostIsolationController {
public:
    static bool ValidateIsolationParameters(const std::string& managementIp,
                                            const std::string& allowedPorts,
                                            std::string& error);

    /* Enter isolation mode and confirm the committed state from WFP. */
    HostIsolationChange EnableIsolation(const std::string& managementIp,
                                        const std::string& allowedPorts,
                                        std::string& error);

    /* Exit isolation mode and restore original firewall rules. */
    HostIsolationChange DisableIsolation(std::string& error);

    /* Check if currently in isolation mode. */
    bool Isolated() const { return GetStatus().isolated; }

    /* Return a thread-safe snapshot of controller state. */
    HostIsolationStatus GetStatus() const;

    /* Get isolation status as JSON string for reporting. */
    std::string GetStatusJson() const;

private:
    mutable std::mutex m_mutex;
};

} // namespace edr

#endif /* EDR_HOST_ISOLATION_H */
