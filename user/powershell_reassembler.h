#ifndef EDR_POWERSHELL_REASSEMBLER_H
#define EDR_POWERSHELL_REASSEMBLER_H

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#include "event_bus.h"

namespace edr {

struct PowerShellReassemblyConfig {
    bool enabled = false;
    uint32_t maxFragments = 64;
    uint32_t maxAssembledBytes = 1024 * 1024;
    uint32_t stateCapacity = 256;
    uint32_t maxBufferedBytes = 32 * 1024 * 1024;
    uint32_t timeoutSeconds = 30;
};

class PowerShellReassembler {
public:
    using Clock = std::function<uint64_t()>;
    using Hasher = std::function<std::string(const std::string&)>;

    PowerShellReassembler(PowerShellReassemblyConfig config, Clock clock,
                          Hasher hasher = {});
    ~PowerShellReassembler();
    std::vector<Event> Accept(Event event);
    std::vector<Event> FlushExpired();
    std::vector<Event> FlushAll();

private:
    class State;
    std::unique_ptr<State> m_state;
};

} // namespace edr

#endif /* EDR_POWERSHELL_REASSEMBLER_H */
