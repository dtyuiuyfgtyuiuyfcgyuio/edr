#pragma once
#include "event_bus.h"

namespace edr {
// Names are descriptive. Only merge distinct providers when creation time is exact.
inline std::string ObservationIdentity(const Event& event, const std::string& image) {
    const auto pid = std::to_string(event.pid);
    if (event.pid && event.processStartTime100ns)
        return "start:" + pid + ":" + std::to_string(event.processStartTime100ns);
    const auto scope = std::to_string(event.source.size()) + ":" + event.source + ":" + pid + ":";
    if (!event.processIdentity.empty()) return "id:" + scope + event.processIdentity;
    return "weak:" + scope + image;
}
}
