/*
 * collector.h - Collector interface. Each collector owns its own worker
 * thread(s) and pushes normalized events into the EventBus.
 */
#ifndef EDR_COLLECTOR_H
#define EDR_COLLECTOR_H

#include "event_bus.h"

namespace edr {

class ICollector {
public:
    virtual ~ICollector() = default;
    virtual bool Start(EventBus* bus) = 0; /* false = unavailable, degraded */
    virtual void Stop() = 0;
};

} // namespace edr

#endif /* EDR_COLLECTOR_H */
