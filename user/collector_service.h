/*
 * collector_service.h - Windows service change monitoring collector.
 *
 * Polls the service control manager database and emits SERVICE_CHANGE
 * events when services are added, removed, or modified. Detects service
 * persistence (MITRE T1543.003).
 */
#ifndef EDR_COLLECTOR_SERVICE_H
#define EDR_COLLECTOR_SERVICE_H

#include <cstdint>

namespace edr {

class ICollector;

ICollector* CreateServiceCollector(uint32_t pollMs);

} // namespace edr

#endif /* EDR_COLLECTOR_SERVICE_H */
