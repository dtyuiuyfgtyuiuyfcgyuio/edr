/*
 * collector_listener.h - TCP/UDP listening-port monitoring collector.
 *
 * Polls the listening TCP/UDP tables and emits NET_LISTENER events when a
 * port starts or stops listening. Detects backdoors and C2 listeners
 * (MITRE T1071.001).
 */
#ifndef EDR_COLLECTOR_LISTENER_H
#define EDR_COLLECTOR_LISTENER_H

#include <cstdint>

namespace edr {

class ICollector;

ICollector* CreateListenerCollector(uint32_t pollMs);

} // namespace edr

#endif /* EDR_COLLECTOR_LISTENER_H */
