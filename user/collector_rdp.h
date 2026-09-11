/*
 * collector_rdp.h - Terminal Services / RDP session collector.
 *
 * Subscribes to future LocalSessionManager (21/23/24/25) and
 * RemoteConnectionManager (1149) records and emits RDP_SESSION events.
 * Does not enable the channels or replay historical records.
 */
#ifndef EDR_COLLECTOR_RDP_H
#define EDR_COLLECTOR_RDP_H

#include <cstdint>

namespace edr {

class ICollector;

ICollector* CreateRdpCollector(uint32_t queueCapacity, uint32_t workers,
                               uint32_t maxXmlBytes);

} // namespace edr

#endif /* EDR_COLLECTOR_RDP_H */
