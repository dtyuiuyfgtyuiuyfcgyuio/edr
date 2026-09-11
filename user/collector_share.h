/*
 * collector_share.h - SMB network share monitoring collector.
 *
 * Polls the local share list (NetShareEnum) and emits SHARE_CHANGE events
 * when shares are added, removed, or modified. Detects lateral movement
 * preparation / data staging via new shares (MITRE T1021.002).
 */
#ifndef EDR_COLLECTOR_SHARE_H
#define EDR_COLLECTOR_SHARE_H

#include <cstdint>

namespace edr {

class ICollector;

ICollector* CreateShareCollector(uint32_t pollMs);

} // namespace edr

#endif /* EDR_COLLECTOR_SHARE_H */
