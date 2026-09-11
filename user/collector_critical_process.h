/*
 * collector_critical_process.h - Critical security process protection.
 *
 * Polls for configured critical processes (e.g. Windows Defender) and emits
 * CRITICAL_PROCESS events when a protected process disappears. Detects
 * security tool tampering / defense evasion (MITRE T1562.001).
 */
#ifndef EDR_COLLECTOR_CRITICAL_PROCESS_H
#define EDR_COLLECTOR_CRITICAL_PROCESS_H

#include <string>
#include <vector>

namespace edr {

class ICollector;

ICollector* CreateCriticalProcessCollector(
    uint32_t pollMs, uint32_t missingThreshold,
    const std::vector<std::string>& protectedImages);

} // namespace edr

#endif /* EDR_COLLECTOR_CRITICAL_PROCESS_H */
