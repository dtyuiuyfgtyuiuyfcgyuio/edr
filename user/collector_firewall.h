/*
 * collector_firewall.h - Windows Firewall rule monitoring collector.
 *
 * Polls the firewall rule registry store and emits FIREWALL_RULE events
 * when rules are added, removed, or modified. Detects firewall policy
 * tampering / disabling defenses (MITRE T1562.004).
 */
#ifndef EDR_COLLECTOR_FIREWALL_H
#define EDR_COLLECTOR_FIREWALL_H

#include <cstdint>

namespace edr {

class ICollector;

ICollector* CreateFirewallCollector(uint32_t pollMs);

} // namespace edr

#endif /* EDR_COLLECTOR_FIREWALL_H */
