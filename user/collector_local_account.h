/*
 * collector_local_account.h - Local user account / group membership monitor.
 *
 * Polls local users (NetUserEnum) and a configured set of local groups
 * (NetLocalGroupGetMembers) and emits LOCAL_ACCOUNT events when accounts
 * are added/removed/modified or group membership changes. Detects account
 * creation (T1136) and account manipulation (T1098) without relying on
 * the Windows Security log.
 */
#ifndef EDR_COLLECTOR_LOCAL_ACCOUNT_H
#define EDR_COLLECTOR_LOCAL_ACCOUNT_H

#include <cstdint>
#include <string>
#include <vector>

namespace edr {

class ICollector;

ICollector* CreateLocalAccountCollector(
    uint32_t pollMs, const std::vector<std::string>& watchGroups);

} // namespace edr

#endif /* EDR_COLLECTOR_LOCAL_ACCOUNT_H */
