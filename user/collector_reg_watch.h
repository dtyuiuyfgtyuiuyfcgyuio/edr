#ifndef EDR_COLLECTOR_REG_WATCH_H
#define EDR_COLLECTOR_REG_WATCH_H

#include <windows.h>

#include <map>
#include <string>
#include <vector>

namespace edr {

using RegistrySnapshot = std::map<std::string, std::string>;

void ReadRegistrySnapshotValues(HKEY key, const std::string& prefix,
                                 const std::vector<std::wstring>& valueFilter,
                                 RegistrySnapshot& out);

/* Static watcher target shape, exposed so tests can align rule coverage
 * with the exact keys/values the collector monitors. */
struct RegWatchTargetSummary {
    std::string prefix;                   /* UTF-8 registry path prefix */
    std::vector<std::string> valueNames;  /* UTF-8; empty = unfiltered */
    bool watchSubtree = false;
};

const std::vector<RegWatchTargetSummary>& RegWatchTargetSummaries();

} // namespace edr

#endif
