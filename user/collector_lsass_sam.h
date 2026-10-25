/*
 * collector_lsass_sam.h - LSASS process-handle observation collector.
 *
 * Observes processes that hold a live handle to the current lsass.exe process
 * with PROCESS_VM_READ. The event describes the handle and its access rights;
 * it does not assert that the collector or source process read LSASS memory.
 * This collector does not read SAM or SECURITY hive files.
 */
#ifndef EDR_COLLECTOR_LsassSam_H
#define EDR_COLLECTOR_LsassSam_H

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace edr {

class ICollector;

struct LsassHandleProcessRecord {
    uint32_t pid = 0;
    std::wstring imageName;
};

enum class LsassObjectCompareResult { Same, Different, Unavailable };

/* Narrow dependency seam used by the production collector and its integration
 * tests. Native factory callers continue to use the original two-argument API. */
struct LsassSamCollectorDependencies {
    std::function<bool(std::vector<LsassHandleProcessRecord>&, uint32_t&)>
        readProcessList;
    std::function<bool(std::vector<unsigned char>&, size_t&)>
        captureHandleSnapshot;
    std::function<std::uintptr_t(uint32_t, uint32_t)> openProcess;
    std::function<void(std::uintptr_t)> closeHandle;
    std::function<bool(std::uintptr_t, std::uintptr_t, std::uintptr_t&)>
        duplicateSameAccess;
    std::function<bool(std::uintptr_t, uint32_t&)> queryGrantedAccess;
    std::function<bool(std::uintptr_t, uint64_t&)> queryProcessStartTime;
    std::function<std::string(std::uintptr_t)> queryProcessImage;
    std::function<bool()> compareObjectsAvailable;
    std::function<LsassObjectCompareResult(std::uintptr_t, std::uintptr_t)>
        compareObjects;
    std::function<uint32_t()> currentProcessId;
    std::function<uint64_t()> wallClock100ns;
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
};

ICollector* CreateLsassSamCollector(uint32_t pollMs, uint32_t dedupMs);
ICollector* CreateLsassSamCollector(
    uint32_t pollMs, uint32_t dedupMs,
    LsassSamCollectorDependencies dependencies);

} // namespace edr

#endif /* EDR_COLLECTOR_LsassSam_H */
