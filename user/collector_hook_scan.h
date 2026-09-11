/*
 * collector_hook_scan.h - Periodic hook persistence surface scanner.
 *
 * Complements the live registry watch collector (which covers IFEO
 * Debugger changes in real time) by periodically enumerating the full
 * hook-persistence surface, including keys nobody watches live:
 *   - HKLM ...\Image File Execution Options\<image>\Debugger values
 *   - HKCU  SOFTWARE\Classes\CLSID\<clsid>\InprocServer32|LocalServer32
 *     default values (the COM hijack autorun vector)
 *
 * Each pass diffs against the previous snapshot and emits one
 * EDR_EVT_REG_WRITE event per new or changed value with source
 * "hook_scan". Enumeration is bounded by maxEntries per pass so a huge
 * user hive cannot pin the worker.
 */
#ifndef EDR_COLLECTOR_HOOK_SCAN_H
#define EDR_COLLECTOR_HOOK_SCAN_H

#include <atomic>
#include <cstdint>
#include <map>
#include <string>
#include <thread>

#include "collector.h"

namespace edr {

class EventBus;

class HookScanCollector : public ICollector {
public:
    HookScanCollector(uint32_t pollSeconds, size_t maxEntries);

    ~HookScanCollector() override;

    bool Start(EventBus* bus) override;
    void Stop() override;

private:
    void ScanAndDiff(bool firstPass);
    size_t ScanIfeo(std::map<std::string, std::string>* out) const;
    size_t ScanHkcuCom(std::map<std::string, std::string>* out) const;

    uint32_t m_pollMs;
    size_t m_maxEntries;
    std::map<std::string, std::string> m_baseline;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
};

ICollector* CreateHookScanCollector(uint32_t pollSeconds,
                                    size_t maxEntries);

} // namespace edr

#endif /* EDR_COLLECTOR_HOOK_SCAN_H */
