/*
 * collector_critical_process.cpp - Critical security process protection.
 *
 * Every pollMs the collector scans the process table for the configured
 * protected images (base names such as MsMpEng.exe). If a protected process
 * is missing for `missingThreshold` consecutive polls it emits a
 * CRITICAL_PROCESS event; when it reappears a recovery event is emitted.
 *
 * The threshold avoids false positives during system shutdown or brief
 * process restarts.
 */
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "collector.h"
#include "collector_critical_process.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

std::string BaseName(const std::wstring& path) {
    std::wstring lower = path;
    for (wchar_t& ch : lower) {
        ch = static_cast<wchar_t>(towlower(ch));
    }
    size_t slash = lower.find_last_of(L"\\/");
    std::wstring base = slash == std::wstring::npos ? lower
                                                    : lower.substr(slash + 1);
    return WideToUtf8(base.c_str());
}

} // namespace

class CriticalProcessCollector : public ICollector {
public:
    CriticalProcessCollector(uint32_t pollMs, uint32_t missingThreshold,
                             std::vector<std::string> protectedImages)
        : m_pollMs(pollMs), m_missingThreshold(missingThreshold),
          m_protectedImages(std::move(protectedImages)) {
        for (std::string& image : m_protectedImages) {
            for (char& ch : image) {
                ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            }
        }
    }

    ~CriticalProcessCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        if (m_protectedImages.empty()) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&CriticalProcessCollector::Run, this);
        } catch (...) {
            m_stop.store(true);
            m_bus = nullptr;
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        if (m_thread.joinable()) m_thread.join();
        if (m_emitCount.load() != 0 || m_errors.load() != 0) {
            std::fprintf(stderr,
                "[edr-critical-process] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    std::set<std::string> RunningProtectedImages() {
        std::set<std::string> present;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            m_errors.fetch_add(1);
            return present;
        }
        PROCESSENTRY32W pe = {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                std::string base = BaseName(pe.szExeFile);
                if (std::find(m_protectedImages.begin(),
                              m_protectedImages.end(), base) !=
                    m_protectedImages.end()) {
                    present.insert(std::move(base));
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return present;
    }

    void Emit(const std::string& image, const char* action,
              const char* reason) {
        Event ev;
        ev.type = EDR_EVT_CRITICAL_PROCESS;
        ev.source = "critical_process_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "CRITICAL_PROCESS";
        ev.fields[field::kCriticalProcessAction] = action;
        ev.fields[field::kCriticalProcessImage] = image;
        if (reason != nullptr) {
            ev.fields[field::kCriticalProcessReason] = reason;
        }
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        std::map<std::string, uint32_t> missingCount;
        for (const std::string& image : m_protectedImages) {
            missingCount[image] = 0;
        }
        bool reported = false; /* one outstanding report per image handled below */

        while (!m_stop.load()) {
            std::set<std::string> present = RunningProtectedImages();
            for (const std::string& image : m_protectedImages) {
                if (present.count(image) != 0) {
                    if (missingCount[image] >= m_missingThreshold) {
                        Emit(image, "recovered", "critical process detected again");
                    }
                    missingCount[image] = 0;
                } else {
                    missingCount[image]++;
                    if (missingCount[image] == m_missingThreshold) {
                        Emit(image, "terminated", "critical process missing");
                    }
                }
            }
            (void)reported;
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
        }
    }

    uint32_t m_pollMs;
    uint32_t m_missingThreshold;
    std::vector<std::string> m_protectedImages;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
};

ICollector* CreateCriticalProcessCollector(
    uint32_t pollMs, uint32_t missingThreshold,
    const std::vector<std::string>& protectedImages) {
    return new CriticalProcessCollector(pollMs, missingThreshold,
                                        protectedImages);
}

} // namespace edr
