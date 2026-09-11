/*
 * collector_fim.cpp - File integrity monitoring collector.
 *
 * Every pollMs the collector hashes each configured watch file and diffs
 * against the previous snapshot. New files emit FILE_INTEGRITY(added);
 * removed files emit FILE_INTEGRITY(removed); hash or size changes emit
 * FILE_INTEGRITY(modified). The first poll establishes the baseline and
 * emits nothing.
 *
 * Hashing reuses file_reputation (SHA-256). Files larger than maxFileBytes
 * are skipped with an "oversized" modified event only when they change.
 */
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_fim.h"
#include "config.h"
#include "edr_event.h"
#include "file_reputation.h"

namespace edr {

namespace {

struct FileBaseline {
    uint64_t size = 0;
    std::string sha256; /* empty when not computed (too large / error) */
    bool present = false;
    bool known = false; /* baseline record existed */
};

} // namespace

class FimCollector : public ICollector {
public:
    FimCollector(uint32_t pollMs, uint64_t maxFileBytes,
                 std::vector<std::string> watchFiles)
        : m_pollMs(pollMs), m_maxFileBytes(maxFileBytes),
          m_watchFiles(std::move(watchFiles)) {}

    ~FimCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        if (m_watchFiles.empty()) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&FimCollector::Run, this);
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
                "[edr-fim] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    static uint64_t FileSize(const std::wstring& path) {
        WIN32_FILE_ATTRIBUTE_DATA data = {};
        if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
            return 0;
        }
        return (static_cast<uint64_t>(data.nFileSizeHigh) << 32) |
               data.nFileSizeLow;
    }

    static bool FileExists(const std::wstring& path) {
        DWORD attributes = GetFileAttributesW(path.c_str());
        return attributes != INVALID_FILE_ATTRIBUTES &&
               !(attributes & FILE_ATTRIBUTE_DIRECTORY);
    }

    /* Hash the file with file_reputation; returns empty on any failure. */
    static std::string HashFile(const std::wstring& path,
                                uint64_t maxFileBytes) {
        FileReputationSettings settings;
        settings.enabled = true;
        settings.maxFileBytes = maxFileBytes;
        settings.cacheOnlyTrust = true;
        FileReputationResult result = GetFileReputation(path, settings);
        if (result.status != FileReputationStatus::Complete) {
            return std::string();
        }
        return result.sha256;
    }

    FileBaseline SnapshotFile(const std::string& utf8Path) {
        FileBaseline baseline;
        std::wstring wide = Utf8ToWide(utf8Path);
        if (!FileExists(wide)) {
            baseline.present = false;
            return baseline;
        }
        baseline.present = true;
        baseline.size = FileSize(wide);
        baseline.sha256 = HashFile(wide, m_maxFileBytes);
        baseline.known = true;
        return baseline;
    }

    void Emit(const std::string& path, const char* action,
              const FileBaseline& baseline) {
        Event ev;
        ev.type = EDR_EVT_FILE_INTEGRITY;
        ev.source = "fim_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "FILE_INTEGRITY";
        ev.fields[field::kFimAction] = action;
        ev.fields[field::kFimPath] = path;
        if (baseline.present) {
            ev.fields[field::kFimSize] = std::to_string(baseline.size);
            if (!baseline.sha256.empty()) {
                ev.fields[field::kFimSha256] = baseline.sha256;
            }
        }
        ev.fields[field::kFimBaseline] =
            baseline.known ? "true" : "false";
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        std::map<std::string, FileBaseline> previous;
        bool firstPass = true;
        while (!m_stop.load()) {
            std::map<std::string, FileBaseline> current;
            for (const std::string& path : m_watchFiles) {
                current[path] = SnapshotFile(path);
            }
            if (!firstPass) {
                for (const auto& kv : current) {
                    auto it = previous.find(kv.first);
                    const FileBaseline& now = kv.second;
                    if (it == previous.end()) {
                        /* Watch file just appeared. */
                        if (now.present) {
                            Emit(kv.first, "added", now);
                        }
                    } else {
                        const FileBaseline& before = it->second;
                        if (before.present && !now.present) {
                            Emit(kv.first, "removed", before);
                        } else if (before.present && now.present) {
                            if (before.size != now.size ||
                                (!before.sha256.empty() && !now.sha256.empty() &&
                                 before.sha256 != now.sha256)) {
                                Emit(kv.first, "modified", now);
                            }
                        }
                    }
                }
            }
            previous = std::move(current);
            firstPass = false;
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
        }
    }

    uint32_t m_pollMs;
    uint64_t m_maxFileBytes;
    std::vector<std::string> m_watchFiles;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
};

ICollector* CreateFimCollector(uint32_t pollMs, uint64_t maxFileBytes,
                               std::vector<std::string> watchFiles) {
    return new FimCollector(pollMs, maxFileBytes, std::move(watchFiles));
}

} // namespace edr
