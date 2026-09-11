/*
 * collector_share.cpp - SMB network share monitoring collector.
 *
 * Every pollMs the collector enumerates local shares (NetShareEnum) and
 * diffs against the previous snapshot. Additions emit SHARE_CHANGE(added);
 * removals emit SHARE_CHANGE(removed); path or remark changes emit
 * SHARE_CHANGE(modified). Each event carries the share name, local path,
 * share type, and remark.
 *
 * Note: only administrative users can enumerate shares; when run without
 * elevation the collector reports that shares are not enumerable and stops.
 */
#include <windows.h>
#include <lmcons.h>
#include <lmerr.h>
#include <lmshare.h>
#include <lmapibuf.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_share.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

std::string ShareTypeName(DWORD type) {
    switch (type) {
    case STYPE_DISKTREE: return "disk";
    case STYPE_PRINTQ: return "print";
    case STYPE_DEVICE: return "device";
    case STYPE_IPC: return "ipc";
    case STYPE_SPECIAL: return "special";
    default: return "other";
    }
}

struct ShareState {
    std::string name;
    std::string path;
    std::string type;
    std::string remark;

    std::string Fingerprint() const {
        return path + "|" + type + "|" + remark;
    }
};

} // namespace

class ShareCollector : public ICollector {
public:
    explicit ShareCollector(uint32_t pollMs) : m_pollMs(pollMs) {}
    ~ShareCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&ShareCollector::Run, this);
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
                "[edr-share] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    std::vector<ShareState> Enumerate() {
        std::vector<ShareState> result;
        DWORD resumeHandle = 0;
        DWORD total = 0;
        DWORD entriesRead = 0;
        LPBYTE buffer = nullptr;
        NET_API_STATUS status = NetShareEnum(nullptr, 502,
            reinterpret_cast<LPBYTE*>(&buffer), MAX_PREFERRED_LENGTH,
            &entriesRead, &total, &resumeHandle);
        if (status != NERR_Success || buffer == nullptr) {
            if (status != NERR_Success) {
                m_errors.fetch_add(1);
                std::fprintf(stderr,
                    "[edr-share] NetShareEnum failed: %lu\n",
                    static_cast<unsigned long>(status));
            }
            return result;
        }
        auto* shares = reinterpret_cast<SHARE_INFO_502*>(buffer);
        for (DWORD i = 0; i < entriesRead; ++i) {
            ShareState state;
            state.name = shares[i].shi502_netname != nullptr
                ? WideToUtf8(shares[i].shi502_netname) : std::string();
            state.path = shares[i].shi502_path != nullptr
                ? WideToUtf8(shares[i].shi502_path) : std::string();
            state.type = ShareTypeName(shares[i].shi502_type);
            state.remark = shares[i].shi502_remark != nullptr
                ? WideToUtf8(shares[i].shi502_remark) : std::string();
            result.push_back(std::move(state));
        }
        NetApiBufferFree(buffer);
        return result;
    }

    void Emit(const ShareState& share, const char* action) {
        Event ev;
        ev.type = EDR_EVT_SHARE_CHANGE;
        ev.source = "share_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "SHARE_CHANGE";
        ev.fields[field::kShareAction] = action;
        ev.fields[field::kShareName] = share.name;
        if (!share.path.empty()) {
            ev.fields[field::kSharePath] = share.path;
        }
        if (!share.type.empty()) {
            ev.fields[field::kShareType] = share.type;
        }
        if (!share.remark.empty()) {
            ev.fields[field::kShareRemark] = share.remark;
        }
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        std::map<std::string, ShareState> previous;
        for (const ShareState& s : Enumerate()) {
            previous[s.name] = s;
        }
        if (previous.empty()) {
            /* Share enumeration failed (likely not elevated). */
            std::fprintf(stderr,
                "[edr-share] no shares enumerated; share monitor disabled\n");
            return;
        }

        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) break;
            std::map<std::string, ShareState> current;
            for (const ShareState& s : Enumerate()) {
                current[s.name] = s;
            }
            for (const auto& kv : current) {
                auto it = previous.find(kv.first);
                if (it == previous.end()) {
                    Emit(kv.second, "added");
                } else if (it->second.Fingerprint() != kv.second.Fingerprint()) {
                    Emit(kv.second, "modified");
                }
            }
            for (const auto& kv : previous) {
                if (current.count(kv.first) == 0) {
                    Emit(kv.second, "removed");
                }
            }
            previous = std::move(current);
        }
    }

    uint32_t m_pollMs;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
};

ICollector* CreateShareCollector(uint32_t pollMs) {
    return new ShareCollector(pollMs);
}

} // namespace edr
