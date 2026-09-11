/*
 * collector_listener.cpp - TCP/UDP listening-port monitoring collector.
 *
 * Every pollMs the collector snapshots all IPv4 listeners
 * (GetExtendedTcpTable with TCP_TABLE_OWNER_PID_LISTENER plus
 * GetExtendedUdpTable) and diffs against the previous snapshot. New
 * listeners emit NET_LISTENER(added); listeners that disappear emit
 * NET_LISTENER(removed). Each event carries the bind address, port,
 * protocol, owning PID, and (when available) the owning image path.
 *
 * Deduplication is left to the shared SemanticDeduplicator, keyed on
 * address+port+protocol+pid+action.
 */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

#include <atomic>
#include <cstdio>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "collector.h"
#include "collector_listener.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

struct Listener {
    uint32_t localIp;   /* network byte order as returned by the API */
    uint16_t localPort; /* host byte order */
    uint32_t pid;
    bool udp;

    bool operator<(const Listener& o) const {
        if (localIp != o.localIp) return localIp < o.localIp;
        if (localPort != o.localPort) return localPort < o.localPort;
        if (pid != o.pid) return pid < o.pid;
        return udp < o.udp;
    }
};

std::string IpToString(uint32_t networkOrderIp) {
    uint32_t host = ntohl(networkOrderIp);
    if (host == 0) {
        return "*"; /* wildcard bind */
    }
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (host >> 24) & 0xFF, (host >> 16) & 0xFF,
                  (host >> 8) & 0xFF, host & 0xFF);
    return buf;
}

std::string ImageForPid(uint32_t pid) {
    if (pid == 0) {
        return std::string();
    }
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (p == nullptr) {
        return std::string();
    }
    wchar_t path[MAX_PATH];
    DWORD size = (DWORD)std::size(path);
    std::string out;
    if (QueryFullProcessImageNameW(p, 0, path, &size)) {
        out = WideToUtf8(path, size);
    }
    CloseHandle(p);
    return out;
}

} // namespace

class ListenerCollector : public ICollector {
public:
    explicit ListenerCollector(uint32_t pollMs) : m_pollMs(pollMs) {}
    ~ListenerCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&ListenerCollector::Run, this);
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
                "[edr-listener] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    std::set<Listener> Snapshot() {
        std::set<Listener> result;

        DWORD size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET,
                                    TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR) {
                auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const MIB_TCPROW_OWNER_PID& row = table->table[i];
                    Listener li;
                    li.localIp = row.dwLocalAddr;
                    li.localPort = ntohs((u_short)row.dwLocalPort);
                    li.pid = row.dwOwningPid;
                    li.udp = false;
                    result.insert(li);
                }
            }
        }

        size = 0;
        GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET,
                            UDP_TABLE_OWNER_PID, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET,
                                    UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                auto* table = (MIB_UDPTABLE_OWNER_PID*)buf.data();
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const MIB_UDPROW_OWNER_PID& row = table->table[i];
                    Listener li;
                    li.localIp = row.dwLocalAddr;
                    li.localPort = ntohs((u_short)row.dwLocalPort);
                    li.pid = row.dwOwningPid;
                    li.udp = true;
                    result.insert(li);
                }
            }
        }
        return result;
    }

    void Emit(const Listener& listener, const char* action) {
        Event ev;
        ev.type = EDR_EVT_NET_LISTENER;
        ev.pid = listener.pid;
        ev.source = "listener_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "NET_LISTENER";
        ev.fields[field::kListenerAction] = action;
        ev.fields[field::kListenerIp] = IpToString(listener.localIp);
        ev.fields[field::kListenerPort] = std::to_string(listener.localPort);
        ev.fields[field::kListenerProtocol] = listener.udp ? "udp" : "tcp";
        ev.fields[field::kListenerPid] = std::to_string(listener.pid);
        std::string image = ImageForPid(listener.pid);
        if (!image.empty()) {
            ev.fields[field::kListenerProcess] = image;
        }
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        std::set<Listener> previous = Snapshot(); /* baseline: no burst */
        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) break;
            std::set<Listener> current = Snapshot();
            for (const Listener& li : current) {
                if (previous.count(li) == 0) {
                    Emit(li, "added");
                }
            }
            for (const Listener& li : previous) {
                if (current.count(li) == 0) {
                    Emit(li, "removed");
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

ICollector* CreateListenerCollector(uint32_t pollMs) {
    return new ListenerCollector(pollMs);
}

} // namespace edr
