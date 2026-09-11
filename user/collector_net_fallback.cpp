/*
 * collector_net_fallback.cpp - TCP/UDP table polling NET_CONNECT source.
 *
 * Every pollMs (default 5s) snapshots GetExtendedTcpTable /
 * GetExtendedUdpTable and diffs against the previous snapshot; new
 * outbound endpoints are correlated PID -> image name and emitted as
 * NET_CONNECT events. Blind spot (documented in README): connections
 * shorter than one poll interval are missed.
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
#include "config.h"
#include "edr_event.h"

namespace edr {

class NetFallbackCollector : public ICollector {
public:
    explicit NetFallbackCollector(uint32_t pollMs) : m_pollMs(pollMs) {}
    ~NetFallbackCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) {
            return true;
        }
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&NetFallbackCollector::Run, this);
        } catch (...) {
            m_stop.store(true);
            m_bus = nullptr;
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        if (m_thread.joinable()) {
            m_thread.join();
        }
    }

private:
    struct Endpoint {
        uint32_t remoteIp; /* network byte order as returned by the API */
        uint16_t remotePort;
        uint32_t pid;
        bool udp;

        bool operator<(const Endpoint& o) const {
            if (remoteIp != o.remoteIp) return remoteIp < o.remoteIp;
            if (remotePort != o.remotePort) return remotePort < o.remotePort;
            if (pid != o.pid) return pid < o.pid;
            return udp < o.udp;
        }
    };

    static bool IsInterestingRemote(uint32_t networkOrderIp) {
        /* Skip empty/loopback remote endpoints. */
        uint32_t host = ntohl(networkOrderIp);
        if (host == 0) {
            return false;
        }
        if ((host >> 24) == 127) {
            return false;
        }
        return true;
    }

    static std::string IpToString(uint32_t networkOrderIp) {
        uint32_t host = ntohl(networkOrderIp);
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                      (host >> 24) & 0xFF, (host >> 16) & 0xFF,
                      (host >> 8) & 0xFF, host & 0xFF);
        return buf;
    }

    static std::string ImageForPid(uint32_t pid) {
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

    std::set<Endpoint> Snapshot() {
        std::set<Endpoint> result;

        DWORD size = 0;
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_ALL, 0);
        if (size > 0) {
            std::vector<uint8_t> buf(size);
            if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET,
                                    TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                auto* table = (MIB_TCPTABLE_OWNER_PID*)buf.data();
                for (DWORD i = 0; i < table->dwNumEntries; i++) {
                    const MIB_TCPROW_OWNER_PID& row = table->table[i];
                    if (row.dwState != MIB_TCP_STATE_ESTAB &&
                        row.dwState != MIB_TCP_STATE_SYN_SENT) {
                        continue;
                    }
                    if (!IsInterestingRemote(row.dwRemoteAddr)) {
                        continue;
                    }
                    Endpoint ep;
                    ep.remoteIp = row.dwRemoteAddr;
                    ep.remotePort = ntohs((u_short)row.dwRemotePort);
                    ep.pid = row.dwOwningPid;
                    ep.udp = false;
                    result.insert(ep);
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
                    /* UDP table has no remote endpoint per row; skipped for
                     * NET_CONNECT (documented). Kept for future extension. */
                    (void)table->table[i];
                }
            }
        }
        return result;
    }

    void Run() {
        std::set<Endpoint> previous = Snapshot(); /* baseline: no burst */
        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) {
                break;
            }
            std::set<Endpoint> current = Snapshot();
            for (const Endpoint& ep : current) {
                if (previous.count(ep) != 0) {
                    continue;
                }
                Event ev;
                ev.type = EDR_EVT_NET_CONNECT;
                ev.pid = ep.pid;
                ev.source = "network_poll";
                ev.fields[field::kSource] = ev.source;
                FILETIME ft;
                GetSystemTimePreciseAsFileTime(&ft);
                ev.ts100ns = ((uint64_t)ft.dwHighDateTime << 32) |
                             ft.dwLowDateTime;
                ev.fields[field::kType] = "NET_CONNECT";
                ev.fields[field::kPid] = std::to_string(ep.pid);
                ev.fields[field::kDstIp] = IpToString(ep.remoteIp);
                ev.fields[field::kDstPort] = std::to_string(ep.remotePort);
                std::string image = ImageForPid(ep.pid);
                if (!image.empty()) {
                    ev.fields[field::kImage] = image;
                }
                if (m_bus != nullptr) {
                    m_bus->Push(ev);
                }
            }
            previous = std::move(current);
        }
    }

    uint32_t m_pollMs;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
};

ICollector* CreateNetFallbackCollector(uint32_t pollMs) {
    return new NetFallbackCollector(pollMs);
}

} // namespace edr
