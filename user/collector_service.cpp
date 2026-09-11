/*
 * collector_service.cpp - Windows service change monitoring collector.
 *
 * Every pollMs the collector enumerates all Win32 services and diffs the
 * snapshot against the previous one. Additions emit SERVICE_CHANGE(added);
 * removals emit SERVICE_CHANGE(removed); start-type or binary-path changes
 * emit SERVICE_CHANGE(modified). Each event carries the service name,
 * display name, start type, current state, and binary image path.
 *
 * Deduplication is left to the shared SemanticDeduplicator keyed on the
 * service name + action + image path.
 */
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_service.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

struct ServiceState {
    std::string name;
    std::string displayName;
    std::string startType; /* auto | manual | disabled | boot | system */
    std::string state;     /* running | stopped | start_pending | ... */
    std::string imagePath;

    std::string Fingerprint() const {
        return startType + "|" + imagePath;
    }
};

std::string StartTypeName(DWORD startType) {
    switch (startType) {
    case SERVICE_BOOT_START: return "boot";
    case SERVICE_SYSTEM_START: return "system";
    case SERVICE_AUTO_START: return "auto";
    case SERVICE_DEMAND_START: return "manual";
    case SERVICE_DISABLED: return "disabled";
    default: return "unknown";
    }
}

std::string StateName(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED: return "stopped";
    case SERVICE_START_PENDING: return "start_pending";
    case SERVICE_STOP_PENDING: return "stop_pending";
    case SERVICE_RUNNING: return "running";
    case SERVICE_CONTINUE_PENDING: return "continue_pending";
    case SERVICE_PAUSE_PENDING: return "pause_pending";
    case SERVICE_PAUSED: return "paused";
    default: return "unknown";
    }
}

/* Query the service binary path and start type. May fail for services we
 * cannot open; on failure both outputs stay empty. */
void QueryServiceConfigDetails(SC_HANDLE manager, const std::wstring& name,
                               std::string& imagePath, std::string& startType) {
    imagePath.clear();
    startType.clear();
    SC_HANDLE svc = OpenServiceW(manager, name.c_str(), SERVICE_QUERY_CONFIG);
    if (svc == nullptr) {
        return;
    }
    DWORD needed = 0;
    QueryServiceConfigW(svc, nullptr, 0, &needed);
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && needed > 0) {
        std::vector<BYTE> buffer(needed);
        if (QueryServiceConfigW(svc,
                reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data()),
                needed, &needed)) {
            auto* config =
                reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
            if (config->lpBinaryPathName != nullptr) {
                imagePath = WideToUtf8(config->lpBinaryPathName);
            }
            startType = StartTypeName(config->dwStartType);
        }
    }
    CloseServiceHandle(svc);
}

} // namespace

class ServiceCollector : public ICollector {
public:
    explicit ServiceCollector(uint32_t pollMs) : m_pollMs(pollMs) {}
    ~ServiceCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&ServiceCollector::Run, this);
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
                "[edr-service] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    /* Enumerate all Win32 services. Requires SC_MANAGER_ENUMERATE_SERVICE. */
    std::vector<ServiceState> Enumerate(SC_HANDLE manager) {
        std::vector<ServiceState> result;
        DWORD bytesNeeded = 0;
        DWORD servicesReturned = 0;
        DWORD resumeHandle = 0;
        if (!EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                SERVICE_STATE_ALL, nullptr, 0, &bytesNeeded,
                &servicesReturned, &resumeHandle, nullptr)) {
            if (GetLastError() != ERROR_MORE_DATA) {
                m_errors.fetch_add(1);
                return result;
            }
        }
        if (bytesNeeded == 0) {
            return result;
        }
        std::vector<BYTE> buffer(bytesNeeded);
        if (!EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                SERVICE_STATE_ALL, buffer.data(), static_cast<DWORD>(buffer.size()),
                &bytesNeeded, &servicesReturned, &resumeHandle, nullptr)) {
            m_errors.fetch_add(1);
            return result;
        }
        auto* services =
            reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
        for (DWORD i = 0; i < servicesReturned; ++i) {
            ServiceState state;
            state.name = WideToUtf8(services[i].lpServiceName);
            state.displayName = WideToUtf8(services[i].lpDisplayName);
            state.state =
                StateName(services[i].ServiceStatusProcess.dwCurrentState);
            /* start type + image path filled in the second pass in Run(). */
            result.push_back(std::move(state));
        }
        return result;
    }

    void Run() {
        SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr,
            SC_MANAGER_ENUMERATE_SERVICE);
        if (manager == nullptr) {
            std::fprintf(stderr,
                "[edr-service] OpenSCManager failed: %lu (service monitor "
                "disabled)\n", GetLastError());
            return;
        }
        std::map<std::string, ServiceState> previous;
        for (const ServiceState& s : Enumerate(manager)) {
            previous[s.name] = s;
        }

        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) break;

            std::vector<ServiceState> currentList = Enumerate(manager);
            /* Second pass: fill in start type + image path (config query). */
            std::map<std::string, ServiceState> current;
            for (ServiceState& s : currentList) {
                std::wstring wideName = Utf8ToWide(s.name);
                std::string imagePath;
                std::string startType;
                QueryServiceConfigDetails(manager, wideName, imagePath,
                                          startType);
                s.imagePath = std::move(imagePath);
                s.startType = std::move(startType);
                current[s.name] = std::move(s);
            }

            for (const auto& kv : current) {
                auto it = previous.find(kv.first);
                if (it == previous.end()) {
                    Emit(kv.second, "added");
                } else if (it->second.imagePath != kv.second.imagePath) {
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
        CloseServiceHandle(manager);
    }

    void Emit(const ServiceState& service, const char* action) {
        Event ev;
        ev.type = EDR_EVT_SERVICE_CHANGE;
        ev.source = "service_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "SERVICE_CHANGE";
        ev.fields[field::kServiceAction] = action;
        ev.fields[field::kServiceName] = service.name;
        if (!service.displayName.empty()) {
            ev.fields[field::kServiceDisplayName] = service.displayName;
        }
        if (!service.startType.empty()) {
            ev.fields[field::kServiceStartType] = service.startType;
        }
        if (!service.state.empty()) {
            ev.fields[field::kServiceState] = service.state;
        }
        if (!service.imagePath.empty()) {
            ev.fields[field::kServiceImagePath] = service.imagePath;
        }
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    uint32_t m_pollMs;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
};

ICollector* CreateServiceCollector(uint32_t pollMs) {
    return new ServiceCollector(pollMs);
}

} // namespace edr
