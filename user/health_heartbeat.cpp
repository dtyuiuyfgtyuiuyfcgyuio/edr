/*
 * health_heartbeat.cpp - Agent self-monitoring heartbeat.
 */
#include "health_heartbeat.h"

#include <windows.h>

#include <cstdio>
#include <ctime>

#include "event_bus.h"
#include "syslog_forwarder.h"

namespace edr {

namespace {

std::string IsoTimestamp() {
    FILETIME ft = {};
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER ticks;
    ticks.LowPart = ft.dwLowDateTime;
    ticks.HighPart = ft.dwHighDateTime;
    const time_t unixSeconds =
        static_cast<time_t>((ticks.QuadPart - 116444736000000000ULL) /
                            10000000ULL);
    struct tm tmUtc = {};
    gmtime_s(&tmUtc, &unixSeconds);
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tmUtc);
    return buffer;
}

} // namespace

HealthHeartbeat::HealthHeartbeat(uint32_t pollSeconds, const EventBus* bus,
                                 SyslogForwarder* syslog,
                                 std::string collectorsSummary)
    : m_pollMs((pollSeconds ? pollSeconds : 300) * 1000u),
      m_bus(bus), m_syslog(syslog),
      m_collectorsSummary(std::move(collectorsSummary)) {}

HealthHeartbeat::~HealthHeartbeat() { Stop(); }

bool HealthHeartbeat::Start() {
    if (m_thread.joinable()) return true;
    if (m_bus == nullptr) return false;
    m_stop.store(false);
    try {
        m_thread = std::thread(&HealthHeartbeat::Run, this);
    } catch (...) {
        m_stop.store(true);
        return false;
    }
    return true;
}

void HealthHeartbeat::Stop() {
    m_stop.store(true);
    if (m_thread.joinable()) m_thread.join();
}

void HealthHeartbeat::Run() {
    const uint64_t startTicks = GetTickCount64();
    for (;;) {
        for (uint32_t waited = 0;
             waited < m_pollMs && !m_stop.load(); waited += 100)
            Sleep(100);
        if (m_stop.load()) break;

        const uint64_t uptimeSeconds =
            (GetTickCount64() - startTicks) / 1000ULL;
        const uint64_t dropped = m_bus->DroppedCount();
        const size_t pending = m_bus->Pending();
        char line[512] = {};
        std::snprintf(line, sizeof(line),
                      "{\"type\":\"health\",\"ts\":\"%s\","
                      "\"uptime_s\":%llu,\"bus_pending\":%zu,"
                      "\"bus_dropped\":%llu,\"collectors\":\"%s\"}",
                      IsoTimestamp().c_str(),
                      static_cast<unsigned long long>(uptimeSeconds),
                      pending,
                      static_cast<unsigned long long>(dropped),
                      m_collectorsSummary.c_str());
        std::fprintf(stderr, "[edr-health] %s\n", line);
        if (m_syslog != nullptr)
            m_syslog->Enqueue("info", "HEALTH", line);
    }
}

} // namespace edr
