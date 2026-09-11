/*
 * health_heartbeat.h - Agent self-monitoring heartbeat.
 *
 * Periodically samples agent internals and reports one line per tick:
 *   - uptime in seconds
 *   - event bus pending depth and cumulative dropped count
 * A drop counter that keeps growing between ticks means the consumer
 * side cannot keep up with telemetry volume; this makes the condition
 * observable from stderr / syslog without touching the detection path.
 *
 * Reporting sinks: one stderr line (always) plus an optional
 * SyslogForwarder enqueue (info severity, rule id "HEALTH"). The
 * heartbeat is pure observability - it never pushes events into the
 * bus and never participates in scoring.
 *
 * Thread-safety: own worker thread; Start/Stop are not thread-safe
 * against each other (same contract as the collectors).
 */
#ifndef EDR_HEALTH_HEARTBEAT_H
#define EDR_HEALTH_HEARTBEAT_H

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace edr {

class EventBus;
class SyslogForwarder;

class HealthHeartbeat {
public:
    HealthHeartbeat(uint32_t pollSeconds, const EventBus* bus,
                    SyslogForwarder* syslog,
                    std::string collectorsSummary);

    ~HealthHeartbeat();

    bool Start();
    void Stop();

private:
    void Run();

    uint32_t m_pollMs;
    const EventBus* m_bus;
    SyslogForwarder* m_syslog;
    std::string m_collectorsSummary;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
};

} // namespace edr

#endif /* EDR_HEALTH_HEARTBEAT_H */
