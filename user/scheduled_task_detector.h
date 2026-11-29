/*
 * scheduled_task_detector.h - Scheduled task tampering detector (T1053.005).
 *
 * Scores TASK_SCHEDULER events to detect suspicious task creation (e.g. referencing
 * temporary paths or script interpreters) and fast deletion anti-forensics.
 */
#ifndef EDR_SCHEDULED_TASK_DETECTOR_H
#define EDR_SCHEDULED_TASK_DETECTOR_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>

#include "edr_event.h"
#include "event_bus.h"

namespace edr {

class ScheduledTaskDetector {
public:
    ScheduledTaskDetector(bool enabled = false,
                          uint32_t windowSeconds = 300,
                          size_t capacity = 128);

    void Enrich(Event& event);

    static bool Inspects(uint16_t type) { return type == EDR_EVT_TASK_SCHEDULER; }

    bool IsEnabled() const { return m_enabled; }

private:
    struct TaskRecord {
        uint64_t registeredTime = 0;
        bool isRegistered = false;
    };

    bool m_enabled;
    uint32_t m_windowSeconds;
    size_t m_capacity;
    uint64_t m_window100ns;

    std::unordered_map<std::string, TaskRecord> m_tasks;
};

} // namespace edr

#endif /* EDR_SCHEDULED_TASK_DETECTOR_H */
