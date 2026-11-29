#include "scheduled_task_detector.h"

#include <algorithm>
#include <cctype>
#include <cstdio>

namespace edr {

ScheduledTaskDetector::ScheduledTaskDetector(bool enabled,
                                             uint32_t windowSeconds,
                                             size_t capacity)
    : m_enabled(enabled),
      m_windowSeconds(windowSeconds),
      m_capacity(capacity),
      m_window100ns(static_cast<uint64_t>(windowSeconds) * 10000000ULL) {}

static std::string ToLower(const std::string& str) {
    std::string s = str;
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

void ScheduledTaskDetector::Enrich(Event& event) {
    if (!m_enabled || event.type != EDR_EVT_TASK_SCHEDULER) return;

    auto itOp = event.fields.find(field::kOperationType);
    auto itName = event.fields.find(field::kTaskName);

    const std::string op = (itOp != event.fields.end()) ? itOp->second : "";
    const std::string name = (itName != event.fields.end()) ? itName->second : "";
    if (name.empty()) return;

    const std::string lowerName = ToLower(name);
    const uint64_t now = event.ts100ns;

    uint32_t score = 0;
    std::string signals;

    if (op == "TASK_REGISTERED" || op == "TASK_CREATED") {
        auto existing = m_tasks.find(lowerName);
        if (existing != m_tasks.end()) {
            if (now >= existing->second.registeredTime)
                existing->second.registeredTime = now;
        } else if (m_capacity > 0) {
            if (m_tasks.size() >= m_capacity) {
                for (auto it = m_tasks.begin(); it != m_tasks.end();) {
                    if (now >= it->second.registeredTime &&
                        now - it->second.registeredTime > m_window100ns)
                        it = m_tasks.erase(it);
                    else
                        ++it;
                }
            }
            bool insert = true;
            if (m_tasks.size() >= m_capacity) {
                auto oldest = std::min_element(m_tasks.begin(), m_tasks.end(),
                    [](const auto& a, const auto& b) {
                        return a.second.registeredTime != b.second.registeredTime
                            ? a.second.registeredTime < b.second.registeredTime
                            : a.first < b.first;
                    });
                if (now < oldest->second.registeredTime) {
                    std::fprintf(stderr, "[edr-scheduled-task] state capacity reached; dropping older task state\n");
                    insert = false;
                } else {
                    std::fprintf(stderr, "[edr-scheduled-task] state capacity reached; evicting oldest task\n");
                    m_tasks.erase(oldest);
                }
            }
            if (insert) m_tasks.emplace(lowerName, TaskRecord{now, true});
        }

        if (lowerName.find("\\temp\\") != std::string::npos ||
            lowerName.find("/temp/") != std::string::npos ||
            lowerName.find("powershell") != std::string::npos ||
            lowerName.find("cmd.exe") != std::string::npos) {
            score = 45;
            signals = "suspicious_task";
        }
    } else if (op == "TASK_DELETED") {
        auto it = m_tasks.find(lowerName);
        if (it != m_tasks.end() && it->second.isRegistered) {
            if (now >= it->second.registeredTime &&
                (now - it->second.registeredTime) <= m_window100ns) {
                score = 80;
                signals = "quick_delete";
            }
            if (now >= it->second.registeredTime) m_tasks.erase(it);
        }
    }

    if (score == 0) return;

    event.fields[field::kScheduledTaskScore] = std::to_string(score);
    if (!signals.empty()) {
        event.fields[field::kScheduledTaskSignals] = signals;
    }
    if (score >= 75) {
        event.fields[field::kScheduledTaskVerdict] = "SUSPICIOUS";
    } else if (score >= 55) {
        event.fields[field::kScheduledTaskVerdict] = "SUSPICIOUS";
    }
}

} // namespace edr
