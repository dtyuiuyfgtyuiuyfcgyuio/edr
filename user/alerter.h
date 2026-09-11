/*
 * alerter.h - Alert sink. Single-threaded owner of alerts.jsonl (one JSON
 * object per line). Optionally mirrors alerts to the Windows Event Log;
 * Event Log failure is never fatal and never blocks file writes (M4).
 */
#ifndef EDR_ALERTER_H
#define EDR_ALERTER_H

#include <fstream>
#include <mutex>
#include <string>

#include "rule_engine.h"

namespace edr {

class Alerter {
public:
    Alerter(std::string alertsPath, bool redact, bool useEventLog);
    ~Alerter();

    bool Open(); /* false: file could not be opened (eventlog may still work) */
    void OnAlert(const Alert& alert);
    void Close();

    static std::string Redact(const std::string& text);

private:
    void WriteEventLog(const std::string& line, const std::string& severity);

    std::string m_path;
    bool m_redact;
    bool m_useEventLog;
    std::ofstream m_file;
    std::mutex m_mutex;
    void* m_eventSource = nullptr; /* HANDLE */
};

/* Serialize an alert + event to one JSON line (UTF-8). */
std::string AlertToJsonLine(const Alert& alert, bool redact);
std::string EventToJsonLine(const Event& event, bool redact);

} // namespace edr

#endif /* EDR_ALERTER_H */
