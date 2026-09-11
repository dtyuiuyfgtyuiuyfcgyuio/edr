#include "alerter.h"

#include <windows.h>

#include "config.h"
#include "json_lite.h"

namespace edr {

static std::string FileTimeToIso8601(uint64_t value) {
    FILETIME ft = {static_cast<DWORD>(value), static_cast<DWORD>(value >> 32)};
    SYSTEMTIME st = {};
    if (!FileTimeToSystemTime(&ft, &st)) return "1970-01-01T00:00:00.000Z";
    char result[32] = {};
    std::snprintf(result, sizeof(result), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                  st.wSecond, st.wMilliseconds);
    return result;
}

static uint64_t EventFingerprint(const Event& event, bool redact) {
    uint64_t hash = 1469598103934665603ULL;
    auto add = [&](const std::string& value) {
        for (unsigned char ch : value) {
            hash ^= ch;
            hash *= 1099511628211ULL;
        }
    };
    add(event.source);
    add(std::to_string(event.type));
    add(std::to_string(event.ts100ns));
    add(std::to_string(event.pid));
    add(event.processIdentity);
    for (const auto& field : event.fields) {
        add(field.first);
        if (redact && field.first == field::kScriptBlockText) {
            add("[redacted]");
        } else if (redact && field.first == field::kCommandLine) {
            add(Alerter::Redact(field.second));
        } else {
            add(field.second);
        }
    }
    return hash;
}

std::string Alerter::Redact(const std::string& text) {
    /* Mask password/token-style assignments and -enc/-e encoded payloads. */
    static const char* keys[] = {
        "password", "passwd", "pwd", "token", "secret", "apikey", "api_key"
    };
    std::string out = text;

    for (const char* key : keys) {
        std::string lower;
        lower.reserve(out.size());
        for (char c : out) {
            lower.push_back((char)tolower((unsigned char)c));
        }
        size_t pos = 0;
        std::string needle = std::string(key) + "=";
        std::string needle2 = std::string(key) + ":";
        while (true) {
            size_t hit = lower.find(needle, pos);
            size_t skip = needle.size();
            if (hit == std::string::npos) {
                hit = lower.find(needle2, pos);
                skip = needle2.size();
            }
            if (hit == std::string::npos) {
                break;
            }
            size_t start = hit + skip;
            size_t end = start;
            while (end < out.size() && out[end] != ' ' && out[end] != '\t' &&
                   out[end] != '"' && out[end] != '\'') {
                end++;
            }
            out.replace(start, end - start, "***");
            lower.replace(start, end - start, "***");
            pos = start + 3;
        }
    }

    /* "-enc <blob>" / "-ec <blob>" style PowerShell payloads. */
    std::string lower;
    lower.reserve(out.size());
    for (char c : out) {
        lower.push_back((char)tolower((unsigned char)c));
    }
    size_t pos = 0;
    while ((pos = lower.find("-enc", pos)) != std::string::npos) {
        size_t p = pos + 4;
        while (p < lower.size() && (lower[p] == ' ' || lower[p] == '\t')) p++;
        size_t end = p;
        while (end < lower.size() && lower[end] != ' ' && lower[end] != '\t') end++;
        if (end > p) {
            out.replace(p, end - p, "***");
            lower.replace(p, end - p, "***");
        }
        pos = p + 3;
    }
    return out;
}

std::string AlertToJsonLine(const Alert& alert, bool redact) {
    const Event& ev = *alert.event;
    std::string line = "{\"rule\":\"";
    line += jsonlite::escape(alert.ruleId);
    line += "\",\"severity\":\"";
    line += jsonlite::escape(alert.severity);
    line += "\",\"action\":\"";
    line += jsonlite::escape(alert.action);
    line += "\",\"ts_100ns\":";
    line += std::to_string(ev.ts100ns);
    line += ",\"pid\":";
    line += std::to_string(ev.pid);
    line += ",\"type\":\"";
    line += EventTypeName(ev.type);
    line += "\",\"fields\":{";
    bool first = true;
    for (const auto& kv : ev.fields) {
        if (!first) {
            line += ",";
        }
        first = false;
        std::string value = kv.second;
        if (redact && kv.first == field::kScriptBlockText) {
            value = "[redacted]";
        } else if (redact && kv.first == field::kCommandLine) {
            value = Alerter::Redact(value);
        }
        line += "\"";
        line += jsonlite::escape(kv.first);
        line += "\":\"";
        line += jsonlite::escape(value);
        line += "\"";
    }
    line += "}";
    if (!alert.mitreAttack.empty()) {
        line += ",\"mitre_attack\":[";
        bool maFirst = true;
        for (const auto& entry : alert.mitreAttack) {
            if (!maFirst) line += ",";
            maFirst = false;
            line += "\"";
            line += jsonlite::escape(entry);
            line += "\"";
        }
        line += "]";
    }
    if (!alert.mitreTactic.empty()) {
        line += ",\"mitre_tactic\":[";
        bool mtFirst = true;
        for (const auto& entry : alert.mitreTactic) {
            if (!mtFirst) line += ",";
            mtFirst = false;
            line += "\"";
            line += jsonlite::escape(entry);
            line += "\"";
        }
        line += "]";
    }
    line += "}";
    return line;
}

std::string EventToJsonLine(const Event& ev, bool redact) {
    std::string line = "{\"eventId\":\"" +
        std::to_string(EventFingerprint(ev, redact));
    line += "\",\"type\":\"" + std::string(EventTypeName(ev.type));
    line += "\",\"timestamp\":\"" + FileTimeToIso8601(ev.ts100ns);
    line += "\",\"ts_100ns\":\"" + std::to_string(ev.ts100ns);
    line += "\",\"source\":\"" + jsonlite::escape(ev.source);
    line += "\",\"pid\":" + std::to_string(ev.pid);
    line += ",\"ppid\":" + std::to_string(ev.ppid);
    if (!ev.processIdentity.empty())
        line += ",\"process_guid\":\"" + jsonlite::escape(ev.processIdentity) + "\"";
    if (!ev.parentProcessIdentity.empty())
        line += ",\"parent_process_guid\":\"" + jsonlite::escape(ev.parentProcessIdentity) + "\"";
    if (ev.processStartTime100ns != 0)
        line += ",\"start_time\":\"" + std::to_string(ev.processStartTime100ns) + "\"";
    line += ",\"fields\":{";
    bool first = true;
    for (const auto& kv : ev.fields) {
        if (!first) line += ",";
        first = false;
        std::string value = kv.second;
        if (redact && kv.first == field::kScriptBlockText)
            value = "[redacted]";
        else if (redact && kv.first == field::kCommandLine)
            value = Alerter::Redact(value);
        line += "\"" + jsonlite::escape(kv.first) + "\":\"" +
                jsonlite::escape(value) + "\"";
    }
    line += "}}";
    return line;
}

Alerter::Alerter(std::string alertsPath, bool redact, bool useEventLog)
    : m_path(std::move(alertsPath)), m_redact(redact), m_useEventLog(useEventLog) {}

Alerter::~Alerter() {
    Close();
}

bool Alerter::Open() {
    m_file.open(m_path, std::ios::app | std::ios::binary);
    if (m_useEventLog) {
        HANDLE h = RegisterEventSourceW(nullptr, L"EDR-Agent");
        m_eventSource = (void*)h; /* may be NULL: not fatal */
    }
    return m_file.is_open();
}

void Alerter::OnAlert(const Alert& alert) {
    std::string line = AlertToJsonLine(alert, m_redact);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_file.is_open()) {
            m_file << line << "\n";
            m_file.flush();
        }
    }
    if (m_useEventLog && m_eventSource != nullptr) {
        WriteEventLog(line, alert.severity); /* independent of file write */
    }
}

void Alerter::WriteEventLog(const std::string& line, const std::string& severity) {
    WORD type = EVENTLOG_INFORMATION_TYPE;
    if (severity == "high") {
        type = EVENTLOG_ERROR_TYPE;
    } else if (severity == "medium") {
        type = EVENTLOG_WARNING_TYPE;
    }
    std::wstring wide = Utf8ToWide(line);
    LPCWSTR strings[1] = { wide.c_str() };
    /* Failure is intentionally ignored (non-fatal, non-blocking). */
    ReportEventW((HANDLE)m_eventSource, type, 0, 1000, nullptr, 1, 0,
                 strings, nullptr);
}

void Alerter::Close() {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_file.is_open()) {
        m_file.close();
    }
    if (m_eventSource != nullptr) {
        DeregisterEventSource((HANDLE)m_eventSource);
        m_eventSource = nullptr;
    }
}

} // namespace edr
