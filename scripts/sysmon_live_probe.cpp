#include <windows.h>
#include <winevt.h>

#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <new>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "alerter.h"
#include "collector.h"
#include "config.h"
#include "event_bus.h"
#include "event_log_bookmark.h"
#include "json_lite.h"
#include "rule_engine.h"
#include "sysmon_parser.h"

namespace edr {
ICollector* CreateSysmonCollector(bool, bool, bool, bool, uint32_t, uint32_t,
    uint32_t, bool, uint64_t, bool, EventLogReplayOptions);
}

namespace {
constexpr wchar_t kChannel[] = L"Microsoft-Windows-Sysmon/Operational";
std::atomic<uint64_t> gOutputFailures{0};
std::mutex gOutputErrorsMutex;
std::vector<std::string> gOutputErrors;

std::string Escape(const std::string& s) {
    return jsonlite::escape(s);
}
void RecordOutputError(const std::string& path, const char* operation, int error) {
    if (error == 0) error = EIO;
    std::ostringstream out;
    out << "{\"path\":\"" << Escape(path) << "\",\"operation\":\""
        << Escape(operation) << "\",\"errno\":" << error
        << ",\"detail\":\"" << Escape(std::strerror(error)) << "\"}";
    std::lock_guard<std::mutex> lock(gOutputErrorsMutex);
    gOutputErrors.push_back(out.str());
}
std::string UtcNow() {
    SYSTEMTIME t{}; GetSystemTime(&t);
    char b[40]{}; std::snprintf(b, sizeof(b), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
        t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds);
    return b;
}
std::string Utf8(const wchar_t* w) {
    if (!w) return {};
    int n=WideCharToMultiByte(CP_UTF8,0,w,-1,nullptr,0,nullptr,nullptr);
    if(n<=1) return {};
    std::string s(static_cast<size_t>(n),'\0');
    WideCharToMultiByte(CP_UTF8,0,w,-1,s.data(),n,nullptr,nullptr); s.resize(static_cast<size_t>(n-1)); return s;
}
struct CallbackContext {
    std::mutex mutex;
    std::ofstream file;
    std::string path;
    std::atomic<uint64_t> delivered{0}, event9{0}, errors{0}, writeFailures{0};
    std::atomic<DWORD> lastError{ERROR_SUCCESS};
};
class ProbeSink final : public edr::ISink {
public:
    ProbeSink(const std::string& path, edr::RuleEngine& engine)
        : m_path(path), m_file(path, std::ios::binary | std::ios::app),
          m_engine(engine) {
        if (!m_file) {
            ++gOutputFailures;
            RecordOutputError(m_path, "open", errno);
        }
    }
    bool Opened() const { return m_file.is_open(); }
    uint64_t SysmonEvent9Count() const { return m_event9.load(); }
    void OnEvent(const edr::Event& event) override {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_file << edr::EventToJsonLine(event,false) << '\n'; m_file.flush();
        if (!m_file) {
            ++gOutputFailures;
            RecordOutputError(m_path, "write", errno);
            return;
        }
        const auto found=event.fields.find(edr::field::kSysmonEventId);
        if (found!=event.fields.end() && std::strtoul(found->second.c_str(),nullptr,10)==9)
            ++m_event9;
        m_engine.OnEvent(event);
    }
private:
    std::mutex m_mutex;
    std::string m_path;
    std::ofstream m_file;
    edr::RuleEngine& m_engine;
    std::atomic<uint64_t> m_event9{0};
};

bool RenderSystem(EVT_HANDLE event, DWORD& eventId, uint64_t& recordId, std::string& time, DWORD& error) {
    EVT_HANDLE context = EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem);
    if (context == nullptr) {
        error = GetLastError();
        return false;
    }

    DWORD bytes = 0;
    DWORD count = 0;
    const BOOL sizingCall = EvtRender(
        context, event, EvtRenderEventValues, 0, nullptr, &bytes, &count);
    const DWORD sizingError = sizingCall ? ERROR_SUCCESS : GetLastError();
    if (sizingCall || sizingError != ERROR_INSUFFICIENT_BUFFER || bytes == 0) {
        error = sizingCall ? ERROR_EVT_INVALID_EVENT_DATA : sizingError;
        EvtClose(context);
        return false;
    }

    constexpr DWORD kMaxSystemRenderBytes = 64 * 1024;
    if (bytes > kMaxSystemRenderBytes || bytes < count * sizeof(EVT_VARIANT)) {
        error = ERROR_INSUFFICIENT_BUFFER;
        EvtClose(context);
        return false;
    }
    std::unique_ptr<unsigned char[]> memory(
        new (std::nothrow) unsigned char[bytes]);
    if (!memory) {
        error = ERROR_NOT_ENOUGH_MEMORY;
        EvtClose(context);
        return false;
    }
    if (!EvtRender(context, event, EvtRenderEventValues, bytes, memory.get(),
                   &bytes, &count)) {
        error = GetLastError();
        EvtClose(context);
        return false;
    }

    auto values = reinterpret_cast<PEVT_VARIANT>(memory.get());
    if (count <= EvtSystemEventRecordId || count <= EvtSystemTimeCreated ||
        values[EvtSystemEventID].Type != EvtVarTypeUInt16 ||
        values[EvtSystemEventRecordId].Type != EvtVarTypeUInt64 ||
        values[EvtSystemTimeCreated].Type != EvtVarTypeFileTime) {
        error = ERROR_EVT_INVALID_EVENT_DATA;
        EvtClose(context);
        return false;
    }

    eventId = values[EvtSystemEventID].UInt16Val;
    recordId = values[EvtSystemEventRecordId].UInt64Val;
    const ULONGLONG fileTime = values[EvtSystemTimeCreated].FileTimeVal;
    FILETIME timestamp{};
    timestamp.dwLowDateTime = static_cast<DWORD>(fileTime & 0xffffffffULL);
    timestamp.dwHighDateTime = static_cast<DWORD>(fileTime >> 32);
    SYSTEMTIME utc{};
    if (!FileTimeToSystemTime(&timestamp, &utc)) {
        error = GetLastError();
        EvtClose(context);
        return false;
    }

    char formatted[40]{};
    std::snprintf(formatted, sizeof(formatted),
        "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", utc.wYear, utc.wMonth,
        utc.wDay, utc.wHour, utc.wMinute, utc.wSecond, utc.wMilliseconds);
    time = formatted;
    EvtClose(context);
    error = ERROR_SUCCESS;
    return true;
}
DWORD WINAPI OnPushEvent(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID opaque, EVT_HANDLE event) {
    auto* ctx = static_cast<CallbackContext*>(opaque);
    const DWORD callbackError =
        static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(event));
    try {
        std::ostringstream line;
        if (action == EvtSubscribeActionError) {
            ++ctx->errors;
            ctx->lastError = callbackError;
            line << "{\"callback_utc\":\"" << UtcNow()
                 << "\",\"action\":\"error\",\"error\":"
                 << callbackError << "}";
        } else if (action != EvtSubscribeActionDeliver || event == nullptr) {
            ++ctx->errors;
            ctx->lastError = ERROR_INVALID_PARAMETER;
            line << "{\"callback_utc\":\"" << UtcNow()
                 << "\",\"action\":\"invalid_action\",\"error\":"
                 << ERROR_INVALID_PARAMETER << "}";
        } else {
            DWORD id = 0;
            DWORD renderError = ERROR_SUCCESS;
            uint64_t record = 0;
            std::string systemTime;
            if (!RenderSystem(event, id, record, systemTime, renderError)) {
                ++ctx->errors;
                ctx->lastError = renderError;
                line << "{\"callback_utc\":\"" << UtcNow()
                     << "\",\"action\":\"render_error\",\"error\":"
                     << renderError << "}";
            } else {
                ++ctx->delivered;
                if (id == 9) ++ctx->event9;
                line << "{\"callback_utc\":\"" << UtcNow()
                     << "\",\"action\":\"deliver\",\"event_id\":" << id
                     << ",\"record_id\":" << record
                     << ",\"record_id_exact\":\"" << record << '"'
                     << ",\"system_utc\":\"" << systemTime << "\"}";
            }
        }
        std::lock_guard<std::mutex> lock(ctx->mutex);
        ctx->file << line.str() << '\n';
        ctx->file.flush();
        if (!ctx->file) {
            ++ctx->writeFailures;
            ctx->lastError = ERROR_WRITE_FAULT;
            RecordOutputError(ctx->path, "write", EIO);
            return ERROR_WRITE_FAULT;
        }
        return ERROR_SUCCESS;
    } catch (...) {
        ++ctx->errors;
        ctx->lastError = ERROR_NOT_ENOUGH_MEMORY;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
}
std::string HealthJson(const edr::CollectorHealthSnapshot& h) {
    std::ostringstream out;
    out << "{\"supported\":" << (h.supported ? "true" : "false")
        << ",\"running\":" << (h.running ? "true" : "false")
        << ",\"queue_pending\":" << h.queuePending
        << ",\"queue_dropped\":" << h.queueDropped
        << ",\"render_errors\":" << h.renderErrors
        << ",\"parse_errors\":" << h.parseErrors
        << ",\"bus_dropped\":" << h.busDropped
        << ",\"source_errors\":" << h.sourceErrors
        << ",\"events_pushed\":" << h.eventsPushed
        << ",\"last_success_100ns\":" << h.lastSuccess100ns
        << ",\"replay_state\":\"" << Escape(h.replayState)
        << "\",\"counters_available\":"
        << (h.countersAvailable ? "true" : "false")
        << ",\"state\":\"" << Escape(h.state) << "\",\"counters\":{";
    bool first = true;
    for (const auto& counter : h.counters) {
        if (!first) out << ',';
        first = false;
        out << '"' << Escape(counter.first) << "\":" << counter.second;
    }
    out << "}}";
    return out.str();
}
bool Write(const std::string& path, const std::string& data) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        ++gOutputFailures;
        RecordOutputError(path, "open", errno);
        return false;
    }
    file << data << '\n';
    file.flush();
    if (!file) {
        ++gOutputFailures;
        RecordOutputError(path, "write", errno);
        return false;
    }
    return true;
}
}

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: edr_sysmon_live_probe <rules-path> <output-dir> "
                     "<duration-seconds 1..60>\n";
        return 2;
    }

    char* durationEnd = nullptr;
    const long duration = std::strtol(argv[3], &durationEnd, 10);
    if (durationEnd == nullptr || *durationEnd != '\0' ||
        duration < 1 || duration > 60) {
        std::cerr << "duration must be 1..60 seconds\n";
        return 2;
    }

    const std::string directory = argv[2];
    const auto path = [&directory](const char* name) {
        return directory + "\\" + name;
    };
    if (!CreateDirectoryA(directory.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        std::cerr << "cannot create output directory\n";
        return 3;
    }
    const DWORD attributes = GetFileAttributesA(directory.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        std::cerr << "output path is not a directory\n";
        return 3;
    }

    WIN32_FIND_DATAA found{};
    HANDLE scan = FindFirstFileA((directory + "\\*").c_str(), &found);
    if (scan != INVALID_HANDLE_VALUE) {
        do {
            if (std::strcmp(found.cFileName, ".") != 0 &&
                std::strcmp(found.cFileName, "..") != 0) {
                FindClose(scan);
                std::cerr << "output directory must be empty\n";
                return 3;
            }
        } while (FindNextFileA(scan, &found));
        FindClose(scan);
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        std::cerr << "cannot enumerate output directory\n";
        return 3;
    }

    const bool traceConfigured =
        SetEnvironmentVariableW(L"EDR_SYSMON_TRACE", L"1") != FALSE;
    const DWORD traceError = traceConfigured ? ERROR_SUCCESS : GetLastError();
    if (!traceConfigured) {
        Write(path("start_error.json"),
            "{\"stage\":\"trace_environment\",\"error\":" +
                std::to_string(traceError) + "}");
    }
    edr::RuleEngine rules;
    edr::Alerter alerter(path("alerts.jsonl"), false, false);
    bool rulesOk = false;
    bool alertSinkOk = false;
    bool pushOk = false;
    bool pullStartOk = false;
    bool pullReady = false;
    bool statsAvailable = false;
    bool healthEvidenceOk = false;
    bool statsEvidenceOk = false;
    DWORD pushError = ERROR_SUCCESS;
    std::atomic<uint64_t> edr544Alerts{0};
    std::atomic<uint64_t> edr544Event9Alerts{0};

    edr::EventBus bus(8192);
    CallbackContext callback;
    callback.path = path("callback.jsonl");
    callback.file.open(callback.path,
                       std::ios::binary | std::ios::app);
    const bool callbackFileOk = callback.file.is_open();
    if (!callbackFileOk) {
        ++gOutputFailures;
        RecordOutputError(callback.path, "open", errno);
    }
    rules.SetAlertCallback([&](const edr::Alert& alert) {
        if (alert.ruleId == "EDR-544") {
            ++edr544Alerts;
            if (alert.event != nullptr) {
                const auto eventId =
                    alert.event->fields.find(edr::field::kSysmonEventId);
                if (eventId != alert.event->fields.end() &&
                    std::strtoul(eventId->second.c_str(), nullptr, 10) == 9) {
                    ++edr544Event9Alerts;
                }
            }
        }
        alerter.OnAlert(alert);
    });

    try {
        rules.LoadFromFile(argv[1]);
        rulesOk = true;
        alertSinkOk = alerter.Open();
    } catch (const std::exception& error) {
        Write(path("start_error.json"),
            std::string("{\"stage\":\"rules_load\",\"error\":\"") +
            Escape(error.what()) + "\"}");
    }

    ProbeSink sink(path("events.jsonl"), rules);
    const bool eventsSinkOk = sink.Opened();
    if (rulesOk && alertSinkOk && eventsSinkOk) {
        bus.Start(&sink);
    }

    EVT_HANDLE push = nullptr;
    const std::wstring query =
        edr::SysmonSubscriptionQuery(false, false, false, false);
    if (traceConfigured && rulesOk && alertSinkOk && eventsSinkOk && callbackFileOk) {
        push = EvtSubscribe(nullptr, nullptr, kChannel, query.c_str(), nullptr,
            &callback, OnPushEvent, EvtSubscribeToFutureEvents);
        if (push != nullptr) {
            pushOk = true;
        } else {
            pushError = GetLastError();
        }

        edr::EventLogReplayOptions replay{};
        auto collector = std::unique_ptr<edr::ICollector>(
            edr::CreateSysmonCollector(false, false, false, false, 2048, 2,
                4 * 1024 * 1024, false, 0, true, replay));
        pullStartOk = collector->Start(&bus);
        for (int attempt = 0; attempt < 50 && pullStartOk && pushOk; ++attempt) {
            const auto health = collector->GetHealthSnapshot();
            const auto readyCount = health.counters.find("pull_ready");
            if (health.running && health.state == "running" &&
                readyCount != health.counters.end() && readyCount->second > 0) {
                pullReady = true;
                break;
            }
            Sleep(100);
        }

        const std::string readyJson =
            "{\"utc\":\"" + UtcNow() + "\",\"pid\":" +
            std::to_string(GetCurrentProcessId()) +
            ",\"channel\":\"Microsoft-Windows-Sysmon/Operational\",\"push_query\":\"" +
            Escape(Utf8(query.c_str())) + "\",\"push_ready\":" +
            (pushOk ? "true" : "false") + ",\"pull_ready\":" +
            (pullReady ? "true" : "false") + "}";
        const bool readySaved = Write(path("ready.json"), readyJson);
        if (pullReady && pushOk && readySaved) {
            std::cout << "READY " << readyJson << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(duration));
        }

        collector->Stop();
        const auto finalHealth = collector->GetHealthSnapshot();
        Write(path("health.json"), HealthJson(finalHealth));
        const auto traceErrors = finalHealth.counters.find("trace_errors");
        healthEvidenceOk = finalHealth.countersAvailable &&
            finalHealth.eventsPushed > 0 && finalHealth.renderErrors == 0 &&
            finalHealth.parseErrors == 0 && finalHealth.sourceErrors == 0 &&
            finalHealth.queueDropped == 0 && finalHealth.busDropped == 0 &&
            traceErrors != finalHealth.counters.end() && traceErrors->second == 0;

        bus.Stop();
        statsAvailable = true;
        if (push != nullptr) {
            EvtClose(push);
            push = nullptr;
        }
        const auto busStats = bus.SnapshotStats();
        statsEvidenceOk = busStats.dropped == 0 &&
            busStats.overflowDropped == 0 && busStats.consumerFailed == 0 &&
            busStats.abandoned == 0;
        std::ostringstream stats;
        stats << "{\"available\":true,\"capacity\":" << busStats.capacity
              << ",\"pending\":" << busStats.pending
              << ",\"high_watermark\":" << busStats.highWatermark
              << ",\"in_flight\":" << busStats.inFlight
              << ",\"dropped\":" << busStats.dropped
              << ",\"overflow_dropped\":" << busStats.overflowDropped
              << ",\"consumer_failed\":" << busStats.consumerFailed
              << ",\"abandoned\":" << busStats.abandoned
              << ",\"consumed\":" << busStats.consumed
              << ",\"deduplicated\":" << busStats.deduplicated << "}";
        Write(path("stats.json"), stats.str());
    }

    if (push != nullptr) EvtClose(push);
    {
        std::lock_guard<std::mutex> lock(callback.mutex);
        callback.file.flush();
        callback.file.close();
    }
    const auto alertStatus = alerter.GetWriteStatus();
    alerter.Close();
    const bool ruleOk = rulesOk && alertSinkOk && edr544Alerts.load() > 0 &&
        edr544Event9Alerts.load() > 0;
    if (GetFileAttributesA(path("health.json").c_str()) == INVALID_FILE_ATTRIBUTES) {
        Write(path("health.json"),
            "{\"supported\":false,\"running\":false,\"queue_pending\":null,\"queue_dropped\":null,\"render_errors\":null,\"parse_errors\":null,\"bus_dropped\":null,\"source_errors\":null,\"events_pushed\":null,\"last_success_100ns\":null,\"replay_state\":\"unavailable\",\"counters_available\":false,\"state\":\"start_failed\",\"counters\":null}");
    }
    if (GetFileAttributesA(path("stats.json").c_str()) == INVALID_FILE_ATTRIBUTES) {
        Write(path("stats.json"),
            "{\"available\":false,\"capacity\":null,\"pending\":null,\"high_watermark\":null,\"in_flight\":null,\"dropped\":null,\"overflow_dropped\":null,\"consumer_failed\":null,\"abandoned\":null,\"consumed\":null,\"deduplicated\":null}");
    }

    const uint64_t productionEvent9 = sink.SysmonEvent9Count();
    const bool collectionOk = traceConfigured && pushOk && pullStartOk && pullReady &&
        healthEvidenceOk && statsEvidenceOk && callbackFileOk &&
        callback.event9.load() > 0 && productionEvent9 > 0 &&
        callback.errors.load() == 0 && callback.writeFailures.load() == 0 &&
        gOutputFailures.load() == 0;
    const bool finalRuleOk = ruleOk && alertStatus.writable &&
        alertStatus.writeFailures == 0;
    const int plannedExitCode =
        collectionOk && finalRuleOk && gOutputFailures.load() == 0 ? 0 : 4;

    std::ostringstream summary;
    summary << "{\"finished_utc\":\"" << UtcNow()
            << "\",\"collection_ok\":" << (collectionOk ? "true" : "false")
            << ",\"rule_ok\":" << (finalRuleOk ? "true" : "false")
            << ",\"exit_code\":" << plannedExitCode
            << ",\"push_ok\":" << (pushOk ? "true" : "false")
            << ",\"pull_start_ok\":" << (pullStartOk ? "true" : "false")
            << ",\"pull_ready\":" << (pullReady ? "true" : "false")
            << ",\"health_evidence_ok\":" << (healthEvidenceOk ? "true" : "false")
            << ",\"stats_available\":" << (statsAvailable ? "true" : "false")
            << ",\"stats_evidence_ok\":" << (statsEvidenceOk ? "true" : "false")
            << ",\"events_file_open\":" << (eventsSinkOk ? "true" : "false")
            << ",\"callback_file_open\":" << (callbackFileOk ? "true" : "false")
            << ",\"alerts_file_writable\":" << (alertStatus.writable ? "true" : "false")
            << ",\"alerts_file_error\":\"" << Escape(alertStatus.lastError) << "\""
            << ",\"trace_configured\":" << (traceConfigured ? "true" : "false")
            << ",\"trace_error\":" << traceError
            << ",\"push_error\":" << pushError
            << ",\"callback_delivered\":" << callback.delivered.load()
            << ",\"callback_event9\":" << callback.event9.load()
            << ",\"production_event9\":" << productionEvent9
            << ",\"callback_errors\":" << callback.errors.load()
            << ",\"callback_write_failures\":" << callback.writeFailures.load()
            << ",\"callback_last_error\":" << callback.lastError.load()
            << ",\"edr_544_alerts\":" << edr544Alerts.load()
            << ",\"edr_544_event9_alerts\":" << edr544Event9Alerts.load()
            << ",\"alert_write_failures\":" << alertStatus.writeFailures
            << ",\"output_write_failures\":" << gOutputFailures.load()
            << ",\"duration_seconds\":" << duration
            << ",\"output_errors\":[";
    {
        std::lock_guard<std::mutex> lock(gOutputErrorsMutex);
        for (size_t i = 0; i < gOutputErrors.size(); ++i) {
            if (i != 0) summary << ',';
            summary << gOutputErrors[i];
        }
    }
    summary << "]}";
    const bool summarySaved = Write(path("summary.json"), summary.str());
    return plannedExitCode == 0 && summarySaved && gOutputFailures.load() == 0
        ? 0 : 4;
}
