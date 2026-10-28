/* Run the production collector with real threads, signal event, parser and bus.
 * Only the WinEvt result boundary and explicit failure points are controlled. */
#include <windows.h>
#include <winevt.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <map>
#include <cstdlib>
#include <io.h>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include "event_log_bookmark.h"
#include "json_lite.h"

namespace {
enum class Scenario { TimeoutOnce, TimeoutUntilStop, WaitFailure, NextFailure,
                      ResetFailure, ResetRace, ContinuousUntilStop, Normal,
                      CreateFailure, SubscribeFailure, NoSignal, EmptyWake,
                      TraceValuesFailure, ContextCloseFailure };
Scenario scenario;
std::atomic<unsigned> nextCalls{0}, waitCalls{0}, resets{0}, resetFailures{0}, eventCloses{0};
std::atomic<unsigned> subscriptionCloses{0}, signalCloses{0};
std::atomic<unsigned> contextCloses{0};
std::atomic<unsigned> xmlRenders{0}, busDeliveries{0};
std::atomic<bool> subscriptionContextWasNull{true};
std::atomic<bool> subscriptionCallbackWasNull{true};
std::atomic<bool> delivered{false};
std::atomic<bool> raceRecordPending{false};
HANDLE signalEvent = nullptr;
EVT_HANDLE fakeSubscription = reinterpret_cast<EVT_HANDLE>(static_cast<uintptr_t>(1));
EVT_HANDLE fakeRenderContext = reinterpret_cast<EVT_HANDLE>(static_cast<uintptr_t>(3));
EVT_HANDLE record = reinterpret_cast<EVT_HANDLE>(static_cast<uintptr_t>(2));
const wchar_t* eventXml =
    L"<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>9</EventID>"
    L"<Version>2</Version><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
    L"<TimeCreated SystemTime='2026-10-25T01:00:00.0000000Z'/></System><EventData>"
    L"<Data Name='ProcessId'>42</Data><Data Name='Image'>C:\\reader.exe</Data>"
    L"<Data Name='Device'>\\Device\\HarddiskVolume3</Data></EventData></Event>";

HANDLE WINAPI TestCreateEventW(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR) {
    if (scenario == Scenario::CreateFailure) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    return CreateEventW(nullptr, TRUE, FALSE, nullptr);
}
EVT_HANDLE WINAPI TestSubscribe(EVT_HANDLE, HANDLE signal, LPCWSTR, LPCWSTR,
                               EVT_HANDLE, PVOID context,
                               EVT_SUBSCRIBE_CALLBACK callback, DWORD) {
    signalEvent = signal;
    subscriptionContextWasNull = context == nullptr;
    subscriptionCallbackWasNull = callback == nullptr;
    if (scenario == Scenario::SubscribeFailure) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    if (scenario != Scenario::NoSignal)
        SetEvent(signal); // One notification; timeout does not mean the result is drained.
    return fakeSubscription;
}
EVT_HANDLE WINAPI TestCreateRenderContext(DWORD count, LPCWSTR* paths, DWORD flags) {
    if (count != 2 || flags != EvtRenderContextValues || paths == nullptr ||
        std::wcscmp(paths[0], L"Event/System/EventID") != 0 ||
        std::wcscmp(paths[1], L"Event/System/EventRecordID") != 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return fakeRenderContext;
}
DWORD WINAPI TestWait(HANDLE handle, DWORD timeout) {
    ++waitCalls;
    if (scenario == Scenario::WaitFailure) {
        SetLastError(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    return WaitForSingleObject(handle, scenario == Scenario::NoSignal ? 10 : timeout);
}
BOOL WINAPI TestReset(HANDLE handle) {
    ++resets;
    if (scenario == Scenario::ResetFailure) {
        ++resetFailures;
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (scenario == Scenario::ResetRace && nextCalls.load() > 0) {
        raceRecordPending = true;
        SetEvent(handle);
    }
    return ResetEvent(handle);
}
BOOL WINAPI TestNext(EVT_HANDLE, DWORD, PEVT_HANDLE events, DWORD timeout,
                     DWORD, PDWORD returned) {
    const unsigned call = ++nextCalls;
    *returned = 0;
    if (scenario == Scenario::NextFailure) {
        SetLastError(ERROR_EVT_QUERY_RESULT_STALE);
        return FALSE;
    }
    if (scenario == Scenario::ContinuousUntilStop) {
        events[0] = record;
        *returned = 1;
        Sleep(1);
        return TRUE;
    }
    if (scenario == Scenario::ResetFailure) {
        SetLastError(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    if (scenario == Scenario::EmptyWake) {
        SetLastError(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    if (scenario == Scenario::ResetRace) {
        if (raceRecordPending.exchange(false)) {
            events[0] = record;
            *returned = 1;
            delivered = true;
            return TRUE;
        }
        SetLastError(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    if (scenario == Scenario::TimeoutUntilStop ||
        (scenario == Scenario::TimeoutOnce && call == 1)) {
        if (timeout != 0) Sleep(timeout < 10 ? timeout : 10);
        SetLastError(ERROR_TIMEOUT);
        return FALSE;
    }
    if (scenario == Scenario::Normal && call <= 2) {
        const DWORD count = call == 1 ? 2 : 1;
        for (DWORD i = 0; i < count; ++i) events[i] = record;
        *returned = count;
        if (call == 2) delivered = true;
        // A successful WinEvt call is allowed to leave an unrelated stale
        // last-error value behind; production must not consume it as failure.
        SetLastError(ERROR_EVT_QUERY_RESULT_STALE);
        return TRUE;
    }
    if (!delivered.exchange(true)) {
        events[0] = record;
        *returned = 1;
        return TRUE;
    }
    SetLastError(ERROR_NO_MORE_ITEMS);
    return FALSE;
}
BOOL WINAPI TestRenderDispatch(EVT_HANDLE context, EVT_HANDLE event, DWORD flags,
                       DWORD bytes, PVOID buffer, PDWORD used, PDWORD properties) {
    if (flags == EvtRenderEventValues) {
        *used = static_cast<DWORD>(2 * sizeof(EVT_VARIANT));
        *properties = bytes == 0 ? 0 : 2;
        if (bytes < *used) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        if (scenario == Scenario::TraceValuesFailure) {
            SetLastError(ERROR_INVALID_DATA);
            return FALSE;
        }
        auto* values = static_cast<EVT_VARIANT*>(buffer);
        std::memset(values, 0, 2 * sizeof(EVT_VARIANT));
        values[0].Type = EvtVarTypeUInt16;
        values[0].UInt16Val = 9;
        values[1].Type = EvtVarTypeUInt64;
        values[1].UInt64Val = 9001;
        return context == fakeRenderContext && event == record;
    }
    *used = static_cast<DWORD>((wcslen(eventXml) + 1) * sizeof(wchar_t));
    *properties = 0;
    if (bytes < *used) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (scenario == Scenario::Normal) {
        // Deliver the normal fixture at a controlled source rate. A burst
        // racing the worker's try-lock belongs to the overflow/stop scenarios,
        // not the normal-delivery contract tested here.
        const unsigned previous = xmlRenders.fetch_add(1);
        const ULONGLONG deadline = GetTickCount64() + 1000;
        while (busDeliveries.load() < previous && GetTickCount64() < deadline)
            Sleep(1);
    }
    std::memcpy(buffer, eventXml, *used);
    return TRUE;
}
BOOL WINAPI TestClose(EVT_HANDLE handle) {
    if (handle == record) { ++eventCloses; return TRUE; }
    if (handle == fakeSubscription) { ++subscriptionCloses; return TRUE; }
    if (handle == fakeRenderContext) {
        ++contextCloses;
        if (scenario == Scenario::ContextCloseFailure) {
            SetLastError(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        return TRUE;
    }
    return EvtClose(handle);
}
BOOL WINAPI TestCloseHandle(HANDLE handle) {
    if (handle == signalEvent) ++signalCloses;
    return CloseHandle(handle);
}
}
#define EvtSubscribe TestSubscribe
#define EvtNext TestNext
#define EvtCreateRenderContext TestCreateRenderContext
#define EvtRender TestRenderDispatch
#define EvtClose TestClose
#define CreateEventW TestCreateEventW
#define WaitForSingleObject TestWait
#define ResetEvent TestReset
#define CloseHandle TestCloseHandle
#include "../user/collector_sysmon.cpp"
#undef EvtSubscribe
#undef EvtNext
#undef EvtCreateRenderContext
#undef EvtRender
#undef EvtClose
#undef CreateEventW
#undef WaitForSingleObject
#undef ResetEvent
#undef CloseHandle

namespace {
int failures = 0;
#define CHECK(c) do { if (!(c)) { ++failures; std::fprintf(stderr, "line %d: %s\n", __LINE__, #c); } } while (0)
class Sink : public edr::ISink {
public:
    std::atomic<unsigned> count{0};
    void OnEvent(const edr::Event& ev) override {
        if (ev.pid == 42 && ev.fields.at("operation_type") == "SYSMON_RAW_ACCESS_READ") {
            ++count;
            ++busDeliveries;
        }
    }
};
template<class Predicate> bool Until(Predicate done) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    while (!done() && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return done();
}
uint64_t Counter(const edr::CollectorHealthSnapshot& h, const char* key) {
    const auto it = h.counters.find(key);
    return it == h.counters.end() ? 0 : it->second;
}
void Run(Scenario selected, const char* name) {
    scenario = selected;
    nextCalls = waitCalls = resets = resetFailures = eventCloses =
        subscriptionCloses = signalCloses = contextCloses = 0;
    xmlRenders = busDeliveries = 0;
    delivered = false;
    raceRecordPending = false;
    Sink sink;
    edr::EventBus bus(32);
    bus.Start(&sink);
    std::unique_ptr<edr::ICollector> collector(edr::CreateSysmonCollector(
        false, false, false, false, 32, 1, 1024 * 1024, false, 0, true, {}));
    CHECK(collector->Start(&bus));
    const bool diagnosticScenario = selected == Scenario::TraceValuesFailure ||
        selected == Scenario::ContextCloseFailure;
    if (selected == Scenario::TimeoutOnce || selected == Scenario::Normal ||
        selected == Scenario::ResetRace || diagnosticScenario) {
        const unsigned expected = selected == Scenario::Normal ? 3 : 1;
        CHECK(Until([&] { return sink.count.load() == expected && resets.load() > 0; }));
    } else if (selected == Scenario::NoSignal) {
        CHECK(Until([&] { return Counter(collector->GetHealthSnapshot(), "wait_timeouts") > 0; }));
    } else if (selected == Scenario::EmptyWake) {
        CHECK(Until([&] { return Counter(collector->GetHealthSnapshot(), "next_no_more_items") >= 2; }));
    } else if (selected == Scenario::TimeoutUntilStop) {
        CHECK(Until([&] { return nextCalls.load() >= 2; }));
    } else if (selected == Scenario::ContinuousUntilStop) {
        CHECK(Until([&] { return nextCalls.load() >= 2; }));
    } else {
        CHECK(Until([&] { return collector->GetHealthSnapshot().sourceErrors > 0; }));
        CHECK(Until([&] { return !collector->GetHealthSnapshot().running; }));
        CHECK(collector->GetHealthSnapshot().state == "degraded");
    }
    const auto beforeStop = collector->GetHealthSnapshot();
    const auto begin = std::chrono::steady_clock::now();
    collector->Stop();
    const auto stopMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - begin).count();
    bus.Stop();
    const auto h = collector->GetHealthSnapshot();
    CHECK(stopMs < 500);
    CHECK(!h.running);
    CHECK(subscriptionCloses == 1);
    CHECK(signalCloses == 1);
    CHECK(h.countersAvailable);
    CHECK(Counter(h, "wait_calls") == waitCalls.load());
    CHECK(Counter(h, "next_calls") == nextCalls.load());
    CHECK(Counter(h, "subscribe_attempts") >= 1);
    CHECK(Counter(h, "subscribe_successes") >= 1);
    CHECK(subscriptionContextWasNull.load());
    CHECK(subscriptionCallbackWasNull.load());
    CHECK(Counter(h, "rendered") == Counter(h, "queued") + h.queueDropped);
    CHECK(Counter(h, "queued") == h.eventsPushed);
    CHECK(Counter(h, "pushed") == h.eventsPushed);
    CHECK(Counter(h, "pull_ready") == 1);
    CHECK(Counter(h, "trace_errors") == (diagnosticScenario ? 1u : 0u));
    CHECK(Counter(h, "close_errors") == 0);
    if (selected == Scenario::TimeoutOnce || selected == Scenario::Normal ||
        selected == Scenario::ResetRace || diagnosticScenario) {
        const unsigned expected = selected == Scenario::Normal ? 3 : 1;
        CHECK(sink.count == expected);
        CHECK(h.eventsPushed == expected);
        CHECK(eventCloses == expected);
        CHECK(h.parseErrors == 0 && h.renderErrors == 0 && h.sourceErrors == 0);
        CHECK(Counter(h, "next_drained") == expected);
        CHECK(Counter(h, "next_timeouts") == (selected == Scenario::TimeoutOnce ? 1u : 0u));
        if (selected == Scenario::ResetRace) {
            CHECK(resets == 1);
            CHECK(Counter(h, "next_calls") == 3);
        }
    } else if (selected == Scenario::TimeoutUntilStop) {
        CHECK(resets == 0); // A timeout must never acknowledge an empty result set.
        CHECK(Counter(h, "next_timeouts") >= 2);
        CHECK(h.sourceErrors == 0);
    } else if (selected == Scenario::WaitFailure) {
        CHECK(waitCalls == 1);
        CHECK(h.sourceErrors == 1);
        CHECK(Counter(h, "wait_failures") == 1);
        CHECK(Counter(h, "last_source_error") == ERROR_INVALID_HANDLE);
    } else if (selected == Scenario::NextFailure) {
        CHECK(nextCalls == 1);
        CHECK(h.sourceErrors == 1);
        CHECK(Counter(h, "next_errors") == 1);
        CHECK(Counter(h, "last_source_error") == ERROR_EVT_QUERY_RESULT_STALE);
    } else if (selected == Scenario::ResetFailure) {
        CHECK(resetFailures == 1);
        CHECK(h.sourceErrors == 1);
        CHECK(Counter(h, "reset_failures") == 1);
        CHECK(Counter(h, "last_source_error") == ERROR_INVALID_HANDLE);
    } else if (selected == Scenario::ContinuousUntilStop) {
        CHECK(h.sourceErrors == 0);
        CHECK(Counter(h, "next_drained") == eventCloses);
    } else if (selected == Scenario::NoSignal) {
        CHECK(nextCalls == 0);
        CHECK(Counter(h, "provider_wakes") == 0);
        // Stop can arrive between timeout and the next wait; in that case the
        // loop exits on its stop flag without observing a signal wake.
        CHECK(Counter(h, "stop_wakes") <= 1);
        CHECK(Counter(h, "wait_wakes") == Counter(h, "stop_wakes"));
    } else if (selected == Scenario::EmptyWake) {
        CHECK(Counter(h, "provider_wakes") == 1);
        CHECK(Counter(h, "next_no_more_items") == 2);
        CHECK(Counter(h, "reset_successes") == 1);
    }
    std::printf("scenario=%s pushed=%llu next=%u wait=%u reset=%u source_errors=%llu stop_ms=%lld state=%s\n",
        name, static_cast<unsigned long long>(h.eventsPushed), nextCalls.load(), waitCalls.load(),
        resets.load(), static_cast<unsigned long long>(h.sourceErrors), static_cast<long long>(stopMs),
        beforeStop.state.c_str());
}
void RunStartFailure(Scenario selected, const char* name, uint64_t attempts,
                     uint64_t failuresExpected) {
    scenario = selected;
    nextCalls = waitCalls = resets = resetFailures = eventCloses =
        subscriptionCloses = signalCloses = contextCloses = 0;
    Sink sink;
    edr::EventBus bus(32);
    bus.Start(&sink);
    std::unique_ptr<edr::ICollector> collector(edr::CreateSysmonCollector(
        false, false, false, false, 32, 1, 1024 * 1024, false, 0, true, {}));
    CHECK(!collector->Start(&bus));
    const auto h = collector->GetHealthSnapshot();
    CHECK(!h.running);
    CHECK(h.state == "degraded");
    CHECK(h.sourceErrors == 1);
    CHECK(Counter(h, "subscribe_attempts") == attempts);
    CHECK(Counter(h, "subscribe_failures") == failuresExpected);
    CHECK(Counter(h, "subscribe_successes") == 0);
    CHECK(Counter(h, "pull_ready") == 0);
    CHECK(signalCloses == (selected == Scenario::CreateFailure ? 0u : 1u));
    CHECK(subscriptionCloses == 0);
    bus.Stop();
    std::printf("scenario=%s source_errors=%llu subscribe_attempts=%llu subscribe_failures=%llu state=%s\n",
        name, static_cast<unsigned long long>(h.sourceErrors),
        static_cast<unsigned long long>(Counter(h, "subscribe_attempts")),
        static_cast<unsigned long long>(Counter(h, "subscribe_failures")), h.state.c_str());
}
void RunRestart() {
    scenario = Scenario::WaitFailure;
    nextCalls = waitCalls = resets = resetFailures = eventCloses =
        subscriptionCloses = signalCloses = 0;
    delivered = false;
    raceRecordPending = false;
    Sink sink;
    edr::EventBus bus(32);
    bus.Start(&sink);
    std::unique_ptr<edr::ICollector> collector(edr::CreateSysmonCollector(
        false, false, false, false, 32, 1, 1024 * 1024, false, 0, true, {}));
    CHECK(collector->Start(&bus));
    CHECK(Until([&] { return collector->GetHealthSnapshot().state == "degraded"; }));
    collector->Stop();

    scenario = Scenario::TimeoutOnce;
    nextCalls = waitCalls = resets = resetFailures = eventCloses = 0;
    delivered = false;
    CHECK(collector->Start(&bus));
    CHECK(Until([&] {
        return sink.count.load() == 1 && resets.load() == 1 &&
            nextCalls.load() >= 4;
    }));
    auto active = collector->GetHealthSnapshot();
    CHECK(active.running);
    CHECK(active.state == "running");
    CHECK(active.sourceErrors == 1); // Lifetime count is retained across restart.
    CHECK(Counter(active, "last_source_error") == 0);
    CHECK(Counter(active, "wait_calls") >= 2);
    CHECK(Counter(active, "next_calls") == 4); // First run's EvtNext never started.
    CHECK(Counter(active, "next_timeouts") == 1);
    collector->Stop();
    bus.Stop();
    const auto stopped = collector->GetHealthSnapshot();
    CHECK(!stopped.running);
    CHECK(stopped.state == "stopped");
    CHECK(stopped.sourceErrors == 1);
    CHECK(sink.count == 1 && eventCloses == 1);
    CHECK(subscriptionCloses == 2 && signalCloses == 2);
    std::printf("scenario=restart-after-degraded pushed=%llu next=%u wait=%u source_errors=%llu state=%s\n",
        static_cast<unsigned long long>(stopped.eventsPushed), nextCalls.load(),
        waitCalls.load(), static_cast<unsigned long long>(stopped.sourceErrors),
        active.state.c_str());
}
std::string CaptureTrace(Scenario selected, bool enabled) {
    FILE* capture = std::tmpfile();
    if (capture == nullptr) return {};
    std::fflush(stderr);
    const int saved = _dup(_fileno(stderr));
    _dup2(_fileno(capture), _fileno(stderr));
    SetEnvironmentVariableW(L"EDR_SYSMON_TRACE", enabled ? L"1" : L"0");
    const int beforeFailures = failures;
    Run(selected, enabled ? "trace-enabled" : "trace-disabled");
    std::fflush(stderr);
    std::fseek(capture, 0, SEEK_SET);
    std::string output;
    char line[4096];
    while (std::fgets(line, sizeof(line), capture) != nullptr) output += line;
    _dup2(saved, _fileno(stderr));
    _close(saved);
    std::fclose(capture);
    if (failures != beforeFailures) std::fprintf(stderr, "%s", output.c_str());
    return output;
}

void ValidateTraceJsonl(const std::string& captured, unsigned expectedEvents,
                        bool expectMetadata) {
    std::istringstream input(captured);
    std::string line;
    uint64_t lastSequence = 0;
    uint64_t runId = 0;
    unsigned jsonLines = 0;
    std::map<uint64_t, std::map<std::string, unsigned>> eventStages;
    std::map<uint64_t, std::pair<uint64_t, uint64_t>> eventMetadata;
    while (std::getline(input, line)) {
        if (line.empty() || line.front() != '{') continue;
        jsonlite::Value recordJson;
        try {
            recordJson = jsonlite::parse(line);
        } catch (const std::exception&) {
            CHECK(false && "trace line must parse as JSON");
            continue;
        }
        ++jsonLines;
        CHECK(recordJson.type == jsonlite::Type::Object);
        const auto* component = recordJson.find("component");
        const auto* utc = recordJson.find("utc");
        const auto* pid = recordJson.find("pid");
        const auto* tid = recordJson.find("tid");
        const auto* thisRun = recordJson.find("run_id");
        const auto* sequence = recordJson.find("seq");
        const auto* stage = recordJson.find("stage");
        const auto* success = recordJson.find("success");
        const auto* result = recordJson.find("result");
        const auto* error = recordJson.find("error");
        CHECK(component != nullptr && component->asString() == "edr-sysmon");
        CHECK(utc != nullptr && utc->type == jsonlite::Type::String &&
            utc->str.size() == 24 && utc->str.back() == 'Z');
        CHECK(pid != nullptr && pid->type == jsonlite::Type::Number && pid->number > 0);
        CHECK(tid != nullptr && tid->type == jsonlite::Type::Number && tid->number > 0);
        CHECK(thisRun != nullptr && thisRun->type == jsonlite::Type::Number);
        CHECK(sequence != nullptr && sequence->type == jsonlite::Type::Number);
        CHECK(stage != nullptr && stage->type == jsonlite::Type::String);
        CHECK(success != nullptr && success->type == jsonlite::Type::Bool);
        CHECK(result != nullptr && result->type == jsonlite::Type::String);
        CHECK(error != nullptr && error->type == jsonlite::Type::Number);
        if (thisRun == nullptr || sequence == nullptr || stage == nullptr) continue;
        const uint64_t observedRunId = static_cast<uint64_t>(thisRun->number);
        const uint64_t observedSequence = static_cast<uint64_t>(sequence->number);
        if (runId == 0) runId = observedRunId;
        CHECK(observedRunId == runId);
        CHECK(observedSequence > lastSequence);
        lastSequence = observedSequence;

        const auto* eventSequence = recordJson.find("event_seq");
        if (eventSequence == nullptr || eventSequence->type != jsonlite::Type::Number ||
            eventSequence->number <= 0) continue;
        const uint64_t eventKey = static_cast<uint64_t>(eventSequence->number);
        eventStages[eventKey][stage->str] = static_cast<unsigned>(jsonLines);
        const auto* eventId = recordJson.find("event_id");
        const auto* recordId = recordJson.find("record_id");
        if (eventId != nullptr && recordId != nullptr &&
            eventId->type == jsonlite::Type::Number &&
            recordId->type == jsonlite::Type::Number) {
            eventMetadata[eventKey] = {static_cast<uint64_t>(eventId->number),
                                       static_cast<uint64_t>(recordId->number)};
        }
    }
    CHECK(jsonLines > 0);
    CHECK(eventStages.size() == expectedEvents);
    for (const auto& entry : eventStages) {
        const auto& stages = entry.second;
        CHECK(stages.find("render") != stages.end());
        CHECK(stages.find("queue") != stages.end());
        CHECK(stages.find("parse") != stages.end());
        CHECK(stages.find("bus") != stages.end());
        if (stages.count("queue") && stages.count("parse"))
            CHECK(stages.at("queue") < stages.at("parse"));
        if (stages.count("parse") && stages.count("bus"))
            CHECK(stages.at("parse") < stages.at("bus"));
        if (expectMetadata) {
            CHECK(eventMetadata.find(entry.first) != eventMetadata.end());
            if (eventMetadata.find(entry.first) != eventMetadata.end()) {
                CHECK(eventMetadata.at(entry.first).first == 9);
                CHECK(eventMetadata.at(entry.first).second == 9001);
            }
        }
    }
}
}
int main() {
    SetEnvironmentVariableW(L"EDR_SYSMON_TRACE", L"0");
    Run(Scenario::TimeoutOnce, "notification-timeout-then-event");
    Run(Scenario::TimeoutUntilStop, "timeout-stop");
    Run(Scenario::WaitFailure, "wait-failure");
    Run(Scenario::NextFailure, "next-failure");
    Run(Scenario::ResetFailure, "reset-failure");
    Run(Scenario::ResetRace, "reset-race-arrival");
    Run(Scenario::ContinuousUntilStop, "continuous-drain-stop");
    Run(Scenario::Normal, "normal-event-drain");
    Run(Scenario::NoSignal, "subscription-without-signal");
    Run(Scenario::EmptyWake, "empty-provider-wake");
    RunStartFailure(Scenario::CreateFailure, "create-event-failure", 0, 0);
    RunStartFailure(Scenario::SubscribeFailure, "subscribe-failure", 1, 1);
    RunRestart();
    const std::string traceOff = CaptureTrace(Scenario::Normal, false);
    CHECK(traceOff.find("\"stage\":\"") == std::string::npos);
    const std::string traceOn = CaptureTrace(Scenario::Normal, true);
    ValidateTraceJsonl(traceOn, 3, true);
    CHECK(traceOn.find("\"component\":\"edr-sysmon\"") != std::string::npos);
    CHECK(traceOn.find("\"stage\":\"subscription_start\"") != std::string::npos);
    CHECK(traceOn.find("\"channel\":\"Microsoft-Windows-Sysmon/Operational\"") != std::string::npos);
    CHECK(traceOn.find("\"callback\":null") != std::string::npos);
    CHECK(traceOn.find("\"mode\":\"pull\"") != std::string::npos);
    CHECK(traceOn.find("Event/System/EventID") == std::string::npos); // Property paths are not output data.
    CHECK(traceOn.find("\"event_id\":9") != std::string::npos);
    CHECK(traceOn.find("\"record_id\":9001") != std::string::npos);
    CHECK(traceOn.find("\"stage\":\"parse\"") != std::string::npos);
    CHECK(traceOn.find("\"stage\":\"bus\"") != std::string::npos);
    CHECK(traceOn.find("\"stage\":\"summary\"") != std::string::npos);
    const auto summaryPos = traceOn.find("\"stage\":\"summary\"");
    CHECK(traceOn.find("\"stage\":\"summary\"", summaryPos + 1) == std::string::npos);
    const std::string nextErrorTrace = CaptureTrace(Scenario::NextFailure, true);
    CHECK(nextErrorTrace.find("\"stage\":\"next\",\"success\":false,\"result\":\"error\",\"error\":15011") != std::string::npos);
    const std::string emptyWakeTrace = CaptureTrace(Scenario::EmptyWake, true);
    CHECK(emptyWakeTrace.find("\"result\":\"no_more_items\",\"error\":259") != std::string::npos);
    CHECK(emptyWakeTrace.find("\"result\":\"timeout\",\"error\":1460") == std::string::npos);
    const std::string waitErrorTrace = CaptureTrace(Scenario::WaitFailure, true);
    ValidateTraceJsonl(waitErrorTrace, 0, false);
    CHECK(waitErrorTrace.find("\"stage\":\"wait\",\"success\":false,\"result\":\"wait_failed\",\"error\":6") != std::string::npos);
    CHECK(waitErrorTrace.find("\"wait_result\":4294967295") != std::string::npos);
    const std::string valuesFailureTrace = CaptureTrace(Scenario::TraceValuesFailure, true);
    ValidateTraceJsonl(valuesFailureTrace, 1, false);
    CHECK(valuesFailureTrace.find("\"stage\":\"system_values\",\"success\":false,\"result\":\"render_failed\",\"error\":13") != std::string::npos);
    CHECK(valuesFailureTrace.find("\"stage\":\"bus\",\"success\":true") != std::string::npos);
    const std::string contextCloseFailureTrace = CaptureTrace(Scenario::ContextCloseFailure, true);
    ValidateTraceJsonl(contextCloseFailureTrace, 1, false);
    CHECK(contextCloseFailureTrace.find("\"result\":\"diagnostic_context_close_failed\",\"error\":6") != std::string::npos);
    CHECK(contextCloseFailureTrace.find("\"stage\":\"bus\",\"success\":true") != std::string::npos);
    std::printf("failures=%d\n", failures);
    return failures == 0 ? 0 : 1;
}
