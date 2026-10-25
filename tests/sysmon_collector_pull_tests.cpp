/* Run the production collector with real threads, signal event, parser and bus.
 * Only the WinEvt result boundary and explicit failure points are controlled. */
#include <windows.h>
#include <winevt.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <thread>
#include "event_log_bookmark.h"

namespace {
enum class Scenario { TimeoutOnce, TimeoutUntilStop, WaitFailure, NextFailure, Normal };
Scenario scenario;
std::atomic<unsigned> nextCalls{0}, waitCalls{0}, resets{0}, eventCloses{0};
std::atomic<bool> delivered{false};
HANDLE signalEvent = nullptr;
EVT_HANDLE subscription = reinterpret_cast<EVT_HANDLE>(static_cast<uintptr_t>(1));
EVT_HANDLE record = reinterpret_cast<EVT_HANDLE>(static_cast<uintptr_t>(2));
const wchar_t* xml =
    L"<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>9</EventID>"
    L"<Version>2</Version><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
    L"<TimeCreated SystemTime='2026-10-25T01:00:00.0000000Z'/></System><EventData>"
    L"<Data Name='ProcessId'>42</Data><Data Name='Image'>C:\\reader.exe</Data>"
    L"<Data Name='Device'>\\Device\\HarddiskVolume3</Data></EventData></Event>";

EVT_HANDLE WINAPI TestSubscribe(EVT_HANDLE, HANDLE signal, LPCWSTR, LPCWSTR,
                               EVT_HANDLE, PVOID, EVT_SUBSCRIBE_CALLBACK, DWORD) {
    signalEvent = signal;
    SetEvent(signal); // One notification; timeout does not mean the result is drained.
    return subscription;
}
DWORD WINAPI TestWait(HANDLE handle, DWORD timeout) {
    ++waitCalls;
    if (scenario == Scenario::WaitFailure) {
        SetLastError(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    return WaitForSingleObject(handle, timeout);
}
BOOL WINAPI TestReset(HANDLE handle) { ++resets; return ResetEvent(handle); }
BOOL WINAPI TestNext(EVT_HANDLE, DWORD, PEVT_HANDLE events, DWORD timeout,
                     DWORD, PDWORD returned) {
    const unsigned call = ++nextCalls;
    *returned = 0;
    if (scenario == Scenario::NextFailure) {
        SetLastError(ERROR_EVT_QUERY_RESULT_STALE);
        return FALSE;
    }
    if (scenario == Scenario::TimeoutUntilStop ||
        (scenario == Scenario::TimeoutOnce && call == 1)) {
        if (timeout != 0) Sleep(timeout < 10 ? timeout : 10);
        SetLastError(ERROR_TIMEOUT);
        return FALSE;
    }
    if (!delivered.exchange(true)) {
        events[0] = record;
        *returned = 1;
        return TRUE;
    }
    SetLastError(ERROR_NO_MORE_ITEMS);
    return FALSE;
}
BOOL WINAPI TestRender(EVT_HANDLE, EVT_HANDLE, DWORD, DWORD bytes, PVOID buffer,
                       PDWORD used, PDWORD properties) {
    *used = static_cast<DWORD>((wcslen(xml) + 1) * sizeof(wchar_t));
    *properties = 0;
    if (bytes < *used) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    std::memcpy(buffer, xml, *used);
    return TRUE;
}
BOOL WINAPI TestClose(EVT_HANDLE handle) {
    if (handle == record) { ++eventCloses; return TRUE; }
    if (handle == subscription) return TRUE;
    return EvtClose(handle);
}
}
#define EvtSubscribe TestSubscribe
#define EvtNext TestNext
#define EvtRender TestRender
#define EvtClose TestClose
#define WaitForSingleObject TestWait
#define ResetEvent TestReset
#include "../user/collector_sysmon.cpp"
#undef EvtSubscribe
#undef EvtNext
#undef EvtRender
#undef EvtClose
#undef WaitForSingleObject
#undef ResetEvent

namespace {
int failures = 0;
#define CHECK(c) do { if (!(c)) { ++failures; std::fprintf(stderr, "line %d: %s\n", __LINE__, #c); } } while (0)
class Sink : public edr::ISink {
public:
    std::atomic<unsigned> count{0};
    void OnEvent(const edr::Event& ev) override {
        if (ev.pid == 42 && ev.fields.at("operation_type") == "SYSMON_RAW_ACCESS_READ") ++count;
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
    nextCalls = waitCalls = resets = eventCloses = 0;
    delivered = false;
    Sink sink;
    edr::EventBus bus(32);
    bus.Start(&sink);
    std::unique_ptr<edr::ICollector> collector(edr::CreateSysmonCollector(
        false, false, false, false, 32, 1, 1024 * 1024, false, 0, true, {}));
    CHECK(collector->Start(&bus));
    if (selected == Scenario::TimeoutOnce || selected == Scenario::Normal) {
        CHECK(Until([&] { return sink.count.load() == 1 && resets.load() > 0; }));
    } else if (selected == Scenario::TimeoutUntilStop) {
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
    CHECK(h.countersAvailable);
    CHECK(Counter(h, "wait_calls") == waitCalls.load());
    CHECK(Counter(h, "next_calls") == nextCalls.load());
    if (selected == Scenario::TimeoutOnce || selected == Scenario::Normal) {
        CHECK(sink.count == 1);
        CHECK(h.eventsPushed == 1);
        CHECK(eventCloses == 1);
        CHECK(h.parseErrors == 0 && h.renderErrors == 0 && h.sourceErrors == 0);
        CHECK(Counter(h, "next_drained") == 1);
        CHECK(Counter(h, "next_timeouts") == (selected == Scenario::TimeoutOnce ? 1u : 0u));
    } else if (selected == Scenario::TimeoutUntilStop) {
        CHECK(resets == 0); // A timeout must never acknowledge an empty result set.
        CHECK(Counter(h, "next_timeouts") >= 2);
        CHECK(h.sourceErrors == 0);
    } else if (selected == Scenario::WaitFailure) {
        CHECK(waitCalls == 1);
        CHECK(h.sourceErrors == 1);
        CHECK(Counter(h, "last_source_error") == ERROR_INVALID_HANDLE);
    } else if (selected == Scenario::NextFailure) {
        CHECK(nextCalls == 1);
        CHECK(h.sourceErrors == 1);
        CHECK(Counter(h, "last_source_error") == ERROR_EVT_QUERY_RESULT_STALE);
    }
    std::printf("scenario=%s pushed=%llu next=%u wait=%u reset=%u source_errors=%llu stop_ms=%lld state=%s\n",
        name, static_cast<unsigned long long>(h.eventsPushed), nextCalls.load(), waitCalls.load(),
        resets.load(), static_cast<unsigned long long>(h.sourceErrors), static_cast<long long>(stopMs),
        beforeStop.state.c_str());
}
}
int main() {
    Run(Scenario::TimeoutOnce, "notification-timeout-then-event");
    Run(Scenario::TimeoutUntilStop, "timeout-stop");
    Run(Scenario::WaitFailure, "wait-failure");
    Run(Scenario::NextFailure, "next-failure");
    Run(Scenario::Normal, "normal-event-drain");
    std::printf("failures=%d\n", failures);
    return failures == 0 ? 0 : 1;
}
