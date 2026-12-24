#include <windows.h>
#include <winevt.h>

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <iterator>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include "collector.h"
#include "config.h"
#include "edr_event.h"
#include "event_log_bookmark.h"
#include "file_reputation.h"
#include "json_lite.h"
#include "sysmon_parser.h"

namespace edr {

namespace {
std::string WideToUtf8ForTrace(const std::wstring& value) {
    if (value.empty()) return {};
    const int required = WideCharToMultiByte(CP_UTF8, 0, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) return {};
    std::string output(static_cast<size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, value.data(),
            static_cast<int>(value.size()), &output[0], required, nullptr,
            nullptr) != required) {
        return {};
    }
    return output;
}
} // namespace

class SysmonCollector : public ICollector {
public:
    SysmonCollector(bool enableImageLoad, bool enableProcessAccess,
                     bool enableRemoteThread, bool enableNamedPipe,
                     uint32_t queueCapacity,
                     uint32_t workers, uint32_t maxXmlBytes,
                     bool reputationEnable, uint64_t reputationMaxBytes,
                     bool reputationCacheOnlyTrust,
                     EventLogReplayOptions replay)
        : m_enableImageLoad(enableImageLoad),
          m_enableProcessAccess(enableProcessAccess),
          m_enableRemoteThread(enableRemoteThread),
          m_enableNamedPipe(enableNamedPipe),
          m_queueCapacity(queueCapacity),
          m_workerCount(workers),
          m_maxXmlBytes(maxXmlBytes),
          m_replay(CreateEventLogBookmarkStore(replay, L"sysmon",
              L"Microsoft-Windows-Sysmon/Operational",
              static_cast<size_t>(queueCapacity) + workers)) {
        m_reputation.enabled = reputationEnable;
        m_reputation.maxFileBytes = reputationMaxBytes;
        (void)reputationCacheOnlyTrust;
        m_reputation.cacheOnlyTrust = true;
    }

    ~SysmonCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_subscription != nullptr) return true;
        BeginRun();
        if (bus == nullptr) {
            MarkLifecycleFailure(ERROR_INVALID_PARAMETER);
            Trace("start", false, "bus_unavailable", ERROR_INVALID_PARAMETER);
            FinishRun("start_failed");
            return false;
        }
        DWORD subscriptionFlags = EvtSubscribeToFutureEvents;
        EVT_HANDLE bookmark = nullptr;
        m_bus.store(bus);
        m_stop.store(false);
        m_sourceFailed.store(false);
        m_lastSourceError.store(0);
        try {
            for (uint32_t i = 0; i < m_workerCount; ++i) {
                m_workers.emplace_back(&SysmonCollector::WorkerLoop, this);
            }
        } catch (...) {
            StopWorkers();
            m_bus.store(nullptr);
            return false;
        }

        m_signalEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (m_signalEvent == nullptr) {
            const DWORD error = GetLastError();
            MarkLifecycleFailure(error);
            std::fprintf(stderr, "[edr-sysmon] CreateEventW failed: %lu\n",
                         error);
            Trace("signal_create", false, "create_event_failed", error);
            StopWorkers();
            m_bus.store(nullptr);
            FinishRun("start_failed");
            return false;
        }
        Trace("signal_create", true, "created", ERROR_SUCCESS);

        if (m_replay && !PrepareReplay(subscriptionFlags, bookmark)) {
            StopWorkers();
            CloseSignalEvent();
            m_signalEvent = nullptr;
            m_bus.store(nullptr);
            FinishRun("start_failed");
            return false;
        }

        const std::wstring query = SysmonSubscriptionQuery(
            m_enableImageLoad, m_enableProcessAccess, m_enableRemoteThread,
            m_enableNamedPipe);
        m_subscribeAttempts.fetch_add(1);
        Trace("subscription_attempt", true, "calling", ERROR_SUCCESS,
            ",\"channel\":\"Microsoft-Windows-Sysmon/Operational\",\"query\":\"" +
            jsonlite::escape(WideToUtf8ForTrace(query)) + "\",\"flags\":" +
            std::to_string(subscriptionFlags) + ",\"bookmark\":" +
            (bookmark != nullptr ? "true" : "false") +
            ",\"callback\":null,\"mode\":\"pull\"");
        m_subscription = EvtSubscribe(nullptr, m_signalEvent,
            L"Microsoft-Windows-Sysmon/Operational", query.c_str(), bookmark, nullptr,
            nullptr, subscriptionFlags);
        const DWORD subscribeError = m_subscription == nullptr
            ? GetLastError() : ERROR_SUCCESS;
        if (bookmark != nullptr) CloseEventLogHandle(bookmark, "bookmark");
        if (m_subscription == nullptr) {
            m_subscribeFailures.fetch_add(1);
            MarkSourceFailure(subscribeError);
            std::fprintf(stderr, "[edr-sysmon] subscription unavailable: %lu\n",
                         subscribeError);
            Trace("subscription_start", false, "subscribe_failed", subscribeError);
            StopWorkers();
            CloseSignalEvent();
            m_signalEvent = nullptr;
            m_bus.store(nullptr);
            FinishRun("start_failed");
            return false;
        }
        m_subscribeSuccesses.fetch_add(1);
        Trace("subscription_start", true, "subscribed", ERROR_SUCCESS);
        if (m_traceEnabled) CreateSystemRenderContext();
        try {
            m_pullThread = std::thread(&SysmonCollector::PullLoop, this);
        } catch (const std::system_error& ex) {
            MarkLifecycleFailure(ERROR_SUCCESS); // std::error_code is not Win32 last-error.
            Trace("pull_thread_start", false, "thread_create_failed", ERROR_SUCCESS,
                ",\"exception_category\":\"" +
                jsonlite::escape(ex.code().category().name()) + "\",\"exception_code\":" +
                std::to_string(ex.code().value()));
            CloseSystemRenderContext();
            CloseEventLogHandle(m_subscription, "subscription");
            m_subscription = nullptr;
            CloseSignalEvent();
            m_signalEvent = nullptr;
            StopWorkers();
            m_bus.store(nullptr);
            FinishRun("start_failed");
            return false;
        } catch (...) {
            MarkLifecycleFailure(ERROR_SUCCESS);
            Trace("pull_thread_start", false, "thread_create_failed", ERROR_SUCCESS,
                ",\"exception_category\":\"unknown\"");
            CloseSystemRenderContext();
            CloseEventLogHandle(m_subscription, "subscription");
            m_subscription = nullptr;
            CloseSignalEvent();
            m_signalEvent = nullptr;
            StopWorkers();
            m_bus.store(nullptr);
            FinishRun("start_failed");
            return false;
        }
        Trace("pull_thread_start", true, "started", ERROR_SUCCESS);
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        EVT_HANDLE subscription = m_subscription;
        if (m_signalEvent != nullptr) {
            if (SetEvent(m_signalEvent)) {
                Trace("signal", true, "stop_wake_set", ERROR_SUCCESS);
            } else {
                const DWORD error = GetLastError();
                m_signalErrors.fetch_add(1);
                MarkLifecycleFailure(error);
                Trace("signal", false, "stop_wake_failed", error);
            }
        }
        if (m_pullThread.joinable()) m_pullThread.join();
        m_subscription = nullptr;
        if (subscription != nullptr) CloseEventLogHandle(subscription, "subscription");
        CloseSystemRenderContext();
        if (m_signalEvent != nullptr) {
            CloseSignalEvent();
            m_signalEvent = nullptr;
        }
        StopWorkers();
        m_bus.store(nullptr);
        FinishRun(subscription != nullptr ? "stopped" : "stop",
            subscription != nullptr);
    }

    CollectorHealthSnapshot GetHealthSnapshot() const override {
        CollectorHealthSnapshot sample;
        sample.supported = true;
        sample.running = m_pullActive.load() && !m_stop.load();
        {
            std::lock_guard<std::mutex> lock(m_queueMutex);
            sample.queuePending = m_queue.size();
        }
        sample.queueDropped = m_queueDropped.load();
        sample.renderErrors = m_renderErrors.load();
        sample.parseErrors = m_parseErrors.load();
        const auto evictions = m_busOverflowObserved.load();
        const auto rejected = m_busRejected.load();
        sample.busDropped = evictions + rejected;
        sample.countersAvailable = true;
        sample.counters["bus_overflow_observed"] = evictions;
        sample.counters["bus_rejected"] = rejected;
        sample.sourceErrors = m_subscriptionErrors.load();
        sample.eventsPushed = m_pushed.load();
        sample.lastSuccess100ns = m_lastSuccess100ns.load();
        sample.counters["subscribe_attempts"] = m_subscribeAttempts.load();
        sample.counters["subscribe_successes"] = m_subscribeSuccesses.load();
        sample.counters["subscribe_failures"] = m_subscribeFailures.load();
        sample.counters["wait_calls"] = m_waitCalls.load();
        sample.counters["wait_wakes"] = m_waitWakes.load();
        sample.counters["signal_wakes"] = m_waitWakes.load();
        sample.counters["signal_failures"] = m_signalErrors.load();
        sample.counters["provider_wakes"] = m_providerWakes.load();
        sample.counters["stop_wakes"] = m_stopWakes.load();
        sample.counters["wait_timeouts"] = m_waitTimeouts.load();
        sample.counters["wait_failures"] = m_waitFailures.load();
        sample.counters["next_calls"] = m_nextCalls.load();
        sample.counters["next_batches"] = m_nextBatches.load();
        sample.counters["next_errors"] = m_nextErrors.load();
        sample.counters["next_drained"] = m_nextDrained.load();
        sample.counters["next_no_more_items"] = m_nextNoMoreItems.load();
        sample.counters["next_timeouts"] = m_nextTimeouts.load();
        sample.counters["reset_successes"] = m_resetSuccesses.load();
        sample.counters["reset_failures"] = m_resetFailures.load();
        sample.counters["rendered"] = m_rendered.load();
        sample.counters["queued"] = m_queued.load();
        sample.counters["pushed"] = m_pushed.load();
        sample.counters["pull_ready"] = m_pullReady.load();
        sample.counters["trace_errors"] = m_traceErrors.load();
        sample.counters["close_errors"] = m_closeErrors.load();
        sample.counters["last_source_error"] = m_lastSourceError.load();
        sample.state = m_sourceFailed.load() ? "degraded"
            : (sample.running ? "running" : "stopped");
        const auto replay = m_replay ? m_replay->GetStatus()
                                     : EventLogBookmarkStore::Status{};
        sample.replayState = m_replay
            ? EventLogBookmarkStore::StateName(replay.state) : "disabled";
        return sample;
    }

private:
    void BeginRun() {
        static std::atomic<uint64_t> nextRunId{0};
        wchar_t setting[2] = {};
        const DWORD settingLength = GetEnvironmentVariableW(
            L"EDR_SYSMON_TRACE", setting, static_cast<DWORD>(std::size(setting)));
        m_traceEnabled = settingLength == 1 && setting[0] == L'1';
        m_runId = nextRunId.fetch_add(1) + 1;
        m_traceSequence.store(0);
        m_eventTraceSequence.store(0);
        m_summaryEmitted.store(false);
        m_sourceFailed.store(false);
        m_lastSourceError.store(0);
    }

    uint64_t Trace(const char* stage, bool success, const char* result,
                   DWORD error, const std::string& extraJson = {}) {
        if (!m_traceEnabled) return m_traceSequence.fetch_add(1) + 1;
        std::lock_guard<std::mutex> lock(m_traceMutex);
        const uint64_t sequence = m_traceSequence.fetch_add(1) + 1;

        SYSTEMTIME utc = {};
        GetSystemTime(&utc);
        char timestamp[40] = {};
        std::snprintf(timestamp, sizeof(timestamp),
            "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
            static_cast<unsigned>(utc.wYear), static_cast<unsigned>(utc.wMonth),
            static_cast<unsigned>(utc.wDay), static_cast<unsigned>(utc.wHour),
            static_cast<unsigned>(utc.wMinute), static_cast<unsigned>(utc.wSecond),
            static_cast<unsigned>(utc.wMilliseconds));
        constexpr size_t kMaxTraceExtraBytes = 64 * 1024;
        const bool extraTooLarge = extraJson.size() > kMaxTraceExtraBytes;
        if (extraTooLarge) m_traceErrors.fetch_add(1);
        const std::string extra = extraTooLarge
            ? ",\"extra_truncated\":true" : extraJson;
        std::string line = std::string("{\"component\":\"edr-sysmon\",\"utc\":\"") +
            timestamp + "\",\"pid\":" +
            std::to_string(static_cast<unsigned long>(GetCurrentProcessId())) +
            ",\"tid\":" +
            std::to_string(static_cast<unsigned long>(GetCurrentThreadId())) +
            ",\"run_id\":" + std::to_string(m_runId) +
            ",\"seq\":" + std::to_string(sequence) +
            ",\"stage\":\"" + jsonlite::escape(stage) +
            "\",\"success\":" + (success ? "true" : "false") +
            ",\"result\":\"" + jsonlite::escape(result) +
            "\",\"error\":" + std::to_string(error) + extra + "}\n";
        if (std::fwrite(line.data(), 1, line.size(), stderr) != line.size() ||
            std::fflush(stderr) != 0) {
            m_traceErrors.fetch_add(1);
        }
        return sequence;
    }

    void TraceDiagnosticFailure(const char* stage, const char* result,
                                DWORD error, const std::string& extraJson = {}) {
        m_traceErrors.fetch_add(1);
        Trace(stage, false, result, error, extraJson);
    }

    void FinishRun(const char* result, bool logAggregate = false) {
        if (m_summaryEmitted.exchange(true)) return;
        const bool success = !m_sourceFailed.load();
        Trace("summary", success, result,
            success ? ERROR_SUCCESS : static_cast<DWORD>(m_lastSourceError.load()),
            ",\"subscribe_attempts\":" + std::to_string(m_subscribeAttempts.load()) +
            ",\"subscribe_successes\":" + std::to_string(m_subscribeSuccesses.load()) +
            ",\"subscribe_failures\":" + std::to_string(m_subscribeFailures.load()) +
            ",\"wait_wakes\":" + std::to_string(m_waitWakes.load()) +
            ",\"wait_timeouts\":" + std::to_string(m_waitTimeouts.load()) +
            ",\"wait_failures\":" + std::to_string(m_waitFailures.load()) +
            ",\"next_batches\":" + std::to_string(m_nextBatches.load()) +
            ",\"next_drained\":" + std::to_string(m_nextDrained.load()) +
            ",\"next_no_more_items\":" + std::to_string(m_nextNoMoreItems.load()) +
            ",\"next_timeouts\":" + std::to_string(m_nextTimeouts.load()) +
            ",\"next_errors\":" + std::to_string(m_nextErrors.load()) +
            ",\"reset_successes\":" + std::to_string(m_resetSuccesses.load()) +
            ",\"reset_failures\":" + std::to_string(m_resetFailures.load()) +
            ",\"rendered\":" + std::to_string(m_rendered.load()) +
            ",\"queued\":" + std::to_string(m_queued.load()) +
            ",\"pushed\":" + std::to_string(m_pushed.load()) +
            ",\"pull_ready\":" + std::to_string(m_pullReady.load()) +
            ",\"trace_errors\":" + std::to_string(m_traceErrors.load()));
        if (logAggregate) {
            std::fprintf(stderr,
                "[edr-sysmon] rendered=%llu queued=%llu queue_dropped=%llu "
                "render_errors=%llu parse_errors=%llu pushed=%llu bus_overflow_observed=%llu bus_rejected=%llu "
                "subscription_errors=%llu\n",
                static_cast<unsigned long long>(m_rendered.load()),
                static_cast<unsigned long long>(m_queued.load()),
                static_cast<unsigned long long>(m_queueDropped.load()),
                static_cast<unsigned long long>(m_renderErrors.load()),
                static_cast<unsigned long long>(m_parseErrors.load()),
                static_cast<unsigned long long>(m_pushed.load()),
                static_cast<unsigned long long>(m_busOverflowObserved.load()),
                static_cast<unsigned long long>(m_busRejected.load()),
                static_cast<unsigned long long>(m_subscriptionErrors.load()));
        }
    }

    void CloseEventLogHandle(EVT_HANDLE handle, const char* name,
                             uint64_t eventTraceId = 0) {
        if (handle == nullptr) return;
        const BOOL closed = EvtClose(handle);
        const DWORD error = closed ? ERROR_SUCCESS : GetLastError();
        if (!closed) {
            m_closeErrors.fetch_add(1);
            MarkLifecycleFailure(error);
        }
        Trace("close", closed != FALSE, closed ? "closed" : "failed", error,
            ",\"handle\":\"" + jsonlite::escape(name) + "\",\"event_seq\":" +
            std::to_string(eventTraceId));
    }

    void CloseSignalEvent() {
        if (m_signalEvent == nullptr) return;
        const BOOL closed = CloseHandle(m_signalEvent);
        const DWORD error = closed ? ERROR_SUCCESS : GetLastError();
        if (!closed) {
            m_closeErrors.fetch_add(1);
            MarkLifecycleFailure(error);
        }
        Trace("close", closed != FALSE, closed ? "closed" : "failed", error,
            ",\"handle\":\"signal_event\"");
    }

    void CreateSystemRenderContext() {
        LPCWSTR propertyPaths[] = {
            L"Event/System/EventID", L"Event/System/EventRecordID"};
        m_systemRenderContext = EvtCreateRenderContext(2, propertyPaths,
            EvtRenderContextValues);
        const DWORD error = m_systemRenderContext == nullptr
            ? GetLastError() : ERROR_SUCCESS;
        if (m_systemRenderContext == nullptr) {
            TraceDiagnosticFailure("system_render_context", "create_failed", error);
        } else {
            Trace("system_render_context", true, "created", ERROR_SUCCESS);
        }
    }

    void CloseSystemRenderContext() {
        if (m_systemRenderContext == nullptr) return;
        const BOOL closed = EvtClose(m_systemRenderContext);
        const DWORD error = closed ? ERROR_SUCCESS : GetLastError();
        if (!closed) {
            TraceDiagnosticFailure("close", "diagnostic_context_close_failed",
                error, ",\"handle\":\"system_render_context\"");
        } else {
            Trace("close", true, "closed", ERROR_SUCCESS,
                ",\"handle\":\"system_render_context\"");
        }
        m_systemRenderContext = nullptr;
    }

    void RenderSystemMetadata(EVT_HANDLE recordHandle, uint64_t eventTraceId,
                              uint64_t& eventId, uint64_t& recordId,
                              bool& available) {
        eventId = 0;
        recordId = 0;
        available = false;
        if (!m_traceEnabled || m_systemRenderContext == nullptr) return;

        DWORD needed = 0;
        DWORD propertyCount = 0;
        const BOOL sized = EvtRender(m_systemRenderContext, recordHandle,
            EvtRenderEventValues, 0, nullptr, &needed, &propertyCount);
        const DWORD sizeError = sized ? ERROR_SUCCESS : GetLastError();
        constexpr DWORD kMaxSystemValueBytes = 64 * 1024;
        if (sized || sizeError != ERROR_INSUFFICIENT_BUFFER ||
            needed < static_cast<DWORD>(2 * sizeof(EVT_VARIANT)) ||
            needed > kMaxSystemValueBytes) {
            TraceDiagnosticFailure("system_values", "size_failed", sizeError,
                ",\"event_seq\":" + std::to_string(eventTraceId));
            return;
        }
        std::vector<EVT_VARIANT> values(
            (needed + sizeof(EVT_VARIANT) - 1) / sizeof(EVT_VARIANT));
        const DWORD renderBufferBytes = static_cast<DWORD>(
            values.size() * sizeof(EVT_VARIANT));
        DWORD renderedBytes = needed;
        DWORD renderedProperties = 0;
        const BOOL rendered = EvtRender(m_systemRenderContext, recordHandle,
            EvtRenderEventValues, renderBufferBytes, values.data(), &renderedBytes,
            &renderedProperties);
        const DWORD renderError = rendered ? ERROR_SUCCESS : GetLastError();
        if (!rendered || renderedProperties <= 1 ||
            renderedBytes < static_cast<DWORD>(2 * sizeof(EVT_VARIANT)) ||
            renderedBytes > renderBufferBytes) {
            TraceDiagnosticFailure("system_values", "render_failed", renderError,
                ",\"event_seq\":" + std::to_string(eventTraceId));
            return;
        }
        if (values[0].Type == EvtVarTypeUInt16) eventId = values[0].UInt16Val;
        else if (values[0].Type == EvtVarTypeUInt32) eventId = values[0].UInt32Val;
        else {
            TraceDiagnosticFailure("system_values", "event_id_type_unexpected",
                ERROR_INVALID_DATA, ",\"event_seq\":" + std::to_string(eventTraceId));
            return;
        }
        if (values[1].Type == EvtVarTypeUInt64) recordId = values[1].UInt64Val;
        else if (values[1].Type == EvtVarTypeUInt32) recordId = values[1].UInt32Val;
        else {
            TraceDiagnosticFailure("system_values", "record_id_type_unexpected",
                ERROR_INVALID_DATA, ",\"event_seq\":" + std::to_string(eventTraceId));
            return;
        }
        available = true;
        Trace("system_values", true, "rendered", ERROR_SUCCESS,
            ",\"event_seq\":" + std::to_string(eventTraceId) +
            ",\"event_id\":" + std::to_string(eventId) +
            ",\"record_id\":" + std::to_string(recordId));
    }

    void PullLoop() {
        m_pullActive.store(true);
        m_pullReady.fetch_add(1);
        Trace("pull_ready", true, "ready", ERROR_SUCCESS);
        struct ActivityGuard {
            std::atomic<bool>& active;
            ~ActivityGuard() { active.store(false); }
        } activity{m_pullActive};
        constexpr DWORD kBatchSize = 16;
        EVT_HANDLE events[kBatchSize] = {};
        while (!m_stop.load()) {
            m_waitCalls.fetch_add(1);
            DWORD wait = WaitForSingleObject(m_signalEvent, 1000);
            if (wait == WAIT_OBJECT_0) {
                m_waitWakes.fetch_add(1);
                if (m_stop.load()) {
                    m_stopWakes.fetch_add(1);
                    Trace("wait", true, "stop_wake", ERROR_SUCCESS,
                        ",\"wait_result\":" + std::to_string(wait));
                    break;
                }
                m_providerWakes.fetch_add(1);
                Trace("wait", true, "provider_wake", ERROR_SUCCESS,
                    ",\"wait_result\":" + std::to_string(wait));
            }
            if (wait != WAIT_OBJECT_0) {
                if (wait == WAIT_FAILED) {
                    const DWORD error = GetLastError();
                    m_waitFailures.fetch_add(1);
                    MarkSourceFailure(error);
                    Trace("wait", false, "wait_failed", error,
                        ",\"wait_result\":" + std::to_string(wait));
                    break;
                }
                if (wait == WAIT_TIMEOUT) {
                    m_waitTimeouts.fetch_add(1);
                    Trace("wait", true, "timeout", ERROR_SUCCESS,
                        ",\"wait_result\":" + std::to_string(wait));
                    continue;
                }
                m_waitFailures.fetch_add(1);
                MarkLifecycleFailure(ERROR_SUCCESS);
                Trace("wait", false, "unexpected_result", ERROR_SUCCESS,
                    ",\"wait_result\":" + std::to_string(wait));
                break;
            }
            bool resetPerformed = false;
            for (;;) {
                if (m_stop.load()) break;
                DWORD returned = 0;
                EVT_HANDLE subscription = m_subscription;
                m_nextCalls.fetch_add(1);
                if (subscription == nullptr) {
                    const DWORD error = ERROR_INVALID_HANDLE;
                    m_nextErrors.fetch_add(1);
                    MarkLifecycleFailure(error);
                    Trace("next", false, "subscription_unavailable", error,
                        ",\"api_success\":false");
                    break;
                }
                const BOOL nextSucceeded =
                    EvtNext(subscription, kBatchSize, events, 0, 0, &returned);
                const DWORD nextError = nextSucceeded ? ERROR_SUCCESS : GetLastError();
                if (!nextSucceeded) {
                    const DWORD error = nextError;
                    if (error == ERROR_NO_MORE_ITEMS) {
                        m_nextNoMoreItems.fetch_add(1);
                        Trace("next", false, "no_more_items", error,
                            ",\"api_success\":false,\"classification\":\"drained\"");
                        if (resetPerformed) break;
                        resetPerformed = true;
                        const BOOL resetSucceeded = ResetEvent(m_signalEvent);
                        const DWORD resetError = resetSucceeded
                            ? ERROR_SUCCESS : GetLastError();
                        if (!resetSucceeded) {
                            m_resetFailures.fetch_add(1);
                            MarkSourceFailure(resetError);
                            std::fprintf(stderr,
                                "[edr-sysmon] ResetEvent failed: %lu\n", resetError);
                            Trace("reset", false, "failed", resetError);
                        } else {
                            m_resetSuccesses.fetch_add(1);
                            Trace("reset", true, "reset", ERROR_SUCCESS);
                        }
                        if (m_sourceFailed.load()) break;
                        // Recheck once after reset to cover a publication racing
                        // with the empty-result observation. Do not reset again:
                        // a later publication must remain visible to Wait.
                        continue;
                    } else if (error == ERROR_TIMEOUT) {
                        m_nextTimeouts.fetch_add(1);
                        Trace("next", false, "timeout", error,
                            ",\"api_success\":false,\"classification\":\"retry\"");
                        // Keep the notification set and retry after a short pause.
                        // The API can report timeout even though data is readable.
                        if (!m_stop.load()) Sleep(10);
                        continue;
                    } else {
                        const bool stopping = m_stop.load();
                        if (!stopping) {
                            m_nextErrors.fetch_add(1);
                            MarkSourceFailure(error);
                            std::fprintf(stderr, "[edr-sysmon] EvtNext failed: %lu\n", error);
                        }
                        Trace("next", false, stopping ? "error_on_stop" : "error",
                            error, std::string(",\"api_success\":false,\"stopping\":") +
                            (stopping ? "true" : "false"));
                    }
                    break;
                }
                m_nextBatches.fetch_add(1);
                m_nextDrained.fetch_add(returned);
                Trace("next", true, returned == 0 ? "empty_batch" : "batch",
                    ERROR_SUCCESS, ",\"returned\":" + std::to_string(returned));
                for (DWORD i = 0; i < returned; ++i) {
                    const uint64_t eventTraceId = m_eventTraceSequence.fetch_add(1) + 1;
                    RenderAndEnqueue(events[i], eventTraceId);
                    CloseEventLogHandle(events[i], "event_record", eventTraceId);
                    events[i] = nullptr;
                }
            }
            if (m_sourceFailed.load()) break;
        }
    }

    void MarkSourceFailure(DWORD error) {
        m_subscriptionErrors.fetch_add(1);
        m_lastSourceError.store(error);
        m_sourceFailed.store(true);
        if (m_replay) m_replay->MarkSubscriptionError(error);
    }

    void MarkLifecycleFailure(DWORD error) {
        m_subscriptionErrors.fetch_add(1);
        m_lastSourceError.store(error);
        m_sourceFailed.store(true);
    }

    void RenderAndEnqueue(EVT_HANDLE handle, uint64_t eventTraceId) {
        EventLogBookmarkStore::Token replayToken = 0;
        if (m_replay) {
            std::string error;
            if (!m_replay->Capture(handle, replayToken, &error)) {
                m_subscriptionErrors.fetch_add(1);
                std::fprintf(stderr, "[edr-sysmon] bookmark capture failed: %s\n",
                             error.c_str());
                Trace("bookmark", false, "capture_failed", ERROR_SUCCESS,
                    ",\"event_seq\":" + std::to_string(eventTraceId) +
                    ",\"error_kind\":\"bookmark_status_text\",\"detail\":\"" +
                    jsonlite::escape(error) + "\"");
                return;
            }
        }
        DWORD needed = 0, properties = 0;
        const BOOL sized = EvtRender(nullptr, handle, EvtRenderEventXml, 0, nullptr,
            &needed, &properties);
        const DWORD sizeError = sized ? ERROR_SUCCESS : GetLastError();
        if (!sized && sizeError != ERROR_INSUFFICIENT_BUFFER) {
            m_renderErrors.fetch_add(1);
            if (m_replay) (void)m_replay->Complete(replayToken, false);
            Trace("render", false, "xml_size_failed", sizeError,
                ",\"event_seq\":" + std::to_string(eventTraceId));
            return;
        }
        if (needed < sizeof(wchar_t) || needed > m_maxXmlBytes) {
            m_renderErrors.fetch_add(1);
            if (m_replay) (void)m_replay->Complete(replayToken, false);
            Trace("render", false, "xml_size_rejected", ERROR_INSUFFICIENT_BUFFER,
                ",\"event_seq\":" + std::to_string(eventTraceId) +
                ",\"needed\":" + std::to_string(needed));
            return;
        }
        std::vector<wchar_t> buffer((needed + sizeof(wchar_t) - 1) / sizeof(wchar_t));
        const BOOL rendered = EvtRender(nullptr, handle, EvtRenderEventXml, needed,
            buffer.data(), &needed, &properties);
        const DWORD renderError = rendered ? ERROR_SUCCESS : GetLastError();
        if (!rendered) {
            m_renderErrors.fetch_add(1);
            if (m_replay) (void)m_replay->Complete(replayToken, false);
            Trace("render", false, "xml_render_failed", renderError,
                ",\"event_seq\":" + std::to_string(eventTraceId));
            return;
        }
        m_rendered.fetch_add(1);
        std::wstring xml(buffer.data());
        uint64_t eventId = 0;
        uint64_t recordId = 0;
        bool metadataAvailable = false;
        RenderSystemMetadata(handle, eventTraceId, eventId, recordId,
            metadataAvailable);
        const std::string metadata = metadataAvailable
            ? ",\"event_id\":" + std::to_string(eventId) +
                ",\"record_id\":" + std::to_string(recordId)
            : ",\"event_id\":null,\"record_id\":null";
        Trace("render", true, "xml_rendered", ERROR_SUCCESS,
            ",\"event_seq\":" + std::to_string(eventTraceId) + metadata);

        std::unique_lock<std::mutex> lock(m_queueMutex, std::try_to_lock);
        if (!lock.owns_lock() || m_queue.size() >= m_queueCapacity || m_stop.load()) {
            m_queueDropped.fetch_add(1);
            if (m_replay) (void)m_replay->Complete(replayToken, false);
            Trace("queue", false, !lock.owns_lock() ? "lock_busy" :
                (m_stop.load() ? "stopping" : "full"), ERROR_SUCCESS,
                ",\"event_seq\":" + std::to_string(eventTraceId) + metadata);
            return;
        }
        m_queue.push_back(WorkItem{std::move(xml), replayToken, eventTraceId,
            eventId, recordId, metadataAvailable});
        m_queued.fetch_add(1);
        // Keep this line under the queue lock so the worker cannot dequeue and
        // emit parse/bus records before the queue observation is durable.
        Trace("queue", true, "queued", ERROR_SUCCESS,
            ",\"event_seq\":" + std::to_string(eventTraceId) + metadata);
        lock.unlock();
        m_queueCv.notify_one();
    }

    void WorkerLoop() {
        for (;;) {
            WorkItem item;
            {
                std::unique_lock<std::mutex> lock(m_queueMutex);
                m_queueCv.wait(lock, [&] { return m_stop.load() || !m_queue.empty(); });
                if (m_queue.empty()) {
                    if (m_stop.load()) return;
                    continue;
                }
                item = std::move(m_queue.front());
                m_queue.pop_front();
            }
            Event event;
            if (!ParseSysmonXml(item.xml, event)) {
                m_parseErrors.fetch_add(1);
                if (m_replay) (void)m_replay->Complete(item.token, false);
                Trace("parse", false, "parse_failed", ERROR_INVALID_DATA,
                    WorkItemTraceFields(item));
                continue;
            }
            // The live delivery probe enables native metadata rendering. Keep
            // the exact ID in the event so the persisted alert can be joined.
            if (item.metadataAvailable && item.eventId == 9 && item.recordId != 0) {
                event.fields[field::kSysmonRecordId] = std::to_string(item.recordId);
                event.fields[field::kSysmonChannel] = "Microsoft-Windows-Sysmon/Operational";
            }
            EnrichFileReputation(event);
            Trace("parse", true, "parsed", ERROR_SUCCESS,
                WorkItemTraceFields(item));
            EventBus* bus = m_bus.load();
            if (bus != nullptr) {
                if (m_replay) {
                    const auto replay = m_replay;
                    const auto token = item.token;
                    event.onConsumed = [replay, token](bool accepted) {
                        (void)replay->Complete(token, accepted);
                    };
                }
                const auto admission = bus->PushDetailed(event);
                if (admission == EventPushResult::Rejected) {
                    m_busRejected.fetch_add(1);
                    Trace("bus", false, "rejected", ERROR_NOT_ENOUGH_QUOTA, WorkItemTraceFields(item));
                    continue; // PushDetailed has already failed the incoming receipt.
                }
                if (admission == EventPushResult::AcceptedWithEviction)
                    m_busOverflowObserved.fetch_add(1);
                m_pushed.fetch_add(1);
                FILETIME now = {};
                GetSystemTimePreciseAsFileTime(&now);
                m_lastSuccess100ns.store(
                    (static_cast<uint64_t>(now.dwHighDateTime) << 32) |
                    now.dwLowDateTime);
                Trace("bus", true, admission == EventPushResult::Accepted ? "pushed" : "pushed_with_eviction",
                    ERROR_SUCCESS, WorkItemTraceFields(item));
            } else if (m_replay) {
                (void)m_replay->Complete(item.token, false);
                Trace("bus", false, "bus_unavailable", ERROR_INVALID_HANDLE,
                    WorkItemTraceFields(item));
            } else {
                Trace("bus", false, "bus_unavailable", ERROR_INVALID_HANDLE,
                    WorkItemTraceFields(item));
            }
        }
    }

    static const char* ReputationStatus(FileReputationStatus status) {
        switch (status) {
        case FileReputationStatus::Complete: return "complete";
        case FileReputationStatus::Disabled: return "disabled";
        case FileReputationStatus::InvalidPath: return "invalid_path";
        case FileReputationStatus::OpenError: return "open_error";
        case FileReputationStatus::NotDiskFile: return "not_disk_file";
        case FileReputationStatus::UncRejected: return "unc_rejected";
        case FileReputationStatus::DevicePathRejected: return "device_path_rejected";
        case FileReputationStatus::ReparsePointRejected: return "reparse_rejected";
        case FileReputationStatus::FileTooLarge: return "too_large";
        case FileReputationStatus::IdentityError: return "identity_error";
        case FileReputationStatus::ReadError: return "read_error";
        case FileReputationStatus::HashError: return "hash_error";
        case FileReputationStatus::Changed: return "changed";
        default: return "error";
        }
    }

    static const char* SignatureStatus(AuthenticodeStatus status) {
        switch (status) {
        case AuthenticodeStatus::NotChecked: return "not_checked";
        case AuthenticodeStatus::Trusted: return "trusted";
        case AuthenticodeStatus::Unsigned: return "unsigned_embedded";
        case AuthenticodeStatus::Untrusted: return "untrusted";
        case AuthenticodeStatus::Revoked: return "revoked";
        case AuthenticodeStatus::Expired: return "expired";
        case AuthenticodeStatus::Error: return "error";
        default: return "error";
        }
    }

    void EnrichFileReputation(Event& event) {
        const bool sourceSignaturePresent =
            event.fields.find(field::kSignatureStatus) != event.fields.end();
        const bool sourceSignerPresent =
            event.fields.find(field::kSignerSubject) != event.fields.end();
        const std::string* path = nullptr;
        if (event.type == EDR_EVT_PROCESS_START) {
            auto found = event.fields.find(field::kImage);
            if (found != event.fields.end()) path = &found->second;
        } else if (event.type == EDR_EVT_IMAGE_LOAD) {
            auto found = event.fields.find(field::kTargetImage);
            if (found != event.fields.end()) path = &found->second;
        } else if (event.type == EDR_EVT_FILE_CREATE) {
            auto found = event.fields.find(field::kFilePath);
            if (found != event.fields.end()) path = &found->second;
        } else if (event.type == EDR_EVT_THREAD_CREATE) {
            auto found = event.fields.find(field::kImage);
            if (found != event.fields.end()) path = &found->second;
        } else {
            event.fields[field::kFileReputationStatus] = "not_applicable";
            return;
        }
        if (path == nullptr || path->empty()) {
            event.fields[field::kFileReputationStatus] = "invalid_path";
            return;
        }

        FileReputationResult result = GetFileReputation(*path, m_reputation);
        event.fields[field::kFileReputationStatus] = ReputationStatus(result.status);
        event.fields[field::kFileReputationCode] = std::to_string(result.statusCode);
        event.fields[field::kCatalogSignatureSupported] =
            result.catalogSignaturesSupported ? "true" : "false";
        if (!result.sha256.empty()) event.fields[field::kSha256] = result.sha256;
        if (!sourceSignaturePresent)
            event.fields[field::kSignatureStatus] =
                SignatureStatus(result.authenticode);
        char statusCode[16] = {};
        std::snprintf(statusCode, sizeof(statusCode), "0x%08x",
            static_cast<unsigned int>(result.authenticodeStatusCode));
        event.fields[field::kSignatureStatusCode] = statusCode;
        if (result.signer.available) {
            std::string subject = WideToUtf8(result.signer.subject.c_str());
            std::string issuer = WideToUtf8(result.signer.issuer.c_str());
            if (!sourceSignerPresent && !subject.empty())
                event.fields[field::kSignerSubject] = subject;
            if (!issuer.empty()) event.fields[field::kSignerIssuer] = issuer;
            if (!result.signer.certificateSha256.empty())
                event.fields[field::kSignerCertificateSha256] =
                    result.signer.certificateSha256;
        }
    }

    void StopWorkers() {
        m_stop.store(true);
        m_queueCv.notify_all();
        for (auto& worker : m_workers) {
            if (worker.joinable()) worker.join();
        }
        m_workers.clear();
    }

    bool PrepareReplay(DWORD& flags, EVT_HANDLE& bookmark) {
        std::string error;
        if (!m_replay->Open(&error) ||
            !m_replay->PrepareSubscription(flags, bookmark)) {
            m_subscriptionErrors.fetch_add(1);
            m_sourceFailed.store(true);
            m_lastSourceError.store(0); // Bookmark status has no Win32 error code.
            if (error.empty()) error = m_replay->GetStatus().lastError;
            std::fprintf(stderr, "[edr-sysmon] bookmark unavailable: %s\n",
                         error.c_str());
            Trace("bookmark_start", false, "unavailable", ERROR_SUCCESS,
                ",\"error_kind\":\"bookmark_status_text\",\"detail\":\"" +
                jsonlite::escape(error) + "\"");
            return false;
        }
        Trace("bookmark_start", true, "ready", ERROR_SUCCESS);
        return true;
    }

    struct WorkItem {
        std::wstring xml;
        EventLogBookmarkStore::Token token = 0;
        uint64_t eventTraceId = 0;
        uint64_t eventId = 0;
        uint64_t recordId = 0;
        bool metadataAvailable = false;
    };

    static std::string WorkItemTraceFields(const WorkItem& item) {
        std::string fields = ",\"event_seq\":" + std::to_string(item.eventTraceId);
        fields += item.metadataAvailable
            ? ",\"event_id\":" + std::to_string(item.eventId) +
                ",\"record_id\":" + std::to_string(item.recordId) +
                ",\"record_id_exact\":\"" + std::to_string(item.recordId) + "\""
            : ",\"event_id\":null,\"record_id\":null";
        return fields;
    }

    bool m_enableImageLoad;
    bool m_enableProcessAccess;
    bool m_enableRemoteThread;
    bool m_enableNamedPipe;
    size_t m_queueCapacity;
    uint32_t m_workerCount;
    DWORD m_maxXmlBytes;
    std::shared_ptr<EventLogBookmarkStore> m_replay;
    FileReputationSettings m_reputation;
    std::atomic<EventBus*> m_bus{nullptr};
    std::atomic<bool> m_stop{false};
    std::atomic<bool> m_pullActive{false};
    std::atomic<uint64_t> m_lastSuccess100ns{0};
    EVT_HANDLE m_subscription = nullptr;
    HANDLE m_signalEvent = nullptr;
    std::thread m_pullThread;
    EVT_HANDLE m_systemRenderContext = nullptr;
    mutable std::mutex m_queueMutex;
    std::condition_variable m_queueCv;
    std::deque<WorkItem> m_queue;
    std::vector<std::thread> m_workers;
    std::atomic<uint64_t> m_rendered{0};
    std::atomic<uint64_t> m_queued{0};
    std::atomic<uint64_t> m_queueDropped{0};
    std::atomic<uint64_t> m_renderErrors{0};
    std::atomic<uint64_t> m_parseErrors{0};
    std::atomic<uint64_t> m_pushed{0};
    std::atomic<uint64_t> m_busOverflowObserved{0};
    std::atomic<uint64_t> m_busRejected{0};
    std::atomic<uint64_t> m_subscriptionErrors{0};
    std::atomic<uint64_t> m_subscribeAttempts{0};
    std::atomic<uint64_t> m_subscribeSuccesses{0};
    std::atomic<uint64_t> m_subscribeFailures{0};
    std::atomic<uint64_t> m_waitCalls{0};
    std::atomic<uint64_t> m_waitWakes{0};
    std::atomic<uint64_t> m_signalErrors{0};
    std::atomic<uint64_t> m_providerWakes{0};
    std::atomic<uint64_t> m_stopWakes{0};
    std::atomic<uint64_t> m_waitTimeouts{0};
    std::atomic<uint64_t> m_waitFailures{0};
    std::atomic<uint64_t> m_nextCalls{0};
    std::atomic<uint64_t> m_nextBatches{0};
    std::atomic<uint64_t> m_nextErrors{0};
    std::atomic<uint64_t> m_nextDrained{0};
    std::atomic<uint64_t> m_nextNoMoreItems{0};
    std::atomic<uint64_t> m_nextTimeouts{0};
    std::atomic<uint64_t> m_resetSuccesses{0};
    std::atomic<uint64_t> m_resetFailures{0};
    std::atomic<uint64_t> m_pullReady{0};
    std::atomic<uint64_t> m_traceErrors{0};
    std::atomic<uint64_t> m_closeErrors{0};
    std::atomic<uint64_t> m_lastSourceError{0};
    std::atomic<bool> m_sourceFailed{false};
    std::atomic<bool> m_summaryEmitted{false};
    std::atomic<uint64_t> m_traceSequence{0};
    std::atomic<uint64_t> m_eventTraceSequence{0};
    uint64_t m_runId = 0;
    bool m_traceEnabled = false;
    std::mutex m_traceMutex;
};

ICollector* CreateSysmonCollector(bool enableImageLoad, bool enableProcessAccess,
                                   bool enableRemoteThread, bool enableNamedPipe,
                                   uint32_t queueCapacity,
                                   uint32_t workers, uint32_t maxXmlBytes,
                                   bool reputationEnable, uint64_t reputationMaxBytes,
                                   bool reputationCacheOnlyTrust,
                                   EventLogReplayOptions replay) {
    return new SysmonCollector(enableImageLoad, enableProcessAccess,
        enableRemoteThread, enableNamedPipe, queueCapacity, workers, maxXmlBytes,
        reputationEnable, reputationMaxBytes, reputationCacheOnlyTrust,
        std::move(replay));
}

} // namespace edr
