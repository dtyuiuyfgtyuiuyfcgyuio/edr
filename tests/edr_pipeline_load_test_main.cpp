#include <windows.h>
#include "audit_ledger_test_cleanup.h"
#include <psapi.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "alerter.h"
#include "event_bus.h"
#include "json_lite.h"
#include "ntlm_validation_detector.h"
#include "reporter.h"
#include "rule_engine.h"

namespace {

using Clock = std::chrono::steady_clock;
constexpr uint64_t kBaseFiletime100ns = 134000000000000000ULL;

#define LOAD_CHECK(condition) do { if (!(condition)) throw std::runtime_error( \
    std::string("EDR pipeline load check failed at line ") + \
    std::to_string(__LINE__) + ": " #condition); } while (0)

struct Scenario {
    std::string name;
    unsigned durationSeconds = 0;
    unsigned eventsPerSecond = 0;
    size_t reporterCacheLimit = 0;
    unsigned expectedAlerts = 0;
    int expectBusDrops = -1;
    int expectReporterDrops = -1;
    int expectDeliveryFailure = -1;
};

struct ResourceSample {
    double cpuPercent = 0.0;
    uint64_t workingSetBytes = 0;
    uint64_t privateBytes = 0;
};

struct LatencySample {
    uint64_t recordId = 0;
    double milliseconds = 0.0;
};

struct Metrics {
    size_t attempted = 0;
    size_t accepted = 0;
    size_t rejected = 0;
    std::vector<double> pushMs;
    std::vector<double> scheduleLatenessMs;
    std::vector<LatencySample> persistLatency;
    mutable std::mutex mutex;
    size_t consumed = 0;
    std::condition_variable ready;
    std::string error;
};

std::string ReadFile(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    LOAD_CHECK(input.good());
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

unsigned Number(const jsonlite::Value& object, const char* name) {
    const auto* value = object.find(name);
    LOAD_CHECK(value && value->type == jsonlite::Type::Number &&
               value->number >= 0 && value->number <= 1000000000.0);
    return static_cast<unsigned>(value->number);
}

Scenario ReadScenario(const std::string& path, const std::string& name) {
    const jsonlite::Value root = jsonlite::Parser(ReadFile(path)).parse();
    LOAD_CHECK(root.type == jsonlite::Type::Object);
    LOAD_CHECK(root.find("schema_version") &&
               root.find("schema_version")->asNumber() == 1);
    LOAD_CHECK(root.find("source_collector_included") &&
               !root.find("source_collector_included")->asBool(true));
    LOAD_CHECK(root.find("source_event_acceptance_claimed") &&
               !root.find("source_event_acceptance_claimed")->asBool(true));
    LOAD_CHECK(root.find("scope") && root.find("scope")->asString() ==
               "EventBus -> NtlmValidationDetector -> RuleEngine -> Alerter -> Reporter");
    const auto* scenarios = root.find("scenarios");
    LOAD_CHECK(scenarios && scenarios->type == jsonlite::Type::Object);
    const auto it = scenarios->object.find(name);
    LOAD_CHECK(it != scenarios->object.end() &&
               it->second.type == jsonlite::Type::Object);
    const auto& value = it->second;
    Scenario result;
    result.name = name;
    if (name == "quick" || name == "baseline") {
        result.expectedAlerts = Number(value, "expected_alerts");
        LOAD_CHECK(result.expectedAlerts > 0);
    }
    result.durationSeconds = Number(value, "duration_seconds");
    result.eventsPerSecond = Number(value, "events_per_second");
    result.reporterCacheLimit = Number(value, "reporter_cache_limit");
    LOAD_CHECK(result.durationSeconds > 0 && result.eventsPerSecond > 0 &&
               result.reporterCacheLimit > 0);
    const auto* busDrops = value.find("expect_event_bus_drops");
    LOAD_CHECK(busDrops && (busDrops->type == jsonlite::Type::Bool ||
                            busDrops->type == jsonlite::Type::Null));
    result.expectBusDrops = busDrops->type == jsonlite::Type::Null
        ? -1 : (busDrops->boolean ? 1 : 0);
    const auto* reporterDrops = value.find("expect_reporter_drops");
    const auto* deliveryFailure = value.find("expect_delivery_failure");
    LOAD_CHECK(reporterDrops && (reporterDrops->type == jsonlite::Type::Bool ||
                                 reporterDrops->type == jsonlite::Type::Null) &&
               deliveryFailure && (deliveryFailure->type == jsonlite::Type::Bool ||
                                   deliveryFailure->type == jsonlite::Type::Null));
    result.expectReporterDrops = reporterDrops->type == jsonlite::Type::Null
        ? -1 : (reporterDrops->boolean ? 1 : 0);
    result.expectDeliveryFailure = deliveryFailure->type == jsonlite::Type::Null
        ? -1 : (deliveryFailure->boolean ? 1 : 0);
    return result;
}

std::string JoinPath(const std::string& directory, const std::string& filename) {
    if (directory.empty() || directory == ".") return filename;
    const char tail = directory.back();
    return directory + (tail == '\\' || tail == '/' ? "" : "\\") + filename;
}

void EnsureDirectory(const std::string& directory) {
    if (directory.empty() || directory == ".") return;
    const DWORD attributes = GetFileAttributesA(directory.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        LOAD_CHECK((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
        return;
    }
    LOAD_CHECK(CreateDirectoryA(directory.c_str(), nullptr) != FALSE ||
               GetLastError() == ERROR_ALREADY_EXISTS);
}

void DeleteIfPresent(const std::string& path) {
    if (GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES)
        LOAD_CHECK(DeleteFileA(path.c_str()) != FALSE);
}

std::string SourceTimestamp(uint64_t ticks) {
    FILETIME fileTime{};
    fileTime.dwLowDateTime = static_cast<DWORD>(ticks & 0xffffffffULL);
    fileTime.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    SYSTEMTIME systemTime{};
    LOAD_CHECK(FileTimeToSystemTime(&fileTime, &systemTime) != FALSE);
    char text[40]{};
    const int count = std::snprintf(text, sizeof(text),
        "%04u-%02u-%02uT%02u:%02u:%02u.%07lluZ",
        static_cast<unsigned>(systemTime.wYear),
        static_cast<unsigned>(systemTime.wMonth),
        static_cast<unsigned>(systemTime.wDay),
        static_cast<unsigned>(systemTime.wHour),
        static_cast<unsigned>(systemTime.wMinute),
        static_cast<unsigned>(systemTime.wSecond),
        static_cast<unsigned long long>(ticks % 10000000ULL));
    LOAD_CHECK(count > 0 && static_cast<size_t>(count) < sizeof(text));
    return text;
}

edr::Event FailureEvent(size_t sequence, unsigned eventsPerSecond) {
    edr::Event event;
    event.type = EDR_EVT_LOGON;
    const uint64_t ticksPerEvent = std::max<uint64_t>(
        1, 10000000ULL / eventsPerSecond);
    event.ts100ns = kBaseFiletime100ns + sequence * ticksPerEvent;
    event.source = "security_log";
    event.fields[edr::field::kType] = "LOGON";
    event.fields[edr::field::kSource] = event.source;
    event.fields[edr::field::kSecurityEventId] = "4776";
    event.fields[edr::field::kOperationType] = "NTLM_CREDENTIAL_VALIDATION";
    event.fields[edr::field::kAuthenticationPackage] =
        "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
    event.fields[edr::field::kTargetUser] =
        "user" + std::to_string(sequence % 5);
    event.fields[edr::field::kSourceWorkstation] =
        "CLIENT-" + std::to_string(sequence / 12);
    event.fields[edr::field::kStatus] = "0xc000006a";
    event.fields[edr::field::kSecurityComputer] = "LOAD-DC-01";
    event.fields[edr::field::kSecurityEventRecordId] = std::to_string(sequence + 1);
    event.fields[edr::field::kSecurityProviderPid] = "9001";
    event.fields[edr::field::kTimestampProvenance] = "security_log_system_time";
    event.fields[edr::field::kSourceTimestamp] = SourceTimestamp(event.ts100ns);
    return event;
}

double Percentile(const std::vector<double>& values, double fraction) {
    if (values.empty()) return 0.0;
    std::vector<double> sorted(values);
    std::sort(sorted.begin(), sorted.end());
    const size_t rank = static_cast<size_t>(std::ceil(fraction * sorted.size()));
    return sorted[std::max<size_t>(1, rank) - 1];
}

double Maximum(const std::vector<double>& values) {
    return values.empty() ? 0.0 : *std::max_element(values.begin(), values.end());
}

std::string JsonNumber(double value) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(3) << value;
    return out.str();
}

class Pipeline final : public edr::ISink {
public:
    Pipeline(const std::string& rulesPath, const std::string& ledgerPath,
             const std::string& reporterUrl, size_t reporterCacheLimit,
             bool disconnected, Metrics& metrics)
        : alerts(ledgerPath, false, false),
          reporter(reporterUrl, "", reporterCacheLimit,
              [disconnected](const std::string&) { return !disconnected; }),
          sharedMetrics(metrics) {
        engine.LoadFromFile(rulesPath);
        LOAD_CHECK(engine.RuleCount() > 0);
        LOAD_CHECK(reporter.Start());
        alerts.SetSink([this](const std::string& line) {
            /* Queue-full rejection is an expected measured outcome in the
             * deliberately disconnected scenario. Reporter owns that counter. */
            reporter.Enqueue(line);
        });
        engine.SetAlertCallback([this](const edr::Alert& alert) {
            if (alert.ruleId != "EDR-542" && alert.ruleId != "EDR-543") return;
            if (!alert.event) { RecordError("production rule alert has no event"); return; }
            alerts.OnAlert(alert);
            const auto field = alert.event->fields.find(edr::field::kSecurityEventRecordId);
            if (field == alert.event->fields.end()) {
                RecordError("alert lacks the source EventRecordID field");
                return;
            }
            uint64_t recordId = 0;
            try {
                size_t consumed = 0;
                recordId = std::stoull(field->second, &consumed);
                LOAD_CHECK(pushTimes != nullptr);
                LOAD_CHECK(consumed == field->second.size() && recordId > 0 &&
                           recordId <= pushTimes->size());
            } catch (const std::exception&) {
                RecordError("alert EventRecordID is not bound to a push timestamp");
                return;
            }
            const double elapsed = std::chrono::duration<double, std::milli>(
                Clock::now() - (*pushTimes)[static_cast<size_t>(recordId - 1)]).count();
            std::lock_guard<std::mutex> lock(sharedMetrics.mutex);
            sharedMetrics.persistLatency.push_back({recordId, elapsed});
        });
        LOAD_CHECK(alerts.Open());
    }

    void SetPushTimes(std::vector<Clock::time_point>* times) { pushTimes = times; }

    void OnEvent(const edr::Event& event) override {
        edr::Event enriched = event;
        detector.Enrich(enriched);
        engine.OnEvent(enriched);
        {
            std::lock_guard<std::mutex> lock(sharedMetrics.mutex);
            ++sharedMetrics.consumed;
        }
        sharedMetrics.ready.notify_all();
    }

    bool WaitForConsumed(size_t expected, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(sharedMetrics.mutex);
        return sharedMetrics.ready.wait_for(lock, timeout, [&] {
            return sharedMetrics.consumed >= expected;
        });
    }

    std::string Error() const {
        std::lock_guard<std::mutex> lock(errorMutex);
        return error;
    }

    void Close() { alerts.Close(); reporter.Stop(); }

    edr::NtlmValidationDetector detector{edr::NtlmValidationDetectorOptions{true}};
    edr::RuleEngine engine;
    edr::Alerter alerts;
    edr::Reporter reporter;

private:
    void RecordError(const std::string& message) {
        std::lock_guard<std::mutex> lock(errorMutex);
        if (error.empty()) error = message;
    }
    Metrics& sharedMetrics;
    std::vector<Clock::time_point>* pushTimes = nullptr;
    mutable std::mutex errorMutex;
    std::string error;
};

uint64_t ToUint64(FILETIME value) {
    return (static_cast<uint64_t>(value.dwHighDateTime) << 32) |
           static_cast<uint64_t>(value.dwLowDateTime);
}

ResourceSample SampleResources(uint64_t previousCpu100ns,
                               double wallIntervalSeconds,
                               uint64_t* currentCpu100ns) {
    ResourceSample sample;
    HANDLE process = GetCurrentProcess();
    FILETIME creation{}, exit{}, kernel{}, user{};
    PROCESS_MEMORY_COUNTERS_EX memory{};
    memory.cb = sizeof(memory);
    if (GetProcessTimes(process, &creation, &exit, &kernel, &user) &&
        GetProcessMemoryInfo(process,
            reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory))) {
        const uint64_t cpuTicks = ToUint64(kernel) + ToUint64(user);
        if (currentCpu100ns) *currentCpu100ns = cpuTicks;
        const uint64_t cpuDelta = cpuTicks >= previousCpu100ns
            ? cpuTicks - previousCpu100ns : 0;
        SYSTEM_INFO systemInfo{};
        GetSystemInfo(&systemInfo);
        const unsigned processors = std::max<unsigned>(1, systemInfo.dwNumberOfProcessors);
        sample.cpuPercent = wallIntervalSeconds > 0.0
            ? std::min(100.0, static_cast<double>(cpuDelta) / 10000000.0 /
                       wallIntervalSeconds * 100.0 / processors)
            : 0.0;
        sample.workingSetBytes = memory.WorkingSetSize;
        sample.privateBytes = memory.PrivateUsage;
    }
    return sample;
}

void WriteLatencyCsv(const std::string& path,
                     const std::vector<LatencySample>& samples) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    LOAD_CHECK(output.good());
    output << "event_record_id,push_to_alerter_persist_ms\n";
    for (const auto& sample : samples)
        output << sample.recordId << ',' << JsonNumber(sample.milliseconds) << '\n';
    output.flush();
    LOAD_CHECK(output.good());
}

void Run(const Scenario& scenario, const std::string& rulesPath,
         const std::string& evidenceDirectory) {
    EnsureDirectory(evidenceDirectory);
    const size_t eventCount = static_cast<size_t>(scenario.durationSeconds) *
                              scenario.eventsPerSecond;
    const std::string stem = "edr_pipeline_load_" + scenario.name;
    const std::string ledgerPath = JoinPath(evidenceDirectory, stem + ".jsonl");
    const std::string summaryPath = JoinPath(evidenceDirectory, stem + ".json");
    const std::string latencyPath = JoinPath(evidenceDirectory, stem + "_latency.csv");
    RemoveAuditLedgerTestFiles(ledgerPath);
    DeleteIfPresent(summaryPath);
    DeleteIfPresent(latencyPath);
    std::vector<Clock::time_point> pushedAt(eventCount);
    Metrics metrics;
    metrics.attempted = eventCount;
    metrics.pushMs.reserve(eventCount);
    metrics.scheduleLatenessMs.reserve(eventCount);
    Pipeline pipeline(rulesPath, ledgerPath, "http://127.0.0.1:1/ingest",
                      scenario.reporterCacheLimit, scenario.expectDeliveryFailure > 0,
                      metrics);
    pipeline.SetPushTimes(&pushedAt);
    edr::EventBus bus(8192);
    bus.Start(&pipeline);
    std::vector<ResourceSample> resources;
    resources.reserve(scenario.durationSeconds + 2);
    const auto start = Clock::now();
    auto nextResourceSample = start;
    uint64_t previousCpu100ns = 0;
    auto previousResourceSample = start;
    resources.push_back(SampleResources(0, 0, &previousCpu100ns));
    const size_t batchSize = scenario.eventsPerSecond > 1000
        ? std::max<size_t>(1, scenario.eventsPerSecond / 100) : 1;
    for (size_t i = 0; i < eventCount; ++i) {
        const auto scheduled = start + std::chrono::nanoseconds(
            static_cast<int64_t>(i) * 1000000000LL / scenario.eventsPerSecond);
        if (scenario.eventsPerSecond <= 1000 || i % batchSize == 0)
            std::this_thread::sleep_until(scheduled);
        const auto beforePush = Clock::now();
        metrics.scheduleLatenessMs.push_back(std::chrono::duration<double, std::milli>(
            std::max(Clock::duration::zero(), beforePush - scheduled)).count());
        pushedAt[i] = beforePush;
        const auto pushStart = Clock::now();
        const bool accepted = bus.Push(FailureEvent(i, scenario.eventsPerSecond));
        const auto pushEnd = Clock::now();
        metrics.pushMs.push_back(std::chrono::duration<double, std::milli>(
            pushEnd - pushStart).count());
        if (accepted) ++metrics.accepted;
        else ++metrics.rejected;
        if (Clock::now() >= nextResourceSample) {
            const auto now = Clock::now();
            const double interval = std::chrono::duration<double>(
                now - previousResourceSample).count();
            resources.push_back(SampleResources(previousCpu100ns, interval,
                                                &previousCpu100ns));
            previousResourceSample = now;
            nextResourceSample = now + std::chrono::seconds(1);
        }
    }
    const auto producerEnd = Clock::now();
    const double elapsed = std::chrono::duration<double>(producerEnd - start).count();
    const uint64_t droppedBeforeDrain = bus.SnapshotStats().dropped;
    LOAD_CHECK(droppedBeforeDrain <= eventCount);
    const size_t expectedConsumed = eventCount -
        static_cast<size_t>(droppedBeforeDrain);
    const bool drained = pipeline.WaitForConsumed(expectedConsumed,
                                                   std::chrono::minutes(2));
    const auto stopStart = Clock::now();
    bus.Stop();
    const edr::EventBusStats busStats = bus.SnapshotStats();
    const double finalInterval = std::chrono::duration<double>(
        producerEnd - previousResourceSample).count();
    const ResourceSample finalResources = SampleResources(
        previousCpu100ns, finalInterval, &previousCpu100ns);
    resources.push_back(finalResources);
    const edr::Alerter::WriteStatus alertStatus = pipeline.alerts.GetWriteStatus();
    if (scenario.expectedAlerts) {
        const auto deadline = Clock::now() + std::chrono::seconds(5);
        while (pipeline.reporter.QueuedCount() && Clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    pipeline.Close();
    const double stopMs = std::chrono::duration<double, std::milli>(Clock::now() - stopStart).count();
    const edr::Reporter::DeliveryStats deliveryStats = pipeline.reporter.GetDeliveryStats();
    const uint64_t reporterDropped = pipeline.reporter.DroppedCount();
    const size_t reporterQueued = pipeline.reporter.QueuedCount();
    const std::string pipelineError = pipeline.Error();
    std::vector<LatencySample> alertLatencies;
    {
        std::lock_guard<std::mutex> lock(metrics.mutex);
        alertLatencies = metrics.persistLatency;
    }

    std::vector<double> persistMs;
    persistMs.reserve(alertLatencies.size());
    for (const auto& sample : alertLatencies) persistMs.push_back(sample.milliseconds);
    const uint64_t maxWorkingSet = std::max_element(resources.begin(), resources.end(),
        [](const auto& left, const auto& right) {
            return left.workingSetBytes < right.workingSetBytes;
        })->workingSetBytes;
    const uint64_t maxPrivate = std::max_element(resources.begin(), resources.end(),
        [](const auto& left, const auto& right) {
            return left.privateBytes < right.privateBytes;
        })->privateBytes;
    double maxCpu = 0.0;
    for (const auto& sample : resources) maxCpu = std::max(maxCpu, sample.cpuPercent);

    std::ofstream output(summaryPath, std::ios::binary | std::ios::trunc);
    LOAD_CHECK(output.good());
    output << "{\n"
           << "  \"schema_version\": 1,\n"
           << "  \"scenario\": \"" << scenario.name << "\",\n"
           << "  \"duration_seconds_configured\": " << scenario.durationSeconds << ",\n"
           << "  \"duration_seconds_actual\": " << JsonNumber(elapsed) << ",\n"
           << "  \"events_per_second_configured\": " << scenario.eventsPerSecond << ",\n"
           << "  \"events_per_second_actual\": "
           << JsonNumber(metrics.attempted / std::max(0.001, elapsed)) << ",\n"
           << "  \"input_kind\": \"synthetic edr::Event\",\n"
           << "  \"source_collector_included\": false,\n"
           << "  \"source_event_acceptance_claimed\": false,\n"
           << "  \"pipeline_scope\": \"EventBus -> NtlmValidationDetector -> RuleEngine -> Alerter -> Reporter\",\n"
           << "  \"reporter_post_mode\": \""
           << (scenario.expectDeliveryFailure > 0 ? "injected_disconnected" : "injected_success")
           << "\",\n"
           << "  \"attempted\": " << metrics.attempted << ",\n"
           << "  \"accepted\": " << metrics.accepted << ",\n"
           << "  \"rejected\": " << metrics.rejected << ",\n"
           << "  \"consumed\": " << busStats.consumed << ",\n"
           << "  \"event_bus_capacity\": " << busStats.capacity << ",\n"
           << "  \"event_bus_pending\": " << busStats.pending << ",\n"
           << "  \"event_bus_high_watermark\": " << busStats.highWatermark << ",\n"
           << "  \"event_bus_dropped\": " << busStats.dropped << ",\n"
           << "  \"event_bus_overflow_dropped\": " << busStats.overflowDropped << ",\n"
           << "  \"event_bus_consumer_failed\": " << busStats.consumerFailed << ",\n"
           << "  \"event_bus_abandoned\": " << busStats.abandoned << ",\n"
           << "  \"event_bus_deduplicated\": " << busStats.deduplicated << ",\n"
           << "  \"push_latency_ms_p50\": " << JsonNumber(Percentile(metrics.pushMs, .50)) << ",\n"
           << "  \"push_latency_ms_p95\": " << JsonNumber(Percentile(metrics.pushMs, .95)) << ",\n"
           << "  \"push_latency_ms_max\": " << JsonNumber(Maximum(metrics.pushMs)) << ",\n"
           << "  \"schedule_lateness_ms_p50\": " << JsonNumber(Percentile(metrics.scheduleLatenessMs, .50)) << ",\n"
           << "  \"schedule_lateness_ms_p95\": " << JsonNumber(Percentile(metrics.scheduleLatenessMs, .95)) << ",\n"
           << "  \"schedule_lateness_ms_max\": " << JsonNumber(Maximum(metrics.scheduleLatenessMs)) << ",\n"
           << "  \"push_to_alerter_persist_ms_p50\": " << (persistMs.empty() ? "null" : JsonNumber(Percentile(persistMs, .50))) << ",\n"
           << "  \"push_to_alerter_persist_ms_p95\": " << (persistMs.empty() ? "null" : JsonNumber(Percentile(persistMs, .95))) << ",\n"
           << "  \"push_to_alerter_persist_ms_max\": " << (persistMs.empty() ? "null" : JsonNumber(Maximum(persistMs))) << ",\n"
           << "  \"stop_duration_ms\": " << JsonNumber(stopMs) << ",\n"
           << "  \"persisted_alerts\": " << alertLatencies.size() << ",\n"
           << "  \"alerter_write_failures\": " << alertStatus.writeFailures << ",\n"
           << "  \"reporter_queue_limit\": " << scenario.reporterCacheLimit << ",\n"
           << "  \"reporter_queue_depth\": " << reporterQueued << ",\n"
           << "  \"reporter_dropped\": " << reporterDropped << ",\n"
           << "  \"reporter_delivery_attempts\": " << deliveryStats.attempts << ",\n"
           << "  \"reporter_delivery_failures\": " << deliveryStats.failed << ",\n"
           << "  \"resource_sample_count\": " << resources.size() << ",\n"
           << "  \"process_cpu_percent_peak\": " << JsonNumber(maxCpu) << ",\n"
           << "  \"process_working_set_bytes_peak\": " << maxWorkingSet << ",\n"
           << "  \"process_private_bytes_peak\": " << maxPrivate << ",\n"
           << "  \"pipeline_error\": \"" << pipelineError << "\"\n"
           << "}\n";
    output.flush();
    LOAD_CHECK(output.good());
    WriteLatencyCsv(latencyPath, alertLatencies);

    LOAD_CHECK(drained);
    LOAD_CHECK(pipelineError.empty());
    LOAD_CHECK(alertStatus.writable && alertStatus.writeFailures == 0);
    LOAD_CHECK(metrics.accepted + metrics.rejected == metrics.attempted);
    LOAD_CHECK(busStats.pending == 0 && busStats.inFlight == 0 &&
               busStats.consumerFailed == 0 && busStats.abandoned == 0);
    LOAD_CHECK(busStats.consumed + busStats.dropped == eventCount);
    if (scenario.expectBusDrops >= 0)
        LOAD_CHECK((busStats.dropped > 0) == (scenario.expectBusDrops != 0));
    if (scenario.expectReporterDrops >= 0)
        LOAD_CHECK((reporterDropped > 0) == (scenario.expectReporterDrops != 0));
    if (scenario.expectDeliveryFailure >= 0)
        LOAD_CHECK((deliveryStats.failed > 0) == (scenario.expectDeliveryFailure != 0));
    if (scenario.name == "quick" || scenario.name == "baseline")
        LOAD_CHECK(metrics.accepted == eventCount && metrics.rejected == 0 &&
                   busStats.consumed == eventCount && busStats.dropped == 0);
    if (scenario.expectedAlerts) {
        LOAD_CHECK(alertLatencies.size() == scenario.expectedAlerts);
        LOAD_CHECK(deliveryStats.succeeded == scenario.expectedAlerts && reporterQueued == 0);
    }
    LOAD_CHECK(reporterQueued <= scenario.reporterCacheLimit);

    std::printf("scenario=%s configured=%u/s for %us attempted=%zu accepted=%zu rejected=%zu "
                "consumed=%llu event_bus_dropped=%llu reporter_dropped=%llu "
                "persisted_alerts=%zu persist_p95_ms=%.3f cpu_peak_percent=%.3f "
                "working_set_peak_bytes=%llu private_bytes_peak=%llu\n",
        scenario.name.c_str(), scenario.eventsPerSecond, scenario.durationSeconds,
        metrics.attempted, metrics.accepted, metrics.rejected,
        static_cast<unsigned long long>(busStats.consumed),
        static_cast<unsigned long long>(busStats.dropped),
        static_cast<unsigned long long>(reporterDropped), alertLatencies.size(),
        Percentile(persistMs, .95), maxCpu,
        static_cast<unsigned long long>(maxWorkingSet),
        static_cast<unsigned long long>(maxPrivate));
    std::printf("evidence=%s | %s\n", summaryPath.c_str(), latencyPath.c_str());
}

} // namespace

int main(int argc, char** argv) {
    try {
        std::string scenarioName;
        std::string baselinePath = "tests/fixtures/load-baseline.json";
        std::string rulesPath = "rules/rules.json";
        std::string evidenceDirectory = "edr-load-evidence";
        for (int i = 1; i < argc; ++i) {
            const std::string argument(argv[i]);
            auto takeValue = [&]() {
                LOAD_CHECK(i + 1 < argc);
                return std::string(argv[++i]);
            };
            if (argument == "--scenario") scenarioName = takeValue();
            else if (argument == "--baseline") baselinePath = takeValue();
            else if (argument == "--rules") rulesPath = takeValue();
            else if (argument == "--evidence-dir") evidenceDirectory = takeValue();
            else throw std::runtime_error("unknown argument: " + argument);
        }
        LOAD_CHECK(!scenarioName.empty());
        Run(ReadScenario(baselinePath, scenarioName), rulesPath, evidenceDirectory);
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "EDR pipeline load test failed: %s\n", error.what());
        return 1;
    }
}
