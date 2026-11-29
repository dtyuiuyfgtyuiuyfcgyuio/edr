#include <windows.h>
#include "audit_ledger_test_cleanup.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <mutex>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "alerter.h"
#include "event_bus.h"
#include "json_lite.h"
#include "ntlm_validation_detector.h"
#include "rule_engine.h"

namespace {

using Clock = std::chrono::steady_clock;
constexpr uint64_t kBaseFiletime100ns = 134000000000000000ULL;
constexpr uint64_t kTicksPerEvent = 100000ULL; // 10 ms source-time interval.
constexpr unsigned kEventsPerSecond = 100;
constexpr unsigned kFailuresPerSource = 12;

#define LOAD_CHECK(condition) do { if (!(condition)) throw std::runtime_error( \
    std::string("NTLM load check failed at line ") + \
    std::to_string(__LINE__) + ": " #condition); } while (0)

struct PersistedLatency {
    uint64_t recordId = 0;
    std::string ruleId;
    double milliseconds = 0.0;
};

struct Pipeline final : edr::ISink {
    Pipeline(const std::string& rulePath, const std::string& ledgerPath,
             std::vector<Clock::time_point>* pushTimes,
             edr::Alerter::AppendFunction append = {})
        : detector(edr::NtlmValidationDetectorOptions{true}),
          alerts(ledgerPath, false, false, std::move(append)),
          pushedAt(pushTimes) {
        engine.LoadFromFile(rulePath);
        LOAD_CHECK(engine.RuleCount() > 0);
        engine.SetAlertCallback([this](const edr::Alert& alert) {
            if (alert.ruleId != "EDR-542" && alert.ruleId != "EDR-543") return;
            const auto* event = alert.event;
            if (!event) {
                RecordError("production rule callback has no event");
                return;
            }
            const auto idField = event->fields.find("security_event_record_id");
            if (idField == event->fields.end()) {
                RecordError("alert event has no Security EventRecordID");
                return;
            }
            uint64_t recordId = 0;
            try {
                size_t consumed = 0;
                recordId = std::stoull(idField->second, &consumed);
                if (consumed != idField->second.size() || recordId == 0)
                    throw std::invalid_argument("record id");
            } catch (...) {
                RecordError("alert EventRecordID is not a positive integer");
                return;
            }

            const auto before = alerts.GetWriteStatus();
            alerts.OnAlert(alert);
            const auto after = alerts.GetWriteStatus();
            if (!appendExpectedFailure) {
                if (!after.writable || after.writeFailures != before.writeFailures ||
                    after.chainSequence != before.chainSequence + 1) {
                    RecordError("alert did not advance the flushed ledger chain");
                    return;
                }
                if (!pushedAt || recordId > pushedAt->size()) {
                    RecordError("alert EventRecordID has no matching Push timestamp");
                    return;
                }
                const double elapsed = std::chrono::duration<double, std::milli>(
                    Clock::now() - (*pushedAt)[static_cast<size_t>(recordId - 1)]
                ).count();
                std::lock_guard<std::mutex> lock(mutex);
                persistedLatencies.push_back({recordId, alert.ruleId, elapsed});
            } else {
                if (after.writable || after.writeFailures != before.writeFailures + 1 ||
                    after.chainSequence != before.chainSequence ||
                    after.lastError.find("injected") == std::string::npos) {
                    RecordError("append failure was not surfaced in Alerter status");
                }
                std::lock_guard<std::mutex> lock(mutex);
                ++failedAppendAlerts;
            }
        });
        LOAD_CHECK(alerts.Open());
    }

    void OnEvent(const edr::Event& event) override {
        edr::Event enriched = event;
        detector.Enrich(enriched);
        engine.OnEvent(enriched);
        {
            std::lock_guard<std::mutex> lock(mutex);
            ++consumed;
        }
        ready.notify_all();
    }

    bool WaitForConsumed(size_t expected, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex);
        return ready.wait_for(lock, timeout, [&] { return consumed >= expected; });
    }

    size_t Consumed() const {
        std::lock_guard<std::mutex> lock(mutex);
        return consumed;
    }

    size_t PersistedAlertCount() const {
        std::lock_guard<std::mutex> lock(mutex);
        return persistedLatencies.size();
    }

    std::vector<PersistedLatency> PersistedLatencies() const {
        std::lock_guard<std::mutex> lock(mutex);
        return persistedLatencies;
    }

    size_t FailedAppendAlerts() const {
        std::lock_guard<std::mutex> lock(mutex);
        return failedAppendAlerts;
    }

    std::string Error() const {
        std::lock_guard<std::mutex> lock(mutex);
        return error;
    }

    void Close() { alerts.Close(); }

    edr::NtlmValidationDetector detector;
    edr::RuleEngine engine;
    edr::Alerter alerts;
    std::vector<Clock::time_point>* pushedAt;
    bool appendExpectedFailure = false;
    mutable std::mutex mutex;
    std::condition_variable ready;
    size_t consumed = 0;
    size_t failedAppendAlerts = 0;
    std::string error;
    std::vector<PersistedLatency> persistedLatencies;

private:
    void RecordError(const std::string& message) {
        std::lock_guard<std::mutex> lock(mutex);
        if (error.empty()) error = message;
    }
};

std::string JoinPath(const std::string& directory, const char* filename) {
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

std::string SourceTimestamp(uint64_t filetime100ns) {
    FILETIME fileTime{};
    fileTime.dwLowDateTime = static_cast<DWORD>(filetime100ns & 0xffffffffULL);
    fileTime.dwHighDateTime = static_cast<DWORD>(filetime100ns >> 32);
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
        static_cast<unsigned long long>(filetime100ns % 10000000ULL));
    LOAD_CHECK(count > 0 && static_cast<size_t>(count) < sizeof(text));
    return text;
}

edr::Event FailureEvent(size_t sequence) {
    edr::Event event;
    event.type = EDR_EVT_LOGON;
    event.ts100ns = kBaseFiletime100ns + sequence * kTicksPerEvent;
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
        "CLIENT-" + std::to_string(sequence / kFailuresPerSource);
    event.fields[edr::field::kStatus] = "0xc000006a";
    event.fields[edr::field::kSecurityComputer] = "LOAD-DC-01";
    event.fields[edr::field::kSecurityEventRecordId] =
        std::to_string(sequence + 1);
    event.fields[edr::field::kSecurityProviderPid] = "9001";
    event.fields[edr::field::kTimestampProvenance] =
        "security_log_system_time";
    event.fields[edr::field::kSourceTimestamp] = SourceTimestamp(event.ts100ns);
    return event;
}

double Percentile95(const std::vector<double>& values) {
    LOAD_CHECK(!values.empty());
    std::vector<double> sorted(values);
    std::sort(sorted.begin(), sorted.end());
    const size_t nearestRank = static_cast<size_t>(
        std::ceil(0.95 * static_cast<double>(sorted.size())));
    return sorted[std::max<size_t>(1, nearestRank) - 1];
}

double Maximum(const std::vector<double>& values) {
    LOAD_CHECK(!values.empty());
    return *std::max_element(values.begin(), values.end());
}

std::string JsonNumber(double value) {
    std::ostringstream output;
    output << std::fixed << std::setprecision(3) << value;
    return output.str();
}

size_t CountAndValidateJsonl(const std::string& path, size_t expected,
                             uint64_t* finalSequence = nullptr) {
    std::ifstream input(path, std::ios::binary);
    LOAD_CHECK(input.good());
    std::string line;
    size_t count = 0;
    uint64_t expectedSequence = 1;
    while (std::getline(input, line)) {
        LOAD_CHECK(!line.empty());
        const auto value = jsonlite::Parser(line).parse();
        LOAD_CHECK(value.type == jsonlite::Type::Object);
        const auto* rule = value.find("rule");
        const auto* fields = value.find("fields");
        const auto* sequence = value.find("chain_seq");
        const auto* chainHash = value.find("chain_hash");
        LOAD_CHECK(rule && rule->type == jsonlite::Type::String &&
                   (rule->str == "EDR-542" || rule->str == "EDR-543"));
        LOAD_CHECK(fields && fields->type == jsonlite::Type::Object);
        LOAD_CHECK(sequence && sequence->type == jsonlite::Type::Number &&
                   sequence->number == static_cast<double>(expectedSequence));
        LOAD_CHECK(chainHash && chainHash->type == jsonlite::Type::String &&
                   chainHash->str.size() == 64);
        const auto* recordId = fields->find("security_event_record_id");
        const auto* correlation = fields->find("ntlm_validation_correlation_id");
        LOAD_CHECK(recordId && recordId->type == jsonlite::Type::String);
        LOAD_CHECK(correlation && correlation->type == jsonlite::Type::String &&
                   !correlation->str.empty());
        ++count;
        ++expectedSequence;
    }
    LOAD_CHECK(!input.bad());
    LOAD_CHECK(count == expected);
    if (finalSequence) *finalSequence = expectedSequence - 1;
    return count;
}

void WriteLatencyCsv(const std::string& path,
                     const std::vector<PersistedLatency>& latencies) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    LOAD_CHECK(output.good());
    output << "record_id,rule_id,push_to_alerter_persist_ms\n";
    for (const auto& latency : latencies)
        output << latency.recordId << ',' << latency.ruleId << ','
               << JsonNumber(latency.milliseconds) << '\n';
    output.flush();
    LOAD_CHECK(output.good());
}

void WriteSummary(const std::string& path, unsigned durationSeconds,
                  size_t eventCount, double elapsedSeconds,
                  size_t acceptedPushes, size_t rejectedPushes,
                  size_t consumedEvents, const edr::EventBusStats& busStats,
                  const std::vector<double>& pushDurationsUs,
                  const std::vector<double>& scheduleLatenessMs,
                  const std::vector<PersistedLatency>& latencies,
                  const edr::Alerter::WriteStatus& writeStatus,
                  size_t jsonlRecords) {
    const std::vector<double> persistMs = [&] {
        std::vector<double> values;
        values.reserve(latencies.size());
        for (const auto& item : latencies) values.push_back(item.milliseconds);
        return values;
    }();
    const double pushP95 = Percentile95(pushDurationsUs);
    const double pushMax = Maximum(pushDurationsUs);
    const double persistP95 = Percentile95(persistMs);
    const double persistMax = Maximum(persistMs);
    const double scheduleLateMax = Maximum(scheduleLatenessMs);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    LOAD_CHECK(output.good());
    output << "{\n"
           << "  \"duration_seconds\": " << durationSeconds << ",\n"
           << "  \"configured_events_per_second\": " << kEventsPerSecond << ",\n"
           << "  \"attempted_pushes\": " << eventCount << ",\n"
           << "  \"accepted_pushes\": " << acceptedPushes << ",\n"
           << "  \"rejected_pushes\": " << rejectedPushes << ",\n"
           << "  \"push_call_p95_us\": " << JsonNumber(pushP95) << ",\n"
           << "  \"push_call_max_us\": " << JsonNumber(pushMax) << ",\n"
           << "  \"schedule_lateness_max_ms\": " << JsonNumber(scheduleLateMax) << ",\n"
           << "  \"producer_elapsed_seconds\": " << JsonNumber(elapsedSeconds) << ",\n"
           << "  \"consumed_events\": " << consumedEvents << ",\n"
           << "  \"bus_capacity\": " << busStats.capacity << ",\n"
           << "  \"bus_high_watermark\": " << busStats.highWatermark << ",\n"
           << "  \"bus_pending\": " << busStats.pending << ",\n"
           << "  \"bus_in_flight\": " << busStats.inFlight << ",\n"
           << "  \"bus_dropped\": " << busStats.dropped << ",\n"
           << "  \"bus_overflow_dropped\": " << busStats.overflowDropped << ",\n"
           << "  \"bus_consumer_failed\": " << busStats.consumerFailed << ",\n"
           << "  \"bus_abandoned\": " << busStats.abandoned << ",\n"
           << "  \"bus_consumed\": " << busStats.consumed << ",\n"
           << "  \"persisted_alerts\": " << latencies.size() << ",\n"
           << "  \"jsonl_records\": " << jsonlRecords << ",\n"
           << "  \"push_to_alerter_persist_p95_ms\": " << JsonNumber(persistP95) << ",\n"
           << "  \"push_to_alerter_persist_max_ms\": " << JsonNumber(persistMax) << ",\n"
           << "  \"alerter_write_failures\": " << writeStatus.writeFailures << ",\n"
           << "  \"alerter_chain_sequence\": " << writeStatus.chainSequence << ",\n"
           << "  \"full_sixty_second_run\": "
           << ((durationSeconds == 60 && eventCount == 6000) ? "true" : "false")
           << "\n}\n";
    output.flush();
    LOAD_CHECK(output.good());
}

void RunFailureInjection(const std::string& rulePath,
                         const std::string& ledgerPath) {
    RemoveAuditLedgerTestFiles(ledgerPath);
    {
        std::ofstream empty(ledgerPath, std::ios::binary | std::ios::trunc);
        LOAD_CHECK(empty.good());
    }
    std::vector<Clock::time_point> noPushTimes(12, Clock::now());
    size_t appendCalls = 0;
    Pipeline pipeline(rulePath, ledgerPath, &noPushTimes,
        [&](const std::string&, std::string& error) {
            ++appendCalls;
            error = "injected JSONL append failure";
            return false;
        });
    pipeline.appendExpectedFailure = true;
    edr::EventBus bus(64);
    bus.Start(&pipeline);
    for (size_t i = 0; i < noPushTimes.size(); ++i) {
        const auto event = FailureEvent(i);
        LOAD_CHECK(bus.Push(event));
    }
    const bool drained = pipeline.WaitForConsumed(noPushTimes.size(),
                                                   std::chrono::seconds(10));
    bus.Stop();
    const auto stats = bus.SnapshotStats();
    const auto status = pipeline.alerts.GetWriteStatus();
    pipeline.Close();
    LOAD_CHECK(drained && pipeline.Consumed() == noPushTimes.size());
    LOAD_CHECK(stats.dropped == 0 && stats.pending == 0 && stats.inFlight == 0);
    LOAD_CHECK(appendCalls == 1 && pipeline.FailedAppendAlerts() == 1);
    LOAD_CHECK(!status.writable && status.writeFailures == 1 &&
               status.chainSequence == 0 &&
               status.lastError == "injected JSONL append failure");
    LOAD_CHECK(pipeline.Error().empty());
    std::ifstream ledger(ledgerPath, std::ios::binary);
    const std::string bytes((std::istreambuf_iterator<char>(ledger)),
                            std::istreambuf_iterator<char>());
    LOAD_CHECK(bytes.empty());
}

void RunLoad(const std::string& rulePath, const std::string& evidenceDirectory,
             unsigned durationSeconds) {
    const size_t eventCount = static_cast<size_t>(durationSeconds) *
                              kEventsPerSecond;
    const size_t expectedAlerts = eventCount / kFailuresPerSource;
    const std::string ledgerPath = JoinPath(evidenceDirectory,
                                             "ntlm_validation_load_alerts.jsonl");
    const std::string summaryPath = JoinPath(evidenceDirectory,
                                              "ntlm_validation_load_results.json");
    const std::string latencyPath = JoinPath(evidenceDirectory,
                                              "ntlm_validation_load_latency.csv");
    const std::string failurePath = JoinPath(evidenceDirectory,
        "ntlm_validation_append_failure.jsonl");
    EnsureDirectory(evidenceDirectory);
    RemoveAuditLedgerTestFiles(ledgerPath);
    DeleteIfPresent(summaryPath);
    DeleteIfPresent(latencyPath);
    DeleteIfPresent(failurePath);

    std::vector<Clock::time_point> pushedAt(eventCount);
    std::vector<double> pushDurationsUs;
    std::vector<double> scheduleLatenessMs;
    pushDurationsUs.reserve(eventCount);
    scheduleLatenessMs.reserve(eventCount);
    Pipeline pipeline(rulePath, ledgerPath, &pushedAt);
    LOAD_CHECK(pipeline.engine.RuleCount() >= 534);
    edr::EventBus bus(8192);
    bus.Start(&pipeline);

    const auto start = Clock::now();
    uint64_t previousTimestamp = 0;
    std::string previousSourceTimestamp;
    size_t acceptedPushes = 0;
    size_t rejectedPushes = 0;
    for (size_t i = 0; i < eventCount; ++i) {
        const auto scheduled = start + std::chrono::milliseconds(
            static_cast<int64_t>(i * (1000 / kEventsPerSecond)));
        std::this_thread::sleep_until(scheduled);
        const auto actual = Clock::now();
        scheduleLatenessMs.push_back(std::chrono::duration<double, std::milli>(
            actual - scheduled).count());
        edr::Event event = FailureEvent(i);
        LOAD_CHECK(event.ts100ns > previousTimestamp);
        const std::string sourceTimestamp = event.fields.at("source_timestamp");
        LOAD_CHECK(previousSourceTimestamp.empty() ||
                   sourceTimestamp > previousSourceTimestamp);
        previousTimestamp = event.ts100ns;
        previousSourceTimestamp = sourceTimestamp;
        pushedAt[i] = Clock::now();
        const auto pushStart = Clock::now();
        const bool accepted = bus.Push(event);
        const auto pushEnd = Clock::now();
        pushDurationsUs.push_back(std::chrono::duration<double, std::micro>(
            pushEnd - pushStart).count());
        if (accepted) ++acceptedPushes;
        else ++rejectedPushes;
    }
    const auto producerEnd = Clock::now();
    const double producerElapsedSeconds = std::chrono::duration<double>(
        producerEnd - start).count();
    const bool drained = pipeline.WaitForConsumed(eventCount,
                                                   std::chrono::seconds(15));
    bus.Stop();
    const auto stats = bus.SnapshotStats();
    const auto writeStatus = pipeline.alerts.GetWriteStatus();
    const auto consumedEvents = pipeline.Consumed();
    auto persistedLatencies = pipeline.PersistedLatencies();
    pipeline.Close();

    const size_t jsonlRecords = CountAndValidateJsonl(ledgerPath, expectedAlerts);
    WriteLatencyCsv(latencyPath, persistedLatencies);
    WriteSummary(summaryPath, durationSeconds, eventCount, producerElapsedSeconds,
        acceptedPushes, rejectedPushes, consumedEvents, stats, pushDurationsUs,
        scheduleLatenessMs, persistedLatencies, writeStatus, jsonlRecords);

    LOAD_CHECK(drained);
    LOAD_CHECK(pipeline.Error().empty());
    LOAD_CHECK(acceptedPushes == eventCount && rejectedPushes == 0);
    LOAD_CHECK(consumedEvents == eventCount && stats.consumed == eventCount);
    LOAD_CHECK(stats.dropped == 0 && stats.overflowDropped == 0 &&
               stats.consumerFailed == 0 && stats.abandoned == 0 &&
               stats.pending == 0 && stats.inFlight == 0);
    LOAD_CHECK(writeStatus.writable && writeStatus.writeFailures == 0);
    LOAD_CHECK(writeStatus.chainSequence == expectedAlerts);
    LOAD_CHECK(persistedLatencies.size() == expectedAlerts);
    LOAD_CHECK(jsonlRecords == expectedAlerts);
    const std::vector<double> persistedMs = [&] {
        std::vector<double> values;
        values.reserve(persistedLatencies.size());
        for (const auto& sample : persistedLatencies)
            values.push_back(sample.milliseconds);
        return values;
    }();
    const double p95 = Percentile95(persistedMs);
    const double maximum = Maximum(persistedMs);
    LOAD_CHECK(p95 <= 2000.0);
    LOAD_CHECK(maximum <= 5000.0);
    std::printf("duration_seconds=%u events=%zu configured_rate=%u/s actual_producer_rate=%.3f/s "
                "push_accepted=%zu push_rejected=%zu consumed=%llu dropped=%llu "
                "persisted_alerts=%zu push_to_persist_p95_ms=%.3f "
                "push_to_persist_max_ms=%.3f push_call_p95_us=%.3f "
                "push_call_max_us=%.3f\n",
        durationSeconds, eventCount, kEventsPerSecond,
        static_cast<double>(eventCount) / producerElapsedSeconds,
        acceptedPushes, rejectedPushes,
        static_cast<unsigned long long>(stats.consumed),
        static_cast<unsigned long long>(stats.dropped), jsonlRecords,
        p95, maximum, Percentile95(pushDurationsUs), Maximum(pushDurationsUs));
    std::printf("evidence: %s | %s | %s\n",
        summaryPath.c_str(), ledgerPath.c_str(), latencyPath.c_str());

    RunFailureInjection(rulePath, failurePath);
    std::printf("append_failure: calls=1 writable=false failures=1 chain_sequence=0 "
                "ledger_bytes=0 evidence=%s\n", failurePath.c_str());
}

} // namespace

int main(int argc, char** argv) {
    try {
        LOAD_CHECK(argc >= 2);
        std::string evidenceDirectory = ".";
        unsigned durationSeconds = 60;
        for (int i = 2; i < argc; ++i) {
            const std::string argument(argv[i]);
            if (argument == "--quick") {
                durationSeconds = 2;
            } else if (argument == "--evidence-dir") {
                LOAD_CHECK(i + 1 < argc);
                evidenceDirectory = argv[++i];
            } else {
                throw std::runtime_error("unknown argument: " + argument);
            }
        }
        LOAD_CHECK(durationSeconds == 60 || durationSeconds == 2);
        RunLoad(argv[1], evidenceDirectory, durationSeconds);
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "NTLM validation load test failed: %s\n", error.what());
        return 1;
    }
}
