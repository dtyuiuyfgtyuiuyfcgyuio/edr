/*
 * incident_store_health_tests.cpp - bounded persistence and write-health
 * tests for the incident JSONL ledger.
 */
#include "incident_store_health_tests.h"

#include <windows.h>
#include "audit_ledger_test_cleanup.h"

#include <atomic>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

#include "incident_store.h"
#include "edr_event.h"

namespace {

#define ISH_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition) {
        throw std::runtime_error("incident store health test failed at line " +
            std::to_string(line) + ": " + expression);
    }
}

std::string TempPath(const char* prefix) {
    char directory[MAX_PATH] = {};
    ISH_CHECK(GetTempPathA(MAX_PATH, directory) != 0);
    return std::string(directory) + prefix +
        std::to_string(GetCurrentProcessId()) + ".jsonl";
}

void RemoveIfPresent(const std::string& path) {
    RemoveAuditLedgerTestFiles(path);
}

std::string ReadAll(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    ISH_CHECK(input.is_open());
    std::string bytes((std::istreambuf_iterator<char>(input)),
                      std::istreambuf_iterator<char>());
    ISH_CHECK(!input.bad());
    return bytes;
}

edr::Incident MakeIncident(const std::string& id) {
    edr::Incident incident;
    incident.id = id;
    incident.host = "health-test-host";
    incident.severity = "high";
    incident.alertCount = 1;
    return incident;
}

edr::Event MakeLifecycleEvent(uint32_t pid, uint64_t timestamp,
                              const std::string& path = {}) {
    edr::Event event;
    event.type = EDR_EVT_PROCESS_START;
    event.pid = pid;
    event.processStartTime100ns = 10000000000ULL + pid;
    event.ts100ns = timestamp;
    event.fields[edr::field::kImage] = "C:\\Temp\\lifecycle.exe";
    if (!path.empty()) event.fields[edr::field::kFilePath] = path;
    return event;
}

edr::Alert MakeLifecycleAlert(const edr::Event& event,
                              const std::string& rule,
                              const std::string& tactic) {
    edr::Alert alert;
    alert.event = &event;
    alert.ruleId = rule;
    alert.severity = "high";
    alert.action = "alert";
    alert.mitreTactic = {tactic};
    return alert;
}

void TestIncidentLifecycleRecordsPersistEngineTransitions() {
    const std::string path = TempPath("edr-incident-lifecycle-");
    RemoveIfPresent(path);

    edr::IncidentStore store(path, false, 32);
    ISH_CHECK(store.Open());
    edr::CorrelationEngine engine(true, 1800, 16, 3,
        [] { return std::string(32, 'b'); }, "health-test-host");
    engine.SetLifecycleCallback([&](const edr::IncidentLifecycleEvent& event) {
        store.OnIncidentLifecycle(event);
    });

    auto first = MakeLifecycleEvent(9601, 1000000000ULL);
    const auto firstResult = engine.Observe(
        MakeLifecycleAlert(first, "EDR-LIFE-01", "Execution"));
    auto second = MakeLifecycleEvent(9602, 1010000000ULL,
        "C:\\Temp\\lifecycle-shared.bin");
    const auto secondResult = engine.Observe(
        MakeLifecycleAlert(second, "EDR-LIFE-02", "Persistence"));
    auto bridge = MakeLifecycleEvent(9601, 1020000000ULL,
        "C:\\Temp\\lifecycle-shared.bin");
    engine.Observe(MakeLifecycleAlert(bridge, "EDR-LIFE-03", "Lateral Movement"));
    engine.FlushAll("shutdown");
    ISH_CHECK(engine.IncidentCount() == 0);
    ISH_CHECK(store.GetWriteStatus().chainSequence == 5);
    store.Close();

    std::istringstream input(ReadAll(path));
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty()) lines.push_back(line);
    }
    ISH_CHECK(lines.size() == 5);
    ISH_CHECK(lines[0].find("\"kind\":\"open\"") != std::string::npos);
    ISH_CHECK(lines[0].find("\"id\":\"" + firstResult.incidentId + "\"") != std::string::npos);
    ISH_CHECK(lines[1].find("\"kind\":\"open\"") != std::string::npos);
    ISH_CHECK(lines[1].find("\"id\":\"" + secondResult.incidentId + "\"") != std::string::npos);
    ISH_CHECK(lines[2].find("\"kind\":\"merged\"") != std::string::npos);
    ISH_CHECK(lines[2].find("\"reason\":\"merged\"") != std::string::npos);
    ISH_CHECK(lines[2].find("\"merged_into\":\"" + firstResult.incidentId + "\"") != std::string::npos);
    ISH_CHECK(lines[2].find("\"id\":\"" + secondResult.incidentId + "\"") != std::string::npos);
    ISH_CHECK(lines[3].find("\"kind\":\"update\"") != std::string::npos);
    ISH_CHECK(lines[3].find("\"alertCount\":3") != std::string::npos);
    ISH_CHECK(lines[3].find("\"id\":\"" + firstResult.incidentId + "\"") != std::string::npos);
    ISH_CHECK(lines[4].find("\"kind\":\"incident\"") != std::string::npos);
    ISH_CHECK(lines[4].find("\"reason\":\"shutdown\"") != std::string::npos);
    ISH_CHECK(lines[4].find("\"id\":\"" + firstResult.incidentId + "\"") != std::string::npos);
    RemoveIfPresent(path);
}

bool WriteAndFlush(HANDLE file, const std::string& line) {
    if (line.empty() || line.back() != '\n') return false;
    DWORD written = 0;
    return WriteFile(file, line.data(), static_cast<DWORD>(line.size()),
                     &written, nullptr) != FALSE &&
        written == line.size() && FlushFileBuffers(file) != FALSE;
}

void TestIncidentStoreReportsPerInstanceCapacityExhaustion() {
    const std::string path = TempPath("edr-incident-health-cap-");
    RemoveIfPresent(path);
    {
        edr::IncidentStore store(path, false, 2);
        ISH_CHECK(store.Open());
        auto status = store.GetWriteStatus();
        ISH_CHECK(status.enabled && status.open && status.writable);
        ISH_CHECK(!status.truncated && status.writeFailures == 0 &&
                  status.dropped == 0 && status.chainSequence == 0 &&
                  status.lastError.empty());

        store.OnIncidentOpened(MakeIncident("health-cap-1"));
        store.OnIncidentClosed(MakeIncident("health-cap-2"));
        status = store.GetWriteStatus();
        ISH_CHECK(store.RecordCount() == 2);
        ISH_CHECK(status.open && status.writable && !status.truncated);
        ISH_CHECK(status.chainSequence == 2 && status.dropped == 0);

        store.OnIncidentOpened(MakeIncident("health-cap-dropped-1"));
        status = store.GetWriteStatus();
        ISH_CHECK(store.RecordCount() == 3);
        ISH_CHECK(status.open && status.writable && !status.truncated);
        ISH_CHECK(status.writeFailures == 0 && status.dropped == 0);
        ISH_CHECK(status.chainSequence == 3 && status.lastError.empty());

        store.OnIncidentClosed(MakeIncident("health-cap-dropped-2"));
        status = store.GetWriteStatus();
        ISH_CHECK(!status.truncated && status.dropped == 0);
        ISH_CHECK(status.chainSequence == 4 && store.RecordCount() == 4);
        store.Close();
    }

    const auto manifest = jsonlite::parse(ReadAll(path + ".segments.json"));
    ISH_CHECK(manifest.object.at("segments").array.size() == 1);
    ISH_CHECK(manifest.object.at("active").object.at("first_seq").str == "3");
    const auto original = ReadAll(path);
    /* Reopen authenticates every sealed segment and resumes the global chain. */
    {
        edr::IncidentStore reopened(path, false, 1);
        ISH_CHECK(reopened.Open());
        auto status = reopened.GetWriteStatus();
        ISH_CHECK(status.open && status.writable && !status.truncated);
        ISH_CHECK(status.chainSequence == 4 && reopened.RecordCount() == 0);
        reopened.OnIncidentOpened(MakeIncident("health-cap-after-reopen"));
        status = reopened.GetWriteStatus();
        ISH_CHECK(reopened.RecordCount() == 1 && status.chainSequence == 5);
        ISH_CHECK(status.writable && !status.truncated);
        reopened.OnIncidentClosed(MakeIncident("health-cap-after-reopen-dropped"));
        status = reopened.GetWriteStatus();
        ISH_CHECK(reopened.RecordCount() == 2 && status.chainSequence == 6);
        ISH_CHECK(!status.truncated && status.dropped == 0);
        reopened.Close();
    }
    {
        edr::IncidentStore verifier(path, false, 10);
        ISH_CHECK(verifier.Open());
        ISH_CHECK(verifier.GetWriteStatus().chainSequence == 6);
        verifier.Close();
    }
    ISH_CHECK(ReadAll(path) == original);
    RemoveIfPresent(path);
}

void TestIncidentStoreRejectsSecondWriter() {
    const auto path = TempPath("edr-incident-exclusive-");
    RemoveIfPresent(path);
    edr::IncidentStore first(path, false, 10);
    edr::IncidentStore second(path, false, 10);
    ISH_CHECK(first.Open());
    first.OnIncidentOpened(MakeIncident("exclusive-first"));
    ISH_CHECK(!second.Open());
    first.Close();
    ISH_CHECK(second.Open());
    second.OnIncidentClosed(MakeIncident("exclusive-second"));
    ISH_CHECK(second.GetWriteStatus().chainSequence == 2);
    second.Close();
    RemoveIfPresent(path);
}

void TestIncidentStoreAppendFailureAndThrowLatchWithoutAdvancing() {
    for (bool shouldThrow : {false, true}) {
        const std::string prefix = shouldThrow
            ? "edr-incident-health-throw-"
            : "edr-incident-health-fail-";
        const std::string path = TempPath(prefix.c_str());
        RemoveIfPresent(path);
        size_t appendCalls = 0;
        edr::IncidentStore store(
            path, false, 10, {},
            [&](HANDLE file, const std::string& line) {
                ++appendCalls;
                ISH_CHECK(file != INVALID_HANDLE_VALUE);
                ISH_CHECK(!line.empty() && line.back() == '\n');
                if (shouldThrow)
                    throw std::runtime_error("injected append exception");
                return false;
            });
        ISH_CHECK(store.Open());

        store.OnIncidentOpened(MakeIncident("health-write-failure"));
        auto status = store.GetWriteStatus();
        ISH_CHECK(appendCalls == 1 && store.RecordCount() == 0);
        ISH_CHECK(status.enabled && status.open && !status.writable);
        ISH_CHECK(!status.truncated && status.writeFailures == 1);
        ISH_CHECK(status.dropped == 1 && status.chainSequence == 0);
        ISH_CHECK(!status.lastError.empty());

        store.OnIncidentClosed(MakeIncident("health-write-after-latch"));
        status = store.GetWriteStatus();
        ISH_CHECK(appendCalls == 1 && store.RecordCount() == 0);
        ISH_CHECK(status.writeFailures == 1 && status.dropped == 2);
        ISH_CHECK(status.chainSequence == 0 && !status.writable);
        store.Close();
        store.Close();
        ISH_CHECK(ReadAll(path).empty());
        RemoveIfPresent(path);
    }
}

void TestIncidentStoreWriteStatusIsConsistentDuringConcurrentWrites() {
    const std::string path = TempPath("edr-incident-health-concurrent-");
    RemoveIfPresent(path);
    edr::IncidentStore store(path, false, 300, {}, WriteAndFlush);
    ISH_CHECK(store.Open());

    std::atomic<bool> writerDone{false};
    std::atomic<bool> consistent{true};
    std::thread reader([&]() {
        do {
            const auto status = store.GetWriteStatus();
            if (!status.enabled || !status.open ||
                status.writable !=
                    (!status.truncated && status.writeFailures == 0)) {
                consistent.store(false);
            }
            std::this_thread::yield();
        } while (!writerDone.load());
    });

    for (size_t index = 0; index < 160; ++index) {
        store.OnIncidentOpened(MakeIncident(
            "health-concurrent-" + std::to_string(index)));
    }
    writerDone.store(true);
    reader.join();

    const auto finalStatus = store.GetWriteStatus();
    ISH_CHECK(consistent.load());
    ISH_CHECK(finalStatus.open && finalStatus.writable);
    ISH_CHECK(finalStatus.writeFailures == 0 && finalStatus.dropped == 0);
    ISH_CHECK(finalStatus.chainSequence == 160 && store.RecordCount() == 160);
    store.Close();
    RemoveIfPresent(path);
}

void TestIncidentStoreSegmentsReportAndRotateByByteBudget() {
    const std::string path = TempPath("edr-incident-health-segments-");
    RemoveIfPresent(path);
    {
        edr::IncidentStore store(path, false, 2);
        store.SetSegmentByteLimit(1);
        ISH_CHECK(store.Open());
        auto status = store.GetWriteStatus();
        ISH_CHECK(status.segmented && status.segmentSequence == 1);
        ISH_CHECK(status.segmentRecords == 0 && status.segmentBytes == 0);
        ISH_CHECK(status.segmentRecordLimit == 2 && status.segmentByteLimit == 1);
        ISH_CHECK(status.sealedSegments == 0);

        store.OnIncidentOpened(MakeIncident("health-segment-1"));
        status = store.GetWriteStatus();
        ISH_CHECK(status.segmentSequence == 1 && status.segmentRecords == 1);
        ISH_CHECK(status.segmentBytes > 0 && status.sealedSegments == 0);

        store.OnIncidentClosed(MakeIncident("health-segment-2"));
        status = store.GetWriteStatus();
        ISH_CHECK(status.segmentSequence == 2 && status.segmentRecords == 1);
        ISH_CHECK(status.sealedSegments == 1 && status.chainSequence == 2);

        store.OnIncidentOpened(MakeIncident("health-segment-3"));
        status = store.GetWriteStatus();
        ISH_CHECK(status.segmentSequence == 3 && status.segmentRecords == 1);
        ISH_CHECK(status.sealedSegments == 2 && status.chainSequence == 3);
        ISH_CHECK(status.writable && !status.truncated && status.dropped == 0);
        store.Close();
    }
    {
        edr::IncidentStore reopened(path, false, 2);
        reopened.SetSegmentByteLimit(1);
        ISH_CHECK(reopened.Open());
        auto status = reopened.GetWriteStatus();
        ISH_CHECK(status.chainSequence == 3);
        ISH_CHECK(status.segmentSequence == 3 && status.segmentRecords == 1);
        ISH_CHECK(status.sealedSegments == 2);
        reopened.OnIncidentClosed(MakeIncident("health-segment-4"));
        status = reopened.GetWriteStatus();
        ISH_CHECK(status.chainSequence == 4 && status.segmentSequence == 4);
        ISH_CHECK(status.segmentRecords == 1 && status.sealedSegments == 3);
        reopened.Close();
    }
    RemoveIfPresent(path);
}

} // namespace

void RunIncidentStoreHealthTests() {
    TestIncidentLifecycleRecordsPersistEngineTransitions();
    {
        const auto path = TempPath("edr-incident-writer-marker-");
        RemoveIfPresent(path);
        { edr::IncidentStore store(path, false, 2); ISH_CHECK(store.Open()); store.OnIncidentOpened(MakeIncident("marker")); }
        // Crash after the first ready commit but before the marker flush.
        { std::ofstream marker(path + ".writer.lock", std::ios::binary | std::ios::trunc); }
        { edr::IncidentStore recovered(path, false, 2); ISH_CHECK(recovered.Open()); }
        ISH_CHECK(ReadAll(path + ".writer.lock") == "edr-audit-segments-v1\n");
        const auto original = ReadAll(path);
        ISH_CHECK(DeleteFileA((path + ".segments.json").c_str()));
        { edr::IncidentStore missing(path, false, 2); ISH_CHECK(!missing.Open()); }
        ISH_CHECK(ReadAll(path) == original);
        RemoveIfPresent(path);
    }
    {
        const auto original = TempPath("edr-incident-hardlink-original-");
        const auto linked = TempPath("edr-incident-hardlink-");
        RemoveIfPresent(original); RemoveIfPresent(linked);
        { std::ofstream file(original, std::ios::binary); file << "untouched"; }
        ISH_CHECK(CreateHardLinkA(linked.c_str(), original.c_str(), nullptr));
        { edr::IncidentStore store(linked, false, 2); ISH_CHECK(!store.Open()); }
        ISH_CHECK(ReadAll(original) == "untouched");
        RemoveIfPresent(linked); RemoveIfPresent(original);
    }
    {
        const auto path = TempPath("edr-incident-pending-");
        RemoveIfPresent(path);
        unsigned writes = 0;
        {
            edr::IncidentStore store(path, false, 2, {}, [&](HANDLE handle, const std::string& line) {
                return ++writes < 3 && WriteAndFlush(handle, line);
            });
            ISH_CHECK(store.Open());
            for (unsigned i = 0; i < 3; ++i) store.OnIncidentOpened(MakeIncident("crash-" + std::to_string(i)));
            ISH_CHECK(store.GetWriteStatus().chainSequence == 2);
            ISH_CHECK(store.GetWriteStatus().writeFailures == 1);
            store.Close();
        }
        // The last append failed after ready was committed, leaving the new
        // segment empty. Recreate the earlier pending commit point on disk.
        auto text = ReadAll(path + ".segments.json");
        const auto position = text.find("\"ready\"");
        ISH_CHECK(position != std::string::npos);
        text.replace(position, 7, "\"pending\"");
        auto manifest = jsonlite::parse(text);
        const auto active = (std::filesystem::u8path(path).parent_path() /
            std::filesystem::u8path(manifest.object.at("active").object.at("file").str)).u8string();
        ISH_CHECK(DeleteFileA(active.c_str()));
        { std::ofstream out(path + ".segments.json", std::ios::binary | std::ios::trunc); out << text; }
        {
            edr::IncidentStore recovered(path, false, 2);
            ISH_CHECK(recovered.Open());
            ISH_CHECK(recovered.GetWriteStatus().chainSequence == 2);
            recovered.OnIncidentOpened(MakeIncident("after-recovery"));
            ISH_CHECK(recovered.GetWriteStatus().chainSequence == 3);
            recovered.Close();
        }
        // Ready segments and committed manifests must never be recreated
        // when unexpectedly missing.
        ISH_CHECK(DeleteFileA(active.c_str()));
        { edr::IncidentStore missing(path, false, 2); ISH_CHECK(!missing.Open()); }
        RemoveIfPresent(path);
    }
    TestIncidentStoreRejectsSecondWriter();
    TestIncidentStoreReportsPerInstanceCapacityExhaustion();
    TestIncidentStoreAppendFailureAndThrowLatchWithoutAdvancing();
    TestIncidentStoreWriteStatusIsConsistentDuringConcurrentWrites();
    TestIncidentStoreSegmentsReportAndRotateByByteBudget();
    {
        const auto path = TempPath("edr-incident-retained-range-");
        RemoveIfPresent(path);
        std::string error;
        {
            edr::IncidentStore store(path, false, 2);
            store.SetMaxRetainedSegments(1);
            ISH_CHECK(store.Open());
            for (int i = 0; i < 6; ++i) {
                store.OnIncidentOpened(MakeIncident("inc-retained-" + std::to_string(i)));
            }
            const auto status = store.GetWriteStatus();
            ISH_CHECK(status.chainSequence == 6);
            ISH_CHECK(status.sealedSegments == 1);
            ISH_CHECK(status.archivedSegments == 1);
            ISH_CHECK(status.coverageStatus == "retained_range");
            store.Close();
        }
        {
            edr::IncidentStore reopened(path, false, 2);
            ISH_CHECK(reopened.Open());
            auto status = reopened.GetWriteStatus();
            ISH_CHECK(status.open && status.writable && status.chainSequence == 6);
            ISH_CHECK(status.coverageStatus == "retained_range");
            ISH_CHECK(status.sealedSegments == 1 && status.archivedSegments == 1);
            reopened.OnIncidentClosed(MakeIncident("inc-retained-after-reopen"));
            status = reopened.GetWriteStatus();
            ISH_CHECK(status.chainSequence == 7 && status.writeFailures == 0);
            reopened.Close();
        }
        RemoveIfPresent(path);
    }
}
