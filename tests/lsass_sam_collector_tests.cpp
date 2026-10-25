/* Integration tests drive the production LSASS collector through EventBus. */
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "collector.h"
#include "collector_lsass_sam.h"
#include "edr_event.h"
#include "event_bus.h"
#include "lsass_handle_state.h"

namespace {
using namespace std::chrono_literals;

constexpr uint32_t kLsassPid = 600;
constexpr uint32_t kSourcePid = 120000;
constexpr uint32_t kSelfPid = 45000;
constexpr uintptr_t kLsassHandle = 0x120;
constexpr uintptr_t kSelfHandle = 0x121;
constexpr uintptr_t kSourceHandle = 0x130;
constexpr uintptr_t kDuplicateHandle = 0x140;
constexpr uintptr_t kSourceHandleValue = 0x10020;
constexpr uint64_t kSourceStart = 123456789;
constexpr uint64_t kTargetStart = 987654321;
constexpr uint32_t kVmRead = 0x0010;
constexpr uint32_t kQueryLimited = 0x1000;
constexpr uint32_t kDuplicateRight = 0x0040;

void Check(bool condition, const char* expression, int line) {
    if (!condition)
        throw std::runtime_error("LSASS collector assertion at line " +
                                 std::to_string(line) + ": " + expression);
}
#define LSASS_CHECK(condition) Check((condition), #condition, __LINE__)

std::vector<unsigned char> MakeSnapshot(
    const std::vector<edr::NativeExtendedHandleEntry>& entries) {
    const size_t length = sizeof(edr::NativeExtendedHandleHeader) +
                          entries.size() * sizeof(edr::NativeExtendedHandleEntry);
    std::vector<unsigned char> bytes(length);
    edr::NativeExtendedHandleHeader header{};
    header.numberOfHandles = entries.size();
    std::memcpy(bytes.data(), &header, sizeof(header));
    if (!entries.empty())
        std::memcpy(bytes.data() + sizeof(header), entries.data(),
                    entries.size() * sizeof(entries.front()));
    return bytes;
}

struct Sink final : edr::ISink {
    void OnEvent(const edr::Event& event) override {
        std::lock_guard<std::mutex> lock(mutex);
        events.push_back(event);
        cv.notify_all();
    }
    std::vector<edr::Event> CopyEvents() const {
        std::lock_guard<std::mutex> lock(mutex);
        return events;
    }
    mutable std::mutex mutex;
    std::condition_variable cv;
    std::vector<edr::Event> events;
};

struct Fixture {
    std::mutex mutex;
    std::condition_variable cv;
    uint64_t captureCount = 0;
    uint64_t duplicateCount = 0;
    uint64_t queryDuplicateStartCount = 0;
    uint64_t queryDuplicateImageCount = 0;
    uint64_t compareCount = 0;
    bool captureSucceeds = true;
    bool targetCompareSame = true;
    bool compareApiAvailable = true;
    bool sourceStartKnown = true;
    bool lsassOpenSucceeds = true;
    bool targetStartKnown = true;
    bool omitProbe = false;
    bool zeroProbeType = false;
    bool conflictingProbe = false;
    bool includeNonProcessVmRead = false;
    bool sourceImageKnown = true;
    bool targetImageKnown = true;
    bool corruptSnapshot = false;
    uint64_t steadyTicks = 0;
    std::vector<unsigned char> snapshot;

    Fixture() { BuildSnapshot(); }

    void BuildSnapshot() {
        std::vector<edr::NativeExtendedHandleEntry> entries;
        if (!omitProbe) {
            edr::NativeExtendedHandleEntry probe{};
            probe.uniqueProcessId = kSelfPid;
            probe.handleValue = kLsassHandle;
            probe.grantedAccess = kQueryLimited;
            probe.objectTypeIndex = zeroProbeType ? 0 : 5;
            entries.push_back(probe);
            if (conflictingProbe) {
                probe.objectTypeIndex = 9;
                entries.push_back(probe);
            }
        }
        edr::NativeExtendedHandleEntry source{};
        source.uniqueProcessId = kSourcePid;
        source.handleValue = kSourceHandleValue;
        source.grantedAccess = kVmRead; // Deliberately query-information-free.
        source.objectTypeIndex = 5;
        entries.push_back(source);
        if (includeNonProcessVmRead) {
            edr::NativeExtendedHandleEntry nonProcess{};
            nonProcess.uniqueProcessId = kSourcePid;
            nonProcess.handleValue = 0x10021;
            nonProcess.grantedAccess = kVmRead;
            nonProcess.objectTypeIndex = 9;
            entries.push_back(nonProcess);
        }
        snapshot = MakeSnapshot(entries);
        if (corruptSnapshot && snapshot.size() > 1) snapshot.pop_back();
    }

    bool WaitCaptures(uint64_t count, std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lock(mutex);
        return cv.wait_for(lock, timeout, [&] { return captureCount >= count; });
    }

    edr::LsassSamCollectorDependencies Dependencies() {
        edr::LsassSamCollectorDependencies d;
        d.readProcessList = [](std::vector<edr::LsassHandleProcessRecord>& rows,
                               uint32_t& lsassPid) {
            rows = {{kLsassPid, L"lsass.exe"},
                    {kSourcePid, L"collector.exe"},
                    {kSelfPid, L"lsass_tests.exe"}};
            lsassPid = kLsassPid;
            return true;
        };
        d.captureHandleSnapshot = [this](std::vector<unsigned char>& bytes,
                                         size_t& returned) {
            std::lock_guard<std::mutex> lock(mutex);
            ++captureCount;
            cv.notify_all();
            if (!captureSucceeds) return false;
            bytes = snapshot;
            returned = bytes.size();
            return true;
        };
        d.openProcess = [this](uint32_t pid, uint32_t) -> uintptr_t {
            if (pid == kLsassPid) return lsassOpenSucceeds ? kLsassHandle : 0;
            if (pid == kSelfPid) return kSelfHandle;
            if (pid == kSourcePid) return kSourceHandle;
            return 0;
        };
        d.closeHandle = [](uintptr_t) {};
        d.duplicateSameAccess = [this](uintptr_t source, uintptr_t value,
                                       uintptr_t& duplicate) {
            if (source != kSourceHandle || value != kSourceHandleValue)
                return false;
            std::lock_guard<std::mutex> lock(mutex);
            ++duplicateCount;
            duplicate = kDuplicateHandle;
            return true;
        };
        d.queryGrantedAccess = [](uintptr_t handle, uint32_t& access) {
            if (handle != kDuplicateHandle) return false;
            access = kVmRead;
            return true;
        };
        d.queryProcessStartTime = [this](uintptr_t handle, uint64_t& start) {
            if (handle == kDuplicateHandle) {
                std::lock_guard<std::mutex> lock(mutex);
                ++queryDuplicateStartCount;
                start = 0;
                return false;
            }
            if (handle == kLsassHandle) {
                start = kTargetStart;
                return targetStartKnown;
            }
            if (handle == kSourceHandle) {
                start = sourceStartKnown ? kSourceStart : 0;
                return sourceStartKnown;
            }
            if (handle == kSelfHandle) {
                start = 77;
                return true;
            }
            start = 0;
            return false;
        };
        d.queryProcessImage = [this](uintptr_t handle) {
            if (handle == kLsassHandle)
                return targetImageKnown
                           ? std::string("C:\\Windows\\System32\\lsass.exe")
                           : std::string();
            if (handle == kSourceHandle)
                return sourceImageKnown ? std::string("C:\\Tools\\collector.exe")
                                        : std::string();
            if (handle == kDuplicateHandle) {
                std::lock_guard<std::mutex> lock(mutex);
                ++queryDuplicateImageCount;
            }
            return std::string();
        };
        d.compareObjectsAvailable = [this] { return compareApiAvailable; };
        d.compareObjects = [this](uintptr_t left, uintptr_t right) {
            std::lock_guard<std::mutex> lock(mutex);
            ++compareCount;
            if (!compareApiAvailable)
                return edr::LsassObjectCompareResult::Unavailable;
            if (left != kDuplicateHandle || right != kLsassHandle)
                return edr::LsassObjectCompareResult::Different;
            return targetCompareSame ? edr::LsassObjectCompareResult::Same
                                     : edr::LsassObjectCompareResult::Different;
        };
        d.currentProcessId = [] { return kSelfPid; };
        d.wallClock100ns = [] { return uint64_t{134000000000000000ULL}; };
        d.steadyNow = [this] {
            std::lock_guard<std::mutex> lock(mutex);
            return std::chrono::steady_clock::time_point(
                std::chrono::milliseconds(steadyTicks++));
        };
        return d;
    }
};

bool WaitHealth(edr::ICollector& collector,
                const std::function<bool(const edr::CollectorHealthSnapshot&)>& predicate,
                std::chrono::milliseconds timeout = 3000ms) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    do {
        if (predicate(collector.GetHealthSnapshot())) return true;
        std::this_thread::sleep_for(5ms);
    } while (std::chrono::steady_clock::now() < deadline);
    return predicate(collector.GetHealthSnapshot());
}

struct RunningCollector {
    explicit RunningCollector(Fixture& fixture, uint32_t pollMs = 1000)
        : bus(128), collector(edr::CreateLsassSamCollector(
                                  pollMs, 60000, fixture.Dependencies())) {
        bus.Start(&sink);
        LSASS_CHECK(collector->Start(&bus));
    }
    ~RunningCollector() {
        collector->Stop();
        bus.Stop();
        delete collector;
    }
    edr::EventBus bus;
    Sink sink;
    edr::ICollector* collector;
};

const std::string& Field(const edr::Event& event, const char* name) {
    const auto found = event.fields.find(name);
    LSASS_CHECK(found != event.fields.end());
    return found->second;
}

void TestVmReadOnlyHandleEmitsFullIdentity() {
    Fixture fixture;
    RunningCollector running(fixture);
    {
        std::unique_lock<std::mutex> lock(running.sink.mutex);
        LSASS_CHECK(running.sink.cv.wait_for(lock, 3s,
            [&] { return !running.sink.events.empty(); }));
    }
    const auto events = running.sink.CopyEvents();
    LSASS_CHECK(events.size() == 1);
    const auto& event = events.front();
    LSASS_CHECK(event.type == EDR_EVT_PROCESS_ACCESS);
    LSASS_CHECK(event.pid == kSourcePid);
    LSASS_CHECK(event.processStartTime100ns == kSourceStart);
    LSASS_CHECK(event.source == "credential_monitor");
    LSASS_CHECK(Field(event, edr::field::kOperationType) ==
                "LSASS_HANDLE_OBSERVED");
    LSASS_CHECK(Field(event, edr::field::kType) == "PROCESS_ACCESS");
    LSASS_CHECK(Field(event, edr::field::kTargetPid) == "600");
    LSASS_CHECK(Field(event, edr::field::kTargetProcessStartTime) ==
                std::to_string(kTargetStart));
    LSASS_CHECK(Field(event, edr::field::kHandleId) == "65568");
    LSASS_CHECK(Field(event, edr::field::kGrantedAccess) == "0x00000010");
    LSASS_CHECK(Field(event, edr::field::kAccessMask) == "0x00000010");
    LSASS_CHECK(Field(event, edr::field::kAccessVmRead) == "true");
    LSASS_CHECK(Field(event, edr::field::kImage) == "C:\\Tools\\collector.exe");
    LSASS_CHECK(Field(event, edr::field::kTargetImage) ==
                "C:\\Windows\\System32\\lsass.exe");
    {
        std::lock_guard<std::mutex> lock(fixture.mutex);
        LSASS_CHECK(fixture.queryDuplicateStartCount == 0);
        LSASS_CHECK(fixture.queryDuplicateImageCount == 0);
        LSASS_CHECK(fixture.compareCount == 1);
    }
}

void TestNonProcessSameAccessIsFilteredBeforeDuplication() {
    Fixture fixture;
    fixture.includeNonProcessVmRead = true;
    fixture.BuildSnapshot();
    RunningCollector running(fixture);
    LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
        return h.counters.at("snapshot_successes") >= 1;
    }));
    {
        std::lock_guard<std::mutex> lock(fixture.mutex);
        LSASS_CHECK(fixture.duplicateCount == 1);
    }
    LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
        return h.eventsPushed >= 1;
    }));
    LSASS_CHECK(running.sink.CopyEvents().size() == 1);
}

void TestSamePidDifferentObjectIsRejected() {
    Fixture fixture;
    fixture.targetCompareSame = false; // Models PID reuse / non-LSASS process object.
    RunningCollector running(fixture);
    LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
        return h.counters.at("snapshot_successes") >= 1;
    }));
    LSASS_CHECK(fixture.WaitCaptures(1, 3s));
    LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
        return h.counters.at("target_compare_mismatch") >= 1;
    }));
    LSASS_CHECK(running.sink.CopyEvents().empty());
}

void TestMissingCompareApiIsExplicitAndFailsClosed() {
    Fixture fixture;
    fixture.compareApiAvailable = false;
    RunningCollector running(fixture);
    LSASS_CHECK(fixture.WaitCaptures(1, 3s));
    LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
        return h.counters.at("compare_object_unavailable") >= 1;
    }));
    LSASS_CHECK(running.sink.CopyEvents().empty());
    LSASS_CHECK(running.collector->GetHealthSnapshot().counters.at(
                    "target_identity_available") == 0);
}

void TestUnknownSourceCreationTimeEmitsWithoutAggregation() {
    Fixture fixture;
    fixture.sourceStartKnown = false;
    RunningCollector running(fixture, 10);
    LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
        return h.eventsPushed >= 2 &&
               h.counters.at("unknown_identity_observations") >= 2;
    }));
    LSASS_CHECK(running.collector->GetHealthSnapshot().counters.at(
                    "dedup_state_entries") == 0);
    LSASS_CHECK(running.sink.CopyEvents().size() >= 1);
}

void TestSnapshotFailuresNeverEmitAndExposeHealth() {
    {
        Fixture fixture;
        fixture.captureSucceeds = false;
        RunningCollector running(fixture);
        LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
            return h.counters.at("native_snapshot_failures") >= 1;
        }));
        const auto health = running.collector->GetHealthSnapshot();
        LSASS_CHECK(health.state == "source_error");
        LSASS_CHECK(health.counters.at("snapshot_source_available") == 0);
        LSASS_CHECK(running.sink.CopyEvents().empty());
    }
    {
        Fixture fixture;
        fixture.corruptSnapshot = true;
        fixture.BuildSnapshot();
        RunningCollector running(fixture);
        LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
            return h.counters.at("snapshot_parse_failures") >= 1;
        }));
        const auto health = running.collector->GetHealthSnapshot();
        LSASS_CHECK(health.state == "source_error");
        LSASS_CHECK(running.sink.CopyEvents().empty());
    }
}

void TestMissingOrConflictingProbeTypeFailsClosed() {
    for (int mode = 0; mode < 3; ++mode) {
        Fixture fixture;
        fixture.omitProbe = mode == 0;
        fixture.zeroProbeType = mode == 1;
        fixture.conflictingProbe = mode == 2;
        fixture.BuildSnapshot();
        RunningCollector running(fixture);
        LSASS_CHECK(WaitHealth(*running.collector, [](const auto& h) {
            return h.counters.at("snapshot_type_probe_failures") >= 1;
        }));
        LSASS_CHECK(running.sink.CopyEvents().empty());
        LSASS_CHECK(running.collector->GetHealthSnapshot().state == "source_error");
    }
}

void TestLargePollIntervalStopIsInterruptible() {
    Fixture fixture;
    fixture.captureSucceeds = false;
    RunningCollector running(fixture, 0xffffffffu);
    LSASS_CHECK(fixture.WaitCaptures(1, 3s));
    const auto before = std::chrono::steady_clock::now();
    running.collector->Stop();
    const auto elapsed = std::chrono::steady_clock::now() - before;
    LSASS_CHECK(elapsed < 1s);
}

} // namespace

int main() {
    try {
        TestVmReadOnlyHandleEmitsFullIdentity();
        TestNonProcessSameAccessIsFilteredBeforeDuplication();
        TestSamePidDifferentObjectIsRejected();
        TestMissingCompareApiIsExplicitAndFailsClosed();
        TestUnknownSourceCreationTimeEmitsWithoutAggregation();
        TestSnapshotFailuresNeverEmitAndExposeHealth();
        TestMissingOrConflictingProbeTypeFailsClosed();
        TestLargePollIntervalStopIsInterruptible();
        std::cout << "LSASS collector integration tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
