#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"
#include "behavior_enricher.h"
#include "injection_chain_detector.h"
#include "process_access.h"

namespace {
class Observations final : public edr::ISink {
public:
    void OnEvent(const edr::Event& event) override { events.push_back(event); }
    std::vector<edr::Event> events; // Only read after EventBus::Stop joins.
};
}

int main() {
    Observations sink;
    edr::EventBus bus(16);
    bus.Start(&sink);
    edr::Event base;
    base.type = EDR_EVT_PROCESS_ACCESS;
    base.ts100ns = 134000000000000000ULL;
    base.pid = 70001;
    base.processStartTime100ns = base.ts100ns - 10000000;
    base.source = "credential_monitor";
    base.fields[edr::field::kSource] = base.source;
    base.fields[edr::field::kType] = "PROCESS_ACCESS";
    base.fields[edr::field::kSourcePid] = "70001";
    base.fields[edr::field::kCrossProcess] = "true";
    base.fields[edr::field::kOperationType] = "LSASS_HANDLE_OBSERVED";
    base.fields[edr::field::kTargetPid] = "72001";
    base.fields["target_process_start_time_100ns"] = "133999999900000000";
    base.fields[edr::field::kHandleId] = "65540";
    edr::ApplyProcessAccessFields(base, 0x1010);
    base.fields[edr::field::kAccessMask] = "0x00001010";
    base.fields[edr::field::kTargetImage] = "C:\\Windows\\System32\\lsass.exe";

    std::vector<edr::Event> input{base};
    edr::Event accessChange = base;
    edr::ApplyProcessAccessFields(accessChange, 0x1030);
    accessChange.fields[edr::field::kAccessMask] = "0x00001030";
    input.push_back(accessChange);
    edr::Event targetReused = base;
    targetReused.fields["target_process_start_time_100ns"] = "133999999910000000";
    input.push_back(targetReused);
    edr::Event anotherHandle = base;
    anotherHandle.fields[edr::field::kHandleId] = "65544";
    input.push_back(anotherHandle);
    // The producer owns its configured dedup window. Repeated observations
    // are not silently collapsed by a second, fixed two-second bus window.
    input.push_back(base);

    std::mutex ackMutex;
    std::condition_variable ackReady;
    size_t acknowledged = 0;
    bool allAccepted = true;
    bool allQueued = true;
    for (auto& event : input) {
        event.onConsumed = [&](bool accepted) {
            {
                std::lock_guard<std::mutex> lock(ackMutex);
                allAccepted = allAccepted && accepted;
                ++acknowledged;
            }
            ackReady.notify_one();
        };
        allQueued = bus.Push(event) && allQueued;
    }
    bool completed;
    {
        std::unique_lock<std::mutex> lock(ackMutex);
        completed = ackReady.wait_for(lock, std::chrono::seconds(5), [&] {
            return acknowledged == input.size();
        });
    }
    bus.Stop();
    const auto stats = bus.SnapshotStats();
    const bool delivered = completed && allAccepted && allQueued &&
        sink.events.size() == 5 && stats.deduplicated == 0 &&
        sink.events[0].fields.at(edr::field::kAccessMask) == "0x00001010" &&
        sink.events[1].fields.at(edr::field::kAccessMask) == "0x00001030" &&
        sink.events[2].fields.at("target_process_start_time_100ns") ==
            "133999999910000000" &&
        sink.events[3].fields.at(edr::field::kHandleId) == "65544";
    std::printf("credential handle delivery: %zu delivered, %llu deduplicated\n",
        sink.events.size(), static_cast<unsigned long long>(stats.deduplicated));
    // Read-specific consumers must retain their meaning when a handle is
    // observed after an actual write. A genuine read still advances both.
    edr::InjectionChainDetector injection(16, 60);
    edr::Event write = base;
    write.type = EDR_EVT_MEMORY_WRITE;
    write.fields.erase(edr::field::kOperationType);
    injection.Enrich(write);
    edr::Event observed = base;
    observed.fields[edr::field::kMemorySize] = "4096";
    injection.Enrich(observed);
    edr::BehaviorEnricher behavior(16, 60, 60, 1);
    behavior.Enrich(observed);
    const bool noRead = observed.fields[edr::field::kInjectChainStage] == "WRITE" &&
        observed.fields.find(edr::field::kLsassReadBurstBytes) == observed.fields.end();
    edr::Event read = base;
    read.type = EDR_EVT_PROCESS_READ;
    read.fields[edr::field::kType] = "PROCESS_READ";
    read.fields.erase(edr::field::kOperationType);
    read.fields[edr::field::kMemorySize] = "4096";
    injection.Enrich(read);
    behavior.Enrich(read);
    const bool trueRead = read.fields[edr::field::kInjectChainStage] == "READ" &&
        read.fields[edr::field::kLsassReadBurstBytes] == "4096" &&
        read.fields[edr::field::kLsassReadBurstCount] == "1";
    std::printf("handle observation does not create READ: %s; genuine read preserved: %s\n",
        noRead ? "yes" : "no", trueRead ? "yes" : "no");
    return delivered && noRead && trueRead ? 0 : 1;
}
