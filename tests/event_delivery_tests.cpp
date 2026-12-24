#include <windows.h>
#include <atomic>
#include <condition_variable>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>
#include "event_bus.h"
#include "edr_event.h"

namespace {
void Check(bool value) {
    if (!value) throw std::runtime_error("event consumption acknowledgment failed");
}
void TimedMaintenanceUsesTheConsumerDuringIdleAndBusyWork() {
    struct TimedSink final : edr::ISink {
        std::mutex mutex;
        std::condition_variable cv;
        int ticks = 0;
        int events = 0;
        std::thread::id consumer;
        bool wrongThread = false;
        void OnEvent(const edr::Event&) override {
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (consumer != std::this_thread::get_id()) wrongThread = true;
                ++events;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        void OnTick(uint64_t now100ns, std::chrono::steady_clock::time_point) override {
            std::lock_guard<std::mutex> lock(mutex);
            if (ticks == 0) consumer = std::this_thread::get_id();
            if (consumer != std::this_thread::get_id() || now100ns == 0)
                wrongThread = true;
            ++ticks;
            cv.notify_all();
        }
    } sink;
    edr::EventBus bus(1024);
    bus.Start(&sink);
    bool idleTick;
    {
        std::unique_lock<std::mutex> lock(sink.mutex);
        idleTick = sink.cv.wait_for(lock, std::chrono::seconds(3), [&] { return sink.ticks > 0; });
    }
    if (!idleTick) { bus.Stop(); Check(false); }
    for (int i = 0; i < 600; ++i) {
        edr::Event event;
        event.pid = static_cast<uint32_t>(i + 1);
        Check(bus.Push(event));
    }
    bool busyTick;
    {
        std::unique_lock<std::mutex> lock(sink.mutex);
        const int initial = sink.ticks;
        busyTick = sink.cv.wait_for(lock, std::chrono::seconds(3), [&] {
            return sink.ticks > initial && sink.events > 0 && sink.events < 600;
        });
    }
    bus.Stop();
    Check(busyTick);
    Check(!sink.wrongThread && sink.events == 600);
}
class Sink final : public edr::ISink {
public:
    void OnEvent(const edr::Event&) override {
        std::unique_lock<std::mutex> lock(mutex);
        entered = true;
        cv.notify_all();
        cv.wait(lock, [&] { return released; });
        if (throws) throw std::runtime_error("consumer failed");
    }
    std::mutex mutex;
    std::condition_variable cv;
    bool entered = false;
    bool released = false;
    bool throws = false;
};
void FileOperationsRequireStableRecordIdentity() {
    for (auto type : {EDR_EVT_FILE_CREATE, EDR_EVT_FILE_DELETE}) {
        edr::Event ev;
        ev.type = type;
        ev.pid = 42;
        ev.processIdentity = "sysmon-guid";
        ev.source = "sysmon";
        ev.ts100ns = 133000000000000002ULL;
        ev.fields[edr::field::kFilePath] = "C:\\fixture.txt";
        edr::SemanticDeduplicator dedup;
        Check(!dedup.IsDuplicate(ev));
        Check(!dedup.IsDuplicate(ev)); // no operation ID
        ev.fields["sysmon_record_id"] = "99";
        ev.fields["sysmon_channel"] = "Microsoft-Windows-Sysmon/Operational";
        ev.fields[edr::field::kTimestampProvenance] = "sysmon_system_time";
        Check(!dedup.IsDuplicate(ev));
        Check(dedup.IsDuplicate(ev));
        auto different = ev;
        different.fields["sysmon_record_id"] = "100";
        Check(!dedup.IsDuplicate(different));
        different = ev;
        ++different.ts100ns; // a reused record ID at another source time
        Check(!dedup.IsDuplicate(different));
        different = ev;
        different.source = "driver";
        Check(!dedup.IsDuplicate(different));
        different = ev;
        different.fields["sysmon_channel"] = "other";
        Check(!dedup.IsDuplicate(different));
        different = ev;
        different.fields[edr::field::kTimestampProvenance] = "collector_time_fallback";
        Check(!dedup.IsDuplicate(different));
        struct FileSink final : edr::ISink {
            void OnEvent(const edr::Event&) override {
                if (++calls == 1) throw std::runtime_error("retry file record");
            }
            unsigned calls = 0;
        } sink;
        edr::EventBus bus(8);
        unsigned ok = 0, failed = 0;
        ev.onConsumed = [&](bool success) { success ? ++ok : ++failed; };
        Check(bus.Push(ev)); // failed, must allow retry
        Check(bus.Push(ev)); // delivered
        Check(bus.Push(ev)); // already delivered
        ev.fields["sysmon_record_id"] = "100";
        ev.type = type == EDR_EVT_FILE_CREATE ? EDR_EVT_FILE_DELETE : EDR_EVT_FILE_CREATE;
        Check(bus.Push(ev));
        ev.type = type;
        ev.fields["sysmon_record_id"] = "101";
        Check(bus.Push(ev));
        bus.Start(&sink);
        bus.Stop();
        Check(sink.calls == 4 && ok == 4 && failed == 1);
        Check(bus.SnapshotStats().deduplicated == 1);
    }
}
void Run() {
    FileOperationsRequireStableRecordIdentity();
    edr::EventBus bus(1);
    std::atomic<int> lost{0}, accepted{0};
    edr::Event first;
    first.onConsumed = [&](bool ok) { Check(!ok); ++lost; };
    Check(bus.PushDetailed(first) == edr::EventPushResult::Accepted);
    edr::Event next;
    next.onConsumed = [&](bool ok) { if (ok) ++accepted; else ++lost; };
    Check(bus.PushDetailed(next) == edr::EventPushResult::AcceptedWithEviction);
    Check(lost == 1 && accepted == 0);
    const auto overflowing = bus.SnapshotStats();
    Check(overflowing.capacity == 1 && overflowing.pending == 1);
    Check(overflowing.highWatermark == 1 && overflowing.inFlight == 0);
    Check(overflowing.overflowDropped == 1 && overflowing.consumerFailed == 0);
    Check(overflowing.dropped == 1 && overflowing.abandoned == 0);
    Sink sink;
    bus.Start(&sink);
    {
        std::unique_lock<std::mutex> lock(sink.mutex);
        Check(sink.cv.wait_for(lock, std::chrono::seconds(5), [&] { return sink.entered; }));
        Check(accepted == 0); // Removed from queue is not consumed yet.
        const auto busy = bus.SnapshotStats();
        Check(busy.pending == 0 && busy.inFlight == 1 && busy.consumed == 0);
        Check(busy.oldestPendingMs == 0);
        sink.released = true;
    }
    sink.cv.notify_all();
    bus.Stop();
    Check(accepted == 1 && lost == 1);
    const auto delivered = bus.SnapshotStats();
    Check(delivered.consumed == 1 && delivered.inFlight == 0);
    Check(delivered.consumerFailed == 0 && delivered.dropped == 1);

    edr::EventBus failed(2);
    Sink throwing;
    throwing.released = true;
    throwing.throws = true;
    failed.Push(next);
    failed.Start(&throwing);
    failed.Stop();
    Check(lost == 2 && accepted == 1);
    Check(failed.SnapshotStats().consumerFailed == 1);
    Check(failed.SnapshotStats().dropped == 1);

    edr::EventBus zero(0);
    Check(!zero.Push(next));
    Check(zero.Pending() == 0 && zero.DroppedCount() == 1 && lost == 3);
    Check(zero.SnapshotStats().overflowDropped == 1);
    Check(zero.SnapshotStats().highWatermark == 0);

    edr::EventBus noSink(2);
    noSink.Push(next);
    noSink.Start(nullptr);
    noSink.Stop();
    Check(lost == 4);
    Check(noSink.SnapshotStats().consumerFailed == 1);
    Check(noSink.DroppedCount() == 1);
    edr::Event callbackThrows;
    callbackThrows.onConsumed = [](bool) { throw std::runtime_error("checkpoint callback failed"); };
    edr::EventBus callbackBus(0);
    Check(!callbackBus.Push(callbackThrows)); // Callback exceptions stay contained.

    class RetrySink final : public edr::ISink {
    public:
        void OnEvent(const edr::Event&) override {
            if (++attempts == 1) throw std::runtime_error("first delivery failed");
        }
        int attempts = 0;
    } retrySink;
    edr::Event retry;
    retry.type = 1;
    retry.pid = 123;
    retry.processStartTime100ns = 133000000000000001ULL;
    retry.ts100ns = 133000000000000002ULL;
    retry.fields[edr::field::kImage] = "owned.exe";
    int retryAccepted = 0, retryFailed = 0;
    retry.onConsumed = [&](bool ok) { if (ok) ++retryAccepted; else ++retryFailed; };
    edr::EventBus retryBus(4);
    Check(retryBus.Push(retry));
    Check(retryBus.Push(retry));
    Check(retryBus.Push(retry));
    retryBus.Start(&retrySink);
    retryBus.Stop();
    Check(retrySink.attempts == 2 && retryAccepted == 2 && retryFailed == 1);
    const auto retried = retryBus.SnapshotStats();
    Check(retried.consumed == 2 && retried.deduplicated == 1);
    Check(retried.consumerFailed == 1 && retried.inFlight == 0);

    edr::EventBus abandoned(1);
    abandoned.Push(next);
    abandoned.Stop(); // Never-started queued events must receive failure.
    Check(lost == 5);
    Check(abandoned.SnapshotStats().abandoned == 1);
    Check(abandoned.DroppedCount() == 1 && abandoned.Pending() == 0);

    // Event timestamps may be untrusted or replayed; backlog uses enqueue time.
    edr::Event future;
    future.ts100ns = UINT64_MAX;
    future.onConsumed = [&](bool ok) {
        Check(!ok);
        Check(abandoned.SnapshotStats().abandoned == 2); // No mutex held in callback.
    };
    Check(abandoned.Push(future));
    Check(abandoned.SnapshotStats().oldestPendingMs < 5000);
    abandoned.Stop();
    Check(abandoned.SnapshotStats().inFlight == 0);

    // Byte accounting covers owned dynamic storage, not just sizeof(Event).
    edr::Event sizeProbe;
    const size_t emptyBytes = edr::EventSizeBytes(sizeProbe);
    sizeProbe.fields[edr::field::kCommandLine] = std::string(4096, 'z');
    Check(edr::EventSizeBytes(sizeProbe) >= emptyBytes + 4096);

    // Entry count and retained bytes both bound the queue; byte pressure
    // evicts the oldest event and reports a distinct reason.
    edr::Event bulky;
    bulky.fields[edr::field::kCommandLine] = std::string(500, 'x');
    const size_t bulkyBytes = edr::EventSizeBytes(bulky);
    int byteLost = 0;
    bulky.onConsumed = [&](bool ok) { Check(!ok); ++byteLost; };
    edr::EventBus byteBus(10, bulkyBytes * 2, bulkyBytes);
    Check(byteBus.Push(bulky));
    Check(byteBus.Push(bulky));
    Check(!byteBus.Push(bulky));
    Check(byteLost == 1);
    const auto byteStats = byteBus.SnapshotStats();
    Check(byteStats.byteCapacity == bulkyBytes * 2);
    Check(byteStats.maxEventBytes == bulkyBytes);
    Check(byteStats.pending == 2);
    Check(byteStats.pendingBytes == bulkyBytes * 2);
    Check(byteStats.highWatermarkBytes == bulkyBytes * 2);
    Check(byteStats.byteEvicted == 1 && byteStats.overflowDropped == 0);
    Check(byteStats.dropped == 1);
    struct DrainSink final : edr::ISink {
        void OnEvent(const edr::Event&) override { ++delivered; }
        int delivered = 0;
    } drainSink;
    byteBus.Start(&drainSink);
    byteBus.Stop();
    Check(drainSink.delivered == 2);
    Check(byteBus.SnapshotStats().pendingBytes == 0);

    // A single event that cannot fit is rejected without discarding evidence
    // already accepted by the queue, and the producer is acknowledged.
    edr::Event oversized;
    oversized.fields["blob"] = std::string(2000, 'y');
    const size_t oversizedBytes = edr::EventSizeBytes(oversized);
    int oversizedLost = 0;
    oversized.onConsumed = [&](bool ok) { Check(!ok); ++oversizedLost; };
    edr::Event smallEvent;
    smallEvent.fields[edr::field::kImage] = "small.exe";
    edr::EventBus maxBus(10, 64 * 1024, oversizedBytes - 1);
    Check(maxBus.Push(smallEvent));
    const auto beforeOversized = maxBus.SnapshotStats();
    Check(maxBus.PushDetailed(oversized) == edr::EventPushResult::Rejected);
    const auto afterOversized = maxBus.SnapshotStats();
    Check(oversizedLost == 1);
    Check(afterOversized.oversizedDropped == 1 && afterOversized.dropped == 1);
    Check(afterOversized.pending == 1);
    Check(afterOversized.pendingBytes == beforeOversized.pendingBytes);

    // Limits can be applied before the consumer starts, but not afterwards.
    edr::EventBus configurable;
    Check(configurable.Configure(3, 1024 * 1024, 64 * 1024));
    Check(configurable.SnapshotStats().capacity == 3);
    configurable.Start(nullptr);
    Check(!configurable.Configure(4, 2 * 1024 * 1024, 64 * 1024));
    configurable.Stop();
    Check(configurable.Configure(4, 2 * 1024 * 1024, 64 * 1024));
    Check(configurable.SnapshotStats().capacity == 4);

    // A slow consumer keeps queued events in the backlog while producers keep
    // pushing. Byte pressure evicts the oldest queued event and acknowledges
    // it exactly once; the newest events remain retained until the sink drains.
    struct BlockingSink final : edr::ISink {
        void OnEvent(const edr::Event&) override {
            std::unique_lock<std::mutex> lock(mutex);
            entered = true;
            cv.notify_all();
            cv.wait(lock, [&] { return released; });
            ++delivered;
        }
        std::mutex mutex;
        std::condition_variable cv;
        bool entered = false;
        bool released = false;
        int delivered = 0;
    };
    struct Receipt {
        std::atomic<int> calls{0};
        std::atomic<int> ok{0};
    };

    edr::Event budgetTemplate;
    budgetTemplate.fields[edr::field::kCommandLine] = std::string(512, 'b');
    budgetTemplate.fields["seq"] = "0000";
    const size_t budgetEventBytes = edr::EventSizeBytes(budgetTemplate);
    auto budgetEvent = [&](const char* seq) {
        edr::Event ev = budgetTemplate;
        ev.fields["seq"] = seq;
        auto receipt = std::make_shared<Receipt>();
        ev.onConsumed = [receipt](bool accepted) {
            ++receipt->calls;
            if (accepted) ++receipt->ok;
        };
        return std::make_pair(ev, receipt);
    };

    BlockingSink slowSink;
    auto gateItem = budgetEvent("gate");
    edr::EventBus slowBus(8, budgetEventBytes * 2, budgetEventBytes);
    Check(slowBus.Push(gateItem.first));
    slowBus.Start(&slowSink);
    {
        std::unique_lock<std::mutex> lock(slowSink.mutex);
        Check(slowSink.cv.wait_for(lock, std::chrono::seconds(5),
                                   [&] { return slowSink.entered; }));
    }
    std::vector<std::shared_ptr<Receipt>> slowReceipts;
    auto slowFirst = budgetEvent("0001");
    const bool firstQueued = slowBus.Push(slowFirst.first);
    slowReceipts.push_back(slowFirst.second);
    auto slowSecond = budgetEvent("0002");
    const bool secondQueued = slowBus.Push(slowSecond.first);
    slowReceipts.push_back(slowSecond.second);
    auto slowThird = budgetEvent("0003");
    const bool thirdQueued = slowBus.Push(slowThird.first);
    slowReceipts.push_back(slowThird.second);
    Check(firstQueued && secondQueued && !thirdQueued);
    Check(slowReceipts[0]->calls.load() == 1 &&
          slowReceipts[0]->ok.load() == 0);
    Check(slowReceipts[1]->calls.load() == 0 &&
          slowReceipts[2]->calls.load() == 0);
    const auto backlog = slowBus.SnapshotStats();
    Check(backlog.pending == 2);
    Check(backlog.pendingBytes == budgetEventBytes * 2);
    Check(backlog.pendingBytes <= backlog.byteCapacity);
    Check(backlog.byteEvicted == 1 && backlog.dropped == 1);
    {
        std::lock_guard<std::mutex> lock(slowSink.mutex);
        slowSink.released = true;
    }
    slowSink.cv.notify_all();
    slowBus.Stop();
    Check(gateItem.second->calls.load() == 1 &&
          gateItem.second->ok.load() == 1);
    for (size_t i = 1; i < slowReceipts.size(); ++i) {
        Check(slowReceipts[i]->calls.load() == 1 &&
              slowReceipts[i]->ok.load() == 1);
    }
    Check(slowSink.delivered == 3);
    const auto slowDrained = slowBus.SnapshotStats();
    Check(slowDrained.pending == 0 && slowDrained.pendingBytes == 0);
    Check(slowDrained.consumed == 3 && slowDrained.dropped == 1);

    // A stopped bus can be reconfigured; the replacement byte budget is
    // enforced immediately and stale byte accounting does not leak.
    Check(slowBus.Configure(4, budgetEventBytes * 3, budgetEventBytes));
    const auto reset = slowBus.SnapshotStats();
    Check(reset.pending == 0 && reset.pendingBytes == 0);
    Check(reset.consumed == 0 && reset.dropped == 0);
    static const char* const restartSeqs[4] = {"r000", "r001", "r002", "r003"};
    std::vector<std::shared_ptr<Receipt>> restartReceipts;
    for (int i = 0; i < 4; ++i) {
        auto item = budgetEvent(restartSeqs[i]);
        const bool queued = slowBus.Push(item.first);
        Check(queued == (i < 3));
        restartReceipts.push_back(item.second);
    }
    Check(restartReceipts[0]->calls.load() == 1 &&
          restartReceipts[0]->ok.load() == 0);
    const auto reconfigured = slowBus.SnapshotStats();
    Check(reconfigured.pending == 3);
    Check(reconfigured.pendingBytes == budgetEventBytes * 3);
    Check(reconfigured.byteEvicted == 1 && reconfigured.dropped == 1);
    BlockingSink restartSink;
    restartSink.released = true;
    slowBus.Start(&restartSink);
    slowBus.Stop();
    Check(restartSink.delivered == 3);
    for (size_t i = 1; i < restartReceipts.size(); ++i) {
        Check(restartReceipts[i]->calls.load() == 1 &&
              restartReceipts[i]->ok.load() == 1);
    }

    // Concurrent producers share one byte budget. Every advertised event must
    // receive exactly one terminal acknowledgment, and a live sample must
    // never observe the queue retaining more than its configured bytes.
    BlockingSink concurrentSink;
    auto concurrentGate = budgetEvent("cg00");
    edr::EventBus concurrentBus(16, budgetEventBytes * 4, budgetEventBytes);
    Check(concurrentBus.Push(concurrentGate.first));
    concurrentBus.Start(&concurrentSink);
    {
        std::unique_lock<std::mutex> lock(concurrentSink.mutex);
        Check(concurrentSink.cv.wait_for(lock, std::chrono::seconds(5),
                                         [&] { return concurrentSink.entered; }));
    }
    constexpr int kProducerCount = 4;
    constexpr int kEventsPerProducer = 200;
    std::vector<std::shared_ptr<Receipt>> concurrentReceipts(
        kProducerCount * kEventsPerProducer);
    std::atomic<bool> stopSampling{false};
    std::atomic<bool> budgetExceeded{false};
    std::thread sampler([&] {
        while (!stopSampling.load(std::memory_order_relaxed)) {
            const auto sample = concurrentBus.SnapshotStats();
            if (sample.byteCapacity != 0 &&
                sample.pendingBytes > sample.byteCapacity)
                budgetExceeded.store(true, std::memory_order_relaxed);
            std::this_thread::yield();
        }
    });
    std::vector<std::thread> producers;
    for (int p = 0; p < kProducerCount; ++p) {
        producers.emplace_back([&, p] {
            for (int i = 0; i < kEventsPerProducer; ++i) {
                const int serial = 1000 + p * kEventsPerProducer + i;
                const std::string seq = std::to_string(serial);
                auto item = budgetEvent(seq.c_str());
                concurrentBus.Push(item.first);
                concurrentReceipts[p * kEventsPerProducer + i] = item.second;
            }
        });
    }
    for (auto& producer : producers) producer.join();
    stopSampling.store(true);
    sampler.join();
    Check(!budgetExceeded.load());
    const auto pressured = concurrentBus.SnapshotStats();
    Check(pressured.pending <= pressured.capacity);
    Check(pressured.pendingBytes <= pressured.byteCapacity);
    Check(pressured.highWatermarkBytes <= pressured.byteCapacity);
    Check(pressured.dropped > 0);
    {
        std::lock_guard<std::mutex> lock(concurrentSink.mutex);
        concurrentSink.released = true;
    }
    concurrentSink.cv.notify_all();
    concurrentBus.Stop();
    const auto concurrentDrained = concurrentBus.SnapshotStats();
    Check(concurrentDrained.pending == 0);
    Check(concurrentDrained.pendingBytes == 0);
    Check(concurrentDrained.inFlight == 0);
    int acceptedAcks = 0;
    int failedAcks = 0;
    int duplicateAcks = 0;
    for (const auto& receipt : concurrentReceipts) {
        const int calls = receipt->calls.load();
        if (calls != 1) ++duplicateAcks;
        else if (receipt->ok.load() == 1) ++acceptedAcks;
        else ++failedAcks;
    }
    Check(duplicateAcks == 0);
    Check(concurrentGate.second->calls.load() == 1 &&
          concurrentGate.second->ok.load() == 1);
    Check(acceptedAcks > 0 && failedAcks > 0);
    Check(concurrentSink.delivered == acceptedAcks + 1);
    Check(concurrentDrained.consumed ==
          static_cast<uint64_t>(acceptedAcks + 1));
    Check(concurrentDrained.dropped == static_cast<uint64_t>(failedAcks));
    Check(concurrentDrained.byteEvicted + concurrentDrained.overflowDropped ==
          static_cast<uint64_t>(failedAcks));
    Check(concurrentDrained.oversizedDropped == 0);
    Check(concurrentDrained.consumerFailed == 0);
    Check(concurrentDrained.abandoned == 0);
}
}
int main() {
    try { TimedMaintenanceUsesTheConsumerDuringIdleAndBusyWork(); Run(); }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
    std::cout << "event delivery tests passed\n";
    return 0;
}
