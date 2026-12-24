#include <windows.h>

#include <chrono>
#include <cstdio>
#include <thread>

#include "reporter.h"

// Only a temporary loopback receiver and an owner-protected spool are used.
// Exercise the production WinHTTP transport; do not inject a PostFn.
int main(int argc, char** argv) {
    if (argc != 3 && argc != 4) return 2;
    const bool rejectedFirst = argc == 4 && std::string(argv[3]) == "--rejected-first";
    if (argc == 4 && !rejectedFirst) return 2;
    edr::ReporterSpoolOptions spool;
    spool.directory = argv[2];
    spool.maxRecords = 8;
    edr::Reporter reporter(argv[1], "", 8, {}, spool);
    if (!reporter.Start()) return 1;
    if (rejectedFirst && !reporter.Enqueue(
            std::string("{\"rule\":\"OVERSIZE\",\"severity\":\"high\",\"fields\":{\"value\":\"") +
            std::string(8193, 'x') + "\"}}")) return 1;
    if (!reporter.Enqueue(
            "{\"id\":\"reporter-durability\",\"rule\":\"REPORTER-DURABILITY\","
            "\"severity\":\"high\",\"timestamp\":\"2026-10-28T06:00:00Z\","
            "\"event\":{\"type\":\"PROCESS_START\",\"pid\":1234}}")) {
        std::fprintf(stderr, "could not initialize production Reporter/spool\n");
        return 1;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto stats = reporter.GetDeliveryStats();
        if (stats.attempts >= 2 && !stats.inProgress) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    reporter.Stop();
    const auto stats = reporter.GetDeliveryStats();
    std::printf("{\"attempts\":%llu,\"succeeded\":%llu,\"failed\":%llu,\"rejected\":%llu,\"queued\":%zu}\n",
        static_cast<unsigned long long>(stats.attempts),
        static_cast<unsigned long long>(stats.succeeded),
        static_cast<unsigned long long>(stats.failed),
        static_cast<unsigned long long>(stats.rejected), reporter.QueuedCount());
    return 0;
}
