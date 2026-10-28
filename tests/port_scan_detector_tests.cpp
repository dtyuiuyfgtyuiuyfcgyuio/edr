/*
 * port_scan_detector_tests.cpp - Unit tests for PortScanDetector.
 */
#include "port_scan_detector_tests.h"

#include <stdexcept>
#include <iostream>
#include <string>

#include "edr_event.h"
#include "event_bus.h"
#include "port_scan_detector.h"

namespace {

#define PS_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition)
        throw std::runtime_error(
            "port scan detector test failed at line " + std::to_string(line) +
            ": " + expression);
}

edr::Event NetConnect(uint32_t pid, const char* image, const char* ip,
                      const char* port, uint64_t ts100ns) {
    edr::Event event;
    event.type = EDR_EVT_NET_CONNECT;
    event.ts100ns = ts100ns;
    event.pid = pid;
    event.fields[edr::field::kType] = "NET_CONNECT";
    if (image) event.fields[edr::field::kImage] = image;
    if (ip) event.fields[edr::field::kDstIp] = ip;
    if (port) event.fields[edr::field::kDstPort] = port;
    return event;
}

bool HasField(const edr::Event& event, const char* name) {
    return event.fields.find(name) != event.fields.end();
}

void TestPidZeroIgnored() {
    edr::PortScanDetector detector(true, 30, 4096, 5);
    edr::Event event =
        NetConnect(0, "C:\\evil\\nmap.exe", "10.0.0.1", "22", 1000);
    detector.Enrich(event);
    PS_CHECK(!HasField(event, edr::field::kPortScanScore));
    PS_CHECK(detector.StateCount() == 0);
}

void TestScanFlaggedOnSameHost() {
    edr::PortScanDetector detector(true, 30, 4096, 5);
    const uint64_t base = 100000000000ULL;
    const char* image = "C:\\Windows\\Temp\\scanner.exe";

    for (int port = 1; port <= 4; ++port) {
        edr::Event event = NetConnect(
            4242, image, "10.0.0.8", std::to_string(port).c_str(),
            base + static_cast<uint64_t>(port) * 10000000ULL);
        detector.Enrich(event);
        PS_CHECK(!HasField(event, edr::field::kPortScanScore));
    }

    edr::Event fifth = NetConnect(4242, image, "10.0.0.8", "5",
                                  base + 50000000ULL);
    detector.Enrich(fifth);
    PS_CHECK(HasField(fifth, edr::field::kPortScanScore));
    PS_CHECK(fifth.fields.at(edr::field::kPortScanScore) == "20");
    PS_CHECK(fifth.fields.at(edr::field::kPortScanPortCount) == "5");
    PS_CHECK(fifth.fields.at(edr::field::kPortScanTarget) == "10.0.0.8");
    PS_CHECK(fifth.fields.at(edr::field::kPortScanSamplePorts) ==
             "1,2,3,4,5");
    PS_CHECK(fifth.fields.at(edr::field::kPortScanWindowSeconds) == "30");
    PS_CHECK(detector.StateCount() == 1);

    /* Already flagged: later ports on the same key do not re-stamp. */
    edr::Event sixth = NetConnect(4242, image, "10.0.0.8", "6",
                                  base + 60000000ULL);
    detector.Enrich(sixth);
    PS_CHECK(!HasField(sixth, edr::field::kPortScanScore));
}

void TestSplitAcrossHostsDoesNotFlag() {
    edr::PortScanDetector detector(true, 30, 4096, 5);
    const uint64_t base = 200000000000ULL;
    const char* image = "C:\\evil\\scanner.exe";
    for (int i = 1; i <= 8; ++i) {
        std::string ip = "10.0.0." + std::to_string(i);
        edr::Event event = NetConnect(
            7, image, ip.c_str(), std::to_string(20 + i).c_str(),
            base + static_cast<uint64_t>(i) * 10000000ULL);
        detector.Enrich(event);
        PS_CHECK(!HasField(event, edr::field::kPortScanScore));
    }
    PS_CHECK(detector.StateCount() == 1);
}

void TestWindowExpiryResetsFlag() {
    edr::PortScanDetector detector(true, 30, 4096, 3);
    const uint64_t base = 300000000000ULL;
    const char* image = "C:\\evil\\scanner.exe";
    const uint64_t window = 30ULL * 10000000ULL;

    for (int port = 1; port <= 3; ++port) {
        edr::Event event = NetConnect(
            9, image, "10.1.1.1", std::to_string(port).c_str(),
            base + static_cast<uint64_t>(port) * 10000000ULL);
        detector.Enrich(event);
        if (port < 3)
            PS_CHECK(!HasField(event, edr::field::kPortScanScore));
        else
            PS_CHECK(HasField(event, edr::field::kPortScanScore));
    }

    edr::Event expired = NetConnect(9, image, "10.1.1.1", "22",
                                    base + window + 40000000ULL);
    detector.Enrich(expired);
    PS_CHECK(!HasField(expired, edr::field::kPortScanScore));
    PS_CHECK(detector.StateCount() == 1);

    edr::Event second = NetConnect(9, image, "10.1.1.1", "23",
                                   base + window + 50000000ULL);
    detector.Enrich(second);
    PS_CHECK(!HasField(second, edr::field::kPortScanScore));

    edr::Event third = NetConnect(9, image, "10.1.1.1", "24",
                                  base + window + 60000000ULL);
    detector.Enrich(third);
    PS_CHECK(HasField(third, edr::field::kPortScanScore));
    PS_CHECK(third.fields.at(edr::field::kPortScanPortCount) == "3");
}

void TestDisabledAndFilters() {
    edr::PortScanDetector disabled(false, 30, 4096, 2);
    edr::Event event =
        NetConnect(11, "scan.exe", "10.0.0.1", "22", 1000);
    disabled.Enrich(event);
    PS_CHECK(!HasField(event, edr::field::kPortScanScore));
    PS_CHECK(disabled.StateCount() == 0);

    edr::PortScanDetector detector(true, 30, 4096, 2);
    PS_CHECK(edr::PortScanDetector::Inspects(EDR_EVT_NET_CONNECT));
    PS_CHECK(!edr::PortScanDetector::Inspects(EDR_EVT_PROCESS_START));

    auto feed = [&](const char* ip, const char* port, uint64_t ts100ns) {
        edr::Event connect = NetConnect(11, "scan.exe", ip, port, ts100ns);
        detector.Enrich(connect);
    };
    feed("127.0.0.1", "22", 2000);
    feed("::1", "22", 3000);
    feed("10.0.0.1", "0", 4000);
    feed("10.0.0.1", "65536", 5000);
    feed("", "22", 6000);
    PS_CHECK(detector.StateCount() == 0);

    feed("10.0.0.1", "22", 7000);
    PS_CHECK(detector.StateCount() == 1);
}

void TestCapacityEviction() {
    edr::PortScanDetector detector(true, 30, 2, 50);
    const uint64_t base = 400000000000ULL;
    auto feed = [&](uint32_t pid, const char* image, const char* ip,
                    uint64_t ts100ns) {
        edr::Event connect = NetConnect(pid, image, ip, "1", ts100ns);
        detector.Enrich(connect);
    };
    feed(1, "a.exe", "10.0.0.1", base);
    feed(2, "b.exe", "10.0.0.2", base + 1);
    PS_CHECK(detector.StateCount() == 2);
    feed(3, "c.exe", "10.0.0.3", base + 2);
    PS_CHECK(detector.StateCount() == 2);
}

void TestRollingPortsExpireDuringContinuousTraffic() {
    edr::PortScanDetector detector(true, 30, 32, 5);
    const uint64_t base = 500000000000ULL;
    for (unsigned i = 0; i < 10; ++i) {
        auto event = NetConnect(12, "scan.exe", "10.0.0.1",
            std::to_string(100 + i).c_str(), base + i * 100000000ULL);
        detector.Enrich(event);
        PS_CHECK(!HasField(event, edr::field::kPortScanScore));
    }
}

void TestRepeatedPortRefreshAndInclusiveBoundary() {
    edr::PortScanDetector detector(true, 30, 32, 3);
    const uint64_t base = 600000000000ULL;
    auto feed = [&](const char* port, unsigned seconds) {
        auto event = NetConnect(12, "scan.exe", "10.0.0.1", port,
            base + seconds * 10000000ULL);
        detector.Enrich(event);
        return event;
    };
    feed("1", 0);
    feed("1", 20);
    feed("2", 30);
    auto third = feed("3", 50);
    PS_CHECK(third.fields.at(edr::field::kPortScanPortCount) == "3");
    PS_CHECK(third.fields.at(edr::field::kPortScanSamplePorts) == "1,2,3");
}

void TestNewEpisodeAfterContinuousHeartbeat() {
    edr::PortScanDetector detector(true, 30, 32, 3);
    const uint64_t base = 700000000000ULL;
    auto feed = [&](const char* port, unsigned seconds) {
        auto event = NetConnect(12, "scan.exe", "10.0.0.1", port,
            base + seconds * 10000000ULL);
        detector.Enrich(event);
        return event;
    };
    feed("1", 0); feed("2", 1);
    PS_CHECK(HasField(feed("3", 2), edr::field::kPortScanScore));
    PS_CHECK(!HasField(feed("4", 3), edr::field::kPortScanScore));
    feed("4", 20);
    PS_CHECK(!HasField(feed("4", 40), edr::field::kPortScanScore));
    PS_CHECK(!HasField(feed("5", 41), edr::field::kPortScanScore));
    auto fresh = feed("6", 42);
    PS_CHECK(fresh.fields.at(edr::field::kPortScanPortCount) == "3");
    PS_CHECK(fresh.fields.at(edr::field::kPortScanSamplePorts) == "4,5,6");
    PS_CHECK(!HasField(feed("7", 43), edr::field::kPortScanScore));
}

void TestInWindowOutOfOrderAcrossKeys() {
    edr::PortScanDetector detector(true, 30, 32, 2);
    const uint64_t base = 800000000000ULL;
    auto first = NetConnect(12, "scan.exe", "10.0.0.1", "1",
        base + 100 * 10000000ULL);
    detector.Enrich(first);
    auto lateOtherKey = NetConnect(13, "other.exe", "10.0.0.2", "2",
        base + 99 * 10000000ULL);
    detector.Enrich(lateOtherKey);
    PS_CHECK(!HasField(lateOtherKey, edr::field::kPortScanScore));
    auto second = NetConnect(13, "other.exe", "10.0.0.2", "3",
        base + 101 * 10000000ULL);
    detector.Enrich(second);
    PS_CHECK(HasField(second, edr::field::kPortScanScore));
}

void TestOutOfOrderDoesNotBackdateOrRewindExpiry() {
    edr::PortScanDetector detector(true, 30, 32, 3);
    const uint64_t base = 810000000000ULL;
    auto feed = [&](const char* port, unsigned seconds) {
        auto event = NetConnect(12, "scan.exe", "10.0.0.1", port,
            base + seconds * 10000000ULL);
        detector.Enrich(event);
        return event;
    };
    feed("1", 100); feed("2", 101);
    feed("1", 99); // duplicate timestamp must remain at t=100
    auto current = feed("3", 131); // t=100 evidence is outside the window
    PS_CHECK(!HasField(current, edr::field::kPortScanScore));
    PS_CHECK(detector.StateCount() == 1);
}

void TestPortCapacityRetainsMostRecentEvidence() {
    edr::PortScanDetector detector(true, 30, 32, 256);
    const uint64_t base = 900000000000ULL;
    for (unsigned i = 1; i <= 256; ++i) {
        auto event = NetConnect(12, "scan.exe", "10.0.0.1",
            std::to_string(i).c_str(), base);
        detector.Enrich(event);
    }
    for (unsigned i = 2; i <= 257; ++i) {
        auto event = NetConnect(12, "scan.exe", "10.0.0.1",
            std::to_string(i).c_str(), base + 300000000ULL);
        detector.Enrich(event);
    }
    auto tick = NetConnect(12, "scan.exe", "10.0.0.1", "258",
        base + 300000001ULL);
    detector.Enrich(tick);
    // All 256 refreshed/replaced observations remain current; no new episode.
    PS_CHECK(!HasField(tick, edr::field::kPortScanScore));
}

void TestDestinationCapacityEvictsLeastRecentlyUsed() {
    edr::PortScanDetector detector(true, 30, 32, 3);
    const uint64_t base = 910000000000ULL;
    for (unsigned i = 0; i < 256; ++i) {
        const std::string ip = "10.0." + std::to_string(i) + ".1";
        auto event = NetConnect(12, "scan.exe", ip.c_str(), "1", base + i);
        detector.Enrich(event);
    }
    auto overflow = NetConnect(12, "scan.exe", "10.1.1.1", "1", base + 300);
    detector.Enrich(overflow);
    auto secondPort = NetConnect(12, "scan.exe", "10.0.0.1", "2", base + 301);
    detector.Enrich(secondPort);
    auto thirdPort = NetConnect(12, "scan.exe", "10.0.0.1", "3", base + 302);
    detector.Enrich(thirdPort);
    PS_CHECK(!HasField(thirdPort, edr::field::kPortScanScore));
}

void TestWrongEventTypeCannotMutateState() {
    edr::PortScanDetector detector(true, 30, 32, 1);
    auto event = NetConnect(12, "scan.exe", "10.0.0.1", "1", 1000);
    event.type = EDR_EVT_PROCESS_START;
    detector.Enrich(event);
    PS_CHECK(detector.StateCount() == 0);
    PS_CHECK(!HasField(event, edr::field::kPortScanScore));
}

} // namespace

void RunPortScanDetectorTests() {
    TestRollingPortsExpireDuringContinuousTraffic();
    TestRepeatedPortRefreshAndInclusiveBoundary();
    TestNewEpisodeAfterContinuousHeartbeat();
    TestInWindowOutOfOrderAcrossKeys();
    TestOutOfOrderDoesNotBackdateOrRewindExpiry();
    TestPortCapacityRetainsMostRecentEvidence();
    TestDestinationCapacityEvictsLeastRecentlyUsed();
    TestWrongEventTypeCannotMutateState();
    TestPidZeroIgnored();
    TestScanFlaggedOnSameHost();
    TestSplitAcrossHostsDoesNotFlag();
    TestWindowExpiryResetsFlag();
    TestDisabledAndFilters();
    TestCapacityEviction();
    std::cout << "PASS port_scan: rolling expiry, refresh/boundary, rearm, rollback, capacity, type, existing regressions\n";
}
