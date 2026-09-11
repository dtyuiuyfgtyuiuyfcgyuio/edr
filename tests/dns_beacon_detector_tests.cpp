/*
 * dns_beacon_detector_tests.cpp - Unit tests for DnsBeaconDetector.
 */
#include "dns_beacon_detector_tests.h"

#include <windows.h>

#include <stdexcept>
#include <string>

#include "dns_beacon_detector.h"
#include "edr_event.h"
#include "event_bus.h"

namespace {

#define DNS_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition)
        throw std::runtime_error(
            "dns beacon detector test failed at line " +
            std::to_string(line) + ": " + expression);
}

edr::Event DnsQuery(uint32_t pid, const char* image, const char* domain,
                    const char* entropy, uint64_t ts100ns) {
    edr::Event event;
    event.type = EDR_EVT_DNS_QUERY;
    event.ts100ns = ts100ns;
    event.pid = pid;
    event.fields[edr::field::kType] = "DNS_QUERY";
    if (image) event.fields[edr::field::kImage] = image;
    if (domain) event.fields[edr::field::kDnsQueryName] = domain;
    if (entropy) event.fields[edr::field::kDnsEntropy] = entropy;
    return event;
}

bool HasField(const edr::Event& event, const char* name) {
    return event.fields.find(name) != event.fields.end();
}

/* V1: pid-keyed attribution; fires when minQueryCount and
 * minHighEntropyCount are both met. */
void TestPidAttributionFlagged() {
    /* min 10 queries, min 5 high-entropy */
    edr::DnsBeaconDetector det(true, 300, 4096, 10, 5);
    const uint64_t base = 100000000000ULL;
    const char* image = "C:\\evil\\loader.exe";
    edr::Event last;

    for (int i = 0; i < 10; ++i) {
        last = DnsQuery(1001, image, "xyzrandomdomain.com", "3.9",
                        base + static_cast<uint64_t>(i) * 1000000ULL);
        det.Enrich(last);
    }

    DNS_CHECK(HasField(last, edr::field::kDnsBeaconScore));
    DNS_CHECK(last.fields.at(edr::field::kDnsBeaconScore) == "10");
    DNS_CHECK(last.fields.at(edr::field::kDnsBeaconQueryCount) == "10");
    DNS_CHECK(last.fields.at(edr::field::kDnsBeaconHighEntropyCount) == "10");
    DNS_CHECK(last.fields.at(edr::field::kDnsBeaconWindowSeconds) == "300");
    DNS_CHECK(det.StateCount() == 1);
}

/* V2: does NOT fire when query count threshold is met but high-entropy
 * count is below minHighEntropyCount. */
void TestHighEntropyThresholdNotMet() {
    /* min 10 queries, but need 5 high-entropy; supply only low-entropy. */
    edr::DnsBeaconDetector det(true, 300, 4096, 10, 5);
    const uint64_t base = 200000000000ULL;
    edr::Event last;

    for (int i = 0; i < 15; ++i) {
        /* entropy "2.0" is below 3.5 threshold */
        last = DnsQuery(1002, "C:\\sys\\curl.exe", "example.com", "2.0",
                        base + static_cast<uint64_t>(i) * 1000000ULL);
        det.Enrich(last);
    }

    DNS_CHECK(!HasField(last, edr::field::kDnsBeaconScore));
    DNS_CHECK(!HasField(last, edr::field::kDnsBeaconQueryCount));
}

/* V3: fires when minHighEntropyCount is 0 (volume-only mode). */
void TestVolumeOnlyMode() {
    edr::DnsBeaconDetector det(true, 300, 4096, 10, 0);
    const uint64_t base = 300000000000ULL;
    edr::Event last;

    for (int i = 0; i < 10; ++i) {
        last = DnsQuery(1003, "C:\\evil\\bot.exe", "normal.com", nullptr,
                        base + static_cast<uint64_t>(i) * 1000000ULL);
        det.Enrich(last);
    }

    DNS_CHECK(HasField(last, edr::field::kDnsBeaconScore));
    DNS_CHECK(last.fields.at(edr::field::kDnsBeaconQueryCount) == "10");
    /* No entropy field supplied; highEntropyCount stays 0; satisfied by 0. */
    DNS_CHECK(last.fields.at(edr::field::kDnsBeaconHighEntropyCount) == "0");
}

/* V4: events without image and without pid are skipped (no attribution). */
void TestNoAttribution() {
    edr::DnsBeaconDetector det(true, 300, 4096, 5, 0);
    edr::Event event = DnsQuery(0, nullptr, "evil.io", "4.0", 1000);
    det.Enrich(event);
    DNS_CHECK(!HasField(event, edr::field::kDnsBeaconScore));
    DNS_CHECK(det.StateCount() == 0);
}

/* V5: window expiry resets the flag; fields re-fire after threshold re-met. */
void TestWindowExpiry() {
    edr::DnsBeaconDetector det(true, 60, 4096, 3, 0);
    const uint64_t base = 400000000000ULL;
    const char* image = "C:\\evil\\bot.exe";

    edr::Event a = DnsQuery(2001, image, "a.com", "2.0", base);
    det.Enrich(a);
    edr::Event b = DnsQuery(2001, image, "b.com", "2.0", base + 1000000ULL);
    det.Enrich(b);
    edr::Event c = DnsQuery(2001, image, "c.com", "2.0", base + 2000000ULL);
    det.Enrich(c);
    DNS_CHECK(HasField(c, edr::field::kDnsBeaconScore));

    /* Advance past 60s window to expire the key. */
    edr::Event d = DnsQuery(2001, image, "d.com", "2.0",
                            base + 700000000ULL); /* +70s */
    det.Enrich(d);
    DNS_CHECK(!HasField(d, edr::field::kDnsBeaconScore));
    DNS_CHECK(det.StateCount() == 1); /* re-created */

    /* Re-hit threshold in the new window. */
    edr::Event e = DnsQuery(2001, image, "e.com", "2.0",
                            base + 710000000ULL);
    det.Enrich(e);
    edr::Event f = DnsQuery(2001, image, "f.com", "2.0",
                            base + 720000000ULL);
    det.Enrich(f);
    DNS_CHECK(HasField(f, edr::field::kDnsBeaconScore));
    DNS_CHECK(f.fields.at(edr::field::kDnsBeaconQueryCount) == "3");
}

/* V6: disabled detector is a no-op. */
void TestDisabled() {
    edr::DnsBeaconDetector det(false, 300, 4096, 3, 0);
    const uint64_t base = 500000000000ULL;
    edr::Event last;
    for (int i = 0; i < 5; ++i) {
        last = DnsQuery(3001, "C:\\evil\\a.exe", "evil.com", "4.5",
                        base + static_cast<uint64_t>(i) * 1000000ULL);
        det.Enrich(last);
    }
    DNS_CHECK(!HasField(last, edr::field::kDnsBeaconScore));
    DNS_CHECK(det.StateCount() == 0);
}

/* V7: capacity eviction bounds state size. */
void TestCapacityEviction() {
    edr::DnsBeaconDetector det(true, 300, 2, 5, 0);
    const uint64_t base = 600000000000ULL;
    for (uint32_t pid = 1; pid <= 3; ++pid) {
        edr::Event ev = DnsQuery(pid, "C:\\a.exe", "x.com", "4.0",
                                 base + static_cast<uint64_t>(pid) * 1000000ULL);
        det.Enrich(ev);
    }
    DNS_CHECK(det.StateCount() <= 2);
}

/* V8: image-only fallback key (pid==0 but image present). */
void TestImageFallbackKey() {
    edr::DnsBeaconDetector det(true, 300, 4096, 3, 0);
    const uint64_t base = 700000000000ULL;
    edr::Event last;
    for (int i = 0; i < 3; ++i) {
        last = DnsQuery(0, "C:\\Windows\\System32\\svchost.exe",
                        "normal.com", "2.0",
                        base + static_cast<uint64_t>(i) * 1000000ULL);
        det.Enrich(last);
    }
    DNS_CHECK(HasField(last, edr::field::kDnsBeaconScore));
    DNS_CHECK(det.StateCount() == 1);
}

/* V9: Inspects() is true only for DNS_QUERY. */
void TestInspects() {
    DNS_CHECK(edr::DnsBeaconDetector::Inspects(EDR_EVT_DNS_QUERY));
    DNS_CHECK(!edr::DnsBeaconDetector::Inspects(EDR_EVT_NET_CONNECT));
    DNS_CHECK(!edr::DnsBeaconDetector::Inspects(EDR_EVT_PROCESS_START));
    DNS_CHECK(!edr::DnsBeaconDetector::Inspects(EDR_EVT_FILE_CREATE));
}

} // namespace

void RunDnsBeaconDetectorTests() {
    std::printf("[dns_beacon] TestPidAttributionFlagged\n");
    TestPidAttributionFlagged();
    std::printf("[dns_beacon] TestHighEntropyThresholdNotMet\n");
    TestHighEntropyThresholdNotMet();
    std::printf("[dns_beacon] TestVolumeOnlyMode\n");
    TestVolumeOnlyMode();
    std::printf("[dns_beacon] TestNoAttribution\n");
    TestNoAttribution();
    std::printf("[dns_beacon] TestWindowExpiry\n");
    TestWindowExpiry();
    std::printf("[dns_beacon] TestDisabled\n");
    TestDisabled();
    std::printf("[dns_beacon] TestCapacityEviction\n");
    TestCapacityEviction();
    std::printf("[dns_beacon] TestImageFallbackKey\n");
    TestImageFallbackKey();
    std::printf("[dns_beacon] TestInspects\n");
    TestInspects();
    std::printf("[dns_beacon] all passed\n");
}
