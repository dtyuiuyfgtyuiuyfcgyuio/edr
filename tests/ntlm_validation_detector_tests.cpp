#include "ntlm_validation_detector.h"

#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

constexpr uint64_t kSecond = 10000000ULL;
constexpr uint64_t kBase = 140000000000000000ULL;

void Check(bool value, const char* expression, int line) {
    if (!value) {
        throw std::runtime_error("NTLM validation detector assertion at line " +
            std::to_string(line) + ": " + expression);
    }
}
#define CHECK(value) Check((value), #value, __LINE__)

edr::Event Credential(const char* computer, const char* workstation,
                      const char* account, const char* status,
                      uint64_t time, const char* recordId,
                      const char* source = "security_log",
                      uint16_t type = EDR_EVT_LOGON,
                      const char* operation = "NTLM_CREDENTIAL_VALIDATION",
                      const char* eventId = "4776") {
    edr::Event event;
    event.type = type;
    event.ts100ns = time;
    event.source = source;
    event.fields["security_computer"] = computer;
    event.fields["source_workstation"] = workstation;
    event.fields["target_user"] = account;
    event.fields["status"] = status;
    event.fields["security_event_record_id"] = recordId;
    event.fields["security_event_id"] = eventId;
    event.fields["operation_type"] = operation;
    event.fields["timestamp_provenance"] = "security_log_system_time";
    return event;
}

bool Has(const edr::Event& event, const char* name) {
    return event.fields.find(name) != event.fields.end();
}

std::string AddFailureRun(edr::NtlmValidationDetector& detector, uint64_t start,
                   const char* computer = "DC-01", const char* workstation = "WS-01",
                   const char* prefix = "user") {
    for (unsigned i = 0; i < 12; ++i) {
        const std::string account = std::string(prefix) +
            std::to_string(i % 5);
        const std::string record = std::to_string(1000 + i);
        auto event = Credential(computer, workstation, account.c_str(),
            "0xC000006A", start + i * kSecond, record.c_str());
        detector.Enrich(event);
        if (i < 11) CHECK(!Has(event, "ntlm_validation_burst_score"));
        else {
            CHECK(event.fields.at("ntlm_validation_burst_verdict") == "FAILURE_SPRAY");
            CHECK(event.fields.at("ntlm_validation_burst_severity") == "medium");
            CHECK(event.fields.at("ntlm_validation_burst_score") == "60");
            CHECK(event.fields.at("ntlm_validation_burst_failure_count") == "12");
            CHECK(event.fields.at("ntlm_validation_burst_account_count") == "5");
            CHECK(event.fields.at("ntlm_validation_burst_timestamp_100ns") ==
                  std::to_string(event.ts100ns));
            return event.fields.at("ntlm_validation_correlation_id");
        }
    }
    return {};
}

void TestInspectsAndDisabled() {
    CHECK(edr::NtlmValidationDetector::Inspects(EDR_EVT_LOGON));
    CHECK(!edr::NtlmValidationDetector::Inspects(EDR_EVT_PROCESS_START));
    edr::NtlmValidationDetectorOptions options;
    options.enabled = false;
    edr::NtlmValidationDetector detector(options);
    for (unsigned i = 0; i < 12; ++i) {
        const std::string account = "disabled" + std::to_string(i % 5);
        const std::string id = std::to_string(1000 + i);
        auto event = Credential("DC-01", "WS-01", account.c_str(),
            "0xC000006A", kBase + i * kSecond, id.c_str());
        detector.Enrich(event);
        CHECK(!Has(event, "ntlm_validation_burst_score"));
    }
    CHECK(detector.StateCount() == 0);
    CHECK(detector.GetStats().retained_failure_observations == 0);
}

void TestFailureThresholdAndCanonicalScope() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    const std::string correlation = AddFailureRun(detector, kBase,
        "Dc-01.EXAMPLE", "ws-01", "Alice");

    /* Same account and scope compare case-insensitively. */
    auto success = Credential("dc-01.example", "WS-01", "ALICE0",
        "0x00000000", kBase + 12 * kSecond, "2000");
    detector.Enrich(success);
    CHECK(success.fields.at("ntlm_validation_success_verdict") ==
          "CREDENTIAL_VALIDATION_SUCCEEDED_AFTER_FAILURE_SPRAY");
    CHECK(success.fields.at("ntlm_validation_success_severity") == "medium");
    CHECK(success.fields.at("ntlm_validation_success_score") == "70");
    CHECK(success.fields.at("ntlm_validation_success_account") == "alice0");
    CHECK(success.fields.at("ntlm_validation_correlation_id") == correlation);
    CHECK(success.fields.at("ntlm_validation_burst_timestamp_100ns") ==
          std::to_string(kBase + 11 * kSecond));
    CHECK(success.fields.at("ntlm_validation_success_delay_seconds") == "1");
    CHECK(success.fields.at("ntlm_validation_success_failure_count") == "12");
    CHECK(success.fields.at("ntlm_validation_success_distinct_account_count") == "5");

    auto sixthFailure = Credential("dc-01.example", "WS-01", "sixth",
        "0xC000006A", kBase + 13 * kSecond, "2003");
    detector.Enrich(sixthFailure);
    auto sixthSuccess = Credential("dc-01.example", "WS-01", "sixth",
        "0x00000000", kBase + 14 * kSecond, "2004");
    detector.Enrich(sixthSuccess);
    CHECK(!Has(sixthSuccess, "ntlm_validation_success_score"));

    auto wrongComputer = Credential("dc-02.example", "WS-01", "alice0",
        "0x00000000", kBase + 15 * kSecond, "2005");
    detector.Enrich(wrongComputer);
    CHECK(!Has(wrongComputer, "ntlm_validation_success_score"));
    auto wrongWorkstation = Credential("dc-01.example", "WS-02", "alice0",
        "0x00000000", kBase + 16 * kSecond, "2006");
    detector.Enrich(wrongWorkstation);
    CHECK(!Has(wrongWorkstation, "ntlm_validation_success_score"));
}

void TestFailureWindowIsOpenOnLowerBoundary() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    for (unsigned i = 0; i < 12; ++i) {
        const std::string account = "boundary" + std::to_string(i % 5);
        const std::string id = std::to_string(3000 + i);
        const uint64_t ts = i == 0 ? kBase : kBase + (60 + i - 1) * kSecond;
        auto event = Credential("DC-01", "WS-01", account.c_str(),
            "0xC000006A", ts, id.c_str());
        detector.Enrich(event);
        CHECK(!Has(event, "ntlm_validation_burst_score"));
    }
    auto crossing = Credential("DC-01", "WS-01", "boundary0",
        "0xC000006A", kBase + 71 * kSecond, "3012");
    detector.Enrich(crossing);
    CHECK(Has(crossing, "ntlm_validation_burst_score"));
}

void TestSuccessWindowHalfOpenAndSingleUse() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    AddFailureRun(detector, kBase);
    const uint64_t threshold = kBase + 11 * kSecond;

    auto beforeEnd = Credential("DC-01", "WS-01", "user0", "0x00000000",
        threshold + 119 * kSecond, "4000");
    detector.Enrich(beforeEnd);
    CHECK(Has(beforeEnd, "ntlm_validation_success_score"));
    CHECK(beforeEnd.fields.at("ntlm_validation_success_delay_seconds") == "119");
    CHECK(beforeEnd.fields.at("ntlm_validation_success_failure_count") == "12");
    CHECK(beforeEnd.fields.at("ntlm_validation_success_distinct_account_count") == "5");

    auto sameAccountAgain = Credential("DC-01", "WS-01", "USER0",
        "0x00000000", threshold + 120 * kSecond - 1, "4001");
    detector.Enrich(sameAccountAgain);
    CHECK(!Has(sameAccountAgain, "ntlm_validation_success_score"));

    auto atEnd = Credential("DC-01", "WS-01", "user1", "0x00000000",
        threshold + 120 * kSecond, "4002");
    detector.Enrich(atEnd);
    CHECK(!Has(atEnd, "ntlm_validation_success_score"));
}

void TestExactMetadataStatusAndRecordDedup() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    const char* invalidValues[] = {"", "0", "0x0", "0x000000000", "+0xC000006A",
        "0xC000006G", "0x00000000 ", "0x0000000"};
    for (unsigned i = 0; i < sizeof(invalidValues) / sizeof(invalidValues[0]); ++i) {
        auto event = Credential("DC-01", "WS-01", "u", invalidValues[i],
            kBase + i * kSecond, std::to_string(5000 + i).c_str());
        detector.Enrich(event);
        CHECK(!Has(event, "ntlm_validation_burst_score"));
    }
    for (unsigned i = 0; i < 12; ++i) {
        std::string id = std::to_string(6000 + (i % 11));
        if (i == 11) id.insert(id.begin(), '0');
        const uint64_t timestamp = i == 11
            ? kBase + 20 * kSecond
            : kBase + 20 * kSecond + i * kSecond;
        auto event = Credential("DC-01", "WS-01", ("user" + std::to_string(i % 5)).c_str(),
            "0xC000006A", timestamp, id.c_str());
        detector.Enrich(event);
    }
    CHECK(detector.GetStats().duplicate_events == 1);
    CHECK(detector.GetStats().retained_failure_observations == 11);

    auto wrongSource = Credential("DC-01", "WS-01", "u", "0xC000006A",
        kBase + 40 * kSecond, "7000", "sysmon");
    detector.Enrich(wrongSource);
    auto wrongOperation = Credential("DC-01", "WS-01", "u", "0xC000006A",
        kBase + 41 * kSecond, "7001", "security_log", EDR_EVT_LOGON,
        "LOGON_FAILURE");
    detector.Enrich(wrongOperation);
    auto wrongEventId = Credential("DC-01", "WS-01", "u", "0xC000006A",
        kBase + 42 * kSecond, "7002", "security_log", EDR_EVT_LOGON,
        "NTLM_CREDENTIAL_VALIDATION", "4625");
    detector.Enrich(wrongEventId);
    auto fallbackTime = Credential("DC-01", "WS-01", "u", "0xC000006A",
        kBase + 43 * kSecond, "7003");
    fallbackTime.fields["timestamp_provenance"] = "collector_time_fallback";
    detector.Enrich(fallbackTime);
    CHECK(detector.GetStats().rejected_events >= 12);
}

void TestPerSourceCooldown() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    AddFailureRun(detector, kBase);
    /* Rebuild a fresh threshold while the source alert cooldown is active. */
    for (unsigned i = 0; i < 12; ++i) {
        const std::string user = "next" + std::to_string(i % 5);
        const std::string id = std::to_string(8000 + i);
        auto event = Credential("DC-01", "WS-01", user.c_str(), "0xC000006A",
            kBase + (299 + i) * kSecond, id.c_str());
        detector.Enrich(event);
        CHECK(!Has(event, "ntlm_validation_burst_score"));
    }
    CHECK(detector.GetStats().failure_alerts_suppressed >= 1);
    for (unsigned i = 0; i < 12; ++i) {
        const std::string user = "renew" + std::to_string(i % 5);
        const std::string id = std::to_string(9000 + i);
        auto event = Credential("DC-01", "WS-01", user.c_str(), "0xC000006A",
            kBase + (311 + i) * kSecond, id.c_str());
        detector.Enrich(event);
        if (i == 0) CHECK(Has(event, "ntlm_validation_burst_score"));
        else CHECK(!Has(event, "ntlm_validation_burst_score"));
    }
}

void TestRecordIdReplayAndReuse() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    auto first = Credential("DC-01", "WS-01", "user0", "0xC000006A",
        kBase, "42");
    detector.Enrich(first);
    auto replay = Credential("dc-01", "ws-01", "user0", "0xC000006A",
        kBase, "00042");
    detector.Enrich(replay);
    CHECK(detector.GetStats().duplicate_events == 1);
    CHECK(detector.ObservationCount("DC-01", "WS-01") == 1);

    /* EventRecordID can restart after Security log clear/recreation. */
    auto reused = Credential("DC-01", "WS-01", "user1", "0xDEADBEEF",
        kBase + kSecond, "42");
    detector.Enrich(reused);
    CHECK(detector.GetStats().duplicate_events == 1);
    CHECK(detector.ObservationCount("DC-01", "WS-01") == 2);
}

void TestUnknownNonzeroStatusIsOnlyFailureEvidence() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    for (unsigned i = 0; i < 12; ++i) {
        const std::string account = "user" + std::to_string(i % 5);
        const std::string id = std::to_string(9500 + i);
        const char* status = i == 11 ? "0xDEADBEEF" : "0xC000006A";
        auto event = Credential("DC-01", "WS-01", account.c_str(), status,
            kBase + i * kSecond, id.c_str());
        detector.Enrich(event);
        if (i == 11) {
            CHECK(Has(event, "ntlm_validation_burst_score"));
            CHECK(event.fields.at("ntlm_validation_burst_verdict") ==
                  "FAILURE_SPRAY");
        }
    }
}

void TestOutOfOrderAndSourceIsolation() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    edr::NtlmValidationDetector detector(options);
    auto first = Credential("DC-01", "WS-01", "user0", "0xC000006A",
        kBase + 20 * kSecond, "9000");
    detector.Enrich(first);
    auto old = Credential("DC-01", "WS-01", "user1", "0xC000006A",
        kBase + 19 * kSecond, "9001");
    detector.Enrich(old);
    CHECK(detector.GetStats().out_of_order_events == 1);
    CHECK(detector.ObservationCount("dc-01", "ws-01") == 1);

    for (unsigned i = 0; i < 12; ++i) {
        const std::string account = "other" + std::to_string(i % 5);
        const std::string id = std::to_string(9100 + i);
        auto event = Credential("DC-01", "WS-02", account.c_str(),
            "0xC000006A", kBase + 21 * kSecond + i * kSecond, id.c_str());
        detector.Enrich(event);
    }
    CHECK(detector.ObservationCount("DC-01", "WS-01") == 1);
    CHECK(detector.ObservationCount("dc-01", "ws-02") == 12);
}

void TestLruSourceAndGlobalObservationCaps() {
    edr::NtlmValidationDetectorOptions options;
    options.enabled = true;
    options.max_sources = 2;
    options.max_failure_observations = 3;
    edr::NtlmValidationDetector detector(options);
    for (unsigned i = 0; i < 4; ++i) {
        const std::string workstation = "WS-" + std::to_string(i);
        const std::string id = std::to_string(10000 + i);
        auto event = Credential("DC-01", workstation.c_str(), "u",
            "0xC000006A", kBase + i * kSecond, id.c_str());
        detector.Enrich(event);
        CHECK(detector.StateCount() <= 2);
        CHECK(detector.GetStats().retained_failure_observations <= 3);
    }
    auto extra = Credential("DC-01", "WS-3", "u2", "0xC000006A",
        kBase + 5 * kSecond, "10004");
    detector.Enrich(extra);
    auto extra2 = Credential("DC-01", "WS-3", "u3", "0xC000006A",
        kBase + 6 * kSecond, "10005");
    detector.Enrich(extra2);
    const auto stats = detector.GetStats();
    CHECK(stats.source_evictions >= 2);
    CHECK(stats.failure_observations_evicted >= 1);
}

void TestConfiguredCapsCannotExceedHardLimits() {
    edr::NtlmValidationDetectorOptions options;
    options.max_sources = edr::kNtlmValidationMaxSources + 1;
    bool sourceRejected = false;
    try { edr::NtlmValidationDetector detector(options); }
    catch (const std::invalid_argument&) { sourceRejected = true; }
    CHECK(sourceRejected);

    options.max_sources = edr::kNtlmValidationMaxSources;
    options.max_failure_observations =
        edr::kNtlmValidationMaxFailureObservations + 1;
    bool observationRejected = false;
    try { edr::NtlmValidationDetector detector(options); }
    catch (const std::invalid_argument&) { observationRejected = true; }
    CHECK(observationRejected);
}

} // namespace

int main() {
    const std::pair<const char*, void (*)()> tests[] = {
        {"inspects and disabled", TestInspectsAndDisabled},
        {"failure threshold and scope", TestFailureThresholdAndCanonicalScope},
        {"failure window boundary", TestFailureWindowIsOpenOnLowerBoundary},
        {"success window and single use", TestSuccessWindowHalfOpenAndSingleUse},
        {"metadata status and dedup", TestExactMetadataStatusAndRecordDedup},
        {"source cooldown", TestPerSourceCooldown},
        {"record ID replay and reuse", TestRecordIdReplayAndReuse},
        {"unknown nonzero status", TestUnknownNonzeroStatusIsOnlyFailureEvidence},
        {"ordering and source isolation", TestOutOfOrderAndSourceIsolation},
        {"LRU caps", TestLruSourceAndGlobalObservationCaps},
        {"hard caps", TestConfiguredCapsCannotExceedHardLimits},
    };
    unsigned failures = 0;
    for (const auto& test : tests) {
        try {
            test.second();
            std::cout << "PASS " << test.first << '\n';
        } catch (const std::exception& ex) {
            ++failures;
            std::cerr << "FAIL " << test.first << ": " << ex.what() << '\n';
        }
    }
    std::cout << "ntlm_validation_detector_tests: " << (sizeof(tests) / sizeof(tests[0]))
              << " scenarios, " << failures << " failures\n";
    return failures == 0 ? 0 : 1;
}
