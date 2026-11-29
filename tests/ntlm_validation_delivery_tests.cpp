#include <windows.h>
#include "audit_ledger_test_cleanup.h"
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>
#include "alerter.h"
#include "config.h"
#include "event_bus.h"
#include "json_lite.h"
#include "ntlm_validation_detector.h"
#include "rule_engine.h"
#include "security_log_parser.h"
#include "security_log_subscription.h"

using namespace edr;
#define CHECK(x) do { if (!(x)) throw std::runtime_error(#x); } while (0)

static Event Native(unsigned id, bool success = false) {
    const std::wstring xml = L"<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
        L"<EventID>4776</EventID><Version>0</Version>"
        L"<TimeCreated SystemTime='2026-10-24T01:00:00Z'/>"
        L"<EventRecordID>" + std::to_wstring(id) + L"</EventRecordID>"
        L"<Execution ProcessID='9001'/><Channel>Security</Channel>"
        L"<Computer>EDR-NTLM-TEST</Computer></System><EventData>"
        L"<Data Name='PackageName'>MICROSOFT_AUTHENTICATION_PACKAGE_V1_0</Data>"
        L"<Data Name='TargetUserName'>user" + std::to_wstring(id % 5) + L"</Data>"
        L"<Data Name='Workstation'>CLIENT</Data><Data Name='Status'>" +
        std::wstring(success ? L"0x0" : L"0xC000006A") + L"</Data></EventData></Event>";
    Event result;
    CHECK(ParseSecurityLogXml(xml, result));
    result.ts100ns += id * 10000000ULL;
    return result;
}

struct Delivery : ISink {
    explicit Delivery(const char* rules, const std::string& path, bool enabled)
        : detector(NtlmValidationDetectorOptions{enabled}), alerts(path, false, false) {
        CHECK(alerts.Open());
        engine.LoadFromFile(rules);
        engine.SetAlertCallback([this](const Alert& alert) {
            if (alert.ruleId != "EDR-542" && alert.ruleId != "EDR-543") return;
            CHECK(alert.severity == "medium" && alert.action == "alert");
            CHECK(alert.event->pid == 0 && !alert.event->fields.count("src_ip"));
            alerts.OnAlert(alert);
            CHECK(alerts.GetWriteStatus().writable);
            ++hits;
        });
    }
    void OnEvent(const Event& event) override {
        Event enriched = event;
        detector.Enrich(enriched);
        engine.OnEvent(enriched);
        std::lock_guard<std::mutex> lock(mutex);
        ++consumed;
        ready.notify_all();
    }
    NtlmValidationDetector detector;
    RuleEngine engine;
    Alerter alerts;
    std::mutex mutex;
    std::condition_variable ready;
    unsigned consumed = 0, hits = 0;
};

static void TestDelivery(const char* rules, bool enabled) {
    const std::string path = "ntlm-delivery-" + std::to_string(GetCurrentProcessId()) +
        (enabled ? "-on.jsonl" : "-off.jsonl");
    struct Cleanup { std::string path; ~Cleanup() { RemoveAuditLedgerTestFiles(path); } } cleanup{path};
    Delivery sink(rules, path, enabled);
    EventBus bus(64);
    bus.Start(&sink);
    // Distinct record IDs with identical content must all reach the detector.
    for (unsigned i = 1; i <= 12; ++i) {
        auto event = Native(i);
        CHECK(bus.Push(event));
        if (i == 1) CHECK(bus.Push(event)); // replay reaches raw path but is not counted twice
    }
    auto success = Native(13, true);
    CHECK(bus.Push(success));
    auto replay = Native(14, true); // same account as record 9, only one success per account
    replay.fields["target_user"] = success.fields.at("target_user");
    CHECK(bus.Push(replay));
    bool done;
    { std::unique_lock<std::mutex> lock(sink.mutex);
      done = sink.ready.wait_for(lock, std::chrono::seconds(10), [&] { return sink.consumed == 15; }); }
    bus.Stop();
    CHECK(done && sink.hits == (enabled ? 2u : 0u));
    sink.alerts.Close();
    std::ifstream input(path);
    std::string line, correlation;
    unsigned lines = 0;
    while (std::getline(input, line)) {
        auto value = jsonlite::Parser(line).parse();
        const auto* fields = value.find("fields");
        CHECK(fields && fields->type == jsonlite::Type::Object);
        const auto* key = fields->find("ntlm_validation_correlation_id");
        CHECK(key && !key->str.empty());
        if (lines++) CHECK(correlation == key->str);
        else correlation = key->str;
    }
    CHECK(lines == (enabled ? 2u : 0u));
    CHECK(sink.detector.GetStats().duplicate_events == (enabled ? 1u : 0u));
}

int main(int argc, char** argv) {
    try {
        CHECK(argc == 2);
        auto query = SecurityLogSubscriptionQuery();
        CHECK(query.find(L"EventID=4776") != std::wstring::npos);
        Config defaults;
        CHECK(!defaults.ntlmValidationEnable);
        TestDelivery(argv[1], false);
        TestDelivery(argv[1], true);
        std::puts("NTLM native XML -> EventBus -> detector -> production rules -> JSONL passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "NTLM delivery failed: %s\n", error.what());
        return 1;
    }
}
