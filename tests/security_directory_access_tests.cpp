/* Native directory-access evidence, identity and production delivery contract. */
#include <windows.h>
#include <winevt.h>

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include "dcsync_detector.h"
#include "edr_event.h"
#include "event_bus.h"
#include "process_tree_builder.h"
#include "rule_engine.h"
#include "security_log_parser.h"
#include "security_log_subscription.h"

namespace {
using namespace edr;
#define CHECK(value) do { if (!(value)) throw std::runtime_error( \
    std::string("line ") + std::to_string(__LINE__) + ": " #value); } while (0)

std::wstring Data(const wchar_t* key, const std::wstring& value) {
    return std::wstring(L"<Data Name='") + key + L"'>" + value + L"</Data>";
}

std::wstring Fields(const std::wstring& mask = L"0x100",
                    const std::wstring& properties =
                        L"%%7688\r\n {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
                    const std::wstring& user = L"directory-operator") {
    return Data(L"SubjectUserSid", L"S-1-5-21-100-200-300-1001") +
        Data(L"SubjectUserName", user) + Data(L"SubjectDomainName", L"EXAMPLE") +
        Data(L"SubjectLogonId", L"0x123456789abcdef0") +
        Data(L"ObjectServer", L"DS") +
        Data(L"ObjectType", L"%{19195a5b-6da0-11d0-afd3-00c04fd930c9}") +
        Data(L"ObjectName", L"DC=example,DC=test") +
        Data(L"OperationType", L"Object Access") + Data(L"HandleId", L"0x0") +
        Data(L"AccessList", L"%%7688") + Data(L"AccessMask", mask) +
        Data(L"Properties", properties) + Data(L"AdditionalInfo", L"-");
}

std::wstring Xml(const std::wstring& data,
                 const std::wstring& keywords = L"0x8020000000000000",
                 const std::wstring& provider = L"Microsoft-Windows-Security-Auditing") {
    return L"<Event><System><Provider Name='" + provider + L"'/>"
        L"<EventID>4662</EventID><Version>0</Version><Keywords>" + keywords +
        L"</Keywords><TimeCreated SystemTime='2026-10-22T01:00:00.1234567Z'/>"
        L"<EventRecordID>500</EventRecordID><Execution ProcessID='9001'/>"
        L"<Channel>Security</Channel><Computer>DC01.example.test</Computer>"
        L"</System><EventData>" + data + L"</EventData></Event>";
}

std::string Field(const Event& event, const char* name) {
    auto it = event.fields.find(name);
    return it == event.fields.end() ? std::string() : it->second;
}

Event Parse(const std::wstring& data,
            const std::wstring& keywords = L"0x8020000000000000") {
    Event event;
    CHECK(ParseSecurityLogXml(Xml(data, keywords), event));
    return event;
}

void NativeFieldsAndProviderIdentity() {
    Event event = Parse(Fields() + Data(L"ProcessId", L"4444") +
        Data(L"ProcessGuid", L"{11111111-2222-3333-4444-555555555555}") +
        Data(L"Image", L"C:\\not-an-actor.exe"));
    CHECK(event.type == EDR_EVT_AUDIT_LOG && event.source == "security_log");
    CHECK(Field(event, "security_event_id") == "4662");
    CHECK(Field(event, "audit_log_event_id") == "4662");
    CHECK(Field(event, "operation_type") == "DIRECTORY_OBJECT_ACCESS");
    CHECK(Field(event, "object_server") == "DS");
    CHECK(Field(event, "object_name") == "DC=example,DC=test");
    CHECK(Field(event, "access_mask") == "0x00000100");
    CHECK(Field(event, "logon_id") == "0x123456789abcdef0");
    CHECK(Field(event, "directory_access_properties").find("1131f6ad-") != std::string::npos);
    CHECK(Field(event, "directory_access_operation") == "Object Access");
    CHECK(Field(event, "directory_access_outcome") == "success");
    CHECK(Field(event, "security_provider_pid") == "9001");
    CHECK(event.pid == 0 && event.ppid == 0 && event.processStartTime100ns == 0);
    CHECK(event.processIdentity.empty() && event.parentProcessIdentity.empty());
    CHECK(Field(event, "pid").empty() && Field(event, "image").empty());
    CHECK(event.ts100ns != 0);
    ProcessTreeBuilder tree;
    tree.Observe(event);
    CHECK(!tree.HasProcess(9001) && !tree.HasProcess(4444));
}

void OutcomesRemainDistinct() {
    CHECK(Field(Parse(Fields(), L"0x8010000000000000"), "directory_access_outcome") == "failure");
    CHECK(Field(Parse(Fields(), L"0x8030000000000000"), "directory_access_outcome") == "unknown");
    CHECK(Field(Parse(Fields(), L"0x8000000000000000"), "directory_access_outcome") == "unknown");
    CHECK(Field(Parse(Fields(), L""), "directory_access_outcome") == "unknown");
}

void InvalidNativeDataDoesNotBecomeEvidence() {
    Event event;
    for (const wchar_t* key : {L"SubjectUserSid", L"SubjectUserName", L"SubjectLogonId",
            L"ObjectServer", L"ObjectType", L"ObjectName", L"OperationType",
            L"AccessMask", L"Properties"}) {
        auto missing = Fields();
        const auto first = missing.find(std::wstring(L"<Data Name='") + key + L"'>");
        const auto last = missing.find(L"</Data>", first) + 7;
        missing.erase(first, last - first);
        CHECK(!ParseSecurityLogXml(Xml(missing), event));
    }
    for (const auto& mask : {L"0x", L"0x100oops", L"0x100000000", L"-1", L"256"}) {
        CHECK(!ParseSecurityLogXml(Xml(Fields(mask)), event));
    }
    for (const auto* key : {L"AccessMask", L"ObjectServer", L"ObjectName",
                            L"SubjectUserSid", L"SubjectUserName", L"Properties"}) {
        CHECK(!ParseSecurityLogXml(Xml(Fields() + Data(key, L"conflict")), event));
    }
    CHECK(!ParseSecurityLogXml(Xml(Fields() + Data(L"SubjectLogonId", L"0x10000000000000000")), event));
    CHECK(!ParseSecurityLogXml(Xml(Fields(), L"garbage"), event));
    CHECK(!ParseSecurityLogXml(Xml(Fields(), L"0x8020000000000000", L"Other-Provider"), event));
    CHECK(ParseSecurityLogXml(Xml(Fields() + Data(L"ObjectServer", L"DS")), event));
    CHECK(ParseSecurityLogXml(Xml(Fields(L"0x101")), event));
    CHECK(Field(event, "access_mask") == "0x00000101");
}

void GenericDirectoryAccessIsOnlyTelemetry() {
    Event event = Parse(Fields(L"0x10", L"-"));
    DcsyncDetector detector(true, 80, 60, 32);
    detector.Enrich(event);
    CHECK(Field(event, "dcsync_audit_signal").empty());
    CHECK(Field(event, "dcsync_score").empty());
}

void SubscriptionIsNativeAndConstrained() {
    const auto& query = SecurityLogSubscriptionQuery();
    CHECK(query.find(L"EventID=4662") != std::wstring::npos);
    CHECK(query.find(L"ObjectServer") != std::wstring::npos);
    CHECK(query.find(L"AccessMask") != std::wstring::npos);
    // Application validates the expression without requiring access to Security.
    std::wstring application(query);
    for (size_t pos = 0; (pos = application.find(L"Security", pos)) != std::wstring::npos;) {
        application.replace(pos, 8, L"Application");
        pos += 11;
    }
    EVT_HANDLE result = EvtQuery(nullptr, nullptr, application.c_str(), EvtQueryChannelPath);
    CHECK(result != nullptr);
    EvtClose(result);
}

class DeliverySink final : public ISink {
public:
    explicit DeliverySink(const std::string& rules) {
        engine.LoadFromFile(rules);
        engine.SetAlertCallback([&](const Alert& alert) {
            if (alert.ruleId == "EDR-537") {
                CHECK(alert.severity == "medium" && alert.action == "alert");
                CHECK(alert.event->pid == 0);
                ++hits;
            }
            CHECK(alert.ruleId != "EDR-459");
        });
    }
    void OnEvent(const Event& original) override {
        Event event(original);
        detector.Enrich(event);
        engine.OnEvent(event);
        CHECK(Field(event, "dcsync_score").empty());
        std::lock_guard<std::mutex> lock(mutex);
        ++consumed;
        condition.notify_all();
    }
    DcsyncDetector detector{true, 80, 60, 32};
    RuleEngine engine;
    std::mutex mutex;
    std::condition_variable condition;
    unsigned consumed = 0;
    unsigned hits = 0;
};

void ProductionDelivery(const std::string& rules) {
    DeliverySink sink(rules);
    EventBus bus(16);
    bus.Start(&sink);
    Event success = Parse(Fields());
    Event failure = Parse(Fields(), L"0x8010000000000000");
    failure.ts100ns += 100000000ULL;
    Event machine = Parse(Fields(L"0x100", L"{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}", L"DC01$"));
    machine.ts100ns += 200000000ULL;
    Event generic = Parse(Fields(L"0x10", L"-"));
    generic.ts100ns += 300000000ULL;
    for (const Event* event : {&success, &success, &failure, &machine, &generic}) CHECK(bus.Push(*event));
    bool delivered;
    {
        std::unique_lock<std::mutex> lock(sink.mutex);
        delivered = sink.condition.wait_for(lock, std::chrono::seconds(5), [&] { return sink.consumed == 5; });
    }
    bus.Stop();
    CHECK(delivered);
    CHECK(sink.hits == 3);
    CHECK(bus.SnapshotStats().consumerFailed == 0);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const std::vector<std::pair<const char*, std::function<void()>>> tests = {
        {"native fields and no process attribution", NativeFieldsAndProviderIdentity},
        {"success failure unknown outcomes", OutcomesRemainDistinct},
        {"invalid native data", InvalidNativeDataDoesNotBecomeEvidence},
        {"generic directory access", GenericDirectoryAccessIsOnlyTelemetry},
        {"native constrained subscription", SubscriptionIsNativeAndConstrained},
        {"production bus detector rules", [&] { ProductionDelivery(argv[1]); }},
    };
    unsigned failed = 0;
    for (const auto& test : tests) {
        try { test.second(); std::printf("PASS %s\n", test.first); }
        catch (const std::exception& e) { ++failed; std::fprintf(stderr, "FAIL %s: %s\n", test.first, e.what()); }
    }
    return failed == 0 ? 0 : 1;
}
