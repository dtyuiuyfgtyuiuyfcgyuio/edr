/* Security 4648 is an explicit credential attempt, not a successful logon. */
#include <windows.h>
#include <winevt.h>

#include <algorithm>
#include <cstdio>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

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

std::wstring Fields() {
    return Data(L"SubjectUserSid", L"S-1-5-21-100-200-300-1001") +
        Data(L"SubjectUserName", L"operator") + Data(L"SubjectDomainName", L"EXAMPLE") +
        Data(L"SubjectLogonId", L"0x123456789abcdef0") +
        Data(L"LogonGuid", L"{00000000-0000-0000-0000-000000000000}") +
        Data(L"TargetUserName", L"service-user") + Data(L"TargetDomainName", L"REMOTE") +
        Data(L"TargetLogonGuid", L"{0887F1E4-39EA-D53C-804F-31D568A06274}") +
        Data(L"TargetServerName", L"SERVER-1.example.test") +
        Data(L"TargetInfo", L"server-info") + Data(L"ProcessId", L"0x12345") +
        Data(L"ProcessName", L"C:\\Windows\\System32\\runas.exe") +
        Data(L"IpAddress", L"192.0.2.5") + Data(L"IpPort", L"00123");
}

std::wstring ReplaceField(std::wstring data, const wchar_t* key,
                          const std::wstring& value, bool remove = false) {
    const auto start = data.find(std::wstring(L"<Data Name='") + key + L"'>");
    CHECK(start != std::wstring::npos);
    const auto end = data.find(L"</Data>", start);
    CHECK(end != std::wstring::npos);
    data.replace(start, end + 7 - start, remove ? std::wstring() : Data(key, value));
    return data;
}

std::wstring Xml(const std::wstring& data,
                 const std::wstring& provider = L"Microsoft-Windows-Security-Auditing",
                 const std::wstring& channel = L"Security",
                 const std::wstring& version = L"<Version>0</Version>") {
    return L"<Event><System><Provider Name='" + provider + L"'/>"
        L"<EventID>4648</EventID>" + version +
        L"<Keywords>0x8020000000000000</Keywords>"
        L"<TimeCreated SystemTime='2026-10-22T01:00:00.1234567Z'/>"
        L"<EventRecordID>510</EventRecordID><Execution ProcessID='9001'/>"
        L"<Channel>" + channel + L"</Channel></System><EventData>" + data +
        L"</EventData></Event>";
}

std::string Field(const Event& event, const char* key) {
    const auto found = event.fields.find(key);
    return found == event.fields.end() ? std::string() : found->second;
}

Event Parse(const std::wstring& data = Fields()) {
    Event event;
    CHECK(ParseSecurityLogXml(Xml(data), event));
    return event;
}

void NativeFieldsRetainSeparateIdentities() {
    const Event event = Parse();
    CHECK(event.type == EDR_EVT_LOGON && event.source == "security_log");
    CHECK(Field(event, "source") == "security_log");
    CHECK(Field(event, "type") == "LOGON");
    CHECK(Field(event, "security_event_id") == "4648");
    CHECK(Field(event, "operation_type") == "EXPLICIT_CREDENTIAL_LOGON");
    CHECK(Field(event, "subject_user_name") == "operator");
    CHECK(Field(event, "subject_domain_name") == "EXAMPLE");
    CHECK(Field(event, "subject_user_sid") == "S-1-5-21-100-200-300-1001");
    CHECK(Field(event, "logon_id") == "0x123456789abcdef0");
    CHECK(Field(event, "target_user") == "service-user");
    CHECK(Field(event, "target_domain") == "REMOTE");
    CHECK(Field(event, "logon_guid") == "{00000000-0000-0000-0000-000000000000}");
    CHECK(Field(event, "target_logon_guid") == "{0887F1E4-39EA-D53C-804F-31D568A06274}");
    CHECK(Field(event, "target_server_name") == "SERVER-1.example.test");
    CHECK(Field(event, "target_info") == "server-info");
    CHECK(event.pid == 0x12345 && Field(event, "pid") == "74565");
    CHECK(Field(event, "image") == "C:\\Windows\\System32\\runas.exe");
    CHECK(Field(event, "process_name") == Field(event, "image"));
    CHECK(Field(event, "src_ip") == "192.0.2.5");
    CHECK(Field(event, "src_port") == "00123");
    CHECK(Field(event, "security_provider_pid") == "9001");
    CHECK(event.ppid == 0 && event.processStartTime100ns == 0);
    CHECK(event.processIdentity.empty() && event.parentProcessIdentity.empty());
    for (const char* key : {"ppid", "logon_type", "auth_package", "status",
            "elevated_token", "logon_success_score", "logon_brute_failures",
            "pass_the_hash_score", "target_user_sid", "dst_ip", "dst_port"})
        CHECK(event.fields.count(key) == 0);
    CHECK(event.ts100ns != 0);
    CHECK(Field(event, "timestamp_provenance") == "security_log_system_time");
}

void OptionalMissingFieldsDoNotInventEvidence() {
    const Event minimal = Parse(Data(L"SubjectLogonId", L"0x0") +
                                Data(L"TargetUserName", L"service-user"));
    CHECK(minimal.pid == 0 && minimal.fields.count("pid") == 0);
    CHECK(minimal.fields.count("image") == 0);
    CHECK(minimal.fields.count("src_ip") == 0);
    CHECK(minimal.fields.count("target_server_name") == 0);
    CHECK(Field(minimal, "logon_id") == "0x0");

    const Event zero = Parse(ReplaceField(Fields(), L"ProcessId", L"0x0"));
    CHECK(zero.pid == 0 && zero.fields.count("pid") == 0);
    CHECK(Field(zero, "security_provider_pid") == "9001");
    CHECK(Parse(ReplaceField(Fields(), L"ProcessId", L"0XFFFFFFFF")).pid == 0xffffffffu);
    CHECK(Parse(ReplaceField(Fields(), L"ProcessId", L"0x00000000ffffffff")).pid == 0xffffffffu);
    CHECK(Field(Parse(ReplaceField(Fields(), L"SubjectLogonId", L"0xffffffffffffffff")),
                "logon_id") == "0xffffffffffffffff");

    auto aliases = ReplaceField(Fields(), L"ProcessName", L"", true);
    aliases = ReplaceField(aliases, L"ProcessId", L"", true);
    aliases = ReplaceField(aliases, L"TargetServerName", L"", true);
    const Event nativeOnly = Parse(aliases + Data(L"Image", L"C:\\fake.exe") +
        Data(L"ProcessID", L"0x999") + Data(L"ServerName", L"fake-host") +
        Data(L"LogonType", L"10") + Data(L"Status", L"0x0") +
        Data(L"ProcessGuid", L"{11111111-2222-3333-4444-555555555555}") +
        Data(L"ParentProcessId", L"42"));
    CHECK(nativeOnly.pid == 0 && nativeOnly.ppid == 0);
    CHECK(nativeOnly.fields.count("image") == 0);
    CHECK(nativeOnly.fields.count("target_server_name") == 0);
    CHECK(nativeOnly.fields.count("status") == 0);
    CHECK(nativeOnly.fields.count("logon_type") == 0);
    CHECK(nativeOnly.processIdentity.empty());
    CHECK(Field(Parse(ReplaceField(Fields(), L"IpAddress", L"-")), "src_ip") == "-");
    CHECK(Field(Parse(ReplaceField(Fields(), L"IpPort", L"0")), "src_port") == "0");

    const Event unknownGuids = Parse(ReplaceField(ReplaceField(Fields(),
        L"LogonGuid", L"unknown-logon-guid"), L"TargetLogonGuid", L"unknown-target-guid"));
    CHECK(Field(unknownGuids, "logon_guid") == "unknown-logon-guid");
    CHECK(Field(unknownGuids, "target_logon_guid") == "unknown-target-guid");
    CHECK(unknownGuids.processIdentity.empty() && unknownGuids.parentProcessIdentity.empty());
    CHECK(unknownGuids.processStartTime100ns == 0);
}

void MalformedRequiredAndPidFieldsAreRejected() {
    Event event;
    for (const auto* key : {L"SubjectLogonId", L"TargetUserName"}) {
        CHECK(!ParseSecurityLogXml(Xml(ReplaceField(Fields(), key, L"", true)), event));
        CHECK(!ParseSecurityLogXml(Xml(ReplaceField(Fields(), key, L"")), event));
        CHECK(!ParseSecurityLogXml(Xml(ReplaceField(Fields(), key, L" \t\r\n ")), event));
    }
    for (const auto* value : {L"", L"0x", L"0x100000000", L"-1", L"74565",
            L"0x12345junk", L" 0x12345", L"0x12345 ", L"0x00000000000000001"})
        CHECK(!ParseSecurityLogXml(Xml(ReplaceField(Fields(), L"ProcessId", value)), event));
    for (const auto* value : {L"0x", L"0x10000000000000000", L"-1", L"123",
            L"0x123z", L" 0x123", L"0x123 "})
        CHECK(!ParseSecurityLogXml(Xml(ReplaceField(Fields(), L"SubjectLogonId", value)), event));
}

void ProviderChannelVersionAndDuplicatesAreValidated() {
    Event event;
    CHECK(!ParseSecurityLogXml(Xml(Fields(), L"Other-Provider"), event));
    CHECK(!ParseSecurityLogXml(Xml(Fields(), L"Microsoft-Windows-Security-Auditing", L"Application"), event));
    for (const auto* tag : {L"<Provider Name='Microsoft-Windows-Security-Auditing'/>",
                           L"<Channel>Security</Channel>"}) {
        auto missing = Xml(Fields());
        const auto start = missing.find(tag);
        CHECK(start != std::wstring::npos);
        missing.erase(start, std::wstring(tag).size());
        CHECK(!ParseSecurityLogXml(missing, event));
    }
    for (const auto* version : {L"", L"<Version></Version>", L"<Version/>", L"<Version>0",
            L"<Version>1</Version>", L"<Version>garbage</Version>",
            L"<Version>-1</Version>", L"<Version>0junk</Version>", L"<Version>256</Version>",
            L"<Version>18446744073709551616</Version>",
            L"<Version/><Version>0</Version>",
            L"<Version>0</Version><Version>0</Version>",
            L"<Version>0</Version><Version>1</Version>",
            L"<Version>1</Version><Version>0</Version>"}) {
        const bool accepted = ParseSecurityLogXml(Xml(Fields(),
            L"Microsoft-Windows-Security-Auditing", L"Security", version), event);
        if (accepted) std::fprintf(stderr, "Accepted invalid Version XML: %ls\n", version);
        CHECK(!accepted);
    }
    for (const auto* key : {L"TargetUserName", L"SubjectLogonId", L"ProcessId",
            L"ProcessName", L"TargetServerName", L"IpAddress", L"TargetLogonGuid"}) {
        CHECK(!ParseSecurityLogXml(Xml(Fields() + Data(key, L"conflict")), event));
        CHECK(!ParseSecurityLogXml(Xml(Data(key, L"conflict") + Fields()), event));
    }
    CHECK(ParseSecurityLogXml(Xml(Fields() + Data(L"TargetUserName", L"service-user")), event));
    CHECK(ParseSecurityLogXml(Xml(Fields() + Data(L"ProcessId", L"0x12345")), event));
}

void ProcessObservationPreservesAncestry() {
    ProcessTreeBuilder tree;
    Event attempt = Parse();
    tree.Observe(attempt);
    CHECK(!tree.HasProcess(attempt.pid) && !tree.HasProcess(9001));
    Event start;
    start.type = EDR_EVT_PROCESS_START;
    start.pid = attempt.pid;
    start.ppid = 42;
    start.fields[field::kImage] = "C:\\known\\original.exe";
    tree.Observe(start);
    const auto before = tree.GetProcessTreeJson(start.pid);
    tree.Observe(attempt);
    CHECK(tree.GetAncestors(start.pid) == std::vector<uint32_t>{42});
    CHECK(tree.GetProcessTreeJson(start.pid) == before);
}

void NativeSubscriptionIncludes4648() {
    CHECK(std::count(kSecurityLogEventIds.begin(), kSecurityLogEventIds.end(), 4648) == 1);
    const auto& query = SecurityLogSubscriptionQuery();
    CHECK(query.find(L"EventID=4648") != std::wstring::npos);
    std::wstring application(query);
    for (size_t pos = 0; (pos = application.find(L"Path=\"Security\"", pos)) != std::wstring::npos;) {
        application.replace(pos, 15, L"Path=\"Application\"");
        pos += 18;
    }
    EVT_HANDLE result = EvtQuery(nullptr, nullptr, application.c_str(), EvtQueryChannelPath);
    CHECK(result != nullptr);
    EvtClose(result);
}

unsigned ObservationHits(RuleEngine& engine, const Event& event) {
    unsigned hits = 0;
    engine.SetAlertCallback([&](const Alert& alert) {
        if (alert.ruleId == "EDR-539") {
            CHECK(alert.severity == "low" && alert.action == "log");
            ++hits;
        }
        CHECK(alert.ruleId != "EDR-022" && alert.ruleId != "EDR-221" &&
              alert.ruleId != "EDR-222");
    });
    engine.OnEvent(event);
    engine.SetAlertCallback({});
    return hits;
}

void ProductionRuleObservesOnlyExplicitCredentialAttempts(const char* rules) {
    RuleEngine engine;
    engine.LoadFromFile(rules);
    const Event valid = Parse();
    CHECK(ObservationHits(engine, valid) == 1);
    CHECK(ObservationHits(engine, Parse(Data(L"SubjectLogonId", L"0x0") +
                Data(L"TargetUserName", L"service-user"))) == 1);
    for (const auto& pair : std::vector<std::pair<std::string, std::string>>{
            {"source", "other_log"}, {"security_event_id", "4624"},
            {"operation_type", "LOGON"}, {"operation_type", "LOGON_FAILURE"},
            {"type", "AUDIT_LOG"}, {"target_user", ""}, {"target_user", " \t\r\n "}}) {
        Event changed = valid;
        changed.fields[pair.first] = pair.second;
        CHECK(ObservationHits(engine, changed) == 0);
    }
    for (const char* key : {"source", "type", "security_event_id", "operation_type", "target_user"}) {
        Event missing = valid;
        missing.fields.erase(key);
        CHECK(ObservationHits(engine, missing) == 0);
    }
}

class DeliverySink final : public ISink {
public:
    void OnEvent(const Event& event) override { events.push_back(event); }
    std::vector<Event> events;
};

void RealBusPreservesRepeatedAttemptsAndDistinctTargets(const char* rules) {
    RuleEngine engine;
    engine.LoadFromFile(rules);
    Event first = Parse();
    // Supply valid instance evidence after parsing to exercise the actual
    // deduplication branch. Native 4648 itself supplies no process start time.
    first.processStartTime100ns = first.ts100ns - 10000000ULL;
    Event secondTarget = first;
    secondTarget.fields["target_server_name"] = "SERVER-2.example.test";
    Event secondSession = first;
    secondSession.fields["logon_id"] = "0x123456789abcdef1";
    DeliverySink sink;
    EventBus bus(16);
    bus.Start(&sink);
    for (const Event* event : {&first, &first, &secondTarget, &secondSession})
        CHECK(bus.Push(*event));
    bus.Stop(); // Drain and join before inspecting the sink's captured events.
    const auto stats = bus.SnapshotStats();
    CHECK(stats.consumed == 4 && stats.deduplicated == 0 && stats.dropped == 0);
    CHECK(stats.consumerFailed == 0 && stats.pending == 0 && stats.inFlight == 0);
    CHECK(sink.events.size() == 4);
    CHECK(Field(sink.events[2], "target_server_name") == "SERVER-2.example.test");
    CHECK(Field(sink.events[3], "logon_id") == "0x123456789abcdef1");
    unsigned hits = 0;
    for (const auto& event : sink.events) hits += ObservationHits(engine, event);
    CHECK(hits == 4);
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: edr_security_explicit_credentials_tests <production-rules.json>\n");
        return 2;
    }
    const std::vector<std::pair<const char*, std::function<void()>>> tests = {
        {"native fields retain subject target and provider identities", NativeFieldsRetainSeparateIdentities},
        {"optional fields and exact native names", OptionalMissingFieldsDoNotInventEvidence},
        {"malformed required and PID fields rejected", MalformedRequiredAndPidFieldsAreRejected},
        {"provider channel version and duplicate validation", ProviderChannelVersionAndDuplicatesAreValidated},
        {"credential attempt does not change process ancestry", ProcessObservationPreservesAncestry},
        {"native subscription includes 4648", NativeSubscriptionIncludes4648},
        {"production rule records attempts without success claims", [&] { ProductionRuleObservesOnlyExplicitCredentialAttempts(argv[1]); }},
        {"real EventBus preserves repeats sessions and targets", [&] { RealBusPreservesRepeatedAttemptsAndDistinctTargets(argv[1]); }},
    };
    unsigned failed = 0;
    for (const auto& test : tests) {
        try { test.second(); std::printf("PASS %s\n", test.first); }
        catch (const std::exception& error) {
            ++failed;
            std::fprintf(stderr, "FAIL %s: %s\n", test.first, error.what());
        }
    }
    std::printf("security explicit credential contracts: %zu scenarios, %u failures\n", tests.size(), failed);
    return failed == 0 ? 0 : 1;
}
