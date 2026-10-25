#include <windows.h>
#include <winevt.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

#include "defender_parser.h"
#include "edr_event.h"
#include "rule_engine.h"

namespace {
using namespace edr;
int failures = 0;
#define CHECK(condition) do { if (!(condition)) { \
    std::fprintf(stderr, "Network protection check failed at line %d: %s\n", \
                 __LINE__, #condition); ++failures; } } while (0)

constexpr const char* kDestination = "defender_destination";
constexpr const char* kDetectionId = "defender_network_detection_id";

std::wstring Data(const wchar_t* name, const wchar_t* value) {
    return std::wstring(L"<Data Name='") + name + L"'>" + value + L"</Data>";
}

std::wstring Xml(unsigned id, const std::wstring& data,
                 const wchar_t* providerPid = L"4321") {
    return L"<Event><System><Provider Name='Microsoft-Windows-Windows Defender'/>"
        L"<EventID>" + std::to_wstring(id) + L"</EventID>"
        L"<Execution ProcessID='" + providerPid + L"'/>"
        L"<TimeCreated SystemTime='2026-10-22T03:04:05.1234567Z'/>"
        L"<Channel>Microsoft-Windows-Windows Defender/Operational</Channel>"
        L"</System><EventData>" + data + L"</EventData></Event>";
}

std::wstring NativeData(const wchar_t* destination = L"https://example.test/a?x=1&amp;y=2") {
    return Data(L"ID", L"detection&amp;identifier") +
        Data(L"Detection Time", L"2026-10-22T03:04:05.123Z") +
        Data(L"User", L"LAB\\analyst") + Data(L"Destination", destination) +
        Data(L"Process Name", L"C:\\Tools\\browser.exe");
}

std::string Value(const Event& event, const char* key) {
    const auto found = event.fields.find(key);
    return found == event.fields.end() ? std::string() : found->second;
}

void TestParserAndQuery() {
    const std::wstring query = DefenderSubscriptionQuery();
    for (unsigned id : {1125u, 1126u}) {
        CHECK(query.find(L"EventID=" + std::to_wstring(id)) != std::wstring::npos);
        Event event;
        const bool parsed = ParseDefenderXml(Xml(id, NativeData()), event);
        CHECK(parsed);
        if (!parsed) continue;
        CHECK(event.type == EDR_EVT_DEFENDER);
        CHECK(event.source == "defender_log");
        CHECK(Value(event, field::kSource) == "defender_log");
        CHECK(Value(event, field::kType) == "DEFENDER");
        CHECK(Value(event, field::kDefenderEventId) == std::to_string(id));
        CHECK(Value(event, field::kOperationType) == (id == 1125 ?
            "NETWORK_PROTECTION_AUDIT" : "NETWORK_PROTECTION_BLOCKED"));
        CHECK(Value(event, kDestination) == "https://example.test/a?x=1&y=2");
        CHECK(Value(event, kDetectionId) == "detection&identifier");
        CHECK(Value(event, field::kDetectionUser) == "LAB\\analyst");
        CHECK(Value(event, field::kProcessName) == "C:\\Tools\\browser.exe");
        CHECK(Value(event, field::kDefenderProviderPid) == "4321");
        CHECK(Value(event, field::kAsrRuleId).empty());
        CHECK(Value(event, field::kCfaDetectionId).empty());
        CHECK(Value(event, field::kDetectionPath).empty());
        CHECK(Value(event, field::kPid).empty());
        CHECK(Value(event, field::kImage).empty());
        CHECK(event.pid == 0 && event.ppid == 0);
        CHECK(event.processIdentity.empty() && event.processStartTime100ns == 0);
        CHECK(event.parentProcessIdentity.empty());
        CHECK(Value(event, field::kTimestampProvenance) == "defender_system_time");

        Event unknownGuid;
        CHECK(ParseDefenderXml(Xml(id,
            Data(L"ID", L"{11111111-2222-3333-4444-555555555555}") +
            Data(L"ProcessGuid", L"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")), unknownGuid));
        CHECK(Value(unknownGuid, kDetectionId) == "{11111111-2222-3333-4444-555555555555}");
        CHECK(Value(unknownGuid, field::kAsrRuleId).empty());
        CHECK(unknownGuid.pid == 0 && unknownGuid.ppid == 0);
        CHECK(unknownGuid.processIdentity.empty() && unknownGuid.parentProcessIdentity.empty());
        CHECK(unknownGuid.processStartTime100ns == 0);

        for (const wchar_t* alias : {L"Detection User", L"DetectionUser"}) {
            Event nonNative;
            CHECK(ParseDefenderXml(Xml(id, Data(L"Destination", L"https://example.test/") +
                Data(L"ProcessName", L"C:\\fake.exe") + Data(alias, L"FAKE\\user")), nonNative));
            CHECK(Value(nonNative, field::kProcessName).empty());
            CHECK(Value(nonNative, field::kDetectionUser).empty());
            CHECK(nonNative.pid == 0 && nonNative.processIdentity.empty());
        }

        for (const wchar_t* pid : {L"0", L"4294967295", L"4294967296", L"invalid"}) {
            Event provider;
            CHECK(ParseDefenderXml(Xml(id, NativeData(), pid), provider));
            CHECK(provider.pid == 0 && provider.processIdentity.empty());
            CHECK(Value(provider, field::kPid).empty());
            const bool valid = std::wstring(pid) == L"0" || std::wstring(pid) == L"4294967295";
            CHECK(Value(provider, field::kDefenderProviderPid).empty() == !valid);
        }
        Event missing;
        CHECK(ParseDefenderXml(Xml(id, L""), missing));
        CHECK(Value(missing, kDestination).empty());
        CHECK(Value(missing, kDetectionId).empty());
        Event repeated;
        CHECK(ParseDefenderXml(Xml(id, NativeData() +
            Data(L"Destination", L"https://example.test/a?x=1&amp;y=2")), repeated));
        for (const wchar_t* name : {L"Destination", L"ID", L"User", L"Process Name"}) {
            Event invalid;
            CHECK(!ParseDefenderXml(Xml(id, NativeData() + Data(name, L"conflict")), invalid));
            CHECK(!ParseDefenderXml(Xml(id, Data(name, L"conflict") + NativeData()), invalid));
        }
        Event malformed;
        CHECK(!ParseDefenderXml(Xml(id, NativeData() + L"<Data Name='Destination'>truncated"), malformed));
        for (const wchar_t* nativeTag : {
                 L"<Provider Name='Microsoft-Windows-Windows Defender'/>",
                 L"<Channel>Microsoft-Windows-Windows Defender/Operational</Channel>"}) {
            std::wstring missingSource = Xml(id, NativeData());
            const size_t start = missingSource.find(nativeTag);
            CHECK(start != std::wstring::npos);
            missingSource.erase(start, std::wstring(nativeTag).size());
            Event wrongSource;
            CHECK(!ParseDefenderXml(missingSource, wrongSource));
            std::wstring otherSource = Xml(id, NativeData());
            const size_t valueStart = otherSource.find(L"Microsoft-Windows-Windows Defender", start);
            otherSource.replace(valueStart, std::wstring(L"Microsoft-Windows-Windows Defender").size(), L"Other-Provider");
            CHECK(!ParseDefenderXml(otherSource, wrongSource));
        }
    }
    EVT_HANDLE results = EvtQuery(nullptr, L"Application", query.c_str(), EvtQueryChannelPath);
    CHECK(results != nullptr);
    if (results) EvtClose(results);
    Event unsupported;
    CHECK(!ParseDefenderXml(Xml(1130, NativeData()), unsupported));
}

void TestRules(const char* path) {
    RuleEngine engine;
    engine.LoadFromFile(path);
    std::vector<Alert> alerts;
    engine.SetAlertCallback([&](const Alert& alert) { alerts.push_back(alert); });
    auto hits = [&](const Event& event, const char* rule) {
        alerts.clear();
        engine.OnEvent(event);
        return std::count_if(alerts.begin(), alerts.end(), [&](const Alert& alert) {
            return alert.ruleId == rule;
        });
    };
    for (unsigned id : {1125u, 1126u}) {
        const char* rule = id == 1125 ? "EDR-540" : "EDR-541";
        Event event;
        CHECK(ParseDefenderXml(Xml(id, NativeData()), event));
        CHECK(hits(event, rule) == 1);
        for (const auto& alert : alerts) {
            if (alert.ruleId != rule) continue;
            CHECK(alert.action == (id == 1125 ? "log" : "alert"));
            CHECK(alert.severity == (id == 1125 ? "low" : "medium"));
            CHECK(alert.event && alert.event->pid == 0);
        }
        CHECK(hits(event, id == 1125 ? "EDR-541" : "EDR-540") == 0);
        for (const char* key : {field::kType, field::kSource, field::kDefenderEventId,
                               field::kOperationType, kDestination}) {
            Event missing = event;
            missing.fields.erase(key);
            CHECK(hits(missing, rule) == 0);
            Event wrong = event;
            wrong.fields[key] = key == kDestination ? " \t\r\n " : "wrong";
            CHECK(hits(wrong, rule) == 0);
        }
        Event missingDestination;
        CHECK(ParseDefenderXml(Xml(id, Data(L"Process Name", L"C:\\Tools\\browser.exe")), missingDestination));
        CHECK(hits(missingDestination, rule) == 0);
        Event unrelated;
        CHECK(ParseDefenderXml(Xml(1123, NativeData()), unrelated));
        CHECK(hits(unrelated, rule) == 0);
    }
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    TestParserAndQuery();
    if (std::string(argv[1]) != "--parser-only") {
        try { TestRules(argv[1]); }
        catch (const std::exception& error) {
            std::fprintf(stderr, "Network protection rules: %s\n", error.what());
            return 1;
        }
    }
    if (failures) return 1;
    std::puts("Defender network protection parser/query and requested rule checks passed");
    return 0;
}
