/* Native 4776 reports credential validation, not a created logon session. */
#include <windows.h>
#include <cstdio>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"
#include "config.h"
#include "process_tree_builder.h"
#include "security_log_parser.h"

namespace {
using namespace edr;
#define CHECK(value) do { if (!(value)) throw std::runtime_error( \
    std::string("line ") + std::to_string(__LINE__) + ": " #value); } while (0)

std::wstring Data(const wchar_t* name, const std::wstring& value) {
    return std::wstring(L"<Data Name='") + name + L"'>" + value + L"</Data>";
}
std::wstring Fields(const std::wstring& status = L"0xC000006A") {
    return Data(L"PackageName", L"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0") +
        Data(L"TargetUserName", L"operator") + Data(L"Workstation", L"CLIENT-1") +
        Data(L"Status", status);
}
std::wstring Xml(const std::wstring& fields = Fields()) {
    return L"<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
        L"<EventID>4776</EventID><Version>0</Version>"
        L"<TimeCreated SystemTime='2026-10-24T01:00:00.1234567Z'/>"
        L"<EventRecordID>18446744073709551615</EventRecordID>"
        L"<Execution ProcessID='9001' ThreadID='42'/>"
        L"<Channel>Security</Channel><Computer>DC-01.example.test</Computer>"
        L"</System><EventData>" + fields + L"</EventData></Event>";
}
std::wstring Replace(std::wstring xml, const std::wstring& from,
                     const std::wstring& to) {
    const auto pos = xml.find(from);
    CHECK(pos != std::wstring::npos);
    xml.replace(pos, from.size(), to);
    return xml;
}
std::string Field(const Event& event, const char* name) {
    const auto it = event.fields.find(name);
    return it == event.fields.end() ? std::string() : it->second;
}
Event Parse(const std::wstring& xml = Xml()) {
    Event event;
    CHECK(ParseSecurityLogXml(xml, event));
    return event;
}
void Reject(const std::wstring& xml) {
    Event event;
    CHECK(!ParseSecurityLogXml(xml, event));
}

void NativeContract() {
    const auto event = Parse();
    CHECK(event.type == EDR_EVT_LOGON && event.source == "security_log");
    CHECK(Field(event, "type") == "LOGON" && Field(event, "source") == "security_log");
    CHECK(Field(event, "security_event_id") == "4776");
    CHECK(Field(event, "operation_type") == "NTLM_CREDENTIAL_VALIDATION");
    CHECK(Field(event, "authentication_package") == "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
    CHECK(Field(event, "target_user") == "operator");
    CHECK(Field(event, "source_workstation") == "CLIENT-1");
    CHECK(Field(event, "status") == "0xc000006a");
    CHECK(Field(event, "security_computer") == "DC-01.example.test");
    CHECK(Field(event, "security_event_record_id") == "18446744073709551615");
    CHECK(Field(event, "security_provider_pid") == "9001");
    CHECK(Field(event, "source_timestamp") == "2026-10-24T01:00:00.1234567Z");
    CHECK(Field(event, "timestamp_provenance") == "security_log_system_time");
    CHECK(event.ts100ns != 0 && event.pid == 0 && event.ppid == 0);
    CHECK(event.processStartTime100ns == 0 && event.processIdentity.empty());
    CHECK(event.parentProcessIdentity.empty());
    for (const char* key : {"pid", "ppid", "image", "process_name", "target_domain",
            "src_ip", "dst_ip", "logon_type", "logon_id", "target_user_sid"})
        CHECK(event.fields.count(key) == 0);
}
void StatusContract() {
    for (const auto& pair : std::vector<std::pair<std::wstring, std::string>>{
            {L"0x0", "0x00000000"}, {L"0XFFFFFFFF", "0xffffffff"},
            {L"0xDEADBEEF", "0xdeadbeef"}, {L"0x00000001", "0x00000001"}}) {
        const auto event = Parse(Xml(Fields(pair.first)));
        CHECK(Field(event, "status") == pair.second);
        CHECK(Field(event, "operation_type") == "NTLM_CREDENTIAL_VALIDATION");
    }
    for (const auto* value : {L"", L"0", L"C000006A", L"0x", L"0x100000000",
            L"0x000000000", L"-1", L"+1", L" 0x0", L"0x0 ", L"0xc000006ajunk"})
        Reject(Xml(Fields(value)));
    Reject(Replace(Xml(), Data(L"Status", L"0xC000006A"), L""));
}
void NativeFieldsOnlyAndBounds() {
    const auto aliases = Data(L"AuthenticationPackageName", L"spoof") +
        Data(L"WorkstationName", L"spoof") + Data(L"AccountName", L"spoof") +
        Data(L"TargetDomainName", L"spoof") + Data(L"IpAddress", L"192.0.2.1") +
        Data(L"LogonType", L"3") + Data(L"TargetUserSid", L"S-1-5-18") +
        Data(L"ProcessId", L"1234") + Data(L"ParentProcessId", L"42") +
        Data(L"Computer", L"spoof") + Data(L"EventRecordID", L"1");
    const auto event = Parse(Xml(aliases + Fields()));
    CHECK(Field(event, "target_user") == "operator");
    CHECK(Field(event, "authentication_package") == "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
    CHECK(Field(event, "source_workstation") == "CLIENT-1");
    CHECK(Field(event, "security_computer") == "DC-01.example.test");
    CHECK(Field(event, "security_event_record_id") == "18446744073709551615");
    CHECK(event.pid == 0 && event.ppid == 0 && event.fields.count("target_domain") == 0);
    CHECK(event.fields.count("src_ip") == 0 && event.fields.count("target_user_sid") == 0);
    for (const auto* key : {L"TargetUserName", L"PackageName"}) {
        const auto native = key == std::wstring(L"PackageName")
            ? L"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0" : L"operator";
        for (const auto* blank : {L"", L" \t\r\n"})
            Reject(Replace(Xml(aliases + Fields()), Data(key, native), Data(key, blank)));
        Reject(Replace(Xml(aliases + Fields()), Data(key, native), L""));
        const size_t max = key == std::wstring(L"PackageName") ? 128 : 256;
        CHECK(!Field(Parse(Replace(Xml(), Data(key, native), Data(key, std::wstring(max, L'x')))),
            key == std::wstring(L"PackageName") ? "authentication_package" : "target_user").empty());
        Reject(Replace(Xml(), Data(key, native), Data(key, std::wstring(max + 1, L'x'))));
    }
    for (const auto* value : {L"", L" \t\r\n", L"-"}) {
        CHECK(Field(Parse(Replace(Xml(), Data(L"Workstation", L"CLIENT-1"),
            Data(L"Workstation", value))), "source_workstation") == edr::WideToUtf8(value));
    }
    CHECK(Field(Parse(Replace(Xml(), Data(L"Workstation", L"CLIENT-1"), L"")), "source_workstation").empty());
    CHECK(Field(Parse(Replace(Xml(), Data(L"Workstation", L"CLIENT-1"), L"<Data Name='Workstation'/>")), "source_workstation").empty());
    CHECK(Field(Parse(Replace(Xml(), Data(L"Workstation", L"CLIENT-1"), Data(L"Workstation", std::wstring(256, L'x')))), "source_workstation").size() == 256);
    Reject(Replace(Xml(), Data(L"Workstation", L"CLIENT-1"), Data(L"Workstation", std::wstring(257, L'x'))));
    CHECK(Field(Parse(Replace(Xml(), Data(L"TargetUserName", L"operator"), Data(L"TargetUserName", L" A&amp;B "))), "target_user") == " A&B ");
}
void SystemContract() {
    for (const auto& element : std::vector<std::wstring>{
            L"<Provider Name='Microsoft-Windows-Security-Auditing'/>",
            L"<Version>0</Version>", L"<Channel>Security</Channel>",
            L"<Computer>DC-01.example.test</Computer>",
            L"<EventRecordID>18446744073709551615</EventRecordID>"}) {
        Reject(Replace(Xml(), element, L""));
        Reject(Replace(Xml(), element, element + element));
        Reject(Replace(Xml(), element, element.substr(0, element.size() - 1)));
        Reject(Replace(Replace(Xml(), element, L""), L"</EventData>", element + L"</EventData>"));
    }
    Reject(Replace(Xml(), L"Microsoft-Windows-Security-Auditing", L"Other"));
    Reject(Replace(Xml(), L"<Channel>Security</Channel>", L"<Channel>Application</Channel>"));
    for (const auto* version : {L"1", L"", L"-1", L"+0", L"0junk", L"256"})
        Reject(Replace(Xml(), L"<Version>0</Version>", std::wstring(L"<Version>") + version + L"</Version>"));
    Reject(Replace(Xml(), L"<Version>0</Version>", L"<Version/><Version>0</Version>"));
    for (const auto* record : {L"0", L"", L"-1", L"+1", L"1.0", L" 1", L"1 ", L"0x1", L"18446744073709551616"})
        Reject(Replace(Xml(), L"18446744073709551615", record));
    CHECK(Field(Parse(Replace(Xml(), L"18446744073709551615", L"00042")), "security_event_record_id") == "00042");
    for (const auto* value : {L"", L" \t\r\n"})
        Reject(Replace(Xml(), L"DC-01.example.test", value));
    CHECK(Field(Parse(Replace(Xml(), L"DC-01.example.test", std::wstring(256, L'x'))), "security_computer").size() == 256);
    Reject(Replace(Xml(), L"DC-01.example.test", std::wstring(257, L'x')));
    for (const auto* value : {L"-1", L"+1", L"4294967296", L"9001junk"})
        Reject(Replace(Xml(), L"ProcessID='9001'", std::wstring(L"ProcessID='") + value + L"'"));
}
void MalformedDataContract() {
    Reject(Replace(Xml(), L"<Data Name='PackageName'>",
                   L"<Data NotName='PackageName'>"));
    for (const auto* key : {L"TargetUserName", L"PackageName", L"Workstation", L"Status"}) {
        Reject(Xml(Fields() + Data(key, L"conflict")));
        Reject(Xml(Data(key, L"conflict") + Fields()));
    }
    CHECK(Parse(Xml(Fields() + Data(L"TargetUserName", L"operator"))).type == EDR_EVT_LOGON);
    for (const auto* malformed : {L"<Data Name='Other'>truncated", L"<Data>value</Data>",
            L"<Data Name='Other'><Computer>fake</Computer></Data>",
            L"<Data Name='Other'", L"<Data Name='Other'>a</Dat>"})
        Reject(Xml(Fields() + malformed));
    Reject(Replace(Xml(), L"</EventData>", L""));
    Reject(Replace(Xml(), L"</System>", L""));
    Reject(Replace(Xml(), L"<EventData>", L"<EventData/><EventData>"));
    Reject(Replace(Xml(), L"<System>", L"<System/><System>"));
}
void TimestampContract() {
    const auto canonical = Parse();
    CHECK(Parse(Replace(Xml(), L".1234567Z", L".123456700Z")).ts100ns == canonical.ts100ns);
    CHECK(Parse(Replace(Xml(), L".1234567Z", L"Z")).ts100ns == canonical.ts100ns - 1234567);
    for (const auto* bad : {L"garbage", L"2026-02-30T01:00:00.1234567Z",
            L"2026-10-24T01:00:00.1234567+00:00", L"2026-10-24T25:00:00.1234567Z", L""})
        Reject(Replace(Xml(), L"2026-10-24T01:00:00.1234567Z", bad));
    const std::wstring time = L"<TimeCreated SystemTime='2026-10-24T01:00:00.1234567Z'/>";
    Reject(Replace(Xml(), time, time + time));
    const auto missing = Parse(Replace(Xml(), time, L""));
    CHECK(Field(missing, "timestamp_provenance") == "collector_time_fallback");
    CHECK(missing.fields.count("source_timestamp") == 0 && missing.ts100ns != 0);
}
void ProcessTreeUnchanged() {
    ProcessTreeBuilder tree;
    auto attempt = Parse();
    tree.Observe(attempt);
    CHECK(!tree.HasProcess(0) && !tree.HasProcess(9001));
    Event start;
    start.type = EDR_EVT_PROCESS_START;
    start.pid = 9001;
    start.ppid = 42;
    start.fields["image"] = "C:\\known.exe";
    tree.Observe(start);
    const auto before = tree.GetProcessTreeJson(9001);
    attempt.source.clear();
    attempt.fields.erase("source");
    tree.Observe(attempt);
    CHECK(tree.GetProcessTreeJson(9001) == before);
    CHECK(tree.GetAncestors(9001) == std::vector<uint32_t>{42});
}
} // namespace

int main() {
    const std::vector<std::pair<const char*, std::function<void()>>> tests = {
        {"native 4776 fields and provider-only PID", NativeContract},
        {"strict HexInt32 status including success and unknown", StatusContract},
        {"native field names bounds and missing workstation", NativeFieldsOnlyAndBounds},
        {"scoped System provider channel version authority and uint64 record", SystemContract},
        {"malformed and conflicting EventData rejected", MalformedDataContract},
        {"strict UTC source time and missing-time provenance", TimestampContract},
        {"sourceless credential validation preserves process ancestry", ProcessTreeUnchanged},
    };
    unsigned failures = 0;
    for (const auto& test : tests) {
        try { test.second(); std::printf("PASS %s\n", test.first); }
        catch (const std::exception& error) {
            ++failures;
            std::fprintf(stderr, "FAIL %s: %s\n", test.first, error.what());
        }
    }
    std::printf("security NTLM validation contracts: %zu scenarios, %u failures\n", tests.size(), failures);
    return failures == 0 ? 0 : 1;
}
