#include <windows.h>
#include "audit_ledger_test_cleanup.h"
#include <winevt.h>

#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "alerter.h"
#include "edr_event.h"
#include "json_lite.h"
#include "process_tree_builder.h"
#include "rule_engine.h"
#include "sysmon_parser.h"

using namespace edr;
#define CHECK(x) do { if (!(x)) throw std::runtime_error( \
    std::string("line ") + std::to_string(__LINE__) + ": " + #x); } while (0)

static std::wstring Xml() {
    return L"<Event><System><Provider Name='Microsoft-Windows-Sysmon'/>"
        L"<EventID>9</EventID><Version>2</Version>"
        L"<TimeCreated SystemTime='2026-10-25T01:00:00.1234567Z'/>"
        L"<Execution ProcessID='9001'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        L"</System><EventData><Data Name='RuleName'>-</Data>"
        L"<Data Name='UtcTime'>2026-10-25 01:00:00.123</Data>"
        L"<Data Name='ProcessGuid'>{12345678-1234-1234-1234-123456789abc}</Data>"
        L"<Data Name='ProcessId'>4242</Data>"
        L"<Data Name='Image'>C:\\Tools\\disk-reader.exe</Data>"
        L"<Data Name='Device'>\\Device\\HarddiskVolume3</Data>"
        L"<Data Name='User'>EXAMPLE\\operator</Data></EventData></Event>";
}

static std::wstring Replace(std::wstring xml, const std::wstring& before,
                             const std::wstring& after) {
    const auto at = xml.find(before);
    CHECK(at != std::wstring::npos);
    xml.replace(at, before.size(), after);
    return xml;
}

static Event Native() {
    Event event;
    CHECK(ParseSysmonXml(Xml(), event));
    CHECK(event.type == EDR_EVT_AUDIT_LOG && event.source == "sysmon");
    CHECK(event.pid == 4242 && event.ppid == 0);
    CHECK(event.fields.at(field::kPid) == "4242");
    CHECK(event.fields.at(field::kTargetPath) == "\\Device\\HarddiskVolume3");
    CHECK(event.fields.at(field::kOperationType) == "SYSMON_RAW_ACCESS_READ");
    CHECK(event.fields.at(field::kType) == "AUDIT_LOG");
    CHECK(event.fields.at(field::kSysmonEventId) == "9");
    CHECK(event.fields.at(field::kTimestampProvenance) == "sysmon_system_time");
    CHECK(event.processIdentity == "{12345678-1234-1234-1234-123456789abc}");
    CHECK(event.processStartTime100ns == 0);
    CHECK(!event.fields.count(field::kFilePath));
    CHECK(!event.fields.count(field::kCommandLine));
    return event;
}

static void TestMappingNegatives() {
    const std::vector<std::pair<std::wstring, std::wstring>> invalid = {
        {L"Microsoft-Windows-Sysmon'", L"Other-Provider'"},
        {L"Microsoft-Windows-Sysmon/Operational", L"Application"},
        {L"<Data Name='ProcessId'>4242</Data>", L""},
        {L"<Data Name='ProcessId'>", L"<Data FakeName='ProcessId'>"},
        {L">4242</Data>", L">0</Data>"},
        {L">4242</Data>", L">4294967296</Data>"},
        {L">4242</Data>", L">42x</Data>"},
        {L"C:\\Tools\\disk-reader.exe", L" \t"},
        {L"\\Device\\HarddiskVolume3", L" \t"},
        {L"<Data Name='Device'>", L"<Data Name='TargetFilename'>"},
        {L"{12345678-1234-1234-1234-123456789abc}", L"bad-guid"},
        {L"{12345678-1234-1234-1234-123456789abc}", L""},
        {L"</EventData>", L"<Data Name='ProcessId'>9001</Data></EventData>"},
        {L"</EventData>", L"<Data Name='Device'>C:\\fake-file</Data></EventData>"},
    };
    for (const auto& entry : invalid) {
        Event event;
        CHECK(!ParseSysmonXml(Replace(Xml(), entry.first, entry.second), event));
    }
    Event exact;
    CHECK(ParseSysmonXml(Replace(Xml(), L"</EventData>",
        L"<Data Name='ProcessId'>4242</Data></EventData>"), exact));
    Event optional;
    auto xml = Replace(Xml(), L"<Data Name='User'>EXAMPLE\\operator</Data>", L"");
    xml = Replace(xml, L"<Data Name='ProcessGuid'>{12345678-1234-1234-1234-123456789abc}</Data>", L"");
    CHECK(ParseSysmonXml(xml, optional));
    CHECK(optional.processIdentity.empty() && optional.pid == 4242);
}

static void TestAncestryAndRules(const char* rules) {
    auto event = Native();
    ProcessTreeBuilder tree;
    tree.AddParentChild(12, 4242, "C:\\known.exe");
    tree.Observe(event);
    CHECK(tree.GetAncestors(4242) == std::vector<uint32_t>{12});
    event.pid = 4243;
    tree.Observe(event);
    CHECK(!tree.HasProcess(4243));

    RuleEngine engine;
    engine.LoadFromFile(rules);
    unsigned hits = 0;
    engine.SetAlertCallback([&](const Alert& alert) {
        if (alert.ruleId != "EDR-544") return;
        CHECK(alert.action == "log" && alert.severity == "low");
        CHECK(alert.mitreAttack == std::vector<std::string>{"T1006"});
        ++hits;
    });
    event = Native();
    engine.OnEvent(event);
    CHECK(hits == 1);
    for (const char* key : {field::kSource, field::kType, field::kSysmonEventId,
                            field::kOperationType, field::kTargetPath}) {
        auto negative = event;
        negative.fields[key] = "other";
        if (std::string(key) == field::kTargetPath) negative.fields[key] = " \t";
        engine.OnEvent(negative);
        CHECK(hits == 1);
        negative = event;
        negative.fields.erase(key);
        engine.OnEvent(negative);
        CHECK(hits == 1);
    }
}

static void TestQueries() {
    for (unsigned mask = 0; mask < 16; ++mask) {
        const auto query = SysmonSubscriptionQuery(mask & 1, mask & 2, mask & 4, mask & 8);
        CHECK(query.find(L"EventID=9") != std::wstring::npos);
        EVT_HANDLE handle = EvtQuery(nullptr, L"Application", query.c_str(), EvtQueryChannelPath);
        if (!handle) std::fprintf(stderr, "EvtQuery mask=%u error=%lu\n", mask, GetLastError());
        CHECK(handle != nullptr);
        EvtClose(handle);
        HANDLE signal = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CHECK(signal != nullptr);
        handle = EvtSubscribe(nullptr, signal, L"Application", query.c_str(), nullptr,
                              nullptr, nullptr, EvtSubscribeToFutureEvents);
        const DWORD error = handle ? ERROR_SUCCESS : GetLastError();
        if (handle) EvtClose(handle);
        CloseHandle(signal);
        if (error) std::fprintf(stderr, "EvtSubscribe mask=%u error=%lu\n", mask, error);
        CHECK(handle != nullptr);
    }
}

static void TestDelivery(const char* rules) {
    const std::string path = "raw-access-" + std::to_string(GetCurrentProcessId()) + ".jsonl";
    struct Cleanup { std::string path; ~Cleanup() { RemoveAuditLedgerTestFiles(path); } } cleanup{path};
    Alerter alerts(path, false, false);
    CHECK(alerts.Open());
    RuleEngine engine;
    engine.LoadFromFile(rules);
    unsigned hits = 0;
    engine.SetAlertCallback([&](const Alert& alert) {
        if (alert.ruleId == "EDR-544") { alerts.OnAlert(alert); ++hits; }
    });
    EventBus bus(16);
    bus.Start(&engine);
    CHECK(bus.Push(Native()));
    bus.Stop(); // drains accepted events before returning
    const auto stats = bus.SnapshotStats();
    CHECK(stats.consumed == 1 && stats.dropped == 0 && stats.consumerFailed == 0);
    CHECK(hits == 1 && alerts.GetWriteStatus().chainSequence == 1);
    CHECK(alerts.GetWriteStatus().writable);
    alerts.Close();
    std::ifstream input(path);
    std::string line;
    CHECK(static_cast<bool>(std::getline(input, line)));
    auto value = jsonlite::Parser(line).parse();
    const auto* fields = value.find("fields");
    CHECK(fields && fields->find("target_path") && fields->find("pid"));
    CHECK(fields->find("target_path")->str == "\\Device\\HarddiskVolume3");
    CHECK(fields->find("pid")->str == "4242");
    CHECK(!fields->find("file_path"));
    CHECK(!std::getline(input, line));
}

int main(int argc, char** argv) {
    try {
        CHECK(argc == 2);
        TestMappingNegatives();
        TestAncestryAndRules(argv[1]);
        TestQueries();
        TestDelivery(argv[1]);
        std::puts("Sysmon raw device read: mapping, negatives, 16 WinEvt queries, ancestry, production rule and JSONL delivery passed");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "raw access: %s\n", error.what());
        return 1;
    }
}
