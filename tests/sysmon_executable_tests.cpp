#include <windows.h>
#include <winevt.h>

#include <cstdio>
#include <string>
#include <vector>

#include "edr_event.h"
#include "process_tree_builder.h"
#include "rule_engine.h"
#include "sysmon_parser.h"

namespace {

using namespace edr;

int failures = 0;

#define CHECK(expression) do { \
    if (!(expression)) { \
        std::fprintf(stderr, "check failed at line %d: %s\n", __LINE__, \
                     #expression); \
        ++failures; \
    } \
} while (0)

std::wstring Field(const wchar_t* name, const wchar_t* value) {
    return std::wstring(L"<Data Name='") + name + L"'>" + value +
        L"</Data>";
}

std::wstring Xml(unsigned id, const std::wstring& data) {
    return L"<Event><System><Provider Name='Microsoft-Windows-Sysmon'/>"
        L"<EventID>" + std::to_wstring(id) +
        L"</EventID><Version>5</Version>"
        L"<Execution ProcessID='4' ThreadID='16'/>"
        L"<TimeCreated SystemTime='2026-10-21T10:11:12.1234567Z'/>"
        L"<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        L"</System><EventData>" + data + L"</EventData></Event>";
}

std::wstring NativeFileData(unsigned id) {
    const wchar_t* ruleName = id == 27 ? L"FileBlockExecutable" :
        (id == 28 ? L"FileBlockShredding" : L"FileExecutableDetected");
    std::wstring data = Field(L"RuleName", ruleName) +
        Field(L"UtcTime", L"2026-10-21 10:11:12.123") +
        Field(L"ProcessGuid", L"{12345678-1234-1234-1234-123456789abc}") +
        Field(L"ProcessId", L"4242") +
        Field(L"User", L"CONTOSO\\alice") +
        Field(L"Image", L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe") +
        Field(L"TargetFilename", L"C:\\Users\\alice\\Downloads\\tool.exe") +
        Field(L"Hashes", L"SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    if (id == 28) data += Field(L"IsExecutable", L"false");
    return data;
}

std::string Value(const Event& event, const char* key) {
    const auto found = event.fields.find(key);
    return found == event.fields.end() ? std::string() : found->second;
}

bool RuleMatches(RuleEngine& engine, const Event& event, const char* ruleId,
                 const char* severity = nullptr,
                 const char* action = nullptr) {
    bool matched = false;
    engine.SetAlertCallback([&](const Alert& alert) {
        if (alert.ruleId != ruleId) return;
        matched = true;
        if (severity != nullptr) CHECK(alert.severity == severity);
        if (action != nullptr) CHECK(alert.action == action);
    });
    engine.OnEvent(event);
    engine.SetAlertCallback({});
    return matched;
}

void CheckNoParentTreeMutation(const Event& event) {
    ProcessTreeBuilder tree;
    tree.AddParentChild(10, 4242, "C:\\known\\parent.exe");
    const auto before = tree.GetProcessTreeJson(4242);
    tree.Observe(event);
    CHECK(tree.GetAncestors(4242) == std::vector<uint32_t>{10});
    CHECK(tree.GetProcessTreeJson(4242) == before);
    CHECK(!tree.HasProcess(0));
}

void TestBlockedEventsAreAuditEvidence(const char* rulesPath) {
    struct Expected {
        unsigned id;
        const char* operation;
        const char* ruleId;
    };
    const Expected cases[] = {
        {27, "SYSMON_FILE_BLOCK_EXECUTABLE", "EDR-534"},
        {28, "SYSMON_FILE_BLOCK_SHREDDING", "EDR-535"}
    };
    RuleEngine engine;
    engine.LoadFromFile(rulesPath);

    for (const auto& item : cases) {
        Event event;
        CHECK(ParseSysmonXml(Xml(item.id, NativeFileData(item.id)), event));
        if (Value(event, field::kSysmonEventId) != std::to_string(item.id))
            continue;
        CHECK(event.type == EDR_EVT_AUDIT_LOG);
        CHECK(Value(event, field::kType) == "AUDIT_LOG");
        CHECK(event.source == "sysmon");
        CHECK(Value(event, field::kOperationType) == item.operation);
        CHECK(Value(event, field::kSysmonRuleName) ==
              (item.id == 27 ? "FileBlockExecutable" : "FileBlockShredding"));
        if (item.id == 28) {
            CHECK(Value(event, "sysmon_file_is_executable") == "false");
        } else {
            CHECK(Value(event, "sysmon_file_is_executable").empty());
        }
        CHECK(Value(event, field::kFilePath) ==
              "C:\\Users\\alice\\Downloads\\tool.exe");
        CHECK(Value(event, field::kTargetPath) == Value(event, field::kFilePath));
        CHECK(Value(event, field::kHashes) ==
              "SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        CHECK(Value(event, field::kUserId) == "CONTOSO\\alice");
        CHECK(Value(event, field::kImage) ==
              "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        CHECK(event.pid == 4242);
        CHECK(event.processIdentity == "{12345678-1234-1234-1234-123456789abc}");
        CHECK(event.type != EDR_EVT_FILE_CREATE);
        CHECK(event.type != EDR_EVT_FILE_DELETE);
        CHECK(Value(event, field::kAuditLogEventId).empty());
        CheckNoParentTreeMutation(event);

        CHECK(RuleMatches(engine, event, item.ruleId, "medium", "alert"));
        Event wrongSource = event;
        wrongSource.source = "other";
        wrongSource.fields[field::kSource] = "other";
        CHECK(!RuleMatches(engine, wrongSource, item.ruleId));
        Event wrongType = event;
        wrongType.type = EDR_EVT_DNS_QUERY;
        wrongType.fields[field::kType] = EventTypeName(wrongType.type);
        CHECK(!RuleMatches(engine, wrongType, item.ruleId));
        Event wrongId = event;
        wrongId.fields[field::kSysmonEventId] = "999";
        CHECK(!RuleMatches(engine, wrongId, item.ruleId));
        Event wrongOperation = event;
        wrongOperation.fields[field::kOperationType] = "OTHER";
        CHECK(!RuleMatches(engine, wrongOperation, item.ruleId));
    }
}

void TestDetectedExecutableIsCreationFact(const char* rulesPath) {
    Event event;
    const bool parsed = ParseSysmonXml(Xml(29, NativeFileData(29)), event);
    CHECK(parsed);
    if (!parsed) return;

    CHECK(event.type == EDR_EVT_FILE_CREATE);
    CHECK(Value(event, field::kType) == "FILE_CREATE");
    CHECK(event.source == "sysmon");
    CHECK(Value(event, field::kSysmonEventId) == "29");
    CHECK(Value(event, field::kOperationType) ==
          "SYSMON_FILE_EXECUTABLE_DETECTED");
    CHECK(Value(event, field::kSysmonRuleName) == "FileExecutableDetected");
    CHECK(Value(event, "sysmon_file_is_executable").empty());
    CHECK(Value(event, field::kFilePath) ==
          "C:\\Users\\alice\\Downloads\\tool.exe");
    CHECK(Value(event, field::kTargetPath) == Value(event, field::kFilePath));
    CHECK(Value(event, field::kHashes) ==
          "SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    CHECK(Value(event, field::kUserId) == "CONTOSO\\alice");
    CHECK(Value(event, field::kImage) ==
          "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    CHECK(event.pid == 4242);
    CHECK(event.processIdentity == "{12345678-1234-1234-1234-123456789abc}");
    CheckNoParentTreeMutation(event);

    RuleEngine engine;
    engine.LoadFromFile(rulesPath);
    CHECK(!RuleMatches(engine, event, "EDR-534"));
    CHECK(!RuleMatches(engine, event, "EDR-535"));
}

void TestMissingMalformedAndConflictingFieldsAreRejected() {
    for (unsigned id : {27u, 28u, 29u}) {
        const auto complete = NativeFileData(id);
        for (const wchar_t* pid : {L"", L"0", L"-1", L"4294967296", L"42x"}) {
            auto data = complete;
            const auto begin = data.find(L"<Data Name='ProcessId'>");
            const auto end = data.find(L"</Data>", begin) + 7;
            data.replace(begin, end - begin, Field(L"ProcessId", pid));
            Event event;
            CHECK(!ParseSysmonXml(Xml(id, data), event));
        }

        for (const wchar_t* required : {L"TargetFilename", L"Image"}) {
            auto data = complete;
            const std::wstring start = std::wstring(L"<Data Name='") +
                required + L"'>";
            const auto begin = data.find(start);
            const auto end = data.find(L"</Data>", begin) + 7;
            data.erase(begin, end - begin);
            Event event;
            CHECK(!ParseSysmonXml(Xml(id, data), event));
        }

        Event missingPid;
        auto noPid = complete;
        const auto pidBegin = noPid.find(L"<Data Name='ProcessId'>");
        const auto pidEnd = noPid.find(L"</Data>", pidBegin) + 7;
        noPid.erase(pidBegin, pidEnd - pidBegin);
        CHECK(!ParseSysmonXml(Xml(id, noPid), missingPid));

        auto badGuid = complete;
        const auto guidBegin = badGuid.find(L"<Data Name='ProcessGuid'>");
        const auto guidEnd = badGuid.find(L"</Data>", guidBegin) + 7;
        badGuid.replace(guidBegin, guidEnd - guidBegin,
                        Field(L"ProcessGuid", L"{not-a-guid}"));
        Event malformedGuid;
        CHECK(!ParseSysmonXml(Xml(id, badGuid), malformedGuid));

        Event conflicting;
        CHECK(!ParseSysmonXml(Xml(id, complete +
            Field(L"TargetFilename", L"C:\\other\\conflict.exe")),
            conflicting));

        auto optionalMissing = complete;
        for (const wchar_t* optional : {L"User", L"Hashes", L"ProcessGuid"}) {
            const std::wstring start = std::wstring(L"<Data Name='") +
                optional + L"'>";
            const auto begin = optionalMissing.find(start);
            const auto end = optionalMissing.find(L"</Data>", begin) + 7;
            optionalMissing.erase(begin, end - begin);
        }
        Event optional;
        CHECK(ParseSysmonXml(Xml(id, optionalMissing), optional));
        if (Value(optional, field::kSysmonEventId) == std::to_string(id)) {
            CHECK(Value(optional, field::kUserId).empty());
            CHECK(Value(optional, field::kHashes).empty());
            CHECK(optional.processIdentity.empty());
        }

        if (id == 28) {
            auto missingExecutableFlag = complete;
            const auto flagBegin = missingExecutableFlag.find(
                L"<Data Name='IsExecutable'>");
            const auto flagEnd = missingExecutableFlag.find(L"</Data>",
                                                              flagBegin) + 7;
            missingExecutableFlag.erase(flagBegin, flagEnd - flagBegin);
            Event missingFlag;
            CHECK(!ParseSysmonXml(Xml(id, missingExecutableFlag), missingFlag));
        }
    }
}

bool ContainsEventId(const std::wstring& query, unsigned int id) {
    if (id >= 27 && id <= 29 &&
        query.find(L"(EventID>=27 and EventID<=29)") != std::wstring::npos)
        return true;
    const std::wstring token = L"EventID=" + std::to_wstring(id);
    size_t position = query.find(token);
    while (position != std::wstring::npos) {
        const size_t end = position + token.size();
        if (end == query.size() || query.compare(end, 4, L" or ") == 0 ||
            query[end] == L')') return true;
        position = query.find(token, end);
    }
    return false;
}

void TestSubscriptionIncludesExecutableEventsForAllOptions() {
    for (unsigned mask = 0; mask < 16; ++mask) {
        const auto query = SysmonSubscriptionQuery(
            (mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0,
            (mask & 8) != 0);
        for (const unsigned id : {27u, 28u, 29u})
            CHECK(ContainsEventId(query, id));

        EVT_HANDLE result = EvtQuery(nullptr, L"Application", query.c_str(),
                                     EvtQueryChannelPath);
        if (result == nullptr)
            std::fprintf(stderr, "EvtQuery mask=%u error=%lu\n", mask,
                         GetLastError());
        CHECK(result != nullptr);
        if (result != nullptr) EvtClose(result);

        HANDLE signal = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CHECK(signal != nullptr);
        if (signal != nullptr) {
            EVT_HANDLE subscription = EvtSubscribe(
                nullptr, signal, L"Application", query.c_str(), nullptr,
                nullptr, nullptr, EvtSubscribeToFutureEvents);
            if (subscription == nullptr)
                std::fprintf(stderr, "EvtSubscribe mask=%u error=%lu\n", mask,
                             GetLastError());
            CHECK(subscription != nullptr);
            if (subscription != nullptr) EvtClose(subscription);
            CloseHandle(signal);
        }
    }
}

void TestUnsupportedIdsRemainRejected() {
    Event event;
    CHECK(!ParseSysmonXml(Xml(30, NativeFileData(29)), event));
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr,
            "usage: edr_sysmon_executable_tests <production-rules.json>\n");
        return 2;
    }
    TestBlockedEventsAreAuditEvidence(argv[1]);
    TestDetectedExecutableIsCreationFact(argv[1]);
    TestMissingMalformedAndConflictingFieldsAreRejected();
    TestSubscriptionIncludesExecutableEventsForAllOptions();
    TestUnsupportedIdsRemainRejected();
    if (failures != 0) {
        std::fprintf(stderr, "%d Sysmon executable-event check(s) failed\n",
                     failures);
        return 1;
    }
    std::puts("Sysmon executable-event tests passed");
    return 0;
}
