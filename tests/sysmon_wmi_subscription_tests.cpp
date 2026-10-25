#include <windows.h>
#include <winevt.h>

#include <cstdio>
#include <string>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"
#include "process_tree_builder.h"
#include "sysmon_parser.h"
#include "wmi_persistence_detector.h"

namespace {
int failures = 0;
#define CHECK(value) do { if (!(value)) { \
    std::fprintf(stderr, "line %d: %s\n", __LINE__, #value); ++failures; } } while (0)

std::wstring Xml(unsigned id, const std::wstring& data) {
    return L"<Event><System><Provider Name='Microsoft-Windows-Sysmon'/>"
        L"<EventID Version='4'>" + std::to_wstring(id) +
        L"</EventID><Execution ProcessID='777' ThreadID='16'/>"
        L"<TimeCreated SystemTime='2026-10-21T10:11:12.1234567Z'/>"
        L"<EventData>" + data + L"</EventData></Event>";
}

std::wstring Field(const wchar_t* name, const wchar_t* value) {
    return std::wstring(L"<Data Name='") + name + L"'>" + value + L"</Data>";
}

std::wstring NativeData(unsigned id) {
    std::wstring result = Field(L"RuleName", L"WmiEvent") +
        Field(L"EventType", id == 19 ? L"WmiFilterEvent" :
              (id == 20 ? L"WmiConsumerEvent" : L"WmiBindingEvent")) +
        Field(L"UtcTime", L"2026-10-21 10:11:12.1234567") +
        Field(L"Operation", L"Created") + Field(L"User", L"NT AUTHORITY\\SYSTEM");
    if (id == 19) {
        result += Field(L"EventNamespace", L"root\\subscription") +
            Field(L"Name", L"FilterA") +
            Field(L"Query", L"SELECT * FROM __InstanceCreationEvent WITHIN 60");
    } else if (id == 20) {
        result += Field(L"Name", L"ConsumerA") +
            Field(L"Type", L"CommandLine") +
            Field(L"Destination", L"cmd.exe /c whoami");
    } else {
        result += Field(L"Consumer", L"CommandLineEventConsumer.Name='ConsumerA'") +
            Field(L"Filter", L"__EventFilter.Name='FilterA'");
    }
    // These are deliberately tempting process-shaped decoys and must remain
    // metadata-free because WMI subscription records have no process owner.
    return result + Field(L"ProcessId", L"9876") +
        Field(L"ParentProcessId", L"1234") +
        Field(L"ProcessGuid", L"{11111111-2222-3333-4444-555555555555}") +
        Field(L"Image", L"C:\\Temp\\fake.exe");
}

std::string Value(const edr::Event& event, const char* key) {
    const auto found = event.fields.find(key);
    return found == event.fields.end() ? "" : found->second;
}

DWORD WINAPI SubscriptionCallback(EVT_SUBSCRIBE_NOTIFY_ACTION, PVOID,
                                 EVT_HANDLE) {
    return ERROR_SUCCESS;
}

void CheckNoProcessIdentity(const edr::Event& event) {
    CHECK(event.pid == 0);
    CHECK(event.ppid == 0);
    CHECK(event.processStartTime100ns == 0);
    CHECK(event.processIdentity.empty());
    CHECK(event.parentProcessIdentity.empty());
    CHECK(event.fields.count(edr::field::kPid) == 0);
    CHECK(event.fields.count(edr::field::kPpid) == 0);
    CHECK(event.fields.count("process_guid") == 0);
    CHECK(event.fields.count(edr::field::kImage) == 0);
}

void TestNativeEventMappingAndProcessTree() {
    edr::ProcessTreeBuilder tree;
    const char* operationTypes[] = {
        "SYSMON_WMI_FILTER", "SYSMON_WMI_CONSUMER", "SYSMON_WMI_BINDING"
    };
    for (unsigned id : {19u, 20u, 21u}) {
        edr::Event event;
        CHECK(edr::ParseSysmonXml(Xml(id, NativeData(id)), event));
        if (event.fields.empty()) continue;
        CHECK(event.type == EDR_EVT_WMI_EVENT);
        CHECK(event.source == "sysmon");
        CHECK(Value(event, edr::field::kSource) == "sysmon");
        CHECK(Value(event, edr::field::kSysmonEventId) == std::to_string(id));
        CHECK(Value(event, edr::field::kSysmonRuleName) == "WmiEvent");
        CHECK(Value(event, edr::field::kSysmonWmiEventType) ==
            (id == 19 ? "WmiFilterEvent" :
             (id == 20 ? "WmiConsumerEvent" : "WmiBindingEvent")));
        CHECK(Value(event, "user_id") == "NT AUTHORITY\\SYSTEM");
        CHECK(Value(event, edr::field::kSysmonUtcTime) == "2026-10-21 10:11:12.1234567");
        CHECK(Value(event, edr::field::kWmiSubscriptionOperation) == "Created");
        CHECK(Value(event, edr::field::kOperationType) == operationTypes[id - 19]);
        CheckNoProcessIdentity(event);
        tree.Observe(event);
        CHECK(!tree.HasProcess(9876));
        CHECK(tree.GetAncestors(9876).empty());

        if (id == 19) {
            CHECK(Value(event, edr::field::kWmiFilterName) == "FilterA");
            CHECK(Value(event, edr::field::kWmiNamespace) == "root\\subscription");
            CHECK(Value(event, edr::field::kWmiQuery).find("__InstanceCreationEvent") != std::string::npos);
        } else if (id == 20) {
            CHECK(Value(event, edr::field::kWmiConsumerName) == "ConsumerA");
            CHECK(Value(event, edr::field::kWmiConsumerType) == "CommandLine");
            CHECK(Value(event, edr::field::kWmiConsumerDestination) == "cmd.exe /c whoami");
        } else {
            CHECK(Value(event, edr::field::kWmiConsumerReference) == "CommandLineEventConsumer.Name='ConsumerA'");
            CHECK(Value(event, edr::field::kWmiFilterReference) == "__EventFilter.Name='FilterA'");
        }
    }
}

void TestRequiredFieldsAndEventTypePreservation() {
    for (unsigned id : {19u, 20u, 21u}) {
        const auto data = NativeData(id);
        edr::Event event;
        std::vector<std::pair<std::wstring, std::wstring>> required;
        if (id == 19) {
            required = {{L"Name", L"FilterA"}, {L"Query", L"SELECT * FROM __InstanceCreationEvent WITHIN 60"},
                {L"EventNamespace", L"root\\subscription"}};
        } else if (id == 20) {
            required = {{L"Name", L"ConsumerA"}, {L"Type", L"CommandLine"},
                {L"Destination", L"cmd.exe /c whoami"}};
        } else {
            required = {{L"Consumer", L"CommandLineEventConsumer.Name='ConsumerA'"},
                {L"Filter", L"__EventFilter.Name='FilterA'"}};
        }
        required.emplace_back(L"Operation", L"Created");
        for (const auto& item : required) {
            const std::wstring field = L"<Data Name='" + item.first + L"'>" +
                item.second + L"</Data>";
            const auto at = data.find(field);
            CHECK(at != std::wstring::npos);
            if (at != std::wstring::npos) {
                auto missing = data;
                missing.erase(at, field.size());
                CHECK(!edr::ParseSysmonXml(Xml(id, missing), event));
                auto empty = data;
                const auto valueAt = empty.find(item.second, at);
                empty.replace(valueAt, item.second.size(), L"");
                CHECK(!edr::ParseSysmonXml(Xml(id, empty), event));
            }
        }

        auto unknownType = data;
        const auto typeStart = unknownType.find(L"<Data Name='EventType'>") +
            std::wstring(L"<Data Name='EventType'>").size();
        const auto typeEnd = unknownType.find(L"</Data>", typeStart);
        unknownType.replace(typeStart, typeEnd - typeStart,
            L"ProviderVersionSpecificWmiType");
        CHECK(edr::ParseSysmonXml(Xml(id, unknownType), event));
        CHECK(event.type == EDR_EVT_WMI_EVENT);
        CHECK(Value(event, edr::field::kSysmonEventId) == std::to_string(id));
        CHECK(Value(event, edr::field::kSysmonWmiEventType) == "ProviderVersionSpecificWmiType");
        auto optionalType = data;
        const auto typeAt = optionalType.find(L"<Data Name='EventType'>");
        const auto optionalTypeEnd = optionalType.find(L"</Data>", typeAt) + 7;
        optionalType.erase(typeAt, optionalTypeEnd - typeAt);
        CHECK(edr::ParseSysmonXml(Xml(id, optionalType), event));
    }
}

void TestOperationsAndDuplicateContracts() {
    for (unsigned id : {19u, 20u, 21u}) {
        auto deleted = NativeData(id);
        const auto created = deleted.find(L"Created");
        deleted.replace(created, 7, L"Deleted");
        edr::Event event;
        CHECK(edr::ParseSysmonXml(Xml(id, deleted), event));
        CHECK(Value(event, edr::field::kWmiSubscriptionOperation) == "Deleted");

        auto unknown = NativeData(id);
        const auto unknownAt = unknown.find(L"Created");
        unknown.replace(unknownAt, 7, L"Modified");
        CHECK(edr::ParseSysmonXml(Xml(id, unknown), event));
        CHECK(Value(event, edr::field::kWmiSubscriptionOperation) == "Modified");

        auto exactDuplicate = NativeData(id) + Field(L"Operation", L"Created");
        CHECK(edr::ParseSysmonXml(Xml(id, exactDuplicate), event));
        auto conflict = NativeData(id) + Field(L"Operation", L"Deleted");
        CHECK(!edr::ParseSysmonXml(Xml(id, conflict), event));
        auto typeConflict = NativeData(id) + Field(L"EventType", L"OtherProviderType");
        CHECK(!edr::ParseSysmonXml(Xml(id, typeConflict), event));
    }
}

void TestExistingWmiPersistenceDetectorIgnoresSysmonLifecycleRecords() {
    edr::WmiPersistenceDetector detector(true, 600, 128, 1);
    for (unsigned id : {19u, 20u, 21u}) {
        for (const auto& operation : {L"Created", L"Deleted", L"ProviderUnknown"}) {
            auto data = NativeData(id);
            const auto operationAt = data.find(L"Created");
            data.replace(operationAt, 7, operation);

            edr::Event event;
            CHECK(edr::ParseSysmonXml(Xml(id, data), event));
            if (event.fields.empty()) continue;
            detector.Enrich(event);
            CHECK(detector.StateCount() == 0);
        }
    }

    edr::Event process;
    process.type = EDR_EVT_PROCESS_START;
    process.pid = 1234;
    process.fields[edr::field::kType] = "PROCESS_START";
    process.fields[edr::field::kImage] = "C:\\Windows\\System32\\cmd.exe";
    process.fields[edr::field::kCommandLine] = "cmd.exe /c whoami";
    detector.Enrich(process);
    CHECK(detector.StateCount() == 0);
    for (const char* key : {
             edr::field::kWmiPersistenceScore,
             edr::field::kWmiPersistenceMatches,
             edr::field::kWmiPersistenceMatchText,
             edr::field::kWmiPersistenceWindowSeconds,
             edr::field::kWmiPersistenceVerdict}) {
        CHECK(process.fields.count(key) == 0);
    }
}

void TestQueryIncludesWmiEventsForEveryOptionCombination() {
    for (unsigned mask = 0; mask < 16; ++mask) {
        const auto query = edr::SysmonSubscriptionQuery(
            (mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0, (mask & 8) != 0);
        CHECK(query.find(L"(EventID>=19 and EventID<=21)") != std::wstring::npos);
        CHECK(query.find(L"(EventID>=27 and EventID<=29)") != std::wstring::npos);
        CHECK(query.find(L"(EventID>=1 and EventID<=6)") != std::wstring::npos);
        for (const wchar_t* selector : {
                 L"EventID=9", L"EventID=11", L"EventID=12",
                 L"EventID=13", L"EventID=14", L"EventID=16", L"EventID=22",
                 L"EventID=23", L"EventID=25", L"EventID=26", L"EventID=255"}) {
            CHECK(query.find(selector) != std::wstring::npos);
        }
        CHECK((query.find(L"EventID=7") != std::wstring::npos) == ((mask & 1) != 0));
        CHECK((query.find(L"EventID=10") != std::wstring::npos) == ((mask & 2) != 0));
        CHECK((query.find(L"EventID=8") != std::wstring::npos) == ((mask & 4) != 0));
        CHECK((query.find(L"EventID=17") != std::wstring::npos) == ((mask & 8) != 0));
        CHECK((query.find(L"EventID=18") != std::wstring::npos) == ((mask & 8) != 0));
        EVT_HANDLE handle = EvtQuery(nullptr, L"Application", query.c_str(), EvtQueryChannelPath);
        CHECK(handle != nullptr);
        if (handle) EvtClose(handle);

        handle = EvtSubscribe(nullptr, nullptr, L"Application", query.c_str(),
            nullptr, nullptr, SubscriptionCallback, EvtSubscribeToFutureEvents);
        CHECK(handle != nullptr);
        if (handle) EvtClose(handle);
    }
}
} // namespace

int main() {
    TestNativeEventMappingAndProcessTree();
    TestRequiredFieldsAndEventTypePreservation();
    TestOperationsAndDuplicateContracts();
    TestExistingWmiPersistenceDetectorIgnoresSysmonLifecycleRecords();
    TestQueryIncludesWmiEventsForEveryOptionCombination();
    if (failures) std::fprintf(stderr, "%d Sysmon WMI subscription checks failed\n", failures);
    else std::puts("Sysmon WMI subscription contracts passed");
    return failures ? 1 : 0;
}
