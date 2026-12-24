#include <windows.h>
#include <winevt.h>

#include <cstdio>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"
#include "sysmon_parser.h"

namespace {
int failures = 0;
#define CHECK(condition) do { if (!(condition)) { \
    std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); ++failures; } \
} while (0)

std::wstring Field(const wchar_t* name, const wchar_t* value) {
    return std::wstring(L"<Data Name='") + name + L"'>" + value + L"</Data>";
}

std::wstring ReplaceFieldValue(std::wstring data, const wchar_t* name,
                               const wchar_t* replacement) {
    const std::wstring begin = std::wstring(L"<Data Name='") + name + L"'>";
    const auto start = data.find(begin);
    if (start == std::wstring::npos) return data;
    const auto valueStart = start + begin.size();
    const auto valueEnd = data.find(L"</Data>", valueStart);
    if (valueEnd == std::wstring::npos) return data;
    data.replace(valueStart, valueEnd - valueStart, replacement);
    return data;
}

std::wstring RemoveField(std::wstring data, const wchar_t* name,
                         const wchar_t* value) {
    const auto field = Field(name, value);
    const auto at = data.find(field);
    if (at != std::wstring::npos) data.erase(at, field.size());
    return data;
}

std::wstring Xml(unsigned id, const std::wstring& data) {
    return std::wstring(L"<Event><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>") +
        std::to_wstring(id) + L"</EventID>"
        + (id == 9 ? L"<Version>2</Version><Channel>Microsoft-Windows-Sysmon/Operational</Channel>" : L"") +
        L"<Execution ProcessID='777' ThreadID='16'/>"
        L"<TimeCreated SystemTime='2026-10-21T10:11:12.1234567Z'/></System>"
        L"<EventData>" + data + L"</EventData></Event>";
}

std::wstring ValidData(unsigned id) {
    switch (id) {
    case 1: return Field(L"ProcessId", L"42") + Field(L"Image", L"a.exe");
    case 2: return Field(L"ProcessId", L"42") + Field(L"TargetFilename", L"a.exe") +
        Field(L"CreationUtcTime", L"2026-10-21 10:11:12.1234567") + Field(L"PreviousCreationUtcTime", L"2026-10-20 10:11:12.1234567");
    case 3: return Field(L"ProcessId", L"42") + Field(L"SourcePort", L"1") + Field(L"DestinationPort", L"2");
    case 4: case 16: case 255: return {};
    case 5: return Field(L"ProcessId", L"42");
    case 6: return Field(L"ImageLoaded", L"a.dll");
    case 7: return Field(L"ProcessId", L"42") + Field(L"ImageLoaded", L"a.dll");
    case 8: return Field(L"SourceProcessId", L"42") + Field(L"TargetProcessId", L"43") + Field(L"NewThreadId", L"3") +
        Field(L"SourceProcessGUID", L"{11111111-1111-1111-1111-111111111111}") + Field(L"TargetProcessGUID", L"{22222222-2222-2222-2222-222222222222}");
    case 9: return Field(L"ProcessId", L"42") + Field(L"ProcessGuid", L"{11111111-1111-1111-1111-111111111111}") +
        Field(L"Image", L"a.exe") + Field(L"Device", L"\\Device\\HarddiskVolume2") + Field(L"User", L"user");
    case 10: return Field(L"SourceProcessId", L"42") + Field(L"TargetProcessId", L"43") + Field(L"GrantedAccess", L"0x1") +
        Field(L"SourceImage", L"a.exe") + Field(L"TargetImage", L"b.exe") + Field(L"SourceProcessGUID", L"{11111111-1111-1111-1111-111111111111}") + Field(L"TargetProcessGUID", L"{22222222-2222-2222-2222-222222222222}");
    case 11: return Field(L"ProcessId", L"42") + Field(L"TargetFilename", L"a.exe");
    case 12: case 13: return Field(L"ProcessId", L"42") + Field(L"EventType", L"SetValue") + Field(L"TargetObject", L"HKCU\\x");
    case 14: return Field(L"ProcessId", L"42") + Field(L"EventType", L"RenameKey") + Field(L"TargetObject", L"HKCU\\x") + Field(L"NewName", L"HKCU\\y");
    case 17: case 18: return Field(L"ProcessId", L"42") + Field(L"PipeName", L"\\\\.\\pipe\\sample");
    case 19: return Field(L"Operation", L"Created") + Field(L"Name", L"filter") + Field(L"Query", L"select") + Field(L"EventNamespace", L"root\\subscription");
    case 20: return Field(L"Operation", L"Created") + Field(L"Name", L"consumer") + Field(L"Type", L"CommandLine") + Field(L"Destination", L"cmd.exe");
    case 21: return Field(L"Operation", L"Created") + Field(L"Consumer", L"consumer") + Field(L"Filter", L"filter");
    case 22: return Field(L"ProcessId", L"42") + Field(L"QueryName", L"example.test");
    case 23: case 26: return Field(L"ProcessId", L"42") + Field(L"Image", L"a.exe") + Field(L"TargetFilename", L"a.tmp");
    case 25: return Field(L"ProcessId", L"42") + Field(L"Image", L"a.exe") + Field(L"Type", L"Image is replaced");
    case 27: case 28: case 29: return Field(L"ProcessId", L"42") + Field(L"Image", L"a.exe") + Field(L"TargetFilename", L"a.exe") +
        (id == 28 ? Field(L"IsExecutable", L"true") : L"");
    default: return {};
    }
}

void TestEverySupportedFamilyHasNativePositive() {
    const unsigned ids[] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,16,17,18,19,20,21,22,23,25,26,27,28,29,255};
    for (unsigned id : ids) {
        edr::Event event;
        CHECK(edr::ParseSysmonXml(Xml(id, ValidData(id)), event));
        if (!event.fields.empty()) {
            CHECK(event.source == "sysmon");
            CHECK(event.fields.at(edr::field::kSysmonEventId) == std::to_string(id));
            if (id == 9) {
                CHECK(event.type == EDR_EVT_AUDIT_LOG);
                CHECK(event.pid == 42);
                CHECK(event.fields.at(edr::field::kOperationType) == "SYSMON_RAW_ACCESS_READ");
                CHECK(event.fields.at(edr::field::kTargetPath) == "\\Device\\HarddiskVolume2");
                CHECK(event.fields.count(edr::field::kFilePath) == 0);
            }
        }
    }
}

void TestExactDuplicateAllowedAndConflictRejected() {
    edr::Event event;
    auto process = Field(L"ProcessId", L"42") + Field(L"Image", L"a.exe");
    CHECK(edr::ParseSysmonXml(Xml(1, process + Field(L"ProcessId", L"42")), event));
    CHECK(event.pid == 42);
    CHECK(!edr::ParseSysmonXml(Xml(1, process + Field(L"ProcessId", L"43")), event));

    auto deletion = ValidData(23);
    CHECK(edr::ParseSysmonXml(Xml(23, deletion + Field(L"TargetFilename", L"b.tmp")), event) == false);
    auto tamper = ValidData(25);
    CHECK(!edr::ParseSysmonXml(Xml(25, tamper + Field(L"Type", L"DifferentType")), event));
    auto access = ValidData(10);
    CHECK(!edr::ParseSysmonXml(Xml(10, access + Field(L"SourceProcessId", L"99")), event));
}

void TestRawAccessReadContract() {
    edr::Event event;
    auto xml = Xml(9, ValidData(9));
    CHECK(edr::ParseSysmonXml(xml, event));
    CHECK(event.pid == 42);
    CHECK(event.fields.count(edr::field::kFilePath) == 0);

    auto optionalIdentity = ValidData(9);
    const auto guid = Field(L"ProcessGuid", L"{11111111-1111-1111-1111-111111111111}");
    const auto guidAtOptional = optionalIdentity.find(guid);
    optionalIdentity.erase(guidAtOptional, guid.size());
    const auto user = Field(L"User", L"user");
    const auto userAt = optionalIdentity.find(user);
    optionalIdentity.erase(userAt, user.size());
    CHECK(edr::ParseSysmonXml(Xml(9, optionalIdentity), event));
    CHECK(event.processIdentity.empty());
    auto selfClosingOptional = RemoveField(ValidData(9), L"User", L"user");
    selfClosingOptional += L"<Data Name='User'/>";
    CHECK(edr::ParseSysmonXml(Xml(9, selfClosingOptional), event));

    for (const auto& invalid : {
             std::pair<const wchar_t*, const wchar_t*>{L"ProcessId", L"0"},
             {L"ProcessId", L"4294967296"}, {L"Image", L" "},
             {L"Device", L"\t"}})
        CHECK(!edr::ParseSysmonXml(Xml(9, ReplaceFieldValue(
            ValidData(9), invalid.first, invalid.second)), event));
    auto badGuid = ValidData(9);
    const auto guidAt = badGuid.find(L"{11111111-1111-1111-1111-111111111111}");
    badGuid.replace(guidAt, 38, L"{bad}");
    CHECK(!edr::ParseSysmonXml(Xml(9, badGuid), event));
    auto emptyGuid = ReplaceFieldValue(ValidData(9), L"ProcessGuid", L"");
    CHECK(!edr::ParseSysmonXml(Xml(9, emptyGuid), event));

    const std::wstring fakePid = L"<Data FakeName='ProcessId'>4242</Data>";
    CHECK(!edr::ParseSysmonXml(Xml(9, RemoveField(ValidData(9), L"ProcessId", L"42") +
        fakePid), event));
    for (const wchar_t* alias : {L"xName", L"NameSuffix"}) {
        const std::wstring fake = std::wstring(L"<Data ") + alias +
            L"='Ignored'>value</Data>";
        CHECK(!edr::ParseSysmonXml(Xml(9, ValidData(9) + fake), event));
    }
    const auto noImage = RemoveField(ValidData(9), L"Image", L"a.exe");
    CHECK(!edr::ParseSysmonXml(Xml(9, noImage +
        L"<Data FakeName='Image'>a.exe</Data>"), event));
    const auto noDevice = RemoveField(ValidData(9), L"Device", L"\\Device\\HarddiskVolume2");
    CHECK(!edr::ParseSysmonXml(Xml(9, noDevice +
        L"<Data FakeName='Device'>\\Device\\HarddiskVolume2</Data>"), event));
    auto outsideData = Xml(9, ValidData(9));
    const auto eventEnd = outsideData.find(L"</Event>");
    outsideData.insert(eventEnd, L"<Data Name='ProcessId'>42</Data>");
    CHECK(!edr::ParseSysmonXml(outsideData, event));

    auto noVersion = xml;
    const auto versionAt = noVersion.find(L"<Version>2</Version>");
    noVersion.erase(versionAt, std::wstring(L"<Version>2</Version>").size());
    CHECK(!edr::ParseSysmonXml(noVersion, event));
    auto wrongVersion = xml;
    const auto versionValue = wrongVersion.find(L"<Version>2</Version>");
    wrongVersion.replace(versionValue, std::wstring(L"<Version>2</Version>").size(), L"<Version>3</Version>");
    CHECK(!edr::ParseSysmonXml(wrongVersion, event));
    auto duplicateVersion = xml;
    const auto closeSystem = duplicateVersion.find(L"</System>");
    duplicateVersion.insert(closeSystem, L"<Version>2</Version>");
    CHECK(!edr::ParseSysmonXml(duplicateVersion, event));
    auto attributeVersion = xml;
    const auto eventIdOpen = attributeVersion.find(L"<EventID>");
    attributeVersion.replace(eventIdOpen, std::wstring(L"<EventID>").size(), L"<EventID Version='2'>");
    CHECK(!edr::ParseSysmonXml(attributeVersion, event));
    auto wrongProvider = xml;
    const auto provider = wrongProvider.find(L"Microsoft-Windows-Sysmon");
    wrongProvider.replace(provider, std::wstring(L"Microsoft-Windows-Sysmon").size(), L"Microsoft-Windows-FakeMon");
    CHECK(!edr::ParseSysmonXml(wrongProvider, event));
    auto wrongChannel = xml;
    const auto channel = wrongChannel.find(L"Microsoft-Windows-Sysmon/Operational");
    wrongChannel.replace(channel, std::wstring(L"Microsoft-Windows-Sysmon/Operational").size(), L"Microsoft-Windows-FakeMon/Operational");
    CHECK(!edr::ParseSysmonXml(wrongChannel, event));
    auto noChannel = xml;
    const auto channelOpen = noChannel.find(L"<Channel>");
    const auto channelClose = noChannel.find(L"</Channel>", channelOpen) + std::wstring(L"</Channel>").size();
    noChannel.erase(channelOpen, channelClose - channelOpen);
    CHECK(!edr::ParseSysmonXml(noChannel, event));
    auto duplicateProvider = xml;
    const auto providerEnd = duplicateProvider.find(L"</System>");
    duplicateProvider.insert(providerEnd, L"<Provider Name='Microsoft-Windows-Sysmon'/>");
    CHECK(!edr::ParseSysmonXml(duplicateProvider, event));
    auto duplicateChannel = xml;
    const auto channelEnd = duplicateChannel.find(L"</System>");
    duplicateChannel.insert(channelEnd, L"<Channel>Microsoft-Windows-Sysmon/Operational</Channel>");
    CHECK(!edr::ParseSysmonXml(duplicateChannel, event));
    auto providerFakeName = xml;
    const auto providerStart = providerFakeName.find(L"<Provider Name=");
    const auto providerTagEnd = providerFakeName.find(L"/>", providerStart) + 2;
    providerFakeName.replace(providerStart, providerTagEnd - providerStart,
        L"<Provider FakeName='Microsoft-Windows-Sysmon'/>");
    CHECK(!edr::ParseSysmonXml(providerFakeName, event));
    auto channelAlias = xml;
    const auto channelBegin = channelAlias.find(L"<Channel>");
    const auto channelTextStart = channelBegin + std::wstring(L"<Channel>").size();
    const auto channelTextEnd = channelAlias.find(L"</Channel>", channelTextStart);
    channelAlias.replace(channelBegin, channelTextEnd + std::wstring(L"</Channel>").size() - channelBegin,
        L"<ChannelAlias>Microsoft-Windows-Sysmon/Operational</ChannelAlias><Channel>Application</Channel>");
    CHECK(!edr::ParseSysmonXml(channelAlias, event));
    auto versionAlias = xml;
    const auto versionBegin = versionAlias.find(L"<Version>");
    const auto versionTextStart = versionBegin + std::wstring(L"<Version>").size();
    const auto versionTextEnd = versionAlias.find(L"</Version>", versionTextStart);
    versionAlias.replace(versionBegin, versionTextEnd + std::wstring(L"</Version>").size() - versionBegin,
        L"<VersionAlias>2</VersionAlias><Version>3</Version>");
    CHECK(!edr::ParseSysmonXml(versionAlias, event));
    auto spoofedSourceInEventData = xml;
    const auto realChannelAt = spoofedSourceInEventData.find(L"<Channel>");
    const auto realChannelEnd = spoofedSourceInEventData.find(L"</Channel>", realChannelAt) + std::wstring(L"</Channel>").size();
    spoofedSourceInEventData.erase(realChannelAt, realChannelEnd - realChannelAt);
    const auto eventDataEnd = spoofedSourceInEventData.find(L"</EventData>");
    spoofedSourceInEventData.insert(eventDataEnd, L"<Data Name='Provider'>Microsoft-Windows-Sysmon</Data><Data Name='Channel'>Microsoft-Windows-Sysmon/Operational</Data>");
    CHECK(!edr::ParseSysmonXml(spoofedSourceInEventData, event));
}

void TestSubscriptionIncludesRawAccessRead() {
    for (unsigned mask = 0; mask < 16; ++mask) {
        const auto query = edr::SysmonSubscriptionQuery(
            (mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0,
            (mask & 8) != 0);
        CHECK(query.find(L"EventID=9") != std::wstring::npos);
        EVT_HANDLE handle = EvtQuery(nullptr, L"Application", query.c_str(),
                                     EvtQueryChannelPath);
        if (!handle)
            std::fprintf(stderr, "EvtQuery mask=%u error=%lu query=%ls\n", mask,
                         GetLastError(), query.c_str());
        CHECK(handle != nullptr);
        if (handle) EvtClose(handle);

        HANDLE signal = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        CHECK(signal != nullptr);
        if (!signal) continue;
        handle = EvtSubscribe(nullptr, signal, L"Application", query.c_str(),
                              nullptr, nullptr, nullptr,
                              EvtSubscribeToFutureEvents);
        if (!handle)
            std::fprintf(stderr, "EvtSubscribe mask=%u error=%lu query=%ls\n", mask,
                         GetLastError(), query.c_str());
        CHECK(handle != nullptr);
        if (handle) EvtClose(handle);
        CloseHandle(signal);
    }
}

void TestFileRecordMetadata() {
    for (unsigned id : {11u, 23u, 26u}) {
        edr::Event event;
        auto xml = Xml(id, ValidData(id));
        CHECK(edr::ParseSysmonXml(xml, event));
        CHECK(!event.fields.count(edr::field::kSysmonRecordId));
        const auto end = xml.find(L"</System>");
        xml.insert(end, L"<EventRecordID>9007199254740993</EventRecordID>"
                        L"<Channel>Microsoft-Windows-Sysmon/Operational</Channel>");
        CHECK(edr::ParseSysmonXml(xml, event));
        CHECK(event.fields[edr::field::kSysmonRecordId] == "9007199254740993");
        CHECK(event.fields[edr::field::kSysmonChannel] == "Microsoft-Windows-Sysmon/Operational");
        xml.insert(end, L"<EventRecordID>42</EventRecordID>");
        CHECK(edr::ParseSysmonXml(xml, event));
        CHECK(!event.fields.count(edr::field::kSysmonRecordId));
    }
}

void TestProviderPidIsNotBehaviorIdentity() {
    edr::Event event;
    const auto process = Field(L"ProcessId", L"42") + Field(L"Image", L"a.exe");
    CHECK(edr::ParseSysmonXml(Xml(1, process), event));
    CHECK(event.pid == 42);
    CHECK(event.fields.at(edr::field::kPid) == "42");
    CHECK(event.fields.count("provider_pid") == 0);
    CHECK(event.fields.count("execution_pid") == 0);
}
} // namespace

int RunSysmonParserContractTests() {
    TestEverySupportedFamilyHasNativePositive();
    TestExactDuplicateAllowedAndConflictRejected();
    TestProviderPidIsNotBehaviorIdentity();
    TestFileRecordMetadata();
    TestRawAccessReadContract();
    TestSubscriptionIncludesRawAccessRead();
    if (failures) std::fprintf(stderr, "%d Sysmon parser contract checks failed\n", failures);
    else std::puts("Sysmon parser contracts passed");
    return failures ? 1 : 0;
}
