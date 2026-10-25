#include <windows.h>

#include <iostream>
#include <string>
#include <vector>

#include "defender_parser.h"
#include "edr_event.h"
#include "rule_engine.h"

using namespace edr;

namespace {

int g_failures = 0;

#define CHECK(expression) do { \
    if (!(expression)) { \
        std::cerr << "check failed at line " << __LINE__ << ": " \
                  << #expression << "\n"; \
        ++g_failures; \
    } \
} while (0)

const char* const kKind = field::kDefenderExclusionKind;
const char* const kEntry = field::kDefenderExclusionEntry;
const char* const kRegistryKey = field::kDefenderExclusionRegistryKey;

std::wstring Xml(unsigned int id, const std::wstring& oldValue,
                 const std::wstring& newValue,
                 const std::wstring& processId = L"4321") {
    return L"<Event><System><EventID>" + std::to_wstring(id) +
        L"</EventID><Execution ProcessID='" + processId +
        L"'/><TimeCreated SystemTime='2026-08-05T01:02:03.1234567Z'/>"
        L"</System><EventData>"
        L"<Data Name='Product Name'>Microsoft Defender Antivirus</Data>"
        L"<Data Name='Product Version'>4.18.0</Data>"
        L"<Data Name='Old Value'>" + oldValue + L"</Data>"
        L"<Data Name='New Value'>" + newValue +
        L"</Data></EventData></Event>";
}

bool Parse(const std::wstring& xml, Event& event) {
    return ParseDefenderXml(xml, event);
}

void CheckMatch(const std::wstring& newValue, const char* family,
                const char* entry, const char* registryKey) {
    Event event;
    CHECK(Parse(Xml(5007, L"Default\\Unrelated = 0x0", newValue), event));
    if (event.fields.find(kKind) == event.fields.end() ||
        event.fields.find(kEntry) == event.fields.end() ||
        event.fields.find(kRegistryKey) == event.fields.end()) {
        CHECK(false && "expected all exclusion fields");
        return;
    }
    CHECK(event.fields.at(kKind) == family);
    CHECK(event.fields.at(kEntry) == entry);
    CHECK(event.fields.at(kRegistryKey) == registryKey);
    CHECK(event.fields.at(field::kOperationType) == "CONFIG_CHANGED");
}

void CheckNoMatch(const std::wstring& newValue) {
    Event event;
    CHECK(Parse(Xml(5007, L"", newValue), event));
    CHECK(event.fields.find(kKind) == event.fields.end());
    CHECK(event.fields.find(kEntry) == event.fields.end());
    CHECK(event.fields.find(kRegistryKey) == event.fields.end());
}

void TestSupportedExclusionFamilies() {
    const std::wstring base =
        L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\";
    CheckMatch(base + L"Paths\\C:\\Temp\\sample = 0x0", "paths",
               "C:\\Temp\\sample",
               "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp\\sample");
    CheckMatch(base + L"Paths\\C:\\Tools\\A=B = 0x0", "paths",
               "C:\\Tools\\A=B",
               "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Tools\\A=B");
    CheckMatch(base + L"Extensions\\.scr = 0x0", "extensions", ".scr",
               "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions\\.scr");
    CheckMatch(base + L"Processes\\C:\\Tools\\agent.exe = 0x0", "processes",
               "C:\\Tools\\agent.exe",
               "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes\\C:\\Tools\\agent.exe");
}

void TestPoliciesScopeAndCaseFolding() {
    CheckMatch(
        L"hklm\\software\\policies\\microsoft\\windows defender\\exclusions\\paths\\C:\\Ops\\Build = 0x0",
        "paths", "C:\\Ops\\Build",
        "hklm\\software\\policies\\microsoft\\windows defender\\exclusions\\paths\\C:\\Ops\\Build");
}

void TestOnlyNewValueAnchoredKeyIsObserved() {
    Event event;
    CHECK(Parse(Xml(5007,
        L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Old = 0x0",
        L"Default\\SomeOtherSetting = 0x1"), event));
    CHECK(event.fields.find(kKind) == event.fields.end());
    CHECK(event.fields.at(field::kDefenderOldValue) ==
          "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Old = 0x0");
    CHECK(event.fields.at(field::kDefenderNewValue) ==
          "Default\\SomeOtherSetting = 0x1");

    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\ = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\   = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = ");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\PathsExtra\\C:\\Temp = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\IpAddresses\\10.0.0.1 = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\ASR\\C:\\Temp = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Microsoft Antimalware\\Exclusions\\Paths\\C:\\Temp = 0x0");
    CheckNoMatch(L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Setting = HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0");
}

void TestRegistryStyleOldNewDoesNotInventAddRemove() {
    const std::wstring path =
        L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp";
    Event update;
    CHECK(Parse(Xml(5007, path + L" = 0x0", path + L" = 0x1"), update));
    CHECK(update.fields.find(kKind) != update.fields.end());
    if (update.fields.find(kKind) != update.fields.end())
        CHECK(update.fields.at(kKind) == "paths");
    CHECK(update.fields.find(kEntry) != update.fields.end());
    if (update.fields.find(kEntry) != update.fields.end())
        CHECK(update.fields.at(kEntry) == "C:\\Temp");
    CHECK(update.fields.find("defender_exclusion_change") == update.fields.end());

    Event removalShape;
    CHECK(Parse(Xml(5007, path + L" = 0x0",
                    L"Default\\Exclusions\\Paths\\C:\\Temp = 0x0"),
                removalShape));
    CHECK(removalShape.fields.find(kKind) == removalShape.fields.end());
    CHECK(removalShape.fields.find("defender_exclusion_change") ==
          removalShape.fields.end());
}

void TestOnlyEvent5007AndProviderPidMetadata() {
    Event ordinary;
    CHECK(Parse(Xml(1116,
        L"", L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0"),
        ordinary));
    CHECK(ordinary.fields.find(kKind) == ordinary.fields.end());
    CHECK(ordinary.pid == 4321);
    CHECK(ordinary.fields.at(field::kPid) == "4321");

    Event changed;
    CHECK(Parse(Xml(5007, L"", L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0"),
                 changed));
    CHECK(changed.pid == 0);
    CHECK(changed.fields.find(field::kPid) == changed.fields.end());
    CHECK(changed.fields.find(field::kDefenderProviderPid) != changed.fields.end());
    if (changed.fields.find(field::kDefenderProviderPid) != changed.fields.end())
        CHECK(changed.fields.at(field::kDefenderProviderPid) == "4321");
}

void TestNative5007NamesAreExact() {
    const std::wstring xml =
        L"<Event><System><EventID>5007</EventID><Execution ProcessID='4321'/>"
        L"<TimeCreated SystemTime='2026-08-05T01:02:03.1234567Z'/></System>"
        L"<EventData><Data Name='NewValue'>"
        L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0"
        L"</Data></EventData></Event>";
    Event event;
    CHECK(Parse(xml, event));
    CHECK(event.fields.find(kKind) == event.fields.end());
    CHECK(event.fields.find(field::kDefenderNewValue) == event.fields.end());

    Event otherEvent;
    const std::wstring otherXml =
        L"<Event><System><EventID>1116</EventID><Execution ProcessID='4321'/>"
        L"<TimeCreated SystemTime='2026-08-05T01:02:03.1234567Z'/></System>"
        L"<EventData><Data Name='OldValue'>old</Data>"
        L"<Data Name='NewValue'>new</Data></EventData></Event>";
    CHECK(Parse(otherXml, otherEvent));
    CHECK(otherEvent.fields.at(field::kDefenderOldValue) == "old");
    CHECK(otherEvent.fields.at(field::kDefenderNewValue) == "new");
}

void TestProductionExclusionRule(const char* rulesPath) {
    RuleEngine engine;
    try {
        engine.LoadFromFile(rulesPath);
    } catch (const std::exception& error) {
        std::cerr << "production rule load failed: " << error.what() << "\n";
        ++g_failures;
        return;
    }

    struct Hit {
        std::string id;
        std::string severity;
        std::string action;
    };
    std::vector<Hit> hits;
    engine.SetAlertCallback([&](const Alert& alert) {
        hits.push_back({alert.ruleId, alert.severity, alert.action});
    });
    auto matched = [&](Event event) {
        hits.clear();
        engine.OnEvent(event);
        for (const auto& hit : hits) {
            if (hit.id == "EDR-536") {
                CHECK(hit.severity == "medium");
                CHECK(hit.action == "alert");
                return true;
            }
        }
        return false;
    };

    const std::wstring defender =
        L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\";
    const std::wstring policies =
        L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\";
    const struct PositiveCase {
        std::wstring newValue;
        const char* family;
    } positives[] = {
        {defender + L"Paths\\C:\\Temp = 0x0", "paths"},
        {defender + L"Extensions\\.scr = 0x0", "extensions"},
        {defender + L"Processes\\C:\\Tools\\agent.exe = 0x0", "processes"},
        {policies + L"Paths\\C:\\Ops\\Build = 0x0", "paths"},
    };
    auto checkField = [&](const Event& event, const char* key,
                          const char* expected) {
        const auto it = event.fields.find(key);
        CHECK(it != event.fields.end());
        if (it != event.fields.end()) CHECK(it->second == expected);
    };
    for (const auto& test : positives) {
        Event event;
        CHECK(Parse(Xml(5007, L"Default\\Unrelated = 0x0",
                        test.newValue), event));
        CHECK(event.type == EDR_EVT_DEFENDER);
        CHECK(event.source == "defender_log");
        checkField(event, field::kSource, "defender_log");
        checkField(event, field::kType, "DEFENDER");
        checkField(event, field::kDefenderEventId, "5007");
        checkField(event, field::kOperationType, "CONFIG_CHANGED");
        checkField(event, kKind, test.family);
        const auto entry = event.fields.find(kEntry);
        CHECK(entry != event.fields.end());
        if (entry != event.fields.end()) CHECK(!entry->second.empty());
        CHECK(matched(event));
    }

    Event base;
    CHECK(Parse(Xml(5007,
        L"Default\\Unrelated = 0x0",
        defender + L"Paths\\C:\\Temp = 0x0"), base));
    Event wrongSource = base;
    wrongSource.fields[field::kSource] = "other_log";
    CHECK(!matched(wrongSource));
    Event wrongType = base;
    wrongType.fields[field::kType] = "OTHER";
    CHECK(!matched(wrongType));
    Event wrongEventId = base;
    wrongEventId.fields[field::kDefenderEventId] = "5001";
    CHECK(!matched(wrongEventId));
    Event wrongOperation = base;
    wrongOperation.fields[field::kOperationType] = "REALTIME_PROTECTION_DISABLED";
    CHECK(!matched(wrongOperation));
    Event missingKind = base;
    missingKind.fields.erase(kKind);
    CHECK(!matched(missingKind));
    Event missingEntry = base;
    missingEntry.fields.erase(kEntry);
    CHECK(!matched(missingEntry));
}

void TestConflictingNativeValuesAreRejected() {
    const std::wstring ordinary = L"Default\\Unrelated = 0x0";
    const std::wstring exclusion =
        L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0";
    for (const bool exclusionFirst : {false, true}) {
        for (const auto* name : {L"Old Value", L"New Value"}) {
            auto xml = Xml(5007, exclusionFirst ? exclusion : ordinary,
                            exclusionFirst ? exclusion : ordinary);
            const std::wstring duplicate = std::wstring(L"<Data Name='") +
                name + L"'>" + (exclusionFirst ? ordinary : exclusion) + L"</Data>";
            xml.insert(xml.find(L"</EventData>"), duplicate);
            Event event;
            CHECK(!Parse(xml, event));
        }
    }
    // An exact repeat is unambiguous and preserves the single observation.
    auto xml = Xml(5007, ordinary, exclusion);
    xml.insert(xml.find(L"</EventData>"),
        L"<Data Name='New Value'>" + exclusion + L"</Data>");
    Event event;
    CHECK(Parse(xml, event));
    CHECK(event.fields.find(kKind) != event.fields.end());
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: defender_exclusion_tests <rules.json>\n";
        return 2;
    }
    TestSupportedExclusionFamilies();
    TestPoliciesScopeAndCaseFolding();
    TestOnlyNewValueAnchoredKeyIsObserved();
    TestRegistryStyleOldNewDoesNotInventAddRemove();
    TestOnlyEvent5007AndProviderPidMetadata();
    TestNative5007NamesAreExact();
    TestConflictingNativeValuesAreRejected();
    TestProductionExclusionRule(argv[1]);
    if (g_failures != 0) {
        std::cerr << g_failures << " Defender exclusion checks failed\n";
        return 1;
    }
    std::cout << "Defender exclusion parser checks passed\n";
    return 0;
}
