/* rule_engine_reload_tests.cpp - content-aware rules hot-reload tests. */
#include <windows.h>

#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

#include "rule_engine.h"

namespace {

int g_failures = 0;

#define CHECK(expression) do { \
    if (!(expression)) { \
        std::cerr << "check failed at line " << __LINE__ << ": " \
                  << #expression << "\n"; \
        ++g_failures; \
    } \
} while (0)

const char* kRulesPath = "edr-rule-engine-reload-tests.json";

void WriteFile(const std::string& content) {
    std::ofstream out(kRulesPath, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot create test rules file");
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) throw std::runtime_error("cannot write test rules file");
}

FILETIME ReadWriteTime() {
    HANDLE handle = CreateFileA(kRulesPath, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error("cannot open test rules file for timestamp");
    FILETIME writeTime{};
    const BOOL ok = GetFileTime(handle, nullptr, nullptr, &writeTime);
    CloseHandle(handle);
    if (!ok) throw std::runtime_error("cannot read test rules timestamp");
    return writeTime;
}

void RestoreWriteTime(const FILETIME& writeTime) {
    HANDLE handle = CreateFileA(kRulesPath, FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE)
        throw std::runtime_error("cannot open test rules file for timestamp");
    const BOOL ok = SetFileTime(handle, nullptr, nullptr, &writeTime);
    CloseHandle(handle);
    if (!ok) throw std::runtime_error("cannot restore test rules timestamp");
}

void WriteWithTimestamp(const std::string& content, const FILETIME& writeTime) {
    WriteFile(content);
    RestoreWriteTime(writeTime);
}

void TestSameMetadataReloadsContent() {
    const std::string first =
        R"({"rules":[{"id":"A-001","severity":"low","action":"alert","match":{"type":{"eq":"A"}}}]})";
    const std::string second =
        R"({"rules":[{"id":"B-001","severity":"low","action":"alert","match":{"type":{"eq":"B"}}}]})";
    CHECK(first.size() == second.size());

    WriteFile(first);
    const FILETIME initialWriteTime = ReadWriteTime();
    edr::RuleEngine engine;
    engine.LoadFromFile(kRulesPath);
    CHECK(engine.RuleCount() == 1);
    CHECK(engine.ReloadCount() == 0);

    WriteWithTimestamp(second, initialWriteTime);
    CHECK(engine.MaybeReload());
    CHECK(engine.ReloadCount() == 1);

    bool sawSecond = false;
    engine.SetAlertCallback([&](const edr::Alert& alert) {
        sawSecond = alert.ruleId == "B-001";
    });
    edr::Event event;
    event.fields["type"] = "B";
    engine.OnEvent(event);
    CHECK(sawSecond);
}

void TestInvalidContentKeepsPreviousRulesAndRetriesAfterChange() {
    const std::string valid =
        R"({"rules":[{"id":"C-001","severity":"low","action":"alert","match":{"type":{"eq":"C"}}}]})";
    const std::string replacement =
        R"({"rules":[{"id":"D-001","severity":"low","action":"alert","match":{"type":{"eq":"D"}}}]})";
    CHECK(valid.size() == replacement.size());

    WriteFile(valid);
    const FILETIME initialWriteTime = ReadWriteTime();
    edr::RuleEngine engine;
    engine.LoadFromFile(kRulesPath);
    CHECK(engine.RuleCount() == 1);

    const std::string invalid(valid.size(), 'x');
    WriteWithTimestamp(invalid, initialWriteTime);
    CHECK(!engine.MaybeReload());
    CHECK(engine.RuleCount() == 1);
    CHECK(engine.ReloadCount() == 0);

    WriteWithTimestamp(replacement, initialWriteTime);
    CHECK(engine.MaybeReload());
    CHECK(engine.ReloadCount() == 1);
    bool sawReplacement = false;
    engine.SetAlertCallback([&](const edr::Alert& alert) {
        sawReplacement = alert.ruleId == "D-001";
    });
    edr::Event event;
    event.fields["type"] = "D";
    engine.OnEvent(event);
    CHECK(sawReplacement);
}

} // namespace

int main() {
    try {
        TestSameMetadataReloadsContent();
        TestInvalidContentKeepsPreviousRulesAndRetriesAfterChange();
        DeleteFileA(kRulesPath);
    } catch (const std::exception& error) {
        std::cerr << "rule engine reload tests failed: " << error.what() << "\n";
        DeleteFileA(kRulesPath);
        return 1;
    }
    if (g_failures != 0) return 1;
    std::cout << "rule engine reload tests passed\n";
    return 0;
}
