/*
 * lolbin_chain_detector_tests.cpp - Unit tests for LolbinChainDetector and
 * the production rule it feeds.
 */
#include "lolbin_chain_detector_tests.h"

#include <windows.h>

#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"
#include "lolbin_chain_detector.h"
#include "rule_engine.h"

namespace {

#define LC_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition)
        throw std::runtime_error(
            "lolbin chain detector test failed at line " +
            std::to_string(line) + ": " + expression);
}

const char* ProductionRulesPath() {
    return GetFileAttributesA("..\\rules\\rules.json") !=
                   INVALID_FILE_ATTRIBUTES
        ? "..\\rules\\rules.json"
        : "rules\\rules.json";
}

bool Has(const std::vector<std::string>& hits, const char* id) {
    return std::find(hits.begin(), hits.end(), id) != hits.end();
}

edr::Event ProcessStart(uint32_t pid, uint32_t ppid,
                        const std::string& image,
                        const std::string& parent, uint64_t ts100ns) {
    edr::Event event;
    event.type = EDR_EVT_PROCESS_START;
    event.ts100ns = ts100ns;
    event.pid = pid;
    event.ppid = ppid;
    event.fields[edr::field::kType] = "PROCESS_START";
    event.fields[edr::field::kImage] = image;
    if (!parent.empty()) event.fields[edr::field::kParentImage] = parent;
    return event;
}

void TestConfigDefault() {
    edr::LolbinChainDetector detector(true, 600, 4096, 3);
    LC_CHECK(detector.StateCount() == 0);
}

void TestThresholdAndVerdict() {
    edr::LolbinChainDetector detector(true, 600, 4096, 3);
    const uint64_t base = 1000000000ULL;
    const std::string parent = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";

    edr::Event first = ProcessStart(1001, 500,
        "C:\\Windows\\System32\\powershell.exe", parent, base);
    detector.Enrich(first);
    LC_CHECK(first.fields.find(edr::field::kLolbinChainScore) == first.fields.end());

    edr::Event second = ProcessStart(1001, 500,
        "C:\\Windows\\System32\\mshta.exe", parent, base + 10000000ULL);
    detector.Enrich(second);
    LC_CHECK(second.fields.find(edr::field::kLolbinChainScore) == second.fields.end());

    edr::Event third = ProcessStart(1001, 500,
        "C:\\Windows\\System32\\rundll32.exe", parent, base + 20000000ULL);
    detector.Enrich(third);
    LC_CHECK(third.fields.at(edr::field::kLolbinChainCount) == "3");
    LC_CHECK(third.fields.at(edr::field::kLolbinChainWindowSeconds) == "600");
    LC_CHECK(third.fields.at(edr::field::kLolbinChainScore) == "75");
    LC_CHECK(third.fields.at(edr::field::kLolbinChainVerdict) == "MALICIOUS");
}

void TestWindowExpiryResets() {
    edr::LolbinChainDetector detector(true, 1, 4096, 2);
    const uint64_t base = 2000000000ULL;
    const std::string parent = "C:\\Users\\alice\\AppData\\Local\\Temp\\builder.exe";

    edr::Event first = ProcessStart(2001, 500,
        "C:\\Windows\\System32\\cmd.exe", parent, base);
    detector.Enrich(first);
    edr::Event second = ProcessStart(2001, 500,
        "C:\\Windows\\System32\\powershell.exe", parent, base + 1000000ULL);
    detector.Enrich(second);
    LC_CHECK(second.fields.at(edr::field::kLolbinChainCount) == "2");

    edr::Event later = ProcessStart(2001, 500,
        "C:\\Windows\\System32\\wscript.exe", parent, base + 11000000ULL);
    detector.Enrich(later);
    LC_CHECK(later.fields.find(edr::field::kLolbinChainScore) == later.fields.end());
}

void TestRulePipeline() {
    edr::RuleEngine engine;
    engine.LoadFromFile(ProductionRulesPath());
    std::vector<std::string> hits;
    engine.SetAlertCallback([&](const edr::Alert& alert) {
        hits.push_back(alert.ruleId);
    });

    edr::LolbinChainDetector detector(true, 600, 4096, 3);
    const uint64_t base = 3000000000ULL;
    const std::string parent = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE";

    edr::Event first = ProcessStart(3001, 100,
        "C:\\Windows\\System32\\powershell.exe", parent, base);
    detector.Enrich(first);
    engine.OnEvent(first);
    LC_CHECK(!Has(hits, "EDR-299"));

    edr::Event second = ProcessStart(3001, 100,
        "C:\\Windows\\System32\\mshta.exe", parent, base + 10000000ULL);
    detector.Enrich(second);
    engine.OnEvent(second);
    LC_CHECK(!Has(hits, "EDR-299"));

    edr::Event third = ProcessStart(3001, 100,
        "C:\\Windows\\System32\\rundll32.exe", parent, base + 20000000ULL);
    detector.Enrich(third);
    engine.OnEvent(third);
    LC_CHECK(Has(hits, "EDR-299"));
}

} // namespace

void RunLolbinChainDetectorTests() {
    TestConfigDefault();
    TestThresholdAndVerdict();
    TestWindowExpiryResets();
    TestRulePipeline();
}
