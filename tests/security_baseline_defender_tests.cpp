#include "security_baseline_internal.h"

#include <iostream>
#include <string>

namespace {

int failures = 0;

void Require(bool condition, const char* message) {
    if (condition) return;
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
}

void CheckReport(edr::security_baseline_detail::RegistryDwordResult input,
                 const std::string& expected, const char* description) {
    using namespace edr::security_baseline_detail;
    bool queriedExpectedPolicy = false;
    const Check check = MakeDefenderCheck(
        [&](HKEY root, const wchar_t* subKey, const wchar_t* value) {
            queriedExpectedPolicy = root == HKEY_LOCAL_MACHINE &&
                std::wstring(subKey) ==
                    L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection" &&
                std::wstring(value) == L"DisableRealtimeMonitoring";
            return input;
        });
    Require(queriedExpectedPolicy,
            "production Defender check reads the real policy location and value");
    Require(FormatCheckLine(check) == expected, description);
}

} // namespace

int main() {
    using edr::security_baseline_detail::RegistryDwordResult;
    using edr::security_baseline_detail::RegistryDwordStatus;

    CheckReport({RegistryDwordStatus::Missing, 0},
        "[SKIP] Windows Defender real-time protection - policy value absent; Defender status unknown",
        "an absent policy is SKIP in the production report");
    CheckReport({RegistryDwordStatus::AccessDenied, 0},
        "[SKIP] Windows Defender real-time protection - policy unreadable; Defender status unknown",
        "access denied is SKIP in the production report");
    CheckReport({RegistryDwordStatus::InvalidType, 0},
        "[SKIP] Windows Defender real-time protection - policy value invalid; Defender status unknown",
        "a registry value with the wrong type is SKIP in the production report");
    CheckReport({RegistryDwordStatus::Value, 0},
        "[SKIP] Windows Defender real-time protection - policy does not disable realtime protection; actual status unknown",
        "a zero policy does not claim realtime protection is active");
    CheckReport({RegistryDwordStatus::Value, 1},
        "[FAIL] Windows Defender real-time protection - realtime monitoring disabled by policy",
        "a nonzero disable policy is FAIL in the production report");

    if (failures != 0) return 1;
    std::cout << "security baseline Defender policy tests passed\n";
    return 0;
}
