#ifndef EDR_SECURITY_BASELINE_INTERNAL_H
#define EDR_SECURITY_BASELINE_INTERNAL_H

#include <windows.h>

#include <cstdint>
#include <functional>
#include <string>

namespace edr::security_baseline_detail {

enum class Result {
    Pass,
    Fail,
    Skip,
};

struct Check {
    std::string name;
    Result result = Result::Skip;
    std::string detail;
};

enum class RegistryDwordStatus {
    Value,
    Missing,
    AccessDenied,
    InvalidType,
    ReadError,
};

struct RegistryDwordResult {
    RegistryDwordStatus status;
    std::uint32_t value;
};

using RegistryDwordReader = std::function<RegistryDwordResult(
    HKEY root, const wchar_t* subKey, const wchar_t* valueName)>;

Check MakeDefenderCheck(const RegistryDwordReader& readDword);
std::string FormatCheckLine(const Check& check);

} // namespace edr::security_baseline_detail

#endif /* EDR_SECURITY_BASELINE_INTERNAL_H */
