#ifndef EDR_CREDENTIAL_IDENTITY_H
#define EDR_CREDENTIAL_IDENTITY_H
#include <windows.h>
#include <cwctype>
#include <string>

namespace edr::credential_detail {
// Shared with the production NTLM detector: strict UTF-8, bounded Windows
// identity text and invariant Unicode casing, independent of the CRT locale.
inline bool NormalizeIdentity(const std::string& value, std::string& normalized) {
    normalized.clear();
    if (value.empty() || value.size() > 4096) return false;
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (required <= 0 || required > 4096) return false;
    std::wstring wide(static_cast<size_t>(required), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
            static_cast<int>(value.size()), &wide[0], required) != required) return false;
    size_t first = 0, last = wide.size();
    while (first < last && std::iswspace(wide[first])) ++first;
    while (last > first && std::iswspace(wide[last - 1])) --last;
    if (first == last || last - first > 256) return false;
    wide = wide.substr(first, last - first);
    for (wchar_t ch : wide) if (std::iswcntrl(ch)) return false;
    const int lowerRequired = LCMapStringEx(LOCALE_NAME_INVARIANT,
        LCMAP_LOWERCASE, wide.data(), static_cast<int>(wide.size()), nullptr,
        0, nullptr, nullptr, 0);
    if (lowerRequired <= 0) return false;
    std::wstring lower(static_cast<size_t>(lowerRequired), L'\0');
    if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, wide.data(),
            static_cast<int>(wide.size()), &lower[0], lowerRequired, nullptr,
            nullptr, 0) != lowerRequired) return false;
    const int utf8Required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        lower.data(), static_cast<int>(lower.size()), nullptr, 0, nullptr, nullptr);
    if (utf8Required <= 0 || utf8Required > 4096) return false;
    normalized.resize(static_cast<size_t>(utf8Required));
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower.data(),
        static_cast<int>(lower.size()), &normalized[0], utf8Required, nullptr,
        nullptr) == utf8Required;
}
}
#endif
