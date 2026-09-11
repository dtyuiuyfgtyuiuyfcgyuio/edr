/*
 * collector_hook_scan.cpp - Periodic hook persistence surface scanner.
 */
#include "collector_hook_scan.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"

namespace edr {

namespace {

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return std::wstring();
    int needed = MultiByteToWideChar(CP_UTF8, 0, text.c_str(),
                                     static_cast<int>(text.size()),
                                     nullptr, 0);
    if (needed <= 0) return std::wstring();
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(),
                        static_cast<int>(text.size()), &wide[0], needed);
    return wide;
}

std::string WideToUtf8(const wchar_t* text, size_t chars) {
    if (text == nullptr || chars == 0) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, text,
                                     static_cast<int>(chars), nullptr, 0,
                                     nullptr, nullptr);
    if (needed <= 0) return std::string();
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(chars),
                        &out[0], needed, nullptr, nullptr);
    return out;
}

/* Reads a REG_SZ/REG_EXPAND_SZ default value; empty on failure. */
std::string ReadDefaultString(HKEY key) {
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(key, nullptr, nullptr, &type, nullptr,
                         &bytes) != ERROR_SUCCESS)
        return std::string();
    if (bytes == 0 || bytes > 32 * 1024) return std::string();
    if (type != REG_SZ && type != REG_EXPAND_SZ) return std::string();
    std::vector<BYTE> data(static_cast<size_t>(bytes) + sizeof(wchar_t), 0);
    DWORD queried = bytes;
    if (RegQueryValueExW(key, nullptr, nullptr, &type, data.data(),
                         &queried) != ERROR_SUCCESS)
        return std::string();
    size_t chars = queried / sizeof(wchar_t);
    const auto* wide = reinterpret_cast<const wchar_t*>(data.data());
    while (chars && wide[chars - 1] == L'\0') --chars;
    return WideToUtf8(wide, chars);
}

} // namespace

HookScanCollector::HookScanCollector(uint32_t pollSeconds,
                                     size_t maxEntries)
    : m_pollMs((pollSeconds ? pollSeconds : 600) * 1000u),
      m_maxEntries(maxEntries ? maxEntries : 1024) {}

HookScanCollector::~HookScanCollector() { Stop(); }

bool HookScanCollector::Start(EventBus* bus) {
    if (m_thread.joinable()) return true;
    if (bus == nullptr) return false;
    m_bus = bus;
    m_stop.store(false);
    try {
        /* First pass establishes the baseline without emitting. */
        m_thread = std::thread(&HookScanCollector::ScanAndDiff, this, true);
    } catch (...) {
        m_stop.store(true);
        m_bus = nullptr;
        return false;
    }
    return true;
}

void HookScanCollector::Stop() {
    m_stop.store(true);
    if (m_thread.joinable()) m_thread.join();
    m_bus = nullptr;
}

size_t HookScanCollector::ScanIfeo(
        std::map<std::string, std::string>* out) const {
    static const wchar_t* const kIfeoRoot =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
        L"\\Image File Execution Options";
    const std::string prefix =
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
        "\\Image File Execution Options";
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kIfeoRoot, 0, KEY_READ,
                      &root) != ERROR_SUCCESS)
        return 0;
    size_t count = 0;
    for (DWORD i = 0;; ++i) {
        std::vector<wchar_t> name(64);
        DWORD nameLen = static_cast<DWORD>(name.size());
        LONG rc = RegEnumKeyExW(root, i, name.data(), &nameLen, nullptr,
                                nullptr, nullptr, nullptr);
        if (rc == ERROR_MORE_DATA) {
            name.resize(static_cast<size_t>(nameLen) + 2);
            nameLen = static_cast<DWORD>(name.size());
            rc = RegEnumKeyExW(root, i, name.data(), &nameLen, nullptr,
                               nullptr, nullptr, nullptr);
        }
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        HKEY child = nullptr;
        if (RegOpenKeyExW(root, name.data(), 0, KEY_READ, &child) ==
                ERROR_SUCCESS) {
            std::string value = ReadDefaultString(child);
            RegCloseKey(child);
            if (!value.empty()) {
                (*out)[prefix + "\\" +
                       WideToUtf8(name.data(), nameLen) + "\\Debugger"] =
                    value;
                ++count;
                if (count >= m_maxEntries) break;
            }
        }
    }
    RegCloseKey(root);
    return count;
}

size_t HookScanCollector::ScanHkcuCom(
        std::map<std::string, std::string>* out) const {
    static const wchar_t* const kClsidRoot = L"SOFTWARE\\Classes\\CLSID";
    const std::string prefix = "HKCU\\SOFTWARE\\Classes\\CLSID";
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kClsidRoot, 0, KEY_READ,
                      &root) != ERROR_SUCCESS)
        return 0;
    size_t count = 0;
    bool truncated = false;
    for (DWORD i = 0;; ++i) {
        std::vector<wchar_t> name(64);
        DWORD nameLen = static_cast<DWORD>(name.size());
        LONG rc = RegEnumKeyExW(root, i, name.data(), &nameLen, nullptr,
                                nullptr, nullptr, nullptr);
        if (rc == ERROR_MORE_DATA) {
            name.resize(static_cast<size_t>(nameLen) + 2);
            nameLen = static_cast<DWORD>(name.size());
            rc = RegEnumKeyExW(root, i, name.data(), &nameLen, nullptr,
                               nullptr, nullptr, nullptr);
        }
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (count >= m_maxEntries) { truncated = true; break; }
        const std::string clsid = WideToUtf8(name.data(), nameLen);
        for (const wchar_t* const server : {L"InprocServer32",
                                            L"LocalServer32"}) {
            HKEY child = nullptr;
            if (RegOpenKeyExW(root, (std::wstring(name.data(), nameLen) +
                                     L"\\" + server).c_str(), 0, KEY_READ,
                              &child) == ERROR_SUCCESS) {
                std::string value = ReadDefaultString(child);
                RegCloseKey(child);
                if (!value.empty()) {
                    (*out)[prefix + "\\" + clsid + "\\" +
                           WideToUtf8(server, wcslen(server))] = value;
                    ++count;
                }
            }
        }
    }
    RegCloseKey(root);
    if (truncated)
        std::fprintf(stderr,
            "[edr-hookscan] HKCU CLSID enumeration capped at %zu entries\n",
            m_maxEntries);
    return count;
}

void HookScanCollector::ScanAndDiff(bool firstPass) {
    for (;;) {
        std::map<std::string, std::string> current;
        ScanIfeo(&current);
        ScanHkcuCom(&current);

        if (!firstPass && m_bus != nullptr) {
            for (const auto& kv : current) {
                auto it = m_baseline.find(kv.first);
                if (it != m_baseline.end() && it->second == kv.second)
                    continue;
                Event ev;
                ev.type = EDR_EVT_REG_WRITE;
                ev.source = "hook_scan";
                FILETIME ft = {};
                GetSystemTimePreciseAsFileTime(&ft);
                ev.ts100ns =
                    (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                    ft.dwLowDateTime;
                ev.fields[field::kSource] = ev.source;
                ev.fields[field::kType] = "REG_WRITE";
                ev.fields[field::kRegKey] = kv.first;
                ev.fields[field::kRegValue] = kv.second;
                m_bus->Push(ev);
            }
        }
        m_baseline = std::move(current);
        firstPass = false;

        for (uint32_t waited = 0;
             waited < m_pollMs && !m_stop.load(); waited += 100)
            Sleep(100);
        if (m_stop.load()) break;
    }
}

ICollector* CreateHookScanCollector(uint32_t pollSeconds,
                                    size_t maxEntries) {
    return new HookScanCollector(pollSeconds, maxEntries);
}

} // namespace edr
