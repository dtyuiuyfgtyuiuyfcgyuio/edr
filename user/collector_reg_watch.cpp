#include <windows.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>
#include "collector.h"
#include "collector_reg_watch.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {
constexpr DWORD kMaxRegistryTelemetryBytes = 32 * 1024;
/* ExtensionSettings is one JSON value covering every managed extension. Keep
 * the normal registry telemetry budget for all other values, but allow this
 * specific browser-policy value to remain parseable at a bounded size. */
constexpr DWORD kMaxBrowserExtensionSettingsBytes = 256 * 1024;

bool HasBrowserPolicyRoot(const std::string& prefix) {
    static const char* const kBrowserPolicyRoots[] = {
        "\\SOFTWARE\\Policies\\Google\\Chrome",
        "\\SOFTWARE\\Policies\\Microsoft\\Edge",
    };
    for (const char* root : kBrowserPolicyRoots) {
        const size_t rootLen = std::strlen(root);
        for (size_t offset = 0; offset + rootLen <= prefix.size(); ++offset) {
            if (_strnicmp(prefix.c_str() + offset, root, rootLen) != 0)
                continue;
            const size_t suffix = offset + rootLen;
            if (suffix == prefix.size() || prefix[suffix] == '\\') return true;
        }
    }
    return false;
}

DWORD RegistryTelemetryBudget(const std::string& prefix, const wchar_t* name) {
    if (_wcsicmp(name, L"ExtensionSettings") == 0 &&
        HasBrowserPolicyRoot(prefix)) {
        return kMaxBrowserExtensionSettingsBytes;
    }
    return kMaxRegistryTelemetryBytes;
}

bool ValueAccepted(const std::vector<std::wstring>& filter,
                   const wchar_t* name) {
    if (filter.empty()) return true;
    for (const auto& accepted : filter)
        if (_wcsicmp(name, accepted.c_str()) == 0) return true;
    return false;
}
} // namespace

void ReadRegistrySnapshotValues(HKEY key, const std::string& prefix,
        const std::vector<std::wstring>& valueFilter, RegistrySnapshot& out) {
    DWORD maxName = 0;
    if (RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &maxName, nullptr, nullptr, nullptr) !=
            ERROR_SUCCESS) return;
    std::vector<wchar_t> name(static_cast<size_t>(maxName) + 2);
    std::vector<BYTE> data(kMaxRegistryTelemetryBytes + sizeof(wchar_t), 0);
    for (DWORD i = 0;; ++i) {
        DWORD nameLen = static_cast<DWORD>(name.size());
        DWORD dataLen = 0;
        DWORD type = 0;
        LONG rc = RegEnumValueW(key, i, name.data(), &nameLen, nullptr, &type,
                                nullptr, &dataLen);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_MORE_DATA && nameLen >= name.size()) {
            name.resize(static_cast<size_t>(nameLen) + 2);
            --i;
            continue;
        }
        if (rc != ERROR_SUCCESS) continue;
        name[nameLen] = L'\0';
        if (!ValueAccepted(valueFilter, name.data())) continue;
        std::string id = prefix + "\\" + WideToUtf8(name.data(), nameLen);
        const DWORD budget = RegistryTelemetryBudget(prefix, name.data());
        if (dataLen > budget) {
            out[id] = "<truncated:" + std::to_string(type) + ":" +
                std::to_string(dataLen) + ">";
            continue;
        }
        if (data.size() < static_cast<size_t>(dataLen) + sizeof(wchar_t)) {
            data.resize(static_cast<size_t>(dataLen) + sizeof(wchar_t));
        }
        DWORD queried = dataLen;
        std::fill(data.begin(), data.end(), static_cast<BYTE>(0));
        rc = RegQueryValueExW(key, name.data(), nullptr, &type, data.data(),
                              &queried);
        if (rc == ERROR_MORE_DATA) {
            out[id] = "<truncated:" + std::to_string(type) + ":" +
                std::to_string(queried) + ">";
        } else if (rc != ERROR_SUCCESS) {
            continue;
        } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
            size_t chars = queried / sizeof(wchar_t);
            const auto* wide = reinterpret_cast<const wchar_t*>(data.data());
            while (chars && wide[chars - 1] == L'\0') --chars;
            out[id] = WideToUtf8(wide, chars);
        } else {
            out[id] = "<binary:" + std::to_string(type) + ":" +
                std::to_string(queried) + ">";
        }
    }
}

struct RegWatchTarget {
    HKEY root;
    const wchar_t* subKey;
    const char* prefix;
    const wchar_t* const* valueFilter;
    size_t valueFilterCount;
    bool watchSubtree;
};

static const wchar_t* const kWinlogonFilter[] = { L"Shell", L"Userinit" };
static const wchar_t* const kIfeoFilter[] = { L"Debugger" };
static const wchar_t* const kWdigestFilter[] = { L"UseLogonCredential" };
static const wchar_t* const kSilentExitFilter[] = { L"MonitorProcess" };
/* Windows stores fDenyTSConnections / fSingleSessionPerUser under the
 * Terminal Server root key. UserAuthentication lives under
 * WinStations\RDP-Tcp and DisableRestrictedAdmin under Control\Lsa, so
 * they are separate targets below. */
static const wchar_t* const kRdpFilter[] = {
    L"fDenyTSConnections", L"fSingleSessionPerUser"
};
static const wchar_t* const kRdpTcpFilter[] = { L"UserAuthentication" };
static const wchar_t* const kLsaFilter[] = { L"DisableRestrictedAdmin" };
static const wchar_t* const kAlwaysInstallFilter[] = {
    L"AlwaysInstallElevated"
};

static const RegWatchTarget kTargets[] = {
    { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      nullptr, 0, false },
    { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      nullptr, 0, false },
    { HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      nullptr, 0, false },
    { HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      nullptr, 0, false },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
      kWinlogonFilter, std::size(kWinlogonFilter), false },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
      kIfeoFilter, std::size(kIfeoFilter), true },
    { HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
      kWdigestFilter, std::size(kWdigestFilter), false },
    { HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Services\\PortProxy\\v4tov4\\tcp",
      "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PortProxy\\v4tov4\\tcp",
      nullptr, 0, false },
    { HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls",
      nullptr, 0, false },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit",
      kSilentExitFilter, std::size(kSilentExitFilter), true },
    { HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
      kRdpFilter, std::size(kRdpFilter), false },
    { HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
      kRdpTcpFilter, std::size(kRdpTcpFilter), false },
    { HKEY_LOCAL_MACHINE,
      L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
      kLsaFilter, std::size(kLsaFilter), false },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
      "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
      kAlwaysInstallFilter, std::size(kAlwaysInstallFilter), false },
    { HKEY_CURRENT_USER,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
      "HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",
      kAlwaysInstallFilter, std::size(kAlwaysInstallFilter), false },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Policies\\Google\\Chrome",
      "HKLM\\SOFTWARE\\Policies\\Google\\Chrome",
      nullptr, 0, true },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Policies\\Microsoft\\Edge",
      "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge",
      nullptr, 0, true },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Google\\Chrome\\Extensions",
      "HKLM\\SOFTWARE\\Google\\Chrome\\Extensions",
      nullptr, 0, true },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\Microsoft\\Edge\\Extensions",
      "HKLM\\SOFTWARE\\Microsoft\\Edge\\Extensions",
      nullptr, 0, true },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\WOW6432Node\\Google\\Chrome\\Extensions",
      "HKLM\\SOFTWARE\\WOW6432Node\\Google\\Chrome\\Extensions",
      nullptr, 0, true },
    { HKEY_LOCAL_MACHINE,
      L"SOFTWARE\\WOW6432Node\\Microsoft\\Edge\\Extensions",
      "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Edge\\Extensions",
      nullptr, 0, true },
};

/* The service runs as LocalSystem, so HKEY_CURRENT_USER does not represent
 * interactive users. Poll these shallow paths beneath every loaded HKU SID;
 * static notification targets still provide immediate wakeups where a root
 * already exists. */
static const wchar_t* const kUserBrowserRelativeKeys[] = {
    L"SOFTWARE\\Policies\\Google\\Chrome",
    L"SOFTWARE\\Policies\\Microsoft\\Edge",
    L"SOFTWARE\\Google\\Chrome\\Extensions",
    L"SOFTWARE\\Microsoft\\Edge\\Extensions",
};

constexpr size_t kMaxTargets = 32;
constexpr DWORD kTargetReopenIntervalMs = 2000;
static_assert(std::size(kTargets) <= kMaxTargets,
              "registry watcher target capacity is too small");

class RegWatchCollector : public ICollector {
public:
    RegWatchCollector() = default;
    ~RegWatchCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        m_bus = bus;
        m_stop.store(false);

        m_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!m_stopEvent) return false;

        m_keyCount = static_cast<int>(std::size(kTargets));
        for (int i = 0; i < m_keyCount; ++i) {
            m_handles[i] = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_handles[i]) {
                Stop();
                return false;
            }
            OpenTarget(i, true);
        }

        try { m_thread = std::thread(&RegWatchCollector::Run, this); }
        catch (...) {
            Stop();
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        if (m_stopEvent) SetEvent(m_stopEvent);
        if (m_thread.joinable()) m_thread.join();
        for (int i = 0; i < m_keyCount; i++) {
            CloseTarget(i);
            if (m_handles[i]) {
                CloseHandle(m_handles[i]);
                m_handles[i] = nullptr;
            }
        }
        m_keyCount = 0;
        if (m_stopEvent) { CloseHandle(m_stopEvent); m_stopEvent = nullptr; }
    }

private:
    using Snapshot = RegistrySnapshot;

    bool ArmKey(int i) {
        if (!m_opened[i] || !m_handles[i]) return false;
        ResetEvent(m_handles[i]);
        return RegNotifyChangeKeyValue(m_opened[i],
            kTargets[i].watchSubtree ? TRUE : FALSE,
            REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME,
            m_handles[i], TRUE) == ERROR_SUCCESS;
    }

    void CloseTarget(int i) {
        if (m_handles[i]) ResetEvent(m_handles[i]);
        if (m_opened[i]) {
            RegCloseKey(m_opened[i]);
            m_opened[i] = nullptr;
        }
    }

    bool OpenTarget(int i, bool reportFailure) {
        if (m_opened[i]) return false;
        HKEY key = nullptr;
        if (RegOpenKeyExW(kTargets[i].root, kTargets[i].subKey, 0,
                         KEY_READ | KEY_NOTIFY, &key) != ERROR_SUCCESS) {
            if (reportFailure) {
                std::fprintf(stderr,
                    "[edr-regwatch] cannot open %s (will retry)\n",
                    kTargets[i].prefix);
            }
            return false;
        }
        m_opened[i] = key;
        if (!ArmKey(i)) {
            CloseTarget(i);
            return false;
        }
        return true;
    }

    bool OpenMissingTargets() {
        bool opened = false;
        for (int i = 0; i < m_keyCount; ++i) {
            if (!m_opened[i] && OpenTarget(i, false)) opened = true;
        }
        return opened;
    }

    static void ReadValues(HKEY key, const std::string& prefix,
                           const RegWatchTarget& target, Snapshot& out) {
        std::vector<std::wstring> filter;
        for (size_t i = 0; i < target.valueFilterCount; ++i)
            filter.emplace_back(target.valueFilter[i]);
        ReadRegistrySnapshotValues(key, prefix, filter, out);
    }

    static void ReadKey(const RegWatchTarget& target, Snapshot& out) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(target.root, target.subKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return;
        ReadValues(key, target.prefix, target, out);
        if (target.watchSubtree) {
            /* One level of subkeys (e.g. IFEO\<image>) flattened into ids. */
            DWORD maxSubKey = 0;
            if (RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr,
                    &maxSubKey, nullptr, nullptr, nullptr, nullptr, nullptr,
                    nullptr) != ERROR_SUCCESS) {
                RegCloseKey(key);
                return;
            }
            std::vector<wchar_t> name(static_cast<size_t>(maxSubKey) + 2);
            for (DWORD i = 0;; i++) {
                DWORD nameLen = 0;
                LONG rc = ERROR_SUCCESS;
                do {
                    nameLen = static_cast<DWORD>(name.size());
                    rc = RegEnumKeyExW(key, i, name.data(), &nameLen,
                                       nullptr, nullptr, nullptr, nullptr);
                    if (rc == ERROR_MORE_DATA) {
                        size_t required = static_cast<size_t>(nameLen) + 2;
                        name.resize(std::max(required, name.size() * 2));
                    }
                } while (rc == ERROR_MORE_DATA);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS) continue;
                HKEY child = nullptr;
                if (RegOpenKeyExW(key, name.data(), 0, KEY_READ, &child) != ERROR_SUCCESS)
                    continue;
                std::string childPrefix =
                    std::string(target.prefix) + "\\" + WideToUtf8(name.data(), nameLen);
                ReadValues(child, childPrefix, target, out);
                RegCloseKey(child);
            }
        }
        RegCloseKey(key);
    }

    static void ReadLoadedUserBrowserKeys(Snapshot& out) {
        DWORD maxSubKey = 0;
        if (RegQueryInfoKeyW(HKEY_USERS, nullptr, nullptr, nullptr, nullptr,
                &maxSubKey, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr) != ERROR_SUCCESS) {
            return;
        }

        std::vector<wchar_t> name(static_cast<size_t>(maxSubKey) + 2);
        for (DWORD i = 0;; ++i) {
            DWORD nameLen = 0;
            LONG rc = ERROR_SUCCESS;
            do {
                nameLen = static_cast<DWORD>(name.size());
                rc = RegEnumKeyExW(HKEY_USERS, i, name.data(), &nameLen,
                                   nullptr, nullptr, nullptr, nullptr);
                if (rc == ERROR_MORE_DATA) {
                    const size_t required = static_cast<size_t>(nameLen) + 2;
                    name.resize(std::max(required, name.size() * 2));
                }
            } while (rc == ERROR_MORE_DATA);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) continue;

            const std::wstring sid(name.data(), nameLen);
            if (sid.rfind(L"S-", 0) != 0) continue;
            if (sid.size() >= 8 &&
                _wcsicmp(sid.c_str() + sid.size() - 8, L"_Classes") == 0) {
                continue;
            }

            for (const wchar_t* relative : kUserBrowserRelativeKeys) {
                const std::wstring subKey = sid + L"\\" + relative;
                const std::string prefix = "HKU\\" +
                    WideToUtf8(sid.c_str()) + "\\" + WideToUtf8(relative);
                const RegWatchTarget target = {
                    HKEY_USERS, subKey.c_str(), prefix.c_str(),
                    nullptr, 0, true
                };
                ReadKey(target, out);
            }
        }
    }

    Snapshot TakeSnapshot() {
        Snapshot s;
        for (size_t i = 0; i < std::size(kTargets); i++)
            ReadKey(kTargets[i], s);
        ReadLoadedUserBrowserKeys(s);
        return s;
    }

    void EmitChanges(const Snapshot& baseline, const Snapshot& current) {
        for (const auto& kv : current) {
            auto it = baseline.find(kv.first);
            if (it != baseline.end() && it->second == kv.second) continue;
            Event ev;
            ev.type = EDR_EVT_REG_WRITE;
            ev.source = "registry_watch";
            ev.fields[field::kSource] = ev.source;
            FILETIME ft;
            GetSystemTimePreciseAsFileTime(&ft);
            ev.ts100ns = ((uint64_t)ft.dwHighDateTime << 32) |
                         ft.dwLowDateTime;
            ev.fields[field::kType] = "REG_WRITE";
            ev.fields[field::kRegKey] = kv.first;
            ev.fields[field::kRegValue] = kv.second;
            ev.fields[field::kRegOperation] = "SnapshotChange";
            if (m_bus) m_bus->Push(ev);
        }
    }

    void Run() {
        Snapshot baseline = TakeSnapshot();

        HANDLE waitHandles[kMaxTargets + 1] = {};
        waitHandles[0] = m_stopEvent;
        for (int i = 0; i < m_keyCount; i++) waitHandles[i + 1] = m_handles[i];
        int totalHandles = 1 + m_keyCount;

        while (!m_stop.load()) {
            DWORD wait = WaitForMultipleObjects(
                totalHandles, waitHandles, FALSE, kTargetReopenIntervalMs);
            if (wait == WAIT_OBJECT_0) break;
            if (wait == WAIT_TIMEOUT) {
                OpenMissingTargets();
                Snapshot current = TakeSnapshot();
                EmitChanges(baseline, current);
                baseline = std::move(current);
                continue;
            }
            if (wait == WAIT_FAILED) { Sleep(1000); continue; }
            if (wait > WAIT_OBJECT_0 && wait < WAIT_OBJECT_0 + (DWORD)totalHandles) {
                int idx = (int)(wait - WAIT_OBJECT_0 - 1);
                if (!ArmKey(idx)) CloseTarget(idx);
                Snapshot current = TakeSnapshot();
                EmitChanges(baseline, current);
                baseline = std::move(current);
            }
        }
    }

    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    HANDLE m_stopEvent = nullptr;
    HANDLE m_handles[kMaxTargets] = {};
    HKEY m_opened[kMaxTargets] = {};
    int m_keyCount = 0;
};

ICollector* CreateRegWatchCollector() { return new RegWatchCollector(); }

const std::vector<RegWatchTargetSummary>& RegWatchTargetSummaries() {
    static const std::vector<RegWatchTargetSummary> summaries = [] {
        std::vector<RegWatchTargetSummary> out;
        out.reserve(std::size(kTargets));
        for (const RegWatchTarget& target : kTargets) {
            RegWatchTargetSummary summary;
            summary.prefix = target.prefix;
            summary.watchSubtree = target.watchSubtree;
            for (size_t i = 0; i < target.valueFilterCount; ++i)
                summary.valueNames.push_back(
                    WideToUtf8(target.valueFilter[i]));
            out.push_back(std::move(summary));
        }
        return out;
    }();
    return summaries;
}

} // namespace edr
