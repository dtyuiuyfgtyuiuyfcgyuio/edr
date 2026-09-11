/*
 * collector_firewall.cpp - Windows Firewall rule monitoring collector.
 *
 * Every pollMs the collector reads the Windows Firewall rule store
 * (HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\
 * FirewallPolicy\FirewallRules) and diffs the snapshot against the
 * previous one. Additions emit FIREWALL_RULE(added); removals emit
 * FIREWALL_RULE(removed); attribute changes emit FIREWALL_RULE(modified).
 *
 * Each rule value is a pipe-separated string such as
 *   v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=...
 * The collector parses the common fields; unknown keys are ignored.
 */
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_firewall.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

constexpr const wchar_t* kFirewallRulesKey =
    L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\"
    L"FirewallPolicy\\FirewallRules";

struct FirewallRule {
    std::string name;
    std::string dir;         /* in | out | (empty) */
    std::string action;      /* allow | block | (empty) */
    std::string protocol;    /* tcp | udp | any | (empty) */
    std::string localPort;   /* LPort */
    std::string remotePort;  /* RPort */
    std::string app;         /* App */
    std::string service;     /* svc */
    bool enabled = true;

    std::string Fingerprint() const {
        return dir + "|" + action + "|" + protocol + "|" +
               localPort + "|" + remotePort + "|" + app + "|" + service +
               "|" + (enabled ? "1" : "0");
    }
};

std::string Lower(std::string value) {
    for (char& ch : value) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return value;
}

/* Parse one pipe-separated rule value. Returns empty on malformed input. */
FirewallRule ParseRule(const std::string& name, const std::string& value) {
    FirewallRule rule;
    rule.name = name;
    if (value.empty()) return rule;
    size_t pos = 0;
    while (pos < value.size()) {
        size_t pipe = value.find('|', pos);
        std::string token = value.substr(
            pos, pipe == std::string::npos ? std::string::npos : pipe - pos);
        pos = pipe == std::string::npos ? value.size() : pipe + 1;
        size_t eq = token.find('=');
        if (eq == std::string::npos) continue;
        std::string key = token.substr(0, eq);
        std::string val = token.substr(eq + 1);
        if (key == "Dir") rule.dir = Lower(val);
        else if (key == "Action") rule.action = Lower(val);
        else if (key == "Protocol") {
            if (val == "6") rule.protocol = "tcp";
            else if (val == "17") rule.protocol = "udp";
            else if (val == "any") rule.protocol = "any";
            else rule.protocol = Lower(val);
        } else if (key == "LPort") rule.localPort = val;
        else if (key == "RPort") rule.remotePort = val;
        else if (key == "App") rule.app = val;
        else if (key == "svc") rule.service = val;
        else if (key == "Active") rule.enabled = Lower(val) == "true";
    }
    return rule;
}

} // namespace

class FirewallCollector : public ICollector {
public:
    explicit FirewallCollector(uint32_t pollMs) : m_pollMs(pollMs) {}
    ~FirewallCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&FirewallCollector::Run, this);
        } catch (...) {
            m_stop.store(true);
            m_bus = nullptr;
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        if (m_thread.joinable()) m_thread.join();
        if (m_emitCount.load() != 0 || m_errors.load() != 0) {
            std::fprintf(stderr,
                "[edr-firewall] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    std::map<std::string, FirewallRule> Snapshot() {
        std::map<std::string, FirewallRule> result;
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kFirewallRulesKey, 0, KEY_READ,
                          &key) != ERROR_SUCCESS) {
            m_errors.fetch_add(1);
            std::fprintf(stderr,
                "[edr-firewall] cannot open firewall rule key: %lu\n",
                GetLastError());
            return result;
        }
        for (DWORD i = 0;; ++i) {
            wchar_t name[256] = {};
            DWORD nameLen = (DWORD)std::size(name);
            BYTE value[8192] = {};
            DWORD valueLen = sizeof(value);
            DWORD type = 0;
            LONG rc = RegEnumValueW(key, i, name, &nameLen, nullptr, &type,
                                    value, &valueLen);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) continue;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
            if (valueLen < sizeof(wchar_t)) continue;
            std::string ruleName = WideToUtf8(name);
            std::wstring valueW(reinterpret_cast<wchar_t*>(value),
                                valueLen / sizeof(wchar_t));
            /* Trim trailing NULs. */
            while (!valueW.empty() && valueW.back() == L'\0') valueW.pop_back();
            std::string valueS = WideToUtf8(valueW.c_str());
            result[ruleName] = ParseRule(ruleName, valueS);
        }
        RegCloseKey(key);
        return result;
    }

    void Emit(const FirewallRule& rule, const char* action) {
        Event ev;
        ev.type = EDR_EVT_FIREWALL_RULE;
        ev.source = "firewall_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "FIREWALL_RULE";
        ev.fields[field::kFirewallAction] = action;
        ev.fields[field::kFirewallRuleName] = rule.name;
        if (!rule.dir.empty()) ev.fields[field::kFirewallDir] = rule.dir;
        if (!rule.action.empty())
            ev.fields[field::kFirewallRuleAction] = rule.action;
        if (!rule.protocol.empty())
            ev.fields[field::kFirewallProtocol] = rule.protocol;
        if (!rule.localPort.empty())
            ev.fields[field::kFirewallLocalPort] = rule.localPort;
        if (!rule.remotePort.empty())
            ev.fields[field::kFirewallRemotePort] = rule.remotePort;
        if (!rule.app.empty()) ev.fields[field::kFirewallApp] = rule.app;
        if (!rule.service.empty())
            ev.fields[field::kFirewallService] = rule.service;
        ev.fields[field::kFirewallEnabled] = rule.enabled ? "true" : "false";
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        std::map<std::string, FirewallRule> previous = Snapshot();
        if (previous.empty()) {
            std::fprintf(stderr,
                "[edr-firewall] no firewall rules enumerated; firewall "
                "monitor disabled\n");
            return;
        }
        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) break;
            std::map<std::string, FirewallRule> current = Snapshot();
            for (const auto& kv : current) {
                auto it = previous.find(kv.first);
                if (it == previous.end()) {
                    Emit(kv.second, "added");
                } else if (it->second.Fingerprint() != kv.second.Fingerprint()) {
                    Emit(kv.second, "modified");
                }
            }
            for (const auto& kv : previous) {
                if (current.count(kv.first) == 0) {
                    Emit(kv.second, "removed");
                }
            }
            previous = std::move(current);
        }
    }

    uint32_t m_pollMs;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
};

ICollector* CreateFirewallCollector(uint32_t pollMs) {
    return new FirewallCollector(pollMs);
}

} // namespace edr
