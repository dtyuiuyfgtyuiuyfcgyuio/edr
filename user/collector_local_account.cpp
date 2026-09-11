/*
 * collector_local_account.cpp - Local user account / group membership
 * monitor.
 *
 * Every pollMs the collector enumerates local users (NetUserEnum level 1)
 * and the members of each configured local group (NetLocalGroupGetMembers
 * level 1). Diffs against the previous snapshot emit LOCAL_ACCOUNT events:
 *   - user added / removed / modified (name, full name, enabled state)
 *   - group member added / removed (group name, member name + domain)
 *
 * Only membership of the configured groups is tracked, so noise stays low.
 * The first poll establishes the baseline and emits nothing.
 */
#include <windows.h>
#include <lmcons.h>
#include <lmerr.h>
#include <lmapibuf.h>
#include <lmaccess.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_local_account.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

struct LocalUser {
    std::string name;
    std::string fullName;
    bool enabled = false;
    bool known = false;

    std::string Fingerprint() const {
        return fullName + "|" + (enabled ? "1" : "0");
    }
};

struct GroupMember {
    std::string name;
    std::string domain;

    std::string Fingerprint() const { return domain + "\\" + name; }
};

} // namespace

class LocalAccountCollector : public ICollector {
public:
    LocalAccountCollector(uint32_t pollMs,
                          std::vector<std::string> watchGroups)
        : m_pollMs(pollMs), m_watchGroups(std::move(watchGroups)) {
        if (m_watchGroups.empty()) {
            /* Default: watch the built-in Administrators group plus common
             * privileged groups. */
            m_watchGroups = {"Administrators", "Remote Desktop Users",
                             "Backup Operators"};
        }
    }

    ~LocalAccountCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&LocalAccountCollector::Run, this);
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
                "[edr-local-account] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    std::map<std::string, LocalUser> EnumerateUsers() {
        std::map<std::string, LocalUser> result;
        DWORD entriesRead = 0;
        DWORD total = 0;
        DWORD resumeHandle = 0;
        LPBYTE buffer = nullptr;
        NET_API_STATUS status = NetUserEnum(nullptr, 2, FILTER_NORMAL_ACCOUNT,
            reinterpret_cast<LPBYTE*>(&buffer), MAX_PREFERRED_LENGTH,
            &entriesRead, &total, &resumeHandle);
        if (status != NERR_Success || buffer == nullptr) {
            if (status != NERR_Success) {
                m_errors.fetch_add(1);
                std::fprintf(stderr,
                    "[edr-local-account] NetUserEnum failed: %lu\n",
                    static_cast<unsigned long>(status));
            }
            return result;
        }
        auto* users = reinterpret_cast<USER_INFO_2*>(buffer);
        for (DWORD i = 0; i < entriesRead; ++i) {
            LocalUser user;
            user.name = users[i].usri2_name != nullptr
                ? WideToUtf8(users[i].usri2_name) : std::string();
            user.fullName = users[i].usri2_full_name != nullptr
                ? WideToUtf8(users[i].usri2_full_name) : std::string();
            user.enabled = (users[i].usri2_flags & UF_ACCOUNTDISABLE) == 0;
            user.known = true;
            result[user.name] = std::move(user);
        }
        NetApiBufferFree(buffer);
        return result;
    }

    std::vector<GroupMember> EnumerateGroupMembers(const std::wstring& group) {
        std::vector<GroupMember> result;
        DWORD entriesRead = 0;
        DWORD total = 0;
        DWORD_PTR resumeHandle = 0;
        LPBYTE buffer = nullptr;
        NET_API_STATUS status = NetLocalGroupGetMembers(nullptr, group.c_str(),
            2, reinterpret_cast<LPBYTE*>(&buffer), MAX_PREFERRED_LENGTH,
            &entriesRead, &total, &resumeHandle);
        if (status != NERR_Success || buffer == nullptr) {
            if (status == ERROR_MEMBER_NOT_IN_ALIAS ||
                status == ERROR_NO_SUCH_ALIAS) {
                return result; /* group absent -> empty membership */
            }
            if (status != NERR_Success) {
                m_errors.fetch_add(1);
                std::fprintf(stderr,
                    "[edr-local-account] NetLocalGroupGetMembers(%ls) failed: %lu\n",
                    group.c_str(), static_cast<unsigned long>(status));
            }
            return result;
        }
        auto* members = reinterpret_cast<LOCALGROUP_MEMBERS_INFO_2*>(buffer);
        for (DWORD i = 0; i < entriesRead; ++i) {
            if (members[i].lgrmi2_domainandname == nullptr) continue;
            std::wstring full = members[i].lgrmi2_domainandname;
            std::wstring domain;
            std::wstring name = full;
            size_t slash = full.find(L'\\');
            if (slash != std::wstring::npos) {
                domain = full.substr(0, slash);
                name = full.substr(slash + 1);
            }
            GroupMember member;
            member.name = WideToUtf8(name.c_str());
            member.domain = WideToUtf8(domain.c_str());
            result.push_back(std::move(member));
        }
        NetApiBufferFree(buffer);
        return result;
    }

    void EmitUser(const LocalUser& user, const char* action) {
        Event ev;
        ev.type = EDR_EVT_LOCAL_ACCOUNT;
        ev.source = "local_account_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "LOCAL_ACCOUNT";
        ev.fields[field::kAccountType] = "user";
        ev.fields[field::kAccountName] = user.name;
        ev.fields[field::kAccountAction] = action;
        if (!user.fullName.empty()) {
            ev.fields[field::kAccountFullName] = user.fullName;
        }
        ev.fields[field::kAccountEnabled] = user.enabled ? "true" : "false";
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void EmitGroupMember(const std::string& group, const GroupMember& member,
                         const char* action) {
        Event ev;
        ev.type = EDR_EVT_LOCAL_ACCOUNT;
        ev.source = "local_account_monitor";
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        ev.ts100ns = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                     ft.dwLowDateTime;
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "LOCAL_ACCOUNT";
        ev.fields[field::kAccountType] = "group";
        ev.fields[field::kGroupName] = group;
        ev.fields[field::kGroupAction] = action;
        ev.fields[field::kGroupMember] = member.name;
        if (!member.domain.empty()) {
            ev.fields[field::kGroupMemberDomain] = member.domain;
        }
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        /* Baseline. */
        std::map<std::string, LocalUser> prevUsers = EnumerateUsers();
        std::map<std::string, std::map<std::string, GroupMember>> prevMembers;
        for (const std::string& group : m_watchGroups) {
            std::map<std::string, GroupMember> members;
            for (const GroupMember& m : EnumerateGroupMembers(Utf8ToWide(group))) {
                members[m.Fingerprint()] = m;
            }
            prevMembers[group] = std::move(members);
        }

        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) break;

            std::map<std::string, LocalUser> curUsers = EnumerateUsers();
            /* Users: added / removed / modified. */
            for (const auto& kv : curUsers) {
                auto it = prevUsers.find(kv.first);
                if (it == prevUsers.end()) {
                    EmitUser(kv.second, "added");
                } else if (it->second.Fingerprint() != kv.second.Fingerprint()) {
                    EmitUser(kv.second, "modified");
                }
            }
            for (const auto& kv : prevUsers) {
                if (curUsers.count(kv.first) == 0) {
                    EmitUser(kv.second, "removed");
                }
            }
            prevUsers = std::move(curUsers);

            /* Group members. */
            for (const std::string& group : m_watchGroups) {
                std::map<std::string, GroupMember> curMembers;
                for (const GroupMember& m : EnumerateGroupMembers(Utf8ToWide(group))) {
                    curMembers[m.Fingerprint()] = m;
                }
                const auto& prev = prevMembers[group];
                for (const auto& kv : curMembers) {
                    if (prev.count(kv.first) == 0) {
                        EmitGroupMember(group, kv.second, "added");
                    }
                }
                for (const auto& kv : prev) {
                    if (curMembers.count(kv.first) == 0) {
                        EmitGroupMember(group, kv.second, "removed");
                    }
                }
                prevMembers[group] = std::move(curMembers);
            }
        }
    }

    uint32_t m_pollMs;
    std::vector<std::string> m_watchGroups;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
};

ICollector* CreateLocalAccountCollector(
    uint32_t pollMs, const std::vector<std::string>& watchGroups) {
    return new LocalAccountCollector(pollMs, watchGroups);
}

} // namespace edr
