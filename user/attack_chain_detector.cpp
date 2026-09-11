/*
 * attack_chain_detector.cpp - See attack_chain_detector.h.
 *
 * Tactic mapping (self-derived from event fields):
 *   EXECUTION: PROCESS_START whose image is under a user-writable directory,
 *     or a script-host child (powershell/pwsh/rundll32/cmd spawned by
 *     powershell/pwsh/wscript/mshta/cscript)
 *   PERSISTENCE: REG_WRITE under \Run/RunOnce/IFEO/Services, TASK_SCHEDULER,
 *                 service install/start events, or FILE_CREATE under a
 *                 Startup directory
 *   DEFENSE_EVASION: Defender realtime-protection-disabled (5001) or a
 *                    PRIVILEGE TOKEN_ADJUSTED (4703) event
 *   PRIVILEGE_ESCALATION: PRIVILEGE SENSITIVE_USED/SENSITIVE_OBJECT, or a
 *                 service install hook starting at SYSTEM boot
 *   CREDENTIAL_ACCESS: PROCESS_READ of lsass/winlogon/csrss, PROCESS_ACCESS
 *                 of them with vm_read, or FILE_READ of the SAM/SECURITY/
 *                 SYSTEM hive files
 *   NETWORK: NET_CONNECT to an external (non-private) destination
 *
 * Score: 15 per distinct tactic plus +10 when EXECUTION and PERSISTENCE are
 * both present without DEFENSE_EVASION, capped at 100. DNS queries are not
 * counted as NETWORK to avoid a near-universal false positive.
 */
#include "attack_chain_detector.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <string>

namespace edr {
namespace {

constexpr uint64_t kFiletimeTicksPerSecond = 10000000ULL;

const char* const kStageNames[] = {
    "EXECUTION", "PERSISTENCE", "DEFENSE_EVASION",
    "PRIVILEGE_ESCALATION", "CREDENTIAL_ACCESS", "NETWORK"};
const char* const kTacticNames[] = {
    "Execution", "Persistence", "Defense Evasion",
    "Privilege Escalation", "Credential Access", "Command and Control"};
constexpr size_t kTacticCount = sizeof(kStageNames) / sizeof(kStageNames[0]);

std::string FieldValue(const Event& event, const char* name) {
    auto found = event.fields.find(name);
    return found == event.fields.end() ? std::string() : found->second;
}

std::string LowerAscii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

std::string BaseName(const std::string& value) {
    size_t slash = value.find_last_of("\\/");
    return LowerAscii(slash == std::string::npos ? value
                                                 : value.substr(slash + 1));
}

uint64_t EventTime(const Event& event) {
    if (event.ts100ns != 0) return event.ts100ns;
    FILETIME now = {};
    GetSystemTimePreciseAsFileTime(&now);
    return (static_cast<uint64_t>(now.dwHighDateTime) << 32) |
           now.dwLowDateTime;
}

/* User-writable launch locations (same list as BehaviorEnricher): Temp,
 * AppData, ProgramData, Downloads, Public; system paths never qualify. */
bool IsUserWritablePath(const std::string& image) {
    const std::string lower = LowerAscii(image);
    if (lower.find("\\windows\\") != std::string::npos) return false;
    return lower.find("\\temp\\") != std::string::npos ||
           lower.find("\\appdata\\") != std::string::npos ||
           lower.find("\\programdata\\") != std::string::npos ||
           lower.find("\\downloads\\") != std::string::npos ||
           lower.find("\\public\\") != std::string::npos;
}

bool IsPrivateIp(const std::string& ip) {
    if (ip.empty()) return true;
    if (ip.find(':') != std::string::npos) {
        return ip == "::" || ip == "::1" ||
               ip.compare(0, 4, "fe80") == 0 ||
               ip.compare(0, 4, "fc00") == 0 ||
               ip.compare(0, 2, "fd") == 0 ||
               ip.compare(0, 4, "ff0") == 0;
    }
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
        return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return true;
    if (a == 0 || a == 10 || a == 127) return true;
    if (a == 169 && b == 254) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a >= 224 && a <= 255) return true;
    return false;
}

bool IsCredentialTarget(const std::string& image) {
    const std::string base = BaseName(image);
    return base == "lsass.exe" || base == "winlogon.exe" ||
           base == "csrss.exe";
}

template <typename Map>
void EvictOldest(Map& map, size_t capacity) {
    if (map.size() <= capacity) return;
    auto oldest = std::min_element(map.begin(), map.end(),
        [](const auto& left, const auto& right) {
            return left.second.lastSeen100ns < right.second.lastSeen100ns;
        });
    if (oldest != map.end()) map.erase(oldest);
}

} // namespace

AttackChainDetector::AttackChainDetector(size_t stateCapacity,
                                         uint32_t windowSeconds)
    : m_stateCapacity(std::max<size_t>(1, stateCapacity)),
      m_window100ns(static_cast<uint64_t>(windowSeconds) *
                    kFiletimeTicksPerSecond) {}

bool AttackChainDetector::Inspects(uint16_t type) {
    switch (type) {
    case EDR_EVT_PROCESS_START:
    case EDR_EVT_REG_WRITE:
    case EDR_EVT_FILE_CREATE:
    case EDR_EVT_NET_CONNECT:
    case EDR_EVT_TASK_SCHEDULER:
    case EDR_EVT_PRIVILEGE:
    case EDR_EVT_PROCESS_ACCESS:
    case EDR_EVT_MEMORY_WRITE:
    case EDR_EVT_SECTION_MAP:
    case EDR_EVT_THREAD_CREATE:
    case EDR_EVT_APC_INJECT:
    case EDR_EVT_CONTEXT_CHANGE:
    case EDR_EVT_HANDLE_DUPLICATE:
    case EDR_EVT_PROCESS_READ:
    case EDR_EVT_FILE_READ:
    case EDR_EVT_SERVICE_INSTALL:
    case EDR_EVT_SERVICE_INSTALL_HOOK:
    case EDR_EVT_SERVICE_START_HOOK:
    case EDR_EVT_DEFENDER:
        return true;
    default:
        return false;
    }
}

uint8_t AttackChainDetector::TacticFor(const Event& event) {
    switch (event.type) {
    case EDR_EVT_PROCESS_START: {
        const std::string image =
            LowerAscii(FieldValue(event, field::kImage));
        if (image.empty()) return 0;
        if (IsUserWritablePath(image)) return TacticExecution;
        const std::string parentImage =
            LowerAscii(FieldValue(event, field::kParentImage));
        const std::string childBase = BaseName(image);
        const std::string parentBase = BaseName(parentImage);
        if (parentBase == "powershell.exe" || parentBase == "pwsh.exe" ||
            parentBase == "mshta.exe" || parentBase == "wscript.exe" ||
            parentBase == "cscript.exe") {
            if (childBase == "powershell.exe" || childBase == "pwsh.exe" ||
                childBase == "rundll32.exe" || childBase == "cmd.exe")
                return TacticExecution;
        }
        return 0;
    }
    case EDR_EVT_REG_WRITE: {
        const std::string key =
            LowerAscii(FieldValue(event, field::kRegKey));
        if (key.find("\\run") != std::string::npos ||
            key.find("runonce") != std::string::npos ||
            key.find("image file execution options") != std::string::npos ||
            key.find("\\services\\") != std::string::npos)
            return TacticPersistence;
        return 0;
    }
    case EDR_EVT_FILE_CREATE: {
        const std::string path =
            LowerAscii(FieldValue(event, field::kFilePath));
        if (path.find("\\startup\\") != std::string::npos ||
            path.find("start menu\\programs\\startup") != std::string::npos)
            return TacticPersistence;
        return 0;
    }
    case EDR_EVT_TASK_SCHEDULER:
        return TacticPersistence;
    case EDR_EVT_SERVICE_INSTALL:
        return TacticPersistence;
    case EDR_EVT_SERVICE_INSTALL_HOOK: {
        uint8_t bits = TacticPersistence;
        if (FieldValue(event, field::kServiceStartType) == "1")
            bits |= TacticPrivilegeEscalation;
        return bits;
    }
    case EDR_EVT_SERVICE_START_HOOK:
        return TacticPersistence;
    case EDR_EVT_DEFENDER:
        if (FieldValue(event, field::kOperationType) ==
            "REALTIME_PROTECTION_DISABLED")
            return TacticDefenseEvasion;
        return 0;
    case EDR_EVT_PRIVILEGE: {
        const std::string op =
            FieldValue(event, field::kPrivilegeOperation);
        if (op == "TOKEN_ADJUSTED") return TacticDefenseEvasion;
        if (op == "SENSITIVE_USED" || op == "SENSITIVE_OBJECT")
            return TacticPrivilegeEscalation;
        return 0;
    }
    case EDR_EVT_PROCESS_ACCESS:
        if (IsCredentialTarget(FieldValue(event, field::kTargetImage)) &&
            FieldValue(event, field::kAccessVmRead) == "true")
            return TacticCredentialAccess;
        return 0;
    case EDR_EVT_PROCESS_READ:
        if (IsCredentialTarget(FieldValue(event, field::kTargetImage)))
            return TacticCredentialAccess;
        return 0;
    case EDR_EVT_FILE_READ: {
        const std::string name =
            BaseName(FieldValue(event, field::kTargetPath));
        if (name == "sam" || name == "security" || name == "system")
            return TacticCredentialAccess;
        return 0;
    }
    case EDR_EVT_NET_CONNECT: {
        const std::string ip = FieldValue(event, field::kDstIp);
        if (ip.empty() || IsPrivateIp(ip)) return 0;
        return TacticNetwork;
    }
    default:
        return 0;
    }
}

void AttackChainDetector::PurgeExpired(uint64_t now100ns) {
    if (m_lastPurge100ns != 0 &&
        now100ns >= m_lastPurge100ns &&
        now100ns - m_lastPurge100ns <= m_window100ns)
        return;
    m_lastPurge100ns = now100ns;
    for (auto it = m_states.begin(); it != m_states.end();) {
        if (now100ns >= it->second.lastSeen100ns &&
            now100ns - it->second.lastSeen100ns > m_window100ns)
            it = m_states.erase(it);
        else
            ++it;
    }
}

void AttackChainDetector::WriteState(Event& event, const PidState& state) {
    std::string stages;
    std::string tactics;
    for (size_t i = 0; i < state.order.size(); ++i) {
        if (!stages.empty()) {
            stages += ",";
            tactics += ",";
        }
        stages += kStageNames[state.order[i]];
        tactics += kTacticNames[state.order[i]];
    }
    int score = static_cast<int>(state.order.size()) * 15;
    const bool combo = (state.mask & TacticExecution) &&
                       (state.mask & TacticPersistence) &&
                       !(state.mask & TacticDefenseEvasion);
    if (combo) score += 10;
    event.fields[field::kAttackChainStages] = stages;
    event.fields[field::kAttackChainStageCount] =
        std::to_string(state.order.size());
    event.fields[field::kAttackChainTactics] = tactics;
    event.fields[field::kAttackChainScore] =
        std::to_string(std::min(100, score));
}

void AttackChainDetector::Enrich(Event& event) {
    const uint64_t now = EventTime(event);
    PurgeExpired(now);
    if (event.pid == 0) return;

    const uint8_t add = TacticFor(event);
    auto existing = m_states.find(event.pid);
    if (existing == m_states.end()) {
        if (add == 0) return;
        PidState state;
        state.lastSeen100ns = now;
        state.mask = add;
        for (size_t i = 0; i < kTacticCount; ++i) {
            if (add & (static_cast<uint8_t>(1u << i)))
                state.order.push_back(static_cast<uint8_t>(i));
        }
        WriteState(event, state);
        m_states.emplace(event.pid, state);
        EvictOldest(m_states, m_stateCapacity);
        return;
    }

    PidState& state = existing->second;
    state.lastSeen100ns = now;
    for (size_t i = 0; i < kTacticCount; ++i) {
        const uint8_t bit = static_cast<uint8_t>(1u << i);
        if ((add & bit) && !(state.mask & bit)) {
            state.mask |= bit;
            state.order.push_back(static_cast<uint8_t>(i));
        }
    }
    WriteState(event, state);
    EvictOldest(m_states, m_stateCapacity);
}

} // namespace edr