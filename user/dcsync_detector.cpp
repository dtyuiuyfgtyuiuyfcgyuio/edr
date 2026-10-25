/*
 * dcsync_detector.cpp - See dcsync_detector.h.
 */
#include "dcsync_detector.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdint>
#include <initializer_list>
#include <string>

namespace edr {
namespace {

bool Contains(const std::string& value, const char* needle) {
    return value.find(needle) != std::string::npos;
}

bool ContainsAny(const std::string& value,
                 std::initializer_list<const char*> needles) {
    for (const char* needle : needles) {
        if (Contains(value, needle)) return true;
    }
    return false;
}

std::string ToLowerAscii(const std::string& text) {
    std::string out = text;
    std::transform(out.begin(), out.end(), out.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::string TrimAscii(const std::string& value) {
    size_t first = 0;
    while (first < value.size() &&
           std::isspace(static_cast<unsigned char>(value[first]))) ++first;
    size_t last = value.size();
    while (last > first &&
           std::isspace(static_cast<unsigned char>(value[last - 1]))) --last;
    return value.substr(first, last - first);
}

bool ParseAccessMask(const std::string& raw, uint32_t* out) {
    if (raw.size() < 3 || raw.size() > 10 || raw[0] != '0' ||
        (raw[1] != 'x' && raw[1] != 'X')) return false;
    const std::string value = raw.substr(2);
    uint32_t parsed = 0;
    for (unsigned char c : value) {
        uint32_t digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return false;
        if (parsed > (UINT32_MAX - digit) / 16) return false;
        parsed = parsed * 16 + digit;
    }
    *out = parsed;
    return true;
}

bool IsGuidBoundary(unsigned char c) {
    return std::isalnum(c) || c == '-' || c == '_';
}

bool HasGuidToken(const std::string& properties, const char* guid) {
    size_t at = properties.find(guid);
    while (at != std::string::npos) {
        const size_t end = at + std::char_traits<char>::length(guid);
        const bool leftOk = at == 0 ||
            !IsGuidBoundary(static_cast<unsigned char>(properties[at - 1]));
        const bool rightOk = end == properties.size() ||
            !IsGuidBoundary(static_cast<unsigned char>(properties[end]));
        const bool bracesPair =
            (at == 0 || properties[at - 1] != '{') ||
            (end < properties.size() && properties[end] == '}');
        const bool closeHasOpen =
            (end == properties.size() || properties[end] != '}') ||
            (at > 0 && properties[at - 1] == '{');
        if (leftOk && rightOk && bracesPair && closeHasOpen) return true;
        at = properties.find(guid, at + 1);
    }
    return false;
}

bool GetField(const Event& event, const char* key, std::string* out) {
    const auto it = event.fields.find(key);
    if (it == event.fields.end()) return false;
    *out = it->second;
    return true;
}

bool HasReplicationPrincipal(const Event& event) {
    std::string user;
    if (!GetField(event, field::kSubjectUserName, &user)) return false;
    user = TrimAscii(user);
    if (user.empty() || user == "-" || user.back() == '$') return false;

    std::string sid;
    if (!GetField(event, field::kSubjectUserSid, &sid)) return false;
    sid = ToLowerAscii(TrimAscii(sid));
    if (sid.empty() || sid == "-") return false;
    if (sid == "s-1-5-18" || sid == "s-1-5-19" || sid == "s-1-5-20")
        return false;
    return true;
}

bool Is4662DirectoryReplicationAccess(const Event& event,
                                     std::string* rights) {
    std::string value;
    if (event.type != EDR_EVT_AUDIT_LOG ||
        !GetField(event, field::kType, &value) || value != "AUDIT_LOG" ||
        event.source != "security_log" ||
        !GetField(event, field::kSource, &value) || value != event.source)
        return false;

    std::string securityId;
    std::string auditId;
    const bool hasSecurityId = GetField(event, field::kSecurityEventId,
                                        &securityId);
    const bool hasAuditId = GetField(event, field::kAuditLogEventId, &auditId);
    if ((!hasSecurityId && !hasAuditId) ||
        (hasSecurityId && securityId != "4662") ||
        (hasAuditId && auditId != "4662")) return false;

    if (!GetField(event, field::kOperationType, &value) ||
        value != "DIRECTORY_OBJECT_ACCESS") return false;
    if (!GetField(event, field::kObjectServer, &value) || value != "DS")
        return false;

    uint32_t accessMask = 0;
    if (!GetField(event, field::kAccessMask, &value) ||
        !ParseAccessMask(value, &accessMask) || (accessMask & 0x100u) == 0)
        return false;

    if (!HasReplicationPrincipal(event)) return false;

    if (!GetField(event, field::kDirectoryAccessOutcome, &value) ||
        (value != "success" && value != "failure")) return false;

    static const char* const kReplicationRights[] = {
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
        "89e95b76-444d-4c62-991a-0facbeda640c",
        "9923a32a-3607-11d2-b9be-0000f87a36b2",
    };
    if (!GetField(event, field::kDirectoryAccessProperties, &value))
        return false;
    const std::string properties = ToLowerAscii(value);
    rights->clear();
    for (const char* right : kReplicationRights) {
        if (!HasGuidToken(properties, right)) continue;
        if (!rights->empty()) rights->push_back(',');
        rights->append(right);
    }
    return !rights->empty();
}

} // namespace

DcsyncDetector::DcsyncDetector(bool enabled, uint32_t minScore,
                               uint32_t dedupWindowSeconds,
                               size_t stateCapacity)
    : m_enabled(enabled), m_minScore(minScore),
      m_dedupWindow100ns(static_cast<uint64_t>(dedupWindowSeconds) *
                         kFiletimeTicksPerSecond),
      m_stateCapacity(stateCapacity) {}

/* static */
bool DcsyncDetector::Inspects(uint16_t type) {
    return type == EDR_EVT_PROCESS_START ||
           type == EDR_EVT_POWERSHELL_SCRIPT ||
           type == EDR_EVT_AUDIT_LOG;
}

bool DcsyncDetector::AnalyzeCommandLine(const std::string& lower,
                                        Finding* out) const {
    if (Contains(lower, "lsadump::dcsync")) {
        *out = Finding{90, "mimikatz_dcsync", "mimikatz"};
        return true;
    }
    if (Contains(lower, "secretsdump") &&
        ContainsAny(lower, {"-just-dc", " -dc "})) {
        *out = Finding{85, "secretsdump_dcsync", "impacket"};
        return true;
    }
    if (Contains(lower, "invoke-dcsync")) {
        *out = Finding{85, "invoke_dcsync", "powershell"};
        return true;
    }
    if (ContainsAny(lower, {"dcsync.py", "dcsync.exe", "pydcsync"})) {
        *out = Finding{80, "dcsync_tool", "dcsync"};
        return true;
    }
    return false;
}

void DcsyncDetector::Stamp(Event& event, const Finding& finding) {
    event.fields[field::kDcsyncScore] = std::to_string(finding.score);
    const std::string verdict =
        finding.score >= 75 ? "MALICIOUS" : "SUSPICIOUS";
    event.fields[field::kDcsyncVerdict] = verdict;
    event.fields[field::kDcsyncSignals] = finding.signal;
    if (!finding.tool.empty()) {
        event.fields[field::kDcsyncTools] = finding.tool;
    }
}

void DcsyncDetector::Enrich(Event& event) {
    if (!m_enabled) return;

    if (event.type == EDR_EVT_AUDIT_LOG) {
        std::string rights;
        if (!Is4662DirectoryReplicationAccess(event, &rights)) return;
        event.fields[field::kDcsyncAuditSignal] =
            "directory_replication_right_access";
        event.fields[field::kDcsyncAuditRights] = rights;
        return;
    }

    std::string text;
    auto cmdIt = event.fields.find(field::kCommandLine);
    if (cmdIt != event.fields.end()) text = cmdIt->second;
    if (text.empty() && event.type == EDR_EVT_POWERSHELL_SCRIPT) {
        /* Script bodies live in kScriptBlockText only - Invoke-DCSync is
         * a script-plane token, so skipping this leaves the PS plane
         * blind. */
        auto scriptIt = event.fields.find(field::kScriptBlockText);
        if (scriptIt != event.fields.end()) text = scriptIt->second;
    }
    if (text.empty()) {
        auto imgIt = event.fields.find(field::kImage);
        if (imgIt == event.fields.end()) return;
        text = imgIt->second;
    }
    const std::string lower = ToLowerAscii(text);

    Finding finding;
    if (!AnalyzeCommandLine(lower, &finding)) return;
    if (finding.score < m_minScore) return;

    /* Dedup on the normalized command text, not the signal category:
     * keying on the category would collapse distinct DCSync commands in
     * the same window into a single alert. */
    const uint64_t now = event.ts100ns;
    const std::string key = lower.substr(0, 160);
    auto it = m_lastAlert.find(key);
    if (it != m_lastAlert.end()) {
        if (m_dedupWindow100ns != 0 && now >= it->second &&
            now - it->second < m_dedupWindow100ns)
            return;
        it->second = now;
    } else {
        if (m_stateCapacity > 0 && m_lastAlert.size() >= m_stateCapacity) {
            m_lastAlert.clear();
            std::fprintf(stderr,
                "[edr-dcsync] state capacity %zu reached; dedup reset\n",
                m_stateCapacity);
        }
        m_lastAlert.emplace(key, now);
    }

    Stamp(event, finding);
}

} // namespace edr
