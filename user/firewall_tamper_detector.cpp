#include "firewall_tamper_detector.h"

#include <algorithm>
#include <cctype>

namespace edr {

FirewallTamperDetector::FirewallTamperDetector(bool enabled,
                                               uint32_t windowSeconds,
                                               size_t capacity)
    : m_enabled(enabled),
      m_windowSeconds(windowSeconds),
      m_capacity(capacity) {}

static std::string ToLower(const std::string& str) {
    std::string s = str;
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

void FirewallTamperDetector::Enrich(Event& event) {
    if (!m_enabled || event.type != EDR_EVT_FIREWALL_RULE) return;

    const auto enabled = event.fields.find(field::kFirewallEnabled);
    if (enabled != event.fields.end() && ToLower(enabled->second) == "false") return;

    auto itAction = event.fields.find(field::kFirewallAction);
    auto itRuleAction = event.fields.find(field::kFirewallRuleAction);
    auto itDir = event.fields.find(field::kFirewallDir);
    auto itPort = event.fields.find(field::kFirewallLocalPort);

    const std::string action = (itAction != event.fields.end()) ? ToLower(itAction->second) : "";
    const std::string ruleAction = (itRuleAction != event.fields.end()) ? ToLower(itRuleAction->second) : "";
    const std::string dir = (itDir != event.fields.end()) ? ToLower(itDir->second) : "";
    const std::string port = (itPort != event.fields.end()) ? ToLower(itPort->second) : "";

    uint32_t score = 0;

    // 1. High risk allow (added + allow + in + (3389 or other sensitive port / any))
    if (action.find("added") != std::string::npos || action.find("add") != std::string::npos) {
        if (ruleAction == "allow" && dir == "in") {
            if (port == "3389" || port == "445" || port == "22" || port == "5985" ||
                port == "5986" || port == "any") {
                score = 60;
            } else {
                score = 50;
            }
        }
    }
    // 2. Removed block rule (removed + block)
    else if (action.find("removed") != std::string::npos || action.find("remove") != std::string::npos ||
             action.find("deleted") != std::string::npos || action.find("delete") != std::string::npos) {
        if (ruleAction == "block") {
            score = 35;
        }
    }

    if (score == 0) return;

    event.fields[field::kFirewallTamperScore] = std::to_string(score);
    if (score >= 75) {
        event.fields[field::kFirewallTamperVerdict] = "MALICIOUS";
    } else if (score >= 55) {
        event.fields[field::kFirewallTamperVerdict] = "SUSPICIOUS";
    }
}

} // namespace edr
