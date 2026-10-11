/*
 * dns_beacon_detector.cpp - See dns_beacon_detector.h.
 *
 * Per attribution key, DNS_QUERY events are counted until inactivity expiry.
 * When at least minQueryCount queries are observed AND at least
 * minHighEntropyCount carry a dns_entropy value above kHighEntropyThreshold
 * (3.5 bits/character), the current event is stamped with:
 *   dns_beacon_score        = min(100, totalCount)
 *   dns_beacon_query_count  = total queries in window
 *   dns_beacon_high_entropy_count = queries with entropy > threshold
 *   dns_beacon_window_seconds
 *
 * A dns_entropy field is already emitted by collector_dns.cpp. When absent
 * (e.g. a DNS producer did not calculate statistics) the query still counts toward
 * totalCount but not toward highEntropyCount, so the detector can still fire
 * on raw query volume alone when minHighEntropyCount == 0.
 */
#include "dns_beacon_detector.h"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <string>
#include <vector>

namespace edr {
namespace {

constexpr uint64_t kFiletimeTicksPerSecond = 10000000ULL;
constexpr double   kHighEntropyThreshold   = 3.5;  /* bits per character */

bool IsLetter(char c) { return c >= 'a' && c <= 'z'; }
bool IsDigit(char c) { return c >= '0' && c <= '9'; }
bool IsVowel(char c) {
    return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' || c == 'y';
}

// DNS query names only. This bounded suffix heuristic is not a public suffix
// list: it handles common two-level country suffixes, never URLs or IP literals.
std::string DomainLabel(std::string host) {
    if (host.empty() || host.size() > 254) return {};
    if (host.back() == '.') host.pop_back();
    if (host.empty() || host.size() > 253) return {};
    for (char& c : host) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    std::vector<std::string> labels;
    size_t start = 0;
    while (start < host.size()) {
        const size_t dot = host.find('.', start);
        const size_t end = dot == std::string::npos ? host.size() : dot;
        const std::string label = host.substr(start, end - start);
        if (label.empty() || label.size() > 63 ||
            label.front() == '-' || label.back() == '-') return {};
        for (char c : label) if (!IsLetter(c) && !IsDigit(c) && c != '-') return {};
        labels.push_back(label);
        start = end + 1;
    }
    if (labels.size() < 2 || host.back() == '.' || labels.back() == "arpa") return {};
    size_t selected = labels.size() - 2;
    if (labels.size() >= 3 && labels.back().size() == 2) {
        const std::string& second = labels[selected];
        if (second == "co" || second == "com" || second == "net" ||
            second == "org" || second == "gov" || second == "edu" || second == "ac")
            --selected;
    }
    const std::string& label = labels[selected];
    if (label.compare(0, 4, "xn--") == 0) return {};
    return label;
}

void AnalyzeDomain(Event& event) {
    auto found = event.fields.find(field::kDnsQueryName);
    if (found == event.fields.end()) return;
    const std::string label = DomainLabel(found->second);
    if (label.size() < 8) return;
    std::string core;
    for (char c : label) if (c != '-') core += c;
    if (core.size() < 8) return;
    std::array<size_t, 128> counts{};
    size_t letters = 0, vowels = 0, digits = 0, run = 0, maxRun = 0, alternations = 0;
    for (size_t i = 0; i < core.size(); ++i) {
        const char c = core[i];
        ++counts[static_cast<unsigned char>(c)];
        if (IsLetter(c)) {
            ++letters;
            if (IsVowel(c)) ++vowels;
        } else ++digits;
        run = IsLetter(c) && !IsVowel(c) ? run + 1 : 0;
        maxRun = std::max(maxRun, run);
        if (i > 0 && IsDigit(c) != IsDigit(core[i - 1])) ++alternations;
    }
    if (letters == 0) return;
    double entropy = 0;
    for (size_t count : counts) if (count != 0) {
        const double p = static_cast<double>(count) / core.size();
        entropy -= p * std::log2(p);
    }
    const double vowelRatio = static_cast<double>(vowels) / letters;
    uint32_t score = 0;
    std::string signals;
    auto Add = [&](uint32_t points, const char* signal) {
        score += points;
        if (!signals.empty()) signals += ",";
        signals += signal;
    };
    if (entropy >= 4.0) Add(30, "very_high_entropy");
    else if (entropy >= 3.6) Add(18, "high_entropy");
    if (vowelRatio <= 0.18) Add(24, "very_low_vowel_ratio");
    else if (vowelRatio <= 0.26) Add(12, "low_vowel_ratio");
    if (maxRun >= 6) Add(16, "consonant_run");
    if (static_cast<double>(digits) / core.size() > 0.2 && alternations >= 3)
        Add(12, "digit_letter_alternation");
    if (core.size() >= 14 && entropy >= 3.6) Add(8, "long_high_entropy_label");
    if (score < 55) return;
    event.fields[field::kDnsDgaScore] = std::to_string(std::min(100u, score));
    event.fields[field::kDnsDgaSignals] = signals;
    event.fields[field::kDnsDgaLabel] = label;
}

std::string FieldValue(const Event& event, const char* name) {
    auto found = event.fields.find(name);
    return found == event.fields.end() ? std::string() : found->second;
}

std::string BaseName(const std::string& value) {
    size_t slash = value.find_last_of("\\/");
    std::string base = slash == std::string::npos ? value : value.substr(slash + 1);
    for (char& c : base) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    }
    return base;
}

uint64_t EventTime(const Event& event) {
    if (event.ts100ns != 0) return event.ts100ns;
    FILETIME now = {};
    GetSystemTimePreciseAsFileTime(&now);
    return (static_cast<uint64_t>(now.dwHighDateTime) << 32) |
           now.dwLowDateTime;
}

template <typename Map>
void EvictOldest(Map& map, size_t capacity) {
    if (map.size() <= capacity) return;
    auto oldest = std::min_element(map.begin(), map.end(),
        [](const auto& a, const auto& b) {
            return a.second.lastSeen100ns < b.second.lastSeen100ns;
        });
    if (oldest != map.end()) map.erase(oldest);
}

} // namespace

DnsBeaconDetector::DnsBeaconDetector(bool enabled, uint32_t windowSeconds,
                                     size_t stateCapacity,
                                     uint32_t minQueryCount,
                                     uint32_t minHighEntropyCount)
    : m_enabled(enabled),
      m_window100ns(static_cast<uint64_t>(windowSeconds) *
                    kFiletimeTicksPerSecond),
      m_windowSeconds(windowSeconds),
      m_stateCapacity(std::max<size_t>(1, stateCapacity)),
      m_minQueryCount(minQueryCount),
      m_minHighEntropyCount(minHighEntropyCount) {}

bool DnsBeaconDetector::Inspects(uint16_t type) {
    return type == EDR_EVT_DNS_QUERY;
}

void DnsBeaconDetector::PurgeExpired(uint64_t now100ns) {
    for (auto it = m_keys.begin(); it != m_keys.end();) {
        if (now100ns >= it->second.lastSeen100ns &&
            now100ns - it->second.lastSeen100ns > m_window100ns)
            it = m_keys.erase(it);
        else
            ++it;
    }
}

void DnsBeaconDetector::WriteState(Event& event, const KeyState& state) {
    event.fields[field::kDnsBeaconScore] =
        std::to_string(std::min(100u, state.totalCount));
    event.fields[field::kDnsBeaconQueryCount] =
        std::to_string(state.totalCount);
    event.fields[field::kDnsBeaconHighEntropyCount] =
        std::to_string(state.highEntropyCount);
    event.fields[field::kDnsBeaconWindowSeconds] =
        std::to_string(m_windowSeconds);
}

void DnsBeaconDetector::Enrich(Event& event) {
    if (!m_enabled || !Inspects(event.type)) return;

    // Stateless soft evidence is useful even without process attribution;
    // it must not change the existing volume/entropy accumulation contract.
    AnalyzeDomain(event);

    const uint64_t now = EventTime(event);
    PurgeExpired(now);

    const std::string image = FieldValue(event, field::kImage);

    std::string key;
    if (event.pid > 0 && !image.empty()) {
        key = "pid:" + std::to_string(event.pid) + "@" + BaseName(image);
    } else if (!image.empty()) {
        key = "img:" + BaseName(image);
    } else {
        return; /* No attribution possible. */
    }

    KeyState& state = m_keys[key];
    ++state.totalCount;
    state.lastSeen100ns = now;

    /* Count queries that carry a high-entropy domain name. */
    const std::string entropyStr = FieldValue(event, field::kDnsEntropy);
    if (!entropyStr.empty()) {
        try {
            size_t parsed = 0;
            const double entropy = std::stod(entropyStr, &parsed);
            if (parsed == entropyStr.size() && std::isfinite(entropy) &&
                entropy <= 8.0 && entropy > kHighEntropyThreshold)
                ++state.highEntropyCount;
        } catch (...) {
            /* Malformed entropy field; ignore. */
        }
    }

    if (!state.flagged &&
        state.totalCount >= m_minQueryCount &&
        state.highEntropyCount >= m_minHighEntropyCount) {
        state.flagged = true;
        WriteState(event, state);
    }

    EvictOldest(m_keys, m_stateCapacity);
}

} // namespace edr
