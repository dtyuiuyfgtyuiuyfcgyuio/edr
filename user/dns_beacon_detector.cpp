/*
 * dns_beacon_detector.cpp - See dns_beacon_detector.h.
 *
 * Per attribution key, DNS_QUERY events are counted in a rolling window.
 * When at least minQueryCount queries are observed AND at least
 * minHighEntropyCount carry a dns_entropy value above kHighEntropyThreshold
 * (3.5 bits/character), the current event is stamped with:
 *   dns_beacon_score        = min(100, totalCount)
 *   dns_beacon_query_count  = total queries in window
 *   dns_beacon_high_entropy_count = queries with entropy > threshold
 *   dns_beacon_window_seconds
 *
 * A dns_entropy field is already emitted by collector_dns.cpp. When absent
 * (e.g. the event came from a non-DNS source) the query still counts toward
 * totalCount but not toward highEntropyCount, so the detector can still fire
 * on raw query volume alone when minHighEntropyCount == 0.
 */
#include "dns_beacon_detector.h"

#include <windows.h>

#include <algorithm>
#include <string>

namespace edr {
namespace {

constexpr uint64_t kFiletimeTicksPerSecond = 10000000ULL;
constexpr double   kHighEntropyThreshold   = 3.5;  /* bits per character */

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
    if (!m_enabled) return;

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
            if (std::stod(entropyStr) > kHighEntropyThreshold)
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
