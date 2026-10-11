/*
 * dns_beacon_detector.h - DNS beaconing / DGA domain enrichment detector.
 *
 * Also emits dns_dga_score/signals/label for multiple lexical anomalies in
 * the apparent registrable label (55+). DGA scores are soft evidence only,
 * independent of attribution and volume; production EDR-514 logs 60+.
 * DNS validation excludes malformed names, IPs, reverse lookup and punycode
 * labels. Common country suffix handling is a heuristic, not a complete PSL.
 * No broad CDN suffix allowlist is used; random subdomain labels are ignored.
 *
 * Correlates DNS_QUERY events per attribution key until an inactivity expiry.
 * When at least minQueryCount queries are observed AND at least
 * minHighEntropyCount of them carry a finite, fully parsed dns_entropy above
 * kHighEntropyThreshold (3.5 bits), the current event is stamped with
 * dns_beacon_score / dns_beacon_query_count / dns_beacon_high_entropy_count /
 * dns_beacon_window_seconds. Volume and entropy are heuristic evidence;
 * this legacy accumulator does not implement a strict sliding window.
 *
 * Attribution: events with a pid and image are keyed as
 * "pid:<pid>@<image basename>"; events with an image but no pid fall back to
 * "img:<image basename>"; events with neither are skipped.
 *
 * State is a bounded time-expiring LRU; expired keys are swept lazily on
 * every Enrich call. The flag resets when the key expires, so detection can
 * re-fire after a quiet period.
 *
 * Thread-safety: no internal synchronization; only the single EventBus
 * consumer thread calls Enrich (see main.cpp).
 */
#ifndef EDR_DNS_BEACON_DETECTOR_H
#define EDR_DNS_BEACON_DETECTOR_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>

#include "edr_event.h"
#include "event_bus.h"

namespace edr {

class DnsBeaconDetector {
public:
    DnsBeaconDetector(bool enabled, uint32_t windowSeconds,
                      size_t stateCapacity, uint32_t minQueryCount,
                      uint32_t minHighEntropyCount);

    void Enrich(Event& event);

    /* True only for event types Enrich inspects. */
    static bool Inspects(uint16_t type);

    size_t StateCount() const { return m_keys.size(); }

private:
    struct KeyState {
        uint32_t totalCount = 0;
        uint32_t highEntropyCount = 0;
        bool flagged = false;
        uint64_t lastSeen100ns = 0;
    };

    void PurgeExpired(uint64_t now100ns);
    void WriteState(Event& event, const KeyState& state);

    bool     m_enabled;
    uint64_t m_window100ns;
    uint32_t m_windowSeconds;
    size_t   m_stateCapacity;
    uint32_t m_minQueryCount;
    uint32_t m_minHighEntropyCount;
    std::unordered_map<std::string, KeyState> m_keys;
};

} // namespace edr

#endif /* EDR_DNS_BEACON_DETECTOR_H */
