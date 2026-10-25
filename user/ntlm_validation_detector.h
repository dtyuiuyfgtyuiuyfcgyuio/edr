#ifndef EDR_NTLM_VALIDATION_DETECTOR_H
#define EDR_NTLM_VALIDATION_DETECTOR_H

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include "edr_event.h"
#include "event_bus.h"

namespace edr {

constexpr size_t kNtlmValidationMaxSources = 1024;
constexpr size_t kNtlmValidationMaxFailureObservations = 8192;

struct NtlmValidationDetectorOptions {
    bool enabled = false;
    /* Hard caps: LRU source eviction and global failure-observation eviction
     * each have corresponding cumulative counters in GetStats(). */
    size_t max_sources = kNtlmValidationMaxSources;
    size_t max_failure_observations = kNtlmValidationMaxFailureObservations;
};

struct NtlmValidationDetectorStats {
    size_t retained_sources = 0;
    size_t retained_failure_observations = 0;
    uint64_t eligible_events = 0;
    uint64_t rejected_events = 0;
    uint64_t duplicate_events = 0;
    uint64_t out_of_order_events = 0;
    uint64_t source_evictions = 0;
    uint64_t failure_observations_evicted = 0;
    uint64_t failure_observations_expired = 0;
    uint64_t record_ids_evicted = 0;
    uint64_t failure_alerts_suppressed = 0;
};

class NtlmValidationDetector {
public:
    explicit NtlmValidationDetector(
        const NtlmValidationDetectorOptions& options = {});

    /* Enrich writes alert-only fields. Burst fields are
     * ntlm_validation_burst_{score,severity,verdict,failure_count,
     * account_count,window_seconds,cooldown_seconds}; success fields are
     * ntlm_validation_success_{score,severity,verdict,account,failure_count,
     * distinct_account_count,window_seconds,delay_seconds}. Both outcomes
     * carry ntlm_validation_correlation_id and
     * ntlm_validation_burst_timestamp_100ns. */
    void Enrich(Event& event);
    static bool Inspects(uint16_t type);
    size_t StateCount() const;
    size_t ObservationCount(const std::string& security_computer,
                            const std::string& source_workstation) const;
    /* Safe to call from the heartbeat thread while Enrich runs. */
    NtlmValidationDetectorStats GetStats() const;

private:
    struct FailureObservation {
        uint64_t timestamp100ns = 0;
        std::string account;
    };

    struct SourceState {
        std::deque<FailureObservation> failures;
        std::unordered_map<std::string, size_t> account_counts;
        std::unordered_set<std::string> round_accounts;
        std::unordered_set<std::string> reported_success_accounts;
        uint64_t last_event_timestamp100ns = 0;
        uint64_t last_touched = 0;
        uint64_t round_started100ns = 0;
        uint64_t round_burst_timestamp100ns = 0;
        size_t round_failure_count = 0;
        size_t round_account_count = 0;
        std::string round_correlation_id;
        uint64_t failure_cooldown_until100ns = 0;
        bool threshold_active = false;
    };

    struct SeenRecord {
        uint64_t last_touched = 0;
    };

    void ExpireFailures(SourceState& state, uint64_t now100ns);
    void EnforceFailureObservationLimit();
    void EvictLeastRecentlyUsedSource();
    void EnforceRecordIdLimit();

    NtlmValidationDetectorOptions m_options;
    mutable std::mutex m_mutex;
    uint64_t m_touch_sequence = 0;
    size_t m_failure_observation_count = 0;
    std::unordered_map<std::string, SourceState> m_sources;
    /* Exact normalized-source+EventRecordID+timestamp deduplication has a
     * separate fixed 8192-ID LRU ceiling; evictions are surfaced as
     * record_ids_evicted. Security channel instance IDs are not available in
     * this detector, so timestamp is the record-reuse discriminator. */
    std::unordered_map<std::string, SeenRecord> m_seen_record_ids;
    NtlmValidationDetectorStats m_stats;
};

} // namespace edr

#endif /* EDR_NTLM_VALIDATION_DETECTOR_H */
