#include "ntlm_validation_detector.h"

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cwctype>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace edr {
namespace {

constexpr uint64_t kTicksPerSecond = 10000000ULL;
constexpr uint64_t kFailureWindow100ns = 60ULL * kTicksPerSecond;
constexpr uint64_t kSuccessWindow100ns = 120ULL * kTicksPerSecond;
constexpr uint64_t kFailureCooldown100ns = 300ULL * kTicksPerSecond;
constexpr size_t kMinFailureCount = 12;
constexpr size_t kMinDistinctAccounts = 5;
constexpr size_t kMaxIdentityCharacters = 256;
constexpr size_t kMaxInputBytes = 4096;
constexpr size_t kMaxSeenRecordIds = 8192;

const std::string& FieldValue(const Event& event, const char* key) {
    static const std::string empty;
    const auto found = event.fields.find(key);
    return found == event.fields.end() ? empty : found->second;
}

std::string JoinKey(const std::string& left, const std::string& right) {
    return std::to_string(left.size()) + ":" + left +
           std::to_string(right.size()) + ":" + right;
}

bool NormalizeIdentity(const std::string& value, std::string& normalized) {
    normalized.clear();
    if (value.empty() || value.size() > kMaxInputBytes) return false;
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (required <= 0 || required > static_cast<int>(kMaxInputBytes))
        return false;
    std::wstring wide(static_cast<size_t>(required), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
            static_cast<int>(value.size()), &wide[0], required) != required)
        return false;

    size_t first = 0;
    size_t last = wide.size();
    while (first < last && std::iswspace(wide[first])) ++first;
    while (last > first && std::iswspace(wide[last - 1])) --last;
    if (first == last || last - first > kMaxIdentityCharacters) return false;
    wide = wide.substr(first, last - first);
    for (wchar_t ch : wide) {
        if (std::iswcntrl(ch)) return false;
    }

    const int lowerRequired = LCMapStringEx(LOCALE_NAME_INVARIANT,
        LCMAP_LOWERCASE, wide.data(), static_cast<int>(wide.size()), nullptr,
        0, nullptr, nullptr, 0);
    if (lowerRequired <= 0) return false;
    std::wstring lower(static_cast<size_t>(lowerRequired), L'\0');
    if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, wide.data(),
            static_cast<int>(wide.size()), &lower[0], lowerRequired, nullptr,
            nullptr, 0) != lowerRequired)
        return false;

    const int utf8Required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        lower.data(), static_cast<int>(lower.size()), nullptr, 0, nullptr, nullptr);
    if (utf8Required <= 0 || utf8Required > static_cast<int>(kMaxInputBytes))
        return false;
    normalized.resize(static_cast<size_t>(utf8Required));
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, lower.data(),
        static_cast<int>(lower.size()), &normalized[0], utf8Required, nullptr,
        nullptr) == utf8Required;
}

bool ParseStatus(const std::string& value, uint32_t& status) {
    if (value.size() != 10 || value[0] != '0' ||
        (value[1] != 'x' && value[1] != 'X'))
        return false;
    status = 0;
    for (size_t i = 2; i < value.size(); ++i) {
        const char ch = value[i];
        uint32_t digit;
        if (ch >= '0' && ch <= '9') digit = static_cast<uint32_t>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') digit = static_cast<uint32_t>(ch - 'a') + 10;
        else if (ch >= 'A' && ch <= 'F') digit = static_cast<uint32_t>(ch - 'A') + 10;
        else return false;
        status = (status << 4) | digit;
    }
    return true;
}

bool ParseRecordId(const std::string& value, std::string& canonical) {
    if (value.empty() || value.size() > 20) return false;
    uint64_t number = 0;
    for (const char ch : value) {
        if (ch < '0' || ch > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (number > (std::numeric_limits<uint64_t>::max() - digit) / 10)
            return false;
        number = number * 10 + digit;
    }
    if (number == 0) return false;
    canonical = std::to_string(number);
    return true;
}

uint64_t SaturatingAdd(uint64_t left, uint64_t right) {
    return left > std::numeric_limits<uint64_t>::max() - right
        ? std::numeric_limits<uint64_t>::max() : left + right;
}

void RemoveOldestAccountCount(
    std::unordered_map<std::string, size_t>& counts,
    const std::string& account) {
    const auto found = counts.find(account);
    if (found == counts.end()) return;
    if (found->second <= 1) counts.erase(found);
    else --found->second;
}

} // namespace

NtlmValidationDetector::NtlmValidationDetector(
    const NtlmValidationDetectorOptions& options)
    : m_options(options) {
    if (m_options.max_sources == 0 ||
        m_options.max_sources > kNtlmValidationMaxSources ||
        m_options.max_failure_observations == 0 ||
        m_options.max_failure_observations >
            kNtlmValidationMaxFailureObservations)
        throw std::invalid_argument("NTLM validation state limits exceed the bounded range");
}

bool NtlmValidationDetector::Inspects(uint16_t type) {
    return type == EDR_EVT_LOGON;
}

size_t NtlmValidationDetector::StateCount() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_sources.size();
}

size_t NtlmValidationDetector::ObservationCount(
    const std::string& securityComputer,
    const std::string& sourceWorkstation) const {
    std::string computer;
    std::string workstation;
    if (!NormalizeIdentity(securityComputer, computer) ||
        !NormalizeIdentity(sourceWorkstation, workstation))
        return 0;
    const std::string key = JoinKey(computer, workstation);
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto found = m_sources.find(key);
    return found == m_sources.end() ? 0 : found->second.failures.size();
}

NtlmValidationDetectorStats NtlmValidationDetector::GetStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    NtlmValidationDetectorStats result = m_stats;
    result.retained_sources = m_sources.size();
    result.retained_failure_observations = m_failure_observation_count;
    return result;
}

void NtlmValidationDetector::ExpireFailures(SourceState& state,
                                            uint64_t now100ns) {
    while (!state.failures.empty()) {
        const FailureObservation& oldest = state.failures.front();
        if (oldest.timestamp100ns > now100ns -
                std::min(now100ns, kFailureWindow100ns))
            break;
        RemoveOldestAccountCount(state.account_counts, oldest.account);
        state.failures.pop_front();
        --m_failure_observation_count;
        ++m_stats.failure_observations_expired;
    }
    if (state.failures.size() < kMinFailureCount ||
        state.account_counts.size() < kMinDistinctAccounts)
        state.threshold_active = false;
}

void NtlmValidationDetector::EvictLeastRecentlyUsedSource() {
    if (m_sources.empty()) return;
    auto oldest = std::min_element(m_sources.begin(), m_sources.end(),
        [](const auto& left, const auto& right) {
            return left.second.last_touched < right.second.last_touched;
        });
    m_failure_observation_count -= oldest->second.failures.size();
    m_sources.erase(oldest);
    ++m_stats.source_evictions;
}

void NtlmValidationDetector::EnforceFailureObservationLimit() {
    while (m_failure_observation_count > m_options.max_failure_observations) {
        auto oldest = m_sources.end();
        for (auto it = m_sources.begin(); it != m_sources.end(); ++it) {
            if (!it->second.failures.empty() &&
                (oldest == m_sources.end() ||
                 it->second.last_touched < oldest->second.last_touched))
                oldest = it;
        }
        if (oldest == m_sources.end()) break;
        FailureObservation observation = std::move(oldest->second.failures.front());
        oldest->second.failures.pop_front();
        RemoveOldestAccountCount(oldest->second.account_counts,
                                 observation.account);
        --m_failure_observation_count;
        ++m_stats.failure_observations_evicted;
        if (oldest->second.failures.size() < kMinFailureCount ||
            oldest->second.account_counts.size() < kMinDistinctAccounts)
            oldest->second.threshold_active = false;
    }
}

void NtlmValidationDetector::EnforceRecordIdLimit() {
    while (m_seen_record_ids.size() > kMaxSeenRecordIds) {
        const auto oldest = std::min_element(m_seen_record_ids.begin(),
            m_seen_record_ids.end(), [](const auto& left, const auto& right) {
                return left.second.last_touched < right.second.last_touched;
            });
        if (oldest == m_seen_record_ids.end()) break;
        m_seen_record_ids.erase(oldest);
        ++m_stats.record_ids_evicted;
    }
}

void NtlmValidationDetector::Enrich(Event& event) {
    if (!m_options.enabled || !Inspects(event.type)) return;
    std::lock_guard<std::mutex> lock(m_mutex);

    std::string computer;
    std::string workstation;
    std::string account;
    std::string recordId;
    uint32_t status = 0;
    if (event.source != "security_log" ||
        FieldValue(event, "operation_type") != "NTLM_CREDENTIAL_VALIDATION" ||
        FieldValue(event, "security_event_id") != "4776" ||
        FieldValue(event, "timestamp_provenance") !=
            "security_log_system_time" ||
        !NormalizeIdentity(FieldValue(event, "security_computer"), computer) ||
        !NormalizeIdentity(FieldValue(event, "source_workstation"), workstation) ||
        !NormalizeIdentity(FieldValue(event, "target_user"), account) ||
        account == "-" || account == "anonymous logon" ||
        !ParseStatus(FieldValue(event, "status"), status) ||
        !ParseRecordId(FieldValue(event, "security_event_record_id"), recordId) ||
        event.ts100ns == 0) {
        ++m_stats.rejected_events;
        return;
    }
    ++m_stats.eligible_events;

    const std::string sourceKey = JoinKey(computer, workstation);
    /* Security EventRecordID can be reused after channel clear/recreation.
     * Timestamp distinguishes that from a replay of the same record. */
    const std::string recordKey = JoinKey(
        JoinKey(sourceKey, recordId), std::to_string(event.ts100ns));
    const uint64_t sequence = ++m_touch_sequence;
    auto seen = m_seen_record_ids.find(recordKey);
    if (seen != m_seen_record_ids.end()) {
        seen->second.last_touched = sequence;
        ++m_stats.duplicate_events;
        return;
    }
    m_seen_record_ids.emplace(recordKey, SeenRecord{sequence});
    EnforceRecordIdLimit();

    auto source = m_sources.find(sourceKey);
    if (source == m_sources.end()) {
        if (m_sources.size() == m_options.max_sources)
            EvictLeastRecentlyUsedSource();
        source = m_sources.emplace(sourceKey, SourceState{}).first;
    }
    SourceState& state = source->second;
    if (state.last_event_timestamp100ns != 0 &&
        event.ts100ns < state.last_event_timestamp100ns) {
        ++m_stats.out_of_order_events;
        return;
    }
    state.last_event_timestamp100ns = event.ts100ns;
    state.last_touched = sequence;
    ExpireFailures(state, event.ts100ns);

    if (status == 0) {
        if (state.round_started100ns == 0 ||
            event.ts100ns < state.round_started100ns ||
            event.ts100ns >= SaturatingAdd(state.round_started100ns,
                                            kSuccessWindow100ns) ||
            state.round_accounts.find(account) == state.round_accounts.end() ||
            state.reported_success_accounts.find(account) !=
                state.reported_success_accounts.end())
            return;

        state.reported_success_accounts.insert(account);
        event.fields["ntlm_validation_success_score"] = "70";
        event.fields["ntlm_validation_success_severity"] = "medium";
        event.fields["ntlm_validation_success_verdict"] =
            "CREDENTIAL_VALIDATION_SUCCEEDED_AFTER_FAILURE_SPRAY";
        event.fields["ntlm_validation_success_account"] = account;
        event.fields["ntlm_validation_success_failure_count"] =
            std::to_string(state.round_failure_count);
        event.fields["ntlm_validation_success_distinct_account_count"] =
            std::to_string(state.round_account_count);
        event.fields["ntlm_validation_success_window_seconds"] = "120";
        event.fields["ntlm_validation_correlation_id"] =
            state.round_correlation_id;
        event.fields["ntlm_validation_burst_timestamp_100ns"] =
            std::to_string(state.round_burst_timestamp100ns);
        event.fields["ntlm_validation_success_delay_seconds"] =
            std::to_string((event.ts100ns - state.round_burst_timestamp100ns) /
                           kTicksPerSecond);
        return;
    }

    /* Any well-formed nonzero NTSTATUS is a failed validation; the detector
     * does not infer why the provider rejected the credentials. */
    state.failures.push_back({event.ts100ns, account});
    ++state.account_counts[account];
    ++m_failure_observation_count;
    EnforceFailureObservationLimit();

    const bool thresholdMet = state.failures.size() >= kMinFailureCount &&
        state.account_counts.size() >= kMinDistinctAccounts;
    if (!thresholdMet) {
        state.threshold_active = false;
        return;
    }
    if (!state.threshold_active) {
        state.threshold_active = true;
        state.round_started100ns = event.ts100ns;
        state.round_burst_timestamp100ns = event.ts100ns;
        state.round_failure_count = state.failures.size();
        state.round_account_count = state.account_counts.size();
        state.round_correlation_id = "nrv1:" + recordKey;
        state.round_accounts.clear();
        state.reported_success_accounts.clear();
        for (const auto& entry : state.account_counts)
            state.round_accounts.insert(entry.first);
    }
    if (event.ts100ns < state.failure_cooldown_until100ns) {
        ++m_stats.failure_alerts_suppressed;
        return;
    }
    state.failure_cooldown_until100ns = SaturatingAdd(event.ts100ns,
        kFailureCooldown100ns);
    event.fields["ntlm_validation_burst_score"] = "60";
    event.fields["ntlm_validation_burst_severity"] = "medium";
    event.fields["ntlm_validation_burst_verdict"] = "FAILURE_SPRAY";
    event.fields["ntlm_validation_burst_failure_count"] =
        std::to_string(state.failures.size());
    event.fields["ntlm_validation_burst_account_count"] =
        std::to_string(state.account_counts.size());
    event.fields["ntlm_validation_burst_window_seconds"] = "60";
    event.fields["ntlm_validation_burst_cooldown_seconds"] = "300";
    event.fields["ntlm_validation_correlation_id"] =
        state.round_correlation_id;
    event.fields["ntlm_validation_burst_timestamp_100ns"] =
        std::to_string(state.round_burst_timestamp100ns);
}

} // namespace edr
