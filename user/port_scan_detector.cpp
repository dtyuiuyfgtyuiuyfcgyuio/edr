/*
 * port_scan_detector.cpp - See port_scan_detector.h.
 *
 * Per (pid, image basename) key, distinct destination ports are counted
 * per destination IP in a rolling window. When any IP reaches
 * minDistinctPorts, the current event is stamped with:
 *   port_scan_score         = min(100, portCount * 4)
 *   port_scan_port_count    = distinct ports on that IP
 *   port_scan_target        = the scanned destination IP
 *   port_scan_sample_ports  = first 8 port numbers, comma-separated
 *   port_scan_window_seconds
 *
 * Loopback destinations and port 0 are excluded. Each destination is flagged
 * once per active episode; it rearms when fewer than the threshold's ports
 * remain in the rolling window. Global event-time watermarking accepts
 * in-window out-of-order samples without backdating observations.
 */
#include "port_scan_detector.h"
#include "observation_identity.h"
#include "config.h"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

namespace edr {
namespace {

constexpr uint64_t kFiletimeTicksPerSecond = 10000000ULL;
constexpr size_t kMaxDestsPerKey = 256;
constexpr size_t kSamplePortLimit = 8;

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

bool ParsePort(const std::string& value, uint16_t& port) {
    if (value.empty() || value.size() > 5) return false;
    unsigned long parsed = 0;
    for (char c : value) {
        if (c < '0' || c > '9') return false;
        parsed = parsed * 10u + static_cast<unsigned long>(c - '0');
        if (parsed > 65535ul) return false;
    }
    if (parsed == 0ul) return false;
    port = static_cast<uint16_t>(parsed);
    return true;
}

bool IsLoopback(const std::string& ip) {
    if (ip.empty() || ip == "0.0.0.0" || ip == "::" || ip == "::1")
        return true;
    if (ip.size() >= 4 && ip.compare(0, 4, "127.") == 0) return true;
    return false;
}

std::string JoinPorts(const std::map<uint16_t, uint64_t>& ports, size_t limit) {
    std::string result;
    size_t n = 0;
    for (const auto& entry : ports) {
        if (n >= limit) break;
        if (!result.empty()) result += ',';
        result += std::to_string(entry.first);
        ++n;
    }
    return result;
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

PortScanDetector::PortScanDetector(bool enabled, uint32_t windowSeconds,
                                   size_t stateCapacity,
                                   uint32_t minDistinctPorts)
    : m_enabled(enabled),
      m_window100ns(static_cast<uint64_t>(windowSeconds) *
                    kFiletimeTicksPerSecond),
      m_windowSeconds(windowSeconds),
      m_stateCapacity(std::max<size_t>(1, stateCapacity)),
      m_minDistinctPorts(minDistinctPorts) {}

bool PortScanDetector::Inspects(uint16_t type) {
    return type == EDR_EVT_NET_CONNECT;
}

void PortScanDetector::PurgeExpired(uint64_t now100ns) {
    for (auto it = m_keys.begin(); it != m_keys.end();) {
        KeyState& state = it->second;
        for (auto dest = state.dests.begin(); dest != state.dests.end();) {
            DestState& destination = dest->second;
            for (auto port = destination.portTimes100ns.begin();
                 port != destination.portTimes100ns.end();) {
                if (now100ns >= port->second &&
                    now100ns - port->second > m_window100ns)
                    port = destination.portTimes100ns.erase(port);
                else
                    ++port;
            }
            if (destination.portTimes100ns.size() < m_minDistinctPorts)
                destination.flagged = false;
            if (destination.portTimes100ns.empty())
                dest = state.dests.erase(dest);
            else
                ++dest;
        }
        if (state.dests.empty())
            it = m_keys.erase(it);
        else
            ++it;
    }
}

void PortScanDetector::WriteState(Event& event, const std::string& targetIp,
                                  const DestState& dest) {
    const uint32_t count = static_cast<uint32_t>(dest.portTimes100ns.size());
    event.fields[field::kPortScanScore] =
        std::to_string(std::min(100u, count * 4u));
    event.fields[field::kPortScanPortCount] = std::to_string(count);
    event.fields[field::kPortScanTarget] = targetIp;
    event.fields[field::kPortScanSamplePorts] =
        JoinPorts(dest.portTimes100ns, kSamplePortLimit);
    event.fields[field::kPortScanWindowSeconds] =
        std::to_string(m_windowSeconds);
}

void PortScanDetector::Enrich(Event& event) {
    if (!m_enabled || !Inspects(event.type) || event.pid == 0) return;

    const std::string ip = FieldValue(event, field::kDstIp);
    uint16_t port = 0;
    if (IsLoopback(ip) ||
        !ParsePort(FieldValue(event, field::kDstPort), port))
        return;

    const uint64_t eventTime = EventTime(event);
    if (m_watermark100ns != 0 && eventTime < m_watermark100ns &&
        m_watermark100ns - eventTime > m_window100ns) return;
    m_watermark100ns = std::max(m_watermark100ns, eventTime);
    PurgeExpired(m_watermark100ns);

    const std::string image = BaseName(FieldValue(event, field::kImage));
    const std::string key = ObservationIdentity(event, image);

    KeyState& state = m_keys[key];
    auto destination = state.dests.find(ip);
    if (destination == state.dests.end()) {
        if (state.dests.size() >= kMaxDestsPerKey) {
            auto oldest = std::min_element(state.dests.begin(), state.dests.end(),
                [](const auto& left, const auto& right) {
                    return left.second.lastSeen100ns < right.second.lastSeen100ns;
                });
            if (oldest != state.dests.end()) state.dests.erase(oldest);
        }
        destination = state.dests.emplace(ip, DestState{}).first;
    }
    DestState& dest = destination->second;
    auto observation = dest.portTimes100ns.find(port);
    if (observation == dest.portTimes100ns.end()) {
        if (dest.portTimes100ns.size() >= kPortScanMaxPortsPerDest) {
            auto oldest = std::min_element(dest.portTimes100ns.begin(),
                dest.portTimes100ns.end(), [](const auto& left,
                                               const auto& right) {
                    return left.second < right.second;
                });
            if (oldest != dest.portTimes100ns.end() && eventTime > oldest->second)
                dest.portTimes100ns.erase(oldest);
            else
                return;
        }
        dest.portTimes100ns.emplace(port, eventTime);
    } else {
        observation->second = std::max(observation->second, eventTime);
    }
    dest.lastSeen100ns = std::max(dest.lastSeen100ns, eventTime);
    state.lastSeen100ns = std::max(state.lastSeen100ns, eventTime);

    const auto count = static_cast<uint32_t>(dest.portTimes100ns.size());
    if (!dest.flagged && count >= m_minDistinctPorts) {
        dest.flagged = true;
        WriteState(event, ip, dest);
    }

    EvictOldest(m_keys, m_stateCapacity);
}

} // namespace edr
