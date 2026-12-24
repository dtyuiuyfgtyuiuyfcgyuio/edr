#pragma once
#ifndef EDR_HOST_ISOLATION_RULES_H
#define EDR_HOST_ISOLATION_RULES_H

// The includer must include these first, in this order: <winsock2.h>, <ws2tcpip.h>,
// <windows.h>, <initguid.h>, <fwpmu.h>. fwpmu.h has no include guard, so including it a
// second time here would redefine every WFP type and GUID.

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace edr::host_isolation {

// Pure model shared by user/host_isolation.cpp and its tests: isolation parameters, the
// WFP block filters they compile to, and the readback comparison. Nothing here opens the
// WFP engine.

constexpr GUID kProvider = {0x88427e97, 0x418d, 0x4b4b, {0xa0, 0x21, 0x59, 0x69, 0x22, 0xec, 0x87, 0xae}};
constexpr GUID kSublayer = {0x3502594e, 0x5486, 0x4a1d, {0x98, 0x83, 0x26, 0x8c, 0xf7, 0xef, 0x5d, 0x0f}};
constexpr DWORD kPersistentBlock = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
constexpr size_t kMaxAllowedPorts = 64;

struct Layer {
    const GUID& key;
    bool ipv6;
    bool outbound;
};

constexpr Layer kLayers[] = {
    {FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, true},
    {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, false},
    {FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, true},
    {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, false}
};

struct Policy {
    std::string address;
    std::string ports;
    bool ipv6 = false;
    UINT32 ipv4Address = 0;
    FWP_BYTE_ARRAY16 ipv6Address{};
    std::vector<UINT16> allowedPorts;
    uint64_t since = 0;
};

inline bool ParsePolicy(const std::string& address, const std::string& ports,
                        Policy& policy, std::string& error) {
    error.clear();
    IN_ADDR v4{};
    IN6_ADDR v6{};
    if (address.empty() || address.size() > 45 || address.find('\0') != std::string::npos) {
        error = "management IP is invalid";
        return false;
    }
    if (InetPtonA(AF_INET, address.c_str(), &v4) == 1) {
        policy.ipv4Address = ntohl(v4.S_un.S_addr);
    } else if (InetPtonA(AF_INET6, address.c_str(), &v6) == 1) {
        policy.ipv6 = !IN6_IS_ADDR_V4MAPPED(&v6);
        if (policy.ipv6) {
            std::memcpy(policy.ipv6Address.byteArray16, &v6, sizeof(v6));
        } else {
            UINT32 mapped;
            std::memcpy(&mapped, &v6.u.Byte[12], sizeof(mapped));
            policy.ipv4Address = ntohl(mapped);
        }
    } else {
        error = "management IP is invalid";
        return false;
    }
    if (ports.size() > kMaxAllowedPorts * 6 || (!ports.empty() && ports.back() == ',')) {
        error = "invalid management port list";
        return false;
    }
    for (size_t start = 0; start < ports.size();) {
        const auto separator = ports.find(',', start);
        const auto end = separator == std::string::npos ? ports.size() : separator;
        unsigned int port = 0;
        const auto parsed = std::from_chars(ports.data() + start, ports.data() + end, port);
        if (parsed.ec != std::errc{} || parsed.ptr != ports.data() + end || port == 0 ||
            port > 65535 || policy.allowedPorts.size() == kMaxAllowedPorts) {
            error = "management ports must be at most 64 comma-separated ports from 1 to 65535";
            return false;
        }
        policy.allowedPorts.push_back(static_cast<UINT16>(port));
        start = end + 1;
    }
    std::sort(policy.allowedPorts.begin(), policy.allowedPorts.end());
    policy.allowedPorts.erase(std::unique(policy.allowedPorts.begin(), policy.allowedPorts.end()),
                              policy.allowedPorts.end());
    policy.address = address;
    policy.ports = ports;
    return true;
}

enum class Traffic { Any, NonTcp, TcpRange };

struct Rule {
    size_t layer;
    Traffic traffic;
    UINT16 first = 0;
    UINT16 last = 0;
};

// Current shape: the outbound layers (ALE_AUTH_CONNECT) block everything except loopback
// and the management address. A local-port exemption there would let any process connect
// anywhere by binding its socket to an allowed port. The legacy shape keeps that exemption
// and exists only so that hosts isolated before this change can be recognized and released.
inline std::vector<Rule> BuildRules(const Policy& policy, bool legacyOutbound = false) {
    std::vector<Rule> rules;
    for (size_t layer = 0; layer < std::size(kLayers); ++layer) {
        const bool portExemption = !kLayers[layer].outbound || legacyOutbound;
        if (policy.allowedPorts.empty() || !portExemption) {
            rules.push_back({layer, Traffic::Any});
            continue;
        }
        rules.push_back({layer, Traffic::NonTcp});
        unsigned int first = 0;
        for (const auto allowed : policy.allowedPorts) {
            if (first < allowed)
                rules.push_back({layer, Traffic::TcpRange, static_cast<UINT16>(first),
                                 static_cast<UINT16>(allowed - 1)});
            first = static_cast<unsigned int>(allowed) + 1;
        }
        if (first <= 65535)
            rules.push_back({layer, Traffic::TcpRange, static_cast<UINT16>(first), 65535});
    }
    return rules;
}

struct RuleConditions {
    std::array<FWPM_FILTER_CONDITION0, 4> conditions{};
    UINT32 count = 0;
    FWP_BYTE_ARRAY16 ipv6Address{};
    FWP_RANGE0 ports{};

    RuleConditions(const Rule& rule, const Policy& policy) : ipv6Address(policy.ipv6Address) {
        auto& flags = Append(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_NONE_SET, FWP_UINT32);
        flags.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        if (kLayers[rule.layer].ipv6 == policy.ipv6) {
            auto& remote = Append(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_NOT_EQUAL,
                policy.ipv6 ? FWP_BYTE_ARRAY16_TYPE : FWP_UINT32);
            if (policy.ipv6) remote.byteArray16 = &ipv6Address;
            else remote.uint32 = policy.ipv4Address;
        }
        if (rule.traffic == Traffic::Any) return;
        auto& protocol = Append(FWPM_CONDITION_IP_PROTOCOL,
            rule.traffic == Traffic::NonTcp ? FWP_MATCH_NOT_EQUAL : FWP_MATCH_EQUAL, FWP_UINT8);
        protocol.uint8 = IPPROTO_TCP;
        if (rule.traffic == Traffic::NonTcp) return;
        if (rule.first == rule.last) {
            Append(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, FWP_UINT16).uint16 = rule.first;
        } else {
            ports.valueLow.type = ports.valueHigh.type = FWP_UINT16;
            ports.valueLow.uint16 = rule.first;
            ports.valueHigh.uint16 = rule.last;
            Append(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_RANGE, FWP_RANGE_TYPE).rangeValue = &ports;
        }
    }

private:
    FWP_CONDITION_VALUE0& Append(const GUID& key, FWP_MATCH_TYPE match, FWP_DATA_TYPE type) {
        auto& condition = conditions[count++];
        condition.fieldKey = key;
        condition.matchType = match;
        condition.conditionValue.type = type;
        return condition.conditionValue;
    }
};

inline bool SameCondition(const FWPM_FILTER_CONDITION0& left, const FWPM_FILTER_CONDITION0& right) {
    if (left.fieldKey != right.fieldKey || left.matchType != right.matchType ||
        left.conditionValue.type != right.conditionValue.type)
        return false;
    const auto& a = left.conditionValue;
    const auto& b = right.conditionValue;
    switch (a.type) {
        case FWP_UINT8: return a.uint8 == b.uint8;
        case FWP_UINT16: return a.uint16 == b.uint16;
        case FWP_UINT32: return a.uint32 == b.uint32;
        case FWP_BYTE_ARRAY16_TYPE:
            return a.byteArray16 && b.byteArray16 &&
                std::memcmp(a.byteArray16, b.byteArray16, sizeof(FWP_BYTE_ARRAY16)) == 0;
        case FWP_RANGE_TYPE:
            return a.rangeValue && b.rangeValue &&
                a.rangeValue->valueLow.type == FWP_UINT16 && a.rangeValue->valueHigh.type == FWP_UINT16 &&
                a.rangeValue->valueLow.uint16 == b.rangeValue->valueLow.uint16 &&
                a.rangeValue->valueHigh.uint16 == b.rangeValue->valueHigh.uint16;
        default: return false;
    }
}

inline bool MatchesRule(const FWPM_FILTER0& filter, const Rule& rule, const Policy& policy) {
    if (filter.layerKey != kLayers[rule.layer].key || filter.subLayerKey != kSublayer ||
        !filter.providerKey || *filter.providerKey != kProvider ||
        filter.flags != kPersistentBlock || filter.action.type != FWP_ACTION_BLOCK)
        return false;
    const RuleConditions expected(rule, policy);
    if (filter.numFilterConditions != expected.count || !filter.filterCondition)
        return false;
    for (UINT32 i = 0; i < expected.count; ++i) {
        const auto* begin = filter.filterCondition;
        const auto* end = begin + filter.numFilterConditions;
        if (std::none_of(begin, end, [&](const auto& condition) {
                return SameCondition(condition, expected.conditions[i]);
            })) return false;
    }
    return true;
}

enum class RuleMatch { Complete, Unexpected, Missing };

// Compares the EDR-owned filters against one rule shape. Every filter must match a distinct
// expected rule and every expected rule must be present.
inline RuleMatch MatchShape(const std::vector<const FWPM_FILTER0*>& filters, const Policy& policy,
                            bool legacyOutbound, std::vector<GUID>& keys) {
    const auto expected = BuildRules(policy, legacyOutbound);
    std::vector<bool> seen(expected.size(), false);
    keys.clear();
    for (const auto* filter : filters) {
        size_t index = 0;
        while (index < expected.size() && !MatchesRule(*filter, expected[index], policy)) ++index;
        if (index == expected.size() || seen[index]) return RuleMatch::Unexpected;
        seen[index] = true;
        keys.push_back(filter->filterKey);
    }
    return keys.size() == expected.size() ? RuleMatch::Complete : RuleMatch::Missing;
}

// Readback accepts the current shape and, for hosts isolated before the outbound change,
// the legacy shape. Anything mixed, incomplete or foreign is rejected.
inline bool MatchFilters(const std::vector<const FWPM_FILTER0*>& filters, const Policy& policy,
                         std::vector<GUID>& keys, std::string& error) {
    const auto current = MatchShape(filters, policy, false, keys);
    if (current == RuleMatch::Complete) return true;
    std::vector<GUID> legacyKeys;
    if (MatchShape(filters, policy, true, legacyKeys) == RuleMatch::Complete) {
        keys = std::move(legacyKeys);
        return true;
    }
    keys.clear();
    error = current == RuleMatch::Unexpected
        ? "unexpected filter in EDR WFP policy"
        : "one or more EDR WFP filters are missing or disabled";
    return false;
}

} // namespace edr::host_isolation

#endif /* EDR_HOST_ISOLATION_RULES_H */
