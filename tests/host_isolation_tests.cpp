#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>

#include "host_isolation.h"
#include "host_isolation_rules.h"

#include <deque>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

namespace hi = edr::host_isolation;

void Check(bool condition, const char* expression, int line) {
    if (condition) return;
    // stderr is unbuffered, so the failing line survives the terminate that follows.
    const std::string message = "host isolation test failed at line " + std::to_string(line) +
        ": " + expression;
    std::cerr << message << '\n';
    throw std::runtime_error(message);
}
#define HOST_CHECK(expression) Check((expression), #expression, __LINE__)

void TestChecksRunInRelease() {
    int evaluated = 0;
    HOST_CHECK((++evaluated, true));
    if (evaluated != 1) throw std::runtime_error("host isolation checks disabled in this build");
}

void TestValidateParametersValid() {
    std::string error;
    bool ok = edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.50", "443,8080,22", error);
    HOST_CHECK(ok);
    HOST_CHECK(error.empty());

    ok = edr::HostIsolationController::ValidateIsolationParameters(
        "10.0.0.1", "443", error);
    HOST_CHECK(ok);
    HOST_CHECK(error.empty());

    HOST_CHECK(edr::HostIsolationController::ValidateIsolationParameters(
        "2001:db8::1", "65535,443,443,1", error));
    HOST_CHECK(edr::HostIsolationController::ValidateIsolationParameters(
        "::ffff:192.0.2.1", "", error));
    std::cout << "[PASS] TestValidateParametersValid\n";
}

void TestValidateParametersInvalidIp() {
    std::string error;
    bool ok = edr::HostIsolationController::ValidateIsolationParameters(
        "999.999.999.999", "443", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());

    ok = edr::HostIsolationController::ValidateIsolationParameters(
        "invalid_host", "443", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());
    HOST_CHECK(!edr::HostIsolationController::ValidateIsolationParameters(
        std::string("192.0.2.1\0bad", 13), "443", error));

    std::cout << "[PASS] TestValidateParametersInvalidIp\n";
}

void TestValidateParametersInvalidPorts() {
    std::string error;
    bool ok = edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.1", "abc", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());
    std::string overBudgetPorts = "443";
    for (int i = 0; i < 64; ++i) overBudgetPorts += ",443";
    HOST_CHECK(!edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.1", overBudgetPorts, error));

    ok = edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.1", "70000", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());

    std::cout << "[PASS] TestValidateParametersInvalidPorts\n";
}

void TestInitialState() {
    const edr::HostIsolationStatus status;
    HOST_CHECK(!status.known);
    HOST_CHECK(!status.isolated);
    HOST_CHECK(status.managementIp.empty());
    HOST_CHECK(status.allowedPorts.empty());

    std::cout << "[PASS] TestInitialState\n";
}

// One ALE classification as the block filters see it.
struct Flow {
    bool loopback = false;
    bool managementAddress = false;
    bool tcp = true;
    UINT16 localPort = 0;
    UINT16 remotePort = 0;
};

bool PortHolds(FWP_MATCH_TYPE match, const FWP_CONDITION_VALUE0& value, UINT16 port) {
    if (match == FWP_MATCH_EQUAL) return port == value.uint16;
    if (match == FWP_MATCH_RANGE)
        return value.rangeValue->valueLow.uint16 <= port &&
            port <= value.rangeValue->valueHigh.uint16;
    throw std::runtime_error("unexpected port match type in isolation block filter");
}

bool ConditionHolds(const FWPM_FILTER_CONDITION0& condition, const Flow& flow) {
    const auto& value = condition.conditionValue;
    if (condition.fieldKey == FWPM_CONDITION_FLAGS) {
        if (condition.matchType != FWP_MATCH_FLAGS_NONE_SET)
            throw std::runtime_error("unexpected flag match type in isolation block filter");
        const UINT32 set = flow.loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0;
        return (set & value.uint32) == 0;
    }
    if (condition.fieldKey == FWPM_CONDITION_IP_REMOTE_ADDRESS) {
        if (condition.matchType != FWP_MATCH_NOT_EQUAL)
            throw std::runtime_error("unexpected address match type in isolation block filter");
        return !flow.managementAddress;
    }
    if (condition.fieldKey == FWPM_CONDITION_IP_PROTOCOL) {
        const bool equal = flow.tcp == (value.uint8 == IPPROTO_TCP);
        if (condition.matchType == FWP_MATCH_EQUAL) return equal;
        if (condition.matchType == FWP_MATCH_NOT_EQUAL) return !equal;
        throw std::runtime_error("unexpected protocol match type in isolation block filter");
    }
    if (condition.fieldKey == FWPM_CONDITION_IP_LOCAL_PORT)
        return PortHolds(condition.matchType, value, flow.localPort);
    if (condition.fieldKey == FWPM_CONDITION_IP_REMOTE_PORT)
        return PortHolds(condition.matchType, value, flow.remotePort);
    throw std::runtime_error("unexpected condition in isolation block filter");
}

bool RuleBlocks(const hi::Rule& rule, const hi::Policy& policy, const Flow& flow) {
    const hi::RuleConditions conditions(rule, policy);
    for (UINT32 i = 0; i < conditions.count; ++i)
        if (!ConditionHolds(conditions.conditions[i], flow)) return false;
    return true;
}

// True when at least one block filter on the layer matches the flow.
bool Blocked(const std::vector<hi::Rule>& rules, size_t layer, const hi::Policy& policy,
             const Flow& flow) {
    for (const auto& rule : rules)
        if (rule.layer == layer && RuleBlocks(rule, policy, flow)) return true;
    return false;
}

// The management address is only exempt on a layer of its own address family.
bool ExemptByAddressOrLoopback(const Flow& flow, size_t layer, const hi::Policy& policy) {
    return flow.loopback || (flow.managementAddress && hi::kLayers[layer].ipv6 == policy.ipv6);
}

bool SameRule(const hi::Rule& left, const hi::Rule& right) {
    return left.layer == right.layer && left.traffic == right.traffic &&
        left.first == right.first && left.last == right.last;
}

bool LayerRulesEqual(const std::vector<hi::Rule>& left, const std::vector<hi::Rule>& right,
                     size_t layer) {
    for (const auto& rule : left) {
        if (rule.layer != layer) continue;
        if (std::none_of(right.begin(), right.end(), [&](const hi::Rule& candidate) {
                return candidate.layer == layer && SameRule(candidate, rule);
            })) return false;
    }
    return std::count_if(left.begin(), left.end(), [&](const hi::Rule& rule) { return rule.layer == layer; }) ==
        std::count_if(right.begin(), right.end(), [&](const hi::Rule& rule) { return rule.layer == layer; });
}

constexpr UINT16 kSamplePorts[] = {0, 80, 443, 3389, 5985, 49152, 65535};

// Counterexample for the outbound bypass: a process bound to an allowed local port must not
// reach any other destination, whatever its local or remote port.
void TestOutboundLayersExemptOnlyLoopbackAndManagement() {
    hi::Policy policy;
    std::string error;
    HOST_CHECK(hi::ParsePolicy("192.0.2.10", "3389,443,5985", policy, error));
    const auto rules = hi::BuildRules(policy);
    size_t outboundRules = 0;
    for (size_t layer = 0; layer < std::size(hi::kLayers); ++layer) {
        if (!hi::kLayers[layer].outbound) continue;
        for (const auto& rule : rules) {
            if (rule.layer != layer) continue;
            ++outboundRules;
            HOST_CHECK(rule.traffic == hi::Traffic::Any);
            const hi::RuleConditions conditions(rule, policy);
            for (UINT32 i = 0; i < conditions.count; ++i) {
                HOST_CHECK(conditions.conditions[i].fieldKey != FWPM_CONDITION_IP_LOCAL_PORT);
                HOST_CHECK(conditions.conditions[i].fieldKey != FWPM_CONDITION_IP_REMOTE_PORT);
            }
        }
        for (const bool loopback : {false, true})
            for (const bool management : {false, true})
                for (const bool tcp : {false, true})
                    for (const auto local : kSamplePorts)
                        for (const auto remote : kSamplePorts) {
                            const Flow flow{loopback, management, tcp, local, remote};
                            HOST_CHECK(Blocked(rules, layer, policy, flow) ==
                                       !ExemptByAddressOrLoopback(flow, layer, policy));
                        }
    }
    HOST_CHECK(outboundRules == 2);
    std::cout << "[PASS] TestOutboundLayersExemptOnlyLoopbackAndManagement\n";
}

void TestInboundLayersKeepLocalPortExemption() {
    hi::Policy policy;
    std::string error;
    HOST_CHECK(hi::ParsePolicy("192.0.2.10", "3389,443,5985", policy, error));
    const auto rules = hi::BuildRules(policy);
    for (size_t layer = 0; layer < std::size(hi::kLayers); ++layer) {
        if (hi::kLayers[layer].outbound) continue;
        for (const bool loopback : {false, true})
            for (const bool management : {false, true})
                for (const bool tcp : {false, true})
                    for (const auto local : kSamplePorts) {
                        const Flow flow{loopback, management, tcp, local, 443};
                        const bool allowed = tcp && (local == 3389 || local == 443 || local == 5985);
                        HOST_CHECK(Blocked(rules, layer, policy, flow) ==
                                   !(allowed || ExemptByAddressOrLoopback(flow, layer, policy)));
                    }
    }
    std::cout << "[PASS] TestInboundLayersKeepLocalPortExemption\n";
}

// An IPv6 management address is not exempt on the IPv4 layers, and the other way round.
void TestManagementAddressExemptionFollowsAddressFamily() {
    for (const char* address : {"192.0.2.10", "2001:db8::1"}) {
        hi::Policy policy;
        std::string error;
        HOST_CHECK(hi::ParsePolicy(address, "443", policy, error));
        const auto rules = hi::BuildRules(policy);
        for (size_t layer = 0; layer < std::size(hi::kLayers); ++layer) {
            const Flow toManagement{false, true, true, 49152, 443};
            HOST_CHECK(Blocked(rules, layer, policy, toManagement) ==
                       (hi::kLayers[layer].ipv6 != policy.ipv6));
            const Flow elsewhere{false, false, true, 443, 443};
            HOST_CHECK(Blocked(rules, layer, policy, elsewhere) ==
                       (hi::kLayers[layer].outbound || policy.allowedPorts.empty()));
        }
    }
    std::cout << "[PASS] TestManagementAddressExemptionFollowsAddressFamily\n";
}

void TestLegacyOutboundShapeIsReadableButNeverBuilt() {
    hi::Policy policy;
    std::string error;
    HOST_CHECK(hi::ParsePolicy("192.0.2.10", "3389,443,5985", policy, error));
    const auto current = hi::BuildRules(policy);
    const auto legacy = hi::BuildRules(policy, true);
    // The legacy outbound filters exempted a local port in the allowed list, so a process
    // bound to 3389 could reach any destination. The current shape blocks it.
    const Flow boundToAllowedPort{false, false, true, 3389, 443};
    const Flow boundToOtherPort{false, false, true, 49152, 443};
    for (size_t layer = 0; layer < std::size(hi::kLayers); ++layer) {
        if (hi::kLayers[layer].outbound) {
            HOST_CHECK(!Blocked(legacy, layer, policy, boundToAllowedPort));
            HOST_CHECK(Blocked(legacy, layer, policy, boundToOtherPort));
            HOST_CHECK(Blocked(current, layer, policy, boundToAllowedPort));
            HOST_CHECK(Blocked(current, layer, policy, boundToOtherPort));
            HOST_CHECK(!LayerRulesEqual(current, legacy, layer));
        } else {
            HOST_CHECK(LayerRulesEqual(current, legacy, layer));
        }
    }
    std::cout << "[PASS] TestLegacyOutboundShapeIsReadableButNeverBuilt\n";
}

// Filters as the engine returns them, built from the same conditions AddPolicy submits.
struct SyntheticFilters {
    GUID providerKey = hi::kProvider;
    GUID nextKey{};
    std::deque<hi::RuleConditions> storage;
    // Deques keep element addresses stable, so the pointers handed to MatchFilters stay valid.
    std::deque<FWPM_FILTER0> filters;
    std::vector<const FWPM_FILTER0*> pointers;

    void Add(const hi::Rule& rule, const hi::Policy& policy) {
        storage.emplace_back(rule, policy);
        ++nextKey.Data1;
        FWPM_FILTER0 filter{};
        filter.filterKey = nextKey;
        filter.layerKey = hi::kLayers[rule.layer].key;
        filter.subLayerKey = hi::kSublayer;
        filter.providerKey = &providerKey;
        filter.flags = hi::kPersistentBlock;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.numFilterConditions = storage.back().count;
        filter.filterCondition = storage.back().conditions.data();
        filters.push_back(filter);
        pointers.push_back(&filters.back());
    }

    void AddAll(const std::vector<hi::Rule>& rules, const hi::Policy& policy, size_t skip = std::string::npos) {
        for (size_t i = 0; i < rules.size(); ++i) {
            if (i != skip) Add(rules[i], policy);
        }
    }
};

void TestReadbackAcceptsOnlyCompleteShapes() {
    hi::Policy policy;
    std::string error;
    HOST_CHECK(hi::ParsePolicy("192.0.2.10", "3389,443,5985", policy, error));
    const auto current = hi::BuildRules(policy);
    const auto legacy = hi::BuildRules(policy, true);
    HOST_CHECK(legacy.size() > current.size());
    std::vector<GUID> keys;

    SyntheticFilters fresh;
    fresh.AddAll(current, policy);
    HOST_CHECK(hi::MatchFilters(fresh.pointers, policy, keys, error));
    HOST_CHECK(error.empty());
    HOST_CHECK(keys.size() == current.size());

    // A host isolated before the outbound change is still recognized, so it can be released.
    SyntheticFilters before;
    before.AddAll(legacy, policy);
    HOST_CHECK(hi::MatchFilters(before.pointers, policy, keys, error));
    HOST_CHECK(error.empty());
    HOST_CHECK(keys.size() == legacy.size());

    SyntheticFilters shortCurrent;
    shortCurrent.AddAll(current, policy, current.size() - 1);
    HOST_CHECK(!hi::MatchFilters(shortCurrent.pointers, policy, keys, error));
    HOST_CHECK(error == "one or more EDR WFP filters are missing or disabled");
    HOST_CHECK(keys.empty());

    SyntheticFilters shortLegacy;
    shortLegacy.AddAll(legacy, policy, legacy.size() - 1);
    HOST_CHECK(!hi::MatchFilters(shortLegacy.pointers, policy, keys, error));
    HOST_CHECK(error == "unexpected filter in EDR WFP policy");

    // Half legacy, half current is neither shape.
    SyntheticFilters mixed;
    for (const auto& rule : legacy)
        if (rule.layer == 0) mixed.Add(rule, policy);
    for (const auto& rule : current)
        if (rule.layer != 0) mixed.Add(rule, policy);
    HOST_CHECK(!hi::MatchFilters(mixed.pointers, policy, keys, error));
    HOST_CHECK(!error.empty());

    SyntheticFilters duplicated;
    duplicated.AddAll(current, policy);
    duplicated.Add(current.front(), policy);
    HOST_CHECK(!hi::MatchFilters(duplicated.pointers, policy, keys, error));
    HOST_CHECK(error == "unexpected filter in EDR WFP policy");

    // A filter that is no longer a persistent block is not accepted as part of the policy.
    SyntheticFilters tampered;
    tampered.AddAll(current, policy);
    tampered.filters.back().flags = 0;
    HOST_CHECK(!hi::MatchFilters(tampered.pointers, policy, keys, error));

    // Without allowed ports the two shapes are the same four rules.
    hi::Policy blankPolicy;
    HOST_CHECK(hi::ParsePolicy("192.0.2.10", "", blankPolicy, error));
    HOST_CHECK(hi::BuildRules(blankPolicy).size() == 4);
    HOST_CHECK(hi::BuildRules(blankPolicy, true).size() == 4);
    SyntheticFilters blank;
    blank.AddAll(hi::BuildRules(blankPolicy), blankPolicy);
    HOST_CHECK(hi::MatchFilters(blank.pointers, blankPolicy, keys, error));
    HOST_CHECK(keys.size() == 4);
    for (const auto& rule : hi::BuildRules(blankPolicy))
        for (const bool tcp : {false, true})
            HOST_CHECK(Blocked(hi::BuildRules(blankPolicy), rule.layer, blankPolicy,
                               Flow{false, false, tcp, 443, 443}));

    std::cout << "[PASS] TestReadbackAcceptsOnlyCompleteShapes\n";
}

} // namespace

int main() {
    TestChecksRunInRelease();
    TestValidateParametersValid();
    TestValidateParametersInvalidIp();
    TestValidateParametersInvalidPorts();
    TestInitialState();
    TestOutboundLayersExemptOnlyLoopbackAndManagement();
    TestInboundLayersKeepLocalPortExemption();
    TestManagementAddressExemptionFollowsAddressFamily();
    TestLegacyOutboundShapeIsReadableButNeverBuilt();
    TestReadbackAcceptsOnlyCompleteShapes();
    std::cout << "All host_isolation tests passed.\n";
    return 0;
}
