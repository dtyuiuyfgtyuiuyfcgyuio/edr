#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <netfw.h>
#include <wrl/client.h>

#include "host_isolation.h"
#include "json_lite.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstring>
#include <memory>
#include <string_view>
#include <vector>

namespace edr {
namespace {

const GUID kProvider = {0x88427e97, 0x418d, 0x4b4b, {0xa0, 0x21, 0x59, 0x69, 0x22, 0xec, 0x87, 0xae}};
const GUID kSublayer = {0x3502594e, 0x5486, 0x4a1d, {0x98, 0x83, 0x26, 0x8c, 0xf7, 0xef, 0x5d, 0x0f}};
constexpr DWORD kPersistentBlock = FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
constexpr size_t kMaxAllowedPorts = 64;
constexpr size_t kMaxReadbackFilters = 32768;
constexpr uint64_t kMaxSafeMillis = 9007199254740991ULL;
wchar_t kIsolationName[] = L"EDR host isolation";

struct Layer {
    const GUID& key;
    bool ipv6;
};
const Layer kLayers[] = {
    {FWPM_LAYER_ALE_AUTH_CONNECT_V4, false},
    {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false},
    {FWPM_LAYER_ALE_AUTH_CONNECT_V6, true},
    {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true}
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

uint64_t UnixMillis() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(
        system_clock::now().time_since_epoch()).count());
}

bool ParsePolicy(const std::string& address, const std::string& ports,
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

std::string SerializePolicy(const Policy& policy) {
    return "edr-isolation-v1\n" + policy.address + "\n" + policy.ports + "\n" +
        std::to_string(policy.since);
}

bool DeserializePolicy(const FWP_BYTE_BLOB& data, Policy& policy) {
    if (!data.data || data.size == 0 || data.size > 512) return false;
    std::string_view encoded(reinterpret_cast<const char*>(data.data), data.size);
    constexpr std::string_view version = "edr-isolation-v1\n";
    if (encoded.substr(0, version.size()) != version) return false;
    encoded.remove_prefix(version.size());
    const auto first = encoded.find('\n');
    if (first == encoded.npos) return false;
    const auto second = encoded.find('\n', first + 1);
    if (second == encoded.npos) return false;
    std::string error;
    if (!ParsePolicy(std::string(encoded.substr(0, first)),
                     std::string(encoded.substr(first + 1, second - first - 1)), policy, error))
        return false;
    const auto time = encoded.substr(second + 1);
    const auto parsed = std::from_chars(time.data(), time.data() + time.size(), policy.since);
    return parsed.ec == std::errc{} && parsed.ptr == time.data() + time.size() &&
        policy.since > 0 && policy.since <= kMaxSafeMillis;
}

enum class Traffic { Any, NonTcp, TcpRange };
struct Rule {
    size_t layer;
    Traffic traffic;
    UINT16 first = 0;
    UINT16 last = 0;
};

std::vector<Rule> BuildRules(const Policy& policy) {
    std::vector<Rule> rules;
    for (size_t layer = 0; layer < std::size(kLayers); ++layer) {
        if (policy.allowedPorts.empty()) {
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

bool SameCondition(const FWPM_FILTER_CONDITION0& left, const FWPM_FILTER_CONDITION0& right) {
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

bool MatchesRule(const FWPM_FILTER0& filter, const Rule& rule, const Policy& policy) {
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

struct WfpDeleter {
    void operator()(void* pointer) const { FwpmFreeMemory0(&pointer); }
};
struct Engine {
    HANDLE handle = nullptr;
    ~Engine() { if (handle) FwpmEngineClose0(handle); }
};
struct Transaction {
    HANDLE engine;
    bool pending = false;
    ~Transaction() { if (pending) FwpmTransactionAbort0(engine); }
};
struct FilterEnumeration {
    HANDLE engine;
    HANDLE enumeration = nullptr;
    ~FilterEnumeration() { if (enumeration) FwpmFilterDestroyEnumHandle0(engine, enumeration); }
};
struct ComApartment {
    HRESULT result = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    ~ComApartment() { if (SUCCEEDED(result)) CoUninitialize(); }
};

bool WinResult(DWORD result, const char* operation, std::string& error) {
    if (result == ERROR_SUCCESS) return true;
    error = std::string(operation) + " failed (" + std::to_string(result) + ")";
    return false;
}

bool CheckLegacyRules(std::string& error) {
    ComApartment apartment;
    if (FAILED(apartment.result) && apartment.result != RPC_E_CHANGED_MODE)
        return WinResult(apartment.result, "initializing firewall COM", error);
    using Microsoft::WRL::ComPtr;
    ComPtr<INetFwPolicy2> policy;
    HRESULT result = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                      IID_PPV_ARGS(policy.GetAddressOf()));
    if (FAILED(result)) return WinResult(result, "opening Windows Firewall policy", error);
    ComPtr<INetFwRules> rules;
    result = policy->get_Rules(rules.GetAddressOf());
    if (FAILED(result)) return WinResult(result, "opening Windows Firewall rules", error);
    ComPtr<IUnknown> entries;
    result = rules->get__NewEnum(entries.GetAddressOf());
    if (FAILED(result)) return WinResult(result, "enumerating Windows Firewall rules", error);
    ComPtr<IEnumVARIANT> iterator;
    result = entries.As(&iterator);
    if (FAILED(result)) return WinResult(result, "reading Windows Firewall enumerator", error);
    constexpr const wchar_t* legacy[] = {
        L"EDR-Isolation-Allow-Management-In", L"EDR-Isolation-Allow-Management-Out",
        L"EDR-Isolation-Allow-Ports-In", L"EDR-Isolation-Allow-Ports-Out",
        L"EDR-Isolation-Block-All-In", L"EDR-Isolation-Block-All-Out"
    };
    for (size_t i = 0; i < kMaxReadbackFilters; ++i) {
        VARIANT entry;
        VariantInit(&entry);
        result = iterator->Next(1, &entry, nullptr);
        if (result != S_OK) {
            VariantClear(&entry);
            return result == S_FALSE || WinResult(result, "reading Windows Firewall rules", error);
        }
        ComPtr<INetFwRule> rule;
        IUnknown* object = entry.vt == VT_DISPATCH ? entry.pdispVal :
            entry.vt == VT_UNKNOWN ? entry.punkVal : nullptr;
        result = object ? object->QueryInterface(IID_PPV_ARGS(rule.GetAddressOf())) : E_UNEXPECTED;
        VariantClear(&entry);
        if (FAILED(result)) return WinResult(result, "reading Windows Firewall rule", error);
        BSTR name = nullptr;
        result = rule->get_Name(&name);
        if (FAILED(result)) return WinResult(result, "reading Windows Firewall rule name", error);
        const bool found = name && std::any_of(std::begin(legacy), std::end(legacy),
            [&](const auto* expected) { return _wcsicmp(expected, name) == 0; });
        SysFreeString(name);
        if (found) {
            error = "legacy EDR isolation rules require explicit administrator migration";
            return false;
        }
    }
    error = "Windows Firewall rule readback exceeds its budget";
    return false;
}

bool ReadPolicy(HANDLE engine, Policy& policy, bool& isolated, std::vector<GUID>& keys,
                std::string& error) {
    FWPM_PROVIDER0* provider = nullptr;
    FWPM_SUBLAYER0* sublayer = nullptr;
    const DWORD providerResult = FwpmProviderGetByKey0(engine, &kProvider, &provider);
    std::unique_ptr<FWPM_PROVIDER0, WfpDeleter> providerOwner(provider);
    const DWORD sublayerResult = FwpmSubLayerGetByKey0(engine, &kSublayer, &sublayer);
    std::unique_ptr<FWPM_SUBLAYER0, WfpDeleter> sublayerOwner(sublayer);
    const bool present = providerResult == ERROR_SUCCESS && sublayerResult == ERROR_SUCCESS;
    const bool absent = providerResult == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND) &&
        sublayerResult == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND);
    if (!present && !absent) {
        error = "incomplete or inaccessible EDR WFP policy";
        return false;
    }
    if (present && (!provider || !sublayer || provider->flags != FWPM_PROVIDER_FLAG_PERSISTENT ||
        sublayer->flags != FWPM_SUBLAYER_FLAG_PERSISTENT || !sublayer->providerKey ||
        *sublayer->providerKey != kProvider || !DeserializePolicy(provider->providerData, policy))) {
        error = "invalid EDR WFP policy metadata";
        return false;
    }
    const auto expected = present ? BuildRules(policy) : std::vector<Rule>{};
    std::vector<bool> seen(expected.size(), false);
    FilterEnumeration enumeration{engine};
    if (!WinResult(FwpmFilterCreateEnumHandle0(engine, nullptr, &enumeration.enumeration),
                   "enumerating WFP filters", error)) return false;
    for (size_t inspected = 0; ; ) {
        FWPM_FILTER0** filters = nullptr;
        UINT32 count = 0;
        const auto result = FwpmFilterEnum0(engine, enumeration.enumeration, 128, &filters, &count);
        std::unique_ptr<FWPM_FILTER0*, WfpDeleter> filterOwner(filters);
        if (!WinResult(result, "reading WFP filters", error)) return false;
        if (count == 0) break;
        inspected += count;
        if (inspected > kMaxReadbackFilters) {
            error = "WFP filter readback exceeds its budget";
            return false;
        }
        for (UINT32 i = 0; i < count; ++i) {
            const auto& filter = *filters[i];
            if (filter.subLayerKey != kSublayer && (!filter.providerKey || *filter.providerKey != kProvider))
                continue;
            size_t index = 0;
            while (index < expected.size() && !MatchesRule(filter, expected[index], policy)) ++index;
            if (index == expected.size() || seen[index]) {
                error = "unexpected filter in EDR WFP policy";
                return false;
            }
            seen[index] = true;
            keys.push_back(filter.filterKey);
        }
    }
    if (keys.size() != expected.size()) {
        error = "one or more EDR WFP filters are missing or disabled";
        return false;
    }
    isolated = present;
    return true;
}

bool AddPolicy(HANDLE engine, Policy& policy, std::string& error) {
    policy.since = UnixMillis();
    const auto metadata = SerializePolicy(policy);
    FWPM_PROVIDER0 provider{};
    provider.providerKey = kProvider;
    provider.displayData.name = kIsolationName;
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    provider.providerData = {static_cast<UINT32>(metadata.size()),
        reinterpret_cast<UINT8*>(const_cast<char*>(metadata.data()))};
    if (!WinResult(FwpmProviderAdd0(engine, &provider, nullptr), "creating EDR WFP provider", error))
        return false;
    FWPM_SUBLAYER0 sublayer{};
    sublayer.subLayerKey = kSublayer;
    sublayer.displayData.name = kIsolationName;
    sublayer.providerKey = &provider.providerKey;
    sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sublayer.weight = 0xffff;
    if (!WinResult(FwpmSubLayerAdd0(engine, &sublayer, nullptr), "creating EDR WFP sublayer", error))
        return false;
    for (const auto& rule : BuildRules(policy)) {
        RuleConditions conditions(rule, policy);
        FWPM_FILTER0 filter{};
        filter.layerKey = kLayers[rule.layer].key;
        filter.subLayerKey = kSublayer;
        filter.providerKey = &provider.providerKey;
        filter.displayData.name = kIsolationName;
        filter.flags = kPersistentBlock;
        filter.action.type = FWP_ACTION_BLOCK;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = conditions.count;
        filter.filterCondition = conditions.conditions.data();
        if (!WinResult(FwpmFilterAdd0(engine, &filter, nullptr, nullptr), "adding EDR WFP block", error))
            return false;
    }
    return true;
}

bool RemovePolicy(HANDLE engine, const std::vector<GUID>& keys, std::string& error) {
    for (const auto& key : keys) {
        if (!WinResult(FwpmFilterDeleteByKey0(engine, &key), "deleting EDR WFP block", error))
            return false;
    }
    return WinResult(FwpmSubLayerDeleteByKey0(engine, &kSublayer), "deleting EDR WFP sublayer", error) &&
        WinResult(FwpmProviderDeleteByKey0(engine, &kProvider), "deleting EDR WFP provider", error);
}

bool OpenEngine(Engine& engine, std::string& error) {
    return WinResult(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine.handle),
                     "opening WFP", error);
}

bool QueryPolicy(HANDLE engine, Policy& policy, bool& isolated, std::string& error) {
    Transaction transaction{engine};
    if (!WinResult(FwpmTransactionBegin0(engine, FWPM_TXN_READ_ONLY), "starting WFP readback", error))
        return false;
    transaction.pending = true;
    std::vector<GUID> keys;
    return ReadPolicy(engine, policy, isolated, keys, error);
}

HostIsolationChange ChangePolicy(Policy* requested, std::string& error) {
    error.clear();
    Engine engine;
    if (!CheckLegacyRules(error) || !OpenEngine(engine, error)) return HostIsolationChange::Rejected;
    Transaction transaction{engine.handle};
    if (!WinResult(FwpmTransactionBegin0(engine.handle, 0), "starting WFP transaction", error))
        return HostIsolationChange::Rejected;
    transaction.pending = true;
    Policy previous;
    bool isolated = false;
    std::vector<GUID> keys;
    if (!ReadPolicy(engine.handle, previous, isolated, keys, error)) return HostIsolationChange::Rejected;
    if (requested && isolated) {
        error = "host is already isolated";
        return HostIsolationChange::Rejected;
    }
    if (!requested && !isolated) {
        error = "host is not isolated";
        return HostIsolationChange::Rejected;
    }
    if (requested ? !AddPolicy(engine.handle, *requested, error)
                  : !RemovePolicy(engine.handle, keys, error)) return HostIsolationChange::Rejected;
    if (!WinResult(FwpmTransactionCommit0(engine.handle), "committing WFP policy", error))
        return HostIsolationChange::Unknown;
    transaction.pending = false;
    Policy actual;
    if (!QueryPolicy(engine.handle, actual, isolated, error) || !CheckLegacyRules(error))
        return HostIsolationChange::Unknown;
    if (isolated != (requested != nullptr) ||
        (requested && SerializePolicy(actual) != SerializePolicy(*requested))) {
        error = "committed WFP isolation state could not be confirmed";
        return HostIsolationChange::Unknown;
    }
    return HostIsolationChange::Confirmed;
}

} // namespace

bool HostIsolationController::ValidateIsolationParameters(const std::string& managementIp,
                                                         const std::string& allowedPorts,
                                                         std::string& error) {
    Policy policy;
    return ParsePolicy(managementIp, allowedPorts, policy, error);
}

HostIsolationChange HostIsolationController::EnableIsolation(const std::string& managementIp,
                                                              const std::string& allowedPorts,
                                                              std::string& error) {
    std::lock_guard<std::mutex> guard(m_mutex);
    Policy policy;
    if (!ParsePolicy(managementIp, allowedPorts, policy, error)) return HostIsolationChange::Rejected;
    return ChangePolicy(&policy, error);
}

HostIsolationChange HostIsolationController::DisableIsolation(std::string& error) {
    std::lock_guard<std::mutex> guard(m_mutex);
    return ChangePolicy(nullptr, error);
}

HostIsolationStatus HostIsolationController::GetStatus() const {
    std::lock_guard<std::mutex> guard(m_mutex);
    HostIsolationStatus status;
    Engine engine;
    Policy policy;
    bool isolated = false;
    if (!CheckLegacyRules(status.error) || !OpenEngine(engine, status.error) ||
        !QueryPolicy(engine.handle, policy, isolated, status.error)) return status;
    status.known = true;
    status.isolated = isolated;
    if (isolated) {
        status.managementIp = policy.address;
        status.allowedPorts = policy.ports;
        status.isolatedSinceMs = policy.since;
        const auto now = UnixMillis();
        status.elapsedMs = now > policy.since ? now - policy.since : 0;
    }
    return status;
}

std::string HostIsolationController::GetStatusJson() const {
    const auto status = GetStatus();
    if (!status.known)
        return "{\"state\":\"unknown\",\"isolated\":null,\"error\":\"" + jsonlite::escape(status.error) + "\"}";
    if (!status.isolated) return "{\"state\":\"restored\",\"isolated\":false}";
    return "{\"state\":\"isolated\",\"isolated\":true,\"managementIp\":\"" +
        jsonlite::escape(status.managementIp) + "\",\"allowedPorts\":\"" + jsonlite::escape(status.allowedPorts) +
        "\",\"isolatedSinceMs\":" + std::to_string(status.isolatedSinceMs) +
        ",\"elapsedMs\":" + std::to_string(status.elapsedMs) + "}";
}

} // namespace edr
