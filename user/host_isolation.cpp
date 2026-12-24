#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <netfw.h>
#include <wrl/client.h>

#include "host_isolation.h"
#include "host_isolation_rules.h"
#include "json_lite.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace edr {

using host_isolation::Policy;

namespace {

using namespace host_isolation;

constexpr size_t kMaxReadbackFilters = 32768;
constexpr uint64_t kMaxSafeMillis = 9007199254740991ULL;
wchar_t kIsolationName[] = L"EDR host isolation";

uint64_t UnixMillis() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(
        system_clock::now().time_since_epoch()).count());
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
    // Enumerated filter arrays stay alive until matching completes: MatchFilters reads the
    // condition pointers inside them.
    std::vector<std::unique_ptr<FWPM_FILTER0*, WfpDeleter>> batches;
    std::vector<const FWPM_FILTER0*> owned;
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
            owned.push_back(&filter);
        }
        batches.push_back(std::move(filterOwner));
    }
    const Policy shape = present ? policy : Policy{};
    if (!MatchFilters(owned, shape, keys, error)) return false;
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
    // New isolation always uses the current shape; the legacy shape is readback-only.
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
    return host_isolation::ParsePolicy(managementIp, allowedPorts, policy, error);
}

HostIsolationChange HostIsolationController::EnableIsolation(const std::string& managementIp,
                                                              const std::string& allowedPorts,
                                                              std::string& error) {
    std::lock_guard<std::mutex> guard(m_mutex);
    Policy policy;
    if (!host_isolation::ParsePolicy(managementIp, allowedPorts, policy, error)) return HostIsolationChange::Rejected;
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
