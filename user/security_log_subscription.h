#ifndef EDR_SECURITY_LOG_SUBSCRIPTION_H
#define EDR_SECURITY_LOG_SUBSCRIPTION_H

#include <array>
#include <cstdint>
#include <string>

namespace edr {

/* Keep the subscription contract reviewable and test it against every parser
 * ID. A parser-only event is otherwise invisible on the live collector path. */
inline constexpr std::array<uint16_t, 26> kSecurityLogEventIds = {
    1100, 1102, 1104, 4616, 4624, 4625, 4648, 4662, 4672, 4697, 4698, 4702, 4719,
    4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4740, 4756, 4768,
    4769, 4776
};

inline const std::wstring& SecurityLogSubscriptionQuery() {
    static const std::wstring query = [] {
        // EvtSubscribe requires a structured query beyond 20 XPath expressions.
        // Keep each selector small as the supported ID list grows.
        std::wstring value = L"<QueryList><Query Id=\"0\" Path=\"Security\">";
        constexpr size_t idsPerSelector = 10;
        for (size_t first = 0; first < kSecurityLogEventIds.size(); first += idsPerSelector) {
            value += L"<Select Path=\"Security\">*[System[(";
            bool hasId = false;
            for (size_t i = first; i < first + idsPerSelector && i < kSecurityLogEventIds.size(); ++i) {
                // 4662 has a separate bounded source filter below: general AD
                // property-read auditing must not flood the agent queue.
                if (kSecurityLogEventIds[i] == 4662) continue;
                if (hasId) value += L" or ";
                value += L"EventID=" + std::to_wstring(kSecurityLogEventIds[i]);
                hasId = true;
            }
            value += L")]]</Select>";
        }
        // WinEvt's native Band function evaluates the control-access bit of
        // the provider's win:HexInt32 AccessMask, including combined masks.
        value += L"<Select Path=\"Security\">*[System[EventID=4662] and "
                 L"EventData[Data[@Name='ObjectServer']='DS' and "
                 L"band(Data[@Name='AccessMask'],256)]]</Select>";
        return value + L"</Query></QueryList>";
    }();
    return query;
}

} // namespace edr
#endif
