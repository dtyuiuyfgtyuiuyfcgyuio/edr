/*
 * firewall_tamper_detector.h - Windows Firewall rule tampering detector (T1562.004).
 *
 * Scores FIREWALL_RULE events to detect unauthorized firewall policy changes,
 * such as opening high-risk inbound ports (RDP, SMB, SSH, WinRM) or deleting
 * existing outbound blocking rules.
 */
#ifndef EDR_FIREWALL_TAMPER_DETECTOR_H
#define EDR_FIREWALL_TAMPER_DETECTOR_H

#include <cstddef>
#include <cstdint>
#include <string>

#include "edr_event.h"
#include "event_bus.h"

namespace edr {

class FirewallTamperDetector {
public:
    FirewallTamperDetector(bool enabled = false,
                           uint32_t windowSeconds = 300,
                           size_t capacity = 128);

    void Enrich(Event& event);

    static bool Inspects(uint16_t type) { return type == EDR_EVT_FIREWALL_RULE; }

    bool IsEnabled() const { return m_enabled; }

private:
    bool m_enabled;
    uint32_t m_windowSeconds;
    size_t m_capacity;
};

} // namespace edr

#endif /* EDR_FIREWALL_TAMPER_DETECTOR_H */
