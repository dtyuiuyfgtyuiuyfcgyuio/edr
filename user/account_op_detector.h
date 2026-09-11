/*
 * account_op_detector.h - Account operation detector
 * (MITRE T1136.001 Create Account, T1098.001 Additional Cloud Roles /
 * local admin group addition, T1087.001 Account Discovery, T1078).
 *
 * Inspects EDR_EVT_PROCESS_START events for account-management commands
 * executed through net.exe / net1.exe / dsadd.exe:
 *  - creation of local accounts (net user <n> <p> /add)
 *  - enabling disabled accounts (net user <n> /active:yes)
 *  - addition of a user to local groups, especially administrators
 *    (net localgroup administrators <n> /add)
 *  - addition to domain groups (net group "Domain Admins" <n> /add)
 *  - password resets (net user <n> <new-password>)
 *  - account policy weakening (net accounts ...)
 * Events are stamped with account_op_* fields when a signal is found.
 * The detector is stateless: every interesting PROCESS_START is scored
 * immediately.
 */
#ifndef EDR_ACCOUNT_OP_DETECTOR_H
#define EDR_ACCOUNT_OP_DETECTOR_H

#include <cstdint>
#include <string>

#include "edr_event.h"
#include "event_bus.h"

namespace edr {

struct AccountOpSignal {
    bool suspicious = false;
    uint32_t score = 0;
    std::string signals;  /* comma-separated signal names */
    std::string command;  /* normalized command type */
    std::string verdict;
};

/* Pure classification helper, exposed for unit tests. */
AccountOpSignal ClassifyAccountOperation(const std::string& image,
                                         const std::string& commandLine);

class AccountOpDetector {
public:
    explicit AccountOpDetector(bool enabled);

    void Enrich(Event& event);

    static bool Inspects(uint16_t type);

private:
    bool m_enabled;
};

} // namespace edr

#endif /* EDR_ACCOUNT_OP_DETECTOR_H */
