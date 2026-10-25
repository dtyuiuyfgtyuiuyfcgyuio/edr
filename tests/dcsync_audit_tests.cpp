/* DCSync Security 4662 directory replication-right audit tests. */
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>

#include "dcsync_detector.h"
#include "edr_event.h"
#include "event_bus.h"

namespace {
#define AUDIT_CHECK(c) Check((c), #c, __LINE__)
void Check(bool condition, const char* expression, int line) {
    if (!condition) throw std::runtime_error(
        "dcsync audit test failed at line " + std::to_string(line) +
        ": " + expression);
}

constexpr const char* kSignalKey = "dcsync_audit_signal";
constexpr const char* kRightsKey = "dcsync_audit_rights";
constexpr const char* kPropertiesKey = "directory_access_properties";
constexpr const char* kOutcomeKey = "directory_access_outcome";
constexpr const char* kReplicationGuid =
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";

edr::Event Audit(const char* guid = kReplicationGuid,
                 const char* mask = "0x00000100",
                 const char* user = "alice",
                 const char* sid = "S-1-5-21-1-2-3-1001",
                 const char* outcome = "success") {
    edr::Event event;
    event.type = EDR_EVT_AUDIT_LOG;
    event.source = "security_log";
    event.fields[edr::field::kType] = "AUDIT_LOG";
    event.fields[edr::field::kSource] = "security_log";
    event.fields[edr::field::kSecurityEventId] = "4662";
    event.fields[edr::field::kAuditLogEventId] = "4662";
    event.fields[edr::field::kOperationType] = "DIRECTORY_OBJECT_ACCESS";
    event.fields[edr::field::kObjectServer] = "DS";
    event.fields[edr::field::kAccessMask] = mask;
    event.fields[kPropertiesKey] = guid ? guid : "";
    event.fields[kOutcomeKey] = outcome ? outcome : "unknown";
    event.fields[edr::field::kSubjectUserName] = user ? user : "";
    event.fields[edr::field::kSubjectUserSid] = sid ? sid : "";
    return event;
}

bool HasAuditSignal(const edr::Event& event) {
    return event.fields.find(kSignalKey) != event.fields.end();
}
void ExpectSilent(edr::DcsyncDetector& detector, edr::Event event) {
    detector.Enrich(event);
    AUDIT_CHECK(!HasAuditSignal(event));
}
}

void RunDcsyncAuditTests() {
    std::fprintf(stderr, "[dcsync-audit] enabled, mask, GUID, and rights list\n");
    {
        edr::DcsyncDetector disabled(false, 0, 0, 0);
        auto suppressed = Audit();
        disabled.Enrich(suppressed);
        AUDIT_CHECK(!HasAuditSignal(suppressed));

        edr::DcsyncDetector detector(true, 100, 300, 1024);
        auto event = Audit("{%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%}",
                           "0x00000300");
        detector.Enrich(event);
        AUDIT_CHECK(HasAuditSignal(event));
        AUDIT_CHECK(event.fields.at(kSignalKey) ==
                    "directory_replication_right_access");
        AUDIT_CHECK(event.fields.at(kRightsKey) == kReplicationGuid);
        AUDIT_CHECK(event.fields.find(edr::field::kDcsyncScore) ==
                    event.fields.end());
        AUDIT_CHECK(event.fields.find(edr::field::kDcsyncVerdict) ==
                    event.fields.end());
    }

    std::fprintf(stderr, "[dcsync-audit] inspect contract and boundaries\n");
    AUDIT_CHECK(edr::DcsyncDetector::Inspects(EDR_EVT_AUDIT_LOG));
    AUDIT_CHECK(!edr::DcsyncDetector::Inspects(EDR_EVT_FILE_CREATE));
    {
        edr::DcsyncDetector detector(true, 0xffffffffu, 0, 0);
        auto event = Audit();
        detector.Enrich(event);
        AUDIT_CHECK(HasAuditSignal(event));
        auto wrong = Audit(); wrong.fields[edr::field::kSource] = "sysmon";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.source = "sysmon";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.source.clear();
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.fields[edr::field::kSource] = "sysmon";
        wrong.source = "security_log";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.fields[edr::field::kType] = "PROCESS_START";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.fields[edr::field::kSecurityEventId] = "4663";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.fields[edr::field::kAuditLogEventId] = "4663";
        ExpectSilent(detector, wrong);
        wrong = Audit();
        wrong.fields[edr::field::kSecurityEventId] = "4662";
        wrong.fields[edr::field::kAuditLogEventId] = "4663";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.fields[edr::field::kOperationType] = "FILE_OBJECT_ACCESS";
        ExpectSilent(detector, wrong);
        wrong = Audit(); wrong.fields[edr::field::kObjectServer] = "Security";
        ExpectSilent(detector, wrong);
    }

    std::fprintf(stderr, "[dcsync-audit] exact mask and GUID token parsing\n");
    {
        edr::DcsyncDetector detector(true, 0, 0, 0);
        for (const char* mask : {"0x100", "0X00000100", "0x00000300"}) {
            auto event = Audit(kReplicationGuid, mask);
            detector.Enrich(event);
            AUDIT_CHECK(HasAuditSignal(event));
        }
        for (const char* mask : {"0x10", "100", "0x100junk", "-0x100",
                                 "0x0000010G", "0x100000000", "", "0x",
                                 " 0x100", "0x100 ", "0x00000000"}) {
            ExpectSilent(detector, Audit(kReplicationGuid, mask));
        }
        for (const char* malformed : {
                 "x1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                 "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2z",
                 "_1131f6aa-9c07-11d1-f79f-00c04fc2dcd2_",
                 "1131f6aa-9c07-11d1-f79f-00c04fc2dcd20",
                 "1131f6aa-9c07-11d1-f79f-00c04fc2dcd",
                 "1131f6aa--9c07-11d1-f79f-00c04fc2dcd2",
                 "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                 "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"}) {
            ExpectSilent(detector, Audit(malformed));
        }
        auto upper = Audit("%{1131F6AA-9C07-11D1-F79F-00C04FC2DCD2}");
        detector.Enrich(upper);
        AUDIT_CHECK(HasAuditSignal(upper));
    }

    std::fprintf(stderr, "[dcsync-audit] Sigma replication GUIDs and principal exclusions\n");
    {
        edr::DcsyncDetector detector(true, 0, 0, 0);
        for (const char* guid : {
                 "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                 "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                 "89e95b76-444d-4c62-991a-0facbeda640c",
                 "9923a32a-3607-11d2-b9be-0000f87a36b2"}) {
            auto event = Audit(guid);
            detector.Enrich(event);
            AUDIT_CHECK(HasAuditSignal(event));
            AUDIT_CHECK(event.fields.at(kRightsKey) == guid);
        }
        auto multiple = Audit(
            "ExtendedRights: {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2};"
            "{89e95b76-444d-4c62-991a-0facbeda640c}");
        detector.Enrich(multiple);
        AUDIT_CHECK(multiple.fields.at(kRightsKey) ==
                    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2,"
                    "89e95b76-444d-4c62-991a-0facbeda640c");
        for (const char* name : {"", "-", "MACHINE$", "computer$"})
            ExpectSilent(detector, Audit(kReplicationGuid, "0x100", name));
        for (const char* sid : {"S-1-5-18", "S-1-5-19", "S-1-5-20"})
            ExpectSilent(detector, Audit(kReplicationGuid, "0x100", "SYSTEM", sid));
        ExpectSilent(detector, Audit(kReplicationGuid, "0x100", "alice", nullptr));
        ExpectSilent(detector, Audit(kReplicationGuid, "0x100", "alice", "-"));
        ExpectSilent(detector, Audit(kReplicationGuid, "0x100", "alice", "  "));
        auto sync = Audit(kReplicationGuid, "0x100", "MSOL_sync_01");
        detector.Enrich(sync);
        AUDIT_CHECK(HasAuditSignal(sync));
    }

    std::fprintf(stderr, "[dcsync-audit] outcomes, event identity, and legacy command regression\n");
    {
        edr::DcsyncDetector detector(true, 0, 0, 0);
        auto success = Audit(kReplicationGuid, "0x100", "alice", "S-1-5-21-1-2-3-1001", "success");
        detector.Enrich(success);
        AUDIT_CHECK(HasAuditSignal(success));
        auto failure = Audit(kReplicationGuid, "0x100", "alice", "S-1-5-21-1-2-3-1001", "failure");
        detector.Enrich(failure);
        AUDIT_CHECK(HasAuditSignal(failure));
        ExpectSilent(detector, Audit(kReplicationGuid, "0x100", "alice", "S-1-5-21-1-2-3-1001", "unknown"));
        ExpectSilent(detector, Audit(kReplicationGuid, "0x100", "alice", "S-1-5-21-1-2-3-1001", ""));
        auto noPid = Audit();
        detector.Enrich(noPid);
        AUDIT_CHECK(HasAuditSignal(noPid));
        AUDIT_CHECK(noPid.pid == 0);
        AUDIT_CHECK(noPid.ppid == 0);
        edr::Event process;
        process.type = EDR_EVT_PROCESS_START;
        process.fields[edr::field::kCommandLine] = "mimikatz lsadump::dcsync";
        detector.Enrich(process);
        AUDIT_CHECK(process.fields.at(edr::field::kDcsyncScore) == "90");
        AUDIT_CHECK(process.fields.find(kSignalKey) == process.fields.end());
        edr::Event ps;
        ps.type = EDR_EVT_POWERSHELL_SCRIPT;
        ps.fields[edr::field::kScriptBlockText] = "Invoke-DCSync";
        detector.Enrich(ps);
        AUDIT_CHECK(ps.fields.at(edr::field::kDcsyncScore) == "85");
        AUDIT_CHECK(ps.fields.find(kSignalKey) == ps.fields.end());
    }
    std::fprintf(stderr, "[dcsync-audit] all passed\n");
}

