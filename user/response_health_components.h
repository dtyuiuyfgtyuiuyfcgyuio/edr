#ifndef EDR_RESPONSE_HEALTH_COMPONENTS_H
#define EDR_RESPONSE_HEALTH_COMPONENTS_H

#include "auto_responder.h"
#include "health_heartbeat.h"
#include "response_server.h"

namespace edr {

inline HealthComponent MakeAutoResponderHealthComponent(
    const AutoResponder::HealthStatus& status) {
    HealthComponent component;
    component.name = "auto_response";
    component.state = status.queueDropped == 0 ? "available" : "degraded";
    component.countersAvailable = true;
    component.counters = {
        {"queue_capacity", static_cast<uint64_t>(status.queueCapacity)},
        {"queue_dropped", status.queueDropped},
    };
    return component;
}

inline HealthComponent MakeResponseServerHealthComponent(
    const ResponseServerHealth& status) {
    HealthComponent component;
    component.name = "response_server";
    component.state = status.state == "listening" && status.storageState != "ready"
        ? status.storageState : status.state;
    component.countersAvailable = true;
    component.counters = {
        {"last_error_win32", status.lastError},
        {"listener_failures", status.listenerFailures},
        {"audit_available", status.auditAvailable ? 1u : 0u},
        {"audit_writable", status.auditWritable ? 1u : 0u},
        {"audit_pending", status.auditPending ? 1u : 0u},
        {"audit_segment_sequence", status.auditSegmentSequence},
        {"audit_segment_records", status.auditSegmentRecords},
        {"audit_segment_bytes", status.auditSegmentBytes},
        {"audit_segment_record_limit", status.auditSegmentRecordLimit},
        {"audit_segment_byte_limit", status.auditSegmentByteLimit},
        {"audit_sealed_segments", status.auditSealedSegments},
        {"audit_storage_total_bytes", status.totalBytes},
        {"audit_storage_quota_bytes", status.quotaBytes},
        {"audit_manifest_bytes", status.manifestBytes},
    };
    return component;
}

} // namespace edr

#endif /* EDR_RESPONSE_HEALTH_COMPONENTS_H */
