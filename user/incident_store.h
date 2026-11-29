/*
 * incident_store.h - Durable sink for correlated incidents (incidents.jsonl).
 *
 * The CorrelationEngine sends typed lifecycle transitions to this store.
 * Without it an incident vanished the moment the process exited and nothing
 * downstream (the Web console) could ever show the kill chain.
 *
 * The store owns a manifest and append-only segments: one JSON object per line, one line per
 * *state change* of an incident. Records use `open`, `update`, `merged`, and
 * `incident` kinds. A merged terminal includes `reason` and `merged_into`; a
 * closed terminal uses `incident` with its close `reason`. The console replays
 * each identity in order, including the victim-to-survivor relation.
 *
 * Conventions mirror the Alerter: append-only, line-buffered JSON, flushed on
 * every write so a crash loses at most the record in flight, write failures are
 * never fatal to detection. On Windows the store requires a verified protected
 * owner-only DACL before replay or append; it fails closed if that policy cannot
 * be applied. A retained handle also prevents the path from being replaced
 * while the append stream is open.
 *
 * Thread-safety: guarded by a mutex. The EventBus consumer thread writes; a
 * future periodic flusher may too.
 */
#ifndef EDR_INCIDENT_STORE_H
#define EDR_INCIDENT_STORE_H
#include "audit_ledger_segments.h"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <windows.h>

#include "correlation_engine.h"

namespace edr {

class IncidentStore {
public:
    using ProtectFileFn = std::function<bool(HANDLE)>;
    /* Called with the retained ACL-verified handle and one complete JSONL
     * record including its final newline. Returning true means the full line
     * was appended and flushed. */
    using AppendFn = std::function<bool(HANDLE, const std::string&)>;

    struct WriteStatus {
        bool enabled = false;
        bool open = false;
        bool writable = false;
        bool truncated = false;
        uint64_t writeFailures = 0;
        uint64_t dropped = 0;
        uint64_t chainSequence = 0;
        bool segmented = false;
        uint64_t segmentSequence = 0;
        uint64_t segmentRecords = 0;
        uint64_t segmentBytes = 0;
        uint64_t segmentRecordLimit = 0;
        uint64_t segmentByteLimit = 0;
        uint64_t totalBytes = 0;
        uint64_t quotaBytes = 0;
        uint64_t manifestBytes = 0;
        bool quotaWarning = false;
        bool manifestWarning = false;
        std::string storageState = "unavailable";
        uint64_t sealedSegments = 0;
        uint64_t archivedSegments = 0;
        std::string coverageStatus = "complete";
        std::string lastError;
    };

    /* `path` empty disables persistence (Enabled() == false). `redact`
     * follows the Agent-wide redaction switch so incident records never leak
     * more than alert records do. */
    IncidentStore(std::string path, bool redact, size_t maxRecords,
                  ProtectFileFn protectFile = {}, AppendFn append = {});

    /* Opens and retains the append handle after validating recovery state
     * and, on Windows, applying and verifying the protected owner-only DACL.
     * Returns false when recovery, protection, or opening fails; the caller
     * decides whether that is fatal. A disabled store's Open() returns true
     * (nothing to do is not an error). */
    bool Open();
    ~IncidentStore();
    void Close();

    /* Per-segment rotation byte budget. maxRecords remains the record limit;
     * both apply on the next Open(). */
    void SetSegmentByteLimit(uint64_t maxBytes);
    void SetMaxRetainedSegments(size_t maxRetained);
    void SetStorageLimits(size_t maxRetainedSegments, uint64_t maxTotalBytes);
    bool RetainHotSegments(size_t maxRetained, std::string& error);

    bool Enabled() const { return !m_path.empty(); }
    const std::string& Path() const { return m_path; }

    /* Compatibility entrypoints for callers that only know open/closed. */
    void OnIncidentOpened(const Incident& incident);
    void OnIncidentClosed(const Incident& incident);
    void OnIncidentLifecycle(const IncidentLifecycleEvent& event);

    /* Records written by this object instance. maxRecords is the per-segment
     * rotation threshold; rotation never resets the global chain sequence. */
    size_t RecordCount() const;
    /* Compatibility health field. Normal segment rotation never truncates. */
    bool Truncated() const;
    /* Returns one mutex-protected snapshot for health reporting. */
    WriteStatus GetWriteStatus() const;

private:
    void Write(const std::string& kind, const Incident& incident,
               const std::string& reason = {},
               const std::string& mergedInto = {});
    bool OpenWithRestrictedAcl(const std::string& path);
    void CloseAclHandle();
    AuditLedgerSegments m_segments;

    std::string m_path;
    bool m_redact;
    size_t m_maxRecords;
    uint64_t m_maxBytes = 64u * 1024u * 1024u;
    size_t m_recordCount = 0;
    bool m_truncated = false;
    bool m_reportedTruncation = false;
#if !defined(_WIN32)
    std::ofstream m_file;
#endif
    mutable std::mutex m_mutex;
    ProtectFileFn m_protectFile;
    AppendFn m_append;
    HANDLE m_aclHandle = INVALID_HANDLE_VALUE;
    bool m_writeFailed = false;
    bool m_reportedWriteFailure = false;
    uint64_t m_writeFailures = 0;
    uint64_t m_dropped = 0;
    std::string m_lastError;
    uint64_t m_chainSeq = 0;
    std::string m_chainPrev = std::string(64, '0');
    bool ResumeChain();
};

/* One JSON line for an incident record. `kind` is emitted as the leading
 * "kind" member; the remaining members come from IncidentToJson. Exposed for
 * unit tests so the wire shape can be asserted without touching the disk. */
std::string IncidentRecordToJsonLine(const std::string& kind,
                                     const Incident& incident, bool redact,
                                     const std::string& reason = {},
                                     const std::string& mergedInto = {});

} // namespace edr

#endif /* EDR_INCIDENT_STORE_H */
