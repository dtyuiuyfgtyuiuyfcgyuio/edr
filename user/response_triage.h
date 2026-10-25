#ifndef EDR_RESPONSE_TRIAGE_H
#define EDR_RESPONSE_TRIAGE_H

#include <windows.h>

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "response_actions.h" /* IResponseActionAudit */

namespace edr {
namespace response_triage {

/* Protocol bounds mirrored by ParseResponseRequest in response_server.cpp. */
constexpr uint32_t kTriageProcessesMaxResults = 200;
constexpr uint32_t kTriageProcessesDefaultResults = 100;
constexpr uint32_t kTriageConnectionsMaxResults = 512;
constexpr uint32_t kTriageConnectionsDefaultResults = 256;
/* Toolhelp scan cap: enumeration stops after this many processes. */
constexpr uint32_t kTriageMaxScanEntries = 4096;
/* Connection-table rows kept before sorting/truncation (memory bound). */
constexpr uint32_t kTriageMaxConnectionRows = 16384;
/* triage_file refuses anything above 64 MiB. */
constexpr uint64_t kTriageFileMaxBytes = 64ULL * 1024 * 1024;
/* Per-entry image path cap (UTF-8 bytes); longer paths are reported empty. */
constexpr size_t kTriageImagePathMaxUtf8Bytes = 4096;
/* Raw extended-table allocation cap for GetExtendedTcpTable/UdpTable. */
constexpr size_t kTriageMaxTableBytes = 16 * 1024 * 1024;
/* Response bodies stay safely below ResponseServer's 16 KiB frame payload
 * cap (kResponseMaxPayload in response_server.h); entries that would push a
 * body past this budget are dropped and reported via "truncated". */
constexpr size_t kTriageResponseBudgetBytes = 15 * 1024;
/* Reserved head-room for the envelope around the entry arrays. */
constexpr size_t kTriageEnvelopeReserveBytes = 512;

enum class TriageKind { Processes, Connections, File };

struct TriageRequest {
    std::string requestId;
    std::string timestamp;
    TriageKind kind = TriageKind::Processes;
    uint32_t maxResults = 0;         /* 0 = protocol default */
    std::string path;                /* UTF-8; File only */
    std::string expectedSha256Hex;   /* empty = no expected hash; File only */
};

struct ProcessEntry {
    uint32_t pid = 0;
    uint32_t parentPid = 0;
    /* 0 when the process could not be opened with query-only access. */
    uint64_t createTime100ns = 0;
    /* UTF-8; empty when OpenProcess/QueryFullProcessImageNameW failed. */
    std::string imagePath;
};

struct ConnectionEndpoint {
    bool ipv6 = false;
    std::array<unsigned char, 16> address = {}; /* IPv4 in the first 4 bytes */
    uint16_t port = 0;
    std::string text; /* "ip:port"; IPv6 addresses are bracketed */
};

struct ConnectionEntry {
    bool tcp = true; /* results are ordered tcp first, then udp */
    ConnectionEndpoint local;
    bool hasRemote = false; /* always false for UDP */
    ConnectionEndpoint remote;
    std::string state; /* TCP state name; empty for UDP */
    uint32_t pid = 0;
};

struct TriageProcessesResult {
    std::string status = "ok"; /* ok | error */
    DWORD win32Error = ERROR_SUCCESS;
    bool truncated = false;
    std::vector<ProcessEntry> processes; /* newest first, at most maxResults */
};

struct TriageConnectionsResult {
    std::string status = "ok"; /* ok | error */
    DWORD win32Error = ERROR_SUCCESS;
    bool truncated = false;
    std::vector<ConnectionEntry> connections;
};

struct TriageFileResult {
    /* ok | invalid_path | not_found | access_denied | directory |
     * reparse_rejected | file_too_large | hash_failed */
    std::string status = "ok";
    DWORD win32Error = ERROR_SUCCESS;
    uint64_t sizeBytes = 0;
    uint64_t created100ns = 0;
    uint64_t modified100ns = 0;
    std::string sha256Hex;
    bool hasExpectedHash = false; /* request carried a 64-hex sha256 */
    bool hashMatched = false;
};

/* Platform seam so triage runs headless with fakes (mirrors the
 * IResponseActionPlatform pattern in response_actions.h). */
class ITriagePlatform {
public:
    virtual ~ITriagePlatform() = default;
    /* Calls sink once per process snapshot entry; sink returns false to stop
     * enumeration early (the caller enforces the scan cap). */
    virtual bool EnumerateProcesses(
        const std::function<bool(const ProcessEntry&)>& sink, DWORD& error) = 0;
    virtual bool EnumerateConnections(std::vector<ConnectionEntry>& entries,
                                      DWORD& error) = 0;
    virtual bool Attributes(const std::wstring& path, DWORD& attributes,
                            DWORD& error) = 0;
    virtual bool OpenFileRead(const std::wstring& path, HANDLE& file,
                              DWORD& error) = 0;
    virtual bool FileInformation(HANDLE file, BY_HANDLE_FILE_INFORMATION& info,
                                 DWORD& error) = 0;
    virtual bool HashFile(HANDLE file, std::string& sha256Hex, DWORD& error) = 0;
    virtual void Close(HANDLE file) = 0;
};

/* Real Windows implementation. Reads only: Toolhelp32Snapshot,
 * OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION), GetExtended*Table, and
 * FILE_READ_DATA|FILE_READ_ATTRIBUTES handles. */
class NativeTriagePlatform final : public ITriagePlatform {
public:
    bool EnumerateProcesses(
        const std::function<bool(const ProcessEntry&)>& sink,
        DWORD& error) override;
    bool EnumerateConnections(std::vector<ConnectionEntry>& entries,
                              DWORD& error) override;
    bool Attributes(const std::wstring& path, DWORD& attributes,
                    DWORD& error) override;
    bool OpenFileRead(const std::wstring& path, HANDLE& file,
                      DWORD& error) override;
    bool FileInformation(HANDLE file, BY_HANDLE_FILE_INFORMATION& info,
                         DWORD& error) override;
    bool HashFile(HANDLE file, std::string& sha256Hex, DWORD& error) override;
    void Close(HANDLE file) override;
};

/* Bounded newest-first selection of process snapshot entries. */
TriageProcessesResult CollectTriageProcesses(ITriagePlatform& platform,
                                             uint32_t maxResults);

/* Deterministic tcp-then-udp ordering by local endpoint, bounded. */
TriageConnectionsResult CollectTriageConnections(ITriagePlatform& platform,
                                                 uint32_t maxResults);

/* Read-only file facts. Never follows reparse points; hashes the opened
 * handle (not a second open by path) so the digest covers the exact object
 * that was size-checked. */
TriageFileResult CollectTriageFile(ITriagePlatform& platform,
                                   const std::string& pathUtf8,
                                   const std::string& expectedSha256Hex);

/* BCrypt SHA-256 over an already-opened read handle; hex lowercase output.
 * Extracted shape of NativeQuarantinePlatform::Hash (quarantine code is not
 * modified); handle-based so callers hash the object they validated. */
bool ComputeFileSha256Hex(HANDLE file, std::string& sha256Hex, DWORD& error);

/* Executes one read-only triage action end to end: audit attempt, platform
 * enumeration, audit outcome, and the complete JSON response body using the
 * existing result-framing style.
 *
 * Semantics (read-only contract):
 *  - Executes in both server modes: dry-run gating is a DESTRUCTIVE-action
 *    concept; triage never mutates endpoint state, so the response always
 *    reports effective_mode "real" (the data is real in either mode).
 *  - The audit attempt/outcome pair uses the existing ledger API with the
 *    action names "triage_processes"/"triage_connections"/"triage_file".
 *    It must be called with the server's executeMutex held so the pair can
 *    never interleave with a destructive action's pair (the chained ledger
 *    requires strict attempt->outcome alternation).
 *  - A rejected attempt with "requestId replay" is answered with status
 *    "replay" and no execution (sibling behavior). Any other audit failure
 *    never blocks a read-only query: the action still runs and the response
 *    reports audit_written false. The destructive pendingAction_ state is
 *    never inspected, cleared, or reset here. */
std::string ExecuteTriageAction(IResponseActionAudit& audit,
                                ITriagePlatform& platform,
                                const TriageRequest& request);

} // namespace response_triage
} // namespace edr

#endif
