/* WIN32_LEAN_AND_MEAN must be set before the first windows.h include (via
 * response_triage.h) so winsock1 definitions do not conflict with winsock2's
 * ntohs and the IP Helper connection-table declarations used below. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "response_triage.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <iterator>

#include "json_lite.h"

/* WinVerifyTrust lives in wintrust.lib; the pragma mirrors file_reputation
 * so any target compiling this translation unit links it. */
#pragma comment(lib, "wintrust.lib")

namespace edr {
namespace response_triage {
namespace {

constexpr size_t kAddressSize = 16;

bool WideFromUtf8(const std::string& utf8, std::wstring& wide) {
    if (utf8.empty() || utf8.size() > 4096) return false;
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (size <= 0) return false;
    wide.resize(static_cast<size_t>(size));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
        static_cast<int>(utf8.size()), wide.data(), size) == size;
}

/* Local absolute drive path only: device (\\.\) and UNC (\\) paths are
 * rejected by default per the triage protocol. */
bool AbsoluteDrivePath(const std::wstring& wide) {
    if (wide.size() < 3) return false;
    if (wide[0] == L'\\' || wide[0] == L'/') return false;
    if (!iswalpha(wide[0]) || wide[1] != L':' ||
        (wide[2] != L'\\' && wide[2] != L'/')) return false;
    for (wchar_t c : wide) {
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

bool HashMatches(const std::string& computed, const std::string& expected) {
    if (computed.size() != expected.size()) return false;
    for (size_t i = 0; i < computed.size(); ++i) {
        char a = computed[i];
        char b = expected[i];
        if (a >= 'A' && a <= 'F') a = static_cast<char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'F') b = static_cast<char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

std::string WideToUtf8Bounded(const wchar_t* wide, size_t chars) {
    if (!wide || !chars) return {};
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide,
        static_cast<int>(chars), nullptr, 0, nullptr, nullptr);
    if (bytes <= 0 ||
        static_cast<size_t>(bytes) > kTriageImagePathMaxUtf8Bytes) return {};
    std::string out(static_cast<size_t>(bytes), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide,
            static_cast<int>(chars), out.data(), bytes, nullptr,
            nullptr) != bytes) return {};
    return out;
}

/* "Worse" for the bounded newest-first window: an older create time is
 * evicted first; on equal create times the larger pid is evicted so the
 * kept set always matches the display order (newest first, pid ascending
 * ties). Strict weak ordering over (createTime asc, pid desc). */
bool ProcessWorse(const ProcessEntry& a, const ProcessEntry& b) {
    if (a.createTime100ns != b.createTime100ns)
        return a.createTime100ns < b.createTime100ns;
    return a.pid > b.pid;
}

/* Keeps the newest maxResults entries in bounded memory: linear min search
 * over at most 200 kept entries. */
void KeepTopProcess(std::vector<ProcessEntry>& top, uint32_t maxResults,
                    const ProcessEntry& entry) {
    if (top.size() < maxResults) {
        top.push_back(entry);
        return;
    }
    auto worstIt = std::min_element(top.begin(), top.end(), ProcessWorse);
    if (ProcessWorse(*worstIt, entry)) *worstIt = entry;
}

const char* TcpStateName(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED: return "closed";
        case MIB_TCP_STATE_LISTEN: return "listen";
        case MIB_TCP_STATE_SYN_SENT: return "syn_sent";
        case MIB_TCP_STATE_SYN_RCVD: return "syn_rcvd";
        case MIB_TCP_STATE_ESTAB: return "established";
        case MIB_TCP_STATE_FIN_WAIT1: return "fin_wait1";
        case MIB_TCP_STATE_FIN_WAIT2: return "fin_wait2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "close_wait";
        case MIB_TCP_STATE_CLOSING: return "closing";
        case MIB_TCP_STATE_LAST_ACK: return "last_ack";
        case MIB_TCP_STATE_TIME_WAIT: return "time_wait";
        case MIB_TCP_STATE_DELETE_TCB: return "delete_tcb";
        default: return "unknown";
    }
}

/* RFC 5952-style text: lowercase hex groups, longest two-or-more zero run
 * compressed to "::". */
std::string FormatAddress(const unsigned char* address, bool ipv6) {
    char text[8];
    if (!ipv6) {
        std::snprintf(text, sizeof(text), "%u.%u.%u.%u", address[0], address[1],
                      address[2], address[3]);
        return std::string(text);
    }
    uint16_t groups[8];
    for (size_t i = 0; i < 8; ++i) {
        groups[i] = static_cast<uint16_t>(
            static_cast<uint16_t>(address[i * 2] << 8) | address[i * 2 + 1]);
    }
    size_t bestStart = 8, bestLength = 0;
    for (size_t i = 0; i < 8;) {
        if (groups[i] != 0) { ++i; continue; }
        size_t j = i;
        while (j < 8 && groups[j] == 0) ++j;
        if (j - i > bestLength) { bestLength = j - i; bestStart = i; }
        i = j;
    }
    if (bestLength < 2) bestStart = 8;
    std::string out;
    for (size_t i = 0; i < 8;) {
        if (i == bestStart) {
            out += "::";
            i += bestLength;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        std::snprintf(text, sizeof(text), "%x", groups[i]);
        out += text;
        ++i;
    }
    return out;
}

std::string FormatEndpointText(const unsigned char* address, bool ipv6,
                               uint16_t port) {
    std::string text = FormatAddress(address, ipv6);
    if (ipv6) {
        text.insert(text.begin(), '[');
        text += ']';
    }
    text += ':';
    text += std::to_string(port);
    return text;
}

void FillEndpointV4(DWORD networkAddress, DWORD networkPort,
                    ConnectionEndpoint& endpoint) {
    endpoint.ipv6 = false;
    /* The DWORD holds the address in network byte order; on the
     * little-endian Windows platforms the in-memory octets are exactly the
     * on-the-wire order (in_addr union member names vary across SDKs). */
    static_assert(sizeof(DWORD) == 4, "IPv4 address size");
    std::memcpy(endpoint.address.data(), &networkAddress, 4);
    endpoint.port = ntohs(static_cast<uint16_t>(networkPort & 0xFFFF));
    endpoint.text = FormatEndpointText(endpoint.address.data(), false,
                                       endpoint.port);
}

void FillEndpointV6(const BYTE (&rawAddress)[16], DWORD networkPort,
                    ConnectionEndpoint& endpoint) {
    endpoint.ipv6 = true;
    std::copy(std::begin(rawAddress), std::end(rawAddress),
              endpoint.address.begin());
    endpoint.port = ntohs(static_cast<uint16_t>(networkPort & 0xFFFF));
    endpoint.text = FormatEndpointText(endpoint.address.data(), true,
                                       endpoint.port);
}

/* Two bounded calls per table: size query, then one fetch. The APIs return
 * their error code directly. */
bool FetchExtendedTable(bool tcp, int family, std::vector<unsigned char>& buffer,
                        DWORD& error) {
    DWORD size = 0;
    DWORD result = tcp
        ? GetExtendedTcpTable(nullptr, &size, FALSE, static_cast<ULONG>(family),
                              TCP_TABLE_OWNER_PID_ALL, 0)
        : GetExtendedUdpTable(nullptr, &size, FALSE, static_cast<ULONG>(family),
                              UDP_TABLE_OWNER_PID, 0);
    if (result != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        error = result;
        return false;
    }
    if (size > kTriageMaxTableBytes) {
        error = ERROR_BUFFER_OVERFLOW;
        return false;
    }
    buffer.assign(size, 0);
    result = tcp
        ? GetExtendedTcpTable(buffer.data(), &size, FALSE,
                              static_cast<ULONG>(family),
                              TCP_TABLE_OWNER_PID_ALL, 0)
        : GetExtendedUdpTable(buffer.data(), &size, FALSE,
                              static_cast<ULONG>(family),
                              UDP_TABLE_OWNER_PID, 0);
    if (result != NO_ERROR) {
        error = result;
        return false;
    }
    return true;
}

std::string ProcessEntryJson(const ProcessEntry& entry) {
    std::string item = "{\"pid\":" + std::to_string(entry.pid) +
        ",\"create_time_100ns\":\"" + std::to_string(entry.createTime100ns) +
        "\",\"parent_pid\":" + std::to_string(entry.parentPid) +
        ",\"image_path\":\"" + jsonlite::escape(entry.imagePath) + "\"";
    /* Filled (always non-empty, incl. "not_checked") when the request opted
     * in via include_signature; omitted otherwise. */
    if (!entry.signature.empty())
        item += ",\"signature\":\"" + jsonlite::escape(entry.signature) + "\"";
    item += "}";
    return item;
}

std::string ConnectionEntryJson(const ConnectionEntry& entry) {
    std::string item = "{\"proto\":\"";
    item += entry.tcp ? "tcp" : "udp";
    item += "\",\"local\":\"" + jsonlite::escape(entry.local.text) + "\"";
    if (entry.hasRemote) {
        item += ",\"remote\":\"" + jsonlite::escape(entry.remote.text) + "\"";
    } else {
        item += ",\"remote\":null";
    }
    item += ",\"state\":\"" + jsonlite::escape(entry.state) + "\"";
    item += ",\"pid\":" + std::to_string(entry.pid) + "}";
    return item;
}

std::string TriageEnvelope(bool ok, const std::string& status,
                           const std::string& requestId, bool auditWritten,
                           DWORD win32Error, const std::string& dataFields) {
    /* effective_mode is always "real": read-only triage executes identically
     * (and really) in both server modes. */
    return std::string("{\"version\":1,\"ok\":") + (ok ? "true" : "false") +
        ",\"effective_mode\":\"real\",\"status\":\"" +
        jsonlite::escape(status) + "\",\"requestId\":\"" +
        jsonlite::escape(requestId) + "\",\"audit_written\":" +
        (auditWritten ? "true" : "false") + ",\"win32_error\":" +
        std::to_string(win32Error) + dataFields + "}";
}

bool BoundedAppend(std::string& entries, const std::string& item) {
    const size_t separator = entries.empty() ? 0 : 1;
    if (kTriageEnvelopeReserveBytes + entries.size() + separator +
            item.size() > kTriageResponseBudgetBytes) {
        return false;
    }
    if (separator) entries += ',';
    entries += item;
    return true;
}

std::string BoundedEntriesData(const std::string& key, uint32_t maxResults,
                               bool sourceTruncated,
                               const std::function<std::string(size_t)>& render,
                               size_t total) {
    std::string entries;
    size_t count = 0;
    bool truncated = sourceTruncated;
    while (count < total && count < maxResults) {
        std::string item = render(count);
        if (!BoundedAppend(entries, item)) {
            truncated = true;
            break;
        }
        ++count;
    }
    if (total > count) truncated = true;
    return ",\"max_results\":" + std::to_string(maxResults) +
        ",\"count\":" + std::to_string(count) +
        ",\"truncated\":" + (truncated ? "true" : "false") +
        ",\"" + key + "\":[" + entries + "]";
}

} // namespace

bool NativeTriagePlatform::EnumerateProcesses(
        const std::function<bool(const ProcessEntry&)>& sink, DWORD& error) {
    if (!sink) { error = ERROR_INVALID_PARAMETER; return false; }
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        return false;
    }
    bool ok = true;
    PROCESSENTRY32W raw = {};
    raw.dwSize = sizeof(raw);
    if (Process32FirstW(snapshot, &raw)) {
        do {
            ProcessEntry entry;
            entry.pid = raw.th32ProcessID;
            entry.parentPid = raw.th32ParentProcessID;
            /* Query-only access: PROCESS_QUERY_LIMITED_INFORMATION is the
             * only right requested; never VM_WRITE/TERMINATE/SUSPEND. */
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                         FALSE, raw.th32ProcessID);
            if (process) {
                FILETIME created = {}, exited = {}, kernel = {}, user = {};
                if (GetProcessTimes(process, &created, &exited, &kernel,
                                    &user)) {
                    entry.createTime100ns =
                        (static_cast<uint64_t>(created.dwHighDateTime) << 32) |
                        created.dwLowDateTime;
                }
                WCHAR pathBuffer[1024];
                DWORD pathChars =
                    static_cast<DWORD>(sizeof(pathBuffer) / sizeof(pathBuffer[0]));
                if (QueryFullProcessImageNameW(process, 0, pathBuffer,
                                               &pathChars) && pathChars > 0) {
                    entry.imagePath = WideToUtf8Bounded(pathBuffer, pathChars);
                }
                CloseHandle(process);
            }
            if (!sink(entry)) break;
        } while (Process32NextW(snapshot, &raw));
    } else {
        error = GetLastError();
        ok = false;
    }
    CloseHandle(snapshot);
    return ok;
}

bool NativeTriagePlatform::EnumerateConnections(
        std::vector<ConnectionEntry>& entries, DWORD& error) {
    entries.clear();
    std::vector<unsigned char> buffer;
    if (!FetchExtendedTable(true, AF_INET, buffer, error)) return false;
    const auto* tcp4 = reinterpret_cast<const PMIB_TCPTABLE_OWNER_PID>(
        buffer.data());
    for (DWORD i = 0; i < tcp4->dwNumEntries &&
                      entries.size() < kTriageMaxConnectionRows; ++i) {
        const MIB_TCPROW_OWNER_PID& row = tcp4->table[i];
        ConnectionEntry entry;
        entry.tcp = true;
        FillEndpointV4(row.dwLocalAddr, row.dwLocalPort, entry.local);
        FillEndpointV4(row.dwRemoteAddr, row.dwRemotePort, entry.remote);
        entry.hasRemote = true;
        entry.state = TcpStateName(row.dwState);
        entry.pid = row.dwOwningPid;
        entries.push_back(std::move(entry));
    }
    if (!FetchExtendedTable(true, AF_INET6, buffer, error)) return false;
    const auto* tcp6 = reinterpret_cast<const PMIB_TCP6TABLE_OWNER_PID>(
        buffer.data());
    for (DWORD i = 0; i < tcp6->dwNumEntries &&
                      entries.size() < kTriageMaxConnectionRows; ++i) {
        const MIB_TCP6ROW_OWNER_PID& row = tcp6->table[i];
        ConnectionEntry entry;
        entry.tcp = true;
        FillEndpointV6(row.ucLocalAddr, row.dwLocalPort, entry.local);
        FillEndpointV6(row.ucRemoteAddr, row.dwRemotePort, entry.remote);
        entry.hasRemote = true;
        entry.state = TcpStateName(row.dwState);
        entry.pid = row.dwOwningPid;
        entries.push_back(std::move(entry));
    }
    if (!FetchExtendedTable(false, AF_INET, buffer, error)) return false;
    const auto* udp4 = reinterpret_cast<const PMIB_UDPTABLE_OWNER_PID>(
        buffer.data());
    for (DWORD i = 0; i < udp4->dwNumEntries &&
                      entries.size() < kTriageMaxConnectionRows; ++i) {
        const MIB_UDPROW_OWNER_PID& row = udp4->table[i];
        ConnectionEntry entry;
        entry.tcp = false;
        FillEndpointV4(row.dwLocalAddr, row.dwLocalPort, entry.local);
        entry.hasRemote = false;
        entry.state.clear(); /* UDP is stateless */
        entry.pid = row.dwOwningPid;
        entries.push_back(std::move(entry));
    }
    if (!FetchExtendedTable(false, AF_INET6, buffer, error)) return false;
    const auto* udp6 = reinterpret_cast<const PMIB_UDP6TABLE_OWNER_PID>(
        buffer.data());
    for (DWORD i = 0; i < udp6->dwNumEntries &&
                      entries.size() < kTriageMaxConnectionRows; ++i) {
        const MIB_UDP6ROW_OWNER_PID& row = udp6->table[i];
        ConnectionEntry entry;
        entry.tcp = false;
        FillEndpointV6(row.ucLocalAddr, row.dwLocalPort, entry.local);
        entry.hasRemote = false;
        entry.state.clear(); /* UDP is stateless */
        entry.pid = row.dwOwningPid;
        entries.push_back(std::move(entry));
    }
    return true;
}

bool NativeTriagePlatform::Attributes(const std::wstring& path,
                                      DWORD& attributes, DWORD& error) {
    const DWORD value = GetFileAttributesW(path.c_str());
    if (value == INVALID_FILE_ATTRIBUTES) {
        error = GetLastError();
        return false;
    }
    attributes = value;
    return true;
}

bool NativeTriagePlatform::OpenFileRead(const std::wstring& path, HANDLE& file,
                                        DWORD& error) {
    file = INVALID_HANDLE_VALUE;
    /* FILE_FLAG_OPEN_REPARSE_POINT: if the path became a symlink/junction
     * after the attributes check, this opens the reparse point itself, never
     * the target; the caller re-checks the opened handle's attributes. */
    HANDLE handle = CreateFileW(path.c_str(),
        FILE_READ_DATA | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        return false;
    }
    file = handle;
    return true;
}

bool NativeTriagePlatform::FileInformation(HANDLE file,
                                           BY_HANDLE_FILE_INFORMATION& info,
                                           DWORD& error) {
    if (!GetFileInformationByHandle(file, &info)) {
        error = GetLastError();
        return false;
    }
    return true;
}

bool NativeTriagePlatform::HashFile(HANDLE file, std::string& sha256Hex,
                                    DWORD& error) {
    return ComputeFileSha256Hex(file, sha256Hex, error);
}

bool NativeTriagePlatform::SeekBegin(HANDLE file, DWORD& error) {
    error = ERROR_SUCCESS;
    LARGE_INTEGER zero = {};
    if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
        error = GetLastError();
        if (error == ERROR_SUCCESS) error = ERROR_SEEK;
        return false;
    }
    return true;
}

bool NativeTriagePlatform::ReadChunk(HANDLE file, unsigned char* buffer,
                                     DWORD bytesToRead, DWORD& read,
                                     DWORD& error) {
    error = ERROR_SUCCESS;
    read = 0;
    if (!ReadFile(file, buffer, bytesToRead, &read, nullptr)) {
        error = GetLastError();
        if (error == ERROR_SUCCESS) error = ERROR_READ_FAULT;
        return false;
    }
    return true;
}

void NativeTriagePlatform::Close(HANDLE file) {
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
}

/* Authenticode verdict by file path (mirror of file_reputation's
 * VerifyEmbeddedSignature, minus signer extraction; that file is not
 * modified). Always produces a status word; false is reserved for a
 * structural failure to even ask WinVerifyTrust. */
bool NativeTriagePlatform::VerifySignature(const std::wstring& path,
                                           std::string& status,
                                           DWORD& error) {
    status = "not_checked";
    error = ERROR_CALL_NOT_IMPLEMENTED;
    try {
        WINTRUST_FILE_INFO fileInfo{};
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = path.c_str();

        WINTRUST_DATA trustData{};
        trustData.cbStruct = sizeof(trustData);
        trustData.dwUIChoice = WTD_UI_NONE;
        trustData.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
        trustData.dwUnionChoice = WTD_CHOICE_FILE;
        trustData.pFile = &fileInfo;
        trustData.dwStateAction = WTD_STATEACTION_VERIFY;
        trustData.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
                                WTD_DISABLE_MD2_MD4;

        GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        const LONG trustStatus = WinVerifyTrust(nullptr, &policy, &trustData);
        struct TrustStateCloser {
            GUID* policy;
            WINTRUST_DATA* data;
            ~TrustStateCloser() {
                data->dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(nullptr, policy, data);
            }
        } closer{&policy, &trustData};

        error = static_cast<DWORD>(trustStatus);
        switch (trustStatus) {
            case 0: status = "trusted"; break;
            case TRUST_E_NOSIGNATURE: status = "unsigned"; break;
            case CERT_E_REVOKED: status = "revoked"; break;
            case CERT_E_EXPIRED: status = "expired"; break;
            case TRUST_E_BAD_DIGEST:
            case TRUST_E_EXPLICIT_DISTRUST:
            case TRUST_E_SUBJECT_NOT_TRUSTED:
            case CERT_E_UNTRUSTEDROOT:
            case CERT_E_CHAINING:
            case CERT_E_WRONG_USAGE:
            case CERT_E_INVALID_NAME:
            case CERT_E_INVALID_POLICY:
            case CRYPT_E_SECURITY_SETTINGS:
                status = "untrusted";
                break;
            default: status = "unknown"; break;
        }
        return true;
    } catch (...) {
        status = "not_checked";
        error = ERROR_CALL_NOT_IMPLEMENTED;
        return false;
    }
}

TriageProcessesResult CollectTriageProcesses(ITriagePlatform& platform,
                                             uint32_t maxResults) {
    TriageProcessesResult result;
    if (maxResults == 0) maxResults = kTriageProcessesDefaultResults;
    if (maxResults > kTriageProcessesMaxResults)
        maxResults = kTriageProcessesMaxResults;
    std::vector<ProcessEntry> top;
    uint32_t scanned = 0;
    bool scanCapped = false;
    DWORD error = ERROR_SUCCESS;
    const bool enumerated = platform.EnumerateProcesses(
        [&](const ProcessEntry& entry) {
            if (scanned >= kTriageMaxScanEntries) {
                scanCapped = true;
                return false;
            }
            ++scanned;
            KeepTopProcess(top, maxResults, entry);
            return true;
        }, error);
    if (!enumerated) {
        result.status = "error";
        result.win32Error = error;
        return result;
    }
    /* Newest first; pid ascending breaks ties deterministically. */
    std::sort(top.begin(), top.end(),
              [](const ProcessEntry& a, const ProcessEntry& b) {
                  if (a.createTime100ns != b.createTime100ns)
                      return a.createTime100ns > b.createTime100ns;
                  return a.pid < b.pid;
              });
    result.truncated = scanCapped || scanned > top.size();
    result.processes = std::move(top);
    return result;
}

void EnrichProcessSignatures(ITriagePlatform& platform,
                             std::vector<ProcessEntry>& entries, size_t cap) {
    /* Newest-first walk (the list is already ordered). Empty image paths and
     * entries beyond the check cap read as "not_checked" without spending a
     * WinVerifyTrust call. Every entry gets a status word so JSON emission
     * is uniform when the request opted in. */
    size_t spent = 0;
    for (ProcessEntry& entry : entries) {
        entry.signature = "not_checked";
        if (entry.imagePath.empty()) continue;
        if (spent >= cap) continue;
        std::wstring wide;
        DWORD error = ERROR_SUCCESS;
        if (!WideFromUtf8(entry.imagePath, wide)) continue;
        ++spent;
        std::string status;
        platform.VerifySignature(wide, status, error);
        if (!status.empty()) entry.signature = status;
    }
}

TriageConnectionsResult CollectTriageConnections(ITriagePlatform& platform,
                                                 uint32_t maxResults) {
    TriageConnectionsResult result;
    if (maxResults == 0) maxResults = kTriageConnectionsDefaultResults;
    if (maxResults > kTriageConnectionsMaxResults)
        maxResults = kTriageConnectionsMaxResults;
    std::vector<ConnectionEntry> entries;
    DWORD error = ERROR_SUCCESS;
    if (!platform.EnumerateConnections(entries, error)) {
        result.status = "error";
        result.win32Error = error;
        return result;
    }
    /* tcp then udp, each by local endpoint (raw address bytes, then port). */
    std::sort(entries.begin(), entries.end(),
              [](const ConnectionEntry& a, const ConnectionEntry& b) {
                  if (a.tcp != b.tcp) return a.tcp;
                  if (a.local.ipv6 != b.local.ipv6) return !a.local.ipv6;
                  const int compare = std::memcmp(a.local.address.data(),
                                                  b.local.address.data(),
                                                  kAddressSize);
                  if (compare != 0) return compare < 0;
                  return a.local.port < b.local.port;
              });
    if (entries.size() > maxResults) {
        entries.resize(maxResults);
        result.truncated = true;
    }
    result.connections = std::move(entries);
    return result;
}

/* Streams the opened handle in kTriageScanChunkBytes chunks, carrying the
 * last (maxPatternLen - 1) stream bytes between chunks so patterns may span
 * chunk boundaries. Occurrences are counted with a non-overlapping forward
 * scan: after a hit at absolute offset i, the next search position for that
 * pattern is i + patternLen. Each pattern stops counting (the scan continues
 * for the others) once its count reaches kTriageFilePatternHitsCap. */
static bool ScanFileForPatterns(
    ITriagePlatform& platform, HANDLE file,
    const std::vector<std::vector<unsigned char>>& patterns,
    std::vector<TriagePatternHit>& hitsOut, DWORD& error) {
    hitsOut.clear();
    error = ERROR_SUCCESS;
    const size_t count = patterns.size();
    if (count == 0) return true;
    size_t maxLen = 1;
    for (const auto& pattern : patterns)
        maxLen = (std::max)(maxLen, pattern.size());
    /* nextScanPos[p]: absolute offset where the next match for p may start
     * (positions below it were already tested or consumed by a hit). */
    std::vector<uint64_t> nextScanPos(count, 0);
    std::vector<uint32_t> hits(count, 0);
    std::vector<bool> capped(count, false);
    if (!platform.SeekBegin(file, error)) return false;
    /* carry holds the last (maxLen - 1) bytes of the stream consumed so
     * far; `consumed` is the absolute stream length already read. */
    std::vector<unsigned char> carry, window, chunk(kTriageScanChunkBytes);
    carry.reserve(maxLen);
    window.reserve(kTriageScanChunkBytes + maxLen);
    uint64_t consumed = 0;
    bool allCapped = false;
    while (!allCapped) {
        DWORD read = 0;
        if (!platform.ReadChunk(file, chunk.data(),
                                static_cast<DWORD>(chunk.size()), read,
                                error))
            return false;
        if (read == 0) break;
        /* window covers absolute [consumed - carry.size(), consumed + read). */
        window.assign(carry.begin(), carry.end());
        window.insert(window.end(), chunk.begin(), chunk.begin() + read);
        const uint64_t windowStart = consumed - carry.size();
        const uint64_t windowEnd = consumed + read;
        allCapped = true;
        for (size_t p = 0; p < count; ++p) {
            if (capped[p]) continue;
            allCapped = false;
            const auto& pattern = patterns[p];
            const size_t len = pattern.size();
            uint64_t i = (std::max)(nextScanPos[p], windowStart);
            for (; i + len <= windowEnd; ++i) {
                const size_t offset = static_cast<size_t>(i - windowStart);
                if (std::memcmp(window.data() + offset, pattern.data(), len)
                    != 0)
                    continue;
                ++hits[p];
                i += len - 1; /* the loop's ++i lands just past the hit */
                nextScanPos[p] = i + 1;
                if (hits[p] >= kTriageFilePatternHitsCap) {
                    capped[p] = true;
                    break;
                }
            }
        }
        consumed = windowEnd;
        /* New carry: the last (maxLen - 1) bytes of the stream so far. */
        const size_t tailLen = (std::min<size_t>)(maxLen - 1, window.size());
        carry.assign(window.end() - static_cast<std::ptrdiff_t>(tailLen),
                     window.end());
    }
    for (size_t p = 0; p < count; ++p) {
        if (hits[p] == 0) continue;
        TriagePatternHit hit;
        hit.index = static_cast<uint32_t>(p);
        hit.hits = hits[p];
        hitsOut.push_back(hit);
    }
    return true;
}

TriageFileResult CollectTriageFile(
    ITriagePlatform& platform, const std::string& pathUtf8,
    const std::string& expectedSha256Hex,
    const std::vector<std::vector<unsigned char>>& patterns) {
    TriageFileResult result;
    result.hasExpectedHash = !expectedSha256Hex.empty();
    result.hasPatterns = !patterns.empty();
    std::wstring wide;
    if (!WideFromUtf8(pathUtf8, wide) || !AbsoluteDrivePath(wide)) {
        result.status = "invalid_path";
        result.win32Error = ERROR_INVALID_PARAMETER;
        return result;
    }
    DWORD attributes = 0;
    DWORD error = ERROR_SUCCESS;
    if (!platform.Attributes(wide, attributes, error)) {
        result.status = error == ERROR_FILE_NOT_FOUND ||
                                error == ERROR_PATH_NOT_FOUND
            ? "not_found" : "access_denied";
        result.win32Error = error;
        return result;
    }
    if (attributes & FILE_ATTRIBUTE_DIRECTORY) {
        result.status = "directory";
        result.win32Error = ERROR_ACCESS_DENIED;
        return result;
    }
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        result.status = "reparse_rejected";
        result.win32Error = ERROR_ACCESS_DENIED;
        return result;
    }
    HANDLE file = INVALID_HANDLE_VALUE;
    if (!platform.OpenFileRead(wide, file, error)) {
        result.status = error == ERROR_FILE_NOT_FOUND ||
                                error == ERROR_PATH_NOT_FOUND
            ? "not_found" : "access_denied";
        result.win32Error = error;
        return result;
    }
    /* The handle must close on every path below. */
    struct FileGuard {
        ITriagePlatform& platform;
        HANDLE file;
        ~FileGuard() {
            if (file != INVALID_HANDLE_VALUE) platform.Close(file);
        }
    } guard{platform, file};
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!platform.FileInformation(file, info, error)) {
        result.status = "access_denied";
        result.win32Error = error;
        return result;
    }
    /* Re-check on the opened handle: closes the stat/open race where the
     * path was swapped for a directory or a reparse point in between. */
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        result.status = "directory";
        result.win32Error = ERROR_ACCESS_DENIED;
        return result;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        result.status = "reparse_rejected";
        result.win32Error = ERROR_ACCESS_DENIED;
        return result;
    }
    const uint64_t size =
        (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (size > kTriageFileMaxBytes) {
        result.status = "file_too_large";
        result.win32Error = ERROR_FILE_TOO_LARGE;
        return result;
    }
    result.sizeBytes = size;
    result.created100ns =
        (static_cast<uint64_t>(info.ftCreationTime.dwHighDateTime) << 32) |
        info.ftCreationTime.dwLowDateTime;
    result.modified100ns =
        (static_cast<uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
        info.ftLastWriteTime.dwLowDateTime;
    if (!platform.HashFile(file, result.sha256Hex, error)) {
        result.status = "hash_failed";
        result.win32Error = error;
        return result;
    }
    if (result.hasExpectedHash)
        result.hashMatched = HashMatches(result.sha256Hex, expectedSha256Hex);
    if (result.hasPatterns) {
        /* Scan failure never fails the read-only query: the hash facts are
         * already complete, so the response keeps status "ok" and reports
         * pattern_scan_failed instead of dropping everything. */
        std::vector<TriagePatternHit> hits;
        if (!ScanFileForPatterns(platform, file, patterns, hits, error)) {
            result.patternScanFailed = true;
            result.win32Error = error;
        } else {
            result.patternHits = std::move(hits);
        }
    }
    return result;
}

bool ComputeFileSha256Hex(HANDLE file, std::string& sha256Hex, DWORD& error) {
    sha256Hex.clear();
    error = ERROR_SUCCESS;
    LARGE_INTEGER zero = {};
    if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
        error = GetLastError();
        if (error == ERROR_SUCCESS) error = ERROR_SEEK;
        return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectSize = 0, returned = 0;
    std::vector<unsigned char> object, buffer(64 * 1024);
    unsigned char digest[32] = {};
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm,
        BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status >= 0) status = BCryptGetProperty(algorithm,
        BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize),
        sizeof(objectSize), &returned, 0);
    if (status >= 0) {
        object.resize(objectSize);
        status = BCryptCreateHash(algorithm, &hash, object.data(), objectSize,
                                  nullptr, 0, 0);
    }
    while (status >= 0) {
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                      &read, nullptr)) {
            error = GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_READ_FAULT;
            status = -1;
            break;
        }
        if (!read) break;
        status = BCryptHashData(hash, buffer.data(), read, 0);
    }
    if (status >= 0) status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) {
        if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    sha256Hex.resize(64);
    for (size_t i = 0; i < sizeof(digest); ++i) {
        sha256Hex[i * 2] = hex[digest[i] >> 4];
        sha256Hex[i * 2 + 1] = hex[digest[i] & 15];
    }
    return true;
}

std::string ExecuteTriageAction(IResponseActionAudit& audit,
                                ITriagePlatform& platform,
                                const TriageRequest& request) {
    const char* action = request.kind == TriageKind::Connections
        ? "triage_connections"
        : request.kind == TriageKind::File ? "triage_file"
                                           : "triage_processes";
    /* Attempt first, exactly like sibling actions. pid stays 0: triage has
     * no process target. */
    ResponseActionRequest auditRequest;
    auditRequest.requestId = request.requestId;
    auditRequest.timestamp = request.timestamp;
    std::string auditError;
    const bool attemptRecorded =
        audit.AttemptAction(auditRequest, action, auditError);
    if (!attemptRecorded && auditError == "requestId replay") {
        /* Replay keeps the full (empty) result shape so clients validate
         * uniformly; nothing was executed and nothing was enumerated. */
        std::string replayFields;
        if (request.kind == TriageKind::File) {
            replayFields = ",\"path\":\"" + jsonlite::escape(request.path) + "\"";
        } else {
            const uint32_t effectiveMax =
                request.kind == TriageKind::Connections
                    ? (request.maxResults == 0 ? kTriageConnectionsDefaultResults
                                               : (std::min)(request.maxResults,
                                                            kTriageConnectionsMaxResults))
                    : (request.maxResults == 0 ? kTriageProcessesDefaultResults
                                               : (std::min)(request.maxResults,
                                                            kTriageProcessesMaxResults));
            replayFields = ",\"max_results\":" + std::to_string(effectiveMax) +
                ",\"count\":0,\"truncated\":false,\"" +
                (request.kind == TriageKind::Connections ? "connections"
                                                         : "processes") +
                "\":[]";
        }
        return TriageEnvelope(false, "replay", request.requestId, false,
                              ERROR_SUCCESS, replayFields);
    }
    /* Dry-run gating is a destructive-action concept; read-only triage
     * executes in both server modes (see header comment). Other audit
     * failures never block a read-only query; the response reports
     * audit_written false instead. */
    std::string dataFields;
    std::string status;
    DWORD win32Error = ERROR_SUCCESS;
    bool ok = false;
    if (request.kind == TriageKind::Processes) {
        TriageProcessesResult result = CollectTriageProcesses(
            platform, request.maxResults);
        if (request.includeSignature && result.status == "ok") {
            EnrichProcessSignatures(platform, result.processes,
                                    kTriageSignatureMaxChecks);
        }
        status = result.status;
        win32Error = result.win32Error;
        ok = status == "ok";
        /* The entries shape is emitted for every outcome (empty on error)
         * so client-side validation is uniform. */
        dataFields = BoundedEntriesData(
            "processes",
            request.maxResults == 0 ? kTriageProcessesDefaultResults
                                    : (std::min)(request.maxResults,
                                                 kTriageProcessesMaxResults),
            result.truncated,
            [&result](size_t index) {
                return ProcessEntryJson(result.processes[index]);
            },
            result.processes.size());
    } else if (request.kind == TriageKind::Connections) {
        const TriageConnectionsResult result = CollectTriageConnections(
            platform, request.maxResults);
        status = result.status;
        win32Error = result.win32Error;
        ok = status == "ok";
        dataFields = BoundedEntriesData(
            "connections",
            request.maxResults == 0 ? kTriageConnectionsDefaultResults
                                    : (std::min)(request.maxResults,
                                                 kTriageConnectionsMaxResults),
            result.truncated,
            [&result](size_t index) {
                return ConnectionEntryJson(result.connections[index]);
            },
            result.connections.size());
    } else {
        const TriageFileResult result = CollectTriageFile(
            platform, request.path, request.expectedSha256Hex);
        status = result.status;
        win32Error = result.win32Error;
        ok = status == "ok";
        dataFields = ",\"path\":\"" + jsonlite::escape(request.path) + "\"";
        if (ok) {
            dataFields += ",\"size_bytes\":" + std::to_string(result.sizeBytes);
            dataFields += ",\"created_100ns\":\"" +
                std::to_string(result.created100ns) + "\"";
            dataFields += ",\"modified_100ns\":\"" +
                std::to_string(result.modified100ns) + "\"";
            dataFields += ",\"sha256_hex\":\"" +
                jsonlite::escape(result.sha256Hex) + "\"";
            if (result.hasExpectedHash) {
                dataFields += ",\"hash_matched\":";
                dataFields += result.hashMatched ? "true" : "false";
            }
            if (result.hasPatterns) {
                dataFields += ",\"pattern_hits\":[";
                for (size_t i = 0; i < result.patternHits.size(); ++i) {
                    if (i != 0) dataFields += ",";
                    dataFields += "{\"index\":" +
                        std::to_string(result.patternHits[i].index);
                    dataFields += ",\"hits\":" +
                        std::to_string(result.patternHits[i].hits) + "}";
                }
                dataFields += "]";
                if (result.patternScanFailed)
                    dataFields += ",\"pattern_scan_failed\":true";
            }
        }
    }
    bool auditWritten = attemptRecorded;
    if (attemptRecorded) {
        ResponseActionResult auditResult;
        auditResult.requestId = request.requestId;
        auditResult.status = status;
        auditResult.win32Error = win32Error;
        std::string outcomeError;
        if (!audit.OutcomeAction(auditResult, action, outcomeError))
            auditWritten = false;
    }
    return TriageEnvelope(ok, status, request.requestId, auditWritten,
                          win32Error, dataFields);
}

} // namespace response_triage
} // namespace edr
