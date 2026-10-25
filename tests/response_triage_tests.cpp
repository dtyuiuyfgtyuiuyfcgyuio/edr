/* Read-only remote triage: protocol parsing, bounded collection, platform
 * seam fakes, audit semantics, and real temp-file checks. Runs without any
 * named pipe; the ledger is exercised through ResponseAuditLedger directly. */
#include "response_triage_tests.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "json_lite.h"
#include "response_server.h"
#include "response_triage.h"

using namespace edr;

namespace {

#define TRIAGE_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition) {
        throw std::runtime_error("response triage test failed at line " +
            std::to_string(line) + ": " + expression);
    }
}

constexpr size_t kAddressSize = 16;
constexpr const char* kSha256OfAbc =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
constexpr const char* kSha256OfEmpty =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

uint64_t NowTicks() {
    FILETIME now;
    GetSystemTimePreciseAsFileTime(&now);
    return (static_cast<uint64_t>(now.dwHighDateTime) << 32) |
           now.dwLowDateTime;
}

std::string NowFileTime() { return std::to_string(NowTicks()); }

std::string Utf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(),
        static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) throw std::runtime_error("UTF-16 to UTF-8 failed");
    std::string out(static_cast<size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, wide.c_str(),
            static_cast<int>(wide.size()), out.data(), size, nullptr,
            nullptr) != size) {
        throw std::runtime_error("UTF-16 to UTF-8 failed");
    }
    return out;
}

std::wstring Wide(const std::string& utf8) {
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (size <= 0) throw std::runtime_error("UTF-8 to UTF-16 failed");
    std::wstring out(static_cast<size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
            static_cast<int>(utf8.size()), out.data(), size) != size) {
        throw std::runtime_error("UTF-8 to UTF-16 failed");
    }
    return out;
}

const jsonlite::Value& Field(const jsonlite::Value& value, const char* key) {
    const jsonlite::Value* found = value.find(key);
    if (!found) {
        throw std::runtime_error(std::string("missing response field: ") + key);
    }
    return *found;
}

/* ------------------------------------------------------------------ */
/* Platform seam fake.                                                 */
/* ------------------------------------------------------------------ */

class FakeTriagePlatform final
    : public response_triage::ITriagePlatform {
public:
    std::vector<response_triage::ProcessEntry> processSource;
    bool failProcesses = false;
    DWORD processError = ERROR_ACCESS_DENIED;
    int processSinkCalls = 0;

    std::vector<response_triage::ConnectionEntry> connectionSource;
    bool failConnections = false;
    DWORD connectionError = ERROR_NOT_SUPPORTED;

    bool failAttributes = false;
    DWORD attributeError = ERROR_FILE_NOT_FOUND;
    DWORD attributes = FILE_ATTRIBUTE_NORMAL;
    bool failOpen = false;
    DWORD openError = ERROR_ACCESS_DENIED;
    BY_HANDLE_FILE_INFORMATION info = {};
    bool failInformation = false;
    bool failHash = false;
    std::string hash = std::string(64, 'a');
    int closeCalls = 0;

    bool EnumerateProcesses(const std::function<bool(
        const response_triage::ProcessEntry&)>& sink,
        DWORD& error) override {
        if (failProcesses) { error = processError; return false; }
        for (const auto& entry : processSource) {
            ++processSinkCalls;
            if (!sink(entry)) break;
        }
        return true;
    }

    bool EnumerateConnections(
        std::vector<response_triage::ConnectionEntry>& entries,
        DWORD& error) override {
        if (failConnections) { error = connectionError; return false; }
        entries = connectionSource;
        return true;
    }

    bool Attributes(const std::wstring& path, DWORD& valueOut,
                    DWORD& error) override {
        (void)path;
        if (failAttributes) { error = attributeError; return false; }
        valueOut = attributes;
        return true;
    }

    bool OpenFileRead(const std::wstring& path, HANDLE& file,
                      DWORD& error) override {
        (void)path;
        if (failOpen) { error = openError; return false; }
        file = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1234));
        return true;
    }

    bool FileInformation(HANDLE file, BY_HANDLE_FILE_INFORMATION& valueOut,
                         DWORD& error) override {
        (void)file;
        if (failInformation) { error = ERROR_READ_FAULT; return false; }
        valueOut = info;
        return true;
    }

    bool HashFile(HANDLE file, std::string& sha256Hex, DWORD& error) override {
        (void)file;
        if (failHash) { error = ERROR_GEN_FAILURE; return false; }
        sha256Hex = hash;
        return true;
    }

    /* Pattern-scan seam: serves an in-memory byte stream per read position. */
    std::vector<unsigned char> fileBytes;
    bool failSeek = false;
    bool failRead = false;
    size_t readCursor = 0;

    bool SeekBegin(HANDLE file, DWORD& error) override {
        (void)file;
        if (failSeek) { error = ERROR_SEEK; return false; }
        readCursor = 0;
        error = ERROR_SUCCESS;
        return true;
    }

    bool ReadChunk(HANDLE file, unsigned char* buffer, DWORD bytesToRead,
                   DWORD& read, DWORD& error) override {
        (void)file;
        if (failRead) { error = ERROR_READ_FAULT; read = 0; return false; }
        read = static_cast<DWORD>(
            (std::min)(static_cast<size_t>(bytesToRead),
                       fileBytes.size() - readCursor));
        if (read != 0)
            std::memcpy(buffer, fileBytes.data() + readCursor, read);
        readCursor += read;
        error = ERROR_SUCCESS;
        return true;
    }

    /* Signature seam: canned statuses keyed by path suffix, else not_checked. */
    std::map<std::wstring, std::string> signatureByPath;
    int signatureCalls = 0;

    bool VerifySignature(const std::wstring& path, std::string& status,
                         DWORD& error) override {
        ++signatureCalls;
        const auto found = signatureByPath.find(path);
        if (found != signatureByPath.end()) {
            status = found->second;
            error = ERROR_SUCCESS;
            return true;
        }
        status = "not_checked";
        error = ERROR_CALL_NOT_IMPLEMENTED;
        return false;
    }

    void Close(HANDLE file) override {
        (void)file;
        ++closeCalls;
    }
};

/* Audit seam fake that records the action names and can force failures. */
class FakeAudit final : public IResponseActionAudit {
public:
    bool failAttempt = false;    /* generic attempt failure */
    bool replayAttempt = false;  /* error "requestId replay" */
    bool failOutcome = false;
    bool pending = false;
    std::vector<std::string> attemptActions;
    std::vector<std::string> outcomeActions;
    std::vector<std::string> outcomeStatuses;

    bool AttemptAction(const ResponseActionRequest& request,
                       const char* action, std::string& error) override {
        (void)request;
        if (replayAttempt) { error = "requestId replay"; return false; }
        if (failAttempt) { error = "response audit is not open"; return false; }
        attemptActions.emplace_back(action ? action : "");
        pending = true;
        return true;
    }

    bool OutcomeAction(const ResponseActionResult& result, const char* action,
                       std::string& error) override {
        if (!pending) {
            error = "response audit has no pending attempt";
            return false;
        }
        if (failOutcome) { error = "append response outcome"; return false; }
        outcomeActions.emplace_back(action ? action : "");
        outcomeStatuses.push_back(result.status);
        pending = false;
        return true;
    }

    bool Attempt(const ResponseActionRequest& request,
                 std::string& error) override {
        return AttemptAction(request, "terminate", error);
    }

    bool Outcome(const ResponseActionResult& result,
                 std::string& error) override {
        return OutcomeAction(result, "terminate", error);
    }

    bool AttemptDeleteFile(const DeleteFileRequest& request,
                           std::string& error) override {
        (void)request;
        error = "unused";
        return false;
    }

    bool OutcomeDeleteFile(const DeleteFileResult& result,
                           std::string& error) override {
        (void)result;
        error = "unused";
        return false;
    }
};

/* ------------------------------------------------------------------ */
/* Request payload helpers.                                            */
/* ------------------------------------------------------------------ */

std::string ActionPayload(const std::string& action,
                          const std::string& extra) {
    return "{\"version\":1,\"requestId\":\"aaaaaaaa-bbbb-cccc\",\"timestamp\":\"" +
        NowFileTime() + "\",\"action\":\"" + action + "\"" + extra + "}";
}

std::string ProcessesPayload(const std::string& extra = "") {
    return ActionPayload("triage_processes", extra);
}

std::string ConnectionsPayload(const std::string& extra = "") {
    return ActionPayload("triage_connections", extra);
}

std::string FilePayload(const std::string& target) {
    return ActionPayload("triage_file", ",\"target\":" + target);
}

/* Returns the parse error, or "" when the payload was accepted. */
std::string ParseError(const std::string& payload) {
    ResponseRequest request;
    std::string error;
    if (ParseResponseRequest(payload, NowTicks(), GetCurrentProcessId(),
                             request, error)) {
        return {};
    }
    return error;
}

ResponseRequest ParseOk(const std::string& payload) {
    ResponseRequest request;
    std::string error;
    if (!ParseResponseRequest(payload, NowTicks(), GetCurrentProcessId(),
                              request, error)) {
        throw std::runtime_error("parse unexpectedly rejected: " + error);
    }
    return request;
}

/* ------------------------------------------------------------------ */
/* Temp file helpers.                                                  */
/* ------------------------------------------------------------------ */

class TempDirGuard {
public:
    TempDirGuard() {
        wchar_t base[MAX_PATH];
        const DWORD chars = GetTempPathW(MAX_PATH, base);
        TRIAGE_CHECK(chars > 0 && chars < MAX_PATH);
        path = std::wstring(base) + L"edr-triage-test-" +
            std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        TRIAGE_CHECK(CreateDirectoryW(path.c_str(), nullptr));
    }
    ~TempDirGuard() {
        WIN32_FIND_DATAW data = {};
        HANDLE find = FindFirstFileW((path + L"\\*").c_str(), &data);
        if (find != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(data.cFileName, L".") == 0 ||
                    wcscmp(data.cFileName, L"..") == 0) {
                    continue;
                }
                const std::wstring full = path + L"\\" + data.cFileName;
                if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    RemoveDirectoryW(full.c_str());
                } else {
                    DeleteFileW(full.c_str());
                }
            } while (FindNextFileW(find, &data));
            FindClose(find);
        }
        RemoveDirectoryW(path.c_str());
    }
    std::wstring path;
};

void WriteFileBytes(const std::wstring& path, const char* data, size_t size) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("create temp file failed");
    }
    DWORD written = 0;
    const BOOL ok = size == 0 ||
        (WriteFile(file, data, static_cast<DWORD>(size), &written, nullptr) &&
         written == size);
    CloseHandle(file);
    if (!ok) throw std::runtime_error("write temp file failed");
}

std::vector<std::string> ReadLines(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("read audit file failed");
    }
    std::string blob;
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(file, buffer, sizeof(buffer), &read, nullptr) && read) {
        blob.append(buffer, read);
    }
    CloseHandle(file);
    std::vector<std::string> lines;
    size_t start = 0;
    while (start < blob.size()) {
        size_t end = blob.find('\n', start);
        if (end == std::string::npos) end = blob.size();
        std::string line = blob.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(line);
        start = end + 1;
    }
    return lines;
}

/* ------------------------------------------------------------------ */
/* Tests.                                                              */
/* ------------------------------------------------------------------ */

void TestTriageParseAcceptsAndBounds() {
    ResponseRequest request = ParseOk(ProcessesPayload());
    TRIAGE_CHECK(request.kind == ResponseRequest::Kind::TriageProcesses);
    TRIAGE_CHECK(request.maxResults == 0);
    TRIAGE_CHECK(!request.triageIncludeSignature);
    request = ParseOk(ProcessesPayload(",\"max_results\":1"));
    TRIAGE_CHECK(request.maxResults == 1);
    request = ParseOk(ProcessesPayload(",\"max_results\":200"));
    TRIAGE_CHECK(request.maxResults == 200);
    request = ParseOk(ConnectionsPayload(",\"max_results\":512"));
    TRIAGE_CHECK(request.kind == ResponseRequest::Kind::TriageConnections);
    TRIAGE_CHECK(request.maxResults == 512);
    request = ParseOk(ConnectionsPayload());
    TRIAGE_CHECK(request.kind == ResponseRequest::Kind::TriageConnections);

    /* include_signature: processes-only opt-in Authenticode enrichment. */
    request = ParseOk(ProcessesPayload(",\"include_signature\":true"));
    TRIAGE_CHECK(request.triageIncludeSignature);
    request = ParseOk(ProcessesPayload(",\"include_signature\":false"));
    TRIAGE_CHECK(!request.triageIncludeSignature);
    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"include_signature\":\"true\"")) ==
                 "include_signature must be boolean");
    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"include_signature\":1")) ==
                 "include_signature must be boolean");
    TRIAGE_CHECK(ParseError(ConnectionsPayload(",\"include_signature\":true")) ==
                 "unknown field 'include_signature'");

    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"max_results\":0")) ==
                 "max_results must be an integer in [1, 200]");
    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"max_results\":201")) ==
                 "max_results must be an integer in [1, 200]");
    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"max_results\":1.5")) ==
                 "max_results must be an integer in [1, 200]");
    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"max_results\":\"100\"")) ==
                 "max_results must be an integer in [1, 200]");
    TRIAGE_CHECK(ParseError(ConnectionsPayload(",\"max_results\":513")) ==
                 "max_results must be an integer in [1, 512]");
    TRIAGE_CHECK(ParseError(ProcessesPayload(",\"max_results\":5,\"x\":1")) ==
                 "unknown field 'x'");
    /* Sibling invariants still hold on the new actions. */
    {
        std::string payload = ProcessesPayload();
        payload.replace(payload.find("\"version\":1"), 11, "\"version\":2");
        TRIAGE_CHECK(!ParseError(payload).empty());
    }
    {
        std::string payload = ProcessesPayload();
        payload.replace(payload.find("aaaaaaaa-bbbb-cccc"), 18, "short");
        TRIAGE_CHECK(!ParseError(payload).empty());
    }
    {
        /* Stale timestamp is outside the 60 second window. */
        std::string payload = ProcessesPayload();
        payload.replace(payload.find("\"timestamp\":\"") + 13, 1, "9");
        TRIAGE_CHECK(!ParseError(payload).empty());
    }
    TRIAGE_CHECK(!ParseError("{\"version\":1,\"requestId\":\"aaaaaaaa-bbbb-cccc\",\"timestamp\":\"" +
                             NowFileTime() + "\",\"action\":\"triage_nope\"}")
                       .empty());
}

void TestTriageFileParseRules() {
    ResponseRequest request =
        ParseOk(FilePayload("{\"path\":\"C:\\\\Windows\\\\notepad.exe\"}"));
    TRIAGE_CHECK(request.kind == ResponseRequest::Kind::TriageFile);
    TRIAGE_CHECK(request.path == "C:\\Windows\\notepad.exe");
    TRIAGE_CHECK(request.sha256Hex.empty());

    request = ParseOk(FilePayload(
        "{\"path\":\"C:\\\\Windows\\\\notepad.exe\",\"sha256\":\"" +
        std::string(kSha256OfAbc) + "\"}"));
    TRIAGE_CHECK(request.sha256Hex == kSha256OfAbc);

    /* Uppercase hex is accepted and preserved (match is case-insensitive). */
    std::string upper(kSha256OfAbc);
    std::transform(upper.begin(), upper.end(), upper.begin(), [](char c) {
        return c >= 'a' && c <= 'f'
            ? static_cast<char>(c - 'a' + 'A') : c;
    });
    request = ParseOk(FilePayload(
        "{\"path\":\"C:\\\\Windows\\\\notepad.exe\",\"sha256\":\"" + upper +
        "\"}"));
    TRIAGE_CHECK(request.sha256Hex == upper);

    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\Windows\\\\notepad.exe\",\"sha256\":\"abc\"}")) ==
        "target.sha256 must be 64 hex characters");
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\Windows\\\\notepad.exe\",\"sha256\":\"" +
        std::string(63, 'a') + "\"}")) ==
        "target.sha256 must be 64 hex characters");
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\Windows\\\\notepad.exe\",\"sha256\":\"\"}")) ==
        "target.sha256 must be 64 hex characters");
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\Windows\\\\notepad.exe\",\"sha256\":5}")) ==
        "target.sha256 must be 64 hex characters");
    TRIAGE_CHECK(ParseError(FilePayload("{\"path\":\"C:\\\\x\\\\y.exe\",\"nope\":1}")) ==
                 "unknown field 'nope'");
    TRIAGE_CHECK(!ParseError(ActionPayload("triage_file", "")).empty());
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"\\\\\\\\srv\\\\share\\\\file.txt\"}")) ==
        "triage_file target path is invalid");
}

void TestTriageFilePatternsParseRules() {
    /* Valid: single, multiple, mixed-case hex, 8-entry cap, 128-hex max. */
    ResponseRequest request = ParseOk(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[\"414243\"]}"));
    TRIAGE_CHECK(request.kind == ResponseRequest::Kind::TriageFile);
    TRIAGE_CHECK(request.triageFilePatterns.size() == 1);
    TRIAGE_CHECK(request.triageFilePatterns[0] == "414243");

    std::string many;
    for (int i = 0; i < 8; ++i) {
        if (i != 0) many += ",";
        many += "\"4d\"";
    }
    request = ParseOk(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[" + many + "]}"));
    TRIAGE_CHECK(request.triageFilePatterns.size() == 8);

    request = ParseOk(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[\"" +
        std::string(128, 'a') + "\"]}"));
    TRIAGE_CHECK(request.triageFilePatterns[0].size() == 128);

    request = ParseOk(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"sha256\":\"" +
        std::string(kSha256OfAbc) + "\",\"patterns\":[\"4142\"]}"));
    TRIAGE_CHECK(request.triageFilePatterns.size() == 1);
    TRIAGE_CHECK(request.sha256Hex == kSha256OfAbc);

    const char* kReject =
        "target.patterns entries must be 2..128 even-length hex strings";
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[\"414\"]}")) == kReject);
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[\"41g2\"]}")) == kReject);
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[\"\"]}")) == kReject);
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[\"" +
        std::string(130, 'a') + "\"]}")) == kReject);
    std::string nine;
    for (int i = 0; i < 9; ++i) {
        if (i != 0) nine += ",";
        nine += "\"4d\"";
    }
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[" + nine + "]}")) ==
        "target.patterns must be 1..8 hex strings");
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[]}")) ==
        "target.patterns must be 1..8 hex strings");
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":\"4142\"}")) ==
        "target.patterns must be 1..8 hex strings");
    TRIAGE_CHECK(ParseError(FilePayload(
        "{\"path\":\"C:\\\\a.bin\",\"patterns\":[5]}")) == kReject);
}

static std::vector<unsigned char> HexBytes(const std::string& hex) {
    std::vector<unsigned char> bytes;
    auto nibble = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return c - 'A' + 10;
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        bytes.push_back(static_cast<unsigned char>(
            (nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    return bytes;
}

void TestCollectTriageFilePatterns() {
    FakeTriagePlatform platform;
    platform.attributes = FILE_ATTRIBUTE_NORMAL;
    platform.info.dwFileAttributes = FILE_ATTRIBUTE_NORMAL;

    /* "ABCD" + "XY" x3 with separators: one pattern hits 3, the other 0. */
    platform.fileBytes = {'A', 'B', 'C', 'D', 'X', 'Y', 'a', 'X', 'Y', 'b',
                          'X', 'Y', 'c'};
    auto result = response_triage::CollectTriageFile(
        platform, "C:\\a.bin", "",
        {HexBytes("5859"), HexBytes("5a5a")});
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.hasPatterns);
    TRIAGE_CHECK(!result.patternScanFailed);
    TRIAGE_CHECK(result.patternHits.size() == 1);
    TRIAGE_CHECK(result.patternHits[0].index == 0);
    TRIAGE_CHECK(result.patternHits[0].hits == 3);

    /* Non-overlapping forward scan: "aa" against "aaa" counts one hit. */
    platform.fileBytes = {'a', 'a', 'a'};
    platform.readCursor = 0;
    result = response_triage::CollectTriageFile(
        platform, "C:\\a.bin", "", {HexBytes("6161")});
    TRIAGE_CHECK(result.patternHits.size() == 1);
    TRIAGE_CHECK(result.patternHits[0].hits == 1);

    /* Pattern spanning the 64 KiB chunk boundary is still found. */
    std::vector<unsigned char> big(response_triage::kTriageScanChunkBytes + 8,
                                   '.');
    big[response_triage::kTriageScanChunkBytes - 1] = 'M';
    big[response_triage::kTriageScanChunkBytes] = 'A';
    big[response_triage::kTriageScanChunkBytes + 1] = 'R';
    big[response_triage::kTriageScanChunkBytes + 2] = 'K';
    platform.fileBytes = std::move(big);
    platform.readCursor = 0;
    result = response_triage::CollectTriageFile(
        platform, "C:\\a.bin", "", {HexBytes("4d41524b")});
    TRIAGE_CHECK(result.patternHits.size() == 1);
    TRIAGE_CHECK(result.patternHits[0].hits == 1);

    /* Occurrence cap: 1500 one-byte 'x' occurrences report exactly 1000. */
    platform.fileBytes.assign(1500, 'x');
    platform.readCursor = 0;
    result = response_triage::CollectTriageFile(
        platform, "C:\\a.bin", "", {HexBytes("78")});
    TRIAGE_CHECK(result.patternHits.size() == 1);
    TRIAGE_CHECK(result.patternHits[0].hits ==
                 response_triage::kTriageFilePatternHitsCap);

    /* Patterns ride along with an expected hash; independent results. */
    platform.fileBytes = {'a', 'b', 'c'};
    platform.readCursor = 0;
    result = response_triage::CollectTriageFile(
        platform, "C:\\a.bin", std::string(64, '0'), {HexBytes("616263")});
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.hasExpectedHash);
    TRIAGE_CHECK(!result.hashMatched);
    TRIAGE_CHECK(result.patternHits.size() == 1);
    TRIAGE_CHECK(result.patternHits[0].hits == 1);

    /* Mid-scan read failure keeps the hash facts, marks the scan failed. */
    platform.fileBytes = {'a', 'b', 'c'};
    platform.readCursor = 0;
    platform.failRead = true;
    result = response_triage::CollectTriageFile(
        platform, "C:\\a.bin", "", {HexBytes("6162")});
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.patternScanFailed);
    TRIAGE_CHECK(result.patternHits.empty());
    platform.failRead = false;

    /* No patterns requested: scan fields stay absent/false. */
    platform.fileBytes = {'a'};
    platform.readCursor = 0;
    result = response_triage::CollectTriageFile(platform, "C:\\a.bin", "");
    TRIAGE_CHECK(!result.hasPatterns);
    TRIAGE_CHECK(result.patternHits.empty());
}

void TestCollectTriageProcessesOrderingAndBounds() {
    FakeTriagePlatform platform;
    auto make = [](uint32_t pid, uint64_t created) {
        response_triage::ProcessEntry entry;
        entry.pid = pid;
        entry.parentPid = 4;
        entry.createTime100ns = created;
        entry.imagePath = "C:\\x\\p" + std::to_string(pid) + ".exe";
        return entry;
    };
    platform.processSource.push_back(make(1, 300));
    platform.processSource.push_back(make(2, 900));
    platform.processSource.push_back(make(3, 500));
    platform.processSource.push_back(make(4, 500)); /* tie on create time */

    auto result = response_triage::CollectTriageProcesses(platform, 0);
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.processes.size() == 4);
    TRIAGE_CHECK(!result.truncated);
    TRIAGE_CHECK(result.processes[0].pid == 2);
    TRIAGE_CHECK(result.processes[1].pid == 3); /* tie broken by pid asc */
    TRIAGE_CHECK(result.processes[2].pid == 4);
    TRIAGE_CHECK(result.processes[3].pid == 1);

    result = response_triage::CollectTriageProcesses(platform, 2);
    TRIAGE_CHECK(result.processes.size() == 2);
    TRIAGE_CHECK(result.truncated);
    TRIAGE_CHECK(result.processes[0].pid == 2);
    TRIAGE_CHECK(result.processes[1].pid == 3);

    /* Scan cap: the sink stops after kTriageMaxScanEntries entries. */
    platform.processSource.clear();
    platform.processSinkCalls = 0;
    for (uint32_t i = 0; i < 5000; ++i) {
        platform.processSource.push_back(make(i + 1, i + 1));
    }
    result = response_triage::CollectTriageProcesses(platform, 200);
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.processes.size() == 200);
    /* Only the first kTriageMaxScanEntries sources were scanned. */
    TRIAGE_CHECK(result.processes.front().pid ==
                 response_triage::kTriageMaxScanEntries);
    TRIAGE_CHECK(result.processes.back().pid ==
                 response_triage::kTriageMaxScanEntries - 199);
    TRIAGE_CHECK(result.truncated);
    TRIAGE_CHECK(platform.processSinkCalls ==
                 response_triage::kTriageMaxScanEntries + 1);

    /* Enumeration failure is explicit, never invented. */
    platform.failProcesses = true;
    platform.processError = ERROR_ACCESS_DENIED;
    result = response_triage::CollectTriageProcesses(platform, 100);
    TRIAGE_CHECK(result.status == "error");
    TRIAGE_CHECK(result.win32Error == ERROR_ACCESS_DENIED);
    TRIAGE_CHECK(result.processes.empty());
}

response_triage::ConnectionEntry MakeConnection(
    bool tcp, const unsigned char* address, uint16_t port, uint32_t pid,
    const char* state) {
    response_triage::ConnectionEntry entry;
    entry.tcp = tcp;
    std::copy(address, address + 4, entry.local.address.begin());
    entry.local.port = port;
    char text[32];
    std::snprintf(text, sizeof(text), "%u.%u.%u.%u:%u",
                  address[0], address[1], address[2], address[3],
                  static_cast<unsigned>(port));
    entry.local.text = text;
    entry.hasRemote = tcp;
    if (tcp) {
        entry.remote = entry.local;
    }
    entry.state = tcp ? state : "";
    entry.pid = pid;
    return entry;
}

void TestCollectTriageConnectionsOrderingAndBounds() {
    FakeTriagePlatform platform;
    static const unsigned char a1[4] = {10, 0, 0, 2};
    static const unsigned char a2[4] = {10, 0, 0, 10};
    static const unsigned char a3[4] = {192, 168, 1, 5};
    platform.connectionSource.push_back(
        MakeConnection(false, a3, 5353, 900, ""));
    platform.connectionSource.push_back(
        MakeConnection(true, a2, 443, 42, "established"));
    platform.connectionSource.push_back(
        MakeConnection(true, a1, 80, 7, "listen"));

    auto result = response_triage::CollectTriageConnections(platform, 0);
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.connections.size() == 3);
    TRIAGE_CHECK(!result.truncated);
    TRIAGE_CHECK(result.connections[0].tcp);
    TRIAGE_CHECK(result.connections[0].local.text == "10.0.0.2:80");
    TRIAGE_CHECK(result.connections[1].local.text == "10.0.0.10:443");
    TRIAGE_CHECK(result.connections[2].local.text == "192.168.1.5:5353");
    TRIAGE_CHECK(!result.connections[2].hasRemote);
    TRIAGE_CHECK(result.connections[2].state.empty());

    result = response_triage::CollectTriageConnections(platform, 2);
    TRIAGE_CHECK(result.connections.size() == 2);
    TRIAGE_CHECK(result.truncated);
    TRIAGE_CHECK(result.connections[0].tcp);
    TRIAGE_CHECK(result.connections[1].tcp);

    platform.failConnections = true;
    platform.connectionError = ERROR_NO_DATA;
    result = response_triage::CollectTriageConnections(platform, 256);
    TRIAGE_CHECK(result.status == "error");
    TRIAGE_CHECK(result.win32Error == ERROR_NO_DATA);
    TRIAGE_CHECK(result.connections.empty());
}

void TestExecuteTriageProcessesEnvelopeAndAudit() {
    FakeTriagePlatform platform;
    auto make = [](uint32_t pid, uint64_t created) {
        response_triage::ProcessEntry entry;
        entry.pid = pid;
        entry.parentPid = 4;
        entry.createTime100ns = created;
        return entry;
    };
    platform.processSource.push_back(make(1, 300));
    platform.processSource.push_back(make(2, 900));
    platform.processSource.push_back(make(3, 500));

    FakeAudit audit;
    response_triage::TriageRequest request;
    request.requestId = "triage-envelope-00000001";
    request.timestamp = NowFileTime();
    request.kind = response_triage::TriageKind::Processes;
    request.maxResults = 2;
    const std::string response =
        response_triage::ExecuteTriageAction(audit, platform, request);

    TRIAGE_CHECK(audit.attemptActions ==
                 std::vector<std::string>{"triage_processes"});
    TRIAGE_CHECK(audit.outcomeActions ==
                 std::vector<std::string>{"triage_processes"});
    TRIAGE_CHECK(audit.outcomeStatuses == std::vector<std::string>{"ok"});

    const auto parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "version").number == 1);
    TRIAGE_CHECK(Field(parsed, "ok").boolean);
    TRIAGE_CHECK(Field(parsed, "effective_mode").str == "real");
    TRIAGE_CHECK(Field(parsed, "status").str == "ok");
    TRIAGE_CHECK(Field(parsed, "requestId").str == request.requestId);
    TRIAGE_CHECK(Field(parsed, "audit_written").boolean);
    TRIAGE_CHECK(Field(parsed, "win32_error").number == 0);
    TRIAGE_CHECK(Field(parsed, "max_results").number == 2);
    TRIAGE_CHECK(Field(parsed, "count").number == 2);
    TRIAGE_CHECK(Field(parsed, "truncated").boolean);
    const auto& processes = Field(parsed, "processes");
    TRIAGE_CHECK(processes.array.size() == 2);
    TRIAGE_CHECK(Field(processes.array[0], "pid").number == 2);
    TRIAGE_CHECK(Field(processes.array[0], "create_time_100ns").str == "900");
    TRIAGE_CHECK(Field(processes.array[0], "parent_pid").number == 4);
    TRIAGE_CHECK(Field(processes.array[1], "pid").number == 3);
}

void TestExecuteTriageAuditBestEffort() {
    FakeTriagePlatform platform;
    response_triage::ProcessEntry entry;
    entry.pid = 11;
    entry.createTime100ns = 5;
    platform.processSource.push_back(entry);

    /* Attempt failure never blocks a read-only query. */
    FakeAudit audit;
    audit.failAttempt = true;
    response_triage::TriageRequest request;
    request.requestId = "triage-noaudit-00000001";
    request.timestamp = NowFileTime();
    request.kind = response_triage::TriageKind::Processes;
    const std::string response =
        response_triage::ExecuteTriageAction(audit, platform, request);
    const auto parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "ok").boolean);
    TRIAGE_CHECK(Field(parsed, "status").str == "ok");
    TRIAGE_CHECK(!Field(parsed, "audit_written").boolean);
    TRIAGE_CHECK(Field(parsed, "count").number == 1);
    TRIAGE_CHECK(audit.attemptActions.empty());
    TRIAGE_CHECK(audit.outcomeActions.empty());

    /* Outcome failure keeps the data and reports the audit miss. */
    FakeAudit outcomeFails;
    outcomeFails.failOutcome = true;
    const std::string outcomeResponse = response_triage::ExecuteTriageAction(
        outcomeFails, platform, request);
    const auto parsedOutcome = jsonlite::parse(outcomeResponse);
    TRIAGE_CHECK(Field(parsedOutcome, "ok").boolean);
    TRIAGE_CHECK(!Field(parsedOutcome, "audit_written").boolean);
    TRIAGE_CHECK(Field(parsedOutcome, "count").number == 1);
    TRIAGE_CHECK(outcomeFails.outcomeActions.empty());
}

void TestExecuteTriageReplayRejectedWithoutExecution() {
    FakeTriagePlatform platform;
    FakeAudit audit;
    audit.replayAttempt = true;
    response_triage::TriageRequest request;
    request.requestId = "triage-replay-000000001";
    request.timestamp = NowFileTime();
    request.kind = response_triage::TriageKind::Processes;
    request.maxResults = 50;
    const std::string response =
        response_triage::ExecuteTriageAction(audit, platform, request);
    const auto parsed = jsonlite::parse(response);
    TRIAGE_CHECK(!Field(parsed, "ok").boolean);
    TRIAGE_CHECK(Field(parsed, "status").str == "replay");
    TRIAGE_CHECK(!Field(parsed, "audit_written").boolean);
    TRIAGE_CHECK(Field(parsed, "count").number == 0);
    TRIAGE_CHECK(Field(parsed, "max_results").number == 50);
    TRIAGE_CHECK(Field(parsed, "processes").array.empty());
    TRIAGE_CHECK(platform.processSinkCalls == 0);

    /* Connections replay: same envelope, no enumeration. */
    request.kind = response_triage::TriageKind::Connections;
    const std::string connectionsResponse = response_triage::ExecuteTriageAction(
        audit, platform, request);
    const auto parsedConnections = jsonlite::parse(connectionsResponse);
    TRIAGE_CHECK(Field(parsedConnections, "status").str == "replay");
    TRIAGE_CHECK(Field(parsedConnections, "count").number == 0);
    TRIAGE_CHECK(Field(parsedConnections, "connections").array.empty());
}

void TestExecuteTriageFileDataFields() {
    FakeTriagePlatform platform;
    platform.info.nFileSizeLow = 5;
    platform.info.ftCreationTime.dwHighDateTime = 1;
    platform.info.ftLastWriteTime.dwHighDateTime = 2;
    platform.hash = std::string(64, 'a');

    FakeAudit audit;
    response_triage::TriageRequest request;
    request.requestId = "triage-filedata-00000001";
    request.timestamp = NowFileTime();
    request.kind = response_triage::TriageKind::File;
    request.path = "C:\\x\\y.txt";

    /* No expected hash: hash_matched is absent. */
    std::string response =
        response_triage::ExecuteTriageAction(audit, platform, request);
    auto parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "ok").boolean);
    TRIAGE_CHECK(Field(parsed, "status").str == "ok");
    TRIAGE_CHECK(Field(parsed, "path").str == "C:\\x\\y.txt");
    TRIAGE_CHECK(Field(parsed, "size_bytes").number == 5);
    TRIAGE_CHECK(Field(parsed, "created_100ns").str ==
                 std::to_string((1ULL << 32)));
    TRIAGE_CHECK(Field(parsed, "modified_100ns").str ==
                 std::to_string((2ULL << 32)));
    TRIAGE_CHECK(Field(parsed, "sha256_hex").str == platform.hash);
    TRIAGE_CHECK(parsed.find("hash_matched") == nullptr);
    TRIAGE_CHECK(platform.closeCalls == 1);

    /* Expected hash, uppercase: case-insensitive match. */
    std::string upper(64, 'A');
    request.expectedSha256Hex = upper;
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "hash_matched").boolean);

    /* Expected hash mismatch is data, not failure. */
    request.expectedSha256Hex = std::string(64, '0');
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "ok").boolean);
    TRIAGE_CHECK(!Field(parsed, "hash_matched").boolean);

    /* Policy rejections carry their status and skip the handle. */
    const int closeCallsAfterOk = platform.closeCalls;
    platform.attributes = FILE_ATTRIBUTE_DIRECTORY;
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(!Field(parsed, "ok").boolean);
    TRIAGE_CHECK(Field(parsed, "status").str == "directory");
    TRIAGE_CHECK(Field(parsed, "win32_error").number == ERROR_ACCESS_DENIED);
    TRIAGE_CHECK(platform.closeCalls == closeCallsAfterOk);

    platform.attributes = FILE_ATTRIBUTE_REPARSE_POINT;
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "status").str == "reparse_rejected");

    platform.attributes = FILE_ATTRIBUTE_NORMAL;
    platform.failAttributes = true;
    platform.attributeError = ERROR_FILE_NOT_FOUND;
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "status").str == "not_found");
    TRIAGE_CHECK(Field(parsed, "win32_error").number == ERROR_FILE_NOT_FOUND);

    platform.attributeError = ERROR_ACCESS_DENIED;
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "status").str == "access_denied");

    platform.failAttributes = false;
    platform.info.nFileSizeHigh = 1; /* > 64 MiB */
    response = response_triage::ExecuteTriageAction(audit, platform, request);
    parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "status").str == "file_too_large");
    TRIAGE_CHECK(platform.closeCalls == closeCallsAfterOk + 1);
    TRIAGE_CHECK(parsed.find("sha256_hex") == nullptr);
    platform.info.nFileSizeHigh = 0;

    /* Invalid paths never touch the platform. */
    const int closeCallsBefore = platform.closeCalls;
    for (const char* bad : {"", "relative.txt", "\\\\.\\PhysicalDrive0"}) {
        request.path = bad;
        response = response_triage::ExecuteTriageAction(audit, platform, request);
        parsed = jsonlite::parse(response);
        TRIAGE_CHECK(Field(parsed, "status").str == "invalid_path");
    }
    TRIAGE_CHECK(platform.closeCalls == closeCallsBefore);
    request.path = "C:\\x\\y.txt";
}

void TestExecuteTriageResponseBudget() {
    FakeTriagePlatform platform;
    for (uint32_t i = 0; i < 100; ++i) {
        response_triage::ProcessEntry entry;
        entry.pid = i + 1;
        entry.parentPid = 4;
        entry.createTime100ns = 1000 + i;
        entry.imagePath = std::string(3000, 'x');
        platform.processSource.push_back(entry);
    }
    FakeAudit audit;
    response_triage::TriageRequest request;
    request.requestId = "triage-budget-000000001";
    request.timestamp = NowFileTime();
    request.kind = response_triage::TriageKind::Processes;
    request.maxResults = 100;
    const std::string response =
        response_triage::ExecuteTriageAction(audit, platform, request);
    TRIAGE_CHECK(response.size() <= 16 * 1024);
    const auto parsed = jsonlite::parse(response);
    TRIAGE_CHECK(Field(parsed, "ok").boolean);
    TRIAGE_CHECK(Field(parsed, "truncated").boolean);
    TRIAGE_CHECK(Field(parsed, "count").number < 100);
    TRIAGE_CHECK(Field(parsed, "processes").array.size() ==
                 static_cast<size_t>(Field(parsed, "count").number));
}

void TestTriageAuditChainWithRealLedger() {
    TempDirGuard temp;
    const std::string auditPath = Utf8(temp.path + L"\\audit.jsonl");
    FakeTriagePlatform platform;
    response_triage::ProcessEntry entry;
    entry.pid = 42;
    entry.parentPid = 4;
    entry.createTime100ns = 77;
    platform.processSource.push_back(entry);

    response_triage::TriageRequest request;
    request.requestId = "triage-chain-ok-00000001";
    request.timestamp = NowFileTime();
    request.kind = response_triage::TriageKind::Processes;

    std::string error;
    {
        ResponseAuditLedger ledger;
        TRIAGE_CHECK(ledger.Open(auditPath, error));

        const std::string response =
            response_triage::ExecuteTriageAction(ledger, platform, request);
        const auto parsed = jsonlite::parse(response);
        TRIAGE_CHECK(Field(parsed, "ok").boolean);
        TRIAGE_CHECK(Field(parsed, "audit_written").boolean);
        TRIAGE_CHECK(ledger.Contains(request.requestId));
        TRIAGE_CHECK(ledger.State().available);
        TRIAGE_CHECK(!ledger.State().pending);

        /* A destructive attempt left pending (no outcome yet) does not block
         * triage, and triage leaves that pending state untouched. */
        ResponseActionRequest terminate;
        terminate.requestId = "terminate-pending-00000001";
        terminate.timestamp = request.timestamp;
        terminate.pid = 100;
        TRIAGE_CHECK(ledger.AttemptAction(terminate, "terminate", error));
        TRIAGE_CHECK(ledger.State().pending);

        response_triage::TriageRequest pendingRequest = request;
        pendingRequest.requestId = "triage-chain-pending-0000001";
        const std::string pendingResponse = response_triage::ExecuteTriageAction(
            ledger, platform, pendingRequest);
        const auto parsedPending = jsonlite::parse(pendingResponse);
        TRIAGE_CHECK(Field(parsedPending, "ok").boolean);
        TRIAGE_CHECK(Field(parsedPending, "audit_written").boolean == false);
        TRIAGE_CHECK(Field(parsedPending, "count").number == 1);
        TRIAGE_CHECK(ledger.State().pending);
        TRIAGE_CHECK(ledger.State().available);

        /* The pending destructive outcome still pairs correctly afterwards. */
        ResponseActionResult terminateResult;
        terminateResult.requestId = terminate.requestId;
        terminateResult.status = "terminated";
        TRIAGE_CHECK(ledger.OutcomeAction(terminateResult, "terminate", error));
        TRIAGE_CHECK(!ledger.State().pending);
    }
    {
        /* Reopen: the chain replays with the triage requestIds remembered
         * and keeps accepting new chained records. */
        ResponseAuditLedger ledger;
        TRIAGE_CHECK(ledger.Open(auditPath, error));
        TRIAGE_CHECK(ledger.Contains("triage-chain-ok-00000001"));
        TRIAGE_CHECK(ledger.Contains("terminate-pending-00000001"));
        TRIAGE_CHECK(!ledger.Contains("triage-chain-pending-0000001"));
        TRIAGE_CHECK(!ledger.State().pending);

        ResponseActionRequest follow;
        follow.requestId = "triage-chain-ok-00000002";
        follow.timestamp = NowFileTime();
        TRIAGE_CHECK(ledger.AttemptAction(follow, "triage_file", error));
        ResponseActionResult followResult;
        followResult.requestId = follow.requestId;
        followResult.status = "ok";
        TRIAGE_CHECK(ledger.OutcomeAction(followResult, "triage_file", error));
    }
    /* Durable records carry the triage action names in order. */
    const std::vector<std::string> lines = ReadLines(temp.path + L"\\audit.jsonl");
    TRIAGE_CHECK(lines.size() == 6);
    auto parsed = jsonlite::parse(lines[0]);
    TRIAGE_CHECK(Field(parsed, "record_type").str == "attempt");
    TRIAGE_CHECK(Field(parsed, "action").str == "triage_processes");
    TRIAGE_CHECK(Field(parsed, "effective_mode").str == "real");
    parsed = jsonlite::parse(lines[1]);
    TRIAGE_CHECK(Field(parsed, "record_type").str == "outcome");
    TRIAGE_CHECK(Field(parsed, "action").str == "triage_processes");
    TRIAGE_CHECK(Field(parsed, "status").str == "ok");
    parsed = jsonlite::parse(lines[2]);
    TRIAGE_CHECK(Field(parsed, "record_type").str == "attempt");
    TRIAGE_CHECK(Field(parsed, "action").str == "terminate");
    parsed = jsonlite::parse(lines[3]);
    TRIAGE_CHECK(Field(parsed, "record_type").str == "outcome");
    TRIAGE_CHECK(Field(parsed, "action").str == "terminate");
    parsed = jsonlite::parse(lines[4]);
    TRIAGE_CHECK(Field(parsed, "record_type").str == "attempt");
    TRIAGE_CHECK(Field(parsed, "action").str == "triage_file");
    parsed = jsonlite::parse(lines[5]);
    TRIAGE_CHECK(Field(parsed, "record_type").str == "outcome");
    TRIAGE_CHECK(Field(parsed, "action").str == "triage_file");
}

void TestCollectTriageFileRealFiles() {
    TempDirGuard temp;
    const std::wstring filePath = temp.path + L"\\a.txt";
    WriteFileBytes(filePath, "abc", 3);
    response_triage::NativeTriagePlatform platform;

    auto result = response_triage::CollectTriageFile(platform, Utf8(filePath), "");
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.sizeBytes == 3);
    TRIAGE_CHECK(result.sha256Hex == kSha256OfAbc);
    TRIAGE_CHECK(result.created100ns != 0);
    TRIAGE_CHECK(result.modified100ns != 0);
    TRIAGE_CHECK(!result.hasExpectedHash);

    /* Pattern scan rides the real platform's ReadChunk path. */
    result = response_triage::CollectTriageFile(platform, Utf8(filePath), "",
                                                {HexBytes("616263"),
                                                 HexBytes("7a7a7a")});
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.hasPatterns);
    TRIAGE_CHECK(result.patternHits.size() == 1);
    TRIAGE_CHECK(result.patternHits[0].index == 0);
    TRIAGE_CHECK(result.patternHits[0].hits == 1);

    std::string upper(kSha256OfAbc);
    std::transform(upper.begin(), upper.end(), upper.begin(), [](char c) {
        return c >= 'a' && c <= 'f' ? static_cast<char>(c - 'a' + 'A') : c;
    });
    result = response_triage::CollectTriageFile(platform, Utf8(filePath), upper);
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.hasExpectedHash);
    TRIAGE_CHECK(result.hashMatched);

    result = response_triage::CollectTriageFile(platform, Utf8(filePath),
                                                std::string(64, '0'));
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.hasExpectedHash);
    TRIAGE_CHECK(!result.hashMatched);

    const std::wstring emptyPath = temp.path + L"\\empty.bin";
    WriteFileBytes(emptyPath, "", 0);
    result = response_triage::CollectTriageFile(platform, Utf8(emptyPath),
                                                kSha256OfEmpty);
    TRIAGE_CHECK(result.status == "ok");
    TRIAGE_CHECK(result.sizeBytes == 0);
    TRIAGE_CHECK(result.hashMatched);

    result = response_triage::CollectTriageFile(
        platform, Utf8(temp.path + L"\\missing.txt"), "");
    TRIAGE_CHECK(result.status == "not_found");

    result = response_triage::CollectTriageFile(platform, Utf8(temp.path), "");
    TRIAGE_CHECK(result.status == "directory");

    result = response_triage::CollectTriageFile(platform, "", "");
    TRIAGE_CHECK(result.status == "invalid_path");
    result = response_triage::CollectTriageFile(platform, "relative.txt", "");
    TRIAGE_CHECK(result.status == "invalid_path");
    result = response_triage::CollectTriageFile(platform, "\\\\.\\PhysicalDrive0", "");
    TRIAGE_CHECK(result.status == "invalid_path");
    result = response_triage::CollectTriageFile(
        platform, "\\\\localhost\\c$\\Windows\\win.ini", "");
    TRIAGE_CHECK(result.status == "invalid_path");

    /* Reparse points are rejected, never followed. Skipped gracefully when
     * this host does not permit creating symlinks. */
    const std::wstring linkPath = temp.path + L"\\link.txt";
    if (CreateSymbolicLinkW(linkPath.c_str(), filePath.c_str(), 0)) {
        result = response_triage::CollectTriageFile(platform, Utf8(linkPath), "");
        TRIAGE_CHECK(result.status == "reparse_rejected");
        TRIAGE_CHECK(DeleteFileW(linkPath.c_str()));
    }
}

void TestComputeFileSha256HexKnownVector() {
    TempDirGuard temp;
    const std::wstring filePath = temp.path + L"\\vec.bin";
    WriteFileBytes(filePath, "abc", 3);
    HANDLE file = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    TRIAGE_CHECK(file != INVALID_HANDLE_VALUE);
    std::string sha256;
    DWORD error = ERROR_SUCCESS;
    const bool ok = response_triage::ComputeFileSha256Hex(file, sha256, error);
    CloseHandle(file);
    TRIAGE_CHECK(ok);
    TRIAGE_CHECK(sha256 == kSha256OfAbc);
}

void TestNativePlatformRealEnumeration() {
    response_triage::NativeTriagePlatform platform;
    auto processes = response_triage::CollectTriageProcesses(platform, 200);
    TRIAGE_CHECK(processes.status == "ok");
    TRIAGE_CHECK(!processes.processes.empty());
    bool foundSelf = false;
    for (size_t i = 0; i < processes.processes.size(); ++i) {
        const auto& item = processes.processes[i];
        if (i > 0) {
            TRIAGE_CHECK(processes.processes[i - 1].createTime100ns >=
                         item.createTime100ns);
        }
        if (item.pid == GetCurrentProcessId()) {
            foundSelf = true;
            TRIAGE_CHECK(item.createTime100ns != 0);
        }
    }
    TRIAGE_CHECK(foundSelf);

    auto connections = response_triage::CollectTriageConnections(platform, 512);
    TRIAGE_CHECK(connections.status == "ok");
    bool sawUdp = false;
    for (size_t i = 0; i < connections.connections.size(); ++i) {
        const auto& item = connections.connections[i];
        TRIAGE_CHECK(!item.local.text.empty());
        TRIAGE_CHECK(item.local.port != 0 || !item.tcp);
        if (!item.tcp) {
            sawUdp = true;
            TRIAGE_CHECK(!item.hasRemote);
            TRIAGE_CHECK(item.state.empty());
        }
        if (i > 0) {
            const auto& prev = connections.connections[i - 1];
            /* tcp block strictly precedes the udp block */
            TRIAGE_CHECK(prev.tcp || !item.tcp);
            if (prev.tcp == item.tcp && prev.local.ipv6 == item.local.ipv6) {
                const int compare = std::memcmp(prev.local.address.data(),
                                                item.local.address.data(),
                                                kAddressSize);
                TRIAGE_CHECK(compare < 0 ||
                             (compare == 0 && prev.local.port <= item.local.port));
            }
        }
    }
    TRIAGE_CHECK(!connections.connections.empty());
    (void)sawUdp;
}

} // namespace

void TestEnrichProcessSignatures() {
    FakeTriagePlatform platform;
    auto make = [](uint32_t pid, const char* image) {
        response_triage::ProcessEntry entry;
        entry.pid = pid;
        entry.createTime100ns = 1000 - pid; /* newest first = lowest pid */
        entry.imagePath = image;
        return entry;
    };
    platform.signatureByPath[L"C:\\a.exe"] = "trusted";
    platform.signatureByPath[L"C:\\b.exe"] = "unsigned";
    std::vector<response_triage::ProcessEntry> entries{
        make(1, "C:\\a.exe"),     /* newest */
        make(2, ""),              /* empty path: not_checked, no spend */
        make(3, "C:\\b.exe"),
        make(4, "C:\\missing.exe") /* unmapped fake: not_checked, spend used */,
    };
    response_triage::EnrichProcessSignatures(
        platform, entries, response_triage::kTriageSignatureMaxChecks);
    TRIAGE_CHECK(entries[0].signature == "trusted");
    TRIAGE_CHECK(entries[1].signature == "not_checked");
    TRIAGE_CHECK(entries[2].signature == "unsigned");
    TRIAGE_CHECK(entries[3].signature == "not_checked");
    TRIAGE_CHECK(platform.signatureCalls == 3); /* empty path spent nothing */

    /* Cap: with budget 1 only the newest entry is checked; the rest read
     * not_checked without spending. */
    FakeTriagePlatform capped;
    capped.signatureByPath[L"C:\\a.exe"] = "trusted";
    capped.signatureByPath[L"C:\\b.exe"] = "trusted";
    std::vector<response_triage::ProcessEntry> two{
        make(1, "C:\\a.exe"), make(2, "C:\\b.exe")};
    response_triage::EnrichProcessSignatures(capped, two, 1);
    TRIAGE_CHECK(two[0].signature == "trusted");
    TRIAGE_CHECK(two[1].signature == "not_checked");
    TRIAGE_CHECK(capped.signatureCalls == 1);
}

void TestExecuteTriageProcessesSignatureEnvelope() {
    /* End-to-end envelope: opt-in request emits the signature field on every
     * entry; default request emits none. */
    FakeTriagePlatform platform;
    platform.signatureByPath[L"C:\\a.exe"] = "unsigned";
    response_triage::ProcessEntry entry;
    entry.pid = 7;
    entry.createTime100ns = 42;
    entry.imagePath = "C:\\a.exe";
    platform.processSource.push_back(entry);

    FakeAudit audit;
    response_triage::TriageRequest request;
    request.kind = response_triage::TriageKind::Processes;
    request.requestId = "sig-req-1";
    request.timestamp = "0";
    request.includeSignature = true;
    std::string body = response_triage::ExecuteTriageAction(
        audit, platform, request);
    TRIAGE_CHECK(body.find("\"signature\":\"unsigned\"") != std::string::npos);
    TRIAGE_CHECK(audit.attemptActions.back() == "triage_processes");
    TRIAGE_CHECK(audit.outcomeActions.back() == "triage_processes");

    request.includeSignature = false;
    body = response_triage::ExecuteTriageAction(audit, platform, request);
    TRIAGE_CHECK(body.find("\"signature\"") == std::string::npos);

    /* Real platform sanity: every status lands in the fixed vocabulary. */
    response_triage::NativeTriagePlatform native;
    response_triage::ProcessEntry self;
    self.pid = GetCurrentProcessId();
    self.createTime100ns = 1;
    char pathBuf[MAX_PATH] = {};
    if (GetModuleFileNameA(nullptr, pathBuf, MAX_PATH) > 0)
        self.imagePath = pathBuf;
    std::vector<response_triage::ProcessEntry> live{self};
    response_triage::EnrichProcessSignatures(
        native, live, response_triage::kTriageSignatureMaxChecks);
    const char* kVocabulary[] = {"trusted", "unsigned", "untrusted",
                                  "expired", "revoked", "unknown",
                                  "not_checked"};
    bool inVocabulary = false;
    for (const char* word : kVocabulary)
        if (live[0].signature == word) inVocabulary = true;
    TRIAGE_CHECK(inVocabulary);
}

void RunResponseTriageTests() {
    TestTriageParseAcceptsAndBounds();
    TestTriageFileParseRules();
    TestTriageFilePatternsParseRules();
    TestCollectTriageFilePatterns();
    TestEnrichProcessSignatures();
    TestExecuteTriageProcessesSignatureEnvelope();
    TestCollectTriageProcessesOrderingAndBounds();
    TestCollectTriageConnectionsOrderingAndBounds();
    TestExecuteTriageProcessesEnvelopeAndAudit();
    TestExecuteTriageAuditBestEffort();
    TestExecuteTriageReplayRejectedWithoutExecution();
    TestExecuteTriageFileDataFields();
    TestExecuteTriageResponseBudget();
    TestTriageAuditChainWithRealLedger();
    TestCollectTriageFileRealFiles();
    TestComputeFileSha256HexKnownVector();
    TestNativePlatformRealEnumeration();
}
