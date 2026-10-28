/*
 * ioc_sweep.cpp - See ioc_sweep.h.
 *
 * Implementation notes:
 *   - Traversal uses an explicit stack of {path, depth} entries; the sweep
 *     state is entirely local to RunIocSweep so nested or concurrent calls
 *     are safe.
 *   - The 1 MiB read buffer is allocated once per sweep and reused for every
 *     file, so memory stays flat regardless of file count.
 *   - Handles are wrapped in small RAII guards; every early exit (errors,
 *     cancel, caps) releases them on scope unwind.
 *   - Path policy helpers replicate file_reputation.cpp's IsUncPath /
 *     IsDevicePath semantics so the sweep rejects the same path classes.
 *   - The feed reader reuses the header-only jsonlite parser (json_lite.h)
 *     and applies the same 4 MiB bound as threat_intel_detector.cpp.
 */
#include "ioc_sweep.h"

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>
#include <memory>

#include "ioc_sweep_sha256.h"
#include "json_lite.h"

namespace edr {
namespace {

constexpr size_t kMaxFeedBytes = 4u * 1024u * 1024u;
constexpr size_t kMaxSampleErrors = 10;
constexpr size_t kMaxIndicatorIdChars = 256;
constexpr size_t kMaxIndicatorValueChars = 128;
/* Pattern indicator values are hex text: 2..512 characters (1..256 bytes). */
constexpr size_t kMinPatternHexChars = 2;
constexpr size_t kMaxPatternValueChars = 512;
constexpr uint64_t kMegabyte = 1024ull * 1024ull;
/* Content-pattern scan bounds. The chunk size and the per-pattern hit cap
 * mirror response_triage.cpp's kTriageScanChunkBytes /
 * kTriageFilePatternHitsCap so both implementations stay in lockstep. */
constexpr size_t kIocSweepPatternChunkBytes = 64u * 1024u;
constexpr uint32_t kIocSweepPatternHitsCap = 1000;

/* ------------------------------------------------------------------ */
/* Small RAII guards so handles close on every path.                   */
/* ------------------------------------------------------------------ */

class ScopedFindHandle {
public:
    ScopedFindHandle() = default;
    ~ScopedFindHandle() { Close(); }
    ScopedFindHandle(const ScopedFindHandle&) = delete;
    ScopedFindHandle& operator=(const ScopedFindHandle&) = delete;
    ScopedFindHandle(ScopedFindHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = INVALID_HANDLE_VALUE;
    }
    ScopedFindHandle& operator=(ScopedFindHandle&& other) noexcept {
        if (this != &other) {
            Close();
            handle_ = other.handle_;
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    void Set(HANDLE handle) { handle_ = handle; }
    void Close() {
        if (handle_ != INVALID_HANDLE_VALUE) {
            FindClose(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }
    HANDLE get() const { return handle_; }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class ScopedFileHandle {
public:
    ScopedFileHandle() = default;
    ~ScopedFileHandle() { Close(); }
    ScopedFileHandle(const ScopedFileHandle&) = delete;
    ScopedFileHandle& operator=(const ScopedFileHandle&) = delete;
    ScopedFileHandle(ScopedFileHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = INVALID_HANDLE_VALUE;
    }
    ScopedFileHandle& operator=(ScopedFileHandle&& other) noexcept {
        if (this != &other) {
            Close();
            handle_ = other.handle_;
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    void Set(HANDLE handle) { handle_ = handle; }
    void Close() {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }
    HANDLE get() const { return handle_; }
    HANDLE release() {
        HANDLE handle = handle_;
        handle_ = INVALID_HANDLE_VALUE;
        return handle;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

/* ------------------------------------------------------------------ */
/* Text helpers.                                                       */
/* ------------------------------------------------------------------ */

bool StartsWithInsensitive(const std::wstring& value, const wchar_t* prefix) {
    const size_t length = std::wcslen(prefix);
    return value.size() >= length &&
           _wcsnicmp(value.c_str(), prefix, length) == 0;
}

/* Same semantics as file_reputation.cpp: UNC covers \\server\share and the
 * \??\UNC\ / \\?\UNC\ device forms, but not the plain \\?\ drive form. */
bool IsUncPath(const std::wstring& path) {
    if (StartsWithInsensitive(path, L"\\\\?\\UNC\\") ||
        StartsWithInsensitive(path, L"\\??\\UNC\\")) {
        return true;
    }
    return path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\' &&
           !StartsWithInsensitive(path, L"\\\\?\\") &&
           !StartsWithInsensitive(path, L"\\\\.\\");
}

bool IsDevicePath(const std::wstring& path) {
    if (StartsWithInsensitive(path, L"\\\\.\\") ||
        StartsWithInsensitive(path, L"\\??\\")) {
        return true;
    }
    if (!StartsWithInsensitive(path, L"\\\\?\\")) {
        return false;
    }
    const wchar_t* remainder = path.c_str() + 4;
    return !(path.size() >= 7 && remainder[1] == L':' &&
             remainder[2] == L'\\');
}

std::wstring TrimWide(const std::wstring& value) {
    size_t begin = 0;
    size_t end = value.size();
    while (begin < end && iswspace(static_cast<wint_t>(value[begin]))) begin++;
    while (end > begin && iswspace(static_cast<wint_t>(value[end - 1]))) end--;
    return value.substr(begin, end - begin);
}

std::string TrimAscii(const std::string& value) {
    size_t begin = 0;
    size_t end = value.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(value[begin]))) begin++;
    while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1]))) end--;
    return value.substr(begin, end - begin);
}

std::string LowerAscii(std::string value) {
    for (char& c : value) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return value;
}

bool IsLowerHex64(const std::string& value) {
    if (value.size() != 64) return false;
    for (char c : value) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<size_t>(size), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
            static_cast<int>(value.size()), &out[0], size, nullptr, nullptr) != size) {
        return {};
    }
    return out;
}

std::wstring Utf8ToWide(const std::string& value) {
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring out(static_cast<size_t>(size), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.c_str(),
            static_cast<int>(value.size()), &out[0], size) != size) {
        return {};
    }
    return out;
}

bool ResolveAbsolutePath(const std::wstring& input, std::wstring& output) {
    if (input.empty()) return false;
    const DWORD required = GetFullPathNameW(input.c_str(), 0, nullptr, nullptr);
    if (required == 0) return false;
    std::vector<wchar_t> buffer(required);
    const DWORD written = GetFullPathNameW(input.c_str(), required,
                                           buffer.data(), nullptr);
    if (written == 0 || written >= required) return false;
    output.assign(buffer.data(), written);
    return true;
}

/* ------------------------------------------------------------------ */
/* Feed loading.                                                       */
/* ------------------------------------------------------------------ */

bool ReadFeedBounded(const std::string& path, std::string& contents,
                     std::string& error) {
    /* Feed paths arrive as UTF-8; open through the wide API so non-ASCII
     * directories resolve the same way the rest of the module treats paths. */
    HANDLE file = CreateFileW(Utf8ToWide(path).c_str(), FILE_READ_DATA,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = "cannot open IOC feed: " + path;
        return false;
    }
    ScopedFileHandle guard;
    guard.Set(file);
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size)) {
        error = "cannot size IOC feed: " + path;
        return false;
    }
    if (size.QuadPart > static_cast<LONGLONG>(kMaxFeedBytes)) {
        error = "IOC feed exceeds 4 MiB";
        return false;
    }
    char buffer[8192];
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file, buffer, sizeof(buffer), &read, nullptr)) {
            error = "cannot read IOC feed: " + path;
            return false;
        }
        if (read == 0) break;
        if (contents.size() + read > kMaxFeedBytes) {
            error = "IOC feed exceeds 4 MiB";
            return false;
        }
        contents.append(buffer, read);
    }
    return true;
}

bool HexValue64(const std::string& raw, std::string& normalized) {
    const std::string trimmed = LowerAscii(TrimAscii(raw));
    if (!IsLowerHex64(trimmed)) return false;
    normalized = trimmed;
    return true;
}

int HexNibbleValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Validates and decodes a pattern indicator value: trimmed, lowercased,
 * 2..512 hex characters of even length ([0-9a-fA-F] before lowering).
 * This mirrors the triage_file pattern decoding rules in
 * response_server.cpp/response_triage.cpp, widened from 128 to 512 hex
 * characters for sweep feed patterns. */
bool DecodePatternHex(const std::string& raw, std::string& normalizedHex,
                      std::vector<unsigned char>& bytes) {
    std::string hex = LowerAscii(TrimAscii(raw));
    if (hex.size() < kMinPatternHexChars ||
        hex.size() > kMaxPatternValueChars || (hex.size() % 2) != 0) {
        return false;
    }
    std::vector<unsigned char> decoded(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int high = HexNibbleValue(hex[i]);
        const int low = HexNibbleValue(hex[i + 1]);
        if (high < 0 || low < 0) return false;
        decoded[i / 2] =
            static_cast<unsigned char>((high << 4) | low);
    }
    normalizedHex = std::move(hex);
    bytes = std::move(decoded);
    return true;
}

} /* namespace */

bool LoadSweepIndicators(const std::string& feed_path,
                         std::vector<IocSweepIndicator>& sha_out,
                         std::vector<IocSweepPatternIndicator>& pattern_out,
                         std::string& error) {
    sha_out.clear();
    pattern_out.clear();
    error.clear();
    if (feed_path.empty()) {
        error = "no IOC feed path given";
        return false;
    }
    std::string contents;
    if (!ReadFeedBounded(feed_path, contents, error)) return false;

    /* Strict rejection of embedded NUL anywhere in the document: JSON cannot
     * contain a raw NUL, and a NUL would silently truncate C-string based
     * consumers of the parsed values. */
    if (contents.find('\0') != std::string::npos) {
        error = "IOC feed contains an embedded NUL";
        return false;
    }

    try {
        const jsonlite::Value root = jsonlite::Parser(contents).parse();
        const jsonlite::Value* list = nullptr;
        if (root.type == jsonlite::Type::Array) {
            list = &root;
        } else if (root.type == jsonlite::Type::Object) {
            list = root.find("indicators");
        } else {
            error = "IOC feed must be an object or an array";
            return false;
        }
        if (list == nullptr || list->type != jsonlite::Type::Array) {
            error = "IOC feed has no 'indicators' array";
            return false;
        }
        if (list->array.empty()) {
            error = "IOC feed contains no indicators";
            return false;
        }

        std::vector<IocSweepIndicator> shas;
        std::vector<IocSweepPatternIndicator> patterns;
        std::set<std::string> seenPairs;
        for (const jsonlite::Value& entry : list->array) {
            if (entry.type != jsonlite::Type::Object) {
                error = "each IOC feed indicator must be a JSON object";
                return false;
            }
            const jsonlite::Value* id = entry.find("id");
            const jsonlite::Value* type = entry.find("type");
            const jsonlite::Value* value = entry.find("value");
            if (id == nullptr || id->type != jsonlite::Type::String ||
                type == nullptr || type->type != jsonlite::Type::String ||
                value == nullptr || value->type != jsonlite::Type::String) {
                error = "each IOC feed indicator needs string id, type, value";
                return false;
            }
            if (id->str.size() > kMaxIndicatorIdChars ||
                value->str.size() > kMaxIndicatorValueChars) {
                error = "IOC feed indicator id or value is oversized";
                return false;
            }
            const std::string indicatorId = TrimAscii(id->str);
            if (indicatorId.empty()) {
                error = "IOC feed indicator id must be non-empty";
                return false;
            }
            const std::string indicatorType =
                LowerAscii(TrimAscii(type->str));
            /* The sweep consumes sha256 and pattern entries; other indicator
             * types (domain, ipv4, cert_sha256, ...) are ignored. */
            if (indicatorType == "sha256") {
                std::string normalized;
                if (!HexValue64(value->str, normalized)) {
                    error = "sha256 indicator '" + indicatorId +
                            "' must contain 64 hex digits";
                    return false;
                }
                /* Collapse exact duplicates; same value under different ids
                 * is kept so the sweep merges all ids into one match. */
                if (!seenPairs.insert(indicatorId + "|sha|" + normalized)
                         .second)
                    continue;
                IocSweepIndicator indicator;
                indicator.id = indicatorId;
                indicator.sha256_hex = normalized;
                shas.push_back(std::move(indicator));
            } else if (indicatorType == "pattern") {
                const std::string normalized = LowerAscii(TrimAscii(value->str));
                const size_t len = normalized.size();
                if (len < 2 || len > 512 || len % 2 != 0 ||
                    normalized.find_first_not_of("0123456789abcdef") !=
                        std::string::npos) {
                    error = "pattern indicator '" + indicatorId +
                            "' must be 2..512 even-length hex characters";
                    return false;
                }
                if (!seenPairs.insert(indicatorId + "|pat|" + normalized)
                         .second)
                    continue;
                IocSweepPatternIndicator indicator;
                indicator.id = indicatorId;
                indicator.hex = normalized;
                patterns.push_back(std::move(indicator));
            }
        }
        if (shas.empty() && patterns.empty()) {
            error = "IOC feed contains no usable indicators";
            return false;
        }
        sha_out.swap(shas);
        pattern_out.swap(patterns);
        return true;
    } catch (const std::exception& e) {
        error = std::string("IOC feed parse failed: ") + e.what();
        return false;
    }
}

bool LoadSha256Indicators(const std::string& feed_path,
                          std::vector<IocSweepIndicator>& out,
                          std::string& error) {
    std::vector<IocSweepPatternIndicator> ignored;
    if (!LoadSweepIndicators(feed_path, out, ignored, error)) return false;
    if (out.empty()) {
        error = "IOC feed contains no sha256 indicators";
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Sweep engine.                                                       */
/* ------------------------------------------------------------------ */

namespace {

struct SweepFrame {
    std::wstring path;
    uint32_t depth;      /* 0 = the root itself */
    FILETIME creationTime{};
    DWORD expectedAttributes = 0;
    bool hasEnumeratedIdentity = false;
    ScopedFileHandle directory;
    ScopedFindHandle find;
    WIN32_FIND_DATAW entry{};
    bool hasPendingEntry = false;
};

enum class FrameOpenResult { Opened, ReparseSkipped, Error };

bool SameFileTime(const LARGE_INTEGER& actual, const FILETIME& expected);

FrameOpenResult OpenSweepFrame(SweepFrame& frame,
                               const IocSweepOptions& options) {
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (options.skip_reparse) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    /* Deliberately omit FILE_SHARE_WRITE and FILE_SHARE_DELETE. This pins the
     * directory name and blocks reparse mutation for this frame's subtree. */
    frame.directory.Set(CreateFileW(frame.path.c_str(),
        FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, flags, nullptr));
    if (frame.directory.get() == INVALID_HANDLE_VALUE) {
        return FrameOpenResult::Error;
    }

    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!GetFileInformationByHandleEx(frame.directory.get(),
            FileAttributeTagInfo, &tag, sizeof(tag)) ||
        !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return FrameOpenResult::Error;
    }
    if (options.skip_reparse &&
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return FrameOpenResult::ReparseSkipped;
    }
    if (frame.hasEnumeratedIdentity &&
        !(frame.expectedAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        FILE_BASIC_INFO basic{};
        if (!GetFileInformationByHandleEx(frame.directory.get(), FileBasicInfo,
                &basic, sizeof(basic)) ||
            !SameFileTime(basic.CreationTime, frame.creationTime) ||
            (basic.FileAttributes &
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
            (frame.expectedAttributes &
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            return FrameOpenResult::Error;
        }
    }

    std::wstring pattern = frame.path;
    pattern += L"\\*";
    frame.find.Set(FindFirstFileExW(pattern.c_str(), FindExInfoBasic,
        &frame.entry, FindExSearchNameMatch, nullptr, 0));
    if (frame.find.get() == INVALID_HANDLE_VALUE) {
        return FrameOpenResult::Error;
    }
    frame.hasPendingEntry = true;
    return FrameOpenResult::Opened;
}

enum class AncestorPinResult { Pinned, Reparse, Error };

/* Pin each existing directory component above an explicit root. Opening only
 * the leaf with OPEN_REPARSE_POINT is insufficient: Windows resolves a
 * junction in any ancestor before it reaches that leaf. Parent pins remain
 * alive for the complete root walk, preventing replacement after inspection. */
AncestorPinResult PinRootAncestors(const std::wstring& absoluteRoot,
                                   std::vector<ScopedFileHandle>& pins) {
    std::vector<std::wstring> ancestors;
    const size_t drivePrefix = StartsWithInsensitive(absoluteRoot, L"\\\\?\\")
        ? 7 : 3;
    if (absoluteRoot.size() >= drivePrefix && absoluteRoot[drivePrefix - 2] == L':' &&
        absoluteRoot[drivePrefix - 1] == L'\\') {
        ancestors.push_back(absoluteRoot.substr(0, drivePrefix));
        size_t cursor = drivePrefix;
        while (cursor < absoluteRoot.size()) {
            const size_t separator = absoluteRoot.find(L'\\', cursor);
            if (separator == std::wstring::npos) break; /* leaf is the root */
            if (separator > cursor) ancestors.push_back(absoluteRoot.substr(0, separator));
            cursor = separator + 1;
        }
    } else if (IsUncPath(absoluteRoot)) {
        /* UNC: pin the share root and all intermediate directories, excluding
         * the requested root itself. */
        const size_t uncStart = StartsWithInsensitive(absoluteRoot, L"\\\\?\\UNC\\") ||
            StartsWithInsensitive(absoluteRoot, L"\\??\\UNC\\") ? 8 : 2;
        const size_t serverEnd = absoluteRoot.find(L'\\', uncStart);
        if (serverEnd == std::wstring::npos) return AncestorPinResult::Error;
        const size_t shareEnd = absoluteRoot.find(L'\\', serverEnd + 1);
        const size_t shareRootEnd = shareEnd == std::wstring::npos
            ? absoluteRoot.size() : shareEnd;
        if (shareRootEnd <= serverEnd + 1) return AncestorPinResult::Error;
        if (shareEnd != std::wstring::npos) {
            ancestors.push_back(absoluteRoot.substr(0, shareRootEnd));
            size_t cursor = shareEnd + 1;
            while (cursor < absoluteRoot.size()) {
                const size_t separator = absoluteRoot.find(L'\\', cursor);
                if (separator == std::wstring::npos) break;
                if (separator > cursor) ancestors.push_back(absoluteRoot.substr(0, separator));
                cursor = separator + 1;
            }
        }
    } else {
        return AncestorPinResult::Error;
    }

    pins.reserve(ancestors.size());
    for (const std::wstring& path : ancestors) {
        ScopedFileHandle pin;
        pin.Set(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
            FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (pin.get() == INVALID_HANDLE_VALUE) return AncestorPinResult::Error;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(pin.get(), FileAttributeTagInfo,
                &tag, sizeof(tag)) ||
            !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            return AncestorPinResult::Error;
        }
        if (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            return AncestorPinResult::Reparse;
        }
        pins.push_back(std::move(pin));
    }
    return AncestorPinResult::Pinned;
}

using IndicatorIndex = std::unordered_map<std::string, std::vector<std::string>>;

/* value -> ids, ids deduplicated in first-seen order. Malformed entries are
 * skipped defensively (LoadSha256Indicators already guarantees the shape). */
IndicatorIndex BuildIndicatorIndex(
    const std::vector<IocSweepIndicator>& indicators) {
    IndicatorIndex index;
    for (const IocSweepIndicator& indicator : indicators) {
        std::string value = LowerAscii(TrimAscii(indicator.sha256_hex));
        if (!IsLowerHex64(value) || indicator.id.empty()) continue;
        std::vector<std::string>& ids = index[value];
        if (std::find(ids.begin(), ids.end(), indicator.id) == ids.end()) {
            ids.push_back(indicator.id);
        }
    }
    return index;
}

void RecordError(IocSweepStats& stats, const std::wstring& path) {
    stats.errors++;
    if (stats.sample_errors.size() < kMaxSampleErrors) {
        std::wstring truncated = path;
        if (truncated.size() > MAX_PATH) truncated.resize(MAX_PATH);
        stats.sample_errors.push_back(std::move(truncated));
    }
}

/* Streams SHA-256 over an open handle with a reused 1 MiB buffer. */
enum class HashResult { Hashed, TooLarge, Cancelled, Error };

struct FileSnapshot {
    FILE_ID_INFO id{};
    FILE_STANDARD_INFO standard{};
    FILE_BASIC_INFO basic{};
};

bool QueryFileSnapshot(HANDLE file, FileSnapshot& snapshot) {
    return GetFileInformationByHandleEx(file, FileIdInfo, &snapshot.id,
                                        sizeof(snapshot.id)) != FALSE &&
           GetFileInformationByHandleEx(file, FileStandardInfo,
                                        &snapshot.standard,
                                        sizeof(snapshot.standard)) != FALSE &&
           GetFileInformationByHandleEx(file, FileBasicInfo, &snapshot.basic,
                                        sizeof(snapshot.basic)) != FALSE;
}

bool SameFileSnapshot(const FileSnapshot& before, const FileSnapshot& after) {
    return before.id.VolumeSerialNumber == after.id.VolumeSerialNumber &&
           std::memcmp(before.id.FileId.Identifier,
                       after.id.FileId.Identifier,
                       sizeof(before.id.FileId.Identifier)) == 0 &&
           before.standard.Directory == after.standard.Directory &&
           before.standard.EndOfFile.QuadPart == after.standard.EndOfFile.QuadPart &&
           before.basic.LastWriteTime.QuadPart == after.basic.LastWriteTime.QuadPart &&
           before.basic.ChangeTime.QuadPart == after.basic.ChangeTime.QuadPart &&
           before.basic.FileAttributes == after.basic.FileAttributes;
}

bool SameFileTime(const LARGE_INTEGER& actual, const FILETIME& expected) {
    return actual.LowPart == expected.dwLowDateTime &&
           static_cast<DWORD>(actual.HighPart) == expected.dwHighDateTime;
}

/* Streaming presence matcher for hex content patterns (same carry
 * algorithm as response_triage's ScanFileForPatterns, presence-only): each
 * Feed() call covers the next contiguous chunk; the last (maxLen - 1)
 * stream bytes are carried so patterns may span chunk boundaries. A pattern
 * stops being scanned once it hits (non-overlapping forward scan). */
class PatternMatcher {
public:
    explicit PatternMatcher(
        const std::vector<IocSweepPatternIndicator>& indicators) {
        for (const IocSweepPatternIndicator& indicator : indicators) {
            Pattern pattern;
            pattern.id = indicator.id;
            pattern.bytes.reserve(indicator.hex.size() / 2);
            for (size_t i = 0; i + 1 < indicator.hex.size(); i += 2) {
                pattern.bytes.push_back(
                    static_cast<unsigned char>(
                        (HexNibble(indicator.hex[i]) << 4) |
                        HexNibble(indicator.hex[i + 1])));
            }
            patterns_.push_back(std::move(pattern));
        }
        for (const Pattern& pattern : patterns_)
            maxLen_ = (std::max)(maxLen_, pattern.bytes.size());
    }

    /* Feeds the next contiguous chunk of the stream. */
    void Feed(const unsigned char* data, size_t length) {
        if (patterns_.empty() || length == 0) return;
        window_.assign(carry_.begin(), carry_.end());
        window_.insert(window_.end(), data, data + length);
        const uint64_t windowStart = consumed_ - carry_.size();
        const uint64_t windowEnd = consumed_ + length;
        for (Pattern& pattern : patterns_) {
            if (pattern.hit) continue;
            const size_t len = pattern.bytes.size();
            uint64_t i = (std::max)(pattern.nextScanPos, windowStart);
            for (; i + len <= windowEnd; ++i) {
                const size_t offset = static_cast<size_t>(i - windowStart);
                if (std::memcmp(window_.data() + offset, pattern.bytes.data(),
                                len) == 0) {
                    pattern.hit = true;
                    break;
                }
            }
            if (!pattern.hit) pattern.nextScanPos = i;
        }
        consumed_ = windowEnd;
        const size_t tailLen = (std::min<size_t>)(maxLen_ - 1, window_.size());
        carry_.assign(window_.end() - static_cast<std::ptrdiff_t>(tailLen),
                      window_.end());
    }

    /* Ids of hitting patterns, in feed order. */
    std::vector<std::string> HitIds() const {
        std::vector<std::string> ids;
        for (const Pattern& pattern : patterns_)
            if (pattern.hit) ids.push_back(pattern.id);
        return ids;
    }

    bool AnyPatternActive() const { return !patterns_.empty(); }

private:
    static unsigned char HexNibble(char c) {
        if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<unsigned char>(c - 'a' + 10);
        return static_cast<unsigned char>(c - 'A' + 10);
    }

    struct Pattern {
        std::string id;
        std::vector<unsigned char> bytes;
        bool hit = false;
        uint64_t nextScanPos = 0;
    };

    std::vector<Pattern> patterns_;
    size_t maxLen_ = 1;
    uint64_t consumed_ = 0;
    std::vector<unsigned char> carry_;
    std::vector<unsigned char> window_;
};

HashResult HashOpenFile(HANDLE file, std::vector<uint8_t>& buffer,
                        uint64_t maxBytes,
                        const std::function<bool()>& cancelled,
                        std::string& sha256Hex, uint64_t& bytesHashed,
                        PatternMatcher* matcher = nullptr) {
    iocsha256::Sha256 hasher;
    if (!hasher.valid()) return HashResult::Error;
    bytesHashed = 0;
    for (;;) {
        if (cancelled()) return HashResult::Cancelled;
        DWORD read = 0;
        const uint64_t remaining = maxBytes - bytesHashed;
        const size_t request = remaining >= buffer.size()
            ? buffer.size() : static_cast<size_t>(remaining + 1);
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(request),
                      &read, nullptr)) {
            return HashResult::Error;
        }
        if (read == 0) break;
        if (bytesHashed > maxBytes || read > maxBytes - bytesHashed) {
            return HashResult::TooLarge;
        }
        if (!hasher.Update(buffer.data(), read)) return HashResult::Error;
        /* Same single read pass feeds the running digest and the content
         * pattern matcher (no extra I/O). */
        if (matcher) matcher->Feed(buffer.data(), read);
        bytesHashed += read;
    }
    uint8_t digest[32];
    if (!hasher.Final(digest)) return HashResult::Error;
    sha256Hex = iocsha256::Sha256::Hex(digest);
    return HashResult::Hashed;
}

} /* namespace */

IocSweepResult RunIocSweep(const IocSweepOptions& options,
                           const std::vector<IocSweepIndicator>& indicators,
                           const IocSweepRunOptions& run_options,
                           const std::function<bool()>& should_cancel,
                           const std::function<void(const IocSweepMatch&)>& on_match,
                           const std::vector<IocSweepPatternIndicator>& pattern_indicators) {
    IocSweepResult result;
    IocSweepStats& stats = result.stats;
    if (options.max_files == 0 || options.max_directories == 0 ||
        options.max_depth == 0) {
        stats.invalid_options = true;
        return result;
    }
    const IndicatorIndex index = BuildIndicatorIndex(indicators);
    /* Pattern scanning rides the same read pass when indicators exist; the
     * matcher's stream state is per-file, so it is (re)built for every
     * hashed file below. */
    const bool scanPatterns = !pattern_indicators.empty();
    /* max_depth counts directory levels swept from each root: the root is at
     * depth 0 and is entered when max_depth >= 1. */
    const uint32_t maxDepth = options.max_depth;
    /* One reused 1 MiB streaming buffer for the whole sweep. */
    std::vector<uint8_t> buffer(1024ull * 1024ull);

    auto cancelled = [&should_cancel]() {
        return static_cast<bool>(should_cancel) && should_cancel();
    };

    std::vector<SweepFrame> stack;
    for (const std::wstring& root : options.roots) {
        if (cancelled()) {
            stats.stopped_by_cancel = true;
            return result;
        }
        std::wstring absoluteRoot;
        if (!ResolveAbsolutePath(root, absoluteRoot)) {
            RecordError(stats, root);
            continue;
        }
        const bool unc = IsUncPath(absoluteRoot);
        if (unc && options.skip_unc) {
            RecordError(stats, absoluteRoot);
            continue;
        }
        if (!unc && IsDevicePath(absoluteRoot)) {
            RecordError(stats, absoluteRoot);
            continue;
        }
        std::vector<ScopedFileHandle> ancestorPins;
        if (options.skip_reparse) {
            const AncestorPinResult pinResult =
                PinRootAncestors(absoluteRoot, ancestorPins);
            if (pinResult == AncestorPinResult::Reparse) {
                ++stats.files_skipped_reparse;
                continue;
            }
            if (pinResult == AncestorPinResult::Error) {
                RecordError(stats, absoluteRoot);
                continue;
            }
        }
        WIN32_FILE_ATTRIBUTE_DATA rootData{};
        if (!GetFileAttributesExW(absoluteRoot.c_str(), GetFileExInfoStandard,
                                  &rootData)) {
            RecordError(stats, absoluteRoot);
            continue;
        }
        if (!(rootData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            RecordError(stats, absoluteRoot);
            continue;
        }
        if (stats.dirs_seen >= options.max_directories) {
            stats.directory_cap_reached = true;
            return result;
        }

        SweepFrame rootFrame;
        rootFrame.path = absoluteRoot;
        rootFrame.depth = 0;
        rootFrame.creationTime = rootData.ftCreationTime;
        rootFrame.expectedAttributes = rootData.dwFileAttributes;
        rootFrame.hasEnumeratedIdentity = true;
        ++stats.dirs_seen;
        const FrameOpenResult rootOpen = OpenSweepFrame(rootFrame, options);
        if (rootOpen == FrameOpenResult::ReparseSkipped) {
            ++stats.files_skipped_reparse;
            continue;
        }
        if (rootOpen == FrameOpenResult::Error) {
            RecordError(stats, absoluteRoot);
            continue;
        }
        stack.push_back(std::move(rootFrame));

        while (!stack.empty()) {
            if (cancelled()) {
                stats.stopped_by_cancel = true;
                return result;
            }
            SweepFrame& frame = stack.back();
            WIN32_FIND_DATAW entry{};
            if (frame.hasPendingEntry) {
                entry = frame.entry;
                frame.hasPendingEntry = false;
            } else if (!FindNextFileW(frame.find.get(), &frame.entry)) {
                const DWORD findError = GetLastError();
                if (findError != ERROR_NO_MORE_FILES && findError != ERROR_SUCCESS) {
                    RecordError(stats, frame.path);
                }
                stack.pop_back();
                continue;
            } else {
                entry = frame.entry;
            }

            if (cancelled()) {
                stats.stopped_by_cancel = true;
                return result;
            }
            const std::wstring name(entry.cFileName);
            if (name == L"." || name == L"..") continue;
            std::wstring childPath = frame.path;
            childPath += L"\\";
            childPath += name;

            if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (stats.dirs_seen >= options.max_directories) {
                    stats.directory_cap_reached = true;
                    return result;
                }
                ++stats.dirs_seen;
                if ((entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                    options.skip_reparse) {
                    ++stats.files_skipped_reparse;
                    continue;
                }
                if (frame.depth >= maxDepth - 1) {
                    ++stats.depth_skipped;
                    continue;
                }
                SweepFrame childFrame;
                childFrame.path = childPath;
                childFrame.depth = frame.depth + 1;
                childFrame.creationTime = entry.ftCreationTime;
                childFrame.expectedAttributes = entry.dwFileAttributes;
                childFrame.hasEnumeratedIdentity = true;
                const FrameOpenResult childOpen = OpenSweepFrame(childFrame, options);
                if (childOpen == FrameOpenResult::ReparseSkipped) {
                    ++stats.files_skipped_reparse;
                    continue;
                }
                if (childOpen == FrameOpenResult::Error) {
                    RecordError(stats, childPath);
                    continue;
                }
                stack.push_back(std::move(childFrame));
                continue;
            }

            stats.files_seen++;
            if (stats.files_seen > options.max_files) {
                stats.file_cap_reached = true;
                return result;
            }
            ScopedFileHandle file;
            DWORD fileFlags = FILE_FLAG_SEQUENTIAL_SCAN;
            if (options.skip_reparse) fileFlags |= FILE_FLAG_OPEN_REPARSE_POINT;
            file.Set(CreateFileW(childPath.c_str(), FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                fileFlags, nullptr));
            if (file.get() == INVALID_HANDLE_VALUE) {
                RecordError(stats, childPath);
                continue;
            }

            FileSnapshot before{};
            if (!QueryFileSnapshot(file.get(), before) ||
                before.standard.Directory || before.standard.EndOfFile.QuadPart < 0) {
                RecordError(stats, childPath);
                continue;
            }
            if (options.skip_reparse &&
                (before.basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                stats.files_skipped_reparse++;
                continue;
            }
            const uint64_t actualSize =
                static_cast<uint64_t>(before.standard.EndOfFile.QuadPart);
            const uint64_t enumeratedSize =
                (static_cast<uint64_t>(entry.nFileSizeHigh) << 32) |
                entry.nFileSizeLow;
            if (actualSize != enumeratedSize ||
                !SameFileTime(before.basic.CreationTime, entry.ftCreationTime) ||
                !SameFileTime(before.basic.LastWriteTime, entry.ftLastWriteTime) ||
                before.basic.FileAttributes != entry.dwFileAttributes) {
                RecordError(stats, childPath);
                continue;
            }
            if (actualSize > options.max_file_bytes) {
                stats.files_skipped_large++;
                continue;
            }

            std::string sha256Hex;
            uint64_t bytesHashed = 0;
            std::unique_ptr<PatternMatcher> fileMatcher;
            if (scanPatterns)
                fileMatcher = std::make_unique<PatternMatcher>(
                    pattern_indicators);
            const HashResult hashResult = HashOpenFile(file.get(), buffer,
                options.max_file_bytes, cancelled, sha256Hex, bytesHashed,
                fileMatcher.get());
            if (hashResult == HashResult::Cancelled) {
                stats.stopped_by_cancel = true;
                return result;
            }
            if (hashResult == HashResult::TooLarge) {
                stats.files_skipped_large++;
                continue;
            }
            if (hashResult != HashResult::Hashed) {
                RecordError(stats, childPath);
                continue;
            }
            FileSnapshot after{};
            if (!QueryFileSnapshot(file.get(), after) ||
                !SameFileSnapshot(before, after) || bytesHashed != actualSize) {
                RecordError(stats, childPath);
                continue;
            }
            file.Close();
            stats.files_hashed++;

            const auto found = index.find(sha256Hex);
            const std::vector<std::string> patternIds =
                fileMatcher ? fileMatcher->HitIds()
                            : std::vector<std::string>();
            if ((found == index.end() || found->second.empty()) &&
                patternIds.empty())
                continue;

            IocSweepMatch match;
            match.path = childPath;
            match.size_bytes = actualSize;
            match.sha256_hex = sha256Hex;
            if (found != index.end()) match.ioc_ids = found->second;
            if (!patternIds.empty()) {
                match.pattern_ids = patternIds;
                stats.pattern_matches++;
            }
            if (on_match) on_match(match);
            if (result.matches.size() < run_options.max_matches) {
                result.matches.push_back(std::move(match));
            }
        }
    }
    return result;
}

IocSweepResult RunIocSweep(const IocSweepOptions& options,
                           const std::vector<IocSweepIndicator>& indicators,
                           const IocSweepRunOptions& run_options,
                           const std::function<bool()>& should_cancel,
                           const std::function<void(const IocSweepMatch&)>& on_match) {
    /* Legacy sha-only entry point (kept overload-unambiguous in the header). */
    return RunIocSweep(options, indicators, run_options, should_cancel,
                       on_match, /*pattern_indicators=*/{});
}

/* ------------------------------------------------------------------ */
/* Running-process image check.                                        */
/* ------------------------------------------------------------------ */

bool NativeIocProcessSource::EnumerateProcesses(
        const std::function<bool(const IocProcessEntry&)>& sink,
        uint32_t& error) {
    error = 0;
    if (!sink) {
        error = ERROR_INVALID_PARAMETER;
        return false;
    }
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
            IocProcessEntry entry;
            entry.pid = raw.th32ProcessID;
            /* Query-only access: PROCESS_QUERY_LIMITED_INFORMATION is the
             * only right requested; never VM_READ/WRITE, TERMINATE or
             * SUSPEND. The agent's own process is enumerated like any
             * other entry (it is data). */
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                         FALSE, raw.th32ProcessID);
            if (process != nullptr) {
                FILETIME created = {}, exited = {}, kernel = {}, user = {};
                if (GetProcessTimes(process, &created, &exited, &kernel,
                                    &user)) {
                    entry.create_time_100ns =
                        (static_cast<uint64_t>(created.dwHighDateTime) << 32) |
                        created.dwLowDateTime;
                }
                WCHAR pathBuffer[1024];
                DWORD pathChars =
                    static_cast<DWORD>(sizeof(pathBuffer) / sizeof(pathBuffer[0]));
                if (QueryFullProcessImageNameW(process, 0, pathBuffer,
                                               &pathChars) && pathChars > 0) {
                    entry.image_path.assign(pathBuffer, pathChars);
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

namespace {

struct ProcessImageInfo {
    bool directory = false;
    bool reparse = false;
    uint64_t size_bytes = 0;
};

/* Attributes and size of the opened image handle; the reparse check reads
 * the opened handle so a path swapped for a link after enumeration cannot
 * smuggle its target in. */
bool QueryProcessImageInfo(HANDLE file, ProcessImageInfo& info) {
    FILE_ATTRIBUTE_TAG_INFO tag = {};
    if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &tag,
                                      sizeof(tag))) {
        return false;
    }
    FILE_STANDARD_INFO standard = {};
    if (!GetFileInformationByHandleEx(file, FileStandardInfo, &standard,
                                      sizeof(standard))) {
        return false;
    }
    if (standard.EndOfFile.QuadPart < 0) return false;
    info.directory = standard.Directory != FALSE;
    info.reparse = (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    info.size_bytes = static_cast<uint64_t>(standard.EndOfFile.QuadPart);
    return true;
}

/* Unverifiable images always count as errors; the sample list keeps the
 * path (truncated) when one is known and never records pids. */
void AppendProcessError(IocProcessCheckStats& stats, const std::wstring& path) {
    stats.errors++;
    if (path.empty() || stats.sample_errors.size() >= kMaxSampleErrors) return;
    std::wstring truncated = path;
    if (truncated.size() > MAX_PATH) truncated.resize(MAX_PATH);
    stats.sample_errors.push_back(std::move(truncated));
}

void AppendProcessMatch(IocProcessCheckResult& result,
                        const IocProcessEntry& entry,
                        const std::string& sha256Hex,
                        std::vector<std::string> iocIds, bool tooLarge) {
    IocProcessMatch match;
    match.image_path = entry.image_path;
    match.pid = entry.pid;
    match.create_time_100ns = entry.create_time_100ns;
    match.sha256_hex = sha256Hex;
    match.ioc_ids = std::move(iocIds);
    match.too_large = tooLarge;
    result.matches.push_back(std::move(match));
}

} /* namespace */

IocProcessCheckResult RunIocProcessCheckWithSource(
        const IocProcessCheckOptions& options, IIocProcessSource& source,
        const std::vector<IocSweepIndicator>& indicators,
        const std::function<bool()>& should_cancel) {
    IocProcessCheckResult result;
    IocProcessCheckStats& stats = result.stats;
    /* Zero capacity scans nothing and reports the cap honestly. */
    if (options.max_processes == 0) {
        stats.cap_reached = true;
        return result;
    }
    const IndicatorIndex index = BuildIndicatorIndex(indicators);
    /* One reused 1 MiB streaming buffer for the whole check. */
    std::vector<uint8_t> buffer(1024ull * 1024ull);

    auto cancelled = [&should_cancel]() {
        return static_cast<bool>(should_cancel) && should_cancel();
    };
    if (cancelled()) {
        stats.stopped_by_cancel = true;
        return result;
    }

    auto handleEntry = [&](const IocProcessEntry& entry) {
        /* pid 0 is the System Idle process; it has no image. */
        if (entry.pid == 0) {
            stats.system_idle_skipped++;
            return;
        }
        /* Unopenable or unresolvable: unverifiable, and there is no path to
         * sample. */
        if (entry.image_path.empty()) {
            stats.errors++;
            return;
        }
        /* Read-only open of the on-disk image; sharing READ|DELETE never
         * blocks the running process. */
        DWORD flags = FILE_FLAG_SEQUENTIAL_SCAN;
        if (options.skip_reparse) flags |= FILE_FLAG_OPEN_REPARSE_POINT;
        ScopedFileHandle file;
        file.Set(CreateFileW(entry.image_path.c_str(),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            flags, nullptr));
        if (file.get() == INVALID_HANDLE_VALUE) {
            AppendProcessError(stats, entry.image_path);
            return;
        }
        ProcessImageInfo info{};
        if (!QueryProcessImageInfo(file.get(), info) || info.directory) {
            AppendProcessError(stats, entry.image_path);
            return;
        }
        if (options.skip_reparse && info.reparse) {
            stats.images_skipped_reparse++;
            return;
        }
        if (info.size_bytes > options.max_image_bytes) {
            stats.images_skipped_large++;
            /* Listed with an empty digest so operators can see which
             * running images were not verified; the size is not disclosed. */
            AppendProcessMatch(result, entry, std::string(), {},
                               /*tooLarge=*/true);
            return;
        }
        std::string sha256Hex;
        uint64_t bytesHashed = 0;
        const HashResult hashResult = HashOpenFile(file.get(), buffer,
            options.max_image_bytes, cancelled, sha256Hex, bytesHashed);
        if (hashResult == HashResult::Cancelled) {
            stats.stopped_by_cancel = true;
            return;
        }
        if (hashResult == HashResult::TooLarge) {
            /* The image grew past the limit between the size check and the
             * streamed read; treat it like the size-checked skip. */
            stats.images_skipped_large++;
            AppendProcessMatch(result, entry, std::string(), {},
                               /*tooLarge=*/true);
            return;
        }
        if (hashResult != HashResult::Hashed || bytesHashed != info.size_bytes) {
            AppendProcessError(stats, entry.image_path);
            return;
        }
        file.Close();
        stats.images_hashed++;
        const auto found = index.find(sha256Hex);
        if (found == index.end() || found->second.empty()) return;
        AppendProcessMatch(result, entry, sha256Hex, found->second,
                           /*tooLarge=*/false);
    };

    auto sink = [&](const IocProcessEntry& entry) -> bool {
        if (cancelled()) {
            stats.stopped_by_cancel = true;
            return false;
        }
        if (stats.processes_seen >= options.max_processes) {
            stats.cap_reached = true;
            return false;
        }
        stats.processes_seen++;
        handleEntry(entry);
        return !cancelled();
    };

    uint32_t error = 0;
    if (!source.EnumerateProcesses(sink, error)) {
        /* The snapshot itself failed; nothing was scanned. */
        stats.errors++;
    }
    if (cancelled()) stats.stopped_by_cancel = true;

    /* Deterministic order: create time, then pid; the image path only
     * breaks ties a single snapshot cannot produce. */
    std::sort(result.matches.begin(), result.matches.end(),
        [](const IocProcessMatch& a, const IocProcessMatch& b) {
            if (a.create_time_100ns != b.create_time_100ns)
                return a.create_time_100ns < b.create_time_100ns;
            if (a.pid != b.pid) return a.pid < b.pid;
            return a.image_path < b.image_path;
        });
    return result;
}

IocProcessCheckResult RunIocProcessCheck(const IocProcessCheckOptions& options,
                                         const std::vector<IocSweepIndicator>& indicators,
                                         const std::function<bool()>& should_cancel) {
    NativeIocProcessSource native;
    return RunIocProcessCheckWithSource(options, native, indicators,
                                        should_cancel);
}

/* ------------------------------------------------------------------ */
/* One-shot CLI convenience.                                           */
/* ------------------------------------------------------------------ */

namespace {

bool OpenReportFile(const std::string& path, FILE*& out) {
    FILE* file = nullptr;
    if (_wfopen_s(&file, Utf8ToWide(path).c_str(), L"wb") != 0 ||
        file == nullptr) {
        return false;
    }
    out = file;
    return true;
}

bool WriteMatchLine(FILE* file, const IocSweepMatch& match) {
    const std::string pathUtf8 = WideToUtf8(match.path);
    if (pathUtf8.empty() && !match.path.empty()) return false;
    std::string line = "{\"kind\":\"file\",\"path\":\"" + jsonlite::escape(pathUtf8) +
        "\",\"size_bytes\":" + std::to_string(match.size_bytes) +
        ",\"sha256\":\"" + match.sha256_hex + "\",\"ioc_ids\":[";
    for (size_t i = 0; i < match.ioc_ids.size(); ++i) {
        if (i != 0) line += ",";
        line += "\"" + jsonlite::escape(match.ioc_ids[i]) + "\"";
    }
    line += "]";
    /* Pattern hits ride the same line when the feed carried patterns. */
    if (!match.pattern_ids.empty()) {
        line += ",\"pattern_ids\":[";
        for (size_t i = 0; i < match.pattern_ids.size(); ++i) {
            if (i != 0) line += ",";
            line += "\"" + jsonlite::escape(match.pattern_ids[i]) + "\"";
        }
        line += "]";
    }
    line += "}\n";
    return fwrite(line.data(), 1, line.size(), file) == line.size() &&
           ferror(file) == 0;
}

bool WriteProcessMatchLine(FILE* file, const IocProcessMatch& match) {
    const std::string line = FormatIocProcessMatchLine(match) + "\n";
    return fwrite(line.data(), 1, line.size(), file) == line.size() &&
           ferror(file) == 0;
}

} /* namespace */

std::string FormatIocProcessMatchLine(const IocProcessMatch& match) {
    const std::string pathUtf8 = WideToUtf8(match.image_path);
    /* create_time_100ns is quoted like triage's process entries so 64-bit
     * tick counts survive JSON consumers without double precision loss. */
    std::string line = "{\"kind\":\"process\",\"image_path\":\"" +
        jsonlite::escape(pathUtf8) + "\",\"pid\":" + std::to_string(match.pid) +
        ",\"create_time_100ns\":\"" + std::to_string(match.create_time_100ns) +
        "\",\"sha256\":\"" + match.sha256_hex + "\",\"ioc_ids\":[";
    for (size_t i = 0; i < match.ioc_ids.size(); ++i) {
        if (i != 0) line += ",";
        line += "\"" + jsonlite::escape(match.ioc_ids[i]) + "\"";
    }
    line += "],\"too_large\":";
    line += match.too_large ? "true" : "false";
    line += "}";
    return line;
}

int RunIocSweepCli(const IocSweepCliOptions& cli) {
    if (cli.roots.empty()) {
        std::fprintf(stderr, "--ioc-scan requires at least one path\n");
        return 2;
    }
    if (cli.feed_path.empty()) {
        std::fprintf(stderr, "--ioc-scan requires --ioc-feed <feed.json>\n");
        return 2;
    }
    if (cli.max_files == 0) {
        std::fprintf(stderr, "--ioc-max-files must be greater than zero\n");
        return 2;
    }
    if (cli.max_directories == 0) {
        std::fprintf(stderr, "--ioc-max-dirs must be greater than zero\n");
        return 2;
    }
    if (cli.max_file_mb == 0) {
        std::fprintf(stderr, "--ioc-max-mb must be greater than zero\n");
        return 2;
    }
    if (cli.max_file_mb > UINT64_MAX / kMegabyte) {
        std::fprintf(stderr, "--ioc-max-mb exceeds the supported byte limit\n");
        return 2;
    }

    std::vector<IocSweepIndicator> indicators;
    std::vector<IocSweepPatternIndicator> patternIndicators;
    std::string error;
    if (!LoadSweepIndicators(cli.feed_path, indicators, patternIndicators,
                             error)) {
        std::fprintf(stderr, "[ioc-scan] feed load failed: %s\n", error.c_str());
        return 2;
    }

    IocSweepOptions options;
    options.roots = cli.roots;
    options.max_files = cli.max_files;
    options.max_directories = cli.max_directories;
    options.max_file_bytes = cli.max_file_mb * kMegabyte;

    IocSweepRunOptions runOptions;
    runOptions.max_matches = cli.max_files;
    IocSweepResult result;
    /* A feed carrying pattern indicators simply enables the content scan
     * (no separate CLI flag; see the header contract). */
    result = RunIocSweep(options, indicators, runOptions,
        /*should_cancel=*/{}, /*on_match=*/{}, patternIndicators);

    /* The running-process image check rides along after the directory sweep
     * when requested; it uses the same indicator list and default options. */
    IocProcessCheckResult processResult;
    if (cli.check_processes) {
        processResult = RunIocProcessCheck(IocProcessCheckOptions{}, indicators,
            /*should_cancel=*/{});
    }

    FILE* report = nullptr;
    size_t matchesReported = 0;
    if (!cli.report_path.empty()) {
        if (!OpenReportFile(cli.report_path, report)) {
            std::fprintf(stderr, "[ioc-scan] cannot open report file: %s\n",
                cli.report_path.c_str());
            return 2;
        }
        bool reportOk = true;
        for (const IocSweepMatch& match : result.matches) {
            if (!WriteMatchLine(report, match)) {
                reportOk = false;
                break;
            }
        }
        if (reportOk && cli.check_processes) {
            for (const IocProcessMatch& match : processResult.matches) {
                if (!WriteProcessMatchLine(report, match)) {
                    reportOk = false;
                    break;
                }
            }
        }
        if (reportOk) reportOk = fflush(report) == 0 && ferror(report) == 0;
        if (fclose(report) != 0) reportOk = false;
        if (!reportOk) {
            std::fprintf(stderr, "[ioc-scan] report write/flush/close failed: %s\n",
                cli.report_path.c_str());
            return 2;
        }
        matchesReported = result.matches.size();
    }

    const IocProcessCheckStats& processStats = processResult.stats;
    /* The format string supplies the closing brace; the tail only adds the
     * three process fields (empty keeps the disabled summary unchanged). */
    char processTail[128] = "";
    if (cli.check_processes) {
        std::snprintf(processTail, sizeof(processTail),
            ",\"processes_seen\":%llu,\"process_images_hashed\":%llu,"
            "\"process_matches\":%llu",
            static_cast<unsigned long long>(processStats.processes_seen),
            static_cast<unsigned long long>(processStats.images_hashed),
            static_cast<unsigned long long>(processResult.matches.size()));
    }
    const IocSweepStats& stats = result.stats;
    /* Pattern fields appear only when the feed carried patterns, keeping
     * the sha-only summary byte-identical to the previous format. */
    char patternTail[96] = "";
    if (!patternIndicators.empty()) {
        std::snprintf(patternTail, sizeof(patternTail),
            ",\"pattern_indicators\":%zu,\"pattern_matches\":%llu",
            patternIndicators.size(),
            static_cast<unsigned long long>(stats.pattern_matches));
    }
    std::printf(
        "{\"ioc_sweep\":true,\"files_seen\":%llu,\"files_hashed\":%llu,"
        "\"files_skipped_large\":%llu,\"files_skipped_reparse\":%llu,"
        "\"dirs_seen\":%llu,\"errors\":%llu,\"depth_skipped\":%llu,"
        "\"file_cap_reached\":%s,\"directory_cap_reached\":%s,"
        "\"stopped_by_cancel\":%s,"
        "\"indicators\":%zu,\"matches\":%llu,\"matches_reported\":%zu%s%s}\n",
        static_cast<unsigned long long>(stats.files_seen),
        static_cast<unsigned long long>(stats.files_hashed),
        static_cast<unsigned long long>(stats.files_skipped_large),
        static_cast<unsigned long long>(stats.files_skipped_reparse),
        static_cast<unsigned long long>(stats.dirs_seen),
        static_cast<unsigned long long>(stats.errors),
        static_cast<unsigned long long>(stats.depth_skipped),
        stats.file_cap_reached ? "true" : "false",
        stats.directory_cap_reached ? "true" : "false",
        stats.stopped_by_cancel ? "true" : "false",
        indicators.size(),
        static_cast<unsigned long long>(result.matches.size()),
        matchesReported,
        patternTail,
        processTail);
    std::fflush(stdout);
    return 0;
}

} /* namespace edr */
