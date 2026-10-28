/* IOC file sweep tests: feed loading, SHA-256 vectors, and a real temp-dir
 * sweep (matches, size/depth/reparse skips, cancel, caps, unicode, CLI), plus
 * the running-process image check (fake-platform matrix, cap/cancel, live
 * sanity, report line kinds, merged CLI summary). */
#include "ioc_sweep_tests.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include <windows.h>
#include <io.h>

#include "ioc_sweep_feed_fixtures.h"
#include "ioc_sweep.h"
#include "ioc_sweep_sha256.h"

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

namespace {

#define IOC_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition) {
        throw std::runtime_error("IOC sweep test failed at line " +
            std::to_string(line) + ": " + expression);
    }
}

constexpr char kHashEmpty[] =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
constexpr char kHashAbc[] =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
constexpr char kHashAbc56[] =
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
constexpr char kHashMillionA[] =
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

/* ------------------------------------------------------------------ */
/* Temp tree helpers (same conventions as quarantine_restore_tests).   */
/* ------------------------------------------------------------------ */

void RemoveTree(const std::wstring& path) {
    WIN32_FIND_DATAW entry = {};
    HANDLE find = FindFirstFileW((path + L"\\*").c_str(), &entry);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name = entry.cFileName;
            if (name == L"." || name == L"..") continue;
            const std::wstring child = path + L"\\" + name;
            if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                !(entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                RemoveTree(child);
            } else {
                DeleteFileW(child.c_str());
                RemoveDirectoryW(child.c_str()); /* removes reparse links */
            }
        } while (FindNextFileW(find, &entry));
        FindClose(find);
    }
    RemoveDirectoryW(path.c_str());
}

struct SweepTempTree {
    std::wstring root;
    SweepTempTree() = default;
    SweepTempTree(const SweepTempTree&) = delete;
    SweepTempTree& operator=(const SweepTempTree&) = delete;
    SweepTempTree(SweepTempTree&& other) noexcept : root(std::move(other.root)) {
        other.root.clear();
    }
    ~SweepTempTree() { if (!root.empty()) RemoveTree(root); }
};

SweepTempTree MakeTempTree(const wchar_t* suffix) {
    wchar_t temp[MAX_PATH] = {};
    IOC_CHECK(GetTempPathW(MAX_PATH, temp) > 0);
    static int uniqueSuffix = 0;
    SweepTempTree tree;
    tree.root = std::wstring(temp) + L"edr-ioc-sweep-" + suffix + L"-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" +
        std::to_wstring(++uniqueSuffix);
    IOC_CHECK(CreateDirectoryW(tree.root.c_str(), nullptr));
    return tree;
}

void WriteTreeFile(const std::wstring& path, const std::string& contents) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    IOC_CHECK(file != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    const bool ok = contents.size() <= static_cast<size_t>(MAXDWORD) &&
        WriteFile(file, contents.data(), static_cast<DWORD>(contents.size()),
                  &written, nullptr) &&
        written == contents.size() && FlushFileBuffers(file);
    CloseHandle(file);
    IOC_CHECK(ok);
}

std::string ReadTreeFileText(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_DATA,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    IOC_CHECK(file != INVALID_HANDLE_VALUE);
    std::string out;
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(file, buffer, sizeof(buffer), &read, nullptr) && read) {
        out.append(buffer, read);
    }
    CloseHandle(file);
    return out;
}

std::string WideToUtf8Test(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.c_str(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()),
        &out[0], size, nullptr, nullptr);
    return out;
}

std::wstring WriteFeedFile(SweepTempTree& tree, const wchar_t* name,
                           const std::string& contents) {
    const std::wstring path = tree.root + L"\\" + name;
    WriteTreeFile(path, contents);
    return path;
}

/* Unprivileged junction creation via FSCTL_SET_REPARSE_POINT. */
bool CreateDirectoryJunction(const std::wstring& link,
                             const std::wstring& target) {
    if (!CreateDirectoryW(link.c_str(), nullptr)) return false;
    HANDLE dir = CreateFileW(link.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (dir == INVALID_HANDLE_VALUE) return false;
    const std::wstring substitute = L"\\??\\" + target;
    const std::wstring print = target;
    const size_t substBytes = substitute.size() * sizeof(wchar_t);
    const size_t printBytes = print.size() * sizeof(wchar_t);
    const size_t namesBytes = 4 * sizeof(WORD) + substBytes + printBytes;
    std::vector<uint8_t> buffer(2 * sizeof(DWORD) + namesBytes +
        2 * sizeof(wchar_t), 0);
    uint8_t* p = buffer.data();
    *reinterpret_cast<DWORD*>(p) = IO_REPARSE_TAG_MOUNT_POINT;
    *reinterpret_cast<WORD*>(p + 4) = static_cast<WORD>(namesBytes);
    /* p[6..7] Reserved stays zero. */
    WORD* fields = reinterpret_cast<WORD*>(p + 8);
    fields[0] = 0;                                   /* SubstituteNameOffset */
    fields[1] = static_cast<WORD>(substBytes);       /* SubstituteNameLength */
    fields[2] = static_cast<WORD>(substBytes);       /* PrintNameOffset */
    fields[3] = static_cast<WORD>(printBytes);       /* PrintNameLength */
    std::memcpy(p + 16, substitute.c_str(), substBytes);
    std::memcpy(p + 16 + substBytes, print.c_str(), printBytes);
    DWORD returned = 0;
    const bool ok = DeviceIoControl(dir, FSCTL_SET_REPARSE_POINT,
        buffer.data(), static_cast<DWORD>(buffer.size()), nullptr, 0,
        &returned, nullptr) != FALSE;
    CloseHandle(dir);
    return ok;
}

bool CreateDirectorySymlink(const std::wstring& link,
                            const std::wstring& target) {
    return CreateSymbolicLinkW(link.c_str(), target.c_str(),
        SYMBOLIC_LINK_FLAG_DIRECTORY |
        SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != 0;
}

/* ------------------------------------------------------------------ */
/* Sweep helpers.                                                      */
/* ------------------------------------------------------------------ */

edr::IocSweepIndicator MakeIndicator(const std::string& id,
                                     const std::string& hash) {
    edr::IocSweepIndicator indicator;
    indicator.id = id;
    indicator.sha256_hex = hash;
    return indicator;
}

std::vector<edr::IocSweepMatch> CollectMatches(
    const edr::IocSweepOptions& options,
    const std::vector<edr::IocSweepIndicator>& indicators,
    edr::IocSweepStats& stats) {
    edr::IocSweepRunOptions runOptions;
    const edr::IocSweepResult result = edr::RunIocSweep(options, indicators,
        runOptions, /*should_cancel=*/{}, /*on_match=*/{});
    stats = result.stats;
    return result.matches;
}

const edr::IocSweepMatch* FindMatchByHash(
    const std::vector<edr::IocSweepMatch>& matches, const std::string& hash) {
    for (const edr::IocSweepMatch& match : matches) {
        if (match.sha256_hex == hash) return &match;
    }
    return nullptr;
}

/* ------------------------------------------------------------------ */
/* SHA-256 primitive vectors.                                          */
/* ------------------------------------------------------------------ */

std::string HashBytesChunks(const std::string& data, size_t chunk) {
    edr::iocsha256::Sha256 hasher;
    IOC_CHECK(hasher.valid());
    IOC_CHECK(hasher.Reset());
    for (size_t offset = 0; offset < data.size(); offset += chunk) {
        const size_t take = chunk < data.size() - offset
            ? chunk : data.size() - offset;
        IOC_CHECK(hasher.Update(
            reinterpret_cast<const uint8_t*>(data.data()) + offset, take));
    }
    uint8_t digest[32];
    IOC_CHECK(hasher.Final(digest));
    return edr::iocsha256::Sha256::Hex(digest);
}

void TestSha256KnownVectors() {
    /* empty */
    IOC_CHECK(HashBytesChunks("", 64) == kHashEmpty);
    /* "abc" in one shot and in odd single-byte chunks */
    IOC_CHECK(HashBytesChunks("abc", 64) == kHashAbc);
    IOC_CHECK(HashBytesChunks("abc", 1) == kHashAbc);
    /* standard 56-byte vector (padding boundary) */
    const std::string k56 =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    IOC_CHECK(k56.size() == 56);
    IOC_CHECK(HashBytesChunks(k56, 64) == kHashAbc56);
    IOC_CHECK(HashBytesChunks(k56, 7) == kHashAbc56);
    /* one million 'a' streamed in odd-size chunks exercises multi-block
     * buffering and the 64-bit length encoding */
    const std::string millionA(1000000, 'a');
    IOC_CHECK(HashBytesChunks(millionA, 4093) == kHashMillionA);
    /* Reset reuse produces identical results */
    edr::iocsha256::Sha256 hasher;
    IOC_CHECK(hasher.Update(reinterpret_cast<const uint8_t*>("abc"), 3));
    uint8_t digest[32];
    IOC_CHECK(hasher.Final(digest));
    IOC_CHECK(hasher.Reset());
    IOC_CHECK(hasher.Update(reinterpret_cast<const uint8_t*>("abc"), 3));
    uint8_t digest2[32];
    IOC_CHECK(hasher.Final(digest2));
    IOC_CHECK(std::memcmp(digest, digest2, sizeof(digest)) == 0);
}

/* ------------------------------------------------------------------ */
/* Feed loading.                                                       */
/* ------------------------------------------------------------------ */

void ExpectFeedRejected(const std::string& contents, const char* label) {
    SweepTempTree tree = MakeTempTree(L"feed-bad");
    const std::wstring path = WriteFeedFile(tree, L"feed.json", contents);
    std::vector<edr::IocSweepIndicator> indicators;
    std::string error;
    const bool ok = edr::LoadSha256Indicators(WideToUtf8Test(path),
        indicators, error);
    IOC_CHECK(!ok);
    IOC_CHECK(!error.empty());
    IOC_CHECK(indicators.empty());
    if (label != nullptr) {
        std::fprintf(stderr, "[ioc_sweep] rejected feed (%s): %s\n", label,
            error.c_str());
    }
}

void TestFeedLoadValidAndTypeFiltering() {
    SweepTempTree tree = MakeTempTree(L"feed-ok");
    const std::wstring path = WriteFeedFile(tree, L"feed.json",
        ioc_sweep_fixtures::kValidFeed);
    std::vector<edr::IocSweepIndicator> indicators;
    std::string error;
    IOC_CHECK(edr::LoadSha256Indicators(WideToUtf8Test(path), indicators,
                                        error));
    IOC_CHECK(error.empty());
    /* Only the sha256 subset; domain and ipv4 are ignored. */
    IOC_CHECK(indicators.size() == 2);
    IOC_CHECK(indicators[0].id == "TI-9001");
    IOC_CHECK(indicators[0].sha256_hex == kHashEmpty); /* lowercased */
    IOC_CHECK(indicators[1].id == "TI-9002");
    IOC_CHECK(indicators[1].sha256_hex == kHashAbc);
}

void TestFeedLoadTopLevelArray() {
    SweepTempTree tree = MakeTempTree(L"feed-arr");
    const std::wstring path = WriteFeedFile(tree, L"feed.json",
        ioc_sweep_fixtures::kTopLevelArrayFeed);
    std::vector<edr::IocSweepIndicator> indicators;
    std::string error;
    IOC_CHECK(edr::LoadSha256Indicators(WideToUtf8Test(path), indicators,
                                        error));
    IOC_CHECK(indicators.size() == 1);
    IOC_CHECK(indicators[0].id == "TI-8001");
    IOC_CHECK(indicators[0].sha256_hex == kHashAbc);
}

void TestFeedLoadDuplicateMerging() {
    SweepTempTree tree = MakeTempTree(L"feed-dup");
    const std::wstring path = WriteFeedFile(tree, L"feed.json",
        ioc_sweep_fixtures::kDuplicateFeed);
    std::vector<edr::IocSweepIndicator> indicators;
    std::string error;
    IOC_CHECK(edr::LoadSha256Indicators(WideToUtf8Test(path), indicators,
                                        error));
    /* Exact (id, value) duplicates collapse; the same value under a second id
     * is kept so the sweep can merge both ids into one match. */
    IOC_CHECK(indicators.size() == 3);
    IOC_CHECK(indicators[0].id == "A" && indicators[0].sha256_hex == kHashAbc);
    IOC_CHECK(indicators[1].id == "B" && indicators[1].sha256_hex == kHashAbc);
    IOC_CHECK(indicators[2].id == "C" && indicators[2].sha256_hex == kHashEmpty);
}

void TestFeedLoadNonShaOnlyFails() {
    /* A feed with no sha256 indicators yields nothing usable. */
    ExpectFeedRejected(ioc_sweep_fixtures::kNoSha256Feed, "no sha256");
}

void TestFeedLoadRejectsMalformed() {
    ExpectFeedRejected(ioc_sweep_fixtures::kNotHexValueFeed, "not hex");
    ExpectFeedRejected(ioc_sweep_fixtures::kShortHexValueFeed, "short hex");
    ExpectFeedRejected(ioc_sweep_fixtures::kMissingIdFeed, "missing id");
    ExpectFeedRejected(ioc_sweep_fixtures::kEmptyIdFeed, "empty id");
    ExpectFeedRejected(ioc_sweep_fixtures::kEntryNotObjectFeed,
        "entry not object");
    ExpectFeedRejected(ioc_sweep_fixtures::kRootScalarFeed, "root scalar");
    ExpectFeedRejected(ioc_sweep_fixtures::kNoIndicatorsKeyFeed,
        "no indicators key");
    ExpectFeedRejected(ioc_sweep_fixtures::kEmptyIndicatorsFeed,
        "empty indicators");
    ExpectFeedRejected(ioc_sweep_fixtures::kBrokenJsonFeed, "broken json");
    ExpectFeedRejected(ioc_sweep_fixtures::kOversizedValueFeed,
        "oversized value");
    ExpectFeedRejected(ioc_sweep_fixtures::kOversizedIdFeed, "oversized id");
    ExpectFeedRejected("", "empty file");
    /* Embedded NUL anywhere in the document is rejected outright. */
    std::string nulFeed = ioc_sweep_fixtures::kValidFeed;
    nulFeed[10] = '\0';
    ExpectFeedRejected(nulFeed, "embedded NUL");
    /* Missing file. */
    std::vector<edr::IocSweepIndicator> indicators;
    std::string error;
    IOC_CHECK(!edr::LoadSha256Indicators(
        "Z:\\definitely\\missing\\ioc-feed.json", indicators, error));
    IOC_CHECK(!error.empty());
}

void TestFeedLoadRejectsOversizedFeed() {
    SweepTempTree tree = MakeTempTree(L"feed-big");
    const std::wstring path = tree.root + L"\\feed.json";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    IOC_CHECK(file != INVALID_HANDLE_VALUE);
    /* 4 MiB of valid-looking padding plus one extra byte. */
    const std::string chunk(8192, ' ');
    DWORD written = 0;
    for (int i = 0; i <= 512; ++i) {  /* 512 * 8192 = 4 MiB, plus one */
        IOC_CHECK(WriteFile(file, chunk.data(),
            static_cast<DWORD>(chunk.size()), &written, nullptr));
    }
    CloseHandle(file);
    std::vector<edr::IocSweepIndicator> indicators;
    std::string error;
    IOC_CHECK(!edr::LoadSha256Indicators(WideToUtf8Test(path), indicators,
                                         error));
    IOC_CHECK(error.find("4 MiB") != std::string::npos);
}

/* ------------------------------------------------------------------ */
/* Sweep engine over a real temp tree.                                 */
/* ------------------------------------------------------------------ */

void TestSweepMatchesKnownHashes() {
    SweepTempTree tree = MakeTempTree(L"sweep-hit");
    WriteTreeFile(tree.root + L"\\empty.bin", "");
    WriteTreeFile(tree.root + L"\\abc.txt", "abc");

    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-E", kHashEmpty),
        MakeIndicator("TI-ABC", kHashAbc),
    };
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    edr::IocSweepStats stats;
    const std::vector<edr::IocSweepMatch> matches =
        CollectMatches(options, indicators, stats);

    IOC_CHECK(matches.size() == 2);
    const edr::IocSweepMatch* empty = FindMatchByHash(matches, kHashEmpty);
    const edr::IocSweepMatch* abc = FindMatchByHash(matches, kHashAbc);
    IOC_CHECK(empty != nullptr && abc != nullptr);
    IOC_CHECK(empty->size_bytes == 0);
    IOC_CHECK(empty->ioc_ids == std::vector<std::string>({"TI-E"}));
    IOC_CHECK(empty->path == tree.root + L"\\empty.bin");
    IOC_CHECK(abc->size_bytes == 3);
    IOC_CHECK(abc->ioc_ids == std::vector<std::string>({"TI-ABC"}));
    IOC_CHECK(abc->path == tree.root + L"\\abc.txt");
    IOC_CHECK(stats.files_seen == 2 && stats.files_hashed == 2);
    IOC_CHECK(stats.errors == 0 && stats.dirs_seen == 1);
    IOC_CHECK(stats.files_skipped_large == 0 &&
              stats.files_skipped_reparse == 0 && stats.depth_skipped == 0);
    IOC_CHECK(!stats.file_cap_reached && !stats.stopped_by_cancel);
    IOC_CHECK(stats.sample_errors.empty());
}

void TestSweepEmptyDirectoryReportsNothing() {
    SweepTempTree tree = MakeTempTree(L"sweep-empty");
    IOC_CHECK(CreateDirectoryW((tree.root + L"\\nested").c_str(), nullptr));
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-1", kHashAbc),
    };
    edr::IocSweepStats stats;
    IOC_CHECK(CollectMatches(options, indicators, stats).empty());
    IOC_CHECK(stats.files_seen == 0 && stats.files_hashed == 0);
    IOC_CHECK(stats.dirs_seen == 2);
    IOC_CHECK(stats.errors == 0);
    /* No indicators at all is equally quiet. */
    edr::IocSweepStats statsNoIndicators;
    IOC_CHECK(CollectMatches(options, {}, statsNoIndicators).empty());
    IOC_CHECK(statsNoIndicators.errors == 0);
}

void TestSweepSkipsLargeFilesButKeepsBoundary() {
    SweepTempTree tree = MakeTempTree(L"sweep-large");
    WriteTreeFile(tree.root + L"\\big.bin", std::string(100, 'B'));
    WriteTreeFile(tree.root + L"\\exact.bin", std::string(10, 'b'));

    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    options.max_file_bytes = 10; /* exact.bin is exactly at the limit */
    edr::IocSweepStats stats;
    IOC_CHECK(CollectMatches(options, {MakeIndicator("TI-1", kHashAbc)},
                             stats).empty());
    IOC_CHECK(stats.files_seen == 2);
    IOC_CHECK(stats.files_hashed == 1);
    IOC_CHECK(stats.files_skipped_large == 1);
    IOC_CHECK(stats.errors == 0);
}

void TestSweepDepthSkip() {
    SweepTempTree tree = MakeTempTree(L"sweep-depth");
    IOC_CHECK(CreateDirectoryW((tree.root + L"\\d1").c_str(), nullptr));
    IOC_CHECK(CreateDirectoryW((tree.root + L"\\d1\\d2").c_str(), nullptr));
    WriteTreeFile(tree.root + L"\\shallow.txt", "abc");
    WriteTreeFile(tree.root + L"\\d1\\mid.txt", "abc");
    WriteTreeFile(tree.root + L"\\d1\\d2\\deep.txt", "abc");

    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-1", kHashAbc),
    };

    edr::IocSweepStats stats;
    options.max_depth = 1; /* only the root itself */
    IOC_CHECK(CollectMatches(options, indicators, stats).size() == 1);
    IOC_CHECK(stats.files_seen == 1 && stats.depth_skipped == 1);
    IOC_CHECK(!stats.file_cap_reached);

    options.max_depth = 2;
    IOC_CHECK(CollectMatches(options, indicators, stats).size() == 2);
    IOC_CHECK(stats.files_seen == 2 && stats.depth_skipped == 1);

    options.max_depth = 3;
    IOC_CHECK(CollectMatches(options, indicators, stats).size() == 3);
    IOC_CHECK(stats.files_seen == 3 && stats.depth_skipped == 0);

    /* A zero depth is rejected explicitly instead of being silently widened. */
    options.max_depth = 0;
    IOC_CHECK(CollectMatches(options, indicators, stats).empty());
    IOC_CHECK(stats.invalid_options);
    IOC_CHECK(stats.files_seen == 0 && stats.depth_skipped == 0);
}

void TestSweepSkipsReparsePoints() {
    SweepTempTree tree = MakeTempTree(L"sweep-reparse");
    IOC_CHECK(CreateDirectoryW((tree.root + L"\\real").c_str(), nullptr));
    WriteTreeFile(tree.root + L"\\real\\secret.txt", "abc");
    const std::wstring linkPath = tree.root + L"\\junction";
    bool created = CreateDirectoryJunction(linkPath, tree.root + L"\\real");
    if (!created) {
        created = CreateDirectorySymlink(linkPath, tree.root + L"\\real");
    }
    if (!created) {
        std::fprintf(stderr,
            "[ioc_sweep] reparse link unavailable on this host; "
            "junction assertions skipped\n");
        IOC_CHECK(GetFileAttributesW((tree.root + L"\\real\\secret.txt")
                                     .c_str()) != INVALID_FILE_ATTRIBUTES);
        return;
    }

    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    options.skip_reparse = true;
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-SECRET", kHashAbc),
    };
    edr::IocSweepStats stats;
    const std::vector<edr::IocSweepMatch> matches =
        CollectMatches(options, indicators, stats);

    /* The junction is skipped: secret.txt is hashed exactly once through its
     * real path, never through the link. */
    IOC_CHECK(matches.size() == 1);
    IOC_CHECK(matches[0].path == tree.root + L"\\real\\secret.txt");
    IOC_CHECK(matches[0].ioc_ids ==
              std::vector<std::string>({"TI-SECRET"}));
    IOC_CHECK(stats.files_hashed == 1);
    IOC_CHECK(stats.files_skipped_reparse == 1);
    IOC_CHECK(stats.errors == 0);

    /* A reparse root is rejected before traversal too. */
    options.roots.assign(1, linkPath);
    const std::vector<edr::IocSweepMatch> rootMatches =
        CollectMatches(options, indicators, stats);
    IOC_CHECK(rootMatches.empty());
    IOC_CHECK(stats.files_hashed == 0);
    IOC_CHECK(stats.files_skipped_reparse == 1);
    IOC_CHECK(stats.errors == 0);

    /* An ordinary directory below a junction must also be rejected: opening
     * only its leaf with OPEN_REPARSE_POINT would already have followed the
     * junction ancestor. */
    IOC_CHECK(CreateDirectoryW((tree.root + L"\\real\\subroot").c_str(), nullptr));
    WriteTreeFile(tree.root + L"\\real\\subroot\\secret.txt", "abc");
    options.roots.assign(1, linkPath + L"\\subroot");
    const std::vector<edr::IocSweepMatch> ancestorMatches =
        CollectMatches(options, indicators, stats);
    IOC_CHECK(ancestorMatches.empty());
    IOC_CHECK(stats.files_hashed == 0);
    IOC_CHECK(stats.files_skipped_reparse == 1);
    IOC_CHECK(stats.errors == 0);

    /* With skip_reparse=false the operator explicitly allows following the
     * link; the same file is then hashed twice. */
    options.roots.assign(1, tree.root);
    options.skip_reparse = false;
    IOC_CHECK(CollectMatches(options, indicators, stats).size() == 2);
    IOC_CHECK(stats.files_hashed == 2);
    IOC_CHECK(stats.files_skipped_reparse == 0);
    IOC_CHECK(stats.errors == 0);
}

void TestSweepCancelMidSweep() {
    SweepTempTree tree = MakeTempTree(L"sweep-cancel");
    for (int i = 0; i < 6; ++i) {
        WriteTreeFile(tree.root + L"\\f" + std::to_wstring(i) + L".bin",
            std::string(16, static_cast<char>('a' + i)));
    }
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-1", kHashAbc),
    };
    edr::IocSweepRunOptions runOptions;

    int calls = 0;
    const edr::IocSweepResult result = edr::RunIocSweep(options, indicators,
        runOptions, [&calls]() { return ++calls > 3; }, /*on_match=*/{});
    IOC_CHECK(result.stats.stopped_by_cancel);
    IOC_CHECK(!result.stats.file_cap_reached);
    IOC_CHECK(result.stats.files_seen < 6);
    IOC_CHECK(result.stats.files_hashed == result.stats.files_seen);
    /* Null canceller never stops the sweep. */
    edr::IocSweepStats stats;
    IOC_CHECK(CollectMatches(options, indicators, stats).empty());
    IOC_CHECK(stats.files_seen == 6 && !stats.stopped_by_cancel);
}

void TestSweepCancelDuringFileHash() {
    SweepTempTree tree = MakeTempTree(L"sweep-cancel-hash");
    WriteTreeFile(tree.root + L"\\large.bin", std::string(2 * 1024 * 1024, 'x'));
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    int calls = 0;
    const edr::IocSweepResult result = edr::RunIocSweep(options, {}, {},
        [&calls]() { return ++calls > 9; }, /*on_match=*/{});
    IOC_CHECK(result.stats.stopped_by_cancel);
    IOC_CHECK(result.stats.files_seen == 1);
    IOC_CHECK(result.stats.files_hashed == 0);
    IOC_CHECK(!result.stats.file_cap_reached);
}

void TestSweepDirectoryCapacity() {
    SweepTempTree tree = MakeTempTree(L"sweep-dir-cap");
    for (int i = 0; i < 4; ++i) {
        IOC_CHECK(CreateDirectoryW((tree.root + L"\\d" +
            std::to_wstring(i)).c_str(), nullptr));
    }
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    options.max_directories = 1; /* root only */
    edr::IocSweepStats stats;
    CollectMatches(options, {}, stats);
    IOC_CHECK(stats.dirs_seen == 1);
    IOC_CHECK(stats.directory_cap_reached);
    IOC_CHECK(!stats.file_cap_reached);
}

void TestSweepPinsAncestorDuringDescendantWalk() {
    SweepTempTree tree = MakeTempTree(L"sweep-pin-ancestor");
    const std::wstring child = tree.root + L"\\child";
    IOC_CHECK(CreateDirectoryW(child.c_str(), nullptr));
    WriteTreeFile(child + L"\\sample.bin", "abc");

    /* Confirm the fixture grants write-attribute access without the sweep
     * handle, so a later sharing violation is specifically the pin contract. */
    HANDLE probe = CreateFileW(tree.root.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    IOC_CHECK(probe != INVALID_HANDLE_VALUE);
    CloseHandle(probe);

    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    bool blockedByAncestorPin = false;
    bool attemptedInDescendant = false;
    const edr::IocSweepResult result = edr::RunIocSweep(options,
        {MakeIndicator("TI-ABC", kHashAbc)}, {}, /*should_cancel=*/{},
        [&](const edr::IocSweepMatch&) {
            attemptedInDescendant = true;
            HANDLE writer = CreateFileW(tree.root.c_str(), GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (writer == INVALID_HANDLE_VALUE) {
                blockedByAncestorPin = GetLastError() == ERROR_SHARING_VIOLATION;
            } else {
                CloseHandle(writer);
            }
        });
    IOC_CHECK(attemptedInDescendant);
    IOC_CHECK(blockedByAncestorPin);
    IOC_CHECK(result.stats.errors == 0);
    IOC_CHECK(result.stats.files_hashed == 1);

    /* When the requested root is itself a child, its parent pin must stay
     * open for the entire walk too (this is the invariant needed to trust
     * an inspected non-reparse ancestor). */
    options.roots.assign(1, child);
    blockedByAncestorPin = false;
    const edr::IocSweepResult childRootResult = edr::RunIocSweep(options,
        {MakeIndicator("TI-ABC", kHashAbc)}, {}, /*should_cancel=*/{},
        [&](const edr::IocSweepMatch&) {
            HANDLE writer = CreateFileW(tree.root.c_str(), GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (writer == INVALID_HANDLE_VALUE) {
                blockedByAncestorPin = GetLastError() == ERROR_SHARING_VIOLATION;
            } else {
                CloseHandle(writer);
            }
        });
    IOC_CHECK(blockedByAncestorPin);
    IOC_CHECK(childRootResult.stats.errors == 0);
    IOC_CHECK(childRootResult.stats.files_hashed == 1);
}

void TestSweepRelativeRoot() {
    SweepTempTree tree = MakeTempTree(L"sweep-relative");
    WriteTreeFile(tree.root + L"\\abc.txt", "abc");
    wchar_t current[MAX_PATH] = {};
    const DWORD currentLength = GetCurrentDirectoryW(MAX_PATH, current);
    IOC_CHECK(currentLength > 0 && currentLength < MAX_PATH);
    struct RestoreCurrentDirectory {
        std::wstring path;
        ~RestoreCurrentDirectory() { SetCurrentDirectoryW(path.c_str()); }
    } restore{std::wstring(current)};
    IOC_CHECK(SetCurrentDirectoryW(tree.root.c_str()));
    edr::IocSweepOptions options;
    options.roots.push_back(L".");
    edr::IocSweepStats stats;
    const std::vector<edr::IocSweepMatch> matches = CollectMatches(options,
        {MakeIndicator("TI-REL", kHashAbc)}, stats);
    IOC_CHECK(matches.size() == 1);
    IOC_CHECK(matches[0].path == tree.root + L"\\abc.txt");
    IOC_CHECK(stats.errors == 0);
}

void TestSweepFileCap() {
    SweepTempTree tree = MakeTempTree(L"sweep-cap");
    for (int i = 0; i < 5; ++i) {
        WriteTreeFile(tree.root + L"\\f" + std::to_wstring(i) + L".bin",
            std::string(16, static_cast<char>('a' + i)));
    }
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    options.max_files = 3;
    edr::IocSweepStats stats;
    IOC_CHECK(CollectMatches(options, {MakeIndicator("TI-1", kHashAbc)},
                             stats).empty());
    IOC_CHECK(stats.file_cap_reached);
    IOC_CHECK(stats.files_hashed == 3);
    /* The entry that tripped the cap was seen but not visited. */
    IOC_CHECK(stats.files_seen == 4);
    IOC_CHECK(!stats.stopped_by_cancel);
    IOC_CHECK(stats.errors == 0);
}

void TestSweepMergesDuplicateIndicatorIds() {
    SweepTempTree tree = MakeTempTree(L"sweep-merge");
    WriteTreeFile(tree.root + L"\\abc.txt", "abc");
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);

    /* Same hash under two ids plus an exact duplicate: one match, both ids,
     * no duplicates. */
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("X", kHashAbc),
        MakeIndicator("Y", kHashAbc),
        MakeIndicator("X", kHashAbc),
    };
    edr::IocSweepStats stats;
    const std::vector<edr::IocSweepMatch> matches =
        CollectMatches(options, indicators, stats);
    IOC_CHECK(matches.size() == 1);
    IOC_CHECK(matches[0].ioc_ids ==
              std::vector<std::string>({"X", "Y"}));

    /* The same id on two different hashes is tolerated; each match lists it
     * exactly once. */
    std::vector<edr::IocSweepIndicator> twoHashes = {
        MakeIndicator("X", kHashAbc),
        MakeIndicator("X", kHashEmpty),
    };
    WriteTreeFile(tree.root + L"\\empty.bin", "");
    edr::IocSweepRunOptions runOptions;
    const edr::IocSweepResult result = edr::RunIocSweep(options, twoHashes,
        runOptions, /*should_cancel=*/{}, /*on_match=*/{});
    IOC_CHECK(result.matches.size() == 2);
    for (const edr::IocSweepMatch& match : result.matches) {
        IOC_CHECK(match.ioc_ids == std::vector<std::string>({"X"}));
    }
}

void TestSweepMatchCapAndCallback() {
    SweepTempTree tree = MakeTempTree(L"sweep-capm");
    WriteTreeFile(tree.root + L"\\empty.bin", "");
    WriteTreeFile(tree.root + L"\\abc.txt", "abc");
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-E", kHashEmpty),
        MakeIndicator("TI-A", kHashAbc),
    };
    edr::IocSweepRunOptions runOptions;
    runOptions.max_matches = 1;
    int callbacks = 0;
    const edr::IocSweepResult result = edr::RunIocSweep(options, indicators,
        runOptions, /*should_cancel=*/{}, [&](const edr::IocSweepMatch&) {
            callbacks++;
        });
    /* on_match sees every match; only the result vector is capped. */
    IOC_CHECK(callbacks == 2);
    IOC_CHECK(result.matches.size() == 1);
    IOC_CHECK(result.stats.files_hashed == 2);
}

void TestSweepUnicodePath() {
    SweepTempTree tree = MakeTempTree(L"sweep-uni");
    const std::wstring unicodeName =
        L"ioc-\x4e2d\x6587-\x0442\x0435\x0441\x0442-\x00e9.txt";
    const std::wstring path = tree.root + L"\\" + unicodeName;
    WriteTreeFile(path, "abc");
    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-U", kHashAbc),
    };
    edr::IocSweepStats stats;
    const std::vector<edr::IocSweepMatch> matches =
        CollectMatches(options, indicators, stats);
    IOC_CHECK(matches.size() == 1);
    IOC_CHECK(matches[0].path == path);
    IOC_CHECK(matches[0].sha256_hex == kHashAbc);
    IOC_CHECK(matches[0].ioc_ids == std::vector<std::string>({"TI-U"}));
    IOC_CHECK(stats.errors == 0);
}

void TestSweepRejectsUncAndDeviceRoots() {
    edr::IocSweepOptions options;
    options.roots.push_back(L"\\\\server\\share");
    options.roots.push_back(L"\\\\?\\UNC\\server\\share2");
    options.roots.push_back(L"\\\\.\\C:");
    options.roots.push_back(L"\\\\?\\widl\\not-a-drive\\x");
    edr::IocSweepStats stats;
    IOC_CHECK(CollectMatches(options, {MakeIndicator("TI-1", kHashAbc)},
                             stats).empty());
    /* UNC roots are errors (skip_unc default), device roots always are. */
    IOC_CHECK(stats.errors == 4);
    IOC_CHECK(stats.files_seen == 0 && stats.dirs_seen == 0);
    IOC_CHECK(stats.sample_errors.size() == 4);
    IOC_CHECK(stats.sample_errors[0] == L"\\\\server\\share");
    for (const std::wstring& sample : stats.sample_errors) {
        IOC_CHECK(sample.size() <= MAX_PATH);
    }
    /* A missing local directory is an error too. */
    edr::IocSweepOptions missing;
    missing.roots.push_back(L"C:\\edr-ioc-sweep-does-not-exist");
    IOC_CHECK(CollectMatches(missing, {}, stats).empty());
    IOC_CHECK(stats.errors == 1);
}

void TestSweepErrorSampling() {
    SweepTempTree tree = MakeTempTree(L"sweep-err");
    /* One unreadable file: opened with an exclusive share before the sweep. */
    const std::wstring lockedPath = tree.root + L"\\locked.bin";
    HANDLE locked = CreateFileW(lockedPath.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    IOC_CHECK(locked != INVALID_HANDLE_VALUE);
    WriteTreeFile(tree.root + L"\\open.bin", "abc");
    for (int i = 0; i < 12; ++i) {
        WriteTreeFile(tree.root + L"\\z" + std::to_wstring(i) + L".bin",
            std::string(4, 'z'));
    }

    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    edr::IocSweepStats stats;
    const std::vector<edr::IocSweepMatch> matches = CollectMatches(options,
        {MakeIndicator("TI-1", kHashAbc)}, stats);
    IOC_CHECK(matches.size() == 1); /* open.bin still matched */
    IOC_CHECK(stats.errors == 1);
    IOC_CHECK(stats.sample_errors.size() == 1);
    IOC_CHECK(stats.sample_errors[0] == lockedPath);
    CloseHandle(locked);
}

void TestCliRun() {
    SweepTempTree tree = MakeTempTree(L"cli-run");
    WriteTreeFile(tree.root + L"\\abc.txt", "abc");
    const std::wstring feedPath = WriteFeedFile(tree, L"feed.json",
        ioc_sweep_fixtures::kValidFeed);

    edr::IocSweepCliOptions cli;
    cli.roots.push_back(tree.root);
    cli.feed_path = WideToUtf8Test(feedPath);
    const std::wstring reportPath = tree.root + L"\\report.jsonl";
    cli.report_path = WideToUtf8Test(reportPath);
    IOC_CHECK(edr::RunIocSweepCli(cli) == 0);

    const std::string report = ReadTreeFileText(reportPath);
    IOC_CHECK(report.find(kHashAbc) != std::string::npos);
    IOC_CHECK(report.find("\"ioc_ids\":[\"TI-9002\"]") != std::string::npos);
    IOC_CHECK(report.find("abc.txt") != std::string::npos);
    /* File match lines carry an explicit kind (backward-compatible shape). */
    IOC_CHECK(report.find("{\"kind\":\"file\",\"path\":") != std::string::npos);
    /* Exactly one report line for one match. */
    IOC_CHECK(std::count(report.begin(), report.end(), '\n') == 1);
}

void TestCliInvalidArgumentsReturnTwo() {
    SweepTempTree tree = MakeTempTree(L"cli-bad");
    const std::wstring feedPath = WriteFeedFile(tree, L"feed.json",
        ioc_sweep_fixtures::kValidFeed);

    edr::IocSweepCliOptions cli;
    cli.feed_path = WideToUtf8Test(feedPath);
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);          /* no roots */

    cli.roots.push_back(tree.root);
    cli.feed_path.clear();
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);          /* no feed */

    cli.feed_path = WideToUtf8Test(feedPath);
    cli.max_files = 0;
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);          /* zero cap */

    cli.max_files = 20000;
    cli.max_directories = 0;
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);          /* zero directory cap */
    cli.max_directories = 10000;
    cli.feed_path = "Z:\\definitely\\missing\\feed.json";
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);          /* unreadable feed */

    cli.feed_path = WideToUtf8Test(feedPath);
    cli.report_path = "?:invalid\\report.jsonl";
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);          /* report unopenable */
    cli.report_path = WideToUtf8Test(tree.root);       /* directory as report */
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);

    /* An invalid feed file (not the path) also exits 2. */
    cli.report_path.clear();
    const std::wstring badFeed = WriteFeedFile(tree, L"bad.json",
        ioc_sweep_fixtures::kBrokenJsonFeed);
    cli.feed_path = WideToUtf8Test(badFeed);
    IOC_CHECK(edr::RunIocSweepCli(cli) == 2);

    /* check_processes alone does not relax argument validation. */
    edr::IocSweepCliOptions processOnly;
    processOnly.check_processes = true;
    processOnly.feed_path = WideToUtf8Test(feedPath);
    IOC_CHECK(edr::RunIocSweepCli(processOnly) == 2);  /* still no roots */
}

/* ------------------------------------------------------------------ */
/* Running-process image check.                                        */
/* ------------------------------------------------------------------ */

/* Injectable stand-in for NativeIocProcessSource: delivers a fixed entry
 * list whose image paths point at real files (or nowhere, for errors). */
class FakeIocProcessSource final : public edr::IIocProcessSource {
public:
    std::vector<edr::IocProcessEntry> entries;
    bool fail_snapshot = false;
    int enumerations = 0;

    bool EnumerateProcesses(
        const std::function<bool(const edr::IocProcessEntry&)>& sink,
        uint32_t& error) override {
        enumerations++;
        if (fail_snapshot) {
            error = 5; /* ERROR_ACCESS_DENIED */
            return false;
        }
        for (const edr::IocProcessEntry& entry : entries) {
            if (!sink(entry)) break;
        }
        return true;
    }
};

edr::IocProcessEntry MakeProcessEntry(uint32_t pid, const std::wstring& path,
                                      uint64_t create_time) {
    edr::IocProcessEntry entry;
    entry.pid = pid;
    entry.image_path = path;
    entry.create_time_100ns = create_time;
    return entry;
}

void TestProcessCheckMergesIndicatorIds() {
    SweepTempTree tree = MakeTempTree(L"proc-merge");
    WriteTreeFile(tree.root + L"\\abc.img", "abc");
    FakeIocProcessSource source;
    source.entries.push_back(MakeProcessEntry(42, tree.root + L"\\abc.img", 100));

    /* Same value under two ids plus an exact duplicate: one process match
     * listing both ids once, in feed order. */
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("P", kHashAbc),
        MakeIndicator("Q", kHashAbc),
        MakeIndicator("P", kHashAbc),
    };
    edr::IocProcessCheckOptions options;
    const edr::IocProcessCheckResult result =
        edr::RunIocProcessCheckWithSource(options, source, indicators, {});
    IOC_CHECK(result.matches.size() == 1);
    IOC_CHECK(result.matches[0].pid == 42);
    IOC_CHECK(result.matches[0].image_path == tree.root + L"\\abc.img");
    IOC_CHECK(result.matches[0].create_time_100ns == 100);
    IOC_CHECK(result.matches[0].sha256_hex == kHashAbc);
    IOC_CHECK(!result.matches[0].too_large);
    IOC_CHECK(result.matches[0].ioc_ids == std::vector<std::string>({"P", "Q"}));
    IOC_CHECK(result.stats.processes_seen == 1);
    IOC_CHECK(result.stats.images_hashed == 1);
    IOC_CHECK(result.stats.errors == 0);
    IOC_CHECK(!result.stats.cap_reached && !result.stats.stopped_by_cancel);
}

void TestProcessCheckFakePlatformMatrix() {
    SweepTempTree tree = MakeTempTree(L"proc-matrix");
    const std::wstring abcPath = tree.root + L"\\abc.img";
    WriteTreeFile(abcPath, "abc");
    const std::wstring bigPath = tree.root + L"\\big.img";
    WriteTreeFile(bigPath, std::string(2 * 1024 * 1024, 'B'));
    const std::wstring boundaryPath = tree.root + L"\\boundary.img";
    WriteTreeFile(boundaryPath, std::string(1024 * 1024, 'b'));
    const std::wstring missingPath = tree.root + L"\\missing.img";

    const std::wstring linkPath = tree.root + L"\\link.img";
    const bool linkCreated =
        CreateSymbolicLinkW(linkPath.c_str(), abcPath.c_str(),
            SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != 0;
    if (!linkCreated) {
        std::fprintf(stderr,
            "[ioc_sweep] file symlink unavailable on this host; "
            "reparse-image assertions skipped\n");
    }

    FakeIocProcessSource source;
    source.entries.push_back(MakeProcessEntry(0, L"", 0));            /* idle */
    if (linkCreated) {
        source.entries.push_back(MakeProcessEntry(100, linkPath, 500));
    }
    source.entries.push_back(MakeProcessEntry(200, abcPath, 300));
    source.entries.push_back(MakeProcessEntry(210, abcPath, 700));
    source.entries.push_back(MakeProcessEntry(150, abcPath, 700));
    source.entries.push_back(MakeProcessEntry(300, bigPath, 100));
    source.entries.push_back(MakeProcessEntry(600, boundaryPath, 800));
    source.entries.push_back(MakeProcessEntry(400, missingPath, 200));
    source.entries.push_back(MakeProcessEntry(500, L"", 600));        /* no path */

    edr::IocProcessCheckOptions options;
    /* big.img is over the limit, boundary.img exactly at it. */
    options.max_image_bytes = 1024ull * 1024ull;
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("P", kHashAbc),
        MakeIndicator("Q", kHashAbc),
        MakeIndicator("P", kHashAbc),
    };
    const edr::IocProcessCheckResult result =
        edr::RunIocProcessCheckWithSource(options, source, indicators, {});
    const edr::IocProcessCheckStats& stats = result.stats;

    IOC_CHECK(stats.processes_seen == (linkCreated ? 9u : 8u));
    IOC_CHECK(stats.system_idle_skipped == 1);
    /* abc hashed once per process (3) plus the boundary image. */
    IOC_CHECK(stats.images_hashed == 4);
    IOC_CHECK(stats.images_skipped_large == 1);
    IOC_CHECK(stats.images_skipped_reparse == (linkCreated ? 1u : 0u));
    IOC_CHECK(stats.errors == 2); /* missing file + unresolvable path */
    IOC_CHECK(stats.sample_errors.size() == 1); /* only the path-bearing error */
    IOC_CHECK(stats.sample_errors[0] == missingPath);
    IOC_CHECK(!stats.cap_reached && !stats.stopped_by_cancel);
    /* Bucket coherence: every seen process landed in exactly one bucket. */
    IOC_CHECK(stats.processes_seen == stats.system_idle_skipped +
        stats.images_hashed + stats.images_skipped_large +
        stats.images_skipped_reparse + stats.errors);

    /* One too-large record plus three abc matches, sorted by create time
     * then pid. */
    IOC_CHECK(result.matches.size() == 4);
    IOC_CHECK(result.matches[0].too_large);
    IOC_CHECK(result.matches[0].pid == 300);
    IOC_CHECK(result.matches[0].create_time_100ns == 100);
    IOC_CHECK(result.matches[0].sha256_hex.empty());
    IOC_CHECK(result.matches[0].ioc_ids.empty());
    IOC_CHECK(result.matches[0].image_path == bigPath);
    IOC_CHECK(!result.matches[1].too_large);
    IOC_CHECK(result.matches[1].pid == 200);
    IOC_CHECK(result.matches[1].create_time_100ns == 300);
    IOC_CHECK(result.matches[1].sha256_hex == kHashAbc);
    IOC_CHECK(result.matches[1].ioc_ids == std::vector<std::string>({"P", "Q"}));
    /* Equal create times order by pid: 150 before 210. */
    IOC_CHECK(result.matches[2].pid == 150);
    IOC_CHECK(result.matches[3].pid == 210);
    IOC_CHECK(result.matches[2].create_time_100ns == 700);
    IOC_CHECK(result.matches[3].create_time_100ns == 700);

    if (linkCreated) {
        /* With skip_reparse=false the link's TARGET is hashed: one more abc
         * match, reported under the link path itself. */
        edr::IocProcessCheckOptions follow = options;
        follow.skip_reparse = false;
        const edr::IocProcessCheckResult followResult =
            edr::RunIocProcessCheckWithSource(follow, source, indicators, {});
        IOC_CHECK(followResult.stats.images_skipped_reparse == 0);
        IOC_CHECK(followResult.stats.images_hashed == 5);
        IOC_CHECK(followResult.matches.size() == 5);
        bool matchedThroughLink = false;
        for (const edr::IocProcessMatch& match : followResult.matches) {
            if (match.image_path == linkPath && match.sha256_hex == kHashAbc) {
                matchedThroughLink = true;
            }
        }
        IOC_CHECK(matchedThroughLink);
        IOC_CHECK(followResult.stats.processes_seen ==
                  followResult.stats.system_idle_skipped +
                  followResult.stats.images_hashed +
                  followResult.stats.images_skipped_large +
                  followResult.stats.images_skipped_reparse +
                  followResult.stats.errors);
    }
}

void TestProcessCheckCap() {
    SweepTempTree tree = MakeTempTree(L"proc-cap");
    const std::wstring abcPath = tree.root + L"\\abc.img";
    WriteTreeFile(abcPath, "abc");
    FakeIocProcessSource source;
    source.entries.push_back(MakeProcessEntry(0, L"", 0));
    source.entries.push_back(MakeProcessEntry(200, abcPath, 300));
    source.entries.push_back(MakeProcessEntry(300, tree.root + L"\\never.img", 100));
    source.entries.push_back(MakeProcessEntry(400, tree.root + L"\\never2.img", 200));

    edr::IocProcessCheckOptions options;
    options.max_processes = 2; /* idle + abc, then stop cleanly */
    const edr::IocProcessCheckResult result =
        edr::RunIocProcessCheckWithSource(options, source,
            {MakeIndicator("TI-CAP", kHashAbc)}, /*should_cancel=*/{});
    IOC_CHECK(result.stats.cap_reached);
    IOC_CHECK(result.stats.processes_seen == 2);
    IOC_CHECK(result.stats.system_idle_skipped == 1);
    IOC_CHECK(result.stats.images_hashed == 1);
    IOC_CHECK(result.stats.errors == 0);
    IOC_CHECK(result.matches.size() == 1);
    IOC_CHECK(result.matches[0].pid == 200);
    IOC_CHECK(!result.stats.stopped_by_cancel);
    /* Zero capacity scans nothing and still reports the cap. */
    edr::IocProcessCheckOptions zero = options;
    zero.max_processes = 0;
    const edr::IocProcessCheckResult zeroResult =
        edr::RunIocProcessCheckWithSource(zero, source, {}, {});
    IOC_CHECK(zeroResult.stats.cap_reached);
    IOC_CHECK(zeroResult.stats.processes_seen == 0);
    IOC_CHECK(zeroResult.matches.empty());
    /* The zero-capacity run never consulted the source (only the capped
     * run did). */
    IOC_CHECK(source.enumerations == 1);
}

void TestProcessCheckCancel() {
    /* Canceller already tripped: nothing is enumerated. */
    FakeIocProcessSource source;
    source.entries.push_back(MakeProcessEntry(10, L"C:\\nowhere.bin", 1));
    edr::IocProcessCheckOptions options;
    const edr::IocProcessCheckResult before =
        edr::RunIocProcessCheckWithSource(options, source, {},
                                          [] { return true; });
    IOC_CHECK(before.stats.stopped_by_cancel);
    IOC_CHECK(before.stats.processes_seen == 0);
    IOC_CHECK(before.matches.empty());
    IOC_CHECK(source.enumerations == 0);

    /* Canceller trips inside the streamed hash of a multi-chunk image. */
    SweepTempTree tree = MakeTempTree(L"proc-cancel");
    WriteTreeFile(tree.root + L"\\large.img", std::string(2 * 1024 * 1024, 'x'));
    FakeIocProcessSource hashSource;
    hashSource.entries.push_back(
        MakeProcessEntry(20, tree.root + L"\\large.img", 5));
    int calls = 0;
    const edr::IocProcessCheckResult during =
        edr::RunIocProcessCheckWithSource(options, hashSource, {},
                                          [&calls] { return ++calls > 2; });
    IOC_CHECK(during.stats.stopped_by_cancel);
    IOC_CHECK(during.stats.processes_seen == 1);
    IOC_CHECK(during.stats.images_hashed == 0);
    IOC_CHECK(!during.stats.cap_reached);
    IOC_CHECK(during.matches.empty());
}

void TestProcessCheckSnapshotFailure() {
    FakeIocProcessSource source;
    source.fail_snapshot = true;
    edr::IocProcessCheckOptions options;
    const edr::IocProcessCheckResult result =
        edr::RunIocProcessCheckWithSource(options, source, {},
                                          /*should_cancel=*/{});
    IOC_CHECK(result.stats.processes_seen == 0);
    IOC_CHECK(result.stats.errors == 1);
    IOC_CHECK(result.matches.empty());
}

void TestProcessReportLineFormat() {
    edr::IocProcessMatch match;
    match.image_path = L"C:\\windows\\evil.exe";
    match.pid = 4321;
    match.create_time_100ns = 133642224000000000ull;
    match.sha256_hex = kHashAbc;
    match.ioc_ids = {"TI-1", "TI-2"};
    match.too_large = false;
    const std::string line = edr::FormatIocProcessMatchLine(match);
    IOC_CHECK(line.compare(0, 17, "{\"kind\":\"process\"") == 0);
    IOC_CHECK(line.find("\"image_path\":\"C:\\\\windows\\\\evil.exe\"") !=
              std::string::npos);
    IOC_CHECK(line.find("\"pid\":4321") != std::string::npos);
    IOC_CHECK(line.find("\"create_time_100ns\":\"133642224000000000\"") !=
              std::string::npos);
    IOC_CHECK(line.find("\"sha256\":\"" + std::string(kHashAbc) + "\"") !=
              std::string::npos);
    IOC_CHECK(line.find("\"ioc_ids\":[\"TI-1\",\"TI-2\"]") != std::string::npos);
    IOC_CHECK(line.find("\"too_large\":false") != std::string::npos);

    /* Too-large entries report no digest and no ids. */
    edr::IocProcessMatch large = match;
    large.sha256_hex.clear();
    large.ioc_ids.clear();
    large.too_large = true;
    const std::string largeLine = edr::FormatIocProcessMatchLine(large);
    IOC_CHECK(largeLine.find("\"sha256\":\"\"") != std::string::npos);
    IOC_CHECK(largeLine.find("\"ioc_ids\":[]") != std::string::npos);
    IOC_CHECK(largeLine.find("\"too_large\":true") != std::string::npos);
}

void TestProcessCheckLivePlatform() {
    /* A digest that matches no real image: the live run asserts enumeration
     * sanity and ordering, never a hash hit (deterministic matching is
     * covered by the fake-platform tests). */
    std::vector<edr::IocSweepIndicator> indicators = {
        MakeIndicator("TI-LIVE", kHashAbc),
    };
    edr::IocProcessCheckOptions options;
    const edr::IocProcessCheckResult result =
        edr::RunIocProcessCheck(options, indicators, /*should_cancel=*/{});
    const edr::IocProcessCheckStats& stats = result.stats;

    IOC_CHECK(stats.processes_seen > 0);
    IOC_CHECK(stats.images_hashed > 0);
    IOC_CHECK(stats.system_idle_skipped <= 1);
    IOC_CHECK(stats.processes_seen <= options.max_processes);
    /* Every seen process landed in exactly one bucket (no cancel, and the
     * cap keeps full coherence too). */
    IOC_CHECK(stats.processes_seen == stats.system_idle_skipped +
        stats.images_hashed + stats.images_skipped_large +
        stats.images_skipped_reparse + stats.errors);
    IOC_CHECK(!stats.stopped_by_cancel);
    IOC_CHECK(stats.sample_errors.size() <= 10);
    for (const std::wstring& sample : stats.sample_errors) {
        IOC_CHECK(sample.size() <= MAX_PATH);
    }
    /* Deterministic ordering; every match is a digest hit or a too-large
     * unverified image (never anything in between). */
    for (size_t i = 0; i + 1 < result.matches.size(); ++i) {
        const edr::IocProcessMatch& a = result.matches[i];
        const edr::IocProcessMatch& b = result.matches[i + 1];
        IOC_CHECK(a.create_time_100ns < b.create_time_100ns ||
                  (a.create_time_100ns == b.create_time_100ns &&
                   (a.pid < b.pid ||
                    (a.pid == b.pid && a.image_path < b.image_path))));
    }
    for (const edr::IocProcessMatch& match : result.matches) {
        IOC_CHECK(!match.image_path.empty());
        if (match.too_large) {
            IOC_CHECK(match.sha256_hex.empty() && match.ioc_ids.empty());
        } else {
            IOC_CHECK(match.sha256_hex.size() == 64);
            IOC_CHECK(match.ioc_ids.empty()); /* kHashAbc hits nothing real */
        }
    }
}

/* Captures everything the body prints to stdout, restored on all paths. */
std::string CaptureStdout(const std::function<void()>& body) {
    fflush(stdout);
    const int saved = _dup(_fileno(stdout));
    IOC_CHECK(saved != -1);
    struct Restore {
        int saved;
        bool armed = true;
        ~Restore() {
            if (armed) {
                fflush(stdout);
                _dup2(saved, _fileno(stdout));
                _close(saved);
            }
        }
    } restore{saved};

    wchar_t temp[MAX_PATH] = {};
    IOC_CHECK(GetTempPathW(MAX_PATH, temp) > 0);
    static int captureSuffix = 0;
    const std::wstring capture =
        std::wstring(temp) + L"edr-ioc-sweep-capture-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" +
        std::to_wstring(GetTickCount64()) + L"-" +
        std::to_wstring(++captureSuffix) + L".txt";
    FILE* redirected = nullptr;
    IOC_CHECK(_wfreopen_s(&redirected, capture.c_str(), L"w", stdout) == 0);
    IOC_CHECK(redirected != nullptr);

    body();
    fflush(stdout);
    restore.armed = false;
    _dup2(saved, _fileno(stdout));
    _close(saved);

    const std::string out = ReadTreeFileText(capture);
    DeleteFileW(capture.c_str());
    return out;
}

void TestCliRunWithProcessCheck() {
    SweepTempTree tree = MakeTempTree(L"cli-proc");
    WriteTreeFile(tree.root + L"\\abc.txt", "abc");
    const std::wstring feedPath = WriteFeedFile(tree, L"feed.json",
        ioc_sweep_fixtures::kValidFeed);
    const std::wstring reportPath = tree.root + L"\\report.jsonl";

    edr::IocSweepCliOptions cli;
    cli.roots.push_back(tree.root);
    cli.feed_path = WideToUtf8Test(feedPath);
    cli.report_path = WideToUtf8Test(reportPath);
    cli.check_processes = true;

    const std::string summary = CaptureStdout([&cli] {
        IOC_CHECK(edr::RunIocSweepCli(cli) == 0);
    });
    IOC_CHECK(summary.find("\"ioc_sweep\":true") != std::string::npos);
    const size_t seenPos = summary.find("\"processes_seen\":");
    IOC_CHECK(seenPos != std::string::npos);
    IOC_CHECK(std::atoll(summary.c_str() + seenPos +
                         (sizeof("\"processes_seen\":") - 1)) > 0);
    IOC_CHECK(summary.find("\"process_images_hashed\":") != std::string::npos);
    IOC_CHECK(summary.find("\"process_matches\":") != std::string::npos);
    /* Still a single JSON summary line, closed by exactly one brace. */
    IOC_CHECK(!summary.empty() && summary.back() == '\n');
    IOC_CHECK(std::count(summary.begin(), summary.end(), '\n') == 1);
    IOC_CHECK(summary.find("}}") == std::string::npos);

    /* The report holds the file match (kind=file); process lines, when the
     * host happened to produce them, carry kind=process. */
    const std::string report = ReadTreeFileText(reportPath);
    IOC_CHECK(report.find("{\"kind\":\"file\",\"path\":") != std::string::npos);
    IOC_CHECK(report.find("\"sha256\":\"" + std::string(kHashAbc) + "\"") !=
              std::string::npos);
    size_t pos = report.find("{\"kind\":\"");
    while (pos != std::string::npos) {
        IOC_CHECK(report.compare(pos, 15, "{\"kind\":\"file\",") == 0 ||
                  report.compare(pos, 18, "{\"kind\":\"process\",") == 0);
        pos = report.find("{\"kind\":\"", pos + 1);
    }
}

} // namespace

void TestPatternIndicatorsEndToEnd() {
    SweepTempTree tree = MakeTempTree(L"pattern-e2e");
    /* "MARKER" hits hit.txt; boundary file places "XBOUND" across the
     * 64 KiB read chunk edge to exercise the matcher's carry. */
    WriteTreeFile(tree.root + L"\\hit.txt", "pre MARKER post");
    WriteTreeFile(tree.root + L"\\miss.txt", "nothing here");
    std::string big(64 * 1024 + 16, '.');
    big.replace(64 * 1024 - 2, 5, "XBOUND");
    WriteTreeFile(tree.root + L"\\boundary.bin", big);

    const std::string feed =
        "{\"feed\":\"pat\",\"indicators\":["
        "{\"id\":\"PAT-1\",\"type\":\"pattern\",\"value\":\"4d41524b4552\"}," /* MARKER */
        "{\"id\":\"PAT-2\",\"type\":\"pattern\",\"value\":\"58424f554e44\"}," /* XBOUND */
        "{\"id\":\"SHA-1\",\"type\":\"sha256\",\"value\":\"" +
        std::string(kHashAbc) + "\"}]}";
    const std::wstring feedPath = WriteFeedFile(tree, L"feed.json", feed);

    std::vector<edr::IocSweepIndicator> shas;
    std::vector<edr::IocSweepPatternIndicator> patterns;
    std::string error;
    IOC_CHECK(edr::LoadSweepIndicators(WideToUtf8Test(feedPath), shas,
                                       patterns, error));
    IOC_CHECK(shas.size() == 1);
    IOC_CHECK(patterns.size() == 2);

    edr::IocSweepOptions options;
    options.roots.push_back(tree.root);
    edr::IocSweepRunOptions runOptions;
    const edr::IocSweepResult result = edr::RunIocSweep(
        options, shas, runOptions, {}, {}, patterns);
    /* hit.txt (pattern) and boundary.bin (pattern across chunk edge) both
     * match; miss.txt does not; no sha hit exists in this tree. */
    IOC_CHECK(result.matches.size() == 2);
    IOC_CHECK(result.stats.pattern_matches == 2);
    bool sawMarker = false, sawBoundary = false;
    for (const edr::IocSweepMatch& match : result.matches) {
        IOC_CHECK(match.ioc_ids.empty());
        IOC_CHECK(!match.sha256_hex.empty());
        const std::string text = WideToUtf8Test(match.path);
        if (text.find("hit.txt") != std::string::npos) {
            sawMarker = true;
            IOC_CHECK(match.pattern_ids.size() == 1);
            IOC_CHECK(match.pattern_ids[0] == "PAT-1");
        }
        if (text.find("boundary.bin") != std::string::npos) {
            sawBoundary = true;
            IOC_CHECK(match.pattern_ids.size() == 1);
            IOC_CHECK(match.pattern_ids[0] == "PAT-2");
        }
    }
    IOC_CHECK(sawMarker && sawBoundary);

    /* Same feed via the CLI: report lines carry pattern_ids. */
    edr::IocSweepCliOptions cli;
    cli.roots.push_back(tree.root);
    cli.feed_path = WideToUtf8Test(feedPath);
    const std::wstring reportPath = tree.root + L"\\report.jsonl";
    cli.report_path = WideToUtf8Test(reportPath);
    IOC_CHECK(edr::RunIocSweepCli(cli) == 0);
    const std::string report = ReadTreeFileText(reportPath);
    IOC_CHECK(report.find("\"pattern_ids\":[\"PAT-1\"]") != std::string::npos);
    IOC_CHECK(report.find("\"pattern_ids\":[\"PAT-2\"]") != std::string::npos);

    /* Pattern-value rejection matrix. */
    const char* kBadFeeds[] = {
        "{\"indicators\":[{\"id\":\"P\",\"type\":\"pattern\",\"value\":\"414\"}]}",
        "{\"indicators\":[{\"id\":\"P\",\"type\":\"pattern\",\"value\":\"41g2\"}]}",
        "{\"indicators\":[{\"id\":\"P\",\"type\":\"pattern\",\"value\":\"\"}]}",
        "{\"indicators\":[{\"id\":\"P\",\"type\":\"pattern\",\"value\":\"a\"}]}",
    };
    for (const char* bad : kBadFeeds) {
        const std::wstring badPath = WriteFeedFile(tree, L"bad.json", bad);
        std::vector<edr::IocSweepIndicator> s;
        std::vector<edr::IocSweepPatternIndicator> p;
        std::string e;
        IOC_CHECK(!edr::LoadSweepIndicators(WideToUtf8Test(badPath), s, p, e));
        DeleteFileW(badPath.c_str());
    }
    /* Pattern-only feed succeeds; sha list stays empty. */
    const std::wstring onlyPath = WriteFeedFile(tree, L"only.json",
        "{\"indicators\":[{\"id\":\"P\",\"type\":\"pattern\",\"value\":\"4d41\"}]}");
    std::vector<edr::IocSweepIndicator> s2;
    std::vector<edr::IocSweepPatternIndicator> p2;
    std::string e2;
    IOC_CHECK(edr::LoadSweepIndicators(WideToUtf8Test(onlyPath), s2, p2, e2));
    IOC_CHECK(s2.empty());
    IOC_CHECK(p2.size() == 1);
}

void RunIocSweepTests() {
    std::fprintf(stderr, "[ioc_sweep] pattern indicators end to end\n");
    TestPatternIndicatorsEndToEnd();
    std::fprintf(stderr, "[ioc_sweep] sha256 vectors\n");
    TestSha256KnownVectors();
    std::fprintf(stderr, "[ioc_sweep] feed valid + type filtering\n");
    TestFeedLoadValidAndTypeFiltering();
    std::fprintf(stderr, "[ioc_sweep] feed top-level array\n");
    TestFeedLoadTopLevelArray();
    std::fprintf(stderr, "[ioc_sweep] feed duplicate merging\n");
    TestFeedLoadDuplicateMerging();
    std::fprintf(stderr, "[ioc_sweep] feed without sha256\n");
    TestFeedLoadNonShaOnlyFails();
    std::fprintf(stderr, "[ioc_sweep] feed malformed rejection\n");
    TestFeedLoadRejectsMalformed();
    std::fprintf(stderr, "[ioc_sweep] feed >4 MiB rejection\n");
    TestFeedLoadRejectsOversizedFeed();
    std::fprintf(stderr, "[ioc_sweep] sweep known-hash matches\n");
    TestSweepMatchesKnownHashes();
    std::fprintf(stderr, "[ioc_sweep] empty directory\n");
    TestSweepEmptyDirectoryReportsNothing();
    std::fprintf(stderr, "[ioc_sweep] large-file skip\n");
    TestSweepSkipsLargeFilesButKeepsBoundary();
    std::fprintf(stderr, "[ioc_sweep] depth skip\n");
    TestSweepDepthSkip();
    std::fprintf(stderr, "[ioc_sweep] reparse skip\n");
    TestSweepSkipsReparsePoints();
    std::fprintf(stderr, "[ioc_sweep] cancel mid-sweep\n");
    TestSweepCancelMidSweep();
    std::fprintf(stderr, "[ioc_sweep] cancel during hashing\n");
    TestSweepCancelDuringFileHash();
    std::fprintf(stderr, "[ioc_sweep] directory capacity\n");
    TestSweepDirectoryCapacity();
    std::fprintf(stderr, "[ioc_sweep] ancestor directory pin\n");
    TestSweepPinsAncestorDuringDescendantWalk();
    std::fprintf(stderr, "[ioc_sweep] file cap\n");
    TestSweepFileCap();
    std::fprintf(stderr, "[ioc_sweep] duplicate indicator ids\n");
    TestSweepMergesDuplicateIndicatorIds();
    std::fprintf(stderr, "[ioc_sweep] match cap and callback\n");
    TestSweepMatchCapAndCallback();
    std::fprintf(stderr, "[ioc_sweep] unicode paths\n");
    TestSweepUnicodePath();
    std::fprintf(stderr, "[ioc_sweep] relative root\n");
    TestSweepRelativeRoot();
    std::fprintf(stderr, "[ioc_sweep] UNC/device roots\n");
    TestSweepRejectsUncAndDeviceRoots();
    std::fprintf(stderr, "[ioc_sweep] error sampling\n");
    TestSweepErrorSampling();
    std::fprintf(stderr, "[ioc_sweep] CLI run\n");
    TestCliRun();
    std::fprintf(stderr, "[ioc_sweep] CLI invalid arguments\n");
    TestCliInvalidArgumentsReturnTwo();
    std::fprintf(stderr, "[ioc_sweep] process check indicator merge\n");
    TestProcessCheckMergesIndicatorIds();
    std::fprintf(stderr, "[ioc_sweep] process check fake platform matrix\n");
    TestProcessCheckFakePlatformMatrix();
    std::fprintf(stderr, "[ioc_sweep] process check cap\n");
    TestProcessCheckCap();
    std::fprintf(stderr, "[ioc_sweep] process check cancel\n");
    TestProcessCheckCancel();
    std::fprintf(stderr, "[ioc_sweep] process check snapshot failure\n");
    TestProcessCheckSnapshotFailure();
    std::fprintf(stderr, "[ioc_sweep] process report line format\n");
    TestProcessReportLineFormat();
    std::fprintf(stderr, "[ioc_sweep] process check live platform\n");
    TestProcessCheckLivePlatform();
    std::fprintf(stderr, "[ioc_sweep] CLI run with process check\n");
    TestCliRunWithProcessCheck();
}
