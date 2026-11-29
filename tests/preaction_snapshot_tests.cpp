/* Snapshot bundle persistence regressions. Native files live in a private temp dir. */
#include "preaction_snapshot_tests.h"

#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "preaction_snapshot.h"

namespace {

#define PS_CHECK(cond) Check((cond), #cond, __LINE__)

void Check(bool cond, const char* expr, int line) {
    if (!cond) {
        throw std::runtime_error("preaction snapshot test failed at line " +
            std::to_string(line) + ": " + expr);
    }
}

const std::string kRequestId = "0123456789ab-cdef-0123-456789abcdef";

std::string Utf8(const std::wstring& value) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    PS_CHECK(size > 0);
    std::string result(static_cast<size_t>(size), '\0');
    PS_CHECK(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), &result[0], size,
        nullptr, nullptr) == size);
    return result;
}

std::wstring Wide(const std::string& value) {
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    PS_CHECK(size > 0);
    std::wstring result(static_cast<size_t>(size), L'\0');
    PS_CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), &result[0], size) == size);
    return result;
}

std::string Leaf(const std::string& path) {
    const size_t separator = path.find_last_of("\\/");
    return separator == std::string::npos ? path : path.substr(separator + 1);
}

edr::PreactionSnapshotBundlePayloads Payloads() {
    edr::PreactionSnapshotBundlePayloads payloads;
    payloads.snapshotText = "snapshot payload\n";
    payloads.processTreeJson = "{\"pid\":7}\n";
    payloads.alertJson = "{\"ruleId\":\"R21\"}\n";
    payloads.responseJson = "{\"requestId\":\"" + kRequestId + "\"}\n";
    payloads.manifestJson = "{\"requestId\":\"" + kRequestId + "\"}\n";
    return payloads;
}

enum class FailureStage { None, Open, Write, ShortWrite, Flush, Close, Commit };

struct FailurePoint {
    FailureStage stage = FailureStage::None;
    std::string leaf;
};

class MemorySnapshotIo final : public edr::IPreactionSnapshotFileIo {
public:
    explicit MemorySnapshotIo(FailurePoint failure = {}) : failure_(std::move(failure)) {}

    bool CreateDirectoryExclusive(const std::string& path,
                                  std::string& error) override {
        operations.push_back("mkdir:" + Leaf(path));
        if (directories.count(path) != 0) {
            error = "directory already exists";
            return false;
        }
        directories.insert(path);
        return true;
    }

    bool OpenNewFile(const std::string& path, Handle& handle,
                     std::string& error) override {
        operations.push_back("open:" + Leaf(path));
        if (Fails(FailureStage::Open, path)) {
            error = "injected open failure";
            return false;
        }
        if (files.count(path) != 0) {
            error = "file already exists";
            return false;
        }
        files[path] = std::string();
        handle = nextHandle_++;
        openPaths[handle] = path;
        return true;
    }

    bool WriteFile(Handle handle, const char* data, size_t length,
                   size_t& written, std::string& error) override {
        const std::string& path = openPaths.at(handle);
        operations.push_back("write:" + Leaf(path));
        if (Fails(FailureStage::Write, path)) {
            const size_t partial = length == 0 ? 0 : std::max<size_t>(1, length / 2);
            files[path].append(data, partial);
            written = partial;
            error = "injected write failure";
            return false;
        }
        if (Fails(FailureStage::ShortWrite, path)) {
            written = length == 0 ? 0 : length - 1;
            files[path].append(data, written);
            return true;
        }
        files[path].append(data, length);
        written = length;
        return true;
    }

    bool FlushFile(Handle handle, std::string& error) override {
        const std::string& path = openPaths.at(handle);
        operations.push_back("flush:" + Leaf(path));
        if (Fails(FailureStage::Flush, path)) {
            error = "injected flush failure";
            return false;
        }
        flushed.insert(handle);
        return true;
    }

    bool CloseFile(Handle handle, std::string& error) override {
        const std::string& path = openPaths.at(handle);
        operations.push_back("close:" + Leaf(path));
        closed.insert(handle);
        if (Fails(FailureStage::Close, path)) {
            error = "injected close failure";
            return false;
        }
        return true;
    }

    bool CommitManifest(const std::string& pendingPath,
                        const std::string& manifestPath,
                        std::string& error) override {
        operations.push_back("commit:" + Leaf(manifestPath));
        if (Fails(FailureStage::Commit, manifestPath)) {
            error = "injected manifest commit failure";
            return false;
        }
        if (files.count(pendingPath) == 0 || files.count(manifestPath) != 0) {
            error = "manifest source missing or destination exists";
            return false;
        }
        files[manifestPath] = files.at(pendingPath);
        files.erase(pendingPath);
        return true;
    }

    bool Fails(FailureStage stage, const std::string& path) const {
        return failure_.stage == stage && failure_.leaf == Leaf(path);
    }

    FailurePoint failure_;
    std::map<Handle, std::string> openPaths;
    std::map<std::string, std::string> files;
    std::set<std::string> directories;
    std::set<Handle> flushed;
    std::set<Handle> closed;
    std::vector<std::string> operations;

private:
    Handle nextHandle_ = 1;
};

struct TempDirectory {
    TempDirectory() {
        wchar_t temp[MAX_PATH] = {};
        PS_CHECK(GetTempPathW(MAX_PATH, temp) > 0);
        wchar_t unique[MAX_PATH] = {};
        PS_CHECK(GetTempFileNameW(temp, L"edr", 0, unique) != 0);
        PS_CHECK(DeleteFileW(unique) != FALSE);
        PS_CHECK(CreateDirectoryW(unique, nullptr) != FALSE);
        root = unique;
    }

    ~TempDirectory() {
        if (!bundleDirectory.empty()) {
            for (const wchar_t* name : {L"snapshot.txt", L"process_tree.json",
                    L"alert.json", L"response.json", L"manifest.json",
                    L"manifest.json.pending"}) {
                DeleteFileW((bundleDirectory + L"\\" + name).c_str());
            }
            RemoveDirectoryW(bundleDirectory.c_str());
        }
        if (!evidenceRoot.empty()) RemoveDirectoryW(evidenceRoot.c_str());
        RemoveDirectoryW(root.c_str());
    }

    std::wstring root;
    std::wstring evidenceRoot;
    std::wstring bundleDirectory;
};

std::string ReadAll(const std::wstring& path) {
    std::ifstream file(path, std::ios::binary);
    PS_CHECK(static_cast<bool>(file));
    return std::string(std::istreambuf_iterator<char>(file),
                       std::istreambuf_iterator<char>());
}

void TestRequestIdValidationPrecedesFilesystemChanges() {
    edr::PreactionSnapshotBundlePaths paths;
    std::string error;
    PS_CHECK(!edr::BuildPreactionSnapshotBundlePaths("C:\\evidence", "../bad-id",
        paths, error));
    PS_CHECK(!error.empty());
    PS_CHECK(paths.directory.empty());

    MemorySnapshotIo io;
    edr::PreactionSnapshotBundlePaths forgedPaths;
    forgedPaths.baseDirectory = "C:\\evidence";
    forgedPaths.requestId = "../bad-id";
    PS_CHECK(!edr::WritePreactionSnapshotBundle(forgedPaths, Payloads(), io,
                                                error));
    PS_CHECK(io.directories.empty());
    PS_CHECK(io.files.empty());
}

void TestSuccessfulBundleCommitsManifestLast() {
    edr::PreactionSnapshotBundlePaths paths;
    std::string error;
    PS_CHECK(edr::BuildPreactionSnapshotBundlePaths("C:\\evidence", kRequestId,
        paths, error));
    MemorySnapshotIo io;
    PS_CHECK(edr::WritePreactionSnapshotBundle(paths, Payloads(), io, error));
    PS_CHECK(error.empty());
    PS_CHECK(io.files.at(paths.snapshotPath) == "snapshot payload\n");
    PS_CHECK(io.files.at(paths.processTreePath) == "{\"pid\":7}\n");
    PS_CHECK(io.files.at(paths.alertPath) == "{\"ruleId\":\"R21\"}\n");
    PS_CHECK(io.files.at(paths.responsePath) ==
        "{\"requestId\":\"0123456789ab-cdef-0123-456789abcdef\"}\n");
    PS_CHECK(io.files.at(paths.manifestPath) ==
        "{\"requestId\":\"0123456789ab-cdef-0123-456789abcdef\"}\n");
    PS_CHECK(io.files.count(paths.manifestPendingPath) == 0);
    const std::vector<std::string> expectedOperations = {
        "mkdir:" + kRequestId,
        "open:snapshot.txt", "write:snapshot.txt", "flush:snapshot.txt",
        "close:snapshot.txt",
        "open:process_tree.json", "write:process_tree.json",
        "flush:process_tree.json", "close:process_tree.json",
        "open:alert.json", "write:alert.json", "flush:alert.json",
        "close:alert.json",
        "open:response.json", "write:response.json", "flush:response.json",
        "close:response.json",
        "open:manifest.json.pending", "write:manifest.json.pending",
        "flush:manifest.json.pending", "close:manifest.json.pending",
        "commit:manifest.json"
    };
    PS_CHECK(io.operations == expectedOperations);
    PS_CHECK(io.flushed.size() == 5);
    PS_CHECK(io.closed.size() == 5);
}

void TestExistingRequestDirectoryIsPreserved() {
    edr::PreactionSnapshotBundlePaths paths;
    std::string error;
    PS_CHECK(edr::BuildPreactionSnapshotBundlePaths("C:\\evidence", kRequestId,
        paths, error));
    MemorySnapshotIo io;
    io.directories.insert(paths.directory);
    io.files[paths.snapshotPath] = "prior request evidence";
    PS_CHECK(!edr::WritePreactionSnapshotBundle(paths, Payloads(), io, error));
    PS_CHECK(io.files.at(paths.snapshotPath) == "prior request evidence");
    PS_CHECK(io.operations.size() == 1);
    PS_CHECK(io.operations[0] == "mkdir:" + kRequestId);
}

void TestEveryFileOperationFailureLeavesNoFinalManifest() {
    edr::PreactionSnapshotBundlePaths paths;
    std::string error;
    PS_CHECK(edr::BuildPreactionSnapshotBundlePaths("C:\\evidence", kRequestId,
        paths, error));

    const std::vector<std::pair<std::string, std::string>> files = {
        {"snapshot.txt", paths.snapshotPath},
        {"process_tree.json", paths.processTreePath},
        {"alert.json", paths.alertPath},
        {"response.json", paths.responsePath},
        {"manifest.json.pending", paths.manifestPendingPath}
    };
    const std::vector<FailureStage> stages = {
        FailureStage::Open, FailureStage::Write, FailureStage::ShortWrite,
        FailureStage::Flush, FailureStage::Close
    };

    for (const auto& file : files) {
        for (FailureStage stage : stages) {
            MemorySnapshotIo io(FailurePoint{stage, file.first});
            error.clear();
            PS_CHECK(!edr::WritePreactionSnapshotBundle(paths, Payloads(), io, error));
            PS_CHECK(!error.empty());
            PS_CHECK(io.files.count(paths.manifestPath) == 0);
            PS_CHECK(io.directories.count(paths.directory) == 1);
            const bool opened = stage != FailureStage::Open;
            PS_CHECK((io.files.count(file.second) != 0) == opened);

            if (opened) {
                bool fileWasClosed = false;
                for (const auto& entry : io.openPaths) {
                    if (entry.second == file.second)
                        fileWasClosed = io.closed.count(entry.first) == 1;
                }
                PS_CHECK(fileWasClosed);
            }
            if (stage == FailureStage::Close &&
                file.first == "manifest.json.pending") {
                PS_CHECK(io.files.count(paths.manifestPendingPath) == 1);
            }
        }
    }

    MemorySnapshotIo commitFailure(FailurePoint{FailureStage::Commit, "manifest.json"});
    error.clear();
    PS_CHECK(!edr::WritePreactionSnapshotBundle(paths, Payloads(), commitFailure, error));
    PS_CHECK(!error.empty());
    PS_CHECK(commitFailure.files.count(paths.manifestPath) == 0);
    PS_CHECK(commitFailure.files.count(paths.manifestPendingPath) == 1);
}

void TestNativeWriterPersistsClosedBundleInTempDirectory() {
    TempDirectory temp;
    const auto privateRoot = temp.root + L"\\evidence";
    temp.evidenceRoot = privateRoot;
    const std::string root = Utf8(privateRoot);
    edr::PreactionSnapshotBundlePaths paths;
    std::string error;
    PS_CHECK(edr::BuildPreactionSnapshotBundlePaths(root, kRequestId, paths, error));
    temp.bundleDirectory = privateRoot + L"\\" + std::wstring(kRequestId.begin(),
        kRequestId.end());
    PS_CHECK(edr::WritePreactionSnapshotBundle(paths, Payloads(), error));
    PS_CHECK(error.empty());

    PS_CHECK(ReadAll(Wide(paths.snapshotPath)) == "snapshot payload\n");
    PS_CHECK(ReadAll(Wide(paths.processTreePath)) == "{\"pid\":7}\n");
    PS_CHECK(ReadAll(Wide(paths.alertPath)) == "{\"ruleId\":\"R21\"}\n");
    PS_CHECK(ReadAll(Wide(paths.responsePath)) ==
        "{\"requestId\":\"0123456789ab-cdef-0123-456789abcdef\"}\n");
    PS_CHECK(ReadAll(Wide(paths.manifestPath)) ==
        "{\"requestId\":\"0123456789ab-cdef-0123-456789abcdef\"}\n");
    PS_CHECK(GetFileAttributesW(Wide(paths.manifestPendingPath).c_str()) ==
        INVALID_FILE_ATTRIBUTES);
}

void TestNativeWriterRejectsUntrustedRoot() {
    TempDirectory temp;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    PS_CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;OICI;FA;;;WD)", SDDL_REVISION_1, &descriptor, nullptr));
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    const auto permissive = temp.root + L"\\permissive";
    temp.evidenceRoot = permissive;
    const auto created = CreateDirectoryW(permissive.c_str(), &attributes);
    LocalFree(descriptor);
    PS_CHECK(created);

    edr::PreactionSnapshotBundlePaths paths;
    std::string error;
    PS_CHECK(edr::BuildPreactionSnapshotBundlePaths(Utf8(permissive), kRequestId, paths, error));
    const auto written = edr::WritePreactionSnapshotBundle(paths, Payloads(), error);
    const auto directory = GetFileAttributesW(Wide(paths.directory).c_str());
    RemoveDirectoryW(permissive.c_str());
    PS_CHECK(!written);
    PS_CHECK(error.find("permissions are not trusted") != std::string::npos);
    PS_CHECK(directory == INVALID_FILE_ATTRIBUTES);
}

} // namespace

void RunPreactionSnapshotTests() {
    TestRequestIdValidationPrecedesFilesystemChanges();
    TestSuccessfulBundleCommitsManifestLast();
    TestExistingRequestDirectoryIsPreserved();
    TestEveryFileOperationFailureLeavesNoFinalManifest();
    TestNativeWriterPersistsClosedBundleInTempDirectory();
    TestNativeWriterRejectsUntrustedRoot();
}
