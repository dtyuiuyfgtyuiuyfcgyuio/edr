#include "preaction_snapshot.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <array>
#include <climits>
#include <filesystem>
#include <limits>
#include <utility>
#include <vector>

namespace edr {
namespace {

std::string Win32Failure(const char* operation, const std::string& path,
                         DWORD code) {
    return std::string(operation) + " failed for " + path +
        " with Win32 error " + std::to_string(code);
}

std::string FailureDetail(const std::string& detail) {
    return detail.empty() ? "operation failed" : detail;
}

std::wstring ToWideUtf8(const std::string& value) {
    if (value.empty() || value.find('\0') != std::string::npos ||
        value.size() > static_cast<size_t>(INT_MAX))
        return {};
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (length <= 0) return {};
    std::wstring converted(static_cast<size_t>(length), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
            static_cast<int>(value.size()), &converted[0], length) != length)
        return {};
    return converted;
}

HANDLE NativeHandle(IPreactionSnapshotFileIo::Handle value) {
    return reinterpret_cast<HANDLE>(static_cast<uintptr_t>(value));
}

struct DirectoryPins {
    std::vector<HANDLE> handles;
    ~DirectoryPins() { for (HANDLE handle : handles) CloseHandle(handle); }
};

bool CreatePrivateDirectory(const wchar_t* path, DWORD& code) {
    PSECURITY_DESCRIPTOR security = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
            SDDL_REVISION_1, &security, nullptr)) {
        code = GetLastError();
        return false;
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), security, FALSE};
    const bool created = CreateDirectoryW(path, &attributes) != FALSE;
    code = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(security);
    return created;
}

bool DirectoryAclTrusted(HANDLE directory) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DirectoryPins tokenOwner{{token}};
    DWORD bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0) return false;
    std::vector<unsigned char> user(bytes);
    if (!GetTokenInformation(token, TokenUser, user.data(), bytes, &bytes)) return false;
    PSID current = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    const DWORD status = GetSecurityInfo(directory, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
        nullptr, &dacl, nullptr, &descriptor);
    const auto trusted = [current](PSID sid) {
        return sid && (EqualSid(sid, current) || IsWellKnownSid(sid, WinLocalSystemSid) ||
                       IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
    };
    bool safe = status == ERROR_SUCCESS && trusted(owner) && dacl && IsValidAcl(dacl);
    constexpr DWORD mutation = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER |
        GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; safe && i < dacl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw)) { safe = false; break; }
        const auto* header = static_cast<ACE_HEADER*>(raw);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) { safe = false; break; }
        const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        PSID sid = const_cast<DWORD*>(&ace->SidStart);
        safe = (ace->Mask & mutation) == 0 || trusted(sid) ||
            IsWellKnownSid(sid, WinCreatorOwnerRightsSid);
    }
    if (descriptor) LocalFree(descriptor);
    return safe;
}

bool PinSnapshotRoot(const std::string& path, DirectoryPins& pins, std::string& error) {
    const auto wide = ToWideUtf8(path);
    const std::filesystem::path original(wide);
    const std::filesystem::path base = original.lexically_normal();
    if (!base.is_absolute() || base.root_name().native().size() != 2 ||
        base.root_name().native().back() != L':' || base == base.root_path() ||
        original != base) {
        error = "snapshot root must be a normalized absolute local path";
        return false;
    }
    std::vector<std::filesystem::path> directories;
    for (auto parent = base; !parent.empty();) {
        directories.push_back(parent);
        const auto next = parent.parent_path();
        if (next == parent) break;
        parent = next;
    }
    pins.handles.reserve(directories.size());
    for (auto it = directories.rbegin(); it != directories.rend(); ++it) {
        const bool isBase = *it == base;
        const DWORD access = FILE_READ_ATTRIBUTES | (isBase ? READ_CONTROL : 0);
        const auto open = [&] {
            return CreateFileW(it->c_str(), access, FILE_SHARE_READ, nullptr,
                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        };
        HANDLE directory = open();
        DWORD code = directory == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        if (isBase && code == ERROR_FILE_NOT_FOUND) {
            if (!CreatePrivateDirectory(it->c_str(), code) && code != ERROR_ALREADY_EXISTS) {
                error = Win32Failure("creating private evidence root", path, code);
                return false;
            }
            directory = open();
            code = directory == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        }
        if (directory == INVALID_HANDLE_VALUE) {
            error = Win32Failure("opening evidence root or ancestor", path, code);
            return false;
        }
        pins.handles.push_back(directory);
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        if (!GetFileInformationByHandleEx(directory, FileAttributeTagInfo, &attributes, sizeof(attributes)) ||
            (attributes.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
                FILE_ATTRIBUTE_DIRECTORY) {
            error = "evidence root or ancestor is not a regular directory";
            return false;
        }
        if (isBase && !DirectoryAclTrusted(directory)) {
            error = "evidence root owner or write permissions are not trusted";
            return false;
        }
    }
    return true;
}

std::string Join(const std::string& parent, const std::string& leaf) {
    if (parent.back() == '\\' || parent.back() == '/') return parent + leaf;
    return parent + "\\" + leaf;
}

bool SamePaths(const PreactionSnapshotBundlePaths& left,
               const PreactionSnapshotBundlePaths& right) {
    return left.baseDirectory == right.baseDirectory &&
        left.requestId == right.requestId && left.directory == right.directory &&
        left.snapshotPath == right.snapshotPath &&
        left.processTreePath == right.processTreePath &&
        left.alertPath == right.alertPath && left.responsePath == right.responsePath &&
        left.manifestPendingPath == right.manifestPendingPath &&
        left.manifestPath == right.manifestPath;
}

void SetOperationError(std::string& error, const char* operation,
                       const std::string& path, const std::string& detail) {
    error = std::string(operation) + " failed for " + path + ": " +
        FailureDetail(detail);
}

bool WriteDurableFile(IPreactionSnapshotFileIo& io, const std::string& path,
                      const std::string& bytes, std::string& error) {
    IPreactionSnapshotFileIo::Handle handle = 0;
    std::string operationError;
    if (!io.OpenNewFile(path, handle, operationError)) {
        SetOperationError(error, "open", path, operationError);
        return false;
    }

    size_t bytesWritten = 0;
    bool ok = io.WriteFile(handle, bytes.data(), bytes.size(), bytesWritten,
                           operationError);
    if (ok && bytesWritten != bytes.size()) {
        operationError = "WriteFile returned a short write (" +
            std::to_string(bytesWritten) + " of " +
            std::to_string(bytes.size()) + " bytes)";
        ok = false;
    }
    if (!ok) SetOperationError(error, "write", path, operationError);

    if (ok) {
        operationError.clear();
        if (!io.FlushFile(handle, operationError)) {
            SetOperationError(error, "flush", path, operationError);
            ok = false;
        }
    }

    operationError.clear();
    if (!io.CloseFile(handle, operationError)) {
        const std::string closeError = "close failed for " + path + ": " +
            FailureDetail(operationError);
        if (error.empty()) error = closeError;
        else error += "; " + closeError;
        ok = false;
    }
    return ok;
}

} // namespace

bool IsValidPreactionSnapshotRequestId(const std::string& requestId) {
    if (requestId.size() < 16 || requestId.size() > 64) return false;
    bool hasDash = false;
    for (char value : requestId) {
        if (value == '-') {
            hasDash = true;
            continue;
        }
        if (!((value >= 'a' && value <= 'z') ||
              (value >= 'A' && value <= 'Z') ||
              (value >= '0' && value <= '9'))) return false;
    }
    return hasDash;
}

bool BuildPreactionSnapshotBundlePaths(
    const std::string& baseDirectory, const std::string& requestId,
    PreactionSnapshotBundlePaths& paths, std::string& error) {
    paths = {};
    error.clear();
    if (baseDirectory.empty()) {
        error = "snapshot base directory is empty";
        return false;
    }
    if (!IsValidPreactionSnapshotRequestId(requestId)) {
        error = "snapshot requestId is invalid";
        return false;
    }

    paths.baseDirectory = baseDirectory;
    paths.requestId = requestId;
    paths.directory = Join(baseDirectory, requestId);
    paths.snapshotPath = Join(paths.directory, "snapshot.txt");
    paths.processTreePath = Join(paths.directory, "process_tree.json");
    paths.alertPath = Join(paths.directory, "alert.json");
    paths.responsePath = Join(paths.directory, "response.json");
    paths.manifestPendingPath = Join(paths.directory, "manifest.json.pending");
    paths.manifestPath = Join(paths.directory, "manifest.json");
    return true;
}

bool NativePreactionSnapshotFileIo::CreateDirectoryExclusive(
    const std::string& path, std::string& error) {
    const std::wstring wide = ToWideUtf8(path);
    if (wide.empty()) {
        error = "request directory path is not valid UTF-8";
        return false;
    }
    DWORD code = ERROR_SUCCESS;
    if (!CreatePrivateDirectory(wide.c_str(), code)) {
        error = Win32Failure("CreateDirectoryW", path, code);
        return false;
    }
    return true;
}

bool NativePreactionSnapshotFileIo::OpenNewFile(
    const std::string& path, Handle& handle, std::string& error) {
    const std::wstring wide = ToWideUtf8(path);
    if (wide.empty()) {
        error = "file path is not valid UTF-8";
        return false;
    }
    HANDLE file = CreateFileW(wide.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = Win32Failure("CreateFileW CREATE_NEW", path, GetLastError());
        return false;
    }
    handle = static_cast<Handle>(reinterpret_cast<uintptr_t>(file));
    return true;
}

bool NativePreactionSnapshotFileIo::WriteFile(
    Handle handle, const char* bytes, size_t byteCount, size_t& bytesWritten,
    std::string& error) {
    bytesWritten = 0;
    if (byteCount > std::numeric_limits<DWORD>::max()) {
        error = "payload exceeds the Win32 WriteFile size limit";
        return false;
    }
    DWORD written = 0;
    const BOOL result = ::WriteFile(NativeHandle(handle), bytes,
        static_cast<DWORD>(byteCount), &written, nullptr);
    bytesWritten = written;
    if (!result) {
        error = "WriteFile failed with Win32 error " +
            std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool NativePreactionSnapshotFileIo::FlushFile(
    Handle handle, std::string& error) {
    if (!FlushFileBuffers(NativeHandle(handle))) {
        error = "FlushFileBuffers failed with Win32 error " +
            std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool NativePreactionSnapshotFileIo::CloseFile(
    Handle handle, std::string& error) {
    if (!CloseHandle(NativeHandle(handle))) {
        error = "CloseHandle failed with Win32 error " +
            std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool NativePreactionSnapshotFileIo::CommitManifest(
    const std::string& pendingPath, const std::string& manifestPath,
    std::string& error) {
    const std::wstring pending = ToWideUtf8(pendingPath);
    const std::wstring manifest = ToWideUtf8(manifestPath);
    if (pending.empty() || manifest.empty()) {
        error = "manifest path is not valid UTF-8";
        return false;
    }
    if (!MoveFileExW(pending.c_str(), manifest.c_str(), MOVEFILE_WRITE_THROUGH)) {
        error = Win32Failure("MoveFileExW manifest commit", manifestPath,
                             GetLastError());
        return false;
    }
    return true;
}

bool WritePreactionSnapshotBundle(
    const PreactionSnapshotBundlePaths& paths,
    const PreactionSnapshotBundlePayloads& payloads,
    IPreactionSnapshotFileIo& io, std::string& error) {
    error.clear();
    PreactionSnapshotBundlePaths expected;
    if (!BuildPreactionSnapshotBundlePaths(paths.baseDirectory, paths.requestId,
            expected, error)) return false;
    if (!SamePaths(paths, expected)) {
        error = "snapshot bundle paths do not match base directory and requestId";
        return false;
    }

    constexpr uint64_t kMaxWin32Write = std::numeric_limits<DWORD>::max();
    const std::array<const std::string*, 5> payloadBytes = {
        &payloads.snapshotText, &payloads.processTreeJson, &payloads.alertJson,
        &payloads.responseJson, &payloads.manifestJson
    };
    for (const std::string* bytes : payloadBytes) {
        if (bytes->size() > kMaxWin32Write) {
            error = "snapshot payload exceeds the Win32 WriteFile size limit";
            return false;
        }
    }

    std::string operationError;
    if (!io.CreateDirectoryExclusive(paths.directory, operationError)) {
        SetOperationError(error, "create request directory", paths.directory,
                          operationError);
        return false;
    }

    if (!WriteDurableFile(io, paths.snapshotPath, payloads.snapshotText, error) ||
        !WriteDurableFile(io, paths.processTreePath, payloads.processTreeJson, error) ||
        !WriteDurableFile(io, paths.alertPath, payloads.alertJson, error) ||
        !WriteDurableFile(io, paths.responsePath, payloads.responseJson, error) ||
        !WriteDurableFile(io, paths.manifestPendingPath, payloads.manifestJson,
                          error)) return false;

    operationError.clear();
    if (!io.CommitManifest(paths.manifestPendingPath, paths.manifestPath,
                           operationError)) {
        SetOperationError(error, "commit manifest", paths.manifestPath,
                          operationError);
        return false;
    }
    return true;
}

bool WritePreactionSnapshotBundle(
    const PreactionSnapshotBundlePaths& paths,
    const PreactionSnapshotBundlePayloads& payloads, std::string& error) {
    PreactionSnapshotBundlePaths expected;
    if (!BuildPreactionSnapshotBundlePaths(paths.baseDirectory, paths.requestId, expected, error))
        return false;
    if (!SamePaths(paths, expected)) {
        error = "snapshot paths do not match request";
        return false;
    }
    DirectoryPins pins;
    if (!PinSnapshotRoot(paths.baseDirectory, pins, error)) return false;
    NativePreactionSnapshotFileIo io;
    return WritePreactionSnapshotBundle(paths, payloads, io, error);
}

} // namespace edr
