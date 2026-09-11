#include "quarantine_actions.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <vector>

#include "config.h"
#include "json_lite.h"

namespace edr {
namespace {

DWORD LastErrorOr(DWORD fallback) {
    DWORD error = GetLastError();
    return error == ERROR_SUCCESS ? fallback : error;
}

bool ValidRequestId(const std::string& value) {
    if (value.size() < 16 || value.size() > 64) return false;
    for (char c : value) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return value.find('-') != std::string::npos;
}

bool Decimal(const std::string& value) {
    if (value.empty() || value.size() > 20 ||
        (value.size() > 1 && value[0] == '0')) return false;
    uint64_t parsed = 0;
    for (char c : value) {
        if (c < '0' || c > '9') return false;
        unsigned digit = static_cast<unsigned>(c - '0');
        if (parsed > (UINT64_MAX - digit) / 10) return false;
        parsed = parsed * 10 + digit;
    }
    return parsed != 0;
}

bool ValidText(const std::string& value, size_t maximum) {
    if (value.empty() || value.size() > maximum) return false;
    for (unsigned char c : value)
        if (c < 0x20 || c == 0x7f) return false;
    return true;
}

bool AbsoluteDrivePath(const std::string& path) {
    if (path.size() < 3 || path.size() > 4096 ||
        !std::isalpha(static_cast<unsigned char>(path[0])) || path[1] != ':' ||
        path[2] != '\\') return false;
    size_t componentStart = 3;
    for (size_t i = 0; i < path.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(path[i]);
        if (c < 0x20 || c == 0x7f || (i > 1 && c == ':')) return false;
        if (i >= 3 && (path[i] == '\\' || path[i] == '/')) {
            if (i == componentStart || path[i - 1] == '.' || path[i - 1] == ' ')
                return false;
            componentStart = i + 1;
        }
    }
    if (componentStart == path.size() || path.back() == '.' || path.back() == ' ')
        return false;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.data(),
                             static_cast<int>(path.size()), nullptr, 0)) return false;
    std::wstring wide = Utf8ToWide(path);
    if (wide.empty()) return false;
    wchar_t full[32768];
    DWORD length = GetFullPathNameW(wide.c_str(), static_cast<DWORD>(std::size(full)),
                                    full, nullptr);
    return length > 0 && length < std::size(full);
}

std::string LowerHex(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

bool ValidHash(const std::string& value) {
    return value.empty() || (value.size() == 64 &&
        std::all_of(value.begin(), value.end(), [](unsigned char c) {
            return std::isxdigit(c) != 0;
        }));
}

std::wstring CanonicalLower(const std::string& path) {
    std::wstring wide = Utf8ToWide(path);
    wchar_t full[32768];
    DWORD length = GetFullPathNameW(wide.c_str(), static_cast<DWORD>(std::size(full)),
                                    full, nullptr);
    if (!length || length >= std::size(full)) return {};
    std::wstring result(full, length);
    std::replace(result.begin(), result.end(), L'/', L'\\');
    while (result.size() > 3 && result.back() == L'\\') result.pop_back();
    std::transform(result.begin(), result.end(), result.begin(), towlower);
    return result;
}

bool ExactOrChild(const std::wstring& path, std::wstring prefix) {
    while (prefix.size() > 3 && prefix.back() == L'\\') prefix.pop_back();
    return path == prefix || (path.size() > prefix.size() &&
        path.compare(0, prefix.size(), prefix) == 0 && path[prefix.size()] == L'\\');
}

bool ProtectedPath(const std::string& path, const std::string& quarantineDir) {
    std::wstring normalized = CanonicalLower(path);
    if (normalized.empty()) return true;
    std::vector<std::string> roots = {quarantineDir};
    for (const char* name : {"SystemRoot", "ProgramFiles", "ProgramFiles(x86)"}) {
        DWORD needed = GetEnvironmentVariableA(name, nullptr, 0);
        if (needed) {
            std::string value(needed, '\0');
            GetEnvironmentVariableA(name, value.data(), needed);
            value.resize(needed - 1);
            roots.push_back(value);
        }
    }
    for (const auto& root : roots) {
        std::wstring prefix = CanonicalLower(root);
        if (!prefix.empty() && ExactOrChild(normalized, prefix)) return true;
    }
    return false;
}

std::string Join(const std::string& directory, const std::string& name) {
    return directory + ((directory.back() == '\\' || directory.back() == '/') ? "" : "\\") + name;
}

QuarantineResult Reject(const QuarantineRequest& request, const char* status,
                        DWORD error = ERROR_ACCESS_DENIED) {
    QuarantineResult result;
    result.requestId = request.requestId;
    result.status = status;
    result.win32Error = error;
    return result;
}

void Emergency(IResponseEmergencySink& sink, const QuarantineResult& result,
               const std::string& detail) {
    ResponseActionResult compatible;
    compatible.requestId = result.requestId;
    compatible.status = result.status;
    compatible.win32Error = result.win32Error;
    compatible.auditWritten = false;
    sink.AuditFailure(compatible, detail);
}

bool SetRestrictedAcl(const std::wstring& path, DWORD& error) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1,
            &descriptor, nullptr)) {
        error = LastErrorOr(ERROR_INVALID_SECURITY_DESCR); return false;
    }
    BOOL ok = SetFileSecurityW(path.c_str(), DACL_SECURITY_INFORMATION |
        PROTECTED_DACL_SECURITY_INFORMATION, descriptor);
    if (!ok) error = LastErrorOr(ERROR_ACCESS_DENIED);
    LocalFree(descriptor);
    if (!ok) return false;

    PSECURITY_DESCRIPTOR actual = nullptr;
    PACL dacl = nullptr;
    DWORD status = GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()),
        SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
        PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr,
        &actual);
    if (status != ERROR_SUCCESS) { error = status; return false; }
    bool valid = dacl && dacl->AceCount == 2;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(actual, &control, &revision) ||
        !(control & SE_DACL_PROTECTED)) valid = false;
    BYTE systemSid[SECURITY_MAX_SID_SIZE], adminSid[SECURITY_MAX_SID_SIZE];
    DWORD systemSize = sizeof(systemSid), adminSize = sizeof(adminSid);
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, systemSid, &systemSize) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSid, &adminSize))
        valid = false;
    bool systemFound = false, adminFound = false;
    for (DWORD i = 0; valid && i < dacl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw)) { valid = false; break; }
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        PSID sid = &ace->SidStart;
        DWORD mask = ace->Mask;
        GENERIC_MAPPING fileMapping = {
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE,
            FILE_ALL_ACCESS
        };
        MapGenericMask(&mask, &fileMapping);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            mask != FILE_ALL_ACCESS) { valid = false; break; }
        if (EqualSid(sid, systemSid)) systemFound = true;
        else if (EqualSid(sid, adminSid)) adminFound = true;
        else valid = false;
    }
    LocalFree(actual);
    if (!valid || !systemFound || !adminFound) {
        error = ERROR_INVALID_ACL; return false;
    }
    return true;
}

bool RestrictedDescriptor(PSECURITY_DESCRIPTOR& descriptor, DWORD& error) {
    descriptor = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1,
            &descriptor, nullptr)) return true;
    error = LastErrorOr(ERROR_INVALID_SECURITY_DESCR);
    return false;
}

bool HasReparseComponent(const std::string& path, DWORD& error) {
    std::wstring full = CanonicalLower(path);
    if (full.empty()) { error = ERROR_BAD_PATHNAME; return true; }
    for (size_t slash = full.find(L'\\', 3);; slash = full.find(L'\\', slash + 1)) {
        std::wstring component = slash == std::wstring::npos ? full : full.substr(0, slash);
        DWORD attributes = GetFileAttributesW(component.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            error = LastErrorOr(ERROR_PATH_NOT_FOUND); return true;
        }
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            error = ERROR_REPARSE_TAG_INVALID; return true;
        }
        if (slash == std::wstring::npos) break;
    }
    return false;
}

} // namespace

bool NativeQuarantinePlatform::OpenFile(const std::string& path, HANDLE& file,
                                        DWORD& error) {
    if (HasReparseComponent(path, error)) {
        file = INVALID_HANDLE_VALUE;
        return false;
    }
    std::wstring wide = Utf8ToWide(path);
    file = CreateFileW(wide.c_str(), GENERIC_READ | FILE_READ_ATTRIBUTES | DELETE |
        READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = LastErrorOr(ERROR_FILE_NOT_FOUND); return false;
    }
    return true;
}

void NativeQuarantinePlatform::CloseHandleSafe(HANDLE file) {
    if (file && file != INVALID_HANDLE_VALUE) CloseHandle(file);
}

bool NativeQuarantinePlatform::FileInfo(HANDLE file, QuarantineFileInfo& info,
                                        DWORD& error) {
    BY_HANDLE_FILE_INFORMATION basic = {};
    FILE_ID_INFO identity = {};
    LARGE_INTEGER size = {};
    if (!GetFileInformationByHandle(file, &basic) || !GetFileSizeEx(file, &size) ||
        !GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity))) {
        error = LastErrorOr(ERROR_NOT_SUPPORTED); return false;
    }
    info.attributes = basic.dwFileAttributes;
    info.size = static_cast<uint64_t>(size.QuadPart);
    info.volumeSerial = identity.VolumeSerialNumber;
    info.numberOfLinks = basic.nNumberOfLinks;
    memcpy(info.fileId, identity.FileId.Identifier, sizeof(info.fileId));
    return true;
}

bool NativeQuarantinePlatform::FinalPath(HANDLE file, std::string& path,
                                         DWORD& error) {
    DWORD needed = GetFinalPathNameByHandleW(file, nullptr, 0,
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!needed) { error = LastErrorOr(ERROR_BAD_PATHNAME); return false; }
    std::wstring resolved(needed, L'\0');
    DWORD length = GetFinalPathNameByHandleW(file, resolved.data(), needed,
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!length || length >= needed) {
        error = LastErrorOr(ERROR_BAD_PATHNAME); return false;
    }
    resolved.resize(length);
    if (resolved.rfind(L"\\\\?\\", 0) != 0 || resolved.size() < 7 ||
        !iswalpha(resolved[4]) || resolved[5] != L':' || resolved[6] != L'\\') {
        error = ERROR_BAD_PATHNAME; return false;
    }
    resolved.erase(0, 4);
    DWORD longNeeded = GetLongPathNameW(resolved.c_str(), nullptr, 0);
    if (!longNeeded) { error = LastErrorOr(ERROR_BAD_PATHNAME); return false; }
    std::wstring longPath(longNeeded, L'\0');
    DWORD longLength = GetLongPathNameW(resolved.c_str(), longPath.data(), longNeeded);
    if (!longLength || longLength >= longNeeded) {
        error = LastErrorOr(ERROR_BAD_PATHNAME); return false;
    }
    longPath.resize(longLength);
    path = WideToUtf8(longPath.c_str());
    if (path.empty()) { error = ERROR_NO_UNICODE_TRANSLATION; return false; }
    return true;
}

bool NativeQuarantinePlatform::DirectoryInfo(const std::string& path,
        QuarantineFileInfo& info, DWORD& error) {
    HANDLE directory = CreateFileW(Utf8ToWide(path).c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE) {
        error = LastErrorOr(ERROR_PATH_NOT_FOUND); return false;
    }
    BY_HANDLE_FILE_INFORMATION basic = {};
    FILE_ID_INFO identity = {};
    bool ok = GetFileInformationByHandle(directory, &basic) &&
        GetFileInformationByHandleEx(directory, FileIdInfo, &identity,
                                     sizeof(identity));
    if (ok) {
        info.attributes = basic.dwFileAttributes;
        info.volumeSerial = identity.VolumeSerialNumber;
        info.numberOfLinks = basic.nNumberOfLinks;
        memcpy(info.fileId, identity.FileId.Identifier, sizeof(info.fileId));
    } else {
        error = LastErrorOr(ERROR_NOT_SUPPORTED);
    }
    CloseHandle(directory);
    return ok;
}

bool NativeQuarantinePlatform::Hash(HANDLE file, std::string& output,
                                    DWORD& error) {
    LARGE_INTEGER zero = {};
    if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
        error = LastErrorOr(ERROR_SEEK); return false;
    }
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectSize = 0, returned = 0;
    std::vector<unsigned char> object, buffer(64 * 1024);
    unsigned char digest[32];
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm,
        BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status >= 0) status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&objectSize), sizeof(objectSize), &returned, 0);
    if (status >= 0) {
        object.resize(objectSize);
        status = BCryptCreateHash(algorithm, &hash, object.data(), objectSize,
                                  nullptr, 0, 0);
    }
    while (status >= 0) {
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                      &read, nullptr)) {
            error = LastErrorOr(ERROR_READ_FAULT); status = -1; break;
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
    output.resize(64);
    for (size_t i = 0; i < sizeof(digest); ++i) {
        output[i * 2] = hex[digest[i] >> 4];
        output[i * 2 + 1] = hex[digest[i] & 15];
    }
    return true;
}

bool NativeQuarantinePlatform::EnsureQuarantineDir(const std::string& path,
                                                   DWORD& error) {
    if (!AbsoluteDrivePath(path) || GetDriveTypeW(Utf8ToWide(path.substr(0, 3)).c_str()) != DRIVE_FIXED) {
        error = ERROR_BAD_PATHNAME; return false;
    }
    std::wstring full = CanonicalLower(path);
    if (full.empty()) { error = ERROR_BAD_PATHNAME; return false; }
    for (size_t slash = full.find(L'\\', 3);; slash = full.find(L'\\', slash + 1)) {
        std::wstring component = slash == std::wstring::npos ? full : full.substr(0, slash);
        DWORD attributes = GetFileAttributesW(component.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            if (!CreateDirectoryW(component.c_str(), nullptr) &&
                GetLastError() != ERROR_ALREADY_EXISTS) {
                error = LastErrorOr(ERROR_CANNOT_MAKE); return false;
            }
            attributes = GetFileAttributesW(component.c_str());
        }
        if (attributes == INVALID_FILE_ATTRIBUTES ||
            !(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            error = ERROR_REPARSE_TAG_INVALID; return false;
        }
        if (slash == std::wstring::npos) break;
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!RestrictedDescriptor(descriptor, error)) return false;
    BOOL secured = SetFileSecurityW(full.c_str(), DACL_SECURITY_INFORMATION |
        PROTECTED_DACL_SECURITY_INFORMATION, descriptor);
    LocalFree(descriptor);
    if (!secured) { error = LastErrorOr(ERROR_ACCESS_DENIED); return false; }
    return SetRestrictedAcl(full, error);
}

bool NativeQuarantinePlatform::ProtectAcl(HANDLE file,
        std::vector<unsigned char>& original, bool& originalProtected,
        DWORD& error) {
    PSECURITY_DESCRIPTOR current = nullptr;
    PACL ignoredDacl = nullptr;
    DWORD status = GetSecurityInfo(file, SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION, nullptr, nullptr, &ignoredDacl, nullptr,
        &current);
    if (status != ERROR_SUCCESS || !current) {
        error = status == ERROR_SUCCESS ? ERROR_INVALID_SECURITY_DESCR : status;
        return false;
    }
    DWORD needed = GetSecurityDescriptorLength(current);
    original.assign(reinterpret_cast<unsigned char*>(current),
                    reinterpret_cast<unsigned char*>(current) + needed);
    LocalFree(current);
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(
            reinterpret_cast<PSECURITY_DESCRIPTOR>(original.data()), &control,
            &revision)) {
        error = LastErrorOr(ERROR_INVALID_SECURITY_DESCR); return false;
    }
    originalProtected = (control & SE_DACL_PROTECTED) != 0;
    PSECURITY_DESCRIPTOR restricted = nullptr;
    if (!RestrictedDescriptor(restricted, error)) return false;
    BOOL daclPresent = FALSE, daclDefaulted = FALSE;
    PACL restrictedDacl = nullptr;
    if (!GetSecurityDescriptorDacl(restricted, &daclPresent, &restrictedDacl,
                                   &daclDefaulted) || !daclPresent ||
        !restrictedDacl) {
        LocalFree(restricted); error = ERROR_INVALID_ACL; return false;
    }
    status = SetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
        PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, restrictedDacl,
        nullptr);
    LocalFree(restricted);
    if (status != ERROR_SUCCESS) { error = status; return false; }
    return true;
}

bool NativeQuarantinePlatform::RestoreAcl(HANDLE file,
        const std::vector<unsigned char>& original, bool originalProtected,
        DWORD& error) {
    if (original.empty()) { error = ERROR_INVALID_SECURITY_DESCR; return false; }
    BOOL daclPresent = FALSE, daclDefaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(
            reinterpret_cast<PSECURITY_DESCRIPTOR>(
                const_cast<unsigned char*>(original.data())), &daclPresent,
            &dacl, &daclDefaulted) || !daclPresent || !dacl) {
        error = ERROR_INVALID_ACL; return false;
    }
    SECURITY_INFORMATION information = DACL_SECURITY_INFORMATION |
        (originalProtected ? PROTECTED_DACL_SECURITY_INFORMATION
                           : UNPROTECTED_DACL_SECURITY_INFORMATION);
    DWORD status = SetSecurityInfo(file, SE_FILE_OBJECT, information, nullptr,
                                   nullptr, dacl, nullptr);
    if (status != ERROR_SUCCESS) { error = status; return false; }
    return true;
}

bool NativeQuarantinePlatform::Rename(HANDLE file,
        const std::string& destination, DWORD& error) {
    std::wstring target = Utf8ToWide(destination);
    if (target.empty() || target.size() >
            (MAXDWORD - sizeof(FILE_RENAME_INFO)) / sizeof(wchar_t)) {
        error = ERROR_INVALID_PARAMETER; return false;
    }
    DWORD nameBytes = static_cast<DWORD>(target.size() * sizeof(wchar_t));
    DWORD bytes = static_cast<DWORD>(sizeof(FILE_RENAME_INFO) + nameBytes);
    std::vector<unsigned char> storage(bytes, 0);
    auto* rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
    rename->ReplaceIfExists = FALSE;
    rename->RootDirectory = nullptr;
    rename->FileNameLength = nameBytes;
    memcpy(rename->FileName, target.data(), nameBytes);
    if (!SetFileInformationByHandle(file, FileRenameInfo, rename, bytes)) {
        error = LastErrorOr(ERROR_WRITE_FAULT); return false;
    }
    return true;
}

bool NativeQuarantinePlatform::WriteFileAtomic(const std::string& path,
        const std::string& bytes, DWORD& error) {
    std::string temporary = path + ".tmp-" + std::to_string(GetCurrentProcessId()) +
        "-" + std::to_string(GetCurrentThreadId());
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!RestrictedDescriptor(descriptor, error)) return false;
    SECURITY_ATTRIBUTES security = {sizeof(security), descriptor, FALSE};
    HANDLE file = CreateFileW(Utf8ToWide(temporary).c_str(), GENERIC_WRITE, 0,
        &security, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) {
        error = LastErrorOr(ERROR_FILE_EXISTS); return false;
    }
    DWORD written = 0;
    bool ok = bytes.size() <= MAXDWORD && WriteFile(file, bytes.data(),
        static_cast<DWORD>(bytes.size()), &written, nullptr) &&
        written == bytes.size() && FlushFileBuffers(file);
    if (!ok) error = LastErrorOr(ERROR_WRITE_FAULT);
    CloseHandle(file);
    if (ok && !MoveFileExW(Utf8ToWide(temporary).c_str(), Utf8ToWide(path).c_str(),
            MOVEFILE_WRITE_THROUGH)) {
        error = LastErrorOr(ERROR_WRITE_FAULT); ok = false;
    }
    if (!ok) DeleteFileW(Utf8ToWide(temporary).c_str());
    return ok;
}

QuarantineExecutor::QuarantineExecutor(IQuarantinePlatform& platform,
        IQuarantineAudit& audit, IResponseEmergencySink& emergency,
        const std::string& quarantineDir, uint64_t maxFileBytes)
    : platform_(platform), audit_(audit), emergency_(emergency),
      quarantineDir_(quarantineDir), maxFileBytes_(maxFileBytes) {}

QuarantineResult QuarantineExecutor::Execute(const QuarantineRequest& request) {
    if (!ValidRequestId(request.requestId) || !Decimal(request.timestamp) ||
        !ValidText(request.reason, 1024) || !AbsoluteDrivePath(request.path) ||
        !ValidHash(request.sha256Hex) || !AbsoluteDrivePath(quarantineDir_))
        return Reject(request, "policy_rejected", ERROR_INVALID_PARAMETER);

    DWORD error = ERROR_SUCCESS;
    if (!platform_.EnsureQuarantineDir(quarantineDir_, error))
        return Reject(request, "quarantine_setup_failed", error);
    HANDLE file = INVALID_HANDLE_VALUE;
    if (!platform_.OpenFile(request.path, file, error))
        return Reject(request, "open_failed", error);
    struct Guard {
        IQuarantinePlatform& platform; HANDLE& file;
        ~Guard() { platform.CloseHandleSafe(file); }
    } guard{platform_, file};
    QuarantineFileInfo source, directory;
    if (!platform_.FileInfo(file, source, error))
        return Reject(request, "identity_check_failed", error);
    if (source.attributes & FILE_ATTRIBUTE_DIRECTORY)
        return Reject(request, "policy_rejected", ERROR_DIRECTORY);
    if (source.attributes & FILE_ATTRIBUTE_REPARSE_POINT)
        return Reject(request, "policy_rejected", ERROR_REPARSE_TAG_INVALID);
    if (source.numberOfLinks > 1)
        return Reject(request, "policy_rejected", ERROR_TOO_MANY_LINKS);
    if (source.size > maxFileBytes_)
        return Reject(request, "file_too_large", ERROR_FILE_TOO_LARGE);
    std::string finalPath;
    if (!platform_.FinalPath(file, finalPath, error))
        return Reject(request, "path_resolution_failed", error);
    if (!AbsoluteDrivePath(finalPath) || ProtectedPath(finalPath, quarantineDir_))
        return Reject(request, "policy_rejected", ERROR_ACCESS_DENIED);
    if (!platform_.DirectoryInfo(quarantineDir_, directory, error))
        return Reject(request, "quarantine_setup_failed", error);
    if (!(directory.attributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (directory.attributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        source.volumeSerial != directory.volumeSerial)
        return Reject(request, "cross_volume", ERROR_NOT_SAME_DEVICE);
    std::string hash;
    if (!platform_.Hash(file, hash, error)) return Reject(request, "hash_failed", error);
    hash = LowerHex(hash);
    if (!request.sha256Hex.empty() && LowerHex(request.sha256Hex) != hash) {
        QuarantineResult result = Reject(request, "hash_mismatch", ERROR_CRC);
        result.sha256Hex = hash;
        return result;
    }

    std::string auditError;
    if (!audit_.AttemptQuarantine(request, hash, auditError))
        return Reject(request, auditError == "requestId replay" ? "replay" : "audit_failed",
                      ERROR_WRITE_FAULT);
    QuarantineResult result;
    result.requestId = request.requestId;
    result.sha256Hex = hash;
    result.quarantinePath = Join(quarantineDir_, hash + ".quarantined");
    std::vector<unsigned char> originalSecurity;
    bool originalProtected = false;
    QuarantineFileInfo retained;
    if (!platform_.FileInfo(file, retained, error)) {
        result.status = "identity_check_failed";
        result.win32Error = error;
        result.quarantinePath.clear();
    } else if (retained.volumeSerial != source.volumeSerial ||
               memcmp(retained.fileId, source.fileId, sizeof(source.fileId)) != 0) {
        result.status = "identity_changed";
        result.win32Error = ERROR_FILE_INVALID;
        result.quarantinePath.clear();
    } else if (retained.numberOfLinks != 1) {
        result.status = "policy_rejected";
        result.win32Error = ERROR_TOO_MANY_LINKS;
        result.quarantinePath.clear();
    } else if (!platform_.ProtectAcl(file, originalSecurity, originalProtected, error)) {
        result.status = "acl_failed";
        result.win32Error = error;
    } else if (!platform_.Rename(file, result.quarantinePath, error)) {
        DWORD restoreError = ERROR_SUCCESS;
        bool restored = platform_.RestoreAcl(file, originalSecurity,
                                             originalProtected, restoreError);
        result.status = (error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS)
            ? "destination_exists" : "move_failed";
        result.win32Error = error;
        if (!restored) {
            result.status = "acl_restore_failed";
            result.win32Error = restoreError;
        }
        result.quarantinePath.clear();
    } else {
        std::string sidecar = "{\"original_path\":\"" +
            jsonlite::escape(request.path) + "\",\"sha256\":\"" + hash +
            "\",\"timestamp_filetime\":\"" +
            jsonlite::escape(request.timestamp) + "\",\"reason\":\"" +
            jsonlite::escape(request.reason) + "\",\"request_id\":\"" +
            jsonlite::escape(request.requestId) + "\"}";
        if (!platform_.WriteFileAtomic(Join(quarantineDir_, hash + "." +
                                            request.requestId + ".json"),
                                       sidecar, error)) {
            result.status = "sidecar_failed";
            result.win32Error = error;
            DWORD rollbackError = ERROR_SUCCESS;
            if (!platform_.Rename(file, finalPath, rollbackError)) {
                result.status = (rollbackError == ERROR_ALREADY_EXISTS ||
                                 rollbackError == ERROR_FILE_EXISTS)
                    ? "rollback_conflict" : "rollback_failed";
                result.win32Error = rollbackError;
            } else {
                DWORD restoreError = ERROR_SUCCESS;
                if (platform_.RestoreAcl(file, originalSecurity,
                                         originalProtected, restoreError)) {
                    result.rolledBack = true;
                    result.quarantinePath.clear();
                } else {
                    result.status = "acl_restore_failed";
                    result.win32Error = restoreError;
                    result.quarantinePath.clear();
                }
            }
        } else {
            result.status = "quarantined";
        }
    }
    if (audit_.OutcomeQuarantine(request, result, auditError)) {
        result.auditWritten = true;
    } else {
        result.auditWritten = false;
        Emergency(emergency_, result, auditError);
    }
    return result;
}

} // namespace edr
