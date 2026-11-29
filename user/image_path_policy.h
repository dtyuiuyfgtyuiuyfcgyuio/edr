/*
 * image_path_policy.h - lexical classification for Windows image paths.
 *
 * Only absolute DOS drive paths can be classified. Relative paths, NT/device
 * namespaces, paths escaping their volume root, and unavailable Windows roots
 * remain unknown; no path is trusted or treated as outside in those cases.
 */
#ifndef EDR_IMAGE_PATH_POLICY_H
#define EDR_IMAGE_PATH_POLICY_H

#include <windows.h>

#include <algorithm>
#include <limits>
#include <string>
#include <vector>

namespace edr {

struct ImagePathRoots {
    bool valid = false; // Set true only for complete, queried or injected roots.
    std::string windowsRoot;
    std::string systemRoot;
    std::string syswow64Root;
    std::string sysnativeRoot;
    std::string winsxsRoot;
};

enum class ImagePathKind { kSystem, kOutside, kUnknown };
enum class ImagePathReason {
    kNone,
    kRelative,
    kDeviceNamespace,
    kInvalidDosPath,
    kEscapesVolumeRoot,
    kWindowsRootsUnavailable
};

struct ImagePathClassification {
    ImagePathKind kind = ImagePathKind::kUnknown;
    ImagePathReason reason = ImagePathReason::kInvalidDosPath;
    std::string canonical;
};

namespace image_path_policy_detail {

inline std::string LowerAscii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) {
            return c >= 'A' && c <= 'Z'
                ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
        });
    return value;
}

inline bool IsValidUtf8(const std::string& value) {
    if (value.empty() || value.size() >
            static_cast<size_t>((std::numeric_limits<int>::max)()) ||
        value.find('\0') != std::string::npos)
        return false;
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0) > 0;
}

inline bool NormalizeDosPath(const std::string& input, std::string& output,
                             ImagePathReason& reason) {
    output.clear();
    if (input.empty()) {
        reason = ImagePathReason::kRelative;
        return false;
    }
    if (!IsValidUtf8(input)) {
        reason = ImagePathReason::kInvalidDosPath;
        return false;
    }
    std::string path = input;
    std::replace(path.begin(), path.end(), '/', '\\');
    const std::string lowerPath = LowerAscii(path);
    if (path.rfind("\\\\", 0) == 0 || lowerPath.rfind("\\??\\", 0) == 0 ||
        lowerPath.rfind("\\device\\", 0) == 0 ||
        lowerPath.rfind("\\.\\", 0) == 0) {
        reason = ImagePathReason::kDeviceNamespace;
        return false;
    }
    if (path.size() < 3 ||
        !((path[0] >= 'A' && path[0] <= 'Z') ||
          (path[0] >= 'a' && path[0] <= 'z')) ||
        path[1] != ':' || path[2] != '\\') {
        reason = ImagePathReason::kRelative;
        return false;
    }

    std::vector<std::string> components;
    size_t start = 3;
    while (start <= path.size()) {
        const size_t end = path.find('\\', start);
        const std::string component = path.substr(
            start, end == std::string::npos ? std::string::npos : end - start);
        if (component.empty() || component == ".") {
            // Repeated separators and current-directory components collapse.
        } else if (component == "..") {
            if (components.empty()) {
                reason = ImagePathReason::kEscapesVolumeRoot;
                return false;
            }
            components.pop_back();
        } else {
            if (component.find_first_of("<>\"|?*:") != std::string::npos) {
                reason = ImagePathReason::kInvalidDosPath;
                return false;
            }
            components.push_back(component);
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }

    output = LowerAscii(path.substr(0, 2));
    for (const std::string& component : components) {
        output.push_back('\\');
        output += LowerAscii(component);
    }
    reason = ImagePathReason::kNone;
    return true;
}

inline bool EqualOrDescendant(const std::string& path,
                              const std::string& root) {
    auto toWide = [](const std::string& value, std::wstring& wide) {
        const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            value.data(), static_cast<int>(value.size()), nullptr, 0);
        if (length <= 0) return false;
        wide.resize(static_cast<size_t>(length));
        return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
            static_cast<int>(value.size()), &wide[0], length) == length;
    };
    std::wstring widePath, wideRoot;
    if (!toWide(path, widePath) || !toWide(root, wideRoot) ||
        widePath.size() < wideRoot.size() ||
        CompareStringOrdinal(widePath.data(), static_cast<int>(wideRoot.size()),
                             wideRoot.data(), static_cast<int>(wideRoot.size()),
                             TRUE) != CSTR_EQUAL)
        return false;
    return widePath.size() == wideRoot.size() || wideRoot.empty() ||
           wideRoot.back() == L'\\' || widePath[wideRoot.size()] == L'\\';
}

inline bool ReadWindowsPath(UINT (WINAPI* query)(LPWSTR, UINT),
                            std::string& output) {
    output.clear();
    std::vector<wchar_t> buffer(32768, L'\0');
    const UINT length = query(buffer.data(), static_cast<UINT>(buffer.size()));
    if (length == 0 || length >= buffer.size() || buffer[0] == L'\0' ||
        std::find(buffer.begin(), buffer.begin() + length, L'\0') !=
            buffer.begin() + length)
        return false;
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        buffer.data(), static_cast<int>(length), nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) return false;
    output.resize(static_cast<size_t>(bytes));
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, buffer.data(),
            static_cast<int>(length), &output[0], bytes, nullptr, nullptr) != bytes) {
        output.clear();
        return false;
    }
    return true;
}

inline bool AppendDirectory(const std::string& base, const char* child,
                            std::string& output) {
    if (base.empty()) return false;
    output = base;
    if (output.back() != '\\' && output.back() != '/') output.push_back('\\');
    output += child;
    return true;
}

} // namespace image_path_policy_detail

inline ImagePathRoots QueryWindowsImageRoots() {
    ImagePathRoots roots;
    roots.valid = false;
    if (!image_path_policy_detail::ReadWindowsPath(GetWindowsDirectoryW,
                                                   roots.windowsRoot) ||
        !image_path_policy_detail::ReadWindowsPath(GetSystemDirectoryW,
                                                   roots.systemRoot) ||
        !image_path_policy_detail::AppendDirectory(roots.windowsRoot,
                                                    "WinSxS", roots.winsxsRoot))
        return roots;
    image_path_policy_detail::ReadWindowsPath(GetSystemWow64DirectoryW,
                                               roots.syswow64Root);
    BOOL isWow64 = FALSE;
    if (IsWow64Process(GetCurrentProcess(), &isWow64) && isWow64) {
        image_path_policy_detail::AppendDirectory(roots.windowsRoot,
                                                   "Sysnative", roots.sysnativeRoot);
    }
    roots.valid = true;
    return roots;
}

inline ImagePathClassification ClassifyImagePath(const std::string& input,
                                                  const ImagePathRoots& roots) {
    ImagePathClassification result;
    if (!roots.valid || roots.windowsRoot.empty() || roots.systemRoot.empty()) {
        result.reason = ImagePathReason::kWindowsRootsUnavailable;
        return result;
    }
    if (!image_path_policy_detail::NormalizeDosPath(
            input, result.canonical, result.reason))
        return result;

    std::string normalizedWindowsRoot, normalizedSystemRoot;
    ImagePathReason rootReason = ImagePathReason::kInvalidDosPath;
    if (!image_path_policy_detail::NormalizeDosPath(
            roots.windowsRoot, normalizedWindowsRoot, rootReason) ||
        !image_path_policy_detail::NormalizeDosPath(
            roots.systemRoot, normalizedSystemRoot, rootReason)) {
        result.kind = ImagePathKind::kUnknown;
        result.reason = ImagePathReason::kWindowsRootsUnavailable;
        result.canonical.clear();
        return result;
    }

    const std::string trusted[] = {
        normalizedSystemRoot, roots.syswow64Root, roots.sysnativeRoot,
        roots.winsxsRoot
    };
    for (size_t i = 0; i < sizeof(trusted) / sizeof(trusted[0]); ++i) {
        std::string normalizedRoot;
        ImagePathReason trustedRootReason = ImagePathReason::kInvalidDosPath;
        if (i == 0) {
            normalizedRoot = trusted[i];
        } else if (!trusted[i].empty() &&
                   !image_path_policy_detail::NormalizeDosPath(
                       trusted[i], normalizedRoot, trustedRootReason)) {
            result.kind = ImagePathKind::kUnknown;
            result.reason = ImagePathReason::kWindowsRootsUnavailable;
            result.canonical.clear();
            return result;
        }
        if (!normalizedRoot.empty() &&
            image_path_policy_detail::EqualOrDescendant(result.canonical,
                                                         normalizedRoot)) {
            result.kind = ImagePathKind::kSystem;
            result.reason = ImagePathReason::kNone;
            return result;
        }
    }
    result.kind = ImagePathKind::kOutside;
    result.reason = ImagePathReason::kNone;
    return result;
}

} // namespace edr

#endif // EDR_IMAGE_PATH_POLICY_H
