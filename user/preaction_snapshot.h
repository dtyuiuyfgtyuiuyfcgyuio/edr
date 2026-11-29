/* Durable pre-action response snapshot bundle persistence. */
#ifndef EDR_PREACTION_SNAPSHOT_H
#define EDR_PREACTION_SNAPSHOT_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace edr {

struct PreactionSnapshotBundlePaths {
    std::string baseDirectory;
    std::string requestId;
    std::string directory;
    std::string snapshotPath;
    std::string processTreePath;
    std::string alertPath;
    std::string responsePath;
    std::string manifestPendingPath;
    std::string manifestPath;
};

struct PreactionSnapshotBundlePayloads {
    std::string snapshotText;
    std::string processTreeJson;
    std::string alertJson;
    std::string responseJson;
    std::string manifestJson;
};

/* Matches the response ledger's requestId syntax before deriving a path. */
bool IsValidPreactionSnapshotRequestId(const std::string& requestId);

bool BuildPreactionSnapshotBundlePaths(
    const std::string& baseDirectory, const std::string& requestId,
    PreactionSnapshotBundlePaths& paths, std::string& error);

/* Narrow filesystem seam. Native implementation uses Win32 durable writes. */
class IPreactionSnapshotFileIo {
public:
    using Handle = uintptr_t;
    virtual ~IPreactionSnapshotFileIo() = default;
    virtual bool CreateDirectoryExclusive(const std::string& path,
                                          std::string& error) = 0;
    virtual bool OpenNewFile(const std::string& path, Handle& handle,
                             std::string& error) = 0;
    virtual bool WriteFile(Handle handle, const char* bytes, size_t byteCount,
                           size_t& bytesWritten, std::string& error) = 0;
    virtual bool FlushFile(Handle handle, std::string& error) = 0;
    virtual bool CloseFile(Handle handle, std::string& error) = 0;
    virtual bool CommitManifest(const std::string& pendingPath,
                                const std::string& manifestPath,
                                std::string& error) = 0;
};

class NativePreactionSnapshotFileIo final : public IPreactionSnapshotFileIo {
public:
    bool CreateDirectoryExclusive(const std::string& path,
                                  std::string& error) override;
    bool OpenNewFile(const std::string& path, Handle& handle,
                     std::string& error) override;
    bool WriteFile(Handle handle, const char* bytes, size_t byteCount,
                   size_t& bytesWritten, std::string& error) override;
    bool FlushFile(Handle handle, std::string& error) override;
    bool CloseFile(Handle handle, std::string& error) override;
    bool CommitManifest(const std::string& pendingPath,
                        const std::string& manifestPath,
                        std::string& error) override;
};

/* Creates the request directory exclusively, then durably closes each content
 * file. The manifest is staged, durably closed, and renamed into place last. */
bool WritePreactionSnapshotBundle(
    const PreactionSnapshotBundlePaths& paths,
    const PreactionSnapshotBundlePayloads& payloads,
    IPreactionSnapshotFileIo& io, std::string& error);

bool WritePreactionSnapshotBundle(
    const PreactionSnapshotBundlePaths& paths,
    const PreactionSnapshotBundlePayloads& payloads, std::string& error);

} // namespace edr

#endif /* EDR_PREACTION_SNAPSHOT_H */
