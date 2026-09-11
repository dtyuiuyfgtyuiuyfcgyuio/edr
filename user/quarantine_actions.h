#ifndef EDR_QUARANTINE_ACTIONS_H
#define EDR_QUARANTINE_ACTIONS_H

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

#include "response_actions.h"

namespace edr {

struct QuarantineRequest {
    std::string requestId;
    std::string timestamp;
    std::string reason;
    std::string path;
    std::string sha256Hex;
};

struct QuarantineResult {
    std::string effectiveMode = "real";
    std::string status = "rejected";
    std::string requestId;
    DWORD win32Error = ERROR_SUCCESS;
    bool auditWritten = false;
    bool rolledBack = false;
    std::string quarantinePath;
    std::string sha256Hex;
};

struct QuarantineFileInfo {
    DWORD attributes = 0;
    uint64_t size = 0;
    uint64_t volumeSerial = 0;
    unsigned char fileId[16] = {};
    DWORD numberOfLinks = 0;
};

class IQuarantinePlatform {
public:
    virtual ~IQuarantinePlatform() = default;
    virtual bool OpenFile(const std::string& path, HANDLE& file,
                          DWORD& error) = 0;
    virtual void CloseHandleSafe(HANDLE file) = 0;
    virtual bool FileInfo(HANDLE file, QuarantineFileInfo& info,
                          DWORD& error) = 0;
    virtual bool FinalPath(HANDLE file, std::string& path, DWORD& error) = 0;
    virtual bool DirectoryInfo(const std::string& path,
                               QuarantineFileInfo& info, DWORD& error) = 0;
    virtual bool Hash(HANDLE file, std::string& sha256Hex, DWORD& error) = 0;
    virtual bool EnsureQuarantineDir(const std::string& path,
                                     DWORD& error) = 0;
    virtual bool ProtectAcl(HANDLE file, std::vector<unsigned char>& original,
                            bool& originalProtected, DWORD& error) = 0;
    virtual bool RestoreAcl(HANDLE file,
                            const std::vector<unsigned char>& original,
                            bool originalProtected, DWORD& error) = 0;
    virtual bool Rename(HANDLE file, const std::string& destination,
                        DWORD& error) = 0;
    virtual bool WriteFileAtomic(const std::string& path,
                                 const std::string& bytes, DWORD& error) = 0;
};

class IQuarantineAudit {
public:
    virtual ~IQuarantineAudit() = default;
    virtual bool AttemptQuarantine(const QuarantineRequest& request,
                                   const std::string& sha256,
                                   std::string& error) = 0;
    virtual bool OutcomeQuarantine(const QuarantineRequest& request,
                                   const QuarantineResult& result,
                                   std::string& error) = 0;
};

class NativeQuarantinePlatform final : public IQuarantinePlatform {
public:
    bool OpenFile(const std::string& path, HANDLE& file, DWORD& error) override;
    void CloseHandleSafe(HANDLE file) override;
    bool FileInfo(HANDLE file, QuarantineFileInfo& info, DWORD& error) override;
    bool FinalPath(HANDLE file, std::string& path, DWORD& error) override;
    bool DirectoryInfo(const std::string& path, QuarantineFileInfo& info,
                       DWORD& error) override;
    bool Hash(HANDLE file, std::string& sha256Hex, DWORD& error) override;
    bool EnsureQuarantineDir(const std::string& path, DWORD& error) override;
    bool ProtectAcl(HANDLE file, std::vector<unsigned char>& original,
                    bool& originalProtected, DWORD& error) override;
    bool RestoreAcl(HANDLE file, const std::vector<unsigned char>& original,
                    bool originalProtected, DWORD& error) override;
    bool Rename(HANDLE file, const std::string& destination,
                DWORD& error) override;
    bool WriteFileAtomic(const std::string& path, const std::string& bytes,
                         DWORD& error) override;
};

class QuarantineExecutor {
public:
    QuarantineExecutor(IQuarantinePlatform& platform, IQuarantineAudit& audit,
                       IResponseEmergencySink& emergency,
                       const std::string& quarantineDir,
                       uint64_t maxFileBytes);
    QuarantineResult Execute(const QuarantineRequest& request);

private:
    IQuarantinePlatform& platform_;
    IQuarantineAudit& audit_;
    IResponseEmergencySink& emergency_;
    std::string quarantineDir_;
    uint64_t maxFileBytes_;
};

} // namespace edr

#endif
