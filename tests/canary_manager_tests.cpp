/*
 * canary_manager_tests.cpp - Unit tests for CanaryManager collector.
 */
#include <windows.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "canary_manager.h"
#include "edr_event.h"
#include "event_bus.h"

namespace {

void Require(bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

std::string ToUtf8(const std::wstring& value) {
    const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value.c_str(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    Require(bytes > 0, "temporary path converts to UTF-8");
    std::string result(static_cast<size_t>(bytes), '\0');
    Require(WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), &result[0], bytes, nullptr, nullptr) == bytes,
        "UTF-8 path conversion completes");
    return result;
}

class TempDir {
public:
    TempDir() {
        wchar_t root[MAX_PATH] = {};
        Require(GetTempPathW(MAX_PATH, root) != 0, "temporary root is available");
        wchar_t unique[MAX_PATH] = {};
        Require(GetTempFileNameW(root, L"cnr", 0, unique) != 0,
                "unique temporary name is available");
        Require(DeleteFileW(unique) != FALSE, "temporary name file is removed");
        Require(CreateDirectoryW(unique, nullptr) != FALSE, "private temp directory is created");
        m_root = unique;
    }
    ~TempDir() {
        for (const auto& file : m_files) DeleteFileW(file.c_str());
        RemoveDirectoryW(m_root.c_str());
    }
    std::wstring AddPath(const wchar_t* leaf) {
        auto path = m_root + L"\\" + leaf;
        m_files.push_back(path);
        return path;
    }
    const std::wstring& Root() const { return m_root; }
private:
    std::wstring m_root;
    std::vector<std::wstring> m_files;
};

void WriteFixtureFile(const std::wstring& path, const char* data, size_t size) {
    HANDLE file = INVALID_HANDLE_VALUE;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < deadline) {
        file = CreateFileW(path.c_str(), GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    Require(file != INVALID_HANDLE_VALUE, "canary file opens for writing");
    DWORD written = 0;
    const BOOL ok = WriteFile(file, data, static_cast<DWORD>(size), &written, nullptr);
    CloseHandle(file);
    Require(ok && written == size, "canary content is written");
}

std::string ReadAllBytes(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return std::string();
    char buf[1024] = {};
    DWORD readBytes = 0;
    const BOOL ok = ReadFile(file, buf, sizeof(buf), &readBytes, nullptr);
    CloseHandle(file);
    if (!ok) return std::string();
    return std::string(buf, static_cast<size_t>(readBytes));
}

std::string Field(const edr::Event& event, const char* name) {
    const auto found = event.fields.find(name);
    return found == event.fields.end() ? std::string() : found->second;
}

class Recorder final : public edr::ISink {
public:
    void OnEvent(const edr::Event& event) override {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_events.push_back(event);
    }
    std::vector<edr::Event> Events() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_events;
    }
private:
    mutable std::mutex m_mutex;
    std::vector<edr::Event> m_events;
};

bool WaitForEvents(Recorder& recorder, size_t count) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    while (std::chrono::steady_clock::now() < deadline) {
        if (recorder.Events().size() >= count) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return recorder.Events().size() >= count;
}

void DeploysMissingAndAdoptsExistingCanaryFiles() {
    TempDir temp;
    const auto missingPath = temp.AddPath(L"missing_canary.txt");
    const auto existingPath = temp.AddPath(L"existing_bait.xlsx");
    const char* customBait = "operator custom bait payload";
    WriteFixtureFile(existingPath, customBait, std::strlen(customBait));

    edr::EventBus bus(32);
    Recorder recorder;
    bus.Start(&recorder);

    edr::CanaryManager manager(100, 1024 * 1024,
                               {ToUtf8(missingPath), ToUtf8(existingPath)});
    Require(manager.Start(&bus), "CanaryManager starts when canary paths are valid");
    Require(manager.DeployedCount() == 2, "both missing and pre-existing canary files are deployed/adopted");

    const std::string deployedText = ReadAllBytes(missingPath);
    Require(deployedText.find("EDR canary file") != std::string::npos,
            "missing canary file receives default decoy text");
    const std::string adoptedText = ReadAllBytes(existingPath);
    Require(adoptedText == customBait,
            "pre-existing canary file content is preserved as-is");

    manager.Stop();
    bus.Stop();
}

void EmitsModifiedRemovedAndRecreatedCanaryEvents() {
    TempDir temp;
    const auto canaryPath = temp.AddPath(L"salary_q3.txt");
    const auto canaryUtf8 = ToUtf8(canaryPath);

    edr::EventBus bus(32);
    Recorder recorder;
    bus.Start(&recorder);

    std::unique_ptr<edr::ICollector> collector(
        edr::CreateCanaryCollector(100, 1024 * 1024, {canaryUtf8}));
    Require(collector->Start(&bus), "Canary collector starts");

    // Allow initial baseline pass to settle.
    std::this_thread::sleep_for(std::chrono::milliseconds(160));
    Require(recorder.Events().empty(), "untouched canary does not emit events");

    // 1. Modify content -> fim_action=modified
    const char* tampered = "ransomware encrypted payload";
    WriteFixtureFile(canaryPath, tampered, std::strlen(tampered));
    Require(WaitForEvents(recorder, 1), "modifying canary emits event");
    auto events = recorder.Events();
    Require(events[0].type == EDR_EVT_FILE_INTEGRITY, "event type is EDR_EVT_FILE_INTEGRITY");
    Require(Field(events[0], edr::field::kSource) == "canary", "source is canary");
    Require(Field(events[0], edr::field::kCanaryFlag) == "true", "canary flag is true");
    Require(Field(events[0], edr::field::kFimAction) == "modified", "fim_action is modified");
    Require(Field(events[0], edr::field::kFimPath) == canaryUtf8, "fim_path matches canary path");

    // 2. Delete file -> fim_action=removed
    Require(DeleteFileW(canaryPath.c_str()) != FALSE, "canary file is deleted");
    Require(WaitForEvents(recorder, 2), "deleting canary emits event");
    events = recorder.Events();
    Require(Field(events[1], edr::field::kFimAction) == "removed", "deleted canary emits removed");
    Require(Field(events[1], edr::field::kCanaryFlag) == "true", "removed event retains canary=true");

    // 3. Recreate file after deletion -> fim_action=modified
    const char* recreated = "attacker replacement file";
    WriteFixtureFile(canaryPath, recreated, std::strlen(recreated));
    Require(WaitForEvents(recorder, 3), "recreating deleted canary emits event");
    events = recorder.Events();
    Require(Field(events[2], edr::field::kFimAction) == "modified",
            "recreating deleted canary emits modified");

    collector->Stop();
    bus.Stop();
}

void RejectsInvalidStartConditionsCleanly() {
    TempDir temp;
    edr::EventBus bus(16);
    Recorder recorder;
    bus.Start(&recorder);

    edr::CanaryManager emptyManager(100, 1024, {});
    Require(!emptyManager.Start(&bus), "empty file list fails Start cleanly");
    Require(!emptyManager.Start(nullptr), "null EventBus fails Start cleanly");

    const std::wstring badParent = temp.Root() + L"\\missing_subdir\\canary.txt";
    edr::CanaryManager badParentManager(100, 1024, {ToUtf8(badParent)});
    Require(!badParentManager.Start(&bus),
            "missing parent directory fails Start cleanly when no canary deploys");
    Require(badParentManager.DeployedCount() == 0, "deployed count remains zero on failure");

    bus.Stop();
}

} // namespace

int main() {
    DeploysMissingAndAdoptsExistingCanaryFiles();
    EmitsModifiedRemovedAndRecreatedCanaryEvents();
    RejectsInvalidStartConditionsCleanly();
    std::printf("canary_manager_tests: all tests passed\n");
    return 0;
}
