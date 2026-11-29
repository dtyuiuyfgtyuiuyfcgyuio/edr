#include "system_snapshot.h"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

#include <windows.h>

namespace {

void Check(bool condition, const char* expression, int line) {
    if (!condition) throw std::runtime_error(std::string("system snapshot test failed at line ") +
        std::to_string(line) + ": " + expression);
}
#define SNAP_CHECK(expression) Check((expression), #expression, __LINE__)

void TestChecksRunInRelease() {
    int evaluated = 0;
    SNAP_CHECK((++evaluated, true));
    if (evaluated != 1) throw std::runtime_error("system snapshot checks disabled in this build");
}

void TestBuildManifest() {
    std::string manifest = edr::BuildSystemSnapshotManifest(
        "req-12345", "EDR-001", "high", "terminate",
        "C:\\evidence\\snapshot.txt", "C:\\evidence\\tree.json",
        "C:\\evidence\\alert.json", "C:\\evidence\\evidence.bin",
        "C:\\evidence\\response.json");

    SNAP_CHECK(!manifest.empty());
    SNAP_CHECK(manifest.find("\"requestId\":\"req-12345\"") != std::string::npos);
    SNAP_CHECK(manifest.find("\"ruleId\":\"EDR-001\"") != std::string::npos);
    SNAP_CHECK(manifest.find("\"severity\":\"high\"") != std::string::npos);
    SNAP_CHECK(manifest.find("\"action\":\"terminate\"") != std::string::npos);
    std::cout << "[PASS] TestBuildManifest\n";
}

void TestSnapshotText() {
    edr::SnapshotOptions options;
    options.processTreeDepth = 2;
    options.includeServices = false;
    options.includeShares = false;
    options.includeRunKeys = false;
    options.includeConnections = false;

    std::string text = edr::BuildSystemSnapshotText(options);
    SNAP_CHECK(!text.empty());
    SNAP_CHECK(text.find("EDR system snapshot (UTC)") != std::string::npos);
    SNAP_CHECK(text.find("generated_at: ") != std::string::npos);
    std::cout << "[PASS] TestSnapshotText\n";
}

void TestWriteSnapshotFile() {
    char tempPath[MAX_PATH] = {};
    const DWORD tempLength = GetTempPathA(MAX_PATH, tempPath);
    SNAP_CHECK(tempLength > 0 && tempLength < MAX_PATH);
    char tempFile[MAX_PATH] = {};
    SNAP_CHECK(GetTempFileNameA(tempPath, "edr", 0, tempFile) != 0);
    struct TempFileCleanup {
        const char* path;
        ~TempFileCleanup() { DeleteFileA(path); }
    } cleanup{tempFile};
    std::string testFile = tempFile;

    std::string error;
    edr::SnapshotOptions options;
    options.processTreeDepth = 1;
    options.includeServices = false;
    options.includeShares = false;
    options.includeRunKeys = false;
    options.includeConnections = false;

    bool ok = edr::WriteSystemSnapshotFile(testFile, error, options);
    SNAP_CHECK(ok);
    SNAP_CHECK(error.empty());

    std::ifstream in(testFile);
    SNAP_CHECK(in.is_open());
    std::string content((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
    in.close();
    SNAP_CHECK(!content.empty());
    SNAP_CHECK(content.find("EDR system snapshot (UTC)") != std::string::npos);
    SNAP_CHECK(content.find("generated_at: ") != std::string::npos);
    std::cout << "[PASS] TestWriteSnapshotFile\n";
}

} // namespace

int main() {
    try {
        TestChecksRunInRelease();
        TestBuildManifest();
        TestSnapshotText();
        TestWriteSnapshotFile();
        std::cout << "All system_snapshot tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
