#include <windows.h>

#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>
#include <io.h>

#include "config.h"

namespace {

void WriteConfig(const char* path, const std::string& json) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << json;
    if (!output) throw std::runtime_error("failed to write temporary config");
}

std::string LoadAndCaptureStderr(const char* path, const std::string& json) {
    WriteConfig(path, json);
    FILE* capture = std::tmpfile();
    if (!capture) throw std::runtime_error("failed to create stderr capture file");
    const int savedStderr = _dup(_fileno(stderr));
    if (savedStderr == -1 || _dup2(_fileno(capture), _fileno(stderr)) == -1) {
        if (savedStderr != -1) _close(savedStderr);
        std::fclose(capture);
        throw std::runtime_error("failed to redirect stderr");
    }

    edr::Config loaded;
    std::string error;
    const bool success = edr::LoadConfigFile(path, loaded, error);
    std::fflush(stderr);
    if (_dup2(savedStderr, _fileno(stderr)) == -1) {
        _close(savedStderr);
        std::fclose(capture);
        throw std::runtime_error("failed to restore stderr");
    }
    _close(savedStderr);

    if (!success) {
        std::fclose(capture);
        throw std::runtime_error("config load failed: " + error);
    }
    std::rewind(capture);
    std::string output;
    char buffer[512];
    size_t count = 0;
    while ((count = std::fread(buffer, 1, sizeof(buffer), capture)) != 0)
        output.append(buffer, count);
    std::fclose(capture);
    return output;
}

void RequireContains(const std::string& value, const char* token) {
    if (value.find(token) == std::string::npos)
        throw std::runtime_error(std::string("missing expected stderr notice: ") + token);
}

void RequireNotContains(const std::string& value, const char* token) {
    if (value.find(token) != std::string::npos)
        throw std::runtime_error(std::string("unexpected stderr notice: ") + token);
}

std::string LoadExpectFailure(const char* path, const std::string& json) {
    WriteConfig(path, json);
    edr::Config loaded;
    std::string error;
    if (edr::LoadConfigFile(path, loaded, error))
        throw std::runtime_error("invalid configuration was accepted");
    if (error.empty())
        throw std::runtime_error("rejected configuration produced no error text");
    return error;
}

void RequireFailureContains(const char* path, const std::string& json,
                            const char* token) {
    const std::string error = LoadExpectFailure(path, json);
    if (error.find(token) == std::string::npos)
        throw std::runtime_error("rejected configuration is missing expected error '" +
                                 std::string(token) + "': " + error);
}

} // namespace

int main() {
    char directory[MAX_PATH] = {}, file[MAX_PATH] = {};
    if (!GetTempPathA(MAX_PATH, directory) ||
        !GetTempFileNameA(directory, "dcc", 0, file))
        return 2;

    try {
        RequireFailureContains(file, R"({"c2_becon":{"enable":true}})", "c2_becon");
        RequireFailureContains(file, R"({"port_scan":{"min_distinct_ports":257}})", "port_scan.min_distinct_ports");
        RequireFailureContains(file, R"({"port_scan":{"min_distinct_ports":1024}})", "port_scan.min_distinct_ports");
        for (const auto threshold : {5, 20, 256})
            LoadAndCaptureStderr(file, "{\"port_scan\":{\"min_distinct_ports\":" +
                                       std::to_string(threshold) + "}}");
        edr::Config previous;
        previous.portScanMinDistinctPorts = 15;
        WriteConfig(file, R"({"port_scan":{"min_distinct_ports":10},"unrecognized":true})");
        std::string reason;
        if (edr::LoadConfigFile(file, previous, reason) || previous.portScanMinDistinctPorts != 15)
            throw std::runtime_error("invalid config partially committed");
        LoadAndCaptureStderr(file,
            R"({"audit_segments":{"max_retained_segments":1,"max_total_bytes":4294967296}})");
        const edr::Config defaults;
        if (defaults.auditMaxRetainedSegments != 1 ||
            defaults.auditMaxTotalBytes != 4294967296ULL)
            throw std::runtime_error("production audit storage defaults changed");
        RequireFailureContains(file,
            R"({"audit_segments":{"max_retained_segments":0}})", "max_retained_segments");
        RequireFailureContains(file,
            R"({"audit_segments":{"max_total_bytes":1024}})", "max_total_bytes");
        if (defaults.goldenTicketMinScore != 55 ||
            defaults.goldenTicketDedupWindowSeconds != 300 ||
            defaults.hiddenArtifactsMinScore != 55 ||
            defaults.hiddenArtifactsDedupWindowSeconds != 300 ||
            defaults.inputSimulationMinScore != 55 ||
            defaults.inputSimulationDedupWindowSeconds != 300 ||
            defaults.wifiCredTheftMinScore != 55 ||
            defaults.wifiCredTheftDedupWindowSeconds != 300)
            throw std::runtime_error("legacy Config defaults changed");

        WriteConfig(file,
            R"({"golden_ticket":{"min_score":61,"dedup_window_seconds":41,"window_seconds":121},)"
            R"("hidden_artifacts":{"min_score":62,"dedup_window_seconds":42,"window_seconds":122},)"
            R"("input_simulation":{"min_score":63,"dedup_window_seconds":43,"window_seconds":123},)"
            R"("wifi_cred_theft":{"min_score":64,"dedup_window_seconds":44,"window_seconds":124}})");

        edr::Config loaded;
        std::string error;
        if (!edr::LoadConfigFile(file, loaded, error))
            throw std::runtime_error("legacy config keys were rejected: " + error);
        if (loaded.goldenTicketMinScore != 61 ||
            loaded.goldenTicketDedupWindowSeconds != 41 ||
            loaded.goldenTicketWindowSeconds != 121 ||
            loaded.hiddenArtifactsMinScore != 62 ||
            loaded.hiddenArtifactsDedupWindowSeconds != 42 ||
            loaded.hiddenArtifactsWindowSeconds != 122 ||
            loaded.inputSimulationMinScore != 63 ||
            loaded.inputSimulationDedupWindowSeconds != 43 ||
            loaded.inputSimulationWindowSeconds != 123 ||
            loaded.wifiCredTheftMinScore != 64 ||
            loaded.wifiCredTheftDedupWindowSeconds != 44 ||
            loaded.wifiCredTheftWindowSeconds != 124)
            throw std::runtime_error("legacy values or active window values were not preserved");

        const char* notices[] = {
            "golden_ticket.min_score is accepted but not consumed",
            "golden_ticket.dedup_window_seconds is accepted but not consumed",
            "hidden_artifacts.min_score is accepted but not consumed",
            "hidden_artifacts.dedup_window_seconds is accepted but not consumed",
            "input_simulation.min_score is accepted but not consumed",
            "input_simulation.dedup_window_seconds is accepted but not consumed",
            "wifi_cred_theft.min_score is accepted but not consumed",
            "wifi_cred_theft.dedup_window_seconds is accepted but not consumed",
        };
        const std::string legacyStderr = LoadAndCaptureStderr(file,
            R"({"golden_ticket":{"min_score":61,"dedup_window_seconds":41},)"
            R"("hidden_artifacts":{"min_score":62,"dedup_window_seconds":42},)"
            R"("input_simulation":{"min_score":63,"dedup_window_seconds":43},)"
            R"("wifi_cred_theft":{"min_score":64,"dedup_window_seconds":44}})");
        for (const char* notice : notices) RequireContains(legacyStderr, notice);

        const std::string cleanStderr = LoadAndCaptureStderr(file,
            R"({"golden_ticket":{"enable":false,"window_seconds":600},)"
            R"("hidden_artifacts":{"enable":false,"window_seconds":600},)"
            R"("input_simulation":{"enable":false,"window_seconds":600},)"
            R"("wifi_cred_theft":{"enable":false,"window_seconds":600}})");
        for (const char* notice : notices) RequireNotContains(cleanStderr, notice);

        const edr::Config auditDefaults;
        if (auditDefaults.auditSegmentMaxRecords != 0 ||
            auditDefaults.auditSegmentMaxBytes != 64ull * 1024ull * 1024ull)
            throw std::runtime_error("audit segment defaults changed");

        edr::Config auditLoaded;
        std::string auditError;
        WriteConfig(file,
            R"({"audit_segments":{"max_records":1000,"max_bytes":1048576}})");
        if (!edr::LoadConfigFile(file, auditLoaded, auditError))
            throw std::runtime_error("audit segment keys were rejected: " + auditError);
        if (auditLoaded.auditSegmentMaxRecords != 1000 ||
            auditLoaded.auditSegmentMaxBytes != 1048576)
            throw std::runtime_error("audit segment values were not preserved");

        // Explicit zero is the documented sentinel for "keep the ledger's
        // built-in default", distinct from an undersized record budget.
        WriteConfig(file, R"({"audit_segments":{"max_records":0}})");
        auditLoaded = edr::Config{};
        if (!edr::LoadConfigFile(file, auditLoaded, auditError))
            throw std::runtime_error("explicit audit segment zero was rejected: " + auditError);
        if (auditLoaded.auditSegmentMaxRecords != 0 ||
            auditLoaded.auditSegmentMaxBytes != 64ull * 1024ull * 1024ull)
            throw std::runtime_error("explicit audit segment zero changed defaults");

        WriteConfig(file, R"({"audit_segments":{}})");
        auditLoaded = edr::Config{};
        if (!edr::LoadConfigFile(file, auditLoaded, auditError))
            throw std::runtime_error("empty audit segment object was rejected: " + auditError);
        if (auditLoaded.auditSegmentMaxRecords != 0 ||
            auditLoaded.auditSegmentMaxBytes != 64ull * 1024ull * 1024ull)
            throw std::runtime_error("empty audit segment object changed defaults");

        RequireFailureContains(file, R"({"audit_segments":[]})",
                               "config value 'audit_segments' must be an object");
        RequireFailureContains(file, R"({"audit_segments":{"unexpected":1}})",
                               "unknown audit_segments value 'unexpected'");
        RequireFailureContains(file, R"({"audit_segments":{"max_records":1}})",
                               "must be 0 (ledger default)");
        RequireFailureContains(file, R"({"audit_segments":{"max_records":999}})",
                               "audit_segments.max_records");
        RequireFailureContains(file, R"({"audit_segments":{"max_records":100000001}})",
                               "audit_segments.max_records");
        RequireFailureContains(file, R"({"audit_segments":{"max_bytes":1048575}})",
                               "audit_segments.max_bytes");
        RequireFailureContains(file, R"({"audit_segments":{"max_bytes":4294967297}})",
                               "audit_segments.max_bytes");
        RequireFailureContains(file, R"({"audit_segments":{"max_records":1.5}})",
                               "audit_segments.max_records");

        DeleteFileA(file);
        std::puts("detection config compatibility tests passed");
        return 0;
    } catch (const std::exception& error) {
        DeleteFileA(file);
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
}
