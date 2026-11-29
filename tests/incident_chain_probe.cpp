/* Real IncidentStore writer/restart probe consumed by the Node integration test. */
#include "incident_store.h"

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

uint64_t ParseUint64(const char* text) {
    const std::string value = text ? text : "";
    if (value.empty() || value.size() > 20 ||
        value.find_first_not_of("0123456789") != std::string::npos ||
        (value.size() > 1 && value[0] == '0'))
        throw std::runtime_error("expected canonical uint64 decimal string");
    size_t consumed = 0;
    const uint64_t parsed = std::stoull(value, &consumed);
    if (consumed != value.size())
        throw std::runtime_error("invalid uint64 decimal string");
    return parsed;
}

int OpenOnly(const std::string& path) {
    edr::IncidentStore store(path, false, 100);
    if (!store.Open()) {
        std::cerr << store.GetWriteStatus().lastError << '\n';
        return 2;
    }
    std::cout << store.GetWriteStatus().chainSequence << '\n';
    store.Close();
    return 0;
}

int Append(const std::string& path, const std::string& id,
           uint64_t firstSeen, uint64_t lastSeen,
           uint64_t firstStageSeen, uint64_t secondStageSeen,
           size_t maxRecords = 100, bool large = false) {
    edr::IncidentStore store(path, false, maxRecords);
    if (!store.Open()) {
        std::cerr << store.GetWriteStatus().lastError << '\n';
        return 2;
    }
    edr::Incident incident;
    incident.id = id;
    incident.host = "incident-probe-host";
    incident.primaryImage = "probe.exe";
    if (large) incident.primaryImage.assign(100 * 1024, 'x');
    incident.primaryUser = "probe-user";
    incident.severity = "high";
    incident.score = 91;
    incident.alertCount = 2;
    incident.firstSeen100ns = firstSeen;
    incident.lastSeen100ns = lastSeen;
    incident.rules = {"R1", "R2"};
    incident.tactics = {"Execution", "Persistence"};
    incident.stages = {
        {"Execution", "R1", "medium", firstStageSeen, firstStageSeen, 1},
        {"Persistence", "R2", "high", secondStageSeen, secondStageSeen, 1},
    };
    store.OnIncidentOpened(incident);
    const auto status = store.GetWriteStatus();
    if (store.RecordCount() != 1 || status.writeFailures != 0 ||
        status.chainSequence == 0) {
        std::cerr << status.lastError << '\n';
        store.Close();
        return 3;
    }
    std::cout << status.chainSequence << '\n';
    store.Close();
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 3 && std::string(argv[1]) == "open")
            return OpenOnly(argv[2]);
        if (argc == 8 && std::string(argv[1]) == "append")
            return Append(argv[2], argv[3], ParseUint64(argv[4]),
                          ParseUint64(argv[5]), ParseUint64(argv[6]),
                          ParseUint64(argv[7]));
        if (argc == 8 && (std::string(argv[1]) == "append-rotating" || std::string(argv[1]) == "append-large"))
            return Append(argv[2], argv[3], ParseUint64(argv[4]),
                          ParseUint64(argv[5]), ParseUint64(argv[6]),
                          ParseUint64(argv[7]), std::string(argv[1]) == "append-rotating" ? 1 : 100,
                          std::string(argv[1]) == "append-large");
        throw std::runtime_error(
            "usage: incident_chain_probe open PATH | append PATH ID FIRST LAST STAGE1 STAGE2");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
