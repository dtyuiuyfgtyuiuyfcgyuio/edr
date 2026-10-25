#include <cstdio>
#include <string>
#include <vector>

#include "edr_event.h"
#include "event_bus.h"
#include "process_tree_builder.h"

namespace {
int failures = 0;
#define CHECK(expression) do { if (!(expression)) { \
    std::fprintf(stderr, "line %d: %s\n", __LINE__, #expression); \
    ++failures; } } while (0)

void NonLifecycleEvidencePreservesAncestry() {
    const uint16_t types[] = {EDR_EVT_FILE_CREATE, EDR_EVT_FILE_DELETE,
        EDR_EVT_PROCESS_READ, EDR_EVT_PROCESS_TAMPERING, EDR_EVT_NET_CONNECT,
        EDR_EVT_REG_WRITE, EDR_EVT_AUDIT_LOG, EDR_EVT_PROCESS_STOP};
    for (const auto type : types) {
        edr::ProcessTreeBuilder tree;
        edr::Event start;
        start.type = EDR_EVT_PROCESS_START;
        start.pid = 70001;
        start.ppid = 42;
        start.fields[edr::field::kImage] = "C:\\known\\actor.exe";
        tree.Observe(start);
        const auto before = tree.GetProcessTreeJson(start.pid);

        edr::Event observation;
        observation.type = type;
        observation.pid = start.pid;
        observation.fields[edr::field::kImage] = "C:\\observation\\image.exe";
        tree.Observe(observation);
        CHECK(tree.GetAncestors(start.pid) == std::vector<uint32_t>{42});
        CHECK(tree.GetProcessTreeJson(start.pid) == before);

        observation.pid = 90001;
        observation.ppid = 99; // Unrelated telemetry cannot establish ancestry.
        tree.Observe(observation);
        CHECK(!tree.HasProcess(90001));
        CHECK(!tree.HasProcess(0));
    }
}

void ProcessStartsStillEstablishAndUpdateAncestry() {
    edr::ProcessTreeBuilder tree;
    edr::Event start;
    start.type = EDR_EVT_PROCESS_START;
    start.pid = 70001;
    start.ppid = 42;
    start.fields[edr::field::kImage] = "C:\\known\\actor.exe";
    tree.Observe(start);
    CHECK(tree.GetAncestors(start.pid) == std::vector<uint32_t>{42});

    start.ppid = 43;
    tree.Observe(start);
    CHECK(tree.GetAncestors(start.pid) == std::vector<uint32_t>{43});

    start.pid = 90001;
    start.ppid = 0;
    tree.Observe(start);
    CHECK(tree.HasProcess(90001));
    CHECK(tree.GetAncestors(90001).empty());
    start.pid = 0;
    tree.Observe(start);
    CHECK(!tree.HasProcess(0));
}
} // namespace

int main() {
    NonLifecycleEvidencePreservesAncestry();
    ProcessStartsStillEstablishAndUpdateAncestry();
    std::printf("process tree observation contracts: %d failures\n", failures);
    return failures ? 1 : 0;
}
