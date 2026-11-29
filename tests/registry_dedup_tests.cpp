#include "edr_event.h"
#include "event_bus.h"
#include <stdexcept>

static void Check(bool value) {
    if (!value) throw std::runtime_error("registry dedup contract failed");
}

int main() {
    edr::SemanticDeduplicator dedup;
    edr::Event one;
    one.type = EDR_EVT_REG_WRITE;
    one.pid = 101;
    one.processStartTime100ns = 123;
    one.ts100ns = 100;
    one.source = "sysmon";
    one.fields[edr::field::kRegKey] = "HKCU\\Example\\Value";
    one.fields[edr::field::kRegOperation] = "SetValue";
    one.fields[edr::field::kRegValue] = "same";
    auto second = one;
    second.ts100ns++;
    Check(!dedup.IsDuplicate(one));
    Check(!dedup.IsDuplicate(second));
    auto otherProvider = one;
    otherProvider.source = "driver";
    Check(!dedup.IsDuplicate(otherProvider));
    auto deletion = one;
    deletion.type = EDR_EVT_REG_DELETE;
    Check(!dedup.IsDuplicate(deletion));
    Check(!dedup.IsDuplicate(deletion));

    edr::Event start;
    start.type = EDR_EVT_PROCESS_START;
    start.pid = 101;
    start.processStartTime100ns = 123;
    start.fields[edr::field::kImage] = "example.exe";
    Check(!dedup.IsDuplicate(start));
    start.source = "etw";
    Check(dedup.IsDuplicate(start));
}
