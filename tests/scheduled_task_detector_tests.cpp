#include "scheduled_task_detector_tests.h"

#include <stdexcept>
#include <string>

#include "edr_event.h"
#include "event_bus.h"
#include "scheduled_task_detector.h"

namespace {
#define ST_CHECK(value) Check((value), #value, __LINE__)
void Check(bool value, const char* expression, int line) {
    if (!value) throw std::runtime_error("scheduled task test failed at line " +
        std::to_string(line) + ": " + expression);
}
edr::Event Task(const char* operation, const char* name, const char* user,
               uint64_t time) {
    edr::Event event;
    event.type = EDR_EVT_TASK_SCHEDULER;
    event.ts100ns = time;
    event.fields[edr::field::kOperationType] = operation;
    event.fields[edr::field::kTaskName] = name;
    event.fields[edr::field::kTaskUserContext] = user;
    return event;
}
void TestSuspiciousTask() {
    edr::ScheduledTaskDetector detector(true, 300, 128);
    edr::Event event = Task("TASK_REGISTERED", "\\Temp\\PowerShellUpdate",
                            "CORP\\alice", 1000000000ULL);
    detector.Enrich(event);
    ST_CHECK(event.fields.at(edr::field::kScheduledTaskScore) == "45");
    ST_CHECK(event.fields.at(edr::field::kScheduledTaskSignals).find("suspicious_task") != std::string::npos);
    // 45 is below both verdict tiers: the name alone is evidence for correlation, not a verdict.
    ST_CHECK(event.fields.find(edr::field::kScheduledTaskVerdict) == event.fields.end());
}
void TestRepeatedDeletion() {
    edr::ScheduledTaskDetector detector(true, 300, 128);
    const uint64_t base = 2000000000ULL;
    edr::Event registered = Task("TASK_REGISTERED", "\\Temp\\UpdateTask", "SYSTEM", base);
    detector.Enrich(registered);
    edr::Event event = Task("TASK_DELETED", "\\Temp\\UpdateTask", "SYSTEM", base + 1);
    detector.Enrich(event);
    ST_CHECK(event.fields.at(edr::field::kScheduledTaskScore) == "80");
    ST_CHECK(event.fields.at(edr::field::kScheduledTaskVerdict) == "MALICIOUS");
}
void TestCapacityPreservesUnrelatedRecentTask() {
    edr::ScheduledTaskDetector detector(true, 300, 2);
    auto a = Task("TASK_REGISTERED", "A", "SYSTEM", 100);
    auto b = Task("TASK_REGISTERED", "B", "SYSTEM", 101);
    auto refreshA = Task("TASK_REGISTERED", "A", "SYSTEM", 102);
    detector.Enrich(a); detector.Enrich(b); detector.Enrich(refreshA);
    auto deletedB = Task("TASK_DELETED", "B", "SYSTEM", 103);
    detector.Enrich(deletedB);
    ST_CHECK(deletedB.fields.at(edr::field::kScheduledTaskScore) == "80");
}
void TestOutOfOrderDeletePreservesLaterRegistration() {
    edr::ScheduledTaskDetector detector(true, 300, 2);
    auto registered = Task("TASK_REGISTERED", "A", "SYSTEM", 200);
    auto older = Task("TASK_DELETED", "A", "SYSTEM", 100);
    auto newer = Task("TASK_DELETED", "A", "SYSTEM", 201);
    detector.Enrich(registered); detector.Enrich(older); detector.Enrich(newer);
    ST_CHECK(older.fields.find(edr::field::kScheduledTaskScore) == older.fields.end());
    ST_CHECK(newer.fields.at(edr::field::kScheduledTaskScore) == "80");
}
void TestOlderArrivalDoesNotEvictRecentTask() {
    edr::ScheduledTaskDetector detector(true, 300, 1);
    auto recent = Task("TASK_REGISTERED", "A", "SYSTEM", 200);
    auto older = Task("TASK_REGISTERED", "B", "SYSTEM", 100);
    auto deleted = Task("TASK_DELETED", "A", "SYSTEM", 201);
    detector.Enrich(recent); detector.Enrich(older); detector.Enrich(deleted);
    ST_CHECK(deleted.fields.at(edr::field::kScheduledTaskScore) == "80");
}
void TestDisabled() {
    edr::ScheduledTaskDetector detector(false, 300, 128);
    edr::Event event = Task("TASK_REGISTERED", "\\Temp\\x", "user", 1);
    detector.Enrich(event);
    ST_CHECK(event.fields.find(edr::field::kScheduledTaskScore) == event.fields.end());
}
}
void RunScheduledTaskDetectorTests() {
    TestSuspiciousTask();
    TestRepeatedDeletion();
    TestCapacityPreservesUnrelatedRecentTask();
    TestOutOfOrderDeletePreservesLaterRegistration();
    TestOlderArrivalDoesNotEvictRecentTask();
    TestDisabled();
}
