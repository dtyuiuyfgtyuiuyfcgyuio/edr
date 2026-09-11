#include "credential_dumping_detector_tests.h"

#include <stdexcept>
#include <string>

#include "edr_event.h"
#include "event_bus.h"
#include "credential_dumping_detector.h"

namespace {

#define CD_CHECK(cond) Check((cond), #cond, __LINE__)

void Check(bool cond, const char* expr, int line) {
    if (!cond)
        throw std::runtime_error(
            "credential dumping test failed at line " +
            std::to_string(line) + ": " + expr);
}

edr::Event ProcAccess(const std::string& targetImage,
                      const std::string& accessMask,
                      uint32_t pid, uint64_t ts) {
    edr::Event ev;
    ev.type = EDR_EVT_PROCESS_ACCESS;
    ev.pid = pid;
    ev.ts100ns = ts;
    ev.fields[edr::field::kTargetImage] = targetImage;
    ev.fields[edr::field::kAccessMask] = accessMask;
    return ev;
}

edr::Event FileRead(const std::string& path, uint32_t pid, uint64_t ts) {
    edr::Event ev;
    ev.type = EDR_EVT_FILE_READ;
    ev.pid = pid;
    ev.ts100ns = ts;
    ev.fields[edr::field::kFilePath] = path;
    return ev;
}

edr::Event RegWrite(const std::string& key, uint32_t pid, uint64_t ts) {
    edr::Event ev;
    ev.type = EDR_EVT_REG_WRITE;
    ev.pid = pid;
    ev.ts100ns = ts;
    ev.fields[edr::field::kRegKey] = key;
    return ev;
}

edr::Event NamedPipe(const std::string& name, uint32_t pid, uint64_t ts) {
    edr::Event ev;
    ev.type = EDR_EVT_NAMED_PIPE;
    ev.ts100ns = ts;
    ev.fields[edr::field::kPid] = std::to_string(pid);
    ev.fields[edr::field::kPipeName] = name;
    ev.fields[edr::field::kPipeOperation] = "created";
    return ev;
}

void TestLsassAccess() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 1000000000ULL;
    edr::Event ev = ProcAccess("C:\\Windows\\System32\\lsass.exe", "1f0fff",
                               5001, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.count(edr::field::kCredentialDumpScore) > 0);
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpScore) == "50");
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpVerdict) == "SUSPICIOUS");
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpSignals).find("lsass_access") !=
             std::string::npos);
}

void TestSamFileAccess() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 2000000000ULL;
    edr::Event ev = FileRead(
        "C:\\Windows\\System32\\config\\SAM", 5002, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.count(edr::field::kCredentialDumpScore) > 0);
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpScore) == "35");
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpSignals).find("sam_file") !=
             std::string::npos);
}

void TestNtdsDitAccess() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 3000000000ULL;
    edr::Event ev = FileRead(
        "C:\\Windows\\NTDS\\ntds.dit", 5003, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.count(edr::field::kCredentialDumpScore) > 0);
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpScore) == "40");
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpSignals).find("ntds_dit") !=
             std::string::npos);
}

void TestRegSaveKey() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 4000000000ULL;
    edr::Event ev = RegWrite("HKLM\\SAM", 5004, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.count(edr::field::kCredentialDumpScore) > 0);
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpScore) == "30");
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpSignals).find("reg_save") !=
             std::string::npos);
}

void TestSuspiciousPipe() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 5000000000ULL;
    edr::Event ev = NamedPipe("\\\\.\\pipe\\mimikatz", 5005, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.count(edr::field::kCredentialDumpScore) > 0);
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpScore) == "25");
}

void TestMultiSignalCorrelation() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 6000000000ULL;
    det.Enrich(ProcAccess("C:\\Windows\\System32\\lsass.exe", "1f0fff",
                          5006, base));
    edr::Event ev = FileRead(
        "C:\\Windows\\System32\\config\\SAM", 5006, base + 10000000);
    det.Enrich(ev);
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpScore) == "100");
    CD_CHECK(ev.fields.at(edr::field::kCredentialDumpVerdict) == "MALICIOUS");
}

void TestNonLsassNoStamp() {
    edr::CredentialDumpingDetector det(true, 300, 4096);
    const uint64_t base = 7000000000ULL;
    edr::Event ev = ProcAccess("C:\\Windows\\System32\\notepad.exe", "1f0fff",
                               5007, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.find(edr::field::kCredentialDumpScore) ==
             ev.fields.end());
}

void TestDisabledNoStamp() {
    edr::CredentialDumpingDetector det(false, 300, 4096);
    const uint64_t base = 8000000000ULL;
    edr::Event ev = ProcAccess("C:\\Windows\\System32\\lsass.exe", "1f0fff",
                               5008, base);
    det.Enrich(ev);
    CD_CHECK(ev.fields.find(edr::field::kCredentialDumpScore) ==
             ev.fields.end());
}

} // namespace

void RunCredentialDumpingDetectorTests() {
    TestLsassAccess();
    TestSamFileAccess();
    TestNtdsDitAccess();
    TestRegSaveKey();
    TestSuspiciousPipe();
    TestMultiSignalCorrelation();
    TestNonLsassNoStamp();
    TestDisabledNoStamp();
}
