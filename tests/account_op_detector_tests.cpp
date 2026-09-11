#include "account_op_detector_tests.h"

#include <stdexcept>
#include <string>

#include "edr_event.h"
#include "event_bus.h"
#include "account_op_detector.h"

namespace {

#define AOP_CHECK(cond) Check((cond), #cond, __LINE__)

void Check(bool cond, const char* expr, int line) {
    if (!cond)
        throw std::runtime_error(
            "account op test failed at line " + std::to_string(line) +
            ": " + expr);
}

edr::Event ProcStart(const std::string& image, const std::string& cmdLine,
                     uint32_t pid) {
    edr::Event ev;
    ev.type = EDR_EVT_PROCESS_START;
    ev.pid = pid;
    ev.fields[edr::field::kImage] = image;
    ev.fields[edr::field::kCommandLine] = cmdLine;
    return ev;
}

void TestLocalAccountCreate() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net user backdoor P@ssw0rd! /add", 2001);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.count(edr::field::kAccountOpScore) > 0);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpScore) == "55");
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpSignals)
                  .find("account_create") != std::string::npos);
}

void TestAdminGroupAdd() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net localgroup administrators backdoor /add",
                              2002);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpScore) == "80");
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpSignals)
                  .find("admin_group_add") != std::string::npos);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpVerdict) == "MALICIOUS");
}

void TestDomainGroupAdd() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net group \"Domain Admins\" backdoor /add /domain",
                              2003);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpScore) == "75");
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpSignals)
                  .find("domain_group_add") != std::string::npos);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpVerdict) == "MALICIOUS");
}

void TestAccountEnable() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net user guest /active:yes", 2004);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpScore) == "50");
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpSignals)
                  .find("account_enable") != std::string::npos);
}

void TestPasswordChange() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net user alice NewPass123", 2005);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpScore) == "40");
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpSignals)
                  .find("password_change") != std::string::npos);
}

void TestDsaddUser() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart(
        "C:\\Windows\\System32\\dsadd.exe",
        "dsadd user \"CN=svc-backup,CN=Users,DC=corp,DC=local\" -pwd P@ss",
        2006);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpScore) == "55");
    AOP_CHECK(ev.fields.at(edr::field::kAccountOpSignals)
                  .find("account_create") != std::string::npos);
}

void TestBenignNetViewNoStamp() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net view \\\\fileserver", 2007);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.find(edr::field::kAccountOpScore) ==
              ev.fields.end());
}

void TestNonAccountToolNoStamp() {
    edr::AccountOpDetector det(true);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\whoami.exe",
                              "whoami /all", 2008);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.find(edr::field::kAccountOpScore) ==
              ev.fields.end());
}

void TestDisabledNoStamp() {
    edr::AccountOpDetector det(false);
    edr::Event ev = ProcStart("C:\\Windows\\System32\\net.exe",
                              "net user backdoor P@ssw0rd! /add", 2009);
    det.Enrich(ev);
    AOP_CHECK(ev.fields.find(edr::field::kAccountOpScore) ==
              ev.fields.end());
}

} // namespace

void RunAccountOpDetectorTests() {
    TestLocalAccountCreate();
    TestAdminGroupAdd();
    TestDomainGroupAdd();
    TestAccountEnable();
    TestPasswordChange();
    TestDsaddUser();
    TestBenignNetViewNoStamp();
    TestNonAccountToolNoStamp();
    TestDisabledNoStamp();
}
