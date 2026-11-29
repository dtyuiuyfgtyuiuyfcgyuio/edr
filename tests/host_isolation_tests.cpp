#include "host_isolation.h"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void Check(bool condition, const char* expression, int line) {
    if (!condition) throw std::runtime_error(std::string("host isolation test failed at line ") +
        std::to_string(line) + ": " + expression);
}
#define HOST_CHECK(expression) Check((expression), #expression, __LINE__)

void TestChecksRunInRelease() {
    int evaluated = 0;
    HOST_CHECK((++evaluated, true));
    if (evaluated != 1) throw std::runtime_error("host isolation checks disabled in this build");
}

void TestValidateParametersValid() {
    std::string error;
    bool ok = edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.50", "443,8080,22", error);
    HOST_CHECK(ok);
    HOST_CHECK(error.empty());

    ok = edr::HostIsolationController::ValidateIsolationParameters(
        "10.0.0.1", "443", error);
    HOST_CHECK(ok);
    HOST_CHECK(error.empty());

    HOST_CHECK(edr::HostIsolationController::ValidateIsolationParameters(
        "2001:db8::1", "65535,443,443,1", error));
    HOST_CHECK(edr::HostIsolationController::ValidateIsolationParameters(
        "::ffff:192.0.2.1", "", error));
    std::cout << "[PASS] TestValidateParametersValid\n";
}

void TestValidateParametersInvalidIp() {
    std::string error;
    bool ok = edr::HostIsolationController::ValidateIsolationParameters(
        "999.999.999.999", "443", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());

    ok = edr::HostIsolationController::ValidateIsolationParameters(
        "invalid_host", "443", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());
    HOST_CHECK(!edr::HostIsolationController::ValidateIsolationParameters(
        std::string("192.0.2.1\0bad", 13), "443", error));

    std::cout << "[PASS] TestValidateParametersInvalidIp\n";
}

void TestValidateParametersInvalidPorts() {
    std::string error;
    bool ok = edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.1", "abc", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());
    std::string overBudgetPorts = "443";
    for (int i = 0; i < 64; ++i) overBudgetPorts += ",443";
    HOST_CHECK(!edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.1", overBudgetPorts, error));

    ok = edr::HostIsolationController::ValidateIsolationParameters(
        "192.168.1.1", "70000", error);
    HOST_CHECK(!ok);
    HOST_CHECK(!error.empty());

    std::cout << "[PASS] TestValidateParametersInvalidPorts\n";
}

void TestInitialState() {
    const edr::HostIsolationStatus status;
    HOST_CHECK(!status.known);
    HOST_CHECK(!status.isolated);
    HOST_CHECK(status.managementIp.empty());
    HOST_CHECK(status.allowedPorts.empty());

    std::cout << "[PASS] TestInitialState\n";
}

} // namespace

int main() {
    TestChecksRunInRelease();
    TestValidateParametersValid();
    TestValidateParametersInvalidIp();
    TestValidateParametersInvalidPorts();
    TestInitialState();
    std::cout << "All host_isolation tests passed.\n";
    return 0;
}
