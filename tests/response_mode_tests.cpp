// Offline wire and execution-mode contracts. No pipe, ledger or real action.
#include "response_server.h"
#include "json_lite.h"

#include <stdexcept>
#include <string>

namespace {
using namespace edr;
constexpr uint64_t kNow = 134000000000000001ULL;
constexpr char kId[] = "12345678-1234-1234-1234-123456789abc";
constexpr char kProcess[] = R"(,"reason":"fixture","target":{"pid":12345,"createTime100ns":"133333333333333333"})";
constexpr char kFile[] = R"(,"reason":"fixture","target":{"path":"C:\\Temp\\sample.bin","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})";
constexpr char kRestore[] = R"(,"reason":"fixture","sourceRequestId":"dddddddd-1234-1234-1234-123456789abc")";
constexpr char kDry[] = R"(,"expected_mode":"dry_run")";
constexpr char kReal[] = R"(,"expected_mode":"real")";

void Require(bool condition, const std::string& description) {
    if (!condition) throw std::runtime_error("response mode: " + description);
}

bool Parse(int version, const std::string& action, const std::string& fields,
           const std::string& mode, ResponseRequest& result) {
    std::string error;
    const std::string body = "{\"requestId\":\"" + std::string(kId) +
        "\",\"version\":" + std::to_string(version) + ",\"timestamp\":\"" +
        std::to_string(kNow) + "\",\"action\":\"" + action + "\"" + fields + mode + "}";
    return ParseResponseRequest(body, kNow, 456, result, error);
}
} // namespace

void RunResponseModeTests() {
    ResponseRequest request;
    Require(Parse(1, "readiness", "", "", request), "v1 readiness");
    Require(Parse(1, "terminate", kProcess, "", request), "v1 terminate");
    struct Case { const char* action; const char* fields; bool ResponseModes::*enabled; };
    const Case cases[] = {
        {"terminate", kProcess, &ResponseModes::realTermination},
        {"suspend", kProcess, &ResponseModes::realSuspend},
        {"resume", kProcess, &ResponseModes::realResume},
        {"quarantine", kFile, &ResponseModes::realQuarantine},
        {"restore_quarantine", kRestore, &ResponseModes::realQuarantine},
        {"delete_file", kFile, &ResponseModes::realDeleteFile},
    };
    for (const auto& row : cases) {
        ResponseModes modes;
        bool real = false;
        Require(Parse(2, row.action, row.fields, kDry, request), row.action);
        Require(modes.AcceptsMode(request, real) && !real, "matching simulation");
        modes.*row.enabled = true;
        Require(!modes.AcceptsMode(request, real) && real, "changed after readiness");
        Require(Parse(2, row.action, row.fields, kReal, request), row.action);
        Require(modes.AcceptsMode(request, real) && real, "matching real");
        modes.*row.enabled = false;
        Require(!modes.AcceptsMode(request, real) && !real, "real downgraded");
        Require(Parse(1, row.action, row.fields, "", request), "legacy frame");
        Require(modes.AcceptsMode(request, real) && !real, "legacy simulation");
        modes.*row.enabled = true;
        Require(!modes.AcceptsMode(request, real), "legacy unbound real");
        Require(!Parse(1, row.action, row.fields, kDry, request), "v1 extra mode");
        Require(!Parse(2, row.action, row.fields, "", request), "missing mode");
        Require(!Parse(2, row.action, row.fields, R"(,"expected_mode":true)", request), "boolean");
        Require(!Parse(2, row.action, row.fields, R"(,"expected_mode":"auto")", request), "unknown");
        Require(!Parse(3, row.action, row.fields, kReal, request), "wrong version");
    }
    Require(!Parse(2, "readiness", "", kDry, request), "v2 invalid on readiness");
}
