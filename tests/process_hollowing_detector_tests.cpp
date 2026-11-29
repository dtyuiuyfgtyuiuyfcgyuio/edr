/*
 * process_hollowing_detector_tests.cpp - Unit tests for
 * ProcessHollowingDetector.
 */
#include "process_hollowing_detector_tests.h"

#include <windows.h>

#include <algorithm>
#include <stdexcept>
#include <string>

#include "edr_event.h"
#include "event_bus.h"
#include "image_path_policy.h"
#include "process_hollowing_detector.h"
#include "process_query.h"

namespace {

#define PH_CHECK(condition) Check((condition), #condition, __LINE__)

void Check(bool condition, const char* expression, int line) {
    if (!condition)
        throw std::runtime_error(
            "process hollowing detector test failed at line " +
            std::to_string(line) + ": " + expression);
}

edr::Event ProcessStart(uint32_t pid, const char* image,
                        const char* parentImage, uint64_t ts100ns) {
    edr::Event event;
    event.type = EDR_EVT_PROCESS_START;
    event.ts100ns = ts100ns;
    event.pid = pid;
    event.processStartTime100ns = 1;
    event.processIdentity = std::to_string(pid) + "@1";
    event.fields[edr::field::kType] = "PROCESS_START";
    if (image) event.fields[edr::field::kImage] = image;
    if (parentImage) event.fields[edr::field::kParentImage] = parentImage;
    return event;
}

bool HasField(const edr::Event& event, const char* name) {
    return event.fields.find(name) != event.fields.end();
}

bool HasAllHollowFields(const edr::Event& event) {
    return HasField(event, edr::field::kHollowScore) &&
           HasField(event, edr::field::kHollowReasons) &&
           HasField(event, edr::field::kHollowBase) &&
           HasField(event, edr::field::kHollowPath) &&
           HasField(event, edr::field::kHollowParent);
}

bool HasNoHollowFields(const edr::Event& event) {
    return !HasField(event, edr::field::kHollowScore) &&
           !HasField(event, edr::field::kHollowReasons) &&
           !HasField(event, edr::field::kHollowBase) &&
           !HasField(event, edr::field::kHollowPath) &&
           !HasField(event, edr::field::kHollowParent);
}

void TestDisabled() {
    edr::ProcessHollowingDetector detector(false, 55, 30, 1024);
    edr::Event event = ProcessStart(
        1234, "c:\\users\\alice\\svchost.exe", nullptr, 100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);
}

void TestBasenameOnlyImageSkipped() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    /* Polling may report a basename as image. Without an image_path it is
     * unclassifiable and cannot be scored. */
    edr::Event event = ProcessStart(1234, "svchost.exe", nullptr,
                                    100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);

    /* pid 0 events are ignored as well. */
    edr::Event zeroPid = ProcessStart(0, "c:\\users\\alice\\svchost.exe",
                                      nullptr, 100000000000ULL);
    detector.Enrich(zeroPid);
    PH_CHECK(HasNoHollowFields(zeroPid));
    PH_CHECK(detector.StateCount() == 0);
}

void TestSystemDirectoryNotStamped() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    const edr::ImagePathRoots roots = edr::QueryWindowsImageRoots();
    edr::Event event = ProcessStart(1234, nullptr, nullptr, 100000000000ULL);
    if (roots.valid)
        event.fields[edr::field::kImagePath] = roots.systemRoot + "\\svchost.exe";
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);
}

void TestStagingPathScoresEighty() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    const char* image = "c:\\users\\alice\\appdata\\local\\temp\\svchost.exe";
    edr::Event event = ProcessStart(1234, image, nullptr, 100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasAllHollowFields(event));
    PH_CHECK(event.fields.at(edr::field::kHollowScore) == "80");
    PH_CHECK(event.fields.at(edr::field::kHollowReasons) ==
             "outside_system_dir,user_writable_path");
    PH_CHECK(event.fields.at(edr::field::kHollowBase) == "svchost.exe");
    PH_CHECK(event.fields.at(edr::field::kHollowPath) == image);
    PH_CHECK(event.fields.at(edr::field::kHollowParent).empty());
    PH_CHECK(detector.StateCount() == 1);
}

void TestFullImagePathFieldSupersedesBasename() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event event = ProcessStart(1234, "svchost.exe", nullptr,
                                    100000000000ULL);
    event.fields[edr::field::kImagePath] = "D:\\Users\\alice\\svchost.exe";
    detector.Enrich(event);
    PH_CHECK(HasAllHollowFields(event));
    PH_CHECK(event.fields.at(edr::field::kHollowPath) ==
             "D:\\Users\\alice\\svchost.exe");
}

void TestUnknownDevicePathDoesNotScore() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event event = ProcessStart(
        1234, "\\Device\\HarddiskVolume2\\Users\\alice\\svchost.exe",
        nullptr, 100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);
}

void TestEtwResolutionFailureDoesNotInventSystemPath() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event event = ProcessStart(1234, "svchost.exe", nullptr,
                                    100000000000ULL);
    event.source = "etw";
    event.fields[edr::field::kSource] = event.source;
    /* collector_proc_etw leaves image_path absent when the process image
     * query fails; a basename alone carries no location evidence. */
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);
}

void TestOutsideSystemDirScoresFiftyFive() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event event = ProcessStart(1234, "c:\\users\\alice\\svchost.exe",
                                    nullptr, 100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasAllHollowFields(event));
    PH_CHECK(event.fields.at(edr::field::kHollowScore) == "55");
    PH_CHECK(event.fields.at(edr::field::kHollowReasons) ==
             "outside_system_dir");
    PH_CHECK(detector.StateCount() == 1);
}

void TestUnusualParentBoostsToSeventyFive() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event event = ProcessStart(
        1234, "c:\\users\\alice\\svchost.exe",
        "c:\\program files\\microsoft office\\root\\office16\\winword.exe",
        100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasAllHollowFields(event));
    PH_CHECK(event.fields.at(edr::field::kHollowScore) == "75");
    PH_CHECK(event.fields.at(edr::field::kHollowReasons) ==
             "outside_system_dir,unusual_parent");
    PH_CHECK(event.fields.at(edr::field::kHollowParent) == "winword.exe");
    PH_CHECK(detector.StateCount() == 1);
}

void TestNonProtectedNameSkipped() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event event = ProcessStart(1234, "c:\\users\\alice\\notepad.exe",
                                    nullptr, 100000000000ULL);
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);
}

void TestDedupWindow() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    const uint64_t base = 100000000000ULL;
    const char* image = "c:\\users\\alice\\svchost.exe";

    edr::Event first = ProcessStart(1234, image, nullptr, base);
    detector.Enrich(first);
    PH_CHECK(HasAllHollowFields(first));
    PH_CHECK(detector.StateCount() == 1);

    /* Same pid@path within the 30s window: nothing is stamped again. */
    edr::Event dup = ProcessStart(1234, image, nullptr, base + 10000000ULL);
    detector.Enrich(dup);
    PH_CHECK(HasNoHollowFields(dup));
    PH_CHECK(detector.StateCount() == 1);

    /* Beyond the window the entry has expired: the event stamps again. */
    edr::Event later =
        ProcessStart(1234, image, nullptr, base + 400000000ULL);
    detector.Enrich(later);
    PH_CHECK(HasAllHollowFields(later));
    PH_CHECK(later.fields.at(edr::field::kHollowScore) == "55");
    PH_CHECK(detector.StateCount() == 1);
}

void TestCapacityEviction() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 2);
    const uint64_t base = 100000000000ULL;
    for (uint32_t pid = 1; pid <= 5; ++pid) {
        edr::Event event = ProcessStart(pid, "c:\\users\\alice\\svchost.exe",
                                        nullptr, base + pid * 1000000ULL);
        detector.Enrich(event);
        PH_CHECK(HasAllHollowFields(event));
    }
    PH_CHECK(detector.StateCount() <= 2);
}

void TestForwardSlashSystemPathNotStamped() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    const edr::ImagePathRoots roots = edr::QueryWindowsImageRoots();
    std::string systemPath = roots.systemRoot;
    std::replace(systemPath.begin(), systemPath.end(), '\\', '/');
    edr::Event event = ProcessStart(1234, nullptr, nullptr, 100000000000ULL);
    if (roots.valid)
        event.fields[edr::field::kImagePath] = systemPath + "/svchost.exe";
    detector.Enrich(event);
    PH_CHECK(HasNoHollowFields(event));
    PH_CHECK(detector.StateCount() == 0);
}

void TestImagePathPolicyUsesInjectedWindowsRoots() {
    for (const char drive : {'C', 'D'}) {
        edr::ImagePathRoots roots;
        roots.valid = true;
        const std::string prefix = std::string(1, drive) + ":\\Windows";
        roots.windowsRoot = prefix;
        roots.systemRoot = prefix + "\\System32";
        roots.syswow64Root = prefix + "\\SysWOW64";
        roots.sysnativeRoot = prefix + "\\Sysnative";
        roots.winsxsRoot = prefix + "\\WinSxS";

        std::string mixed = std::string(1, drive) + ":/WINDOWS/system32/../System32/SvChost.exe";
        const auto system = edr::ClassifyImagePath(mixed, roots);
        PH_CHECK(system.kind == edr::ImagePathKind::kSystem);
        PH_CHECK(system.canonical ==
                 std::string(1, static_cast<char>(drive + 32)) +
                     ":\\windows\\system32\\svchost.exe");

        const auto nonCSystem = edr::ClassifyImagePath(
            prefix + "\\SysWOW64\\svchost.exe", roots);
        PH_CHECK(nonCSystem.kind == edr::ImagePathKind::kSystem);
        const auto wow64Alias = edr::ClassifyImagePath(
            prefix + "\\Sysnative\\svchost.exe", roots);
        PH_CHECK(wow64Alias.kind == edr::ImagePathKind::kSystem);

        const auto outside = edr::ClassifyImagePath(
            prefix + "\\..\\Users\\alice\\svchost.exe", roots);
        PH_CHECK(outside.kind == edr::ImagePathKind::kOutside);
        PH_CHECK(outside.canonical ==
                 std::string(1, static_cast<char>(drive + 32)) +
                     ":\\users\\alice\\svchost.exe");
    }
}

void TestImagePathPolicyUnknownInputsStayUnknown() {
    edr::ImagePathRoots roots;
    roots.valid = true;
    roots.windowsRoot = "D:\\Windows";
    roots.systemRoot = "D:\\Windows\\System32";
    roots.syswow64Root = "D:\\Windows\\SysWOW64";
    roots.sysnativeRoot = "D:\\Windows\\Sysnative";
    roots.winsxsRoot = "D:\\Windows\\WinSxS";

    PH_CHECK(edr::ClassifyImagePath("svchost.exe", roots).kind ==
             edr::ImagePathKind::kUnknown);
    PH_CHECK(edr::ClassifyImagePath("\\Device\\HarddiskVolume2\\Windows\\System32\\svchost.exe",
                                    roots).kind == edr::ImagePathKind::kUnknown);
    PH_CHECK(edr::ClassifyImagePath("D:\\..\\svchost.exe", roots).kind ==
             edr::ImagePathKind::kUnknown);
    const std::string malformedUtf8 =
        std::string("D:\\Users\\") + "\xC3(" + "\\svchost.exe";
    PH_CHECK(edr::ClassifyImagePath(malformedUtf8, roots).kind ==
             edr::ImagePathKind::kUnknown);

    roots.valid = false;
    PH_CHECK(edr::ClassifyImagePath("D:\\Windows\\System32\\svchost.exe",
                                    roots).kind == edr::ImagePathKind::kUnknown);
}

void SetProcessIdentity(edr::Event& event, uint64_t createTime) {
    event.processStartTime100ns = createTime;
    event.processIdentity = std::to_string(event.pid) + "@" +
                            std::to_string(createTime);
}

void TestDedupUsesStrongProcessIdentityAcrossSources() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event first = ProcessStart(1234, "D:\\Users\\alice\\svchost.exe",
                                    nullptr, 100000000000ULL);
    SetProcessIdentity(first, 100);
    first.source = "etw";
    detector.Enrich(first);
    PH_CHECK(HasAllHollowFields(first));

    edr::Event sameInstance = ProcessStart(
        1234, "D:/Users/alice/svchost.exe", nullptr, 100000001000ULL);
    SetProcessIdentity(sameInstance, 100);
    sameInstance.source = "driver";
    detector.Enrich(sameInstance);
    PH_CHECK(HasNoHollowFields(sameInstance));

    edr::Event reusedPid = ProcessStart(
        1234, "D:\\Users\\alice\\svchost.exe", nullptr, 100000002000ULL);
    SetProcessIdentity(reusedPid, 200);
    detector.Enrich(reusedPid);
    PH_CHECK(HasAllHollowFields(reusedPid));
    PH_CHECK(detector.StateCount() == 2);
}

void TestMissingProcessIdentityDoesNotDedupByPidAndPath() {
    edr::ProcessHollowingDetector detector(true, 55, 30, 1024);
    edr::Event first = ProcessStart(1234, "D:\\Users\\alice\\svchost.exe",
                                    nullptr, 100000000000ULL);
    first.processIdentity.clear();
    first.processStartTime100ns = 0;
    detector.Enrich(first);
    PH_CHECK(HasAllHollowFields(first));
    PH_CHECK(detector.StateCount() == 0);

    edr::Event second = ProcessStart(1234, "D:\\Users\\alice\\svchost.exe",
                                     nullptr, 100000001000ULL);
    second.processIdentity.clear();
    second.processStartTime100ns = 0;
    detector.Enrich(second);
    PH_CHECK(HasAllHollowFields(second));
    PH_CHECK(detector.StateCount() == 0);
}

uint64_t CurrentProcessCreateTime() {
    FILETIME create{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &create, &exit, &kernel, &user))
        return 0;
    return (static_cast<uint64_t>(create.dwHighDateTime) << 32) |
           create.dwLowDateTime;
}

void TestProcessImagePathRequiresExactCreateTime() {
    const uint64_t createTime = CurrentProcessCreateTime();
    PH_CHECK(createTime != 0);
    std::string image;
    PH_CHECK(edr::ResolveProcessImagePathForInstance(
        GetCurrentProcessId(), UINT64_MAX, createTime, image));
    PH_CHECK(!image.empty());

    image = "stale";
    PH_CHECK(!edr::ResolveProcessImagePathForInstance(
        GetCurrentProcessId(), UINT64_MAX, createTime + 1, image));
    PH_CHECK(image.empty());
    PH_CHECK(!edr::ResolveProcessImagePathForInstance(
        GetCurrentProcessId(), UINT64_MAX, 0, image));
    PH_CHECK(image.empty());
}

} // namespace

void RunProcessHollowingDetectorTests() {
    TestDisabled();
    TestBasenameOnlyImageSkipped();
    TestSystemDirectoryNotStamped();
    TestStagingPathScoresEighty();
    TestFullImagePathFieldSupersedesBasename();
    TestUnknownDevicePathDoesNotScore();
    TestEtwResolutionFailureDoesNotInventSystemPath();
    TestOutsideSystemDirScoresFiftyFive();
    TestUnusualParentBoostsToSeventyFive();
    TestNonProtectedNameSkipped();
    TestDedupWindow();
    TestCapacityEviction();
    TestForwardSlashSystemPathNotStamped();
    TestImagePathPolicyUsesInjectedWindowsRoots();
    TestImagePathPolicyUnknownInputsStayUnknown();
    TestDedupUsesStrongProcessIdentityAcrossSources();
    TestMissingProcessIdentityDoesNotDedupByPidAndPath();
    TestProcessImagePathRequiresExactCreateTime();
}
