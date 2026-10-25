/* Production-component tests for LSASS handle snapshot parsing and dedup state. */
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#include "lsass_handle_state.h"

namespace {

void Check(bool condition, const char* expression, int line) {
    if (!condition)
        throw std::runtime_error("LSASS state assertion at line " +
                                 std::to_string(line) + ": " + expression);
}

#define LSASS_CHECK(condition) Check((condition), #condition, __LINE__)

std::vector<unsigned char> Snapshot(
    const std::vector<edr::NativeExtendedHandleEntry>& entries) {
    const size_t length = sizeof(edr::NativeExtendedHandleHeader) +
                          entries.size() * sizeof(edr::NativeExtendedHandleEntry);
    std::vector<unsigned char> bytes(length);
    edr::NativeExtendedHandleHeader header{};
    header.numberOfHandles = entries.size();
    std::memcpy(bytes.data(), &header, sizeof(header));
    if (!entries.empty())
        std::memcpy(bytes.data() + sizeof(header), entries.data(),
                    entries.size() * sizeof(entries.front()));
    return bytes;
}

edr::LsassHandleObservationKey Key(uint64_t sourcePid = 120000,
                                    uint64_t sourceStart = 100,
                                    uint64_t targetPid = 600,
                                    uint64_t targetStart = 50,
                                    uint64_t handle = 0x10020,
                                    uint32_t access = 0x1010) {
    return {sourcePid, sourceStart, targetPid, targetStart, handle, access};
}

using State = edr::LsassHandleObservationState;
using namespace std::chrono_literals;

void TestFullWidthNativePidAndHandle() {
    edr::NativeExtendedHandleEntry entry{};
    entry.uniqueProcessId = 120000;
    entry.handleValue = 0x10020;
    entry.grantedAccess = 0x1010;
    entry.objectTypeIndex = 7;
    const auto bytes = Snapshot({entry});
    std::vector<edr::ExtendedHandleRecord> parsed;
    LSASS_CHECK(edr::ParseExtendedHandleSnapshot(
        bytes.data(), bytes.size(), bytes.size(), 10, parsed));
    LSASS_CHECK(parsed.size() == 1);
    LSASS_CHECK(parsed[0].processId == 120000);
    LSASS_CHECK(parsed[0].handleValue == 0x10020);
    LSASS_CHECK(parsed[0].grantedAccess == 0x1010);
}

void TestSnapshotLengthAndCountValidation() {
    edr::NativeExtendedHandleEntry entry{};
    entry.uniqueProcessId = 123456;
    entry.handleValue = 0x23456;
    const auto valid = Snapshot({entry});
    std::vector<edr::ExtendedHandleRecord> parsed{{1, 2, 3, 4}};

    auto spareCapacity = valid;
    spareCapacity.resize(valid.size() + 128, 0xA5);
    LSASS_CHECK(edr::ParseExtendedHandleSnapshot(
        spareCapacity.data(), valid.size(), spareCapacity.size(), 10, parsed));
    LSASS_CHECK(parsed.size() == 1);

    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        valid.data(), sizeof(edr::NativeExtendedHandleHeader) - 1,
        valid.size(), 10, parsed));
    LSASS_CHECK(parsed.empty());
    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        valid.data(), valid.size() - 1, valid.size(), 10, parsed));
    LSASS_CHECK(parsed.empty());
    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        valid.data(), valid.size(), valid.size() - 1, 10, parsed));
    LSASS_CHECK(parsed.empty());
    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        valid.data(), valid.size() + 1, valid.size(), 10, parsed));
    LSASS_CHECK(parsed.empty());
    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        valid.data(), valid.size(), valid.size(), 0, parsed));

    auto forged = valid;
    edr::NativeExtendedHandleHeader header{};
    std::memcpy(&header, forged.data(), sizeof(header));
    header.numberOfHandles = std::numeric_limits<uintptr_t>::max();
    std::memcpy(forged.data(), &header, sizeof(header));
    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        forged.data(), forged.size(), forged.size(),
        std::numeric_limits<size_t>::max(), parsed));
    LSASS_CHECK(parsed.empty());

    auto trailing = valid;
    trailing.push_back(0);
    LSASS_CHECK(!edr::ParseExtendedHandleSnapshot(
        trailing.data(), trailing.size(), trailing.size(), 10, parsed));
    LSASS_CHECK(parsed.empty());
}

void TestIdentityReuseAndAccessChanges() {
    State state(16, 5s);
    const auto t0 = State::TimePoint{};
    LSASS_CHECK(state.Observe(Key(), t0));
    LSASS_CHECK(!state.Observe(Key(), t0 + 1s));
    LSASS_CHECK(state.StateCount() == 1);

    auto pidReused = Key();
    pidReused.sourceStartTime100ns++;
    LSASS_CHECK(state.Observe(pidReused, t0 + 2s));

    auto accessChanged = Key();
    accessChanged.grantedAccess |= 0x20;
    LSASS_CHECK(state.Observe(accessChanged, t0 + 3s));
    LSASS_CHECK(state.StateCount() == 3);

    auto targetReused = Key();
    targetReused.targetStartTime100ns++;
    LSASS_CHECK(state.Observe(targetReused, t0 + 4s));
    LSASS_CHECK(state.StateCount() == 4);
}

void TestMonotonicExpiryAndUnknownIdentity() {
    State state(8, 2s);
    const auto t0 = State::TimePoint{};
    LSASS_CHECK(state.Observe(Key(), t0));
    LSASS_CHECK(!state.Observe(Key(), t0 + 1s));
    // A suppressed poll does not extend the last-published-time window.
    LSASS_CHECK(state.Observe(Key(), t0 + 2s));
    LSASS_CHECK(!state.Observe(Key(), t0 + 3s));
    LSASS_CHECK(state.Observe(Key(), t0 + 4s));
    LSASS_CHECK(state.StateCount() == 1);

    auto unknown = Key();
    unknown.sourceStartTime100ns = 0;
    LSASS_CHECK(state.Observe(unknown, t0 + 4s));
    LSASS_CHECK(state.Observe(unknown, t0 + 4s));
    LSASS_CHECK(state.StateCount() == 1);

    auto unknownTarget = Key();
    unknownTarget.targetStartTime100ns = 0;
    LSASS_CHECK(state.Observe(unknownTarget, t0 + 4s));
    LSASS_CHECK(state.StateCount() == 1);
}

void TestCapacityEvictsLeastRecentlySeen() {
    State state(2, 30s);
    const auto t0 = State::TimePoint{};
    auto first = Key(1001, 11, 600, 50, 0x10001);
    auto second = Key(1002, 12, 600, 50, 0x10002);
    auto third = Key(1003, 13, 600, 50, 0x10003);

    LSASS_CHECK(state.Observe(first, t0));
    LSASS_CHECK(state.Observe(second, t0 + 1s));
    LSASS_CHECK(!state.Observe(first, t0 + 2s)); // Refresh first's LRU age.
    LSASS_CHECK(state.Observe(third, t0 + 3s));  // Evicts second.
    LSASS_CHECK(state.StateCount() == 2);
    LSASS_CHECK(state.EvictionCount() == 1);
    LSASS_CHECK(state.Observe(second, t0 + 4s));
    LSASS_CHECK(state.StateCount() == 2);
    LSASS_CHECK(state.EvictionCount() == 2);
    LSASS_CHECK(state.Observe(first, t0 + 5s)); // Reinsert evicted first.
    LSASS_CHECK(!state.Observe(second, t0 + 6s));
}

void TestZeroCapacityAndZeroHandleFailOpen() {
    State noCapacity(0, 10s);
    const auto t0 = State::TimePoint{};
    LSASS_CHECK(noCapacity.Observe(Key(), t0));
    LSASS_CHECK(noCapacity.Observe(Key(), t0 + 1s));
    LSASS_CHECK(noCapacity.StateCount() == 0);

    State state(4, 10s);
    auto noHandle = Key();
    noHandle.handleValue = 0;
    LSASS_CHECK(state.Observe(noHandle, t0));
    LSASS_CHECK(state.Observe(noHandle, t0 + 1s));
    LSASS_CHECK(state.StateCount() == 0);
}

} // namespace

void RunLsassSamStateTests() {
    TestFullWidthNativePidAndHandle();
    TestSnapshotLengthAndCountValidation();
    TestIdentityReuseAndAccessChanges();
    TestMonotonicExpiryAndUnknownIdentity();
    TestCapacityEvictsLeastRecentlySeen();
    TestZeroCapacityAndZeroHandleFailOpen();
}

int main() {
    try {
        RunLsassSamStateTests();
        std::cout << "LSASS snapshot/state tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
