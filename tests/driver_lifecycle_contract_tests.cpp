/*
 * Driver lifecycle contract tests.
 *
 * These tests invoke the same reverse-cleanup routine used by driver_entry.c
 * and inject the unregister callbacks/statuses directly. They do not pretend
 * to emulate Windows DDI drain behavior or prove that a VOID WDM unload or a
 * mandatory minifilter unload can be vetoed; those remain release blockers.
 */
#define EDR_LIFECYCLE_PORTABLE_TEST 1
#include "../driver/lifecycle_cleanup.h"
#include "../driver/protected_access.h"

#include <stdexcept>
#include <string>
#include <vector>

namespace {

struct FakeUnregister {
    int id;
    EDR_LIFECYCLE_STATUS status;
    std::vector<int>* order;
};

static EDR_LIFECYCLE_WORD FakeCompareExchange(
    volatile EDR_LIFECYCLE_WORD* target,
    EDR_LIFECYCLE_WORD exchange,
    EDR_LIFECYCLE_WORD comparand) {
    const EDR_LIFECYCLE_WORD observed = *target;
    if (observed == comparand) {
        *target = exchange;
    }
    return observed;
}

static EDR_LIFECYCLE_STATUS InjectUnregister(void* context) {
    FakeUnregister* callback = static_cast<FakeUnregister*>(context);
    callback->order->push_back(callback->id);
    return callback->status;
}

static void Expect(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(std::string("driver lifecycle contract: ") +
                                 message);
    }
}

} // namespace

void RunDriverLifecycleContractTests() {
    const unsigned int processAccess = 0x001fffffu;
    const unsigned int threadAccess = 0x001fffffu;
    Expect(EdrProtectedAccessMask(processAccess, 1, 1, 0, 1) == processAccess,
           "kernel process handles retain PROCESS_TERMINATE access");
    Expect(EdrProtectedAccessMask(threadAccess, 1, 1, 0, 0) == threadAccess,
           "kernel thread handles retain THREAD_TERMINATE access");
    Expect(EdrProtectedAccessMask(processAccess, 1, 0, 1, 1) == processAccess,
           "the protected process retains termination access to itself");
    Expect(EdrProtectedAccessMask(threadAccess, 1, 0, 1, 0) == threadAccess,
           "threads in the protected process retain termination access");
    Expect(EdrProtectedAccessMask(processAccess, 1, 0, 0, 1) ==
               (processAccess & ~EDR_PROCESS_TERMINATE_ACCESS),
           "other processes lose process termination access");
    Expect(EdrProtectedAccessMask(threadAccess, 1, 0, 0, 0) ==
               (threadAccess & ~EDR_THREAD_TERMINATE_ACCESS),
           "other processes lose protected thread termination access");
    Expect(EdrProtectedAccessMask(processAccess, 0, 0, 0, 1) == processAccess,
           "unrelated processes retain their access rights");

    std::vector<int> order;
    FakeUnregister proc{1, 0, &order};
    FakeUnregister registry{2, static_cast<EDR_LIFECYCLE_STATUS>(-41), &order};
    FakeUnregister object{3, static_cast<EDR_LIFECYCLE_STATUS>(-73), &order};
    FakeUnregister thread{4, 0, &order};
    FakeUnregister image{5, 0, &order};
    FakeUnregister wfp{6, static_cast<EDR_LIFECYCLE_STATUS>(-89), &order};
    FakeUnregister minifilter{7, 0, &order};
    const EDR_LIFECYCLE_CLEANUP_STEP steps[] = {
        {InjectUnregister, &proc, 1u << 0},
        {InjectUnregister, &registry, 1u << 1},
        {InjectUnregister, &object, 1u << 2},
        {InjectUnregister, &thread, 1u << 3},
        {InjectUnregister, &image, 1u << 4},
        {InjectUnregister, &wfp, 1u << 5},
        {InjectUnregister, &minifilter, 1u << 6}
    };

    const EDR_LIFECYCLE_CLEANUP_RESULT failed =
        EdrRunCleanupReverse(steps, 7);
    Expect(order == std::vector<int>({7, 6, 5, 4, 3, 2, 1}),
           "all unregister callbacks run in reverse acquisition order");
    Expect(failed.FirstFailure == static_cast<EDR_LIFECYCLE_STATUS>(-89),
           "first cleanup failure follows reverse execution order");
    Expect(failed.AttemptedMask == 0x7fu,
           "attempt mask includes callbacks after an earlier failure");
    Expect(failed.FailedMask == ((1u << 1) | (1u << 2) | (1u << 5)),
           "failed mask retains each producer whose revocation failed");
    Expect(!EdrCleanupAllowsResourceRelease(failed),
           "queue and dependent resources stay live after any unregister failure");

    order.clear();
    registry.status = 1; /* NT_SUCCESS warning status. */
    object.status = 0;
    wfp.status = 0;
    const EDR_LIFECYCLE_CLEANUP_RESULT clean =
        EdrRunCleanupReverse(steps, 7);
    Expect(order == std::vector<int>({7, 6, 5, 4, 3, 2, 1}),
           "successful retry still visits every owned producer");
    Expect(clean.FirstFailure == 0 && clean.FailedMask == 0,
           "NT_SUCCESS warning statuses do not block resource release");
    Expect(EdrCleanupAllowsResourceRelease(clean),
           "resources may be released after all callbacks report success");

    order.clear();
    EdrRunCleanupReverse(steps, 6); /* WDM unload / minifilter preflight. */
    Expect(order == std::vector<int>({6, 5, 4, 3, 2, 1}),
           "WDM and minifilter preflight omit only the filter-owned step");

    volatile EDR_LIFECYCLE_WORD openState = 0;
    unsigned int remainingCount = 99;
    Expect(EdrOpenLifetimeTryAcquire(&openState, FakeCompareExchange),
           "first open lifetime atomically enters the teardown count");
    EdrOpenLifetimeClose(&openState, FakeCompareExchange);
    Expect(EdrOpenLifetimeCount(&openState, FakeCompareExchange) == 1,
           "teardown observes an open acquired before the close gate");
    Expect(EdrOpenLifetimeTryAcquire(&openState, FakeCompareExchange) == 0,
           "close gate rejects a CREATE that races after teardown begins");
    Expect(EdrOpenLifetimeRelease(&openState, FakeCompareExchange,
                                  &remainingCount) && remainingCount == 0,
           "cleanup releases a counted open after the close gate is set");
    Expect(EdrOpenLifetimeCount(&openState, FakeCompareExchange) == 0 &&
           EdrOpenLifetimeTryAcquire(&openState, FakeCompareExchange) == 0,
           "closed zero-count state stays closed after the last cleanup");
}
