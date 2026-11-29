/*
 * lifecycle_cleanup.h - Shared, injectable reverse cleanup algorithm.
 *
 * This header is intentionally independent of driver globals so the native
 * contract test can invoke the exact algorithm used by production with fake
 * unregister callbacks. Production builds bind EDR_LIFECYCLE_STATUS to
 * NTSTATUS; the host test binds it to an equally-sized signed status type.
 */
#ifndef EDR_LIFECYCLE_CLEANUP_H
#define EDR_LIFECYCLE_CLEANUP_H

#if defined(EDR_LIFECYCLE_PORTABLE_TEST)
#include <stdint.h>
typedef int32_t EDR_LIFECYCLE_STATUS;
typedef int32_t EDR_LIFECYCLE_WORD;
#else
#include <ntddk.h>
typedef NTSTATUS EDR_LIFECYCLE_STATUS;
typedef LONG EDR_LIFECYCLE_WORD;
#endif

typedef EDR_LIFECYCLE_STATUS (*EDR_LIFECYCLE_CLEANUP_ROUTINE)(void* Context);

typedef struct _EDR_LIFECYCLE_CLEANUP_STEP {
    EDR_LIFECYCLE_CLEANUP_ROUTINE Routine;
    void* Context;
    unsigned int Bit;
} EDR_LIFECYCLE_CLEANUP_STEP;

typedef struct _EDR_LIFECYCLE_CLEANUP_RESULT {
    EDR_LIFECYCLE_STATUS FirstFailure;
    unsigned int AttemptedMask;
    unsigned int FailedMask;
} EDR_LIFECYCLE_CLEANUP_RESULT;

typedef EDR_LIFECYCLE_WORD (*EDR_LIFECYCLE_COMPARE_EXCHANGE)(
    volatile EDR_LIFECYCLE_WORD* Target,
    EDR_LIFECYCLE_WORD Exchange,
    EDR_LIFECYCLE_WORD Comparand);

#define EDR_LIFECYCLE_OPEN_CLOSED_MASK ((unsigned int)0x80000000u)
#define EDR_LIFECYCLE_OPEN_COUNT_MASK  ((unsigned int)0x7fffffffu)

/*
 * The high bit closes admission atomically with respect to CREATE. A close
 * that wins the CAS prevents new open lifetimes; an acquire that wins first
 * is included in the count observed by teardown. The compare-exchange hook
 * lets the native contract test exercise these exact production helpers.
 * Returns one for acquired, zero for closed admission, and minus one if the
 * representable open-lifetime count is exhausted.
 */
static __inline int
EdrOpenLifetimeTryAcquire(volatile EDR_LIFECYCLE_WORD* State,
                          EDR_LIFECYCLE_COMPARE_EXCHANGE CompareExchange)
{
    EDR_LIFECYCLE_WORD observed = CompareExchange(State, 0, 0);

    for (;;) {
        unsigned int bits = (unsigned int)observed;
        unsigned int count = bits & EDR_LIFECYCLE_OPEN_COUNT_MASK;
        EDR_LIFECYCLE_WORD desired;
        EDR_LIFECYCLE_WORD actual;

        if ((bits & EDR_LIFECYCLE_OPEN_CLOSED_MASK) != 0) {
            return 0;
        }
        if (count == EDR_LIFECYCLE_OPEN_COUNT_MASK) {
            return -1;
        }
        desired = (EDR_LIFECYCLE_WORD)(bits + 1u);
        actual = CompareExchange(State, desired, observed);
        if (actual == observed) {
            return 1;
        }
        observed = actual;
    }
}

static __inline void
EdrOpenLifetimeClose(volatile EDR_LIFECYCLE_WORD* State,
                     EDR_LIFECYCLE_COMPARE_EXCHANGE CompareExchange)
{
    EDR_LIFECYCLE_WORD observed = CompareExchange(State, 0, 0);

    while (((unsigned int)observed & EDR_LIFECYCLE_OPEN_CLOSED_MASK) == 0) {
        EDR_LIFECYCLE_WORD desired = (EDR_LIFECYCLE_WORD)(
            (unsigned int)observed | EDR_LIFECYCLE_OPEN_CLOSED_MASK);
        EDR_LIFECYCLE_WORD actual = CompareExchange(State, desired, observed);
        if (actual == observed) {
            return;
        }
        observed = actual;
    }
}

static __inline unsigned int
EdrOpenLifetimeCount(volatile EDR_LIFECYCLE_WORD* State,
                     EDR_LIFECYCLE_COMPARE_EXCHANGE CompareExchange)
{
    return (unsigned int)CompareExchange(State, 0, 0) &
           EDR_LIFECYCLE_OPEN_COUNT_MASK;
}

static __inline int
EdrOpenLifetimeRelease(volatile EDR_LIFECYCLE_WORD* State,
                       EDR_LIFECYCLE_COMPARE_EXCHANGE CompareExchange,
                       unsigned int* RemainingCount)
{
    EDR_LIFECYCLE_WORD observed = CompareExchange(State, 0, 0);

    for (;;) {
        unsigned int bits = (unsigned int)observed;
        unsigned int count = bits & EDR_LIFECYCLE_OPEN_COUNT_MASK;
        EDR_LIFECYCLE_WORD desired;
        EDR_LIFECYCLE_WORD actual;

        if (count == 0) {
            return 0;
        }
        desired = (EDR_LIFECYCLE_WORD)(bits - 1u);
        actual = CompareExchange(State, desired, observed);
        if (actual == observed) {
            *RemainingCount = count - 1u;
            return 1;
        }
        observed = actual;
    }
}

/*
 * Run every cleanup action once in reverse acquisition order. Continue after
 * errors so independent producers still get revoked, while preserving the
 * first failure and the exact set that did not prove revocation.
 * NT_SUCCESS semantics are preserved: warning statuses are successful.
 */
static __inline EDR_LIFECYCLE_CLEANUP_RESULT
EdrRunCleanupReverse(const EDR_LIFECYCLE_CLEANUP_STEP* Steps,
                     unsigned int StepCount)
{
    EDR_LIFECYCLE_CLEANUP_RESULT result;
    unsigned int index;

    result.FirstFailure = (EDR_LIFECYCLE_STATUS)0;
    result.AttemptedMask = 0;
    result.FailedMask = 0;

    for (index = StepCount; index != 0; --index) {
        const EDR_LIFECYCLE_CLEANUP_STEP* step = &Steps[index - 1];
        EDR_LIFECYCLE_STATUS status = step->Routine(step->Context);

        result.AttemptedMask |= step->Bit;
        if (status < 0) {
            if (result.FirstFailure >= 0) {
                result.FirstFailure = status;
            }
            result.FailedMask |= step->Bit;
        }
    }
    return result;
}

static __inline int
EdrCleanupAllowsResourceRelease(EDR_LIFECYCLE_CLEANUP_RESULT Result)
{
    return Result.FailedMask == 0;
}

#endif /* EDR_LIFECYCLE_CLEANUP_H */
