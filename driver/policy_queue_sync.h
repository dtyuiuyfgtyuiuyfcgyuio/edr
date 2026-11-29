/*
 * policy_queue_sync.h - Portable generation-synchronized queue config state.
 *
 * Shared by the kernel driver (policy.c / event_queue.c / ioctl.c) and
 * host-side contract tests (driver_protocol_tests.cpp). Ensures that
 * IOCTL_EDR_SET_POLICY publication and Queue.ConfigMask updates remain on
 * the same committed policy generation even under concurrent or interleaved
 * writer submissions.
 */
#ifndef EDR_POLICY_QUEUE_SYNC_H
#define EDR_POLICY_QUEUE_SYNC_H

#include "edr_ioctl.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _EDR_QUEUE_CONFIG_STATE {
    unsigned int ConfigMask;
    unsigned int Generation;
    unsigned int CommitSequence;
} EDR_QUEUE_CONFIG_STATE;

static __inline void EdrQueueConfigInit(EDR_QUEUE_CONFIG_STATE* State,
                                        unsigned int BootMask)
{
    if (State == 0) {
        return;
    }
    State->ConfigMask = BootMask;
    State->Generation = 1u;
    State->CommitSequence = 1u;
}

/*
 * Commit a validated policy's enable_mask and generation into the queue
 * config state. Rejects stale CommitSequence values (< current) so a late
 * mirror from an older writer can never overwrite a newer committed mask.
 * Returns 1 when applied, 0 when rejected.
 */
static __inline int EdrQueueConfigCommit(EDR_QUEUE_CONFIG_STATE* State,
                                         unsigned int CommitSequence,
                                         unsigned int Generation,
                                         unsigned int EnableMask)
{
    if (State == 0 || CommitSequence == 0u || Generation == 0u ||
        (EnableMask & ~EDR_ENABLE_KNOWN_MASK) != 0u) {
        return 0;
    }
    if (CommitSequence < State->CommitSequence) {
        return 0;
    }
    State->CommitSequence = CommitSequence;
    State->Generation = Generation;
    State->ConfigMask = EnableMask;
    return 1;
}

static __inline int EdrQueueConfigIsEnabled(
    const EDR_QUEUE_CONFIG_STATE* State,
    unsigned int MaskBit)
{
    if (State == 0) {
        return 0;
    }
    return (State->ConfigMask & MaskBit) != 0u ? 1 : 0;
}

#ifdef __cplusplus
}
#endif

#endif /* EDR_POLICY_QUEUE_SYNC_H */
