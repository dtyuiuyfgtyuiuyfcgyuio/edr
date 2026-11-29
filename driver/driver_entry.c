/*
 * driver_entry.c - DriverEntry / unload topology, CRT intrinsics shims.
 *
 * Topology (PHASE_BC_PLAN.md "Compile-time-exclusive unload ownership"):
 *   - EDR_ENABLE_MINIFILTER == 1 (MINIFILTER/ALL): DriverEntry does not
 *     install a WDM DriverUnload. FilterUnloadCallback owns hot teardown.
 *   - EDR_ENABLE_MINIFILTER == 0 (NONE/WFP): use maintenance reboot.
 *     A void WDM unload callback cannot reject a failed teardown.
 *
 * Startup runs single-threaded at INITIALIZING:
 *   create unpublished device -> init queue, policy, remove lock ->
 *   reserve DOS link while I/O admission is closed -> register producers ->
 *   RUNNING -> clear DO_DEVICE_INITIALIZING last.
 * Any failure rolls back in reverse order.
 */
#include "edrdrv.h"
#include "lifecycle_cleanup.h"
#include <ntiologc.h>

#ifndef EDR_ENABLE_MINIFILTER
#define EDR_ENABLE_MINIFILTER 0
#endif

#ifndef EDR_ENABLE_WFP
#define EDR_ENABLE_WFP 0
#endif

#ifndef EDR_ENABLE_THREAD
#define EDR_ENABLE_THREAD 1
#endif

#ifndef EDR_ENABLE_IMAGE_LOAD
#define EDR_ENABLE_IMAGE_LOAD 1
#endif

#if EDR_ENABLE_MINIFILTER
NTSTATUS EdrMiniFilterStart(_In_ PDRIVER_OBJECT DriverObject,
                            _In_ PEDR_DEVICE_EXTENSION Ext);
NTSTATUS EdrMiniFilterStop(BOOLEAN CalledFromUnload);
#else
NTSTATUS EdrMiniFilterStart(_In_ PDRIVER_OBJECT DriverObject,
                            _In_ PEDR_DEVICE_EXTENSION Ext)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(Ext);
    return STATUS_SUCCESS;
}
NTSTATUS EdrMiniFilterStop(BOOLEAN CalledFromUnload)
{
    UNREFERENCED_PARAMETER(CalledFromUnload);
    return STATUS_SUCCESS;
}
#endif

/*
 * /kernel + /NODEFAULTLIB: the compiler may emit memset/memcpy intrinsics.
 * Provide minimal implementations so linking against ntoskrnl only succeeds.
 */
#pragma function(memset)
void* memset(void* dst, int val, size_t n)
{
    unsigned char* p = (unsigned char*)dst;
    while (n--) {
        *p++ = (unsigned char)val;
    }
    return dst;
}

#pragma function(memcpy)
void* memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

volatile LONG EdrLifecycleState = EDR_STATE_INITIALIZING;

static PEDR_DEVICE_EXTENSION g_DeviceExt;

typedef enum _EDR_DRIVER_ENTRY_STAGE {
    EdrEntryStagePolicy = 1,
    EdrEntryStageCreateDevice = 2,
    EdrEntryStageQueue = 3,
    EdrEntryStageProcNotify = 4,
    EdrEntryStageRegNotify = 5,
    EdrEntryStageObNotify = 6,
    EdrEntryStageThreadNotify = 7,
    EdrEntryStageImageNotify = 8,
    EdrEntryStageWfp = 9,
    EdrEntryStageMinifilter = 10,
    EdrEntryStagePublish = 11,
    EdrEntryStageRollbackCleanup = 12
} EDR_DRIVER_ENTRY_STAGE;

enum {
    EDR_STOP_PROC_NOTIFY = 1u << 0,
    EDR_STOP_REG_NOTIFY = 1u << 1,
    EDR_STOP_OB_NOTIFY = 1u << 2,
    EDR_STOP_THREAD_NOTIFY = 1u << 3,
    EDR_STOP_IMAGE_NOTIFY = 1u << 4,
    EDR_STOP_WFP = 1u << 5,
    EDR_STOP_MINIFILTER = 1u << 6
};

static NTSTATUS EdrStopProcNotify(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrProcNotifyUnregister();
}

static NTSTATUS EdrStopRegNotify(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrRegNotifyUnregister();
}

static NTSTATUS EdrStopObNotify(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrObNotifyUnregister();
}

static NTSTATUS EdrStopThreadNotify(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrThreadNotifyUnregister();
}

static NTSTATUS EdrStopImageNotify(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrImageNotifyStop();
}

static NTSTATUS EdrStopWfp(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrWfpSkeletonUnload();
}

static NTSTATUS EdrStopMinifilter(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    return EdrMiniFilterStop(FALSE);
}

/* Acquisition order is proc, reg, object, thread, image, WFP, filter. */
static const EDR_LIFECYCLE_CLEANUP_STEP g_ProducerStopSteps[] = {
    { EdrStopProcNotify, NULL, EDR_STOP_PROC_NOTIFY },
    { EdrStopRegNotify, NULL, EDR_STOP_REG_NOTIFY },
    { EdrStopObNotify, NULL, EDR_STOP_OB_NOTIFY },
    { EdrStopThreadNotify, NULL, EDR_STOP_THREAD_NOTIFY },
    { EdrStopImageNotify, NULL, EDR_STOP_IMAGE_NOTIFY },
    { EdrStopWfp, NULL, EDR_STOP_WFP },
    { EdrStopMinifilter, NULL, EDR_STOP_MINIFILTER }
};

static const EDR_LIFECYCLE_CLEANUP_STEP g_NonFilterProducerStopSteps[] = {
    { EdrStopProcNotify, NULL, EDR_STOP_PROC_NOTIFY },
    { EdrStopRegNotify, NULL, EDR_STOP_REG_NOTIFY },
    { EdrStopObNotify, NULL, EDR_STOP_OB_NOTIFY },
    { EdrStopThreadNotify, NULL, EDR_STOP_THREAD_NOTIFY },
    { EdrStopImageNotify, NULL, EDR_STOP_IMAGE_NOTIFY },
    { EdrStopWfp, NULL, EDR_STOP_WFP }
};

static BOOLEAN g_RemoveLockDrained;

static EDR_LIFECYCLE_CLEANUP_RESULT EdrStopProducers(VOID)
{
    return EdrRunCleanupReverse(
        g_ProducerStopSteps,
        (unsigned int)(sizeof(g_ProducerStopSteps) /
                       sizeof(g_ProducerStopSteps[0])));
}

static EDR_LIFECYCLE_CLEANUP_RESULT EdrStopNonFilterProducers(VOID)
{
    return EdrRunCleanupReverse(
        g_NonFilterProducerStopSteps,
        (unsigned int)(sizeof(g_NonFilterProducerStopSteps) /
                       sizeof(g_NonFilterProducerStopSteps[0])));
}

/* RegistryPath is used only synchronously from DriverEntry; never retained. */
static VOID EdrWriteStartupState(_In_opt_ PUNICODE_STRING RegistryPath,
                                 _In_ ULONG Stage,
                                 _In_ NTSTATUS StartupStatus)
{
    OBJECT_ATTRIBUTES attributes;
    HANDLE serviceKey = NULL;
    NTSTATUS status;
    UNICODE_STRING stageName;
    UNICODE_STRING statusName;

    if (RegistryPath == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }

    RtlInitUnicodeString(&stageName, L"EdrLastStartupStage");
    RtlInitUnicodeString(&statusName, L"EdrLastStartupStatus");
    InitializeObjectAttributes(&attributes, RegistryPath,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwOpenKey(&serviceKey, KEY_SET_VALUE, &attributes);
    if (!NT_SUCCESS(status)) {
        return;
    }

    (VOID)ZwSetValueKey(serviceKey, &stageName, 0, REG_DWORD,
                        &Stage, sizeof(Stage));
    (VOID)ZwSetValueKey(serviceKey, &statusName, 0, REG_DWORD,
                        &StartupStatus, sizeof(StartupStatus));
    ZwClose(serviceKey);
}

/* DriverEntry runs at PASSIVE_LEVEL. This observation must never replace the
 * primary startup status if allocating the system error-log packet fails. */
static VOID EdrLogDriverEntryFailure(_In_ PDRIVER_OBJECT DriverObject,
                                     _In_opt_ PUNICODE_STRING RegistryPath,
                                     _In_ NTSTATUS FailureStatus,
                                     _In_ EDR_DRIVER_ENTRY_STAGE Stage)
{
    PIO_ERROR_LOG_PACKET packet;

    EdrWriteStartupState(RegistryPath, (ULONG)Stage, FailureStatus);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }

    packet = (PIO_ERROR_LOG_PACKET)IoAllocateErrorLogEntry(
        DriverObject, (UCHAR)sizeof(IO_ERROR_LOG_PACKET));
    if (packet == NULL) {
        return;
    }

    RtlZeroMemory(packet, sizeof(IO_ERROR_LOG_PACKET));
    packet->ErrorCode = IO_ERR_DRIVER_ERROR;
    packet->FinalStatus = FailureStatus;
    packet->UniqueErrorValue = (ULONG)Stage;
    packet->DumpDataSize = sizeof(ULONG);
    packet->DumpData[0] = (ULONG)Stage;
    IoWriteErrorLogEntry(packet);
}

/* Cleanup diagnostics must not replace the startup failure saved above. */
static VOID EdrLogLifecycleFailure(_In_ PDRIVER_OBJECT DriverObject,
                                   _In_ NTSTATUS FailureStatus,
                                   _In_ ULONG FailedMask,
                                   _In_ ULONG AttemptedMask)
{
    PIO_ERROR_LOG_PACKET packet;
    UCHAR packetBytes = (UCHAR)(FIELD_OFFSET(IO_ERROR_LOG_PACKET, DumpData) +
                                2u * sizeof(ULONG));

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return;
    }
    packet = (PIO_ERROR_LOG_PACKET)IoAllocateErrorLogEntry(
        DriverObject, packetBytes);
    if (packet == NULL) {
        return;
    }

    RtlZeroMemory(packet, packetBytes);
    packet->ErrorCode = IO_ERR_DRIVER_ERROR;
    packet->FinalStatus = FailureStatus;
    packet->UniqueErrorValue = EdrEntryStageRollbackCleanup;
    packet->DumpDataSize = 2u * sizeof(ULONG);
    packet->DumpData[0] = FailedMask;
    packet->DumpData[1] = AttemptedMask;
    IoWriteErrorLogEntry(packet);
}

NTSTATUS EdrSetLifecycleState(EDR_LIFETIME_STATE State)
{
    /* Monotonic interlocked write; any reader sees old or new atomically. */
    InterlockedExchange(&EdrLifecycleState, (LONG)State);
    MemoryBarrier();
    return STATUS_SUCCESS;
}

EDR_LIFETIME_STATE EdrGetLifecycleState(void)
{
    return (EDR_LIFETIME_STATE)InterlockedCompareExchange(&EdrLifecycleState,
                                                          0, 0);
}

PEDR_DEVICE_EXTENSION EdrDeviceExtensionFromGlobal(void)
{
    return g_DeviceExt;
}

PDEVICE_OBJECT EdrControlDeviceObject(void)
{
    return g_DeviceExt != NULL ? g_DeviceExt->DeviceObject : NULL;
}

static EDR_LIFECYCLE_CLEANUP_RESULT EdrStartupReverse(_In_ PEDR_DEVICE_EXTENSION Ext)
{
    if (Ext->Published) {
        EdrUnpublishDeviceLink();
        Ext->Published = FALSE;
    }
    return EdrStopProducers();
}

static NTSTATUS EdrDriverEntryCommon(_In_ PDRIVER_OBJECT DriverObject,
                                     _In_opt_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    PEDR_DEVICE_EXTENSION ext = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    /* WDM hot unload is disabled until teardown can be guaranteed. */
    DriverObject->DriverUnload = NULL;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = EdrDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = EdrDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = EdrDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = EdrDispatchDeviceControl;

    EdrWriteStartupState(RegistryPath, 0, STATUS_PENDING);
    status = EdrPolicyInit();
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStagePolicy);
        return status;
    }

    status = EdrCreateDevice(DriverObject, &ext);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageCreateDevice);
        EdrPolicyDestroy();
        return status;
    }
    g_DeviceExt = ext;

    status = EdrQueueInit(&ext->Queue);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageQueue);
        EdrDeleteDevice(DriverObject);
        g_DeviceExt = NULL;
        EdrPolicyDestroy();
        return status;
    }

    EdrSetLifecycleState(EDR_STATE_INITIALIZING);
    /* Reserve the link before any callbacks are registered. The device is
     * still initializing and CREATE also checks RUNNING before admission. */
    status = EdrPublishDeviceLink(ext);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStagePublish);
        goto Rollback;
    }

    /* Process exit callbacks may access protection state immediately. */
    EdrObProtectionInitialize();
    status = EdrProcNotifyRegister(&ext->Queue);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageProcNotify);
        goto Rollback;
    }
    status = EdrRegNotifyRegister(DriverObject, &ext->Queue);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageRegNotify);
        goto Rollback;
    }
    status = EdrObNotifyRegister(&ext->Queue);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageObNotify);
        goto Rollback;
    }
#if EDR_ENABLE_THREAD
    status = EdrThreadNotifyRegister(&ext->Queue);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageThreadNotify);
        goto Rollback;
    }
#endif
#if EDR_ENABLE_IMAGE_LOAD
    status = EdrImageNotifyRegister(&ext->Queue);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageImageNotify);
        goto Rollback;
    }
#endif

    /* Publish the initialized queue before WFP can commit filters that may
     * invoke classify callbacks immediately. Rollback owns clearing it. */
    EdrWfpQueueSet(&ext->Queue);
    status = EdrWfpSkeletonInit(ext->DeviceObject);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageWfp);
        goto Rollback;
    }

    status = EdrMiniFilterStart(DriverObject, ext);
    if (!NT_SUCCESS(status)) {
        EdrLogDriverEntryFailure(DriverObject, RegistryPath, status,
                                 EdrEntryStageMinifilter);
        goto Rollback;
    }

    EdrSetLifecycleState(EDR_STATE_RUNNING);

    /* Final publication operation: clear DO_DEVICE_INITIALIZING last. */
    ext->DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    EdrWriteStartupState(RegistryPath, 12, STATUS_SUCCESS);

    return STATUS_SUCCESS;

Rollback:
    {
        EDR_LIFECYCLE_CLEANUP_RESULT cleanup;

        EdrSetLifecycleState(EDR_STATE_QUIESCING);
        cleanup = EdrStartupReverse(ext);
        if (!EdrCleanupAllowsResourceRelease(cleanup)) {
            /* A failing DriverEntry does not pin this image. Returning here
             * would leave live kernel callback pointers into unloaded code.
             * This invariant violation is terminal: preserve the dump and
             * stop before the loader can invalidate those pointers. Never
             * return success for a partially initialized driver. */
            EdrSetLifecycleState(EDR_STATE_FAIL_STOP);
            EdrLogLifecycleFailure(DriverObject, cleanup.FirstFailure,
                                   cleanup.FailedMask,
                                   cleanup.AttemptedMask);
            KeBugCheckEx(MANUALLY_INITIATED_CRASH,
                          (ULONG_PTR)0x45445201u, /* EDR startup fail-stop */
                          (ULONG_PTR)cleanup.FirstFailure,
                          (ULONG_PTR)cleanup.FailedMask,
                          (ULONG_PTR)status);
        }
    }
    EdrQueueCancelAll(&ext->Queue);
    EdrQueueDestroy(&ext->Queue);
    EdrPolicyDestroy();
    EdrDeleteDevice(DriverObject);
    g_DeviceExt = NULL;
    return status;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject,
                     _In_ PUNICODE_STRING RegistryPath)
{
    return EdrDriverEntryCommon(DriverObject, RegistryPath);
}

/*
 * Minifilter teardown, split so a refused unload leaves FltMgr ownership
 * intact. Startup rollback does not use this open-handle drain path.
 */
NTSTATUS EdrCommonTeardownPrepare(_In_ PDRIVER_OBJECT DriverObject)
{
    PEDR_DEVICE_EXTENSION ext = g_DeviceExt;
    EDR_LIFECYCLE_CLEANUP_RESULT cleanup;

    if (ext == NULL) {
        return STATUS_SUCCESS;
    }

    EdrSetLifecycleState(EDR_STATE_QUIESCING);
    ext->Quiescing = TRUE;
    EdrDeviceOpenLifetimeClose(ext);
    MemoryBarrier();

    EdrUnpublishDeviceLink();
    ext->Published = FALSE;

    /* Wait up to 5s for open control lifetimes to drain. */
    {
        LARGE_INTEGER due;
        NTSTATUS waitStatus;

        while (EdrDeviceOpenLifetimeCount(ext) != 0) {
            due.QuadPart = -5LL * 1000LL * 1000LL * 10LL; /* 5s, 100ns */
            /* Admission is closed, so clear then recheck to pair the event
             * with the final cleanup signal without a zero-to-one race. */
            KeClearEvent(&ext->OpenCountZeroEvent);
            if (EdrDeviceOpenLifetimeCount(ext) == 0) {
                break;
            }
            waitStatus = KeWaitForSingleObject(&ext->OpenCountZeroEvent,
                                               Executive, KernelMode, FALSE,
                                               &due);
            if (waitStatus == STATUS_TIMEOUT &&
                EdrDeviceOpenLifetimeCount(ext) != 0) {
                /* Keep all storage live. In the minifilter topology a
                 * mandatory service-stop still unloads after this callback,
                 * so such an unload must remain release-blocked. */
                EdrSetLifecycleState(EDR_STATE_FAIL_STOP);
                return STATUS_CANCELLED;
            }
            if (!NT_SUCCESS(waitStatus) && waitStatus != STATUS_TIMEOUT) {
                EdrSetLifecycleState(EDR_STATE_FAIL_STOP);
                return waitStatus;
            }
        }
    }

    /* Drain short-lived dispatch/remove-lock acquisitions once. A minifilter
     * can reject a non-mandatory unload after a producer failure and later
     * receive another explicit unload request. */
    if (!g_RemoveLockDrained) {
        IoReleaseRemoveLockAndWait(&ext->RemoveLock, NULL);
        g_RemoveLockDrained = TRUE;
    }

    /* For minifilters, keep the filter registered until every fallible
     * unregister succeeds. The callback returns its error before calling
     * FltUnregisterFilter, allowing non-mandatory unload requests to abort. */
    cleanup = EdrStopNonFilterProducers();
    if (!EdrCleanupAllowsResourceRelease(cleanup)) {
        EdrSetLifecycleState(EDR_STATE_FAIL_STOP);
        EdrLogLifecycleFailure(DriverObject, cleanup.FirstFailure,
                               cleanup.FailedMask, cleanup.AttemptedMask);
        return cleanup.FirstFailure;
    }

    return STATUS_SUCCESS;
}

NTSTATUS EdrCommonTeardownFinish(_In_ PDRIVER_OBJECT DriverObject)
{
    PEDR_DEVICE_EXTENSION ext = g_DeviceExt;

    if (ext == NULL) {
        return STATUS_SUCCESS;
    }

    /* Caller proves the minifilter was unregistered, or this is the WDM
     * topology with an inert minifilter stub. Cancel pending FETCH IRPs only
     * after every producer has been removed and drained. */
    EdrQueueCancelAll(&ext->Queue);
    EdrQueueDestroy(&ext->Queue);

    EdrPolicyDestroy();
    EdrDeleteDevice(DriverObject);
    g_DeviceExt = NULL;
    EdrSetLifecycleState(EDR_STATE_STOPPED);
    return STATUS_SUCCESS;
}
