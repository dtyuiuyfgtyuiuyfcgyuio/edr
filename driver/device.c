/*
 * device.c - Secured device object + symbolic link + control-file lifetime.
 *
 * SDDL "D:P(A;;GA;;;SY)(A;;GA;;;BA)": only LocalSystem and Builtin
 * Administrators may open the device (generic-all). No Everyone access.
 *
 * Publication order (PHASE_BC_PLAN.md "Device, queue, and callback
 * ownership"): the device is created with DO_DEVICE_INITIALIZING still set
 * and NO DOS link; the link is created only after RUNNING, and
 * DO_DEVICE_INITIALIZING is cleared last. CREATE rejects QUIESCING.
 *
 * Control-file lifetime: every successful CREATE owns one long-lived
 * lifetime, marked on the FILE_OBJECT (driver-owned FsContext sentinel) and
 * counted in OpenCount. IRP_MJ_CLEANUP releases it exactly once; CLOSE
 * never does. Teardown closes admission, clears OpenCountZeroEvent, then
 * checks the count before waiting for the final cleanup signal.
 */
#include "edrdrv.h"
#include "lifecycle_cleanup.h"

#include <wdmsec.h> /* IoCreateDeviceSecure (link wdmsec.lib) */

static const WCHAR EdrSddl[] =
    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";

#define EDR_FILE_SENTINEL ((PVOID)(ULONG_PTR)0xEDD1CE71)

static EDR_LIFECYCLE_WORD EdrOpenCountCompareExchange(
    volatile EDR_LIFECYCLE_WORD* Target,
    EDR_LIFECYCLE_WORD Exchange,
    EDR_LIFECYCLE_WORD Comparand)
{
    return (EDR_LIFECYCLE_WORD)InterlockedCompareExchange(
        (volatile LONG*)Target, (LONG)Exchange, (LONG)Comparand);
}

NTSTATUS EdrCreateDevice(_In_ PDRIVER_OBJECT DriverObject,
                         _Outptr_ PEDR_DEVICE_EXTENSION* Ext)
{
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING sddl;
    PDEVICE_OBJECT deviceObject = NULL;
    PEDR_DEVICE_EXTENSION ext;

    *Ext = NULL;
    RtlInitUnicodeString(&deviceName, EDR_DEVICE_NAME_W);
    RtlInitUnicodeString(&sddl, EdrSddl);

    status = IoCreateDeviceSecure(DriverObject,
                                  sizeof(EDR_DEVICE_EXTENSION),
                                  &deviceName,
                                  FILE_DEVICE_UNKNOWN,
                                  FILE_DEVICE_SECURE_OPEN,
                                  FALSE,
                                  &sddl,
                                  NULL,
                                  &deviceObject);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* DO_DEVICE_INITIALIZING remains set until final publication. */
    deviceObject->Flags |= DO_BUFFERED_IO;

    ext = (PEDR_DEVICE_EXTENSION)deviceObject->DeviceExtension;
    ext->DeviceObject = deviceObject;
    ext->Published = FALSE;
    ext->Quiescing = FALSE;
    ext->OpenCount = 0;
    IoInitializeRemoveLock(&ext->RemoveLock, EDR_POOL_TAG, 1, 0);
    KeInitializeEvent(&ext->OpenCountZeroEvent, NotificationEvent, TRUE);

    *Ext = ext;
    return STATUS_SUCCESS;
}

NTSTATUS EdrPublishDeviceLink(_In_ PEDR_DEVICE_EXTENSION Ext)
{
    UNICODE_STRING symLink;
    UNICODE_STRING deviceName;
    NTSTATUS status;

    if (Ext == NULL || Ext->Published) {
        return STATUS_SUCCESS;
    }
    RtlInitUnicodeString(&symLink, EDR_SYMLINK_NAME_W);
    RtlInitUnicodeString(&deviceName, EDR_DEVICE_NAME_W);
    status = IoCreateSymbolicLink(&symLink, &deviceName);
    if (NT_SUCCESS(status)) {
        Ext->Published = TRUE;
    }
    return status;
}

VOID EdrUnpublishDeviceLink(VOID)
{
    UNICODE_STRING symLink;

    RtlInitUnicodeString(&symLink, EDR_SYMLINK_NAME_W);
    IoDeleteSymbolicLink(&symLink);
}

BOOLEAN EdrIsDevicePublished(VOID)
{
    /* The single device is reachable through the driver's DeviceObject. */
    return TRUE;
}

/*
 * Open-lifetime acquire. Called by IRP_MJ_CREATE after the IRP passed the
 * RUNNING/published/quiescing gate, while holding the RemoveLock short-lived
 * acquisition. Marks the file object and increments OpenCount unless the
 * atomic teardown gate has closed. Returns failure when admission is closed.
 */
NTSTATUS EdrDeviceOpenLifetimeAcquire(_In_ PEDR_DEVICE_EXTENSION Ext,
                                      _In_ PFILE_OBJECT FileObject)
{
    int acquireResult;

    if (FileObject->FsContext == EDR_FILE_SENTINEL) {
        return STATUS_SUCCESS;
    }
    acquireResult = EdrOpenLifetimeTryAcquire(&Ext->OpenCount,
                                               EdrOpenCountCompareExchange);
    if (acquireResult == 0) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (acquireResult < 0) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    FileObject->FsContext = EDR_FILE_SENTINEL;
    return STATUS_SUCCESS;
}

VOID EdrDeviceOpenLifetimeRelease(_In_ PEDR_DEVICE_EXTENSION Ext,
                                  _In_ PFILE_OBJECT FileObject)
{
    if (FileObject->FsContext != EDR_FILE_SENTINEL) {
        return; /* no lifetime owned by this file object */
    }
    FileObject->FsContext = NULL;
    {
        unsigned int remainingCount;
        if (EdrOpenLifetimeRelease(&Ext->OpenCount,
                                   EdrOpenCountCompareExchange,
                                   &remainingCount) && remainingCount == 0) {
            KeSetEvent(&Ext->OpenCountZeroEvent, IO_NO_INCREMENT, FALSE);
        }
    }
}

VOID EdrDeviceOpenLifetimeClose(_In_ PEDR_DEVICE_EXTENSION Ext)
{
    EdrOpenLifetimeClose(&Ext->OpenCount, EdrOpenCountCompareExchange);
}

ULONG EdrDeviceOpenLifetimeCount(_In_ PEDR_DEVICE_EXTENSION Ext)
{
    return (ULONG)EdrOpenLifetimeCount(&Ext->OpenCount,
                                       EdrOpenCountCompareExchange);
}

VOID EdrDeleteDevice(_In_ PDRIVER_OBJECT DriverObject)
{
    if (DriverObject->DeviceObject != NULL) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}
