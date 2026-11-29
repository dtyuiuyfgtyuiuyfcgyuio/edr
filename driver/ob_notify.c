/*
 * ob_notify.c - Process/thread handle open monitoring via ObRegisterCallbacks.
 *
 * Registers pre-operation callbacks for PsProcessType and PsThreadType.
 * On each handle create (OB_OPERATION_HANDLE_CREATE) the callback emits an
 * EDR_EVT_HANDLE_OPEN event with:
 *   - TARGET_PID (u32): the target process or thread ID
 *   - ACCESS_MASK (u32): the desired access mask
 *   - OBJECT_TYPE (u8): 0 = process, 1 = thread
 *
 * The callback runs at PASSIVE_LEVEL, is non-paged, and uses only bounded
 * stack copies. No allocation is performed in the callback path.
 *
 * ObRegisterCallbacks is called exactly once with two operation registrations
 * (process + thread) under a single altitude. Windows 8.1+ is required;
 * this driver targets Windows 10 1607 (RS1), so the API is available.
 */
#include <ntifs.h>
#include "edrdrv.h"
#include "protected_access.h"

/* Object type pointers imported through the WDK declarations. */
static POBJECT_TYPE* g_PsProcessType = NULL;
static POBJECT_TYPE* g_PsThreadType = NULL;

static PVOID g_ObRegistrationHandle = NULL;
static EDR_QUEUE* g_ObQueue;
static WCHAR g_ObAltitude[] = L"360000";
static volatile PEPROCESS g_ProtectedProcess = NULL;
static KSPIN_LOCK g_ProtectedProcessLock;

VOID EdrObProtectionInitialize(VOID)
{
    KeInitializeSpinLock(&g_ProtectedProcessLock);
}

static BOOLEAN EdrCurrentProcessIsSystem(VOID)
{
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    __declspec(align(4)) UCHAR systemSidStorage[SECURITY_MAX_SID_SIZE];
    PSID systemSid = (PSID)systemSidStorage;
    BOOLEAN isSystem = FALSE;

    token = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (token == NULL) return FALSE;
    if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser,
                                            (PVOID*)&user)) && user != NULL &&
        NT_SUCCESS(RtlInitializeSid(systemSid, &ntAuthority, 1))) {
        *RtlSubAuthoritySid(systemSid, 0) = SECURITY_LOCAL_SYSTEM_RID;
        isSystem = RtlEqualSid(user->User.Sid, systemSid);
    }
    if (user != NULL) ExFreePool(user);
    PsDereferencePrimaryToken(token);
    return isSystem;
}

/*
 * Pre-operation callback: captures process/thread handle OPEN operations.
 * Emits HANDLE_OPEN telemetry when the OBJECT_HANDLE config bit is set.
 */
static OB_PREOP_CALLBACK_STATUS
EdrObPreHandleCreate(_In_ PVOID RegistrationContext,
                     _In_ POB_PRE_OPERATION_INFORMATION OperationInfo)
{
    EDR_EVENT_HEADER hdr;
    EDR_TLV_HEADER tlv;
    UCHAR payload[EDR_SLOT_SIZE - sizeof(EDR_EVENT_HEADER)];
    ULONG payloadBytes = 0;
    ULONG targetPid = 0;
    ULONG accessMask = 0;
    UCHAR objectType = 0;
    HANDLE pid;

    UNREFERENCED_PARAMETER(RegistrationContext);

    /* Protection applies to CREATE and DUPLICATE independently of telemetry. */
    if (OperationInfo->Parameters != NULL &&
        (OperationInfo->ObjectType == *g_PsProcessType ||
         OperationInfo->ObjectType == *g_PsThreadType)) {
        PEPROCESS targetProcess = NULL;
        ACCESS_MASK* desiredAccess = NULL;
        PEPROCESS protectedProcess;
        KIRQL oldIrql;
        BOOLEAN targetIsProtected = FALSE;
        if (OperationInfo->Operation == OB_OPERATION_HANDLE_CREATE) {
            desiredAccess = &OperationInfo->Parameters->CreateHandleInformation.DesiredAccess;
        } else if (OperationInfo->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
            desiredAccess = &OperationInfo->Parameters->DuplicateHandleInformation.DesiredAccess;
        }
        if (desiredAccess != NULL) {
            if (OperationInfo->ObjectType == *g_PsProcessType) {
                targetProcess = (PEPROCESS)OperationInfo->Object;
            } else {
                targetProcess = IoThreadToProcess((PETHREAD)OperationInfo->Object);
            }
            KeAcquireSpinLock(&g_ProtectedProcessLock, &oldIrql);
            protectedProcess = (PEPROCESS)g_ProtectedProcess;
            targetIsProtected = targetProcess != NULL &&
                                targetProcess == protectedProcess;
            KeReleaseSpinLock(&g_ProtectedProcessLock, oldIrql);
            /* SCM stop controls remain available to administrators; this
             * blocks direct user-mode process/thread termination handles. */
            *desiredAccess = (ACCESS_MASK)EdrProtectedAccessMask(
                *desiredAccess, targetIsProtected,
                OperationInfo->KernelHandle,
                PsGetCurrentProcess() == targetProcess,
                OperationInfo->ObjectType == *g_PsProcessType);
        }
    }

    if (g_ObQueue == NULL ||
        !EdrQueueIsEnabled(g_ObQueue, EDR_ENABLE_OBJECT_HANDLE)) {
        return OB_PREOP_SUCCESS;
    }

    /* Existing telemetry only reports handle CREATE operations. */
    if (OperationInfo->Operation != OB_OPERATION_HANDLE_CREATE) {
        return OB_PREOP_SUCCESS;
    }

    /* Determine object type and extract target PID. */
    if (OperationInfo->ObjectType == *g_PsProcessType) {
        PEPROCESS proc = (PEPROCESS)OperationInfo->Object;
        if (proc == NULL) {
            return OB_PREOP_SUCCESS;
        }
        pid = PsGetProcessId(proc);
        if (pid == NULL) {
            return OB_PREOP_SUCCESS;
        }
        targetPid = (ULONG)(ULONG_PTR)pid;
        objectType = 0; /* process */
    } else if (OperationInfo->ObjectType == *g_PsThreadType) {
        PETHREAD thread = (PETHREAD)OperationInfo->Object;
        if (thread == NULL) {
            return OB_PREOP_SUCCESS;
        }
        pid = PsGetThreadProcessId(thread);
        if (pid == NULL) {
            return OB_PREOP_SUCCESS;
        }
        targetPid = (ULONG)(ULONG_PTR)pid;
        objectType = 1; /* thread */
    } else {
        return OB_PREOP_SUCCESS;
    }

    /* Extract the desired access mask from the handle create parameters. */
    if (OperationInfo->Parameters == NULL) return OB_PREOP_SUCCESS;
    accessMask = OperationInfo->Parameters->CreateHandleInformation.DesiredAccess;

    /* Build the event: header + TLV payload. */
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = EDR_EVENT_MAGIC;
    hdr.version = (unsigned short)EDR_EVENT_VERSION;
    hdr.type = (unsigned short)EDR_EVT_HANDLE_OPEN;
    KeQuerySystemTime((PLARGE_INTEGER)&hdr.ts_100ns);
    hdr.pid = (unsigned int)(ULONG_PTR)PsGetCurrentProcessId();

    /* TARGET_PID (u32, tag 13). */
    tlv.tag = EDR_TAG_TARGET_PID;
    tlv.len = sizeof(ULONG);
    memcpy(payload + payloadBytes, &tlv, sizeof(tlv));
    payloadBytes += (ULONG)sizeof(tlv);
    memcpy(payload + payloadBytes, &targetPid, sizeof(targetPid));
    payloadBytes += (ULONG)sizeof(targetPid);

    /* ACCESS_MASK (u32, tag 14). */
    tlv.tag = EDR_TAG_ACCESS_MASK;
    tlv.len = sizeof(ULONG);
    memcpy(payload + payloadBytes, &tlv, sizeof(tlv));
    payloadBytes += (ULONG)sizeof(tlv);
    memcpy(payload + payloadBytes, &accessMask, sizeof(accessMask));
    payloadBytes += (ULONG)sizeof(accessMask);

    /* OBJECT_TYPE (u8, tag 15). */
    tlv.tag = EDR_TAG_OBJECT_TYPE;
    tlv.len = sizeof(UCHAR);
    memcpy(payload + payloadBytes, &tlv, sizeof(tlv));
    payloadBytes += (ULONG)sizeof(tlv);
    memcpy(payload + payloadBytes, &objectType, sizeof(objectType));
    payloadBytes += (ULONG)sizeof(objectType);

    EdrQueuePush(g_ObQueue, &hdr, payload, payloadBytes);
    return OB_PREOP_SUCCESS;
}

NTSTATUS EdrObNotifyRegister(_In_ EDR_QUEUE* Q)
{
    OB_CALLBACK_REGISTRATION obReg;
    OB_OPERATION_REGISTRATION opRegs[2];
    UNICODE_STRING altitude;
    NTSTATUS status;

    if (g_ObRegistrationHandle != NULL || g_ObQueue != NULL) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    g_ObRegistrationHandle = NULL;
    g_ObQueue = Q;

    g_PsProcessType = PsProcessType;
    g_PsThreadType = PsThreadType;
    if (g_PsProcessType == NULL || g_PsThreadType == NULL ||
        *g_PsProcessType == NULL || *g_PsThreadType == NULL) {
        g_ObQueue = NULL;
        return STATUS_NOT_SUPPORTED;
    }

    /* Single ObRegisterCallbacks call with two operation entries. */
    RtlInitUnicodeString(&altitude, g_ObAltitude);
    memset(&obReg, 0, sizeof(obReg));
    obReg.Version = OB_FLT_REGISTRATION_VERSION;
    obReg.OperationRegistrationCount = 2;
    obReg.Altitude = altitude;
    obReg.RegistrationContext = NULL;
    obReg.OperationRegistration = opRegs;

    /* Process handle create. */
    opRegs[0].ObjectType = g_PsProcessType;
    opRegs[0].Operations = OB_OPERATION_HANDLE_CREATE |
                           OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[0].PreOperation = EdrObPreHandleCreate;
    opRegs[0].PostOperation = NULL;

    /* Thread handle create (reports the owning process PID). */
    opRegs[1].ObjectType = g_PsThreadType;
    opRegs[1].Operations = OB_OPERATION_HANDLE_CREATE |
                           OB_OPERATION_HANDLE_DUPLICATE;
    opRegs[1].PreOperation = EdrObPreHandleCreate;
    opRegs[1].PostOperation = NULL;

    status = ObRegisterCallbacks(&obReg, &g_ObRegistrationHandle);
    if (!NT_SUCCESS(status)) {
        g_ObQueue = NULL;
    }
    return status;
}

NTSTATUS EdrObProtectCurrentProcess(VOID)
{
    PEPROCESS process;
    PEPROCESS previous;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !EdrCurrentProcessIsSystem())
        return STATUS_ACCESS_DENIED;
    if (g_ObRegistrationHandle == NULL) return STATUS_DEVICE_NOT_READY;
    process = PsGetCurrentProcess();
    ObReferenceObject(process);
    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_ProtectedProcessLock, &oldIrql);
        previous = (PEPROCESS)g_ProtectedProcess;
        if (previous == NULL) g_ProtectedProcess = process;
        KeReleaseSpinLock(&g_ProtectedProcessLock, oldIrql);
    }
    if (previous != NULL) {
        ObDereferenceObject(process);
        return previous == process ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
    }
    return STATUS_SUCCESS;
}

VOID EdrObUnprotectProcess(_In_ PEPROCESS Process)
{
    PEPROCESS previous;
    KIRQL oldIrql;
    if (Process == NULL) return;
    KeAcquireSpinLock(&g_ProtectedProcessLock, &oldIrql);
    previous = (PEPROCESS)g_ProtectedProcess;
    if (previous == Process) g_ProtectedProcess = NULL;
    KeReleaseSpinLock(&g_ProtectedProcessLock, oldIrql);
    if (previous == Process) ObDereferenceObject(previous);
}

BOOLEAN EdrObIsCurrentProcessProtected(VOID)
{
    BOOLEAN protected;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProtectedProcessLock, &oldIrql);
    protected = g_ProtectedProcess == PsGetCurrentProcess();
    KeReleaseSpinLock(&g_ProtectedProcessLock, oldIrql);
    return protected;
}

BOOLEAN EdrObCallbacksRegistered(VOID)
{
    return g_ObRegistrationHandle != NULL;
}

NTSTATUS EdrObNotifyUnregister(VOID)
{
    if (g_ObRegistrationHandle != NULL) {
        ObUnRegisterCallbacks(g_ObRegistrationHandle);
        g_ObRegistrationHandle = NULL;
    }
    if (g_ProtectedProcess != NULL) {
        PEPROCESS protectedProcess;
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_ProtectedProcessLock, &oldIrql);
        protectedProcess = (PEPROCESS)g_ProtectedProcess;
        g_ProtectedProcess = NULL;
        KeReleaseSpinLock(&g_ProtectedProcessLock, oldIrql);
        if (protectedProcess != NULL) ObDereferenceObject(protectedProcess);
    }
    /* ObUnRegisterCallbacks is VOID and returns only after unregistering. */
    g_ObQueue = NULL;
    return STATUS_SUCCESS;
}
