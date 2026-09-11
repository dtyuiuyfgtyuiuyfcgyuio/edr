/*
 * kill_process.c - IOCTL_EDR_KILL_PROCESS kernel response handler.
 *
 * Purpose: give the user-mode agent a kernel-assisted kill for
 * tamper-protected malware (SilverFox / Gh0stRAT lineages strip handle
 * rights from openers and run anti-exit watchdogs, so a plain user-mode
 * TerminateProcess fails with ACCESS_DENIED). This is the defensive
 * counterpart of BYOVD abuse: our own signed driver performs the
 * termination instead of an attacker-imported vulnerable driver.
 *
 * Safety rules (all enforced here):
 *   - the caller must hold the control device open with write access
 *     (enforced by the IOCTL's FILE_WRITE_ACCESS transfer type);
 *   - the calling process itself is never a valid target;
 *   - the caller-supplied PID must resolve to a live process;
 *   - a small critical-system allowlist (System, smss.exe, csrss.exe,
 *     wininit.exe, winlogon.exe) is refused unconditionally: killing
 *     one of these bugchecks the machine and buys nothing;
 *   - termination happens via ZwTerminateProcess with a nonzero status.
 *
 * IRQL: runs at PASSIVE_LEVEL inside the dispatch path.
 */
#include "edrdrv.h"

NTKERNELAPI
NTSTATUS
PsLookupProcessByProcessId(
    _In_ HANDLE ProcessId,
    _Outptr_ PEPROCESS* Process
    );

NTKERNELAPI
UCHAR*
PsGetProcessImageFileName(
    _In_ PEPROCESS Process
    );

NTKERNELAPI
VOID
ObDereferenceObject(
    _In PVOID Object
    );

__declspec(dllimport)
NTSTATUS
ZwTerminateProcess(
    _In_opt_ HANDLE ProcessHandle,
    _In_ NTSTATUS ExitStatus
    );

/*
 * Critical-system image names that must never be terminated through this
 * path. Compared against the 15-char EPROCESS ImageFileName field.
 */
static const CHAR* const g_KillDenylist[] = {
    "System",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
};

NTSTATUS EdrKillProcessForResponse(_In_ HANDLE TargetPid,
                                   _In_ HANDLE CallerPid)
{
    PEPROCESS target = NULL;
    NTSTATUS status;

    if (TargetPid == NULL || TargetPid == CallerPid) {
        /* Refuse self-kill and the System idle pseudo-process. */
        return STATUS_INVALID_PARAMETER;
    }

    status = PsLookupProcessByProcessId(TargetPid, &target);
    if (!NT_SUCCESS(status)) {
        return status == STATUS_INVALID_PARAMETER
            ? STATUS_INVALID_PARAMETER : status;
    }
    if (target == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    {
        const CHAR* image = (const CHAR*)PsGetProcessImageFileName(target);
        BOOLEAN denied = FALSE;
        SIZE_T i;

        for (i = 0; i < sizeof(g_KillDenylist) / sizeof(g_KillDenylist[0]);
             ++i) {
            const CHAR* deny = g_KillDenylist[i];
            /* EPROCESS.ImageFileName is 15 bytes, not guaranteed NUL when
             * full; compare bounded then require terminator agreement. */
            SIZE_T j = 0;
            while (j < 15 && image[j] != '\0' && deny[j] != '\0' &&
                   image[j] == deny[j]) {
                ++j;
            }
            if (image[j] == deny[j]) { /* both hit NUL or full match */
                denied = TRUE;
                break;
            }
        }
        if (denied) {
            ObDereferenceObject(target);
            return STATUS_ACCESS_DENIED;
        }
    }

    /* Terminate via a fresh handle owned by this request. ZwTerminate-
     * Process with the process's own handle from ObReferenceByPointer is
     * not directly available; open through the object instead. */
    {
        HANDLE targetHandle = NULL;
        OBJECT_ATTRIBUTES attributes;
        CLIENT_ID clientId;

        InitializeObjectAttributes(&attributes, NULL,
                                   OBJ_KERNEL_HANDLE, NULL, NULL);
        clientId.UniqueProcess = TargetPid;
        clientId.UniqueThread = NULL;

        status = ZwOpenProcess(&targetHandle,
                               PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME,
                               &attributes, &clientId);
        if (!NT_SUCCESS(status)) {
            ObDereferenceObject(target);
            return status;
        }

        status = ZwTerminateProcess(targetHandle, STATUS_FATAL_APP_EXIT);
        ZwClose(targetHandle);
    }

    ObDereferenceObject(target);
    return status;
}
