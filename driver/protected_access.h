/* Pure access-mask policy shared by the OB callback and contract tests. */
#ifndef EDR_PROTECTED_ACCESS_H
#define EDR_PROTECTED_ACCESS_H

#define EDR_PROCESS_TERMINATE_ACCESS 0x0001u
#define EDR_THREAD_TERMINATE_ACCESS  0x0001u

static __inline unsigned int EdrProtectedAccessMask(
    unsigned int desiredAccess, int isProtectedTarget, int isKernelHandle,
    int callerIsTarget, int isProcessObject)
{
    if (!isProtectedTarget || isKernelHandle || callerIsTarget)
        return desiredAccess;
    return desiredAccess & ~(isProcessObject
        ? EDR_PROCESS_TERMINATE_ACCESS : EDR_THREAD_TERMINATE_ACCESS);
}

#endif
