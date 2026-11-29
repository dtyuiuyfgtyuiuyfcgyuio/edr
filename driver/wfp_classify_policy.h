/*
 * Portable classify action decisions shared by the WFP callbacks and their
 * contract tests. Keep WFP SDK values at the call site so this header builds
 * both in the kernel and in the host-side test executable.
 */
#ifndef EDR_WFP_CLASSIFY_POLICY_H
#define EDR_WFP_CLASSIFY_POLICY_H

typedef struct _EDR_WFP_ACTION_RESULT {
    unsigned int ActionType;
    unsigned int Rights;
    int ActionChanged;
    int RightsChanged;
    int Blocked;
} EDR_WFP_ACTION_RESULT;

static __inline EDR_WFP_ACTION_RESULT EdrWfpApplyV4Enforcement(
    unsigned int CurrentAction,
    unsigned int Rights,
    unsigned int ActionWriteRight,
    unsigned int BlockAction,
    int BlockEnabled,
    int RuleMatched)
{
    EDR_WFP_ACTION_RESULT result;

    result.ActionType = CurrentAction;
    result.Rights = Rights;
    result.ActionChanged = 0;
    result.RightsChanged = 0;
    result.Blocked = 0;

    /* An existing block is already the decision; do not rewrite or re-audit. */
    if (CurrentAction == BlockAction || !BlockEnabled || !RuleMatched ||
        (Rights & ActionWriteRight) == 0) {
        return result;
    }

    result.ActionType = BlockAction;
    result.Rights &= ~ActionWriteRight;
    result.ActionChanged = 1;
    result.RightsChanged = 1;
    result.Blocked = 1;
    return result;
}

static __inline EDR_WFP_ACTION_RESULT EdrWfpApplyV6Inspection(
    unsigned int CurrentAction,
    unsigned int Rights,
    unsigned int ActionWriteRight,
    unsigned int BlockAction,
    unsigned int ContinueAction)
{
    EDR_WFP_ACTION_RESULT result;

    result.ActionType = CurrentAction;
    result.Rights = Rights;
    result.ActionChanged = 0;
    result.RightsChanged = 0;
    result.Blocked = 0;

    /* Inspection advances arbitration but never replaces an existing block. */
    if (CurrentAction != BlockAction && CurrentAction != ContinueAction &&
        (Rights & ActionWriteRight) != 0) {
        result.ActionType = ContinueAction;
        result.ActionChanged = 1;
    }
    return result;
}

#endif /* EDR_WFP_CLASSIFY_POLICY_H */
