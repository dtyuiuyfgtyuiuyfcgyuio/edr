'use strict';

function hasIdentity(record) {
    return typeof record.runId === 'string' && record.runId.length > 0 &&
        typeof record.caseId === 'string' && record.caseId.length > 0 &&
        Number.isSafeInteger(record.step) && record.step > 0 &&
        typeof record.action === 'string' && record.action.length > 0;
}

function identityFor(record) {
    return {
        runId: record.runId,
        caseId: record.caseId,
        step: record.step,
        action: record.action,
    };
}

function identityKey(identity) {
    return JSON.stringify([identity.runId, identity.caseId, identity.step, identity.action]);
}

function createConsoleAuditSemantics() {
    const pendingByIdentity = new Map();
    const completedAttempts = new Set();
    const issues = [];
    let brokenAt = null;
    let phaseRecords = 0;
    let advisoryRecords = 0;
    let matched = 0;
    let unknownCount = 0;
    let retainedHistoryIncomplete = false;

    function addIssue(line, message) {
        if (issues.length < 64) issues.push(`line ${line}: ${message}`);
        if (brokenAt === null) brokenAt = line;
    }

    function consume(record, line) {
        if (!record || typeof record !== 'object' || Array.isArray(record)) {
            advisoryRecords += 1;
            return;
        }
        if (!['attempt', 'outcome'].includes(record.phase) || !hasIdentity(record)) {
            advisoryRecords += 1;
            return;
        }

        phaseRecords += 1;
        const identity = identityFor(record);
        const key = identityKey(identity);
        if (record.phase === 'attempt') {
            if (pendingByIdentity.has(key) || completedAttempts.has(key)) {
                addIssue(line, 'duplicate console phase attempt identity');
                return;
            }
            pendingByIdentity.set(key, { ...identity, line });
            completedAttempts.add(key);
            return;
        }

        const outcomeUnknown = record.status === 'outcome_unknown' || record.outcome_unknown === true;
        if (outcomeUnknown) {
            unknownCount += 1;
            if (issues.length < 64) issues.push(`line ${line}: console phase outcome is outcome_unknown`);
        }
        const pending = pendingByIdentity.get(key);
        if (!pending) {
            addIssue(line, 'console phase outcome has no matching attempt identity');
            return;
        }
        pendingByIdentity.delete(key);
        matched += 1;
    }

    function markHistoryIncomplete() {
        retainedHistoryIncomplete = true;
    }

    function finish() {
        const pending = Array.from(pendingByIdentity.values(), ({ runId, caseId, step, action }) =>
            ({ runId, caseId, step, action }));
        const status = brokenAt !== null ? 'broken' :
            pending.length > 0 || unknownCount > 0 || retainedHistoryIncomplete ? 'incomplete' :
                phaseRecords === 0 ? 'advisory' : 'verified';
        const result = {
            status, matched, phase_records: phaseRecords, advisory_records: advisoryRecords,
            pending_count: pending.length, unknown_count: unknownCount, pending, issues,
        };
        if (brokenAt !== null) result.brokenAt = brokenAt;
        if (retainedHistoryIncomplete) result.history = 'retained_range';
        if (pending.length > 0 && issues.length < 64)
            result.issues.push(`${pending.length} console phase attempt(s) have no matching outcome in the verified window`);
        return result;
    }

    return { consume, markHistoryIncomplete, finish };
}

module.exports = { createConsoleAuditSemantics };
