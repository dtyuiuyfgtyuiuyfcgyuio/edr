'use strict';

const MAX_RECENT_REQUEST_IDS = 50000;
const REQUEST_ID = /^[A-Za-z0-9-]{16,64}$/;

function isValidRequestId(value) {
    return typeof value === 'string' && REQUEST_ID.test(value) && value.includes('-');
}

function createResponseAuditSemantics(initialState) {
    let pending = initialState?.pending ? { ...initialState.pending } : null;
    let failure = initialState?.failure ? { ...initialState.failure } : null;
    let unavailableReason = initialState?.unavailableReason || null;
    let lastSeq = initialState?.lastSeq || 0;
    let lastHash = initialState?.lastHash || '0'.repeat(64);
    const recentIds = new Array(MAX_RECENT_REQUEST_IDS);
    const recentIdSet = new Set();
    let recentStart = 0;
    let recentCount = 0;

    function orderedRecentIds() {
        const ids = new Array(recentCount);
        for (let index = 0; index < recentCount; index++)
            ids[index] = recentIds[(recentStart + index) % MAX_RECENT_REQUEST_IDS];
        return ids;
    }

    function loadRecentIds(ids) {
        recentIdSet.clear();
        recentStart = 0;
        recentCount = 0;
        for (const requestId of ids.slice(-MAX_RECENT_REQUEST_IDS)) {
            recentIds[recentCount++] = requestId;
            recentIdSet.add(requestId);
        }
    }

    loadRecentIds(initialState?.recentIds || []);

    function fail(message, line, file) {
        if (failure || unavailableReason) return;
        failure = {
            status: 'broken',
            ...(Number.isSafeInteger(line) ? { brokenAt: line } : {}),
            issues: [`${file ? `${file}:` : ''}${Number.isSafeInteger(line) ? `line ${line}: ` : ''}${message}`],
        };
    }

    function rememberRequestId(requestId, line, file) {
        if (recentIdSet.has(requestId)) {
            fail(`duplicate requestId ${requestId}`, line, file);
            return false;
        }
        if (recentCount < MAX_RECENT_REQUEST_IDS) {
            recentIds[(recentStart + recentCount) % MAX_RECENT_REQUEST_IDS] = requestId;
            recentCount += 1;
        } else {
            recentIdSet.delete(recentIds[recentStart]);
            recentIds[recentStart] = requestId;
            recentStart = (recentStart + 1) % MAX_RECENT_REQUEST_IDS;
        }
        recentIdSet.add(requestId);
        return true;
    }

    function consume(record, line, file) {
        if (failure || unavailableReason) return;
        if (record && Number.isSafeInteger(record.chain_seq) && typeof record.chain_hash === 'string') {
            lastSeq = record.chain_seq;
            lastHash = record.chain_hash;
        }
        if (record === null || typeof record !== 'object' || Array.isArray(record)) {
            fail('audit record must be an object', line, file);
            return;
        }

        const hasChain = record.chain_seq !== undefined || record.chain_prev !== undefined ||
            record.chain_hash !== undefined;
        if (!Object.hasOwn(record, 'record_type')) {
            const requestId = record.requestId;
            if (pending || !isValidRequestId(requestId)) {
                fail(pending ? 'record without record_type while an attempt is pending' :
                    'legacy response record requires a valid requestId', line, file);
                return;
            }
            rememberRequestId(requestId, line, file);
            return;
        }
        if (typeof record.record_type !== 'string') {
            fail('record_type must be a string', line, file);
            return;
        }
        if (record.record_type === 'attempt') {
            if (pending) {
                fail('attempt encountered while another attempt is pending', line, file);
                return;
            }
            if (!isValidRequestId(record.requestId)) {
                fail('attempt requires a valid requestId', line, file);
                return;
            }
            if (typeof record.action !== 'string' || record.action.length === 0) {
                fail('attempt requires a non-empty action', line, file);
                return;
            }
            if (!rememberRequestId(record.requestId, line, file)) return;
            pending = { requestId: record.requestId, action: record.action, line, file };
            return;
        }
        if (record.record_type === 'outcome') {
            if (hasChain && !isValidRequestId(record.requestId)) {
                fail('chained response outcome requires an explicit valid requestId', line, file);
                return;
            }
            if (!pending) {
                fail('outcome has no pending attempt', line, file);
                return;
            }
            if (record.requestId !== undefined && record.requestId !== pending.requestId) {
                fail('outcome requestId does not match pending attempt', line, file);
                return;
            }
            if (typeof record.action !== 'string' || record.action !== pending.action) {
                fail('outcome action does not match pending attempt', line, file);
                return;
            }
            pending = null;
            return;
        }
        fail(`unsupported record_type ${record.record_type}`, line, file);
    }

    function verifyCheckpoint(checkpoint) {
        if (failure || unavailableReason) return;
        if (!checkpoint || typeof checkpoint !== 'object' || Array.isArray(checkpoint)) {
            fail('retained response range requires a checkpoint');
            return;
        }
        if (pending || checkpoint.pending_attempt !== false) {
            fail('checkpoint has an unresolved pending attempt');
            return;
        }
        if (checkpoint.upto_seq !== String(lastSeq) || checkpoint.upto_hash !== lastHash) {
            fail('checkpoint sequence or hash does not match archived history');
            return;
        }
        const ids = orderedRecentIds();
        if (!Array.isArray(checkpoint.request_ids) ||
            checkpoint.request_ids.length !== ids.length ||
            checkpoint.request_ids.some((requestId, index) => requestId !== ids[index])) {
            fail('checkpoint request IDs do not match archived history');
        }
    }

    function markUnavailable(reason) {
        if (!failure && !unavailableReason) unavailableReason = reason;
    }

    function markBroken(message, line, file) {
        fail(message, line, file);
    }

    function snapshot() {
        return {
            pending: pending && { ...pending }, failure: failure && { ...failure },
            unavailableReason, lastSeq, lastHash, recentIds: orderedRecentIds(),
        };
    }

    function adopt(other) {
        const state = other.snapshot();
        pending = state.pending;
        failure = state.failure;
        unavailableReason = state.unavailableReason;
        lastSeq = state.lastSeq;
        lastHash = state.lastHash;
        loadRecentIds(state.recentIds);
    }

    function finish() {
        if (failure) return failure;
        if (unavailableReason) return { status: 'unavailable', reason: unavailableReason, issues: [] };
        if (pending) return {
            status: 'incomplete',
            brokenAt: pending.line,
            issues: [`${pending.file ? `${pending.file}:` : ''}${Number.isSafeInteger(pending.line) ? `line ${pending.line}: ` : ''}pending attempt has no outcome at end of ledger`],
        };
        return { status: 'verified', issues: [] };
    }

    return { consume, verifyCheckpoint, markUnavailable, markBroken, snapshot,
        fork: () => createResponseAuditSemantics(snapshot()), adopt, finish };
}

module.exports = { createResponseAuditSemantics };
