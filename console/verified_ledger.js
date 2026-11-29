'use strict';
const { verifyFileStream } = require('./audit_chain');

/* Retain a bounded tail while authenticating the whole descriptor snapshot.
 * No second open/read is used to obtain the returned records. */
async function readVerifiedLedger(file, options = {}) {
    if (options.responseAudit === true && options.consoleAudit === true)
        throw new TypeError('responseAudit and consoleAudit are mutually exclusive');
    const maxRecords = options.retainRecords;
    const maxBytes = options.retainBytes;
    if (!Number.isSafeInteger(maxRecords) || maxRecords < 1 || !Number.isSafeInteger(maxBytes) || maxBytes < 1)
        throw new TypeError('verified ledger retention limits must be positive safe integers');
    const ring = new Array(maxRecords);
    let next = 0, count = 0, offsetError = false;
    const verification = await (options.verifyFileStream || verifyFileStream)(file, {
        maxFileBytes: options.maxFileBytes, maxRecords: options.maxRecords,
        maxRecordBytes: options.maxRecordBytes, responseAudit: options.responseAudit,
        consoleAudit: options.consoleAudit,
        onRecord(record, _line, range) {
            if (!range || !Number.isSafeInteger(range.start) || !Number.isSafeInteger(range.fileBytes)) {
                offsetError = true; return;
            }
            if (range.start < Math.max(0, range.fileBytes - maxBytes)) return;
            ring[next] = record; next = (next + 1) % maxRecords;
            count = Math.min(count + 1, maxRecords);
        },
    });
    const chain_trust = { status: verification.status, total: verification.total,
        legacyPrefix: verification.legacyPrefix, brokenAt: verification.brokenAt,
        issues: verification.issues, reason: verification.reason };
    const semantic_trust = verification.semantic_trust;
    const allowed = ['verified', 'legacy', 'mixed', 'missing'].includes(verification.status) &&
        verification.valid === true && (!options.responseAudit || semantic_trust?.status === 'verified');
    const trustFields = semantic_trust ? { semantic_trust } : {};
    if (!allowed || offsetError) return {
        available: false, records: [], chain_trust: offsetError
            ? { ...chain_trust, status: 'unreadable', reason: 'missing_record_offsets' } : chain_trust,
        completeness: { status: 'unavailable', reason: verification.limit || verification.reason ||
            (options.responseAudit && semantic_trust?.status !== 'verified' ? semantic_trust?.status : verification.status) },
        snapshot: { status: 'unavailable' }, verification, ...trustFields,
    };
    const records = Array.from({ length: count }, (_, i) => ring[(next - count + i + maxRecords) % maxRecords]);
    const truncated = (verification.total || 0) > count;
    return {
        available: true, records, chain_trust, ...trustFields,
        completeness: { status: truncated ? 'truncated' : verification.history === 'retained_range' ? 'retained_range' : 'complete', retained_records: count,
            history: verification.history || 'complete',
            total_records: verification.total || 0, max_records: maxRecords, max_bytes: maxBytes },
        snapshot: verification.snapshot || { status: 'missing' }, verification,
    };
}
module.exports = { readVerifiedLedger };
