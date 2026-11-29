'use strict';

const fs = require('node:fs');
const fsPromises = require('node:fs/promises');
const path = require('node:path');

const REQUEST_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DEFAULT_MAX_DIRECTORIES = 200000;
const DEFAULT_MAX_ENTRIES = 250000;
const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;
const DEFAULT_MAX_MANIFEST_BYTES = 8 * 1024 * 1024;

class EvidenceQueryError extends Error {
    constructor(message, code = 'evidence_query_io_error', cause) {
        super(message, { cause });
        this.code = code;
    }
}

function sameFile(left, right) {
    return left.dev === right.dev && left.ino === right.ino && left.size === right.size &&
        left.mtimeNs === right.mtimeNs;
}

function sameIdentity(left, right) {
    return left.dev === right.dev && left.ino === right.ino;
}

function reparsePoint(stat) {
    return stat.isSymbolicLink() || (typeof stat.isJunction === 'function' && stat.isJunction());
}

async function assertPlainDirectory(directoryPath, lstatPath) {
    let stat;
    try { stat = await lstatPath(directoryPath, { bigint: true }); } catch (error) {
        if (error.code === 'ENOENT') return null;
        throw error;
    }
    if (reparsePoint(stat) || !stat.isDirectory()) {
        throw new EvidenceQueryError('evidence query directory is not a plain directory', 'evidence_query_reparse_point');
    }
    return stat;
}

async function readManifest(filePath, parentPath, remainingBytes, maxManifestBytes, lstatPath, openFile) {
    /* Node's portable path-based open has no openat-style parent-handle API;
     * pre/post identity checks reject persistent swaps, while a swap-and-restore
     * entirely between checks remains a platform/filesystem TOCTOU limitation. */
    let handle;
    try {
        const parentBefore = await assertPlainDirectory(parentPath, lstatPath);
        if (!parentBefore) return { missing: true, bytesRead: 0 };
        const before = await lstatPath(filePath, { bigint: true });
        if (before.isSymbolicLink() || !before.isFile()) {
            throw new EvidenceQueryError('evidence manifest is not a regular file', 'evidence_manifest_invalid');
        }
        if (before.size > BigInt(maxManifestBytes)) {
            throw new EvidenceQueryError('evidence manifest exceeds its byte limit', 'evidence_manifest_too_large');
        }
        if (before.size > BigInt(remainingBytes)) return { overBudget: true };
        handle = await openFile(filePath, fs.constants.O_RDONLY);
        const opened = await handle.stat({ bigint: true });
        if (!opened.isFile() || !sameFile(before, opened)) {
            throw new EvidenceQueryError('evidence manifest changed during query', 'evidence_query_changed');
        }
        const chunks = [];
        let bytesRead = 0;
        const readBudget = Math.min(remainingBytes, maxManifestBytes);
        while (true) {
            const allowance = Math.min(64 * 1024, readBudget - bytesRead);
            if (allowance <= 0) {
                const atBudget = await handle.stat({ bigint: true });
                if (!sameFile(opened, atBudget)) {
                    throw new EvidenceQueryError('evidence manifest changed during query', 'evidence_query_changed');
                }
            if (BigInt(bytesRead) < opened.size) return { overBudget: true, bytesRead };
                break;
            }
            const buffer = Buffer.allocUnsafe(allowance);
            const { bytesRead: count } = await handle.read(buffer, 0, allowance, bytesRead);
            if (count === 0) break;
            bytesRead += count;
            if (bytesRead > readBudget) {
                return { overBudget: true, bytesRead };
            }
            chunks.push(buffer.subarray(0, count));
        }
        const after = await handle.stat({ bigint: true });
        if (!sameFile(opened, after) || BigInt(bytesRead) !== opened.size) {
            throw new EvidenceQueryError('evidence manifest changed during query', 'evidence_query_changed');
        }
        const parentAfter = await assertPlainDirectory(parentPath, lstatPath);
        if (!parentAfter || !sameIdentity(parentBefore, parentAfter)) {
            throw new EvidenceQueryError('evidence parent directory changed during query', 'evidence_query_changed');
        }
        let doc;
        try { doc = JSON.parse(Buffer.concat(chunks, bytesRead).toString('utf8')); } catch (cause) {
            throw new EvidenceQueryError('evidence manifest is not valid JSON', 'evidence_manifest_invalid', cause);
        }
        if (!doc || doc.schema !== 'edr.snapshot.manifest.v1') {
            throw new EvidenceQueryError('evidence manifest schema mismatch', 'evidence_manifest_invalid');
        }
        return { doc, bytesRead };
    } finally {
        if (handle) await handle.close();
    }
}

async function readEvidenceFile(options) {
    const {
        directory, requestId, fileName, maxBytes = DEFAULT_MAX_MANIFEST_BYTES,
        lstatPath = fsPromises.lstat, openFile = fsPromises.open,
    } = options;
    const rootBefore = await assertPlainDirectory(directory, lstatPath);
    if (!rootBefore) {
        const error = new Error('evidence not found'); error.code = 'ENOENT'; throw error;
    }
    const parentPath = path.join(directory, requestId);
    const parentBefore = await assertPlainDirectory(parentPath, lstatPath);
    if (!parentBefore) {
        const error = new Error('evidence not found'); error.code = 'ENOENT'; throw error;
    }
    const filePath = path.join(parentPath, fileName);
    let handle;
    try {
        let before;
        try { before = await lstatPath(filePath, { bigint: true }); } catch (error) {
            if (error.code === 'ENOENT') throw error;
            throw error;
        }
        if (reparsePoint(before)) {
            throw new EvidenceQueryError('evidence file is a reparse point', 'evidence_query_reparse_point');
        }
        if (!before.isFile()) {
            const error = new Error('evidence not found'); error.code = 'ENOENT'; throw error;
        }
        if (before.size > BigInt(maxBytes)) {
            throw new EvidenceQueryError('evidence file exceeds its byte limit', 'evidence_file_too_large');
        }
        try { handle = await openFile(filePath, fs.constants.O_RDONLY); } catch (error) {
            if (error.code === 'ENOENT') {
                throw new EvidenceQueryError('evidence file changed during query', 'evidence_query_changed', error);
            }
            throw error;
        }
        const opened = await handle.stat({ bigint: true });
        if (!opened.isFile() || !sameFile(before, opened)) {
            throw new EvidenceQueryError('evidence file changed during query', 'evidence_query_changed');
        }
        const chunks = [];
        let bytesRead = 0;
        while (true) {
            const allowance = Math.min(64 * 1024, maxBytes - bytesRead);
            if (allowance <= 0) {
                const atBudget = await handle.stat({ bigint: true });
                if (!sameFile(opened, atBudget)) {
                    throw new EvidenceQueryError('evidence file changed during query', 'evidence_query_changed');
                }
                if (BigInt(bytesRead) < opened.size) {
                    throw new EvidenceQueryError('evidence file exceeds its byte limit', 'evidence_file_too_large');
                }
                break;
            }
            const buffer = Buffer.allocUnsafe(allowance);
            const result = await handle.read(buffer, 0, allowance, bytesRead);
            if (result.bytesRead === 0) break;
            bytesRead += result.bytesRead;
            chunks.push(buffer.subarray(0, result.bytesRead));
        }
        const after = await handle.stat({ bigint: true });
        const parentAfter = await assertPlainDirectory(parentPath, lstatPath);
        const rootAfter = await assertPlainDirectory(directory, lstatPath);
        if (!sameFile(opened, after) || BigInt(bytesRead) !== opened.size || !parentAfter ||
            !sameIdentity(parentBefore, parentAfter) || !rootAfter || !sameIdentity(rootBefore, rootAfter)) {
            throw new EvidenceQueryError('evidence path changed during query', 'evidence_query_changed');
        }
        return Buffer.concat(chunks, bytesRead);
    } finally {
        if (handle) await handle.close();
    }
}

function filteredRecords(records, filters) {
    let rows = [...records.values()].sort((left, right) => {
        // Valid instants sort newest-first; invalid and missing timestamps sort last,
        // preserving their source insertion order relative to one another.
        const leftTime = Date.parse(left.timestamp || '');
        const rightTime = Date.parse(right.timestamp || '');
        const leftValid = Number.isFinite(leftTime);
        const rightValid = Number.isFinite(rightTime);
        if (leftValid !== rightValid) return leftValid ? -1 : 1;
        if (!leftValid) return 0;
        return rightTime - leftTime;
    });
    if (filters.requestId) {
        const needle = filters.requestId.toLowerCase();
        rows = rows.filter(item => item.requestId.toLowerCase().includes(needle));
    }
    if (filters.rule) {
        const needle = filters.rule.toLowerCase();
        rows = rows.filter(item => item.rule.toLowerCase().includes(needle));
    }
    if (filters.severity) rows = rows.filter(item => item.severity === filters.severity);
    if (filters.since !== undefined) rows = rows.filter(item => {
        const timestamp = Date.parse(item.timestamp || '');
        return Number.isFinite(timestamp) && timestamp >= filters.since;
    });
    if (filters.until !== undefined) rows = rows.filter(item => {
        const timestamp = Date.parse(item.timestamp || '');
        return Number.isFinite(timestamp) && timestamp <= filters.until;
    });
    return rows;
}

async function queryEvidence(options) {
    const {
        directory, alerts = [], requestIdFilter = '', ruleFilter = '', severityFilter = '',
        sinceMillis, untilMillis, limit = 100, offset = 0,
        maxDirectories = DEFAULT_MAX_DIRECTORIES, maxBytes = DEFAULT_MAX_BYTES,
        maxEntries = DEFAULT_MAX_ENTRIES, maxManifestBytes = DEFAULT_MAX_MANIFEST_BYTES,
        openDirectory = fsPromises.opendir, lstatPath = fsPromises.lstat, openFile = fsPromises.open,
    } = options;
    const records = new Map();
    for (const alert of alerts) {
        const requestId = String(alert.requestId || '').toLowerCase();
        if (!REQUEST_ID_RE.test(requestId) || records.has(requestId)) continue;
        records.set(requestId, {
            requestId,
            rule: String(alert.rule || ''),
            severity: String(alert.severity || ''),
            timestamp: String(alert.timestamp || ''),
            manifestStatus: 'alert-cache-only',
            metadataSource: 'alert-cache',
        });
    }

    let directoriesScanned = 0;
    let entriesScanned = 0;
    let manifestBytesRead = 0;
    let complete = true;
    let windowOrder = 'timestamp-desc';
    let windowReason = null;
    const rootBefore = await assertPlainDirectory(directory, lstatPath);
    let dir;
    try {
        dir = await openDirectory(directory);
    } catch (error) {
        if (error.code !== 'ENOENT') throw error;
    }
    if (dir) {
        try {
            for await (const entry of dir) {
                if (entriesScanned >= maxEntries) {
                    complete = false;
                    windowReason = 'entry_budget';
                    windowOrder = 'timestamp-desc-within-filesystem-enumeration-window';
                    break;
                }
                entriesScanned += 1;
                if (!REQUEST_ID_RE.test(entry.name)) continue;
                const parentPath = path.join(directory, entry.name);
                const parentStat = await lstatPath(parentPath, { bigint: true }).catch(error => {
                    if (error.code === 'ENOENT') return null;
                    throw error;
                });
                if (!parentStat) continue;
                if (reparsePoint(parentStat)) {
                    throw new EvidenceQueryError('evidence request directory is a reparse point', 'evidence_query_reparse_point');
                }
                if (!parentStat.isDirectory()) continue;
                if (directoriesScanned >= maxDirectories) {
                    complete = false;
                    windowReason = 'directory_budget';
                    windowOrder = 'timestamp-desc-within-filesystem-enumeration-window';
                    break;
                }
                directoriesScanned += 1;
                const requestId = entry.name.toLowerCase();
                const manifestPath = path.join(parentPath, 'manifest.json');
                let result;
                try { result = await readManifest(manifestPath, parentPath, maxBytes - manifestBytesRead,
                    maxManifestBytes, lstatPath, openFile); }
                catch (error) {
                    if (error.code === 'ENOENT') {
                        const cached = records.get(requestId);
                        records.set(requestId, {
                            requestId,
                            rule: cached?.rule || '',
                            severity: cached?.severity || '',
                            timestamp: cached?.timestamp || '',
                            manifestStatus: 'missing',
                            metadataSource: cached ? 'alert-cache' : 'none',
                        });
                        continue;
                    } else {
                        throw error;
                    }
                }
                if (result.missing) {
                    const cached = records.get(requestId);
                    records.set(requestId, {
                        requestId,
                        rule: cached?.rule || '',
                        severity: cached?.severity || '',
                        timestamp: cached?.timestamp || '',
                        manifestStatus: 'missing',
                        metadataSource: cached ? 'alert-cache' : 'none',
                    });
                    continue;
                }
                manifestBytesRead += result.bytesRead || 0;
                if (result.overBudget) {
                    complete = false;
                    windowReason = 'byte_budget';
                    windowOrder = 'timestamp-desc-within-filesystem-enumeration-window';
                    break;
                }
                const doc = result.doc || {};
                records.set(requestId, {
                    requestId,
                    rule: typeof doc.ruleId === 'string' ? doc.ruleId : '',
                    severity: typeof doc.severity === 'string' ? doc.severity : '',
                    timestamp: typeof doc.generatedAt === 'string' ? doc.generatedAt : '',
                    manifestStatus: 'valid',
                    metadataSource: 'manifest',
                });
            }
        } finally {
            await dir.close().catch(error => { if (error.code !== 'ERR_DIR_CLOSED') throw error; });
        }
    }
    if (rootBefore) {
        const rootAfter = await assertPlainDirectory(directory, lstatPath);
        if (!rootAfter || !sameIdentity(rootBefore, rootAfter)) {
            throw new EvidenceQueryError('evidence root directory changed during query', 'evidence_query_changed');
        }
    }

    const rows = filteredRecords(records, {
        requestId: requestIdFilter, rule: ruleFilter, severity: severityFilter,
        since: sinceMillis, until: untilMillis,
    });
    const response = {
        complete,
        total: complete ? rows.length : null,
        limit,
        offset,
        evidence: rows.slice(offset, offset + limit),
        scanned: { entries: entriesScanned, directories: directoriesScanned, manifestBytes: manifestBytesRead },
        sources: {
            evidence: { kind: 'filesystem', snapshot: 'query-time enumeration', complete },
            alerts: { kind: 'in-memory alert cache', snapshot: 'query-time', completeness: 'bounded-runtime-cache' },
        },
    };
    const manifestStates = {};
    for (const record of records.values()) {
        manifestStates[record.manifestStatus] = (manifestStates[record.manifestStatus] || 0) + 1;
    }
    response.manifestSummary = { complete, states: manifestStates };
    if (!complete) {
        response.window = {
            order: windowOrder,
            reason: windowReason,
            includesAlertCacheRows: [...records.values()].some(record => record.metadataSource === 'alert-cache'),
            directoriesScanned,
            maxDirectories,
            entriesScanned,
            maxEntries,
            manifestBytesRead,
            maxBytes,
            offsetInWindow: offset < rows.length,
        };
        response.offsetInWindow = offset < rows.length;
    }
    return response;
}

module.exports = { EvidenceQueryError, queryEvidence, readEvidenceFile };
