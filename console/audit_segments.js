'use strict';

/*
 * Version 1 audit-segment manifest contract.
 *
 * The manifest is a commit record, not a repair log. A rotation commits the
 * sealed segment and a predeclared `pending` active segment together; only
 * after the new empty file exists may a second manifest commit mark it
 * `ready`. Startup may identify that one protocol-defined crash window, but
 * this module never creates, removes, truncates, renames, or rewrites evidence.
 *
 * Sequence values are canonical decimal strings in the manifest. JSONL records
 * retain the existing safe-integer `chain_seq` and SHA-256 chain encoding.
 */

const crypto = require('node:crypto');
const {
    chainHashFor,
    payloadHashFor,
    hasUnsafeNumber,
    ZERO_HASH,
} = require('./audit_chain');

const MANIFEST_KIND = 'edr-audit-segment-manifest';
const MANIFEST_VERSION = 1;
const MAX_SEQUENCE = BigInt(Number.MAX_SAFE_INTEGER);
const DEFAULT_MAX_SEGMENT_BYTES = 256 * 1024 * 1024;
const DEFAULT_MAX_RECORD_BYTES = 1024 * 1024;
const DEFAULT_MAX_HISTORY_RECORDS = 200_000;
const SEGMENT_FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.jsonl$/;
const WINDOWS_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])\./i;
const HEX64_RE = /^[0-9a-f]{64}$/;

function isSegmentFileName(name) {
    return typeof name === 'string' && SEGMENT_FILE_RE.test(name) && !WINDOWS_DEVICE_RE.test(name);
}

function isObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseDecimal(value, { allowZero = false } = {}) {
    if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value)) return null;
    let number;
    try { number = BigInt(value); } catch (_) { return null; }
    if ((!allowZero && number === 0n) || number > MAX_SEQUENCE) return null;
    return number;
}

function fail(issues) {
    return { valid: false, issues };
}

function validateManifest(manifest) {
    const issues = [];
    const add = (message) => issues.push(message);
    if (!isObject(manifest)) return fail(['manifest must be a JSON object']);
    if (manifest.kind !== MANIFEST_KIND) add('invalid manifest kind');
    if (manifest.version !== MANIFEST_VERSION) add('unsupported manifest version');
    if (typeof manifest.stream !== 'string' || !/^[a-z][a-z0-9_-]{0,31}$/.test(manifest.stream))
        add('invalid stream name');

    const coverage = manifest.coverage;
    if (!isObject(coverage)) {
        add('coverage must be an object');
    } else {
        const first = parseDecimal(coverage.first_seq);
        if (first === null) add('coverage.first_seq must be a positive canonical decimal string');
        if (typeof coverage.first_prev_hash !== 'string' || !HEX64_RE.test(coverage.first_prev_hash))
            add('coverage.first_prev_hash must be lowercase SHA-256 hex');
        if (coverage.status === 'complete') {
            if (coverage.first_seq !== '1' || coverage.first_prev_hash !== ZERO_HASH)
                add('complete coverage must begin at sequence 1 with the zero hash');
        } else if (coverage.status === 'retained_range') {
            if (first !== null && first <= 1n) add('retained_range must begin after sequence 1');
            if (coverage.first_prev_hash === ZERO_HASH)
                add('retained_range must preserve the hash immediately before its first sequence');
        } else {
            add('coverage.status must be complete or retained_range');
        }
    }

    if (!Array.isArray(manifest.segments)) {
        add('segments must be an array');
    }
    const active = manifest.active;
    if (!isObject(active)) add('active must be an object');

    if (issues.length) return fail(issues);

    const coverageFirst = parseDecimal(coverage.first_seq);
    let expectedSeq = coverageFirst;
    let expectedPrev = coverage.first_prev_hash;
    const names = new Set();
    const segments = manifest.segments;

    const checkFileName = (name, label) => {
        if (!isSegmentFileName(name)) {
            add(`${label}.file must be a plain .jsonl basename`);
            return false;
        }
        const windowsName = name.toLowerCase();
        if (names.has(windowsName)) add(`${label}.file duplicates another manifest entry`);
        names.add(windowsName);
        return true;
    };

    if (manifest.archived_segments !== undefined) {
        if (!Array.isArray(manifest.archived_segments)) {
            add('archived_segments must be an array');
        } else if (manifest.archived_segments.length > 0) {
            if (coverage.status !== 'retained_range')
                add('archived_segments requires retained_range coverage');
            let archSeq = 1n;
            let archPrev = ZERO_HASH;
            for (let index = 0; index < manifest.archived_segments.length; index++) {
                const item = manifest.archived_segments[index];
                const label = `archived_segments[${index}]`;
                if (!isObject(item)) { add(`${label} must be an object`); continue; }
                checkFileName(item.file, label);
                if (item.state !== 'sealed') add(`${label}.state must be sealed`);
                const first = parseDecimal(item.first_seq);
                const last = parseDecimal(item.last_seq);
                const bytes = parseDecimal(item.bytes, { allowZero: true });
                const records = parseDecimal(item.record_count, { allowZero: true });
                const legacy = item.legacy_prefix_records;
                if (first === null || last === null || bytes === null || records === null ||
                    !Number.isSafeInteger(legacy) || legacy < 0)
                    add(`${label} range or sizes are invalid`);
                if (typeof item.first_prev_hash !== 'string' || !HEX64_RE.test(item.first_prev_hash) ||
                    typeof item.last_hash !== 'string' || !HEX64_RE.test(item.last_hash) ||
                    typeof item.sha256 !== 'string' || !HEX64_RE.test(item.sha256))
                    add(`${label} digest fields must be lowercase SHA-256 hex`);
                if (first !== null && last !== null && (last < first || first !== archSeq))
                    add(`${label} sequence range is not continuous`);
                if (item.first_prev_hash !== archPrev)
                    add(`${label}.first_prev_hash is not continuous`);
                if (first !== null && last !== null && records !== null && Number.isSafeInteger(legacy) && legacy >= 0) {
                    if (records !== (last - first + 1n) + BigInt(legacy))
                        add(`${label}.record_count does not match its sequence range`);
                }
                if (legacy > 0 && (index !== 0 || first !== 1n))
                    add(`${label} legacy prefix is only allowed in the genesis archived segment`);
                if (last !== null && last === MAX_SEQUENCE)
                    add(`${label} exhausts the supported chain sequence`);
                if (last !== null) archSeq = last + 1n;
                if (typeof item.last_hash === 'string') archPrev = item.last_hash;
            }
            if (expectedSeq !== null && (archSeq !== expectedSeq || archPrev !== expectedPrev))
                add('archived_segments tail does not match coverage anchor');
        }
    }

    if (manifest.checkpoint !== undefined) {
        const cp = manifest.checkpoint;
        if (!isObject(cp)) {
            add('checkpoint must be an object');
        } else {
            if (coverage.status !== 'retained_range')
                add('checkpoint requires retained_range coverage');
            const uptoSeq = parseDecimal(cp.upto_seq);
            if (uptoSeq === null || expectedSeq === null || uptoSeq + 1n !== expectedSeq)
                add('checkpoint.upto_seq must match coverage.first_seq - 1');
            if (typeof cp.upto_hash !== 'string' || !HEX64_RE.test(cp.upto_hash) || cp.upto_hash !== expectedPrev)
                add('checkpoint.upto_hash must match coverage.first_prev_hash');
            if (cp.pending_attempt !== false)
                add('checkpoint.pending_attempt must be false');
            if (!Array.isArray(cp.request_ids) || cp.request_ids.length > 50_000) {
                add('checkpoint.request_ids must be a bounded array');
            } else {
                const seenIds = new Set();
                for (const id of cp.request_ids) {
                    if (typeof id !== 'string' || id.length === 0 || id.length > 128 || seenIds.has(id)) {
                        add('checkpoint.request_ids entries must be unique non-empty strings');
                        break;
                    }
                    seenIds.add(id);
                }
            }
        }
    }

    for (let index = 0; index < segments.length; index++) {
        const item = segments[index];
        const label = `segments[${index}]`;
        if (!isObject(item)) { add(`${label} must be an object`); continue; }
        checkFileName(item.file, label);
        if (item.state !== 'sealed') add(`${label}.state must be sealed`);
        const first = parseDecimal(item.first_seq);
        const last = parseDecimal(item.last_seq);
        const bytes = parseDecimal(item.bytes, { allowZero: true });
        const records = parseDecimal(item.record_count, { allowZero: true });
        const legacy = item.legacy_prefix_records;
        if (first === null) add(`${label}.first_seq must be a positive canonical decimal string`);
        if (last === null) add(`${label}.last_seq must be a positive canonical decimal string`);
        if (bytes === null) add(`${label}.bytes must be a canonical decimal string`);
        if (records === null) add(`${label}.record_count must be a canonical decimal string`);
        if (!Number.isSafeInteger(legacy) || legacy < 0)
            add(`${label}.legacy_prefix_records must be a non-negative safe integer`);
        if (typeof item.first_prev_hash !== 'string' || !HEX64_RE.test(item.first_prev_hash))
            add(`${label}.first_prev_hash must be lowercase SHA-256 hex`);
        if (typeof item.last_hash !== 'string' || !HEX64_RE.test(item.last_hash))
            add(`${label}.last_hash must be lowercase SHA-256 hex`);
        if (typeof item.sha256 !== 'string' || !HEX64_RE.test(item.sha256))
            add(`${label}.sha256 must be lowercase SHA-256 hex`);
        if (first !== null && last !== null && last < first)
            add(`${label} has a reversed sequence range`);
        if (first !== null && expectedSeq !== null && first !== expectedSeq)
            add(`${label}.first_seq is not continuous with the preceding segment`);
        if (item.first_prev_hash !== expectedPrev)
            add(`${label}.first_prev_hash is not continuous with the preceding hash`);
        if (first !== null && last !== null && records !== null && Number.isSafeInteger(legacy) && legacy >= 0) {
            const chainRecords = last - first + 1n;
            if (records !== chainRecords + BigInt(legacy))
                add(`${label}.record_count does not match its sequence range and legacy prefix`);
        }
        if (legacy > 0 && (index !== 0 || coverage.status !== 'complete' || first !== 1n))
            add(`${label} legacy prefix is only allowed in the complete genesis segment`);
        if (last !== null && last === MAX_SEQUENCE)
            add(`${label} exhausts the supported chain sequence`);
        if (last !== null) expectedSeq = last + 1n;
        if (typeof item.last_hash === 'string') expectedPrev = item.last_hash;
    }

    checkFileName(active.file, 'active');
    if (active.state !== 'pending' && active.state !== 'ready')
        add('active.state must be pending or ready');
    const activeFirst = parseDecimal(active.first_seq);
    if (activeFirst === null) add('active.first_seq must be a positive canonical decimal string');
    if (typeof active.first_prev_hash !== 'string' || !HEX64_RE.test(active.first_prev_hash))
        add('active.first_prev_hash must be lowercase SHA-256 hex');
    const activeLegacy = active.legacy_prefix_records;
    if (!Number.isSafeInteger(activeLegacy) || activeLegacy < 0)
        add('active.legacy_prefix_records must be a non-negative safe integer');
    if (activeFirst !== null && expectedSeq !== null && activeFirst !== expectedSeq)
        add('active.first_seq is not continuous with the preceding segment');
    if (active.first_prev_hash !== expectedPrev)
        add('active.first_prev_hash is not continuous with the preceding hash');
    if (activeLegacy > 0 && (segments.length !== 0 || coverage.status !== 'complete' || activeFirst !== 1n))
        add('active legacy prefix is only allowed before the first complete-history segment');
    if (active.state === 'pending' && activeLegacy !== 0)
        add('pending active segment cannot contain a legacy prefix');

    return issues.length ? fail(issues) : { valid: true, issues: [] };
}

function sha256Bytes(bytes) {
    return crypto.createHash('sha256').update(bytes).digest('hex');
}

function chainFieldsPresent(record) {
    return Object.hasOwn(record, 'chain_seq') || Object.hasOwn(record, 'chain_prev') ||
        Object.hasOwn(record, 'chain_hash');
}

function payloadWithoutChain(record) {
    const payload = Object.create(null);
    for (const [key, value] of Object.entries(record)) {
        if (key === 'chain_seq' || key === 'chain_prev' || key === 'chain_hash') continue;
        payload[key] = value;
    }
    return payload;
}

function positiveLimit(value, defaultValue) {
    return Number.isSafeInteger(value) && value > 0 ? value : defaultValue;
}

function parseSegmentBytes(input, options, bytesLeft, recordsLeft) {
    const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input);
    const maxBytes = positiveLimit(options.maxSegmentBytes, DEFAULT_MAX_SEGMENT_BYTES);
    const maxRecordBytes = positiveLimit(options.maxRecordBytes, DEFAULT_MAX_RECORD_BYTES);
    if (bytes.length > maxBytes) return { valid: false, status: 'stop_writes', issue: 'segment_over_budget' };
    if (bytes.length > bytesLeft)
        return { valid: false, status: 'stop_writes', issue: 'history_over_byte_budget' };
    if (bytes.length > 0 && bytes[bytes.length - 1] !== 0x0a)
        return { valid: false, status: 'manual_recovery', issue: 'incomplete_tail' };
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch (_) { return { valid: false, status: 'manual_recovery', issue: 'invalid_utf8' }; }
    const lines = [];
    for (let start = 0; start < text.length;) {
        if (lines.length >= recordsLeft)
            return { valid: false, status: 'stop_writes', issue: 'history_over_record_budget' };
        const end = text.indexOf('\n', start);
        const raw = text.slice(start, end);
        if (Buffer.byteLength(raw, 'utf8') > maxRecordBytes)
            return { valid: false, status: 'stop_writes', issue: 'record_over_budget' };
        const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
        if (line.length === 0) return { valid: false, status: 'manual_recovery', issue: 'empty_record' };
        lines.push(line);
        start = end + 1;
    }
    return { valid: true, bytes, lines };
}

function verifyFileRecords(parsed, descriptor, chainStart, { allowLegacyPrefix }) {
    const issues = [];
    let expectedSeq = chainStart.firstSeq;
    let expectedPrev = chainStart.firstPrev;
    let legacyRecords = 0;
    let chainRecords = 0;
    let firstChainSeq = null;
    let lastChainSeq = null;
    for (let index = 0; index < parsed.lines.length; index++) {
        const lineNumber = index + 1;
        let record;
        try { record = JSON.parse(parsed.lines[index]); }
        catch (_) { issues.push(`line ${lineNumber}: malformed JSON`); break; }
        if (!isObject(record)) { issues.push(`line ${lineNumber}: record must be an object`); break; }
        if (!chainFieldsPresent(record)) {
            if (!allowLegacyPrefix || chainRecords > 0) {
                issues.push(`line ${lineNumber}: unchained record outside the legacy prefix`);
                break;
            }
            legacyRecords++;
            continue;
        }
        if (!Number.isSafeInteger(record.chain_seq) || record.chain_seq < 1 ||
            !HEX64_RE.test(record.chain_prev || '') || !HEX64_RE.test(record.chain_hash || '')) {
            issues.push(`line ${lineNumber}: invalid chain fields`);
            break;
        }
        if (record.chain_seq !== Number(expectedSeq)) {
            issues.push(`line ${lineNumber}: sequence is not continuous`);
            break;
        }
        if (record.chain_prev !== expectedPrev) {
            issues.push(`line ${lineNumber}: previous hash is not continuous`);
            break;
        }
        const payload = payloadWithoutChain(record);
        if (hasUnsafeNumber(payload)) {
            issues.push(`line ${lineNumber}: unsafe integer or non-finite payload number`);
            break;
        }
        const expectedHash = chainHashFor(
            record.chain_seq, record.chain_prev, payloadHashFor(payload));
        if (expectedHash !== record.chain_hash) {
            issues.push(`line ${lineNumber}: chain hash mismatch`);
            break;
        }
        if (firstChainSeq === null) firstChainSeq = record.chain_seq;
        lastChainSeq = record.chain_seq;
        chainRecords++;
        expectedSeq++;
        expectedPrev = record.chain_hash;
    }

    if (issues.length) return { valid: false, issues };
    if (legacyRecords !== descriptor.legacy_prefix_records)
        return { valid: false, issues: ['legacy prefix count does not match manifest'] };
    if (descriptor.state === 'sealed' && chainRecords === 0)
        return { valid: false, issues: ['sealed segment must contain a chained record'] };
    if (descriptor.state === 'sealed') {
        if (String(firstChainSeq) !== descriptor.first_seq || String(lastChainSeq) !== descriptor.last_seq)
            return { valid: false, issues: ['sealed segment sequence range does not match manifest'] };
        if (String(parsed.lines.length) !== descriptor.record_count)
            return { valid: false, issues: ['sealed segment record count does not match manifest'] };
        if (expectedPrev !== descriptor.last_hash)
            return { valid: false, issues: ['sealed segment tail hash does not match manifest'] };
    }
    return {
        valid: true,
        legacyRecords,
        chainRecords,
        firstSeq: firstChainSeq === null ? null : String(firstChainSeq),
        lastSeq: lastChainSeq === null ? null : String(lastChainSeq),
        lastHash: expectedPrev,
        nextSeq: String(expectedSeq),
    };
}

function readFailureResult(error, file) {
    if (error && error.code === 'ENOENT')
        return { status: 'manual_recovery', issue: 'missing_expected_segment', file };
    return { status: 'stop_writes', issue: 'segment_read_failed', file,
        reason: error && error.code ? error.code : 'read_failed' };
}

async function verifySegmentSet(manifest, readSegment, options = {}) {
    const manifestCheck = validateManifest(manifest);
    if (!manifestCheck.valid)
        return { status: 'manual_recovery', issue: 'invalid_manifest', issues: manifestCheck.issues };
    if (typeof readSegment !== 'function')
        return { status: 'stop_writes', issue: 'segment_reader_required' };

    let expectedSeq = BigInt(manifest.coverage.first_seq);
    let expectedPrev = manifest.coverage.first_prev_hash;
    let totalRecords = 0;
    let legacyRecords = 0;
    const recordBudget = positiveLimit(options.maxTotalRecords, DEFAULT_MAX_HISTORY_RECORDS);
    const segmentBudget = positiveLimit(options.maxSegmentBytes, DEFAULT_MAX_SEGMENT_BYTES);
    let bytesLeft = positiveLimit(options.maxTotalBytes, DEFAULT_MAX_SEGMENT_BYTES);
    const verifiedSegments = [];

    for (const segment of manifest.segments) {
        let input;
        if (BigInt(segment.bytes) > BigInt(bytesLeft))
            return { status: 'stop_writes', issue: 'history_over_byte_budget', file: segment.file };
        if (BigInt(segment.record_count) > BigInt(recordBudget - totalRecords))
            return { status: 'stop_writes', issue: 'history_over_record_budget', file: segment.file };
        try { input = await readSegment(segment.file, { maxBytes: Math.min(segmentBudget, bytesLeft) }); }
        catch (error) { return readFailureResult(error, segment.file); }
        if (input === null || input === undefined)
            return { status: 'manual_recovery', issue: 'missing_expected_segment', file: segment.file };
        const parsed = parseSegmentBytes(input, options, bytesLeft, recordBudget - totalRecords);
        if (!parsed.valid) return { status: parsed.status, issue: parsed.issue, file: segment.file };
        if (String(parsed.bytes.length) !== segment.bytes || sha256Bytes(parsed.bytes) !== segment.sha256)
            return { status: 'manual_recovery', issue: 'sealed_segment_digest_mismatch', file: segment.file };
        if (segment.first_seq !== String(expectedSeq) || segment.first_prev_hash !== expectedPrev)
            return { status: 'manual_recovery', issue: 'manifest_chain_gap', file: segment.file };
        const verified = verifyFileRecords(parsed, segment, {
            firstSeq: expectedSeq,
            firstPrev: expectedPrev,
        }, { allowLegacyPrefix: verifiedSegments.length === 0 && manifest.coverage.status === 'complete' });
        if (!verified.valid)
            return { status: 'manual_recovery', issue: 'sealed_segment_invalid', file: segment.file,
                issues: verified.issues };
        expectedSeq = BigInt(verified.nextSeq);
        expectedPrev = verified.lastHash;
        bytesLeft -= parsed.bytes.length;
        totalRecords += verified.chainRecords + verified.legacyRecords;
        legacyRecords += verified.legacyRecords;
        verifiedSegments.push({ file: segment.file, first_seq: segment.first_seq,
            last_seq: segment.last_seq, last_hash: segment.last_hash });
    }

    let activeBytes;
    const pending = manifest.active.state === 'pending';
    try { activeBytes = await readSegment(manifest.active.file,
        { maxBytes: Math.min(segmentBudget, bytesLeft) }); }
    catch (error) {
        if (pending && error && error.code === 'ENOENT') {
            return {
                status: 'safe_to_continue', history: manifest.coverage.status,
                recovery_action: 'create_pending_active', next_file: manifest.active.file,
                next_seq: manifest.active.first_seq, prev_hash: manifest.active.first_prev_hash,
                total_records: totalRecords, verified_segments: verifiedSegments,
            };
        }
        if (!pending && error && error.code === 'ENOENT')
            return { status: 'manual_recovery', issue: 'missing_ready_active', file: manifest.active.file };
        return readFailureResult(error, manifest.active.file);
    }
    if (activeBytes === null || activeBytes === undefined) {
        if (!pending)
            return { status: 'manual_recovery', issue: 'missing_ready_active', file: manifest.active.file };
        return {
            status: 'safe_to_continue', history: manifest.coverage.status,
            recovery_action: 'create_pending_active', next_file: manifest.active.file,
            next_seq: manifest.active.first_seq, prev_hash: manifest.active.first_prev_hash,
            total_records: totalRecords, verified_segments: verifiedSegments,
        };
    }
    const activeParsed = parseSegmentBytes(activeBytes, options, bytesLeft, recordBudget - totalRecords);
    if (!activeParsed.valid)
        return { status: activeParsed.status, issue: activeParsed.issue, file: manifest.active.file };
    if (pending && activeParsed.bytes.length !== 0)
        return { status: 'manual_recovery', issue: 'pending_active_not_empty', file: manifest.active.file };
    const activeDescriptor = { ...manifest.active, state: 'active' };
    const activeVerified = verifyFileRecords(activeParsed, activeDescriptor, {
        firstSeq: expectedSeq,
        firstPrev: expectedPrev,
    }, { allowLegacyPrefix: verifiedSegments.length === 0 && manifest.coverage.status === 'complete' });
    if (!activeVerified.valid)
        return { status: 'manual_recovery', issue: 'active_segment_invalid', file: manifest.active.file,
            issues: activeVerified.issues };
    if (activeVerified.nextSeq !== manifest.active.first_seq && activeVerified.chainRecords === 0)
        return { status: 'manual_recovery', issue: 'active_segment_start_mismatch', file: manifest.active.file };
    if (pending) {
        return {
            status: 'safe_to_continue', history: manifest.coverage.status,
            recovery_action: 'commit_active_ready', next_file: manifest.active.file,
            next_seq: manifest.active.first_seq, prev_hash: manifest.active.first_prev_hash,
            total_records: totalRecords,
            verified_segments: verifiedSegments,
        };
    }
    const verifiedRecords = totalRecords + activeVerified.chainRecords + activeVerified.legacyRecords;
    legacyRecords += activeVerified.legacyRecords;
    return {
        status: 'safe_to_continue', history: manifest.coverage.status,
        chain_trust: legacyRecords === 0 ? 'verified' : legacyRecords === verifiedRecords ? 'legacy' : 'mixed',
        completeness: manifest.coverage.status,
        first_seq: manifest.coverage.first_seq,
        last_seq: activeVerified.lastSeq || (expectedSeq > 1n ? String(expectedSeq - 1n) : null),
        last_hash: activeVerified.lastHash,
        total_records: verifiedRecords,
        verified_segments: verifiedSegments,
    };
}

function prepareRotation(manifest, sealedSummary, nextFile) {
    const check = validateManifest(manifest);
    if (!check.valid) throw new Error(`invalid manifest: ${check.issues.join('; ')}`);
    if (manifest.active.state !== 'ready') throw new Error('active segment is not ready');
    if (!isObject(sealedSummary)) throw new Error('sealed summary must be an object');
    if (!isSegmentFileName(nextFile))
        throw new Error('next active file must be a plain .jsonl basename');
    if (nextFile === manifest.active.file || manifest.segments.some((segment) => segment.file === nextFile))
        throw new Error('next active file already exists in manifest');
    const required = ['first_seq', 'last_seq', 'first_prev_hash', 'last_hash', 'sha256', 'bytes', 'record_count'];
    if (required.some((key) => sealedSummary[key] === undefined))
        throw new Error('sealed summary is incomplete');
    const expectedFirst = manifest.active.first_seq;
    const expectedPrev = manifest.active.first_prev_hash;
    if (sealedSummary.first_seq !== expectedFirst || sealedSummary.first_prev_hash !== expectedPrev)
        throw new Error('sealed summary does not begin at the active manifest anchor');
    const first = parseDecimal(sealedSummary.first_seq);
    const last = parseDecimal(sealedSummary.last_seq);
    if (first === null || last === null || last < first || last === MAX_SEQUENCE)
        throw new Error('sealed summary has an invalid or exhausted sequence range');
    if (typeof sealedSummary.last_hash !== 'string' || !HEX64_RE.test(sealedSummary.last_hash) ||
        typeof sealedSummary.sha256 !== 'string' || !HEX64_RE.test(sealedSummary.sha256) ||
        parseDecimal(sealedSummary.bytes, { allowZero: true }) === null ||
        parseDecimal(sealedSummary.record_count, { allowZero: true }) === null)
        throw new Error('sealed summary has invalid digest or size fields');
    const legacy = Number.isSafeInteger(sealedSummary.legacy_prefix_records)
        ? sealedSummary.legacy_prefix_records : manifest.active.legacy_prefix_records;
    if (legacy !== manifest.active.legacy_prefix_records)
        throw new Error('sealed summary legacy prefix count differs from active manifest');

    const sealed = {
        file: manifest.active.file,
        state: 'sealed',
        first_seq: sealedSummary.first_seq,
        last_seq: sealedSummary.last_seq,
        first_prev_hash: sealedSummary.first_prev_hash,
        last_hash: sealedSummary.last_hash,
        sha256: sealedSummary.sha256,
        bytes: sealedSummary.bytes,
        record_count: sealedSummary.record_count,
        legacy_prefix_records: legacy,
    };
    const next = {
        ...manifest,
        segments: [...manifest.segments, sealed],
        active: {
            file: nextFile,
            state: 'pending',
            first_seq: String(last + 1n),
            first_prev_hash: sealedSummary.last_hash,
            legacy_prefix_records: 0,
        },
    };
    const nextCheck = validateManifest(next);
    if (!nextCheck.valid) throw new Error(`rotation manifest invalid: ${nextCheck.issues.join('; ')}`);
    return next;
}

function markPendingActiveReady(manifest, emptyFileBytes) {
    const check = validateManifest(manifest);
    if (!check.valid) throw new Error(`invalid manifest: ${check.issues.join('; ')}`);
    if (manifest.active.state !== 'pending') throw new Error('active segment is not pending');
    if (emptyFileBytes !== 0) throw new Error('pending active file must be empty before it is marked ready');
    const next = { ...manifest, active: { ...manifest.active, state: 'ready' } };
    const nextCheck = validateManifest(next);
    if (!nextCheck.valid) throw new Error(`ready manifest invalid: ${nextCheck.issues.join('; ')}`);
    return next;
}

module.exports = {
    MANIFEST_KIND,
    MANIFEST_VERSION,
    DEFAULT_MAX_SEGMENT_BYTES,
    DEFAULT_MAX_RECORD_BYTES,
    validateManifest,
    verifySegmentSet,
    prepareRotation,
    markPendingActiveReady,
};
