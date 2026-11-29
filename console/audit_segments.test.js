'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const { chainHashFor, payloadHashFor, ZERO_HASH } = require('./audit_chain');
const {
    MANIFEST_KIND,
    MANIFEST_VERSION,
    validateManifest,
    verifySegmentSet,
    prepareRotation,
    markPendingActiveReady,
} = require('./audit_segments');

function makeRecord(seq, prev, payload) {
    const hash = chainHashFor(seq, prev, payloadHashFor(payload));
    return {
        record: { ...payload, chain_seq: seq, chain_prev: prev, chain_hash: hash },
        hash,
    };
}

function makeLines(startSeq, previous, count, prefix = 'event') {
    const records = [];
    let prev = previous;
    for (let offset = 0; offset < count; offset++) {
        const seq = startSeq + offset;
        const { record, hash } = makeRecord(seq, prev, { type: `${prefix}-${seq}`, value: seq });
        records.push(record);
        prev = hash;
    }
    return { text: records.map(JSON.stringify).join('\n') + '\n', records, tail: prev };
}

function bytesInfo(text) {
    const bytes = Buffer.from(text, 'utf8');
    return {
        bytes: String(bytes.length),
        sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
        record_count: String(text === '' ? 0 : text.slice(0, -1).split('\n').length),
    };
}

function sealed(file, firstSeq, lastSeq, firstPrev, lastHash, text, legacyCount = 0) {
    return {
        file,
        state: 'sealed',
        first_seq: String(firstSeq),
        last_seq: String(lastSeq),
        first_prev_hash: firstPrev,
        last_hash: lastHash,
        ...bytesInfo(text),
        legacy_prefix_records: legacyCount,
    };
}

function completeManifest(segments, active) {
    return {
        kind: MANIFEST_KIND,
        version: MANIFEST_VERSION,
        stream: 'alerts',
        coverage: { status: 'complete', first_seq: '1', first_prev_hash: ZERO_HASH },
        segments,
        active,
    };
}

function segmentReader(entries) {
    return async (name, { maxBytes }) => {
        if (!Object.hasOwn(entries, name)) {
            const error = new Error(`missing ${name}`);
            error.code = 'ENOENT';
            throw error;
        }
        void maxBytes;
        return Buffer.from(entries[name], 'utf8');
    };
}

function diskFixture(t) {
    const os = require('node:os');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-segment-reader-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const first = makeLines(1, ZERO_HASH, 2);
    const active = makeLines(3, first.tail, 2);
    const manifest = completeManifest([sealed('alerts.jsonl', 1, 2, ZERO_HASH, first.tail, first.text)], {
        file: 'alerts.3.jsonl', state: 'ready', first_seq: '3', first_prev_hash: first.tail, legacy_prefix_records: 0,
    });
    const base = path.join(root, 'alerts.jsonl');
    fs.writeFileSync(base, first.text); fs.writeFileSync(path.join(root, manifest.active.file), active.text);
    const save = () => fs.writeFileSync(`${base}.segments.json`, JSON.stringify(manifest));
    save(); return { root, base, manifest, save, first, active };
}

test('production streaming reader authenticates every segment and retains a bounded tail', async t => {
    const fixture = diskFixture(t);
    const { readVerifiedLedger } = require('./verified_ledger');
    const result = await readVerifiedLedger(fixture.base, { retainRecords: 2, retainBytes: 1024 * 1024 });
    assert.equal(result.available, true); assert.equal(result.verification.total, 4);
    assert.deepEqual(result.records.map(row => row.chain_seq), [3, 4]);
    assert.equal(result.completeness.status, 'truncated');
});

test('manifest growth after stat cannot expand the descriptor read budget', async t => {
    const fixture = diskFixture(t);
    const promises = require('node:fs/promises');
    const originalOpen = promises.open;
    const manifestPath = `${fixture.base}.segments.json`;
    const capturedSize = fs.statSync(manifestPath).size;
    let enlarged = false, bytesRead = 0;
    promises.open = async function(file, ...args) {
        const handle = await originalOpen.call(this, file, ...args);
        if (file !== manifestPath) return handle;
        return new Proxy(handle, { get(target, key) {
            if (key === 'stat') return async (...statArgs) => {
                const result = await target.stat(...statArgs);
                if (!enlarged) {
                    enlarged = true;
                    fs.appendFileSync(manifestPath, ' '.repeat(8 * 1024 * 1024));
                }
                return result;
            };
            if (key === 'readFile') return async (...readArgs) => {
                const result = await target.readFile(...readArgs);
                bytesRead += Buffer.byteLength(result);
                return result;
            };
            if (key === 'read') return async (...readArgs) => {
                const result = await target.read(...readArgs);
                bytesRead += result.bytesRead;
                return result;
            };
            const value = Reflect.get(target, key);
            return typeof value === 'function' ? value.bind(target) : value;
        } });
    };
    try {
        const result = await require('./audit_chain').verifyFileStream(fixture.base);
        assert.equal(result.valid, false);
        assert.equal(result.status, 'unreadable');
        assert(enlarged);
        assert(bytesRead <= capturedSize, `manifest read ${bytesRead} bytes beyond captured ${capturedSize}`);
    } finally { promises.open = originalOpen; }
});

test('production segment reader rejects tamper, missing segments and pending commits', async t => {
    const { verifyFileStream } = require('./audit_chain');
    const fixture = diskFixture(t);
    fs.appendFileSync(fixture.base, '\n');
    assert.equal((await verifyFileStream(fixture.base)).valid, false);
    fs.unlinkSync(fixture.base);
    assert.equal((await verifyFileStream(fixture.base)).reason, 'missing_expected_segment');
    fs.writeFileSync(fixture.base, fixture.first.text);
    fixture.manifest.active.state = 'pending'; fixture.save();
    assert.equal((await verifyFileStream(fixture.base)).reason, 'segment_commit_pending');
});

test('production segments share global byte and record budgets', async t => {
    const fixture = diskFixture(t); const { verifyFileStream } = require('./audit_chain');
    assert.equal((await verifyFileStream(fixture.base, { maxRecords: 3 })).status, 'limit_exceeded');
    assert.equal((await verifyFileStream(fixture.base, { maxFileBytes: Buffer.byteLength(fixture.first.text) + 1 })).status, 'limit_exceeded');
});

test('a missing committed manifest cannot expose only the old genesis file', async t => {
    const fixture = diskFixture(t); const { verifyFileStream } = require('./audit_chain');
    fs.writeFileSync(`${fixture.base}.writer.lock`, 'edr-audit-segments-v1\n');
    fs.unlinkSync(`${fixture.base}.segments.json`);
    const result = await verifyFileStream(fixture.base);
    assert.equal(result.valid, false); assert.equal(result.reason, 'missing_segment_manifest');
});

test('production reader rejects a manifest that changes during a segment callback', async t => {
    const fixture = diskFixture(t); const { readVerifiedLedger } = require('./verified_ledger');
    const { verifyFileStream } = require('./audit_chain'); let changed = false;
    const result = await readVerifiedLedger(fixture.base, { retainRecords: 10, retainBytes: 1024 * 1024,
        verifyFileStream(file, options) { return verifyFileStream(file, { ...options, onRecord(...args) {
            options.onRecord(...args); if (!changed) { changed = true; fs.appendFileSync(`${fixture.base}.segments.json`, ' '); }
        } }); } });
    assert.equal(result.available, false); assert.deepEqual(result.records, []);
});

test('8 MiB record contract accepts records larger than 64 KiB and preserves query budgets', async t => {
    const fixture = diskFixture(t); const { verifyFileStream } = require('./audit_chain');
    const { record } = makeRecord(3, fixture.first.tail, { text: 'x'.repeat(100 * 1024) });
    fs.writeFileSync(path.join(fixture.root, fixture.manifest.active.file), JSON.stringify(record) + '\n');
    assert.equal((await verifyFileStream(fixture.base)).valid, true);
    assert.equal((await verifyFileStream(fixture.base, { maxRecordBytes: 64 * 1024 })).limit, 'record_bytes');
});

test('segment verification rejects unsafe chained payload integers even with a matching hash', async () => {
    const payload = { nested: { ts: 9007199254740992 } };
    const { record } = makeRecord(1, ZERO_HASH, payload);
    const manifest = completeManifest([], {
        file: 'alerts-active.jsonl', state: 'ready', first_seq: '1',
        first_prev_hash: ZERO_HASH, legacy_prefix_records: 0,
    });
    const result = await verifySegmentSet(manifest, segmentReader({
        'alerts-active.jsonl': JSON.stringify(record) + '\n',
    }));
    assert.equal(result.status, 'manual_recovery');
    assert.match(result.issues.join(' '), /unsafe integer/i);
});

test('shared v1 manifest fixture is accepted by the Node protocol validator', () => {
    for (const name of ['audit_segments_manifest_v1_complete.json',
        'audit_segments_manifest_v1_retained.json']) {
        const fixturePath = path.join(__dirname, '..', 'tests', 'fixtures', name);
        const manifest = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
        assert.deepEqual(validateManifest(manifest), { valid: true, issues: [] });
    }
});

test('v1 complete manifest validates global sequence and hash continuity', async () => {
    const first = makeLines(1, ZERO_HASH, 2, 'first');
    const second = makeLines(3, first.tail, 2, 'second');
    const active = makeLines(5, second.tail, 1, 'active');
    const manifest = completeManifest([
        sealed('alerts-0001.jsonl', 1, 2, ZERO_HASH, first.tail, first.text),
        sealed('alerts-0002.jsonl', 3, 4, first.tail, second.tail, second.text),
    ], {
        file: 'alerts-0003.jsonl', state: 'ready', first_seq: '5',
        first_prev_hash: second.tail, legacy_prefix_records: 0,
    });

    assert.deepEqual(validateManifest(manifest), { valid: true, issues: [] });
    const result = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': first.text,
        'alerts-0002.jsonl': second.text,
        'alerts-0003.jsonl': active.text,
    }));
    assert.equal(result.status, 'safe_to_continue');
    assert.equal(result.chain_trust, 'verified');
    assert.equal(result.completeness, 'complete');
    assert.equal(result.first_seq, '1');
    assert.equal(result.last_seq, '5');
    assert.equal(result.last_hash, active.tail);
    assert.equal(result.total_records, 5);
});

test('legacy prefix remains at the complete-history genesis before chain sequence 1', async () => {
    const first = makeLines(1, ZERO_HASH, 2, 'chained');
    const legacy = '{"kind":"legacy-alert","id":1}\n{"kind":"legacy-alert","id":2}\n';
    const text = legacy + first.text;
    const manifest = completeManifest([
        sealed('alerts-0001.jsonl', 1, 2, ZERO_HASH, first.tail, text, 2),
    ], {
        file: 'alerts-0002.jsonl', state: 'ready', first_seq: '3',
        first_prev_hash: first.tail, legacy_prefix_records: 0,
    });
    const result = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': text,
        'alerts-0002.jsonl': '',
    }));
    assert.equal(result.status, 'safe_to_continue');
    assert.equal(result.total_records, 4);
    assert.equal(result.chain_trust, 'mixed');
});

test('Windows segment aliases and device names cannot name a ledger file', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'tests', 'fixtures',
        'audit_segments_manifest_v1_complete.json'), 'utf8'));
    const first = makeLines(1, ZERO_HASH, 1);
    const aliased = prepareRotation(manifest, {
        first_seq: '1', last_seq: '1', first_prev_hash: ZERO_HASH, last_hash: first.tail,
        ...bytesInfo(first.text),
    }, 'alerts-next.jsonl');
    aliased.active.file = aliased.segments[0].file.slice(0, -6).toUpperCase() + '.jsonl';
    assert.equal(validateManifest(aliased).valid, false);
    const device = structuredClone(manifest);
    device.active.file = 'NUL.backup.jsonl';
    assert.equal(validateManifest(device).valid, false);
});

test('segment reads share byte and record budgets across the manifest', async () => {
    const first = makeLines(1, ZERO_HASH, 1);
    const next = makeLines(2, first.tail, 1);
    const manifest = completeManifest([
        sealed('first.jsonl', 1, 1, ZERO_HASH, first.tail, first.text),
    ], {
        file: 'next.jsonl', state: 'ready', first_seq: '2',
        first_prev_hash: first.tail, legacy_prefix_records: 0,
    });
    const read = segmentReader({ 'first.jsonl': first.text, 'next.jsonl': next.text });
    const byBytes = await verifySegmentSet(manifest, read, { maxTotalBytes: Buffer.byteLength(first.text) });
    assert.equal(byBytes.issue, 'history_over_byte_budget');
    const byRecords = await verifySegmentSet(manifest, read, { maxTotalRecords: 1 });
    assert.equal(byRecords.issue, 'history_over_record_budget');
});

test('a declared retained range is explicit and is never reported as complete history', async () => {
    const retained = makeLines(42, 'a'.repeat(64), 2, 'retained');
    const active = makeLines(44, retained.tail, 1, 'active');
    const manifest = {
        kind: MANIFEST_KIND,
        version: MANIFEST_VERSION,
        stream: 'incidents',
        coverage: { status: 'retained_range', first_seq: '42', first_prev_hash: 'a'.repeat(64) },
        segments: [sealed('incidents-0042.jsonl', 42, 43, 'a'.repeat(64), retained.tail, retained.text)],
        active: { file: 'incidents-0043.jsonl', state: 'ready', first_seq: '44',
            first_prev_hash: retained.tail, legacy_prefix_records: 0 },
    };
    assert.equal(validateManifest(manifest).valid, true);
    const result = await verifySegmentSet(manifest, segmentReader({
        'incidents-0042.jsonl': retained.text,
        'incidents-0043.jsonl': active.text,
    }));
    assert.equal(result.status, 'safe_to_continue');
    assert.equal(result.chain_trust, 'verified');
    assert.equal(result.completeness, 'retained_range');
    assert.equal(result.first_seq, '42');
    assert.equal(result.last_seq, '44');

    const arch = makeLines(1, ZERO_HASH, 41, 'archived');
    const withArchiveAndCheckpoint = {
        kind: MANIFEST_KIND,
        version: MANIFEST_VERSION,
        stream: 'responses',
        coverage: { status: 'retained_range', first_seq: '42', first_prev_hash: arch.tail },
        archived_segments: [sealed('responses-0001.jsonl', 1, 41, ZERO_HASH, arch.tail, arch.text)],
        checkpoint: { upto_seq: '41', upto_hash: arch.tail, pending_attempt: false, request_ids: ['req-1'] },
        segments: [],
        active: { file: 'responses-0042.jsonl', state: 'ready', first_seq: '42',
            first_prev_hash: arch.tail, legacy_prefix_records: 0 },
    };
    assert.equal(validateManifest(withArchiveAndCheckpoint).valid, true);
    assert.equal(validateManifest({
        ...withArchiveAndCheckpoint,
        checkpoint: { ...withArchiveAndCheckpoint.checkpoint, pending_attempt: true },
    }).valid, false);
    assert.equal(validateManifest({
        ...withArchiveAndCheckpoint,
        checkpoint: { ...withArchiveAndCheckpoint.checkpoint, upto_seq: '40' },
    }).valid, false);
});

test('missing indexed segment is manual recovery, never a new genesis', async () => {
    const first = makeLines(1, ZERO_HASH, 1, 'first');
    const second = makeLines(2, first.tail, 1, 'second');
    const manifest = completeManifest([
        sealed('alerts-0001.jsonl', 1, 1, ZERO_HASH, first.tail, first.text),
        sealed('alerts-0002.jsonl', 2, 2, first.tail, second.tail, second.text),
    ], { file: 'alerts-0003.jsonl', state: 'ready', first_seq: '3',
        first_prev_hash: second.tail, legacy_prefix_records: 0 });
    const result = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': first.text,
        'alerts-0003.jsonl': '',
    }));
    assert.equal(result.status, 'manual_recovery');
    assert.equal(result.issue, 'missing_expected_segment');
    assert.equal(result.file, 'alerts-0002.jsonl');
});

test('pending active segment exposes only the two declared crash recovery states', async () => {
    const first = makeLines(1, ZERO_HASH, 1, 'sealed');
    const manifest = completeManifest([
        sealed('alerts-0001.jsonl', 1, 1, ZERO_HASH, first.tail, first.text),
    ], { file: 'alerts-0002.jsonl', state: 'pending', first_seq: '2',
        first_prev_hash: first.tail, legacy_prefix_records: 0 });

    const missing = await verifySegmentSet(manifest, segmentReader({ 'alerts-0001.jsonl': first.text }));
    assert.equal(missing.status, 'safe_to_continue');
    assert.equal(missing.recovery_action, 'create_pending_active');
    assert.equal(missing.next_file, 'alerts-0002.jsonl');

    const empty = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': first.text,
        'alerts-0002.jsonl': '',
    }));
    assert.equal(empty.status, 'safe_to_continue');
    assert.equal(empty.recovery_action, 'commit_active_ready');

    const nonempty = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': first.text,
        'alerts-0002.jsonl': makeLines(2, first.tail, 1).text,
    }));
    assert.equal(nonempty.status, 'manual_recovery');
    assert.equal(nonempty.issue, 'pending_active_not_empty');
});

test('ready active missing, unreadable, over-budget and torn tail have distinct fail states', async () => {
    const first = makeLines(1, ZERO_HASH, 1, 'sealed');
    const manifest = completeManifest([
        sealed('alerts-0001.jsonl', 1, 1, ZERO_HASH, first.tail, first.text),
    ], { file: 'alerts-0002.jsonl', state: 'ready', first_seq: '2',
        first_prev_hash: first.tail, legacy_prefix_records: 0 });
    const missing = await verifySegmentSet(manifest, segmentReader({ 'alerts-0001.jsonl': first.text }));
    assert.equal(missing.status, 'manual_recovery');
    assert.equal(missing.issue, 'missing_ready_active');

    const unreadable = await verifySegmentSet(manifest, async (name) => {
        if (name === 'alerts-0002.jsonl') throw Object.assign(new Error('disk full'), { code: 'ENOSPC' });
        return Buffer.from(first.text);
    });
    assert.equal(unreadable.status, 'stop_writes');
    assert.equal(unreadable.issue, 'segment_read_failed');

    const overBudget = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': first.text, 'alerts-0002.jsonl': 'x'.repeat(32),
    }), { maxSegmentBytes: 16 });
    assert.equal(overBudget.status, 'stop_writes');
    assert.equal(overBudget.issue, 'segment_over_budget');

    const torn = await verifySegmentSet(manifest, segmentReader({
        'alerts-0001.jsonl': first.text, 'alerts-0002.jsonl': '{"partial":true}',
    }));
    assert.equal(torn.status, 'manual_recovery');
    assert.equal(torn.issue, 'incomplete_tail');
});

test('sealed byte tampering, duplicate sequence, hash gaps and blank physical rows are rejected', async () => {
    const first = makeLines(1, ZERO_HASH, 1, 'first');
    const second = makeLines(2, first.tail, 1, 'second');
    const base = completeManifest([
        sealed('alerts-0001.jsonl', 1, 1, ZERO_HASH, first.tail, first.text),
        sealed('alerts-0002.jsonl', 2, 2, first.tail, second.tail, second.text),
    ], { file: 'alerts-0003.jsonl', state: 'ready', first_seq: '3',
        first_prev_hash: second.tail, legacy_prefix_records: 0 });

    const tampered = await verifySegmentSet(base, segmentReader({
        'alerts-0001.jsonl': first.text.replace('first-1', 'editd-1'),
    }));
    assert.equal(tampered.status, 'manual_recovery');
    assert.equal(tampered.issue, 'sealed_segment_digest_mismatch');

    const duplicate = { ...base, segments: [
        base.segments[0], { ...base.segments[1], first_seq: '1', last_seq: '1',
            first_prev_hash: first.tail, record_count: '1' },
    ] };
    assert.equal(validateManifest(duplicate).valid, false);

    const oneRecord = makeLines(1, ZERO_HASH, 1, 'duplicate');
    const duplicatePhysicalText = oneRecord.text + oneRecord.text;
    const duplicatePhysical = completeManifest([
        sealed('alerts-0001.jsonl', 1, 2, ZERO_HASH, oneRecord.tail, duplicatePhysicalText),
    ], { file: 'alerts-0002.jsonl', state: 'ready', first_seq: '3',
        first_prev_hash: oneRecord.tail, legacy_prefix_records: 0 });
    duplicatePhysical.segments[0].record_count = '2';
    const duplicateResult = await verifySegmentSet(duplicatePhysical, segmentReader({
        'alerts-0001.jsonl': duplicatePhysicalText,
    }));
    assert.equal(duplicateResult.status, 'manual_recovery');
    assert.equal(duplicateResult.issue, 'sealed_segment_invalid');

    const gap = { ...base, segments: [base.segments[0], {
        ...base.segments[1], first_prev_hash: 'f'.repeat(64),
    }] };
    assert.equal(validateManifest(gap).valid, false);

    const blank = makeLines(1, ZERO_HASH, 1, 'blank');
    const withBlank = blank.text.replace('\n', '\n\n');
    const blankManifest = completeManifest([
        sealed('alerts-0001.jsonl', 1, 1, ZERO_HASH, blank.tail, withBlank),
    ], { file: 'alerts-0002.jsonl', state: 'ready', first_seq: '2',
        first_prev_hash: blank.tail, legacy_prefix_records: 0 });
    blankManifest.segments[0].record_count = '1';
    const blankResult = await verifySegmentSet(blankManifest, segmentReader({
        'alerts-0001.jsonl': withBlank, 'alerts-0002.jsonl': '',
    }));
    assert.equal(blankResult.status, 'manual_recovery');
    assert.equal(blankResult.issue, 'empty_record');
});

test('rotation prepares a manifest that retains every prior segment and predeclares the next active file', () => {
    const one = makeLines(1, ZERO_HASH, 1, 'one');
    const two = makeLines(2, one.tail, 1, 'two');
    const old = completeManifest([
        sealed('alerts-0001.jsonl', 1, 1, ZERO_HASH, one.tail, one.text),
    ], { file: 'alerts-0002.jsonl', state: 'ready', first_seq: '2',
        first_prev_hash: one.tail, legacy_prefix_records: 0 });
    const summary = {
        first_seq: '2', last_seq: '2', first_prev_hash: one.tail, last_hash: two.tail,
        ...bytesInfo(two.text), legacy_prefix_records: 0,
    };
    const pending = prepareRotation(old, summary, 'alerts-0003.jsonl');
    assert.equal(pending.segments.length, 2);
    assert.equal(pending.segments[0].file, 'alerts-0001.jsonl');
    assert.equal(pending.segments[1].file, 'alerts-0002.jsonl');
    assert.equal(pending.active.file, 'alerts-0003.jsonl');
    assert.equal(pending.active.state, 'pending');
    assert.equal(pending.active.first_seq, '3');
    assert.equal(pending.active.first_prev_hash, two.tail);
    assert.throws(() => markPendingActiveReady(pending, 1), /must be empty/);
    const ready = markPendingActiveReady(pending, 0);
    assert.equal(ready.active.state, 'ready');
    assert.equal(ready.segments.length, old.segments.length + 1);
});

test('manifest rejects path escape, missing fields, unsupported version, and ambiguous completeness', () => {
    const valid = completeManifest([], {
        file: 'alerts-active.jsonl', state: 'ready', first_seq: '1',
        first_prev_hash: ZERO_HASH, legacy_prefix_records: 0,
    });
    assert.equal(validateManifest(valid).valid, true);
    assert.equal(validateManifest({ ...valid, version: 2 }).valid, false);
    assert.equal(validateManifest({ ...valid, active: { ...valid.active, file: '..\\outside.jsonl' } }).valid, false);
    assert.equal(validateManifest({ ...valid, coverage: { ...valid.coverage, status: 'unknown' } }).valid, false);
    assert.equal(validateManifest({ ...valid, active: { ...valid.active, first_seq: 9007199254740992 } }).valid, false);
});
