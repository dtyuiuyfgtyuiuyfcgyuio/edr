'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { chainHashFor, payloadHashFor, ZERO_HASH, verifyChain, verifyFileStream } = require('./audit_chain');
const { readVerifiedLedger } = require('./verified_ledger');
const { createResponseAuditSemantics } = require('./response_audit_semantics');
const { MANIFEST_KIND, MANIFEST_VERSION } = require('./audit_segments');

function chain(payloads, start = 1, previous = ZERO_HASH) {
    let prev = previous;
    const records = payloads.map((payload, index) => {
        const chain_seq = start + index;
        const chain_hash = chainHashFor(chain_seq, prev, payloadHashFor(payload));
        const record = { ...payload, chain_seq, chain_prev: prev, chain_hash };
        prev = chain_hash;
        return record;
    });
    return { records, text: `${records.map(JSON.stringify).join('\n')}\n`, tail: prev };
}

function sealed(file, first, last, previous, chainResult, text = chainResult.text) {
    const bytes = Buffer.from(text, 'utf8');
    return {
        file, state: 'sealed', first_seq: String(first), last_seq: String(last),
        first_prev_hash: previous, last_hash: chainResult.tail,
        bytes: String(bytes.length), record_count: String(last - first + 1),
        legacy_prefix_records: 0,
        sha256: require('node:crypto').createHash('sha256').update(bytes).digest('hex'),
    };
}

function retainedManifest(archived, checkpoint, activeFirst, activePrev) {
    return {
        kind: MANIFEST_KIND, version: MANIFEST_VERSION, stream: 'responses',
        coverage: { status: 'retained_range', first_seq: String(activeFirst),
            first_prev_hash: activePrev },
        archived_segments: [archived], checkpoint, segments: [],
        active: { file: 'active.jsonl', state: 'ready', first_seq: String(activeFirst),
            first_prev_hash: activePrev, legacy_prefix_records: 0 },
    };
}

test('orphan native outcome keeps hash trust and fails response semantic trust', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-semantic-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'response-audit.jsonl');
    const record = chain([{ record_type: 'outcome', action: 'terminate',
        requestId: 'response-req-1-123456789abc', status: 'terminated' }]).records[0];
    fs.writeFileSync(file, `${JSON.stringify(record)}\n`);

    const verification = await verifyFileStream(file, { responseAudit: true });
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.deepEqual(verification.semantic_trust, {
        status: 'broken', brokenAt: 1,
        issues: ['line 1: outcome has no pending attempt'],
    });

    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        responseAudit: true });
    assert.equal(loaded.available, false);
    assert.equal(loaded.chain_trust.status, 'verified');
    assert.equal(loaded.semantic_trust.status, 'broken');
});

test('response semantics accepts native dry-run records and matching attempt/outcome pairs', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-semantic-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'response-audit.jsonl');
    const requestId = 'response-req-2-123456789abc';
    const raw = chain([
        { action: 'terminate', effective_mode: 'dry_run', requestId: 'response-dry-1-123456789abc', status: 'accepted' },
        { record_type: 'attempt', action: 'terminate', effective_mode: 'real', requestId },
        { record_type: 'outcome', action: 'terminate', effective_mode: 'real', requestId, status: 'terminated' },
    ]);
    fs.writeFileSync(file, raw.text);

    const verification = await verifyFileStream(file, { responseAudit: true });
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.deepEqual(verification.semantic_trust, { status: 'verified', issues: [] });
});

test('pending response attempt at EOF remains incomplete', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-pending-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'response-audit.jsonl');
    const raw = chain([{ record_type: 'attempt', action: 'terminate',
        requestId: 'response-pending-1-123456789abc' }]);
    fs.writeFileSync(file, raw.text);

    const verification = await verifyFileStream(file, { responseAudit: true });
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.deepEqual(verification.semantic_trust, {
        status: 'incomplete', brokenAt: 1,
        issues: ['line 1: pending attempt has no outcome at end of ledger'],
    });
    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        responseAudit: true });
    assert.equal(loaded.available, false);
    assert.equal(loaded.semantic_trust.status, 'incomplete');
});

test('response semantics rejects duplicate, interleaved, and mismatched attempt/outcome records', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-invalid-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const id1 = 'response-invalid-1-123456789abc';
    const id2 = 'response-invalid-2-123456789abc';
    const cases = [
        [{ record_type: 'attempt', action: 'terminate', requestId: id1 },
            { record_type: 'attempt', action: 'suspend', requestId: id2 }],
        [{ record_type: 'attempt', action: 'terminate', requestId: id1 },
            { record_type: 'outcome', action: 'suspend', requestId: id1 }],
        [{ record_type: 'attempt', action: 'terminate', requestId: id1 },
            { record_type: 'outcome', action: 'terminate', requestId: id2 }],
        [{ record_type: 'attempt', action: 'terminate', requestId: id1 },
            { record_type: 'outcome', action: 'terminate', requestId: id1 },
            { record_type: 'attempt', action: 'terminate', requestId: id1 }],
    ];
    for (const [index, payloads] of cases.entries()) {
        const file = path.join(directory, `${index}.jsonl`);
        fs.writeFileSync(file, chain(payloads).text);
        const verification = await verifyFileStream(file, { responseAudit: true });
        assert.equal(verification.valid, true, JSON.stringify(verification));
        assert.equal(verification.semantic_trust.status, 'broken', JSON.stringify(verification));
        assert.equal(verification.semantic_trust.brokenAt, index === 3 ? 3 : 2);
    }
});

test('response semantics carries a pending pair across sealed segments', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-segment-pair-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'ledger.jsonl');
    const id = 'response-segment-1-123456789abc';
    const first = chain([{ record_type: 'attempt', action: 'terminate', requestId: id }]);
    const second = chain([{ record_type: 'outcome', action: 'terminate', requestId: id }], 2, first.tail);
    fs.writeFileSync(path.join(directory, 'segment-1.jsonl'), first.text);
    fs.writeFileSync(path.join(directory, 'segment-2.jsonl'), second.text);
    fs.writeFileSync(path.join(directory, 'active.jsonl'), '');
    fs.writeFileSync(`${file}.segments.json`, JSON.stringify({
        kind: MANIFEST_KIND, version: MANIFEST_VERSION, stream: 'responses',
        coverage: { status: 'complete', first_seq: '1', first_prev_hash: ZERO_HASH },
        segments: [
            sealed('segment-1.jsonl', 1, 1, ZERO_HASH, first),
            sealed('segment-2.jsonl', 2, 2, first.tail, second),
        ],
        active: { file: 'active.jsonl', state: 'ready', first_seq: '3',
            first_prev_hash: second.tail, legacy_prefix_records: 0 },
    }));

    const verification = await verifyFileStream(file, { responseAudit: true });
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.deepEqual(verification.semantic_trust, { status: 'verified', issues: [] });
});

test('retained response checkpoint is proven from archived records', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-checkpoint-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'ledger.jsonl');
    const id = 'response-archive-1-123456789abc';
    const archived = chain([
        { record_type: 'attempt', action: 'terminate', requestId: id },
        { record_type: 'outcome', action: 'terminate', requestId: id },
    ]);
    const active = chain([{ action: 'terminate', effective_mode: 'dry_run',
        requestId: 'response-active-1-123456789abc', status: 'accepted' }], 3, archived.tail);
    const descriptor = sealed('archive-1.jsonl', 1, 2, ZERO_HASH, archived);
    const checkpoint = { upto_seq: '2', upto_hash: archived.tail,
        pending_attempt: false, request_ids: [id] };
    fs.writeFileSync(path.join(directory, descriptor.file), archived.text);
    fs.writeFileSync(path.join(directory, 'active.jsonl'), active.text);
    fs.writeFileSync(`${file}.segments.json`, JSON.stringify(
        retainedManifest(descriptor, checkpoint, 3, archived.tail)));

    const verification = await verifyFileStream(file, { responseAudit: true });
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.deepEqual(verification.semantic_trust, { status: 'verified', issues: [] });

    fs.writeFileSync(`${file}.segments.json`, JSON.stringify(retainedManifest(descriptor,
        { ...checkpoint, request_ids: ['response-forged-1-123456789abc'] }, 3, archived.tail)));
    const changedCheckpoint = await verifyFileStream(file, { responseAudit: true });
    assert.equal(changedCheckpoint.valid, true, JSON.stringify(changedCheckpoint));
    assert.equal(changedCheckpoint.semantic_trust.status, 'broken');
    assert.match(changedCheckpoint.semantic_trust.issues[0], /checkpoint request IDs/);

    fs.writeFileSync(`${file}.segments.json`, JSON.stringify(
        retainedManifest(descriptor, checkpoint, 3, archived.tail)));
    fs.unlinkSync(path.join(directory, descriptor.file));
    const missingArchive = await verifyFileStream(file, { responseAudit: true });
    assert.equal(missingArchive.valid, true, JSON.stringify(missingArchive));
    assert.equal(missingArchive.semantic_trust.status, 'unavailable');

    fs.writeFileSync(path.join(directory, descriptor.file), archived.text.replace('terminate', 'terminatx'));
    const changedArchive = await verifyFileStream(file, { responseAudit: true });
    assert.equal(changedArchive.valid, true, JSON.stringify(changedArchive));
    assert.equal(changedArchive.semantic_trust.status, 'broken');
    assert.match(changedArchive.semantic_trust.issues[0], /integrity check failed/);
});

test('hash verification remains generic for native response semantic fields', async t => {
    const record = chain([{ record_type: 'outcome', action: 'terminate', status: 'terminated' }]);
    const raw = record.text;
    assert.equal(verifyChain(raw).valid, true);
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-hash-only-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'response-audit.jsonl');
    fs.writeFileSync(file, raw);
    const verification = await verifyFileStream(file);
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.equal(Object.hasOwn(verification, 'semantic_trust'), false);
});

test('native semantic replay preserves the bounded request ID checkpoint order', () => {
    const semantic = createResponseAuditSemantics();
    const makeId = index => `window-${index}-123456789abc`;
    const hash = 'a'.repeat(64);
    for (let index = 0; index <= 50000; index++)
        semantic.consume({ requestId: makeId(index), chain_seq: index + 1, chain_hash: hash }, index + 1);
    semantic.consume({ requestId: makeId(0), chain_seq: 50002, chain_hash: hash }, 50002);

    semantic.verifyCheckpoint({
        upto_seq: '50002', upto_hash: hash, pending_attempt: false,
        request_ids: Array.from({ length: 49999 }, (_, index) => makeId(index + 2))
            .concat(makeId(0)),
    });
    assert.equal(semantic.finish().status, 'verified');
});
