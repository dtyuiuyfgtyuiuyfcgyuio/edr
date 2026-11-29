'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { chainHashFor, payloadHashFor, ZERO_HASH, verifyFileStream } = require('./audit_chain');
const { readVerifiedLedger } = require('./verified_ledger');

function chain(payloads) {
    let previous = ZERO_HASH;
    const records = payloads.map((payload, index) => {
        payload = JSON.parse(JSON.stringify(payload));
        const chain_seq = index + 1;
        const chain_hash = chainHashFor(chain_seq, previous, payloadHashFor(payload));
        const record = { ...payload, chain_seq, chain_prev: previous, chain_hash };
        previous = chain_hash;
        return record;
    });
    return `${records.map(JSON.stringify).join('\n')}\n`;
}

function phase(runId, caseId, step, action, phaseName, status) {
    return { runId, caseId, step, action, phase: phaseName, status };
}

async function writeLedger(t, payloads) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-console-semantic-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const file = path.join(directory, 'audit.jsonl');
    fs.writeFileSync(file, chain(payloads));
    return file;
}

test('console phase attempts and outcomes pair by identity while executions interleave', async t => {
    const file = await writeLedger(t, [
        phase('run-1', 'case-1', 1, 'terminate', 'attempt', 'planned'),
        phase('run-2', 'case-2', 1, 'suspend', 'attempt', 'planned'),
        phase('run-2', 'case-2', 1, 'suspend', 'outcome', 'suspended'),
        phase('run-1', 'case-1', 1, 'terminate', 'outcome', 'terminated'),
    ]);

    const verification = await verifyFileStream(file, { consoleAudit: true });
    assert.equal(verification.valid, true, JSON.stringify(verification));
    assert.equal(verification.semantic_trust?.status, 'verified');
    assert.equal(verification.semantic_trust?.phase_records, 4);
    assert.equal(verification.semantic_trust?.matched, 2);

    const generic = await verifyFileStream(file);
    assert.equal(generic.valid, true, JSON.stringify(generic));
    assert.equal(Object.hasOwn(generic, 'semantic_trust'), false);
});

test('unresolved console phase attempt is incomplete but its audit records remain readable', async t => {
    const file = await writeLedger(t, [
        phase('run-open', 'case-open', 3, 'quarantine', 'attempt', 'planned'),
        { action: 'terminate', status: 'local_only', target: { pid: 42 } },
    ]);

    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        consoleAudit: true });
    assert.equal(loaded.chain_trust.status, 'verified');
    assert.equal(loaded.available, true);
    assert.equal(loaded.records.length, 2);
    assert.equal(loaded.semantic_trust?.status, 'incomplete');
    assert.equal(loaded.semantic_trust?.pending_count, 1);
    assert.equal(loaded.semantic_trust?.pending?.length, 1);
    assert.deepEqual(loaded.semantic_trust?.pending?.[0], {
        runId: 'run-open', caseId: 'case-open', step: 3, action: 'quarantine',
    });
});

test('outcome_unknown remains explicit and does not become a successful phase pair', async t => {
    const file = await writeLedger(t, [
        phase('run-unknown', 'case-unknown', 1, 'suspend', 'attempt', 'planned'),
        phase('run-unknown', 'case-unknown', 1, 'suspend', 'outcome', 'outcome_unknown'),
    ]);

    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        consoleAudit: true });
    assert.equal(loaded.available, true);
    assert.equal(loaded.records.length, 2);
    assert.equal(loaded.semantic_trust?.status, 'incomplete');
    assert.equal(loaded.semantic_trust?.unknown_count, 1);
});

test('single-action and legacy records are advisory and remain readable', async t => {
    const file = await writeLedger(t, [
        { action: 'terminate', status: 'local_only', target: { pid: 42 } },
        { timestamp: '2026-11-14T00:00:00.000Z', action: 'quarantine', status: 'not_ready' },
        phase('run-old', undefined, 1, 'suspend', 'outcome', 'suspended'),
    ]);

    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        consoleAudit: true });
    assert.equal(loaded.available, true);
    assert.equal(loaded.records.length, 3);
    assert.equal(loaded.semantic_trust?.status, 'advisory');
    assert.equal(loaded.semantic_trust?.advisory_records, 3);
    assert.equal(loaded.semantic_trust?.phase_records, 0);
});

test('orphan outcome with complete phase identity is broken while records remain readable', async t => {
    const file = await writeLedger(t, [
        phase('run-orphan', 'case-orphan', 1, 'terminate', 'outcome', 'terminated'),
    ]);

    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        consoleAudit: true });
    assert.equal(loaded.available, true);
    assert.equal(loaded.records.length, 1);
    assert.equal(loaded.semantic_trust?.status, 'broken');
    assert.equal(loaded.semantic_trust?.brokenAt, 1);
});

test('duplicate console phase attempt is flagged without suppressing forensic records', async t => {
    const file = await writeLedger(t, [
        phase('run-dup', 'case-dup', 1, 'terminate', 'attempt', 'planned'),
        phase('run-dup', 'case-dup', 1, 'terminate', 'attempt', 'planned'),
    ]);

    const loaded = await readVerifiedLedger(file, { retainRecords: 10, retainBytes: 4096,
        consoleAudit: true });
    assert.equal(loaded.available, true);
    assert.equal(loaded.records.length, 2);
    assert.equal(loaded.semantic_trust?.status, 'broken');
    assert.equal(loaded.semantic_trust?.brokenAt, 2);
});
