'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { verifyFile, verifyFileStream } = require('./audit_chain');

const probe = process.env.EDR_ALERT_CHAIN_PROBE;
const nativeTest = (name, body) => test(name, {
    skip: probe ? false : 'EDR_ALERT_CHAIN_PROBE is required for real native alert-chain integration',
}, body);
const fixtures = path.join(__dirname, '..', 'tests', 'fixtures');

function folder(t) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-alert-chain-'));
    t.after(() => {
        assert.equal(path.dirname(path.resolve(directory)), path.resolve(os.tmpdir()));
        assert(path.basename(directory).startsWith('edr-alert-chain-'));
        fs.rmSync(directory, { recursive: true, force: true });
    });
    return directory;
}

function native(mode, file, ticks = []) {
    const result = spawnSync(probe, [mode, file, ...ticks], {
        encoding: 'utf8', windowsHide: true, timeout: 10000,
    });
    assert.ifError(result.error);
    return result;
}

function append(file, ticks) {
    const result = native('append', file, ticks);
    assert.equal(result.status, 0, result.stderr);
    return Number(result.stdout.trim());
}

async function rejectedUnchanged(file, brokenAt) {
    const before = fs.readFileSync(file);
    const streamed = await verifyFileStream(file, { highWaterMark: 7 });
    assert.equal(streamed.valid, false, JSON.stringify(streamed));
    assert.equal(streamed.status, 'broken');
    assert.equal(streamed.brokenAt, brokenAt);
    assert.equal(verifyFile(file).valid, false);
    for (const mode of ['open', 'open-callback'])
        assert.equal(native(mode, file).status, 2, `${mode} restart must reject the same bytes`);
    assert.deepEqual(fs.readFileSync(file), before, 'rejection must preserve the original bytes');
    return streamed;
}

nativeTest('native writer preserves uint64 alert timestamps and resumes the same chain across processes', async t => {
    const file = path.join(folder(t), 'alerts.jsonl');
    const ticks = ['0', '1', '9007199254740991', '9007199254740992',
        '9007199254740993', '134376660920188499', '134376660920188500',
        '134376660920188501', '18446744073709551615'];
    assert.equal(append(file, ticks.slice(0, 6)), 6);
    const prefix = fs.readFileSync(file);
    const initial = await verifyFileStream(file, { highWaterMark: 7 });
    assert.equal(initial.valid, true, JSON.stringify(initial));
    assert.equal(initial.total, 6);
    assert.equal(append(file, ticks.slice(6)), 9);
    assert.deepEqual(fs.readFileSync(file).subarray(0, prefix.length), prefix);
    const records = [];
    const verified = await verifyFileStream(file, {
        highWaterMark: 7, onRecord: value => records.push(value),
    });
    assert.equal(verified.valid, true, JSON.stringify(verified));
    assert.equal(verified.status, 'verified');
    assert.equal(verified.total, ticks.length);
    assert.deepEqual(records.map(x => x.ts_100ns), ticks);
    assert.deepEqual(records.map(x => x.fields.exact_ticks), ticks);
    assert.deepEqual(records.map(x => x.chain_seq), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert.equal(records[0].fields.text, '中文 🚀 "quoted" \\ \b\f\n\r\t\x01');
    assert.equal(verifyFile(file).valid, true);
});

nativeTest('native and Node reject low-bit timestamp, payload, chain and tail mutations', async t => {
    const directory = folder(t);
    const source = path.join(directory, 'source.jsonl');
    append(source, ['134376660920188499', '134376660920188500']);
    const original = fs.readFileSync(source, 'utf8');
    const cases = [
        ['tick', original.replace('"ts_100ns":"134376660920188500"',
            '"ts_100ns":"134376660920188501"'), 2],
        ['text', original.replace('quoted', 'qu0ted'), 1],
        ['sequence', original.replace('"chain_seq":2', '"chain_seq":3'), 2],
        ['unsafe-sequence', original.replace('"chain_seq":2', '"chain_seq":9007199254740992'), 2],
        ['tail', original.slice(0, -1), 2],
    ];
    for (const [tag, changed, line] of cases) {
        assert.notEqual(changed, original, `${tag} mutation must change bytes`);
        const file = path.join(directory, `${tag}.jsonl`);
        fs.writeFileSync(file, changed);
        await rejectedUnchanged(file, line);
    }
});

nativeTest('safe-number historical native chain resumes with exact string timestamps', async t => {
    const file = path.join(folder(t), 'safe.jsonl');
    fs.copyFileSync(path.join(fixtures, 'alert_chain_v1_safe.jsonl'), file);
    const prefix = fs.readFileSync(file);
    assert.equal((await verifyFileStream(file)).valid, true);
    assert.equal(native('open-callback', file).status, 0);
    assert.equal(append(file, ['134376660920188499']), 2);
    assert.deepEqual(fs.readFileSync(file).subarray(0, prefix.length), prefix);
    const result = await verifyFileStream(file);
    assert.equal(result.valid, true, JSON.stringify(result));
    assert.equal(result.status, 'verified');
    assert.equal(result.total, 2);
    const records = fs.readFileSync(file, 'utf8').trim().split('\n').map(JSON.parse);
    assert.equal(records[0].ts_100ns, 9007199254740991);
    assert.equal(records[1].ts_100ns, '134376660920188499');
});

nativeTest('unsafe-number historical native chains are explicitly incompatible even if a hash happens to match', async t => {
    const directory = folder(t);
    for (const name of ['alert_chain_v1_unsafe.jsonl', 'alert_chain_v1_unsafe_matching.jsonl']) {
        const file = path.join(directory, name);
        fs.copyFileSync(path.join(fixtures, name), file);
        const result = await rejectedUnchanged(file, 1);
        assert(result.issues.some(x => x.includes('unsafe integer')), JSON.stringify(result));
        assert.match(native('open', file).stderr, /incompatible unsafe integer/);
    }
    const original = fs.readFileSync(path.join(fixtures, 'alert_chain_v1_unsafe_matching.jsonl'), 'utf8');
    const alias = original.replace('"ts_100ns":9007199254740992', '"ts_100ns":9007199254740993');
    assert.notEqual(alias, original);
    const file = path.join(directory, 'unsafe-low-bit-alias.jsonl');
    fs.writeFileSync(file, alias);
    const result = await rejectedUnchanged(file, 1);
    assert(result.issues.some(x => x.includes('unsafe integer')));
});

nativeTest('unchained legacy prefix stays explicitly unhashed when the native writer starts a new chain', async t => {
    const file = path.join(folder(t), 'mixed.jsonl');
    const prefix = '{"rule":"legacy","ts_100ns":134376660920188499}\n';
    fs.writeFileSync(file, prefix);
    assert.equal((await verifyFileStream(file)).status, 'legacy');
    assert.equal(append(file, ['134376660920188499']), 1);
    assert.equal(append(file, ['134376660920188500']), 2);
    const result = await verifyFileStream(file);
    assert.equal(result.valid, true, JSON.stringify(result));
    assert.equal(result.status, 'mixed');
    assert.equal(result.legacyPrefix, 1);
    assert.equal(result.total, 3);
    assert(fs.readFileSync(file, 'utf8').startsWith(prefix));
});
