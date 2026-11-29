'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { verifyFileStream } = require('./audit_chain');
const { createRuntime } = require('./server');
const { loadIncidentsAsync } = require('./incidents');

const quietLogger = { log() {}, warn() {}, error() {} };
const probe = process.env.EDR_INCIDENT_CHAIN_PROBE;
const nativeTest = (name, body) => test(name, {
    skip: probe ? false : 'EDR_INCIDENT_CHAIN_PROBE is required for real native incident-chain integration',
}, body);

function runProbe(...args) {
    const result = spawnSync(probe, args, { encoding: 'utf8', windowsHide: true });
    assert.equal(result.error, undefined, result.error && result.error.message);
    return result;
}

function appendNative(file, id, ticks) {
    const max = 18446744073709551615n;
    const value = BigInt(ticks);
    const firstStage = value === max ? (value - 1n).toString() : ticks;
    const secondStage = value === max ? ticks : (value + 1n).toString();
    const result = runProbe('append', file, id, ticks, ticks, firstStage, secondStage);
    assert.equal(result.status, 0, result.stderr || result.stdout);
}

function request(url, key) {
    return new Promise((resolve, reject) => {
        const call = http.request(url, { headers: { 'x-api-key': key } }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('error', reject);
            response.on('end', () => resolve({
                status: response.statusCode,
                body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            }));
        });
        call.on('error', reject);
        call.end();
    });
}

async function withRuntime(t, callback) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-incident-native-'));
    const runtime = createRuntime({
        dataDir,
        env: { EDR_READ_API_KEY: 'reader' },
        logger: quietLogger,
    });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });
    await callback(dataDir, `http://127.0.0.1:${runtime.server.address().port}`);
}

nativeTest('production native rotation survives process restarts and streams every segment through HTTP', async t => {
    await withRuntime(t, async (dataDir, base) => {
        const file = path.join(dataDir, 'incidents.jsonl');
        for (let index = 0; index < 3; ++index) {
            const result = runProbe('append-rotating', file, `rotated-${index}`, '100', '100', '100', '101');
            assert.equal(result.status, 0, result.stderr || result.stdout);
        }
        const manifest = JSON.parse(fs.readFileSync(`${file}.segments.json`, 'utf8'));
        assert.equal(manifest.segments.length, 2);
        assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).chain_seq, 1);
        const verified = await verifyFileStream(file);
        assert.equal(verified.status, 'verified'); assert.equal(verified.total, 3);
        const response = await request(`${base}/api/incidents?limit=10`, 'reader');
        assert.equal(response.status, 200); assert.equal(response.body.incidents.length, 3);
        fs.appendFileSync(file, 'tamper\n');
        assert.equal((await request(`${base}/api/incidents?limit=10`, 'reader')).status, 503);
        assert.notEqual(runProbe('open', file).status, 0);
    });
});

nativeTest('a native record larger than 64 KiB is accepted under the shared 8 MiB record contract', async t => {
    await withRuntime(t, async (dataDir, base) => {
        const file = path.join(dataDir, 'incidents.jsonl');
        const result = runProbe('append-large', file, 'large-native', '100', '100', '100', '101');
        assert.equal(result.status, 0, result.stderr || result.stdout);
        assert(fs.statSync(file).size > 64 * 1024);
        assert.equal((await verifyFileStream(file)).status, 'verified');
        assert.equal((await request(`${base}/api/incidents/large-native`, 'reader')).status, 200);
    });
});

nativeTest('real native incident writer survives restarts and preserves exact uint64 timestamps through Node and API', async t => {
    await withRuntime(t, async (dataDir, base) => {
        const file = path.join(dataDir, 'incidents.jsonl');
        const ticks = [
            '9007199254740991',
            '9007199254740992',
            '9007199254740993',
            '18446744073709551615',
        ];
        for (let index = 0; index < ticks.length; index += 1)
            appendNative(file, `native-${index}`, ticks[index]);

        const reopened = runProbe('open', file);
        assert.equal(reopened.status, 0, reopened.stderr || reopened.stdout);
        assert.equal(reopened.stdout.trim(), '4');

        const raw = fs.readFileSync(file, 'utf8');
        assert.equal(raw.endsWith('\n'), true);
        const records = raw.trimEnd().split('\n').map(JSON.parse);
        assert.deepEqual(records.map(row => row.chain_seq), [1, 2, 3, 4]);
        for (let index = 0; index < records.length; index += 1) {
            assert.equal(records[index].lastSeen100ns, ticks[index]);
            const isMax = BigInt(ticks[index]) === 18446744073709551615n;
            assert.equal(records[index].stages[0].firstSeen100ns,
                isMax ? (BigInt(ticks[index]) - 1n).toString() : ticks[index]);
            assert.equal(records[index].stages[1].firstSeen100ns,
                isMax ? ticks[index] : (BigInt(ticks[index]) + 1n).toString());
        }
        const verified = await verifyFileStream(file);
        assert.equal(verified.status, 'verified');
        const loaded = await loadIncidentsAsync(dataDir);
        assert.equal(loaded.integrity.status, 'verified');
        assert.equal(loaded.completeness.status, 'complete');
        assert.deepEqual(loaded.incidents.map(item => item.id),
            ['native-3', 'native-2', 'native-1', 'native-0']);
        assert.equal(loaded.incidents[0].lastSeen100ns, '18446744073709551615');
        assert.equal(loaded.incidents[2].lastSeen100ns, '9007199254740992');
        assert.equal(loaded.incidents[2].stages[1].firstSeen100ns, '9007199254740993');

        const response = await request(`${base}/api/incidents?limit=10`, 'reader');
        assert.equal(response.status, 200);
        assert.equal(response.body.integrity.status, 'verified');
        assert.equal(response.body.completeness.status, 'complete');
        assert.equal(response.body.incidents[0].lastSeen100ns, '18446744073709551615');
        assert.equal(typeof response.body.incidents[0].lastSeen100ns, 'string');
    });
});

nativeTest('native restart accepts safe-number historical bytes and appends a string timestamp chain record', async t => {
    await withRuntime(t, async (dataDir, base) => {
        const file = path.join(dataDir, 'incidents.jsonl');
        const historical = '{"id":"legacy-safe","kind":"open","firstSeen100ns":9007199254740991,' +
            '"lastSeen100ns":9007199254740991,"chain_seq":1,' +
            '"chain_prev":"0000000000000000000000000000000000000000000000000000000000000000",' +
            '"chain_hash":"ccc4bea8673b3738a672e6797493df6ca6aac07b691ba0144573987c84cb1d2f"}\n';
        fs.writeFileSync(file, historical);
        const reopened = runProbe('open', file);
        assert.equal(reopened.status, 0, reopened.stderr || reopened.stdout);
        assert.equal(reopened.stdout.trim(), '1');
        appendNative(file, 'after-legacy', '9007199254740992');

        const raw = fs.readFileSync(file, 'utf8');
        assert.equal(raw.startsWith(historical), true, 'safe historical bytes must remain unchanged');
        const verification = await verifyFileStream(file);
        assert.equal(verification.status, 'verified');
        const loaded = await loadIncidentsAsync(dataDir);
        assert.equal(loaded.integrity.status, 'verified');
        assert.equal(loaded.incidents.find(item => item.id === 'legacy-safe').lastSeen100ns,
            '9007199254740991');
        assert.equal(loaded.incidents.find(item => item.id === 'after-legacy').lastSeen100ns,
            '9007199254740992');
        const response = await request(`${base}/api/incidents?limit=10`, 'reader');
        assert.equal(response.status, 200);
        assert.equal(response.body.integrity.status, 'verified');
        assert.equal(response.body.incidents.find(item => item.id === 'legacy-safe').firstSeen100ns,
            '9007199254740991');
    });
});

nativeTest('tampered native incident chain is rejected by Node, API, and native restart without modifying bytes', async t => {
    await withRuntime(t, async (dataDir, base) => {
        const file = path.join(dataDir, 'incidents.jsonl');
        appendNative(file, 'tamper-case', '9007199254740993');
        const original = fs.readFileSync(file, 'utf8');
        const tampered = original.replace('"lastSeen100ns":"9007199254740993"',
            '"lastSeen100ns":"9007199254740994"');
        assert.notEqual(tampered, original, 'test must change the persisted native timestamp');
        fs.writeFileSync(file, tampered);

        const verification = await verifyFileStream(file);
        assert.equal(verification.status, 'broken');
        const response = await request(`${base}/api/incidents`, 'reader');
        assert.equal(response.status, 503);
        assert.equal(response.body.integrity.status, 'broken');
        const beforeRestart = fs.readFileSync(file, 'utf8');
        const reopened = runProbe('open', file);
        assert.notEqual(reopened.status, 0);
        assert.equal(fs.readFileSync(file, 'utf8'), beforeRestart);
    });
});

nativeTest('unsafe-number incident history is rejected explicitly by Node and native replay', async t => {
    await withRuntime(t, async (dataDir, base) => {
        const file = path.join(dataDir, 'incidents.jsonl');
        appendNative(file, 'unsafe-case', '9007199254740993');
        const original = fs.readFileSync(file, 'utf8');
        const unsafe = original.replace('"lastSeen100ns":"9007199254740993"',
            '"lastSeen100ns":9007199254740993');
        assert.notEqual(unsafe, original, 'test must encode the timestamp as an unsafe JSON number');
        fs.writeFileSync(file, unsafe);

        const verification = await verifyFileStream(file);
        assert.equal(verification.status, 'broken');
        assert(verification.issues.some(issue => issue.includes('unsafe integer')));
        const response = await request(`${base}/api/incidents`, 'reader');
        assert.equal(response.status, 503);
        assert.equal(response.body.integrity.status, 'broken');
        const beforeRestart = fs.readFileSync(file, 'utf8');
        const reopened = runProbe('open', file);
        assert.notEqual(reopened.status, 0);
        assert.equal(fs.readFileSync(file, 'utf8'), beforeRestart);
    });
});
