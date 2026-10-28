'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

const timestamp = '2026-10-28T06:00:00.000Z';
const cases = [
    { route: '/ingest/events', ledger: 'events', body: {
        eventId: 'durable-event', type: 'PROCESS_START', timestamp,
        pid: 1234, process_guid: 'durable-process',
    } },
    { route: '/ingest', ledger: 'alerts', body: {
        id: 'durable-alert', rule: 'DURABILITY', severity: 'high', timestamp,
        event: { type: 'PROCESS_START', pid: 1234 },
    } },
    { route: '/ingest/falco', ledger: 'alerts', body: {
        rule: 'Durable Falco alert', priority: 'Warning', time: timestamp,
        source: 'syscall', hostname: 'durability-host', tags: [],
        output: 'durability fixture', output_fields: { 'proc.pid': 1234 },
    } },
];

async function fixture(t) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-ingest-durability-'));
    const runtime = createRuntime({ dataDir, env: {}, logger: { log() {}, warn() {}, error() {} } });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        const target = path.resolve(dataDir);
        assert.equal(path.dirname(target), path.resolve(os.tmpdir()));
        assert(path.basename(target).startsWith('edr-ingest-durability-'));
        fs.rmSync(target, { recursive: true, force: true });
    });
    const send = (route, body) => new Promise((resolve, reject) => {
        const req = http.request({
            host: '127.0.0.1', port: runtime.server.address().port, path: route,
            method: body === undefined ? 'GET' : 'POST',
            headers: body === undefined ? {} : { 'content-type': 'application/json' },
        }, res => {
            let text = '';
            res.setEncoding('utf8');
            res.on('data', data => { text += data; });
            res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(text) }));
            res.on('error', reject);
        });
        req.on('error', reject);
        req.end(body === undefined ? undefined : JSON.stringify(body));
    });
    return { ...runtime, send };
}

// Inject at the real filesystem boundary; HTTP, persistence, cache and indexes
// all remain production code. Each test runs serially in this isolated worker.
function injectFailure(file, stage, occurrence = 1) {
    const original = { openSync: fs.openSync, writeFileSync: fs.writeFileSync,
        fsyncSync: fs.fsyncSync, closeSync: fs.closeSync };
    let descriptor;
    let appends = 0;
    let fired = false;
    const fail = () => {
        fired = true;
        const error = new Error('injected ledger failure');
        error.code = 'ENOSPC';
        throw error;
    };
    fs.openSync = function (target, flags, ...args) {
        const selected = typeof target === 'string' && path.resolve(target) === path.resolve(file) &&
            typeof flags === 'string' && flags.startsWith('a') && ++appends === occurrence;
        if (selected && stage === 'open') fail();
        const result = original.openSync.call(this, target, flags, ...args);
        if (selected) descriptor = result;
        return result;
    };
    fs.writeFileSync = function (target, ...args) {
        if (!fired && target === descriptor && ['write', 'partial', 'write-and-close'].includes(stage)) {
            if (stage === 'partial') original.writeFileSync(target, '{"partial":', 'utf8');
            fail();
        }
        return original.writeFileSync.call(this, target, ...args);
    };
    fs.fsyncSync = function (target, ...args) {
        if (!fired && target === descriptor && stage === 'fsync') fail();
        return original.fsyncSync.call(this, target, ...args);
    };
    fs.closeSync = function (target, ...args) {
        const result = original.closeSync.call(this, target, ...args);
        if (target === descriptor && !fired && stage === 'close') fail();
        if (target === descriptor && stage === 'write-and-close') {
            const error = new Error('injected secondary close failure');
            error.code = 'EIO';
            throw error;
        }
        return result;
    };
    return () => { Object.assign(fs, original); assert(fired, 'the targeted real file operation must fail'); };
}

for (const item of cases) {
    test(`${item.route}: failed open remains retryable without publishing memory or dedup`, async t => {
        const runtime = await fixture(t);
        const restore = injectFailure(runtime.files[item.ledger], 'open');
        try { assert((await runtime.send(item.route, item.body)).status >= 500); }
        finally { restore(); }
        const stats = (await runtime.send('/api/stats')).body;
        assert.equal(stats[item.ledger === 'events' ? 'events' : 'total'], 0);
        assert.equal(stats.processes, 0);
        const retry = await runtime.send(item.route, item.body);
        assert.equal(retry.status, 200);
        assert.equal(retry.body.dedup, item.ledger === 'events' ? 0 : false);
        const lines = fs.readFileSync(runtime.files[item.ledger], 'utf8').trim().split('\n').map(JSON.parse);
        assert.equal(lines.length, 1);
        const duplicate = await runtime.send(item.route, item.body);
        assert.equal(duplicate.status, 200);
        assert.equal(duplicate.body.dedup, item.ledger === 'events' ? 1 : true);
        assert.equal(fs.readFileSync(runtime.files[item.ledger], 'utf8').trim().split('\n').length, 1);
    });

    for (const stage of ['write', 'partial', 'fsync', 'close', 'write-and-close']) {
        test(`${item.route}: ${stage} failure latches uncertainty without successful dedup`, async t => {
            const runtime = await fixture(t);
            const restore = injectFailure(runtime.files[item.ledger], stage);
            try { assert((await runtime.send(item.route, item.body)).status >= 500); }
            finally { restore(); }
            const before = fs.readFileSync(runtime.files[item.ledger], 'utf8');
            const stats = (await runtime.send('/api/stats')).body;
            assert.equal(stats[item.ledger === 'events' ? 'events' : 'total'], 0);
            assert.equal(stats.processes, 0);
            assert.equal(stats.ingest_storage[item.ledger].state, 'recovery_required');
            assert.equal(stats.ingest_storage[item.ledger].error_code, 'ENOSPC');
            const retry = await runtime.send(item.route, item.body);
            assert.equal(retry.status, 503);
            assert.equal(retry.body.code, 'ingest_storage_unavailable');
            assert.equal(fs.readFileSync(runtime.files[item.ledger], 'utf8'), before);
            const healthy = cases.find(candidate => candidate.ledger !== item.ledger);
            assert.equal((await runtime.send(healthy.route, healthy.body)).status, 200,
                'a fault in one ledger must not reject the other healthy ledger');
        });
    }

    test(`${item.route}: an existing unfinished tail is preserved and blocks append`, async t => {
        const runtime = await fixture(t);
        const torn = '{"unfinished":true}'; // Parseable JSON still needs its commit newline.
        fs.writeFileSync(runtime.files[item.ledger], torn);
        const response = await runtime.send(item.route, item.body);
        assert.equal(response.status, 503);
        assert.equal(response.body.code, 'ingest_storage_unavailable');
        assert.equal(fs.readFileSync(runtime.files[item.ledger], 'utf8'), torn);
        const stats = (await runtime.send('/api/stats')).body;
        assert.equal(stats[item.ledger === 'events' ? 'events' : 'total'], 0);
    });
}

test('an events batch retries the uncommitted item and deduplicates only its durable prefix', async t => {
    const runtime = await fixture(t);
    const batch = [cases[0].body, { ...cases[0].body, eventId: 'second-event', process_guid: 'second-process' }];
    const restore = injectFailure(runtime.files.events, 'open', 2);
    try { assert.equal((await runtime.send('/ingest/events', batch)).status, 500); }
    finally { restore(); }
    assert.equal((await runtime.send('/api/stats')).body.events, 1);
    assert.deepEqual(await runtime.send('/ingest/events', batch), {
        status: 200, body: { ok: true, accepted: 1, dedup: 1 },
    });
    assert.equal(fs.readFileSync(runtime.files.events, 'utf8').trim().split('\n').map(JSON.parse).length, 2);
    assert.deepEqual(await runtime.send('/ingest/events', batch), {
        status: 200, body: { ok: true, accepted: 0, dedup: 2 },
    });
});
