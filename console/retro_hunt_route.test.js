'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

const quietLogger = { log() {}, warn() {}, error() {} };

test('retro hunt route includes retained files with shared completeness metadata', async t => {
    const runtime = await fixture(t, { EDR_ADMIN_API_KEY: 'admin-key' });
    fs.writeFileSync(path.join(runtime.dataDir, 'events.jsonl'), '{}\n');
    fs.writeFileSync(path.join(runtime.dataDir, 'events.jsonl.1'), '{"query":"retained.example"}\n');
    const response = await runtime.send('/api/hunt/retro', { method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'retained.example' }] } });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.matched_lines, 1);
    assert.equal(body.matches[0].events_file, 'events.jsonl.1');
    assert.equal(body.completeness.status, 'complete');
    assert(Number.isSafeInteger(body.read_bytes));
});

// Same boot pattern as server.test.js: real loopback HTTP server on an
// ephemeral port, per-test dataDir under the OS temp dir.
function localHttpRequest(url, { method = 'GET', headers, body } = {}) {
    return new Promise((resolve, reject) => {
        const request = http.request(url, { method, headers }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('error', reject);
            response.on('end', () => {
                try {
                    const emptyBody = [204, 205, 304].includes(response.statusCode);
                    resolve(new Response(emptyBody ? null : Buffer.concat(chunks), {
                        status: response.statusCode,
                        statusText: response.statusMessage,
                        headers: response.headers,
                    }));
                } catch (error) { reject(error); }
            });
        });
        request.on('error', reject);
        request.end(body);
    });
}

async function fixture(t, env = {}, options = {}) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-retro-hunt-route-'));
    const runtime = createRuntime({ dataDir, env, logger: quietLogger, ...options });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });
    const base = `http://127.0.0.1:${runtime.server.address().port}`;
    const send = (url, { key, body, ...options } = {}) => localHttpRequest(`${base}${url}`, {
        ...options,
        headers: {
            ...(body === undefined ? {} : { 'content-type': 'application/json' }),
            ...(key === undefined ? {} : { 'x-api-key': key }),
            ...(options.headers || {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { ...runtime, base, dataDir, send };
}

test('retro hunt routes enforce their admin and read API key roles', async t => {
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
    });
    const body = { iocs: [{ type: 'ipv4', value: '10.0.0.1' }] };
    assert.equal((await runtime.send('/api/hunt/retro', { method: 'POST' })).status, 401);
    assert.equal((await runtime.send('/api/hunt/retro', { method: 'POST', key: 'read-key', body })).status, 401);
    assert.equal((await runtime.send('/api/hunt/retro', { method: 'POST', key: 'sensor-key', body })).status, 401);
    assert.equal((await runtime.send('/api/hunt/retro', { key: 'sensor-key' })).status, 401);
    assert.equal((await runtime.send('/api/hunt/retro', { key: 'admin-key' })).status, 401);
    assert.equal((await runtime.send('/api/hunt/retro', { method: 'POST', key: 'admin-key', body })).status, 200);
    assert.equal((await runtime.send('/api/hunt/retro', { key: 'read-key' })).status, 200);
});

test('retro hunt start returns 503 when no admin API key is configured', async t => {
    const runtime = await fixture(t, { EDR_READ_API_KEY: 'read-key' });
    const response = await runtime.send('/api/hunt/retro', {
        method: 'POST', key: 'read-key', body: { iocs: [] },
    });
    assert.equal(response.status, 503);
});

test('retro hunt start validates the IOC set and byte bounds with 400 responses', async t => {
    const runtime = await fixture(t, { EDR_ADMIN_API_KEY: 'admin-key' });
    const post = body => runtime.send('/api/hunt/retro', { method: 'POST', key: 'admin-key', body });
    const invalid = await post({ iocs: [{ type: 'sha256', value: 'nothex' }] });
    assert.equal(invalid.status, 400);
    assert.match((await invalid.json()).error, /64 hexadecimal/);
    assert.equal((await post({ iocs: 'nope' })).status, 400);
    assert.equal((await post({ iocs: [{ type: 'ipv4', value: '1.2.3.256' }] })).status, 400);
    assert.equal((await post({ iocs: [], max_bytes: 1024 })).status, 400);
    assert.equal((await post({ iocs: [], max_bytes: 600 * 1024 * 1024 })).status, 400);
    assert.equal((await post({ iocs: [], max_bytes: '32MiB' })).status, 400);
    assert.equal((await post({ iocs: [], unknown: true })).status, 400);
    assert.equal((await post('not-an-object')).status, 400);
    const withQuery = await runtime.send('/api/hunt/retro?limit=1', {
        method: 'POST', key: 'admin-key', body: { iocs: [] },
    });
    assert.equal(withQuery.status, 400);
});

test('retro hunt list and detail roundtrip with 404 for unknown ids', async t => {
    const runtime = await fixture(t, {
        EDR_ADMIN_API_KEY: 'admin-key', EDR_READ_API_KEY: 'read-key',
    });
    const created = await (await runtime.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'evil.example.com' }] },
    })).json();
    assert.match(created.hunt_id, /^hunt-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.equal(created.ioc_count, 1);
    assert.equal(created.events_file, 'events.jsonl');
    assert.equal(created.stopped_reason, 'missing_file');
    assert.deepEqual(created.matches, []);

    const list = await (await runtime.send('/api/hunt/retro', { key: 'read-key' })).json();
    assert.equal(list.hunts.length, 1);
    assert.equal(list.hunts[0].hunt_id, created.hunt_id);
    assert.equal(list.hunts[0].match_count, 0);
    assert.equal(list.hunts[0].source, 'memory');
    assert.equal('matches' in list.hunts[0], false);
    assert.equal(JSON.stringify(list).includes(runtime.dataDir), false);

    const detailResponse = await runtime.send(`/api/hunt/retro/${created.hunt_id}`, { key: 'read-key' });
    assert.equal(detailResponse.status, 200);
    assert.deepEqual(await detailResponse.json(), { ...created, source: 'memory' });
    assert.equal((await runtime.send('/api/hunt/retro/hunt-does-not-exist', { key: 'read-key' })).status, 404);
});

test('a retro hunt sweeps events ingested after startup and persists a summary', async t => {
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
    });
    const hash = 'ab'.repeat(32);
    const baseEvent = { host: 'host-a', boot_id: 'boot-a', pid: 900, start_time: '2026-10-20T09:00:00Z' };
    const events = [
        { ...baseEvent, eventId: 'evt-1', type: 'NETWORK_CONNECT', timestamp: '2026-10-20T10:00:00Z', dst_ip: '203.0.113.7' },
        { ...baseEvent, eventId: 'evt-2', type: 'DNS_LOOKUP', timestamp: '2026-10-20T10:01:00Z', query: 'c2.evil.example.com' },
        { ...baseEvent, eventId: 'evt-3', type: 'FILE_WRITE', timestamp: '2026-10-20T10:02:00Z', sha256: hash },
        { ...baseEvent, eventId: 'evt-4', type: 'DNS_LOOKUP', timestamp: '2026-10-20T10:03:00Z', query: 'benign.example.org' },
    ];
    assert.equal((await runtime.send('/ingest/events', { method: 'POST', key: 'sensor-key', body: events })).status, 200);
    const hunt = await (await runtime.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [
            { type: 'ipv4', value: '203.0.113.7' },
            { type: 'domain', value: 'evil.example.com' },
            { type: 'sha256', value: hash },
        ] },
    })).json();
    assert.equal(hunt.stopped_reason, null);
    assert.equal(hunt.ioc_count, 3);
    assert.equal(hunt.scanned_lines, 4);
    assert.equal(hunt.matched_lines, 3);
    assert.equal(hunt.matches.length, 3);
    const samples = hunt.matches.map(record => record.sample).sort();
    assert.deepEqual(samples, ['203.0.113.7', hash, 'c2.evil.example.com']);
    assert.equal(JSON.stringify(hunt).includes(runtime.dataDir), false);

    const list = await (await runtime.send('/api/hunt/retro', { key: 'read-key' })).json();
    assert.equal(list.hunts[0].match_count, 3);
    const ledger = fs.readFileSync(path.join(runtime.dataDir, 'retro_hunts.jsonl'), 'utf8')
        .trim().split('\n').map(JSON.parse);
    assert.equal(ledger.length, 1);
    assert.equal(ledger[0].hunt_id, hunt.hunt_id);
    assert.equal(ledger[0].ioc_count, 3);
    assert.equal(ledger[0].match_count, 3);
    assert.equal('matches' in ledger[0], false);
});

test('retro hunt admission rejects a third concurrent hunt with 503 retro_hunt_busy', async t => {
    const runtime = await fixture(t, {
        EDR_ADMIN_API_KEY: 'admin-key', EDR_READ_API_KEY: 'read-key',
    });
    /* A multi-megabyte ledger keeps the first two hunts in flight long
     * enough for a third request to hit the admission cap deterministically.
     * Under parallel test load, the documented wall-clock scan budget may
     * stop these hunts before they reach the end of the file. */
    const lines = [];
    for (let index = 0; index < 800000; index += 1) lines.push('{"eventId":"x","type":"HB"}');
    fs.writeFileSync(path.join(runtime.dataDir, 'events.jsonl'), `${lines.join('\n')}\n`);
    const start = body => runtime.send('/api/hunt/retro', { method: 'POST', key: 'admin-key', body });
    const iocs = { iocs: [{ type: 'domain', value: 'nomatch.example.net' }] };
    const first = start(iocs);
    const second = start(iocs);
    await new Promise(resolve => setTimeout(resolve, 150));
    const third = await start(iocs);
    assert.equal(third.status, 503);
    const thirdBody = await third.json();
    assert.equal(thirdBody.code, 'retro_hunt_busy');
    assert.equal(thirdBody.error, 'retro hunt capacity is busy');
    assert.ok(third.headers.get('retry-after'));
    for (const running of await Promise.all([first, second])) {
        assert.equal(running.status, 200);
        const result = await running.json();
        assert.equal(result.matched_lines, 0);
        assert.ok(result.scanned_lines > 0);
        assert.ok(result.scanned_lines <= 800000);
        if (result.scanned_lines < 800000) assert.equal(result.stopped_reason, 'timeout');
    }
});

/* Restart-style fixture: boots runtime instances sequentially on one shared
 * dataDir (the ledger must outlive the first process), like server.test.js
 * boots on a temp dir. */
async function restartFixture(t, env = {}) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-retro-hunt-route-'));
    t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));
    const bootRuntime = async () => {
        const runtime = createRuntime({ dataDir, env, logger: quietLogger });
        await runtime.start(0, '127.0.0.1');
        const base = `http://127.0.0.1:${runtime.server.address().port}`;
        return { ...runtime, base, dataDir, send: (url, options) => localHttpRequest(`${base}${url}`, {
            ...options,
            headers: {
                ...(options && options.body !== undefined ? { 'content-type': 'application/json' } : {}),
                ...(options && options.key !== undefined ? { 'x-api-key': options.key } : {}),
                ...((options && options.headers) || {}),
            },
            body: options && options.body !== undefined ? JSON.stringify(options.body) : undefined,
        }) };
    };
    return { dataDir, bootRuntime };
}

test('hunt history survives a console restart via the persisted summary ledger', async t => {
    const { dataDir, bootRuntime } = await restartFixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
    });
    const first = await bootRuntime();
    assert.equal((await first.send('/ingest/events', { method: 'POST', key: 'sensor-key', body: [
        { host: 'host-a', boot_id: 'boot-a', pid: 900, start_time: '2026-10-20T09:00:00Z',
          eventId: 'evt-1', type: 'DNS_LOOKUP', timestamp: '2026-10-20T10:00:00Z', query: 'c2.evil.example.com' },
        { host: 'host-a', boot_id: 'boot-a', pid: 900, start_time: '2026-10-20T09:00:00Z',
          eventId: 'evt-2', type: 'DNS_LOOKUP', timestamp: '2026-10-20T10:01:00Z', query: 'benign.example.org' },
    ] })).status, 200);
    const created = await (await first.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'evil.example.com' }] },
    })).json();
    assert.equal(created.matched_lines, 1);
    await new Promise(resolve => first.server.close(resolve));

    /* Second runtime instance on the same dataDir: the in-memory ring starts
     * empty and the list must come back from the persisted ledger tail. */
    const second = await bootRuntime();
    t.after(async () => { await new Promise(resolve => second.server.close(resolve)); });
    const list = await (await second.send('/api/hunt/retro', { key: 'read-key' })).json();
    assert.equal(list.hunts.length, 1);
    assert.equal(list.hunts[0].hunt_id, created.hunt_id);
    assert.equal(list.hunts[0].match_count, 1);
    assert.equal(list.hunts[0].source, 'history');
    assert.equal('matches' in list.hunts[0], false);
    assert.equal(JSON.stringify(list).includes(dataDir), false);

    const detail = await (await second.send(`/api/hunt/retro/${created.hunt_id}`, { key: 'read-key' })).json();
    assert.equal(detail.source, 'history');
    assert.equal(detail.match_count, 1);
    assert.equal('matches' in detail, false);
    assert.equal((await second.send('/api/hunt/retro/hunt-does-not-exist', { key: 'read-key' })).status, 404);

    /* A fresh hunt in the new process is newest (memory) and the persisted
     * hunt stays underneath it; the memory entry wins no conflict here, so
     * both appear exactly once. */
    const created2 = await (await second.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'benign.example.org' }] },
    })).json();
    const merged = await (await second.send('/api/hunt/retro', { key: 'read-key' })).json();
    assert.deepEqual(merged.hunts.map(hunt => hunt.hunt_id), [created2.hunt_id, created.hunt_id]);
    assert.deepEqual(merged.hunts.map(hunt => hunt.source), ['memory', 'history']);
    const memoryDetail = await (await second.send(`/api/hunt/retro/${created2.hunt_id}`, { key: 'read-key' })).json();
    assert.equal(memoryDetail.source, 'memory');
    assert.deepEqual(memoryDetail.matches.map(record => record.sample), ['benign.example.org']);
});
