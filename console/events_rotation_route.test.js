'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

const quietLogger = { log() {}, warn() {}, error() {} };

// Same boot pattern as server.test.js / retro_hunt_route.test.js: real
// loopback HTTP server on an ephemeral port, per-test dataDir under the OS
// temp dir. `logs` captures rotation log lines for the rotation assertions.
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

async function fixture(t, env = {}, logger = quietLogger) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-events-rotation-route-'));
    const runtime = createRuntime({ dataDir, env, logger });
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

/* ~600 bytes per persisted line: enough that ~110 events cross the 64 KiB
 * minimum threshold, so the ingest volume stays bounded (< 500 events). */
const payload = index => ({
    host: 'host-rot', boot_id: 'boot-rot', pid: 4242, start_time: '2026-10-25T08:00:00Z',
    eventId: `evt-rot-${String(index).padStart(4, '0')}`,
    type: 'FILE_WRITE',
    timestamp: new Date(Date.parse('2026-10-25T09:00:00Z') + index * 1000).toISOString(),
    command_line: `rotate-probe-${'x'.repeat(120)}`,
});

async function ingestBatches(runtime, { maxEvents, stopWhen }) {
    let sent = 0;
    for (let batch = 0; batch < 10 && sent < maxEvents; batch += 1) {
        const events = [];
        for (let j = 0; j < 100 && sent < maxEvents; j += 1, sent += 1) events.push(payload(sent));
        const response = await runtime.send('/ingest/events', {
            method: 'POST', key: 'sensor-key', body: events,
        });
        assert.equal(response.status, 200);
        assert.equal((await response.json()).accepted, events.length);
        if (stopWhen()) break;
    }
    return sent;
}

function ledgerEventIds(dataDir) {
    const ids = new Set();
    for (const name of ['events.jsonl', 'events.jsonl.1', 'events.jsonl.2']) {
        const file = path.join(dataDir, name);
        if (!fs.existsSync(file)) continue;
        for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean)) {
            ids.add(JSON.parse(line).eventId);
        }
    }
    return ids;
}

test('invalid rotation env values fail runtime creation loudly', t => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-events-rotation-env-'));
    t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));
    assert.throws(
        () => createRuntime({ dataDir, env: { EDR_EVENTS_ROTATE_BYTES: 'banana' }, logger: quietLogger }),
        RangeError,
    );
    assert.throws(
        () => createRuntime({ dataDir, env: { EDR_EVENTS_ROTATE_KEEP: '0' }, logger: quietLogger }),
        RangeError,
    );
});

test('ingest past the rotation threshold rotates the events ledger and keeps serving reads', async t => {
    const logs = [];
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key',
        EDR_EVENTS_ROTATE_BYTES: '65536', /* 64 KiB, the minimum threshold */
    }, { log: line => logs.push(line), warn: line => logs.push(line), error() {} });

    const sent = await ingestBatches(runtime, { maxEvents: 500, stopWhen: () => logs.some(line => /events ledger rotated/.test(line)) });
    assert.ok(sent > 0 && sent <= 500, 'ingest volume stays bounded');
    const rotationLines = logs.filter(line => /events ledger rotated/.test(line));
    assert.ok(rotationLines.length >= 1, 'at least one rotation log line');
    assert.match(rotationLines[0], /events ledger rotated \(\d+ bytes → events\.jsonl\.1\)/);

    const rotated = path.join(runtime.dataDir, 'events.jsonl.1');
    const active = path.join(runtime.dataDir, 'events.jsonl');
    assert.equal(fs.existsSync(rotated), true, 'events.jsonl.1 holds the pre-rotation history');
    assert.equal(fs.existsSync(active), true, 'append path recreated the active ledger');

    /* No dedup and no loss across the rotation: every ingested eventId is
     * on disk exactly once across the active file and the rotated chain,
     * and nothing leaks beyond the keep=2 window. */
    assert.equal(ledgerEventIds(runtime.dataDir).size, sent);
    assert.equal(fs.existsSync(path.join(runtime.dataDir, 'events.jsonl.3')), false);

    /* Reads are post-rotation-window: the in-memory ring still serves every
     * event, newest first, including events appended after the rotation. */
    const events = await (await runtime.send('/api/events?limit=1000', { key: 'read-key' })).json();
    assert.equal(events.total, sent);
    assert.equal(events.events[0].eventId, `evt-rot-${String(sent - 1).padStart(4, '0')}`);
    assert.equal(events.events[0].summary.slice(0, 13), 'rotate-probe-');
});

test('rotation disabled by EDR_EVENTS_ROTATE_BYTES=0 keeps a single growing ledger', async t => {
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key',
        EDR_EVENTS_ROTATE_BYTES: '0',
    });
    const sent = await ingestBatches(runtime, {
        maxEvents: 400,
        stopWhen: () => fs.statSync(path.join(runtime.dataDir, 'events.jsonl')).size > 128 * 1024,
    });
    assert.ok(sent > 100, 'crossed well past the smallest rotation threshold byte-wise');
    assert.equal(fs.existsSync(path.join(runtime.dataDir, 'events.jsonl.1')), false);
    assert.equal(ledgerEventIds(runtime.dataDir).size, sent);
});

test('default rotation threshold does not rotate a small ledger', async t => {
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key',
    });
    const sent = await ingestBatches(runtime, { maxEvents: 100, stopWhen: () => false });
    assert.equal(sent, 100);
    assert.equal(fs.existsSync(path.join(runtime.dataDir, 'events.jsonl.1')), false);
    const events = await (await runtime.send('/api/events', { key: 'read-key' })).json();
    assert.equal(events.total, 100);
});
