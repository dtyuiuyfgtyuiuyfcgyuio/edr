'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

const quietLogger = { log() {}, warn() {}, error() {} };

// Same boot pattern as retro_hunt_route.test.js: real loopback HTTP server on
// an ephemeral port, per-test dataDir under the OS temp dir.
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

async function fixture(t, env = {}) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-hunt-export-'));
    const runtime = createRuntime({ dataDir, env, logger: quietLogger });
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

test('hunt export returns the in-memory hunt verbatim with download headers', async t => {
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
    });
    const hash = 'cd'.repeat(32);
    assert.equal((await runtime.send('/ingest/events', { method: 'POST', key: 'sensor-key', body: [
        { host: 'host-a', boot_id: 'boot-a', pid: 900, start_time: '2026-10-24T09:00:00Z',
          eventId: 'evt-1', type: 'NETWORK_CONNECT', timestamp: '2026-10-24T10:00:00Z', dst_ip: '203.0.113.7' },
        { host: 'host-a', boot_id: 'boot-a', pid: 900, start_time: '2026-10-24T09:00:00Z',
          eventId: 'evt-2', type: 'FILE_WRITE', timestamp: '2026-10-24T10:01:00Z', sha256: hash },
    ] })).status, 200);
    const created = await (await runtime.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'ipv4', value: '203.0.113.7' }, { type: 'sha256', value: hash }] },
    })).json();
    assert.equal(created.matches.length, 2);

    const exportResponse = await runtime.send(`/api/hunt/retro/${created.hunt_id}/export`, { key: 'read-key' });
    assert.equal(exportResponse.status, 200);
    assert.equal(exportResponse.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.equal(exportResponse.headers.get('content-disposition'),
        `attachment; filename="hunt-${created.hunt_id}.json"`);
    /* The export body must be identical to what the detail route serves for
     * the same id (full result, matches included, labelled 'memory'). */
    const detail = await runtime.send(`/api/hunt/retro/${created.hunt_id}`, { key: 'read-key' });
    assert.equal(detail.status, 200);
    const exported = await exportResponse.json();
    assert.deepEqual(exported, await detail.json());
    assert.equal(exported.source, 'memory');
    assert.equal(JSON.stringify(exported).includes(runtime.dataDir), false);
});

test('hunt export validates the hunt id and rejects query parameters', async t => {
    const runtime = await fixture(t, {
        EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
    });
    /* A well-formed but unknown id is a clean 404 after the lookup. */
    assert.equal((await runtime.send('/api/hunt/retro/hunt-does-not-exist', { key: 'read-key' })).status, 404);
    assert.equal((await runtime.send('/api/hunt/retro/hunt-does-not-exist/export', { key: 'read-key' })).status, 404);
    /* Malformed ids are rejected with 400 before any lookup. */
    for (const badId of [
        'not-a-hunt-id',            /* missing hunt- prefix */
        'HUNT-abc123',              /* prefix is case-sensitive */
        'hunt-',                    /* empty id segment after the prefix */
        'hunt-abc/def',             /* separator is outside the charset */
        'hunt-abc def',             /* space is outside the charset */
        `hunt-${'x'.repeat(65)}`,   /* id segment longer than 64 chars */
    ]) {
        const response = await runtime.send(`/api/hunt/retro/${encodeURIComponent(badId)}/export`, { key: 'read-key' });
        assert.equal(response.status, 400, `expected 400 for ${JSON.stringify(badId)}`);
    }
    /* The boundary-length id segment passes validation and only fails the
     * lookup (404), proving the 400s above come from validation, not size. */
    const boundary = await runtime.send(`/api/hunt/retro/hunt-${'x'.repeat(64)}/export`, { key: 'read-key' });
    assert.equal(boundary.status, 404);
    /* No query parameters are accepted, consistent with the sibling routes. */
    const withQuery = await runtime.send(`/api/hunt/retro/hunt-abc123/export?pretty=1`, { key: 'read-key' });
    assert.equal(withQuery.status, 400);
});

test('hunt export exports the persisted summary after a console restart', async t => {
    /* Restart-style fixture: boots runtime instances sequentially on one
     * shared dataDir so the summary ledger outlives the first process. */
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-hunt-export-'));
    t.after(() => fs.rmSync(dataDir, { recursive: true, force: true }));
    const bootRuntime = async () => {
        const runtime = createRuntime({ dataDir, env: {
            EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
        }, logger: quietLogger });
        await runtime.start(0, '127.0.0.1');
        const base = `http://127.0.0.1:${runtime.server.address().port}`;
        const send = (url, options) => localHttpRequest(`${base}${url}`, {
            ...options,
            headers: {
                ...(options && options.body !== undefined ? { 'content-type': 'application/json' } : {}),
                ...(options && options.key !== undefined ? { 'x-api-key': options.key } : {}),
                ...((options && options.headers) || {}),
            },
            body: options && options.body !== undefined ? JSON.stringify(options.body) : undefined,
        });
        return { ...runtime, base, dataDir, send };
    };

    const first = await bootRuntime();
    assert.equal((await first.send('/ingest/events', { method: 'POST', key: 'sensor-key', body: [
        { host: 'host-a', boot_id: 'boot-a', pid: 900, start_time: '2026-10-24T09:00:00Z',
          eventId: 'evt-1', type: 'DNS_LOOKUP', timestamp: '2026-10-24T10:00:00Z', query: 'c2.evil.example.com' },
    ] })).status, 200);
    const created = await (await first.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'evil.example.com' }] },
    })).json();
    assert.equal(created.matched_lines, 1);
    await new Promise(resolve => first.server.close(resolve));

    /* Second runtime on the same dataDir: the ring is empty, so the export
     * must come from the persisted summary (no matches array, with the
     * matches_note explaining why). */
    const second = await bootRuntime();
    t.after(async () => { await new Promise(resolve => second.server.close(resolve)); });
    const exportResponse = await second.send(`/api/hunt/retro/${created.hunt_id}/export`, { key: 'read-key' });
    assert.equal(exportResponse.status, 200);
    assert.equal(exportResponse.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.equal(exportResponse.headers.get('content-disposition'),
        `attachment; filename="hunt-${created.hunt_id}.json"`);
    const body = await exportResponse.json();
    assert.equal(body.source, 'history');
    assert.equal(body.hunt_id, created.hunt_id);
    assert.equal(body.match_count, 1);
    assert.equal(body.matches_note,
        'full matches not retained for restarted hunts; only the summary is exportable');
    assert.equal('matches' in body, false);
    assert.equal(JSON.stringify(body).includes(dataDir), false);

    /* A fresh hunt in the restarted process still exports from memory with
     * its full matches, unaffected by the history entry. */
    const created2 = await (await second.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'benign.example.org' }] },
    })).json();
    const export2 = await (await second.send(`/api/hunt/retro/${created2.hunt_id}/export`, { key: 'read-key' })).json();
    assert.equal(export2.source, 'memory');
    assert.equal('matches' in export2, true);
    assert.equal('matches_note' in export2, false);
});

test('hunt export enforces the read API key role', async t => {
    const runtime = await fixture(t, {
        EDR_INGEST_API_KEY: 'sensor-key', EDR_READ_API_KEY: 'read-key', EDR_ADMIN_API_KEY: 'admin-key',
    });
    const created = await (await runtime.send('/api/hunt/retro', {
        method: 'POST', key: 'admin-key',
        body: { iocs: [{ type: 'domain', value: 'evil.example.com' }] },
    })).json();
    const exportUrl = `/api/hunt/retro/${created.hunt_id}/export`;
    /* Same auth matrix as the read sibling routes: roles are flat, so the
     * missing key, the ingest key and even the admin key are 401; only the
     * read key opens the export. */
    assert.equal((await runtime.send(exportUrl)).status, 401);
    assert.equal((await runtime.send(exportUrl, { key: 'sensor-key' })).status, 401);
    assert.equal((await runtime.send(exportUrl, { key: 'admin-key' })).status, 401);
    assert.equal((await runtime.send(exportUrl, { key: 'read-key' })).status, 200);
});
