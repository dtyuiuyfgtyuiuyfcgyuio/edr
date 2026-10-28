'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

const quietLogger = { log() {}, warn() {}, error() {} };
const filePath = 'C:\\Windows\\sample.exe';
const sha256 = 'a'.repeat(64);

function validProcesses(requestId, overrides = {}) {
    return {
        ok: true,
        requestId,
        effective_mode: 'real',
        status: 'ok',
        audit_written: false,
        win32_error: 0,
        max_results: 17,
        count: 1,
        truncated: false,
        processes: [{ pid: 21, create_time_100ns: '123456789',
            parent_pid: 4, image_path: 'C:\\Windows\\sample.exe' }],
        ...overrides,
    };
}

async function fixture(t, {
    responseClient,
    env = {},
} = {}) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-console-response-triage-'));
    const runtime = createRuntime({
        dataDir,
        env: {
            EDR_ADMIN_API_KEY: 'admin-secret',
            EDR_RESPONSE_CHANNEL_ENABLE: 'true',
            EDR_ENABLE_DELETE_FILE: 'false',
            ...env,
        },
        logger: quietLogger,
        responseClient,
    });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });

    const send = (route, { method = 'GET', key, body, rawBody } = {}) => new Promise((resolve, reject) => {
        const payload = rawBody === undefined
            ? (body === undefined ? undefined : JSON.stringify(body))
            : rawBody;
        const request = http.request({
            hostname: '127.0.0.1',
            port: runtime.server.address().port,
            path: route,
            method,
            headers: {
                ...(payload === undefined ? {} : { 'content-type': 'application/json' }),
                ...(key === undefined ? {} : { 'x-api-key': key }),
            },
        }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let result;
                try { result = text ? JSON.parse(text) : null; } catch (_) { result = text; }
                resolve({ status: response.statusCode, body: result });
            });
        });
        request.on('error', reject);
        if (payload !== undefined) request.write(payload);
        request.end();
    });
    return { ...runtime, dataDir, send };
}

test('processes GET route dispatches a bounded read-only query without readiness gating', async t => {
    const calls = [];
    const responseClient = {
        async readiness() { calls.push(['readiness']); throw new Error('triage must not request readiness'); },
        async triageProcesses(input) {
            calls.push(['triageProcesses', input]);
            return validProcesses('triage-request-1', {
                max_results: input.maxResults,
            });
        },
    };
    const runtime = await fixture(t, { responseClient });
    const response = await runtime.send('/api/response/triage/processes?max_results=17', {
        key: 'admin-secret',
    });

    assert.equal(response.status, 200);
    assert.equal(response.body.action, 'triage_processes');
    assert.equal(response.body.audit_written, false);
    assert.equal(response.body.console_audit_written, true);
    assert.deepEqual(calls, [['triageProcesses', { maxResults: 17 }]]);
    const audit = fs.readFileSync(path.join(runtime.dataDir, 'audit.jsonl'), 'utf8')
        .trim().split('\n').map(JSON.parse);
    assert.equal(audit.length, 1);
    assert.equal(audit[0].action, 'triage_processes');
    assert.equal(audit[0].count, 1);
    assert.equal(audit[0].audit_written, false);
    assert.equal(Object.hasOwn(audit[0], 'processes'), false);
    assert.equal(JSON.stringify(audit).includes('sample.exe'), false);
});

test('all triage routes require the admin API key', async t => {
    const calls = [];
    const responseClient = {
        async triageProcesses() { calls.push('triageProcesses'); throw new Error('must not dispatch'); },
        async triageConnections() { calls.push('triageConnections'); throw new Error('must not dispatch'); },
        async triageFile() { calls.push('triageFile'); throw new Error('must not dispatch'); },
    };
    const runtime = await fixture(t, { responseClient });
    const routes = [
        ['/api/response/triage/processes', 'GET'],
        ['/api/response/triage/connections', 'GET'],
        ['/api/response/triage/file', 'POST'],
    ];
    for (const [route, method] of routes) {
        const response = await runtime.send(route, { method });
        assert.equal(response.status, 401);
        const wrongRole = await runtime.send(route, { method, key: 'wrong-key' });
        assert.equal(wrongRole.status, 401);
    }
    const readRole = await fixture(t, {
        env: { EDR_READ_API_KEY: 'read-secret' }, responseClient,
    });
    for (const [route, method] of routes) {
        const response = await readRole.send(route, { method, key: 'read-secret' });
        assert.equal(response.status, 401);
    }
    assert.deepEqual(calls, []);
});

test('connections and file routes pass validated inputs to their native client methods', async t => {
    const calls = [];
    const responseClient = {
        async triageConnections(input) {
            calls.push(['triageConnections', input]);
            return {
                ok: true, requestId: 'triage-connection-1', effective_mode: 'real',
                status: 'ok', audit_written: true, win32_error: 0,
                max_results: input.maxResults, count: 0, truncated: false, connections: [],
            };
        },
        async triageFile(input) {
            calls.push(['triageFile', input]);
            return {
                ok: true, requestId: 'triage-file-1', effective_mode: 'real',
                status: 'ok', audit_written: true, win32_error: 0,
                path: input.path, size_bytes: 3, created_100ns: '1',
                modified_100ns: '2', sha256_hex: sha256,
                ...(input.sha256 === undefined ? {} : { hash_matched: false }),
            };
        },
    };
    const runtime = await fixture(t, { responseClient });
    const connections = await runtime.send(
        '/api/response/triage/connections?max_results=512', { key: 'admin-secret' });
    assert.equal(connections.status, 200);
    assert.equal(connections.body.max_results, 512);

    const file = await runtime.send('/api/response/triage/file', {
        method: 'POST', key: 'admin-secret', body: { path: filePath, sha256 },
    });
    assert.equal(file.status, 200);
    assert.equal(file.body.path, filePath);
    assert.equal(file.body.hash_matched, false);
    const audit = fs.readFileSync(path.join(runtime.dataDir, 'audit.jsonl'), 'utf8')
        .trim().split('\n').map(JSON.parse);
    assert.equal(audit.length, 2);
    assert.equal(Object.hasOwn(audit[0], 'connections'), false);
    assert.equal(Object.hasOwn(audit[1], 'path'), false);
    assert.equal(Object.hasOwn(audit[1], 'sha256_hex'), false);
    assert.deepEqual(calls, [
        ['triageConnections', { maxResults: 512 }],
        ['triageFile', { path: filePath, sha256 }],
    ]);
});

test('triage rejects malformed query and file inputs before native dispatch', async t => {
    const calls = [];
    const responseClient = {
        async triageProcesses() { calls.push('triageProcesses'); throw new Error('must not dispatch'); },
        async triageConnections() { calls.push('triageConnections'); throw new Error('must not dispatch'); },
        async triageFile() { calls.push('triageFile'); throw new Error('must not dispatch'); },
    };
    const runtime = await fixture(t, { responseClient });
    for (const query of [
        '?max_results=0', '?max_results=201', '?max_results=1.0',
        '?max_results=01', '?max_results=1&max_results=2', '?other=1',
    ]) {
        const processes = await runtime.send(`/api/response/triage/processes${query}`, {
            key: 'admin-secret',
        });
        assert.equal(processes.status, 400, query);
    }
    const tooManyConnections = await runtime.send(
        '/api/response/triage/connections?max_results=513', { key: 'admin-secret' });
    assert.equal(tooManyConnections.status, 400);
    for (const body of [
        { path: 42 },
        { path: 'relative.exe' },
        { path: `${filePath}${'x'.repeat(4096)}` },
        { path: '\\\\server\\share\\sample.exe' },
        { path: filePath, sha256: 'bad' },
        { path: filePath, extra: true },
    ]) {
        const file = await runtime.send('/api/response/triage/file', {
            method: 'POST', key: 'admin-secret', body,
        });
        assert.equal(file.status, 400, JSON.stringify(body));
    }
    const duplicate = await runtime.send('/api/response/triage/file', {
        method: 'POST', key: 'admin-secret',
        rawBody: '{"path":"C:\\\\Windows\\\\sample.exe","path":"C:\\\\Windows\\\\other.exe"}',
    });
    assert.equal(duplicate.status, 400);
    assert.deepEqual(calls, []);
});

test('native errors are generic 503 responses and native failures preserve their audit result', async t => {
    const missing = await fixture(t, { env: { EDR_RESPONSE_CHANNEL_ENABLE: 'false' } });
    const unavailableBecauseMissing = await missing.send('/api/response/triage/processes', {
        key: 'admin-secret',
    });
    assert.equal(unavailableBecauseMissing.status, 503);
    assert.equal(unavailableBecauseMissing.body.status, 'native_unavailable');

    const throws = await fixture(t, { responseClient: {
        async triageProcesses() { throw new Error('secret-command-key'); },
    } });
    const unavailable = await throws.send('/api/response/triage/processes', {
        key: 'admin-secret',
    });
    assert.equal(unavailable.status, 503);
    assert.equal(unavailable.body.status, 'native_unavailable');
    assert.equal(JSON.stringify(unavailable.body).includes('secret-command-key'), false);

    const fileThrows = await fixture(t, { responseClient: {
        async triageFile() { throw new Error('secret-file-path'); },
    } });
    const fileUnavailable = await fileThrows.send('/api/response/triage/file', {
        method: 'POST', key: 'admin-secret', body: { path: filePath, sha256 },
    });
    assert.equal(fileUnavailable.status, 503);
    assert.equal(fileUnavailable.body.status, 'native_unavailable');
    assert.equal(JSON.stringify(fileUnavailable.body).includes('secret-file-path'), false);

    const failed = await fixture(t, { responseClient: {
        async triageProcesses() {
            return validProcesses('triage-request-failed', {
                ok: false, status: 'error', count: 0, truncated: false, processes: [],
                audit_written: false, win32_error: 5,
            });
        },
    } });
    const result = await failed.send('/api/response/triage/processes', {
        key: 'admin-secret',
    });
    assert.equal(result.status, 503);
    assert.equal(result.body.status, 'error');
    assert.equal(result.body.audit_written, false);
    assert.equal(result.body.console_audit_written, true);
});

test('console audit failure is reported without replacing the native result', async t => {
    const runtime = await fixture(t, { responseClient: {
        async triageProcesses() { return validProcesses('triage-request-audit-failure'); },
    } });
    fs.mkdirSync(path.join(runtime.dataDir, 'audit.jsonl'));
    const response = await runtime.send('/api/response/triage/processes', {
        key: 'admin-secret',
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.requestId, 'triage-request-audit-failure');
    assert.equal(response.body.console_audit_written, false);
});

test('processes route passes the include_signature opt-in and validates its value', async t => {
    const calls = [];
    const responseClient = {
        async triageProcesses(input) {
            calls.push(['triageProcesses', input]);
            const processes = [{ pid: 21, create_time_100ns: '123456789',
                parent_pid: 4, image_path: filePath }];
            if (input.includeSignature === true)
                processes[0].signature = 'not_checked';
            return validProcesses('triage-request-signature', { processes });
        },
    };
    const runtime = await fixture(t, { responseClient });

    const optedIn = await runtime.send(
        '/api/response/triage/processes?include_signature=true', { key: 'admin-secret' });
    assert.equal(optedIn.status, 200);
    assert.equal(optedIn.body.processes[0].signature, 'not_checked');
    assert.deepEqual(calls, [['triageProcesses', { includeSignature: true }]]);

    const optedOut = await runtime.send(
        '/api/response/triage/processes?include_signature=false', { key: 'admin-secret' });
    assert.equal(optedOut.status, 200);
    assert.equal(optedOut.body.processes[0].signature, undefined);
    assert.deepEqual(calls[1], ['triageProcesses', {}]);

    const invalid = await runtime.send(
        '/api/response/triage/processes?include_signature=yes', { key: 'admin-secret' });
    assert.equal(invalid.status, 400);

    /* The flag is processes-only: connections reject it as an unknown key. */
    const wrongRoute = await runtime.send(
        '/api/response/triage/connections?include_signature=true', { key: 'admin-secret' });
    assert.equal(wrongRoute.status, 400);
});
