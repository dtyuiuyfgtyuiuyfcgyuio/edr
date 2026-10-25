'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { ResponseClient } = require('./response_client');

function triageClient(t, reply) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-triage-'));
    const keyFile = path.join(directory, 'command.key');
    fs.writeFileSync(keyFile, Buffer.alloc(32, 0x5a).toString('base64'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));

    const client = new ResponseClient({ keyFile });
    client.request = async request => reply(request);
    return client;
}

function processesReply(request, overrides = {}) {
    const processes = [{
        pid: 21,
        create_time_100ns: '123456789',
        parent_pid: 4,
        image_path: 'C:\\Windows\\sample.exe',
    }];
    return {
        ok: true,
        requestId: request.requestId,
        effective_mode: 'real',
        status: 'ok',
        audit_written: true,
        win32_error: 0,
        max_results: 100,
        count: processes.length,
        truncated: false,
        processes,
        ...overrides,
    };
}

function connectionsReply(request, overrides = {}) {
    const connections = [{
        proto: 'tcp', local: '127.0.0.1:443', remote: '127.0.0.2:50000',
        state: 'established', pid: 21,
    }];
    return {
        ok: true,
        requestId: request.requestId,
        effective_mode: 'real',
        status: 'ok',
        audit_written: true,
        win32_error: 0,
        max_results: 256,
        count: connections.length,
        truncated: false,
        connections,
        ...overrides,
    };
}

function fileReply(request, overrides = {}) {
    return {
        ok: true,
        requestId: request.requestId,
        effective_mode: 'real',
        status: 'ok',
        audit_written: true,
        win32_error: 0,
        path: request.target.path,
        size_bytes: 3,
        created_100ns: '10',
        modified_100ns: '20',
        sha256_hex: 'a'.repeat(64),
        ...(request.target.sha256 === undefined ? {} : { hash_matched: true }),
        ...overrides,
    };
}

test('triage client accepts consistent process, connection, and file snapshots', async t => {
    const client = triageClient(t, request => {
        if (request.action === 'triage_processes') return processesReply(request);
        if (request.action === 'triage_connections') return connectionsReply(request);
        return fileReply(request);
    });

    assert.equal((await client.triageProcesses()).count, 1);
    assert.equal((await client.triageConnections()).count, 1);
    assert.equal((await client.triageFile({ path: 'C:\\safe\\sample.bin' })).status, 'ok');
    assert.equal((await client.triageFile({
        path: 'C:\\safe\\sample.bin', sha256: 'a'.repeat(64),
    })).hash_matched, true);
});

test('triage process client rejects inconsistent status and out-of-contract rows', async t => {
    const client = triageClient(t, request => processesReply(request, { ok: false }));
    await assert.rejects(client.triageProcesses(), /native triage_processes result was invalid/);

    const oversizedPath = triageClient(t, request => processesReply(request, {
        processes: [{ pid: 21, create_time_100ns: '123456789', parent_pid: 4,
            image_path: 'x'.repeat(4097) }],
    }));
    await assert.rejects(oversizedPath.triageProcesses(),
        /native triage_processes result was invalid/);

    const oversizedTime = triageClient(t, request => processesReply(request, {
        processes: [{ pid: 21, create_time_100ns: '9'.repeat(21), parent_pid: 4,
            image_path: 'C:\\Windows\\sample.exe' }],
    }));
    await assert.rejects(oversizedTime.triageProcesses(),
        /native triage_processes result was invalid/);
});

test('triage connection client rejects mismatched request IDs and malformed row counts', async t => {
    const badRequestId = triageClient(t, request =>
        connectionsReply(request, { requestId: 'different-request-id' }));
    await assert.rejects(badRequestId.triageConnections(),
        /native triage_connections result was invalid/);

    const badCount = triageClient(t, request => connectionsReply(request, { count: 0 }));
    await assert.rejects(badCount.triageConnections(),
        /native triage_connections result was invalid/);

    const malformedEndpoint = triageClient(t, request => connectionsReply(request, {
        connections: [{ proto: 'tcp', local: 'not-an-endpoint', remote: '127.0.0.2:50000',
            state: 'established', pid: 21 }],
    }));
    await assert.rejects(malformedEndpoint.triageConnections(),
        /native triage_connections result was invalid/);
});

test('triage file client requires the complete snapshot metadata and expected-hash result', async t => {
    const missingSnapshotField = triageClient(t, request =>
        fileReply(request, { size_bytes: undefined }));
    await assert.rejects(
        missingSnapshotField.triageFile({ path: 'C:\\safe\\sample.bin' }),
        /native triage_file result was invalid/,
    );

    const missingHashComparison = triageClient(t, request =>
        fileReply(request, { hash_matched: undefined }));
    await assert.rejects(
        missingHashComparison.triageFile({
            path: 'C:\\safe\\sample.bin', sha256: 'a'.repeat(64),
        }),
        /native triage_file result was invalid/,
    );

    const contradictedHash = triageClient(t, request => fileReply(request, {
        hash_matched: false,
    }));
    await assert.rejects(
        contradictedHash.triageFile({
            path: 'C:\\safe\\sample.bin', sha256: 'a'.repeat(64),
        }),
        /native triage_file result was inconsistent/,
    );
});
