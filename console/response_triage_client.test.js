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

test('triage process client sends include_signature only when asked and validates the vocabulary', async t => {
    let seen = null;
    const client = triageClient(t, request => {
        seen = request;
        const row = { pid: 21, create_time_100ns: '123456789',
            parent_pid: 4, image_path: 'C:\\Windows\\sample.exe' };
        if (request.include_signature === true) row.signature = 'unsigned';
        return processesReply(request, { processes: [row] });
    });
    const withSignature = await client.triageProcesses(
        { includeSignature: true });
    assert.equal(seen.include_signature, true);
    assert.equal(withSignature.processes[0].signature, 'unsigned');
    /* Without the opt-in the payload must not carry the flag and the rows
     * must not carry the field. */
    const withoutSignature = await client.triageProcesses(
        { includeSignature: false });
    assert.equal(seen.include_signature, undefined);
    assert.equal(withoutSignature.processes[0].signature, undefined);
    await client.triageProcesses();
    assert.equal(seen.include_signature, undefined);

    /* Rows without the field stay valid when the opt-in was not sent. */
    const bare = triageClient(t, request => processesReply(request));
    assert.equal((await bare.triageProcesses()).count, 1);

    /* Unknown status words and non-string types are rejected. */
    for (const signature of ['so-so', '', 5, null]) {
        const bad = triageClient(t, request => processesReply(request, {
            processes: [{ pid: 21, create_time_100ns: '123456789',
                parent_pid: 4, image_path: 'C:\\Windows\\sample.exe',
                signature }],
        }));
        await assert.rejects(bad.triageProcesses({ includeSignature: true }),
            /native triage_processes result was invalid/);
    }

    /* Missing field on an opted-in request is rejected too. */
    const absent = triageClient(t, request => processesReply(request));
    await assert.rejects(absent.triageProcesses({ includeSignature: true }),
        /native triage_processes result was invalid/);

    /* Non-boolean includeSignature throws before anything is sent. */
    const invalid = triageClient(t, () => { throw new Error('unreachable'); });
    await assert.rejects(invalid.triageProcesses({ includeSignature: 'yes' }),
        TypeError);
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

test('triage file client sends validated patterns lowercased and validates hits', async t => {
    const seen = [];
    const client = triageClient(t, request => {
        seen.push(request);
        return fileReply(request, { pattern_hits: [{ index: 0, hits: 2 }] });
    });
    const result = await client.triageFile(
        { path: 'C:\\safe\\sample.bin', patterns: ['4D4152', '6b6b'] });
    assert.deepEqual(seen[0].target.patterns, ['4d4152', '6b6b']);
    assert.equal(result.pattern_hits[0].hits, 2);
});

test('triage file client rejects invalid patterns before sending', async t => {
    let sent = 0;
    const client = triageClient(t, request => {
        ++sent;
        return fileReply(request);
    });
    const badSets = [
        [], ['414'], ['41g2'], [''], [5], ['a'.repeat(131)],
        new Array(9).fill('4d'),
    ];
    for (const patterns of badSets) {
        await assert.rejects(
            client.triageFile({ path: 'C:\\safe\\sample.bin', patterns }),
            TypeError);
    }
    assert.equal(sent, 0);
});

test('triage file client validates native pattern result shapes', async t => {
    const eight = ['4d', '6b', '7a', '71', '72', '73', '74', '75'];
    const malformed = [
        { pattern_hits: [{ index: 0, hits: 0 }] },
        { pattern_hits: [{ index: 0, hits: 1001 }] },
        { pattern_hits: [{ index: 8, hits: 1 }] },
        { pattern_hits: [{ index: 0 }] },
        { pattern_hits: 'nope' },
        { pattern_scan_failed: 'yes' },
    ];
    for (const overrides of malformed) {
        const client = triageClient(t, request =>
            fileReply(request, overrides));
        await assert.rejects(
            client.triageFile({ path: 'C:\\safe\\sample.bin', patterns: eight }),
            /native triage_file result was invalid/);
    }
});

test('triage file client requires pattern fields exactly when patterns were sent', async t => {
    const silent = triageClient(t, request => fileReply(request));
    await assert.rejects(
        silent.triageFile({ path: 'C:\\safe\\sample.bin', patterns: ['4d'] }),
        /native triage_file result was invalid/);

    const unsolicited = triageClient(t, request =>
        fileReply(request, { pattern_hits: [{ index: 0, hits: 1 }] }));
    await assert.rejects(
        unsolicited.triageFile({ path: 'C:\\safe\\sample.bin' }),
        /native triage_file result was invalid/);
});

test('triage file client accepts pattern_scan_failed with no hits', async t => {
    const client = triageClient(t, request =>
        fileReply(request, { pattern_scan_failed: true, pattern_hits: [] }));
    const result = await client.triageFile(
        { path: 'C:\\safe\\sample.bin', patterns: ['4d'] });
    assert.equal(result.pattern_scan_failed, true);
    assert.deepEqual(result.pattern_hits, []);
});
