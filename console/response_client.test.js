'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const net = require('node:net');
const test = require('node:test');
const { ResponseClient } = require('./response_client');

const sourceRequestId = '12345678-1234-4234-8234-123456789abc';

function authenticatedFrame(payload, key) {
    const body = Buffer.from(JSON.stringify(payload), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32LE(body.length, 0);
    const digest = crypto.createHmac('sha256', key).update(body).digest();
    return Buffer.concat([header, body, digest]);
}

class ReplySocket extends EventEmitter {
    constructor(key, makeResult) {
        super();
        this.key = key;
        this.makeResult = makeResult;
    }

    setTimeout() {}

    end(requestFrame) {
        const size = requestFrame.readUInt32LE(0);
        const request = JSON.parse(requestFrame.subarray(4, 4 + size).toString('utf8'));
        const response = authenticatedFrame(this.makeResult(request), this.key);
        queueMicrotask(() => {
            this.emit('data', response);
            this.emit('end');
        });
    }

    destroy() {}
}

async function withAuthenticatedReplies(client, makeResult, run) {
    const originalCreateConnection = net.createConnection;
    net.createConnection = () => {
        const socket = new ReplySocket(client.key, makeResult);
        queueMicrotask(() => socket.emit('connect'));
        return socket;
    };
    try {
        await run();
    } finally {
        net.createConnection = originalCreateConnection;
    }
}

function clientWithTransportKey() {
    const client = Object.create(ResponseClient.prototype);
    client.pipeName = 'authenticated-test-pipe';
    client.key = Buffer.from('response client test key');
    client.timeoutMs = 1000;
    return client;
}

test('readiness accepts explicit capacity refusal and preserves the audit gate', async () => {
    const client = clientWithTransportKey();
    await withAuthenticatedReplies(client, request => ({
        ok: true, requestId: request.requestId, status: 'ready', effective_mode: 'real',
        audit: { available: true, pending: false, writable: false,
            storage_state: 'quota_exhausted', storage_total_bytes: '4294967296',
            storage_quota_bytes: '4294967296', manifest_bytes: '1024' },
    }), async () => {
        const result = await client.readiness();
        assert.equal(result.audit.storage_state, 'quota_exhausted');
        assert.throws(() => require('./response_client').assertResponseAuditWritable(result),
            { code: 'EDR_RESPONSE_AUDIT_UNAVAILABLE', httpStatus: 503 });
    });
});

test('readiness rejects a writable claim for blocked storage', async () => {
    const client = clientWithTransportKey();
    await withAuthenticatedReplies(client, request => ({
        ok: true, requestId: request.requestId, status: 'ready', effective_mode: 'real',
        audit: { available: true, pending: false, writable: true,
            storage_state: 'manifest_exhausted' },
    }), async () => assert.rejects(client.readiness(), /audit state was invalid/));
});

const responseActions = [
    {
        name: 'terminate',
        invoke: client => client.terminate({ expectedMode: 'real',
            reason: 'test', target: { pid: 10, createTime100ns: '123' },
        }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'invalid_status',
            effective_mode: 'real', termination_requested: true,
            exit_observed: false, win32_error: 0,
        }),
    },
    {
        name: 'quarantine',
        invoke: client => client.quarantine({ expectedMode: 'real',
            reason: 'test', target: { path: 'C:\\fixture.bin', sha256: 'ab'.repeat(32) },
        }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'invalid_status',
            effective_mode: 'real', rolled_back: false, win32_error: 0,
        }),
    },
    {
        name: 'restoreQuarantine',
        wireAction: 'restore_quarantine',
        invoke: client => client.restoreQuarantine({ expectedMode: 'real',
            reason: 'test', sourceRequestId,
        }),
        invalidResult: payload => ({
            requestId: payload.requestId, source_request_id: sourceRequestId,
            ok: true, status: 'restored', effective_mode: 'real', restored: false,
            partial_restore: false, audit_written: true, win32_error: 0,
        }),
    },
    {
        name: 'deleteFile',
        wireAction: 'delete_file',
        invoke: client => client.deleteFile({ expectedMode: 'real',
            reason: 'test', target: { path: 'C:\\fixture.bin', sha256: 'ab'.repeat(32) },
        }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'deleted',
            effective_mode: 'real', path: 'C:\\fixture.bin', deleted: 'yes',
            win32_error: 0,
        }),
    },
    {
        name: 'isolate',
        invoke: client => client.isolate({ reason: 'test' }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'invalid_status',
        }),
    },
    {
        name: 'unisolate',
        invoke: client => client.unisolate({ reason: 'test' }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'invalid_status',
        }),
    },
    {
        name: 'suspend',
        invoke: client => client.suspend({ expectedMode: 'real',
            reason: 'test', target: { pid: 10, createTime100ns: '123' },
        }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'invalid_status',
            effective_mode: 'real', win32_error: 0,
        }),
    },
    {
        name: 'resume',
        invoke: client => client.resume({ expectedMode: 'real',
            reason: 'test', target: { pid: 10, createTime100ns: '123' },
        }),
        invalidResult: payload => ({
            requestId: payload.requestId, ok: true, status: 'invalid_status',
            effective_mode: 'real', win32_error: 0,
        }),
    },
];

test('authenticated complete business-invalid responses stay marked dispatched for every response action', async () => {
    const client = clientWithTransportKey();
    let receivedRequestId;
    await withAuthenticatedReplies(client,
        (payload) => {
            receivedRequestId = payload.requestId;
            return responseActions.find(action =>
                (action.wireAction || action.name) === payload.action).invalidResult(payload);
        },
        async () => {
            for (const action of responseActions) {
                await assert.rejects(action.invoke(client), error => {
                    assert.match(error.message, /result was (invalid|inconsistent)/);
                    assert.equal(error.dispatched, true, action.name);
                    assert.equal(error.requestId, receivedRequestId, action.name);
                    return true;
                }, action.name);
            }
        });
});

test('response actions preserve pre-dispatch transport errors as not dispatched', async () => {
    for (const action of responseActions) {
        const transportError = Object.assign(new Error('connect failed'), {
            dispatched: false,
        });
        const client = Object.create(ResponseClient.prototype);
        client.request = async () => { throw transportError; };
        await assert.rejects(action.invoke(client), error => {
            assert.equal(error, transportError, action.name);
            assert.equal(error.dispatched, false, action.name);
            assert.equal(error.requestId, undefined, action.name);
            return true;
        }, action.name);
    }
});

test('a connection closed after sending retains the native request identity', async () => {
    const client = clientWithTransportKey();
    const original = net.createConnection;
    let sentId;
    net.createConnection = () => {
        const socket = new ReplySocket(client.key, () => ({}));
        socket.end = frame => {
            const length = frame.readUInt32LE(0);
            sentId = JSON.parse(frame.subarray(4, 4 + length).toString('utf8')).requestId;
            queueMicrotask(() => socket.emit('end'));
        };
        queueMicrotask(() => socket.emit('connect'));
        return socket;
    };
    try {
        await assert.rejects(client.terminate({ expectedMode: 'real', reason:'test', target:{pid:10, createTime100ns:'123'}}), error => {
            assert.equal(error.dispatched, true);
            assert.equal(error.requestId, sentId);
            return true;
        });
    } finally { net.createConnection = original; }
});

test('an unauthenticated reply after sending remains an unknown dispatched result', async () => {
    const client = clientWithTransportKey();
    const original = net.createConnection;
    let sentId;
    net.createConnection = () => {
        const socket = new ReplySocket(client.key, () => ({}));
        socket.end = frame => {
            const length = frame.readUInt32LE(0);
            sentId = JSON.parse(frame.subarray(4, 4 + length).toString('utf8')).requestId;
            const invalid = authenticatedFrame({requestId: sentId}, Buffer.from('wrong key'));
            queueMicrotask(() => socket.emit('data', invalid));
        };
        queueMicrotask(() => socket.emit('connect'));
        return socket;
    };
    try {
        await assert.rejects(client.terminate({ expectedMode: 'real', reason:'test', target:{pid:10, createTime100ns:'123'}}), error => {
            assert.match(error.message, /authentication failed/);
            assert.equal(error.dispatched, true);
            assert.equal(error.requestId, sentId);
            return true;
        });
    } finally { net.createConnection = original; }
});

test('restore request identity validation remains local and undispatched', async () => {
    let requests = 0;
    const client = Object.create(ResponseClient.prototype);
    client.request = async () => { requests++; };

    await assert.rejects(client.restoreQuarantine({ expectedMode: 'real',
        reason: 'test', sourceRequestId: '../invalid',
    }), error => {
        assert.match(error.message, /source request ID was invalid/);
        assert.equal(error.dispatched, undefined);
        assert.equal(error.requestId, undefined);
        return true;
    });
    assert.equal(requests, 0);
});

test('versioned requests bind mode and distinguish refusal from an uncertain action', async () => {
    const client = clientWithTransportKey();
    const requests = [];
    await withAuthenticatedReplies(client, request => {
        requests.push(request);
        return { version: 1, requestId: request.requestId, ok: false,
            effective_mode: 'real', status: 'mode_mismatch', executed: false };
    }, async () => {
        for (const item of responseActions.filter(a => !['isolate', 'unisolate'].includes(a.name))) {
            await assert.rejects(item.invoke(client), { code: 'EDR_RESPONSE_MODE_MISMATCH', dispatched: false });
        }
        await assert.rejects(client.suspend({ reason: 'test', target: { pid: 10, createTime100ns: '123' },
            expectedMode: 'dry_run' }), { code: 'EDR_RESPONSE_MODE_MISMATCH', dispatched: false });
        await assert.rejects(client.resume({ reason: 'test', target: {} }), /explicit expected mode/);
    });
    assert.equal(requests.length, 7);
    for (const request of requests) assert.equal(request.version, 2);
    assert.deepEqual(requests.map(x => x.expected_mode), [...Array(6).fill('real'), 'dry_run']);
});
