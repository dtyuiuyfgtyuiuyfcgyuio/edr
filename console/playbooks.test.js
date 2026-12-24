'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');
const { appendChainedRecord } = require('./audit_chain');
const { ResponseClient, frame, parseFrame } = require('./response_client');

class AuthenticatedReplySocket extends EventEmitter {
    constructor(key, reply) {
        super();
        this.key = key;
        this.reply = reply;
    }

    setTimeout() {}

    end(requestFrame) {
        const request = parseFrame(requestFrame, this.key);
        const responseFrame = frame(this.reply(request), this.key);
        queueMicrotask(() => {
            this.emit('data', responseFrame);
            this.emit('end');
        });
    }

    destroy() {}
}

function dispatchedReadinessError() {
    const error = new Error('authenticated readiness reply was invalid');
    error.dispatched = true;
    error.requestId = crypto.randomUUID();
    return error;
}

async function createSingleStepPlaybook(runtime, id, action) {
    const response = await runtime.send('/api/playbooks', 'admin-key', 'POST', {
        id, name: id, steps: [{ action }],
    });
    assert.equal(response.status, 200);
}

async function fixture(t, responseClient, extraEnv = {}, verifiedEvidence = false) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-playbook-'));
    const runtime = createRuntime({
        dataDir,
        responseClient,
        env: {
            EDR_INGEST_API_KEY: 'ingest-key',
            EDR_ADMIN_API_KEY: 'admin-key',
            EDR_RESPONSE_CHANNEL_ENABLE: 'true',
            ...extraEnv,
        },
        logger: { log() {}, warn() {}, error() {} },
    });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });
    const base = `http://127.0.0.1:${runtime.server.address().port}`;
    async function send(url, key = 'admin-key', method = 'GET', body) {
        return fetch(`${base}${url}`, {
            method,
            headers: {
                'x-api-key': key,
                ...(body === undefined ? {} : { 'content-type': 'application/json' }),
            },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
    }
    async function alert(event) {
        const response = await send('/ingest', 'ingest-key', 'POST', {
            rule: 'EDR-472', severity: 'high', timestamp: '2026-09-25T00:00:00Z', event,
        });
        assert.equal(response.status, 200);
        if (verifiedEvidence) {
            /* Real-action tests need a verified source fixture. HTTP ingest
             * itself produces legacy records, covered by ledger_readback. */
            const file = path.join(dataDir, 'alerts.jsonl');
            const records = fs.readFileSync(file, 'utf8').trim().split('\n').map(JSON.parse);
            fs.rmSync(file);
            for (const { chain_seq, chain_prev, chain_hash, ...payload } of records)
                appendChainedRecord(file, payload);
        }
        return (await response.json()).alert.caseId;
    }
    return { dataDir, send, alert };
}

test('playbook refuses missing file identity, stops, and exposes correlated audit', async t => {
    const runtime = await fixture(t, {
        readiness: async () => ({ expected_mode_version: 2, effective_mode: 'real', capabilities: { terminate: 'real' } }),
    }, {}, true);
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000', image: 'C:\\Temp\\sample.exe' });
    const run = await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST', { caseIds: [caseId] });
    assert.equal(run.status, 200);
    const body = await run.json();
    assert.equal(body.ok, false);
    assert.equal(body.overall, 'failed');
    assert.equal(body.steps.length, 2);
    assert.equal(body.steps[0].action, 'terminate');
    assert.equal(body.steps[0].status, 'local_only');
    assert.equal(body.steps[1].action, 'quarantine');
    assert.equal(body.steps[1].status, 'target_invalid');
    assert.match(body.steps[1].detail.error, /requires a SHA-256 digest/);
    const audit = await runtime.send(`/api/response/audit?runId=${body.runId}&caseId=${caseId}`);
    assert.equal(audit.status, 200);
    const entries = (await audit.json()).records;
    assert.equal(entries.length, 4);
    const quarantineOutcome = entries.find(entry => entry.phase === 'outcome' && entry.step === 2);
    const quarantineAttempt = entries.find(entry => entry.phase === 'attempt' && entry.step === 2);
    assert(quarantineOutcome);
    assert(quarantineAttempt);
    assert.equal(quarantineOutcome.action, 'quarantine');
    assert.equal(quarantineOutcome.status, 'target_invalid');
    assert.match(quarantineOutcome.error, /requires a SHA-256 digest/);
    assert.equal(quarantineOutcome.runId, quarantineAttempt.runId);
    assert.equal(quarantineOutcome.caseId, quarantineAttempt.caseId);
    assert.equal(quarantineOutcome.step, quarantineAttempt.step);
    assert.equal((await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`)).status, 200);
    assert.equal(entries.some(entry => entry.action === 'isolate'), false, 'later steps stop after missing SHA');
    assert.equal((await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`)).status, 200);
    assert.equal((await runtime.send('/api/response/audit?runId=bad')).status, 400);
    const chain = await (await runtime.send('/api/audit/chain/verify?file=response', 'admin-key')).json();
    assert.equal(chain.valid, true);
    assert.equal(chain.total, 4);
});

test('authenticated invalid business response is outcome_unknown and preserves native request identity', async t => {
    const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-key-'));
    t.after(() => fs.rmSync(keyDir, { recursive: true, force: true }));
    const key = crypto.randomBytes(32);
    const keyFile = path.join(keyDir, 'command.key');
    fs.writeFileSync(keyFile, key.toString('base64'));
    const responseClient = new ResponseClient({ keyFile, pipeName: 'authenticated-playbook-test', timeoutMs: 1000 });
    const runtime = await fixture(t, responseClient,
        { EDR_ENABLE_PROCESS_TERMINATION: 'true', EDR_ENABLE_QUARANTINE: 'true' }, true);
    const event = { type: 'PROCESS_START', pid: 1234, createTime100ns: '134000000000000000',
        image: 'C:\\Temp\\sample.exe', sha256: 'a'.repeat(64) };
    const caseId = await runtime.alert(event);
    const received = [];
    const originalCreateConnection = net.createConnection;
    net.createConnection = () => {
        const socket = new AuthenticatedReplySocket(key, request => {
            received.push(request);
            if (request.action === 'readiness') {
                return { requestId: request.requestId, ok: true, status: 'ready', expected_mode_version: 2, effective_mode: 'real',
                    capabilities: { terminate: 'real' }, audit: { available: true, pending: false, writable: true } };
            }
            return { requestId: request.requestId, ok: true, status: 'invalid_business_status',
                effective_mode: 'real', termination_requested: false, exit_observed: false, win32_error: 0 };
        });
        queueMicrotask(() => socket.emit('connect'));
        return socket;
    };
    try {
        const run = await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST',
            { caseIds: [caseId] });
        assert.equal(run.status, 503);
        const body = await run.json();
        assert.equal(body.overall, 'outcome_unknown');
        assert.equal(body.steps.length, 1, 'no quarantine or isolation step follows an uncertain dispatch');
        assert.equal(body.steps[0].status, 'outcome_unknown');
        assert.equal(received.length, 2);
        assert.deepEqual(received.map(request => request.action), ['readiness', 'terminate']);
        const requestId = received[1].requestId;
        assert.match(requestId, /^[0-9a-f-]{36}$/);
        assert.equal(body.steps[0].runId, body.runId);
        assert.equal(body.steps[0].caseId, caseId);
        assert.equal(body.steps[0].step, 1);
        assert.equal(body.steps[0].action, 'terminate');
        assert.equal(body.steps[0].detail.requestId, requestId);

        const audit = await runtime.send(`/api/response/audit?runId=${body.runId}&caseId=${caseId}`, 'admin-key');
        assert.equal(audit.status, 200);
        const entries = (await audit.json()).records;
        assert.equal(entries.length, 2);
        const outcome = entries.find(entry => entry.phase === 'outcome');
        const attempt = entries.find(entry => entry.phase === 'attempt');
        assert(outcome);
        assert(attempt);
        assert.equal(outcome.status, 'outcome_unknown');
        assert.equal(outcome.outcome_unknown, true);
        assert.equal(outcome.requestId, requestId);
        for (const keyName of ['runId', 'caseId', 'step', 'action'])
            assert.equal(outcome[keyName], attempt[keyName]);
    } finally {
        net.createConnection = originalCreateConnection;
    }
});

test('manual suspend playbook uses the native dry-run contract and records request ID', async t => {
    let suspendCalls = 0;
    const responseClient = {
        readiness: async () => ({ expected_mode_version: 2, effective_mode: 'dry_run', capabilities: { suspend: 'dry_run' } }),
        suspend: async ({ target }) => {
            suspendCalls += 1;
            assert.deepEqual(target, { pid: 1234, createTime100ns: '134000000000000000' });
            return { ok: true, status: 'accepted', effective_mode: 'dry_run',
                requestId: '12345678-1234-1234-1234-123456789abc', win32_error: 0 };
        },
    };
    /* Suspend dispatches to the native channel even in dry_run, so this
     * playbook run is gated on verified evidence like a real action. */
    const runtime = await fixture(t, responseClient, {}, true);
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000' });
    const run = await runtime.send('/api/playbooks/suspend-investigate/run', 'admin-key', 'POST', { caseIds: [caseId] });
    assert.equal(run.status, 200);
    const body = await run.json();
    assert.equal(body.ok, true);
    assert.equal(body.steps[0].status, 'native_dry_run_accepted');
    assert.equal(suspendCalls, 1);
    const audit = await (await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`)).json();
    assert.equal(audit.total, 1);
    assert.equal(audit.records[0].requestId, '12345678-1234-1234-1234-123456789abc');
});

test('failed step and uncertain dispatch prevent later playbook actions', async t => {
    let terminateCalls = 0;
    let quarantineCalls = 0;
    const responseClient = {
        readiness: async () => ({ expected_mode_version: 2, effective_mode: 'real', capabilities: { terminate: 'real', quarantine: 'real' },
            audit: { available: true, pending: false, writable: true } }),
        terminate: async () => {
            terminateCalls += 1;
            return { ok: false, status: 'policy_rejected', effective_mode: 'real', win32_error: 5 };
        },
        quarantine: async () => { quarantineCalls += 1; throw new Error('must not run'); },
    };
    const runtime = await fixture(t, responseClient, { EDR_ENABLE_PROCESS_TERMINATION: 'true', EDR_ENABLE_QUARANTINE: 'true' }, true);
    const event = { type: 'PROCESS_START', pid: 1234, createTime100ns: '134000000000000000',
        image: 'C:\\Temp\\sample.exe', sha256: 'a'.repeat(64) };
    const caseId = await runtime.alert(event);
    const run = await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST', { caseIds: [caseId] });
    const body = await run.json();
    assert.equal(body.overall, 'failed');
    assert.equal(body.steps.length, 1);
    assert.equal(terminateCalls, 1);
    assert.equal(quarantineCalls, 0);

    responseClient.terminate = async () => {
        terminateCalls += 1;
        const error = new Error('connection closed');
        error.dispatched = true;
        throw error;
    };
    const secondCase = await runtime.alert({ ...event, pid: 1235 });
    const uncertain = await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST',
        { caseIds: [caseId, secondCase] });
    assert.equal(uncertain.status, 503);
    const uncertainBody = await uncertain.json();
    assert.equal(uncertainBody.overall, 'outcome_unknown');
    assert.equal(uncertainBody.steps.length, 1);
    assert.equal(uncertainBody.steps[0].status, 'outcome_unknown');
    assert.match(uncertainBody.runId, /^[0-9a-f-]{36}$/);
    const uncertainAudit = await (await runtime.send(
        `/api/response/audit?runId=${uncertainBody.runId}&caseId=${caseId}`, 'admin-key')).json();
    assert.equal(uncertainAudit.records.length, 2);
    assert.deepEqual(uncertainAudit.records.map(record => record.phase), ['outcome', 'attempt']);
    assert.equal(uncertainAudit.records[0].status, 'outcome_unknown');
    assert.equal(uncertainAudit.records[0].runId, uncertainAudit.records[1].runId);
    assert.equal(uncertainAudit.records[0].caseId, uncertainAudit.records[1].caseId);
    assert.equal(uncertainAudit.records[0].step, uncertainAudit.records[1].step);
    assert.equal(uncertainAudit.records[0].action, uncertainAudit.records[1].action);
    assert.equal(terminateCalls, 2);
    assert.equal(quarantineCalls, 0);
    assert.equal((await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST',
        { caseIds: [caseId, caseId] })).status, 400);
});

test('process readiness failure does not mark the process action uncertain', async t => {
    let suspendCalls = 0;
    const responseClient = {
        readiness: async () => { throw dispatchedReadinessError(); },
        suspend: async () => { suspendCalls += 1; throw new Error('must not run'); },
    };
    const runtime = await fixture(t, responseClient,
        { EDR_ENABLE_PROCESS_SUSPEND: 'true' }, true);
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000' });
    const run = await runtime.send('/api/playbooks/suspend-investigate/run', 'admin-key', 'POST',
        { caseIds: [caseId] });
    assert.equal(run.status, 200);
    const body = await run.json();
    assert.equal(body.overall, 'failed');
    assert.equal(body.hasUncertain, false);
    assert.equal(body.steps.length, 1);
    assert.equal(body.steps[0].status, 'not_ready');
    assert.equal(body.steps[0].outcome_unknown, false);
    assert.equal(body.steps[0].detail.requestId, undefined);
    assert.equal(suspendCalls, 0);
    const audit = await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`, 'admin-key');
    const outcome = (await audit.json()).records[0];
    assert.equal(outcome.status, 'not_ready');
    assert.equal(outcome.outcome_unknown, false);
    assert.equal(outcome.requestId, undefined);
});

test('file quarantine readiness failure does not mark the quarantine action uncertain', async t => {
    let quarantineCalls = 0;
    const responseClient = {
        readiness: async () => { throw dispatchedReadinessError(); },
        quarantine: async () => { quarantineCalls += 1; throw new Error('must not run'); },
    };
    const runtime = await fixture(t, responseClient,
        { EDR_ENABLE_QUARANTINE: 'true' }, true);
    await createSingleStepPlaybook(runtime, 'quarantine-readiness-check', 'quarantine');
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000', image: 'C:\\Temp\\sample.exe',
        sha256: 'a'.repeat(64) });
    const run = await runtime.send('/api/playbooks/quarantine-readiness-check/run', 'admin-key', 'POST',
        { caseIds: [caseId] });
    assert.equal(run.status, 200);
    const body = await run.json();
    assert.equal(body.overall, 'failed');
    assert.equal(body.hasUncertain, false);
    assert.equal(body.steps.length, 1);
    assert.equal(body.steps[0].action, 'quarantine');
    assert.equal(body.steps[0].status, 'native_unavailable');
    assert.equal(body.steps[0].outcome_unknown, false);
    assert.equal(body.steps[0].detail.requestId, undefined);
    assert.equal(quarantineCalls, 0);
    const audit = await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`, 'admin-key');
    const outcome = (await audit.json()).records[0];
    assert.equal(outcome.status, 'native_unavailable');
    assert.equal(outcome.outcome_unknown, false);
    assert.equal(outcome.requestId, undefined);
});

test('host isolation readiness failure does not mark isolation uncertain', async t => {
    let isolationCalls = 0;
    const responseClient = {
        readiness: async () => { throw dispatchedReadinessError(); },
        isolate: async () => { isolationCalls += 1; throw new Error('must not run'); },
    };
    const runtime = await fixture(t, responseClient, {
        EDR_ENABLE_HOST_ISOLATION: 'true',
        EDR_HOST_ISOLATION_MANAGEMENT_IP: '127.0.0.1',
    }, true);
    await createSingleStepPlaybook(runtime, 'isolation-readiness-check', 'isolate');
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000' });
    const run = await runtime.send('/api/playbooks/isolation-readiness-check/run', 'admin-key', 'POST',
        { caseIds: [caseId] });
    assert.equal(run.status, 200);
    const body = await run.json();
    assert.equal(body.overall, 'failed');
    assert.equal(body.hasUncertain, false);
    assert.equal(body.steps.length, 1);
    assert.equal(body.steps[0].action, 'isolate');
    assert.equal(body.steps[0].status, 'native_unavailable');
    assert.equal(body.steps[0].outcome_unknown, false);
    assert.equal(body.steps[0].detail.requestId, undefined);
    assert.equal(isolationCalls, 0);
    const audit = await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`, 'admin-key');
    const outcome = (await audit.json()).records[0];
    assert.equal(outcome.status, 'native_unavailable');
    assert.equal(outcome.outcome_unknown, false);
    assert.equal(outcome.requestId, undefined);
});

test('playbook reports outcome audit storage failure as unresolved with the current step identity', async t => {
    let auditPath;
    let suspendCalls = 0;
    const responseClient = {
        readiness: async () => ({ expected_mode_version: 2, effective_mode: 'dry_run', capabilities: { suspend: 'dry_run' } }),
        suspend: async () => {
            suspendCalls += 1;
            fs.unlinkSync(auditPath);
            fs.mkdirSync(auditPath);
            return { ok: true, status: 'accepted', effective_mode: 'dry_run',
                requestId: '12345678-1234-1234-1234-123456789abc' };
        },
    };
    const runtime = await fixture(t, responseClient, {}, true);
    auditPath = path.join(runtime.dataDir, 'audit.jsonl');
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000' });
    const run = await runtime.send('/api/playbooks/suspend-investigate/run', 'admin-key', 'POST',
        { caseIds: [caseId] });
    assert.equal(run.status, 503);
    const body = await run.json();
    assert.equal(body.code, 'playbook_outcome_audit_unavailable');
    assert.equal(body.overall, 'outcome_unknown');
    assert.equal(body.hasUncertain, true);
    assert.match(body.runId, /^[0-9a-f-]{36}$/);
    assert.deepEqual({ runId: body.steps[0].runId, caseId: body.steps[0].caseId,
        step: body.steps[0].step, action: body.steps[0].action, status: body.steps[0].status },
        { runId: body.runId, caseId, step: 1, action: 'suspend', status: 'outcome_unknown' });
    assert.equal(body.steps[0].detail.requestId, '12345678-1234-1234-1234-123456789abc');
    assert.equal(suspendCalls, 1);
});

test('playbook stops with audit_failed before a real action when audit readiness is unsafe', async t => {
    const states = [
        { available: true, pending: true, writable: false },
        { available: false, pending: false, writable: false },
        undefined,
    ];
    let terminateCalls = 0;
    const responseClient = {
        readiness: async () => ({ expected_mode_version: 2, effective_mode: 'real', capabilities: { terminate: 'real' },
            audit: states[(terminateCalls + readinessCalls++) % states.length] }),
        terminate: async () => {
            terminateCalls += 1;
            return { ok: true, status: 'terminated', effective_mode: 'real' };
        },
    };
    let readinessCalls = 0;
    const runtime = await fixture(t, responseClient, { EDR_ENABLE_PROCESS_TERMINATION: 'true' }, true);
    for (let index = 0; index < states.length; index += 1) {
        const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234 + index,
            createTime100ns: '134000000000000000', image: 'C:\\Temp\\sample.exe',
            sha256: 'a'.repeat(64) });
        const run = await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST',
            { caseIds: [caseId] });
        const body = await run.json();
        assert.equal(body.steps.length, 1);
        assert.equal(body.steps[0].status, 'audit_failed');
        assert.equal(body.overall, 'failed');
        assert.equal(terminateCalls, 0);
    }
    assert.equal(readinessCalls, states.length);
});

test('playbook does not dispatch if the attempt cannot be audited', async t => {
    let calls = 0;
    const responseClient = {
        readiness: async () => { calls += 1; return { effective_mode: 'dry_run' }; },
        suspend: async () => { calls += 1; return {}; },
    };
    const runtime = await fixture(t, responseClient);
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000' });
    fs.mkdirSync(path.join(runtime.dataDir, 'audit.jsonl'));
    const run = await runtime.send('/api/playbooks/suspend-investigate/run', 'admin-key', 'POST',
        { caseIds: [caseId] });
    assert.equal(run.status, 500);
    assert.equal(calls, 0);
});

test('a dry-run step cannot lead into a real isolation step', async t => {
    let isolationCalls = 0;
    const responseClient = {
        readiness: async () => ({ expected_mode_version: 2, effective_mode: 'real', capabilities: { terminate: 'real', host_isolation: 'real' } }),
        isolate: async () => { isolationCalls += 1; return { ok: true, status: 'isolated' }; },
    };
    const runtime = await fixture(t, responseClient, {
        EDR_ENABLE_HOST_ISOLATION: 'true',
        EDR_HOST_ISOLATION_MANAGEMENT_IP: '127.0.0.1',
    }, true);
    const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234,
        createTime100ns: '134000000000000000', image: 'C:\\Temp\\sample.exe',
        sha256: 'a'.repeat(64) });
    const run = await runtime.send('/api/playbooks/ransomware-contain/run', 'admin-key', 'POST',
        { caseIds: [caseId] });
    const body = await run.json();
    assert.equal(body.overall, 'failed');
    assert.equal(body.steps.length, 3);
    assert.equal(body.steps[0].status, 'local_only');
    assert.equal(body.steps[1].status, 'local_only');
    assert.equal(body.steps[2].status, 'not_ready');
    assert.equal(isolationCalls, 0);
    const audit = await (await runtime.send(`/api/response/audit?runId=${body.runId}&phase=outcome`)).json();
    assert.equal(audit.records[0].error, 'a prior playbook step was dry_run');
});

for (const action of ['terminate', 'suspend', 'resume']) {
    test('playbook binds dry run to the matching capability for ' + action, async t => {
        let ready;
        const calls = [];
        const runtime = await fixture(t, {
            readiness: async () => ready,
            [action]: async input => {
                calls.push(input);
                return { ok: true, effective_mode: 'dry_run', status: 'accepted', requestId: crypto.randomUUID() };
            },
        }, {}, true);
        const id = 'check-mode-' + action;
        await createSingleStepPlaybook(runtime, id, action);
        const caseId = await runtime.alert({ type: 'PROCESS_START', pid: 1234, createTime100ns: '134000000000000001' });
        for (const [global, capability, version, status] of [
            ['dry_run', 'real', 2, action === 'terminate' ? 'native_not_ready' : 'local_only'],
            ['dry_run', undefined, 2, 'native_not_ready'],
            ['dry_run', 'dry_run', undefined, 'local_only'],
            ['dry_run', 'dry_run', 2, 'native_dry_run_accepted'],
            ['real', 'dry_run', 2, action === 'terminate' ? 'native_not_ready' : 'native_dry_run_accepted'],
        ]) {
            calls.length = 0;
            ready = { effective_mode: global, expected_mode_version: version, capabilities: { [action]: capability } };
            const result = await runtime.send('/api/playbooks/' + id + '/run', 'admin-key', 'POST', { caseIds: [caseId] });
            const body = await result.json();
            assert.equal(calls.length, status === 'native_dry_run_accepted' ? 1 : 0, JSON.stringify(ready));
            assert.equal(body.steps[0].status, status);
            if (calls.length) assert.equal(calls[0].expectedMode, 'dry_run');
        }
    });
}
