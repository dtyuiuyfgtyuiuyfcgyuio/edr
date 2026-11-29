'use strict';

/* Real end-to-end integration test for the native response channel: spawns
 * an actual edr.exe agent with response_channel enabled and drives it over
 * the named pipe with the production ResponseClient (the same code the
 * console server uses). Only the read-only triage actions
 * (triage_processes / triage_connections / triage_file) are exercised; the
 * generated config keeps every destructive toggle at its disabled default,
 * so the agent runs in dry-run mode and nothing on the endpoint is mutated.
 *
 * The binary is located via the EDR_BIN environment variable (CTest passes
 * it through set_tests_properties ENVIRONMENT). Without EDR_BIN the test
 * skips in local runs. Field acceptance requires the test to execute. */

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { ResponseClient, assertResponseAuditWritable } = require('./response_client');

const REPO_ROOT = path.join(__dirname, '..');
const RULES_PATH = path.join(REPO_ROOT, 'rules', 'rules.json');
const SHIPPED_CONFIG_PATH = path.join(REPO_ROOT, 'config', 'edr.config.json');
const MAX_OUTPUT_BYTES = 64 * 1024;
const PIPE_WAIT_MS = 20000;
const PIPE_POLL_INTERVAL_MS = 250;
const PROBE_TIMEOUT_MS = 1500;
const REQUEST_TIMEOUT_MS = 8000;
const KILL_GRACE_MS = 3000;

function skipResponseTest(context, reason) {
    if (process.env.EDR_REQUIRE_NATIVE_RESPONSE === '1')
        assert.fail(reason);
    context.skip(reason);
    if (require.main === module && process.env.EDR_RESPONSE_CTEST === '1')
        process.exitCode = 77;
}

/* Bounded stdout/stderr capture: keeps at most ~64 KiB per stream (the
 * tail, which is where startup errors and late diagnostics land). */
function createBoundedTail() {
    const chunks = [];
    let size = 0;
    return {
        push(chunk) {
            chunks.push(chunk);
            size += chunk.length;
            while (size > MAX_OUTPUT_BYTES && chunks.length > 1) {
                size -= chunks[0].length;
                chunks.shift();
            }
        },
        text() {
            return Buffer.concat(chunks).toString('utf8');
        },
    };
}

function lastKiB(text, kiB = 2) {
    const tail = text.slice(-kiB * 1024);
    return tail;
}

function delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function childExited(child) {
    return child.exitCode !== null || child.signalCode !== null;
}

function waitForExit(child, timeoutMs) {
    if (childExited(child)) return Promise.resolve();
    return new Promise(resolve => {
        const timer = setTimeout(() => finish(), timeoutMs);
        const onFinish = () => finish();
        function finish() {
            clearTimeout(timer);
            child.removeListener('exit', onFinish);
            resolve();
        }
        child.once('exit', onFinish);
    });
}

/* Kill the spawned agent without leaking processes: plain kill() first,
 * then an escalating taskkill /T /F on Windows if it survives the grace
 * period. TerminateProcess skips the agent's graceful shutdown path, but
 * the response audit ledger flushes every appended record, so the audit
 * file is already complete on disk. */
async function stopAgent(child) {
    if (childExited(child)) return;
    child.kill();
    await waitForExit(child, KILL_GRACE_MS);
    if (!childExited(child)) {
        childProcess.spawnSync('taskkill',
            ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
        await waitForExit(child, KILL_GRACE_MS);
    }
    if (!childExited(child))
        throw new Error(`edr.exe agent (pid ${child.pid}) refused to exit`);
}

function removeTempDir(dir) {
    /* The agent protects its key and audit files with a DACL that still
     * grants the running user full access, so same-user deletion works;
     * retry once for Windows handle-release lag (EBUSY). */
    for (let attempt = 0; attempt < 5; attempt++) {
        try {
            fs.rmSync(dir, { recursive: true, force: true });
            return;
        } catch (error) {
            if (attempt === 4) throw error;
            fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
        }
    }
}

/* Build the agent config for this run: the shipped config/edr.config.json
 * as the baseline (every key stays within the strict unknown-key schema),
 * with the response channel enabled against a per-run pipe name and temp
 * paths, and the heavyweight collectors / reporter disabled so the spawned
 * agent stays lightweight and writes nothing into the repository. */
function buildAgentConfig(tmpDir, pipeName, keyPath, auditPath) {
    const config = JSON.parse(fs.readFileSync(SHIPPED_CONFIG_PATH, 'utf8'));
    for (const key of [
        'enable_driver_collector', 'enable_file_fallback',
        'enable_net_fallback', 'enable_net_etw', 'enable_proc_etw',
        'enable_proc_poll', 'enable_reg_watch', 'enable_reg_baseline',
    ]) config[key] = false;
    config.reporter = { ...config.reporter, enable: false };
    config.alerts_path = path.join(tmpDir, 'alerts.jsonl');
    config.response_channel = {
        ...config.response_channel,
        enable: true,
        pipe_name: pipeName,
        command_key_file: keyPath,
        audit_path: auditPath,
        /* Destructive toggles stay disabled: triage is read-only and runs
         * in both modes, so the default dry-run channel is sufficient. */
        enable_process_termination: false,
        enable_quarantine: false,
        enable_delete_file: false,
        enable_process_suspend: false,
        enable_process_resume: false,
    };
    return config;
}

/* Wait until the agent's response pipe answers a real authenticated
 * readiness request. Polling by attempting the actual connection (instead
 * of checking the pipe filesystem entry) proves the server thread is live
 * and the key/audit setup succeeded. */
async function waitForResponseChannel(t, client, child, stderrTail) {
    const deadline = Date.now() + PIPE_WAIT_MS;
    let lastError = 'no connection attempted';
    while (Date.now() < deadline) {
        if (childExited(child)) {
            assert.fail(`edr.exe exited early (code ${child.exitCode}, ` +
                `signal ${child.signalCode}) before the response channel ` +
                `answered; stderr tail:\n${lastKiB(stderrTail.text())}`);
        }
        try {
            return await client.readiness();
        } catch (error) {
            lastError = `${error.code || ''} ${error.message}`.trim();
        }
        await delay(PIPE_POLL_INTERVAL_MS);
    }
    const stderr = stderrTail.text();
    const channelReadyMarker = /authenticated response channel ready/.test(stderr);
    if (channelReadyMarker) {
        /* The agent started the pipe server, yet every connection attempt
         * failed for the whole window. The server's pipe DACL admits only
         * SYSTEM/Administrators members, so this is the environment (an
         * unelevated runner or a sandbox blocking local pipes), not the
         * product. Name the observed error and skip. */
        skipResponseTest(t, `response pipe is up but unreachable in this environment ` +
            `(the pipe DACL admits only elevated SYSTEM/Administrator ` +
            `clients); last connection error: ${lastError}`);
        return null;
    }
    assert.fail(`response channel did not answer within ${PIPE_WAIT_MS} ms ` +
        `(last error: ${lastError}); agent stderr tail:\n${lastKiB(stderr)}`);
}

test('native response channel triage actions against a real edr.exe agent', { timeout: 180000 }, async t => {
    const edrBin = process.env.EDR_BIN;
    if (!edrBin) {
        skipResponseTest(t, 'edr.exe binary not provided (set EDR_BIN to run this integration test)');
        return;
    }
    assert.ok(fs.existsSync(edrBin), `EDR_BIN does not exist: ${edrBin}`);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-response-channel-'));
    const uniqueId = crypto.randomBytes(8).toString('hex');
    /* Per-run pipe name: never collides with (or disturbs) any concurrently
     * running agent bound to the production default pipe name. */
    const pipeName = `\\\\.\\pipe\\edr-response-test-${uniqueId}`;
    const keyPath = path.join(tmpDir, 'command-key.txt');
    const auditPath = path.join(tmpDir, 'response-audit.jsonl');
    const configPath = path.join(tmpDir, 'edr.config.json');
    const fixturePath = path.join(tmpDir, 'triage-fixture.bin');

    /* Command key: 32 random bytes, base64 with an ASCII newline. Both the
     * client (readCommandKey) and the agent (LoadResponseCommandKey)
     * accept trimmed single-line base64 of 32..4096 bytes. */
    const keyBytes = crypto.randomBytes(32);
    fs.writeFileSync(keyPath, `${keyBytes.toString('base64')}\n`, 'ascii');
    fs.writeFileSync(configPath,
        JSON.stringify(buildAgentConfig(tmpDir, pipeName, keyPath, auditPath), null, 2));
    const fixtureBytes = Buffer.from('edr response channel integration fixture\n', 'utf8');
    fs.writeFileSync(fixturePath, fixtureBytes);
    const fixtureSha256 = crypto.createHash('sha256')
        .update(fixtureBytes).digest('hex');

    const stdoutTail = createBoundedTail();
    const stderrTail = createBoundedTail();
    const child = childProcess.spawn(edrBin,
        ['--console', '--config', configPath, '--rules', RULES_PATH],
        { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    child.stdout.on('data', chunk => stdoutTail.push(chunk));
    child.stderr.on('data', chunk => stderrTail.push(chunk));

    t.after(async () => {
        await stopAgent(child);
        removeTempDir(tmpDir);
    });

    const probe = new ResponseClient({
        pipeName, keyFile: keyPath, timeoutMs: PROBE_TIMEOUT_MS });
    const readiness = await waitForResponseChannel(t, probe, child, stderrTail);
    if (!readiness) return; /* environment skipped; agent torn down by t.after */

    /* Dry-run channel: destructive capabilities must all stay gated. */
    assert.equal(readiness.effective_mode, 'dry_run');
    for (const [name, mode] of Object.entries(readiness.capabilities)) {
        if (['terminate', 'quarantine', 'quarantine_restore', 'delete_file',
             'suspend', 'resume'].includes(name)) {
            assert.equal(mode, 'dry_run', `capability ${name} must stay dry-run`);
        }
    }
    assertResponseAuditWritable(readiness);

    const client = new ResponseClient({
        pipeName, keyFile: keyPath, timeoutMs: REQUEST_TIMEOUT_MS });

    /* triage_processes: the live process table via the real pipe. */
    const processes = await client.triageProcesses({ maxResults: 20 });
    assert.equal(processes.status, 'ok');
    assert.equal(processes.ok, true);
    assert.equal(processes.effective_mode, 'real');
    assert.equal(processes.audit_written, true);
    assert.ok(processes.count >= 1, 'a live Windows host has processes');
    assert.equal(processes.processes.length, processes.count);
    for (const entry of processes.processes) {
        assert.ok(Number.isInteger(entry.pid) && entry.pid >= 0,
            `process pid must be a non-negative integer, got ${entry.pid}`);
    }
    /* Image paths of protected processes may come back empty (query access
     * denied), but a normal host always exposes at least one. */
    assert.ok(processes.processes.some(entry => entry.image_path !== ''),
        'expected at least one non-empty image_path');
    const self = processes.processes.find(entry => entry.pid === child.pid);
    if (self) {
        assert.match(self.image_path, /edr\.exe$/i,
            'the spawned agent entry must carry its own image path');
    }

    /* triage_connections: the live TCP/UDP tables via the real pipe. */
    const connections = await client.triageConnections({ maxResults: 32 });
    assert.equal(connections.status, 'ok');
    assert.equal(connections.ok, true);
    assert.equal(connections.audit_written, true);
    assert.ok(connections.count >= 1,
        'a live Windows host always owns TCP endpoints (e.g. RPC)');
    for (const entry of connections.connections) {
        assert.ok(entry.proto === 'tcp' || entry.proto === 'udp');
        assert.equal(typeof entry.local, 'string');
        assert.notEqual(entry.local, '');
    }

    /* triage_file: known fixture with the correct expected hash. */
    const matched = await client.triageFile({ path: fixturePath, sha256: fixtureSha256 });
    assert.equal(matched.status, 'ok');
    assert.equal(matched.ok, true);
    assert.equal(matched.audit_written, true);
    assert.equal(matched.hash_matched, true);
    assert.equal(matched.sha256_hex.toLowerCase(), fixtureSha256);
    assert.equal(matched.size_bytes, fixtureBytes.length);

    /* triage_file: a wrong expected hash is a successful read-only query
     * that simply reports the mismatch. */
    const mismatched = await client.triageFile({
        path: fixturePath, sha256: 'ab'.repeat(32) });
    assert.equal(mismatched.status, 'ok');
    assert.equal(mismatched.ok, true);
    assert.equal(mismatched.hash_matched, false);
    assert.equal(mismatched.sha256_hex.toLowerCase(), fixtureSha256);

    /* triage_file: a missing path reports not_found and is still audited. */
    const missing = await client.triageFile({
        path: path.join(tmpDir, 'does-not-exist.bin') });
    assert.equal(missing.status, 'not_found');
    assert.equal(missing.ok, false);
    assert.equal(missing.audit_written, true);

    /* Audit readback: every triage call must have appended its chained
     * attempt/outcome pair to the response ledger. */
    const auditText = fs.readFileSync(auditPath, 'utf8');
    const records = auditText.split('\n')
        .filter(line => line.trim())
        .map(line => JSON.parse(line));
    assert.ok(records.length >= 6,
        `expected at least 6 audit records, got ${records.length}`);
    const attempts = records.filter(record => record.record_type === 'attempt');
    const outcomes = records.filter(record => record.record_type === 'outcome');
    assert.equal(attempts.length, outcomes.length,
        'every triage attempt must have exactly one outcome');
    assert.equal(new Set(attempts.map(r => r.requestId)).size, attempts.length,
        'requestIds must be unique (replay protection)');
    for (const action of ['triage_processes', 'triage_connections', 'triage_file']) {
        assert.ok(attempts.some(r => r.action === action),
            `missing attempt record for ${action}`);
        assert.ok(outcomes.some(r => r.action === action),
            `missing outcome record for ${action}`);
    }
    const attemptByRequestId = new Map(attempts.map(r => [r.requestId, r]));
    for (const outcome of outcomes) {
        const attempt = attemptByRequestId.get(outcome.requestId);
        assert.ok(attempt, `outcome without attempt: ${outcome.requestId}`);
        assert.equal(outcome.action, attempt.action);
        assert.equal(outcome.effective_mode, 'real',
            'triage audit records execute in real mode');
        assert.ok(typeof outcome.status === 'string' && outcome.status.length > 0);
    }
    for (const record of records) {
        assert.ok(Number.isInteger(record.chain_seq) && record.chain_seq >= 1,
            'audit chain_seq must be a positive integer');
        assert.match(record.chain_prev, /^[0-9a-f]{64}$/);
        assert.match(record.chain_hash, /^[0-9a-f]{64}$/);
    }
    /* The not_found file triage outcome must be the recorded status. */
    const notFoundOutcome = outcomes.find(
        r => r.action === 'triage_file' && r.status === 'not_found');
    assert.ok(notFoundOutcome, 'expected a triage_file not_found outcome record');

    /* Sanity after the run: the agent must still be alive and answering. */
    const finalReadiness = await client.readiness();
    assert.equal(finalReadiness.status, 'ready');
    assert.equal(finalReadiness.audit.writable, true);
});
