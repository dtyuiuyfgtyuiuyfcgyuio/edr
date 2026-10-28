'use strict';

const assert = require('node:assert/strict');
const cp = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

for (const stage of ['open', 'fsync']) {
    test(`real Reporter/spool ${stage} fault preserves the durable HTTP acknowledgement boundary`, {
        skip: process.env.EDR_REPORTER_PROBE ? false : 'EDR_REPORTER_PROBE is required for native delivery integration',
        timeout: 20000,
    }, async t => {
        const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-reporter-ingest-'));
        const runtime = createRuntime({ dataDir: folder, env: {}, logger: { log() {}, warn() {}, error() {} } });
        await runtime.start(0, '127.0.0.1');
        const originalOpen = fs.openSync;
        const originalSync = fs.fsyncSync;
        let descriptor;
        let injected = false;
        t.after(async () => {
            fs.openSync = originalOpen;
            fs.fsyncSync = originalSync;
            await new Promise(resolve => runtime.server.close(resolve));
            assert.equal(path.dirname(path.resolve(folder)), path.resolve(os.tmpdir()));
            assert(path.basename(folder).startsWith('edr-reporter-ingest-'));
            fs.rmSync(folder, { recursive: true, force: true });
        });
        const fault = () => {
            injected = true;
            const error = new Error('injected receiver storage failure');
            error.code = 'ENOSPC';
            throw error;
        };
        fs.openSync = function(file, flags, ...rest) {
            const selected = typeof file === 'string' && path.resolve(file) === path.resolve(runtime.files.alerts) &&
                typeof flags === 'string' && flags.startsWith('a');
            if (selected && !injected && stage === 'open') fault();
            const fd = originalOpen.call(this, file, flags, ...rest);
            if (selected) descriptor = fd;
            return fd;
        };
        fs.fsyncSync = function(fd, ...rest) {
            if (!injected && fd === descriptor && stage === 'fsync') fault();
            return originalSync.call(this, fd, ...rest);
        };
        const spool = path.join(folder, 'spool');
        const child = cp.spawn(process.env.EDR_REPORTER_PROBE, [
            `http://127.0.0.1:${runtime.server.address().port}/ingest`, spool,
        ], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
        t.after(() => { if (child.exitCode === null) child.kill(); });
        let stdout = '';
        let stderr = '';
        child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
        child.stdout.on('data', x => { stdout += x; });
        child.stderr.on('data', x => { stderr += x; });
        const exitCode = await new Promise((resolve, reject) => {
            child.once('error', reject); child.once('close', resolve);
        });
        fs.openSync = originalOpen;
        fs.fsyncSync = originalSync;
        assert.equal(exitCode, 0, stderr);
        const delivery = JSON.parse(stdout);
        assert(injected, 'the real HTTP delivery must reach the receiver filesystem');
        assert(delivery.attempts >= 2);
        const records = fs.existsSync(runtime.files.alerts) ? fs.readFileSync(runtime.files.alerts, 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse) : [];
        const pending = fs.readdirSync(spool).filter(x => x.endsWith('.spool'));
        if (stage === 'open') {
            assert.equal(delivery.succeeded, 1);
            assert.equal(delivery.queued, 0);
            assert.equal(records.length, 1, 'a successful sender ACK requires a receiver disk record');
            assert.equal(records[0].rule, 'REPORTER-DURABILITY');
            assert.equal(pending.length, 0);
        } else {
            assert.equal(delivery.succeeded, 0);
            assert(delivery.failed >= 2);
            assert.equal(delivery.queued, 1);
            assert.equal(pending.length, 1, 'uncertain receiver persistence must retain the sender spool item');
            assert.equal(runtime.state.alerts.length, 0);
        }
    });
}
