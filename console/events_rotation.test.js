'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { parseRotationConfig, rotateEventsFileIfNeeded } = require('./events_rotation');

/* ---------- parseRotationConfig matrix ---------- */

test('parseRotationConfig defaults when rotation env vars are absent', () => {
    assert.deepEqual(parseRotationConfig({}), { enabled: true, maxBytes: 64 * 1024 * 1024, keepFiles: 2 });
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '', EDR_EVENTS_ROTATE_KEEP: '  ' }),
        { enabled: true, maxBytes: 64 * 1024 * 1024, keepFiles: 2 });
    assert.deepEqual(parseRotationConfig(undefined), { enabled: true, maxBytes: 64 * 1024 * 1024, keepFiles: 2 });
});

test('parseRotationConfig honors explicit zero as disable', () => {
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '0' }),
        { enabled: false, maxBytes: 64 * 1024 * 1024, keepFiles: 2 });
});

test('parseRotationConfig accepts the valid byte and keep bounds', () => {
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '65536' }),
        { enabled: true, maxBytes: 65536, keepFiles: 2 });
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '1073741824' }),
        { enabled: true, maxBytes: 1073741824, keepFiles: 2 });
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: ' 65536 ' }),
        { enabled: true, maxBytes: 65536, keepFiles: 2 });
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_KEEP: '1' }),
        { enabled: true, maxBytes: 64 * 1024 * 1024, keepFiles: 1 });
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_KEEP: '10' }),
        { enabled: true, maxBytes: 64 * 1024 * 1024, keepFiles: 10 });
    assert.deepEqual(parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '0', EDR_EVENTS_ROTATE_KEEP: '10' }),
        { enabled: false, maxBytes: 64 * 1024 * 1024, keepFiles: 10 });
});

test('parseRotationConfig throws RangeError for invalid explicit values', () => {
    for (const bytes of ['65535', '1073741825', '1.5', 'abc', '-1', '1MB', '0x10000']) {
        assert.throws(() => parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: bytes }), RangeError,
            `expected RangeError for EDR_EVENTS_ROTATE_BYTES=${bytes}`);
    }
    for (const keep of ['0', '11', 'two', '-2']) {
        assert.throws(() => parseRotationConfig({ EDR_EVENTS_ROTATE_KEEP: keep }), RangeError,
            `expected RangeError for EDR_EVENTS_ROTATE_KEEP=${keep}`);
    }
    /* Invalid keep must be loud even when rotation itself is disabled. */
    assert.throws(() => parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '0', EDR_EVENTS_ROTATE_KEEP: '99' }),
        RangeError);
    const message = (() => {
        try { parseRotationConfig({ EDR_EVENTS_ROTATE_BYTES: '65535' }); return ''; }
        catch (error) { return error.message; }
    })();
    assert.match(message, /EDR_EVENTS_ROTATE_BYTES/);
    assert.match(message, /65536/);
});

/* ---------- rotateEventsFileIfNeeded on real temp files ---------- */

function tempLedger(t) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-events-rotation-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    return path.join(dir, 'events.jsonl');
}

const config = (overrides = {}) => ({ enabled: true, maxBytes: 10, keepFiles: 2, ...overrides });

test('rotate is a no-op when the ledger is missing or below the threshold', t => {
    const missing = path.join(os.tmpdir(), 'edr-events-rotation-missing', 'events.jsonl');
    assert.deepEqual(rotateEventsFileIfNeeded({ eventsPath: missing, config: config() }), { rotated: false });

    const eventsPath = tempLedger(t);
    fs.writeFileSync(eventsPath, 'short\n');
    assert.deepEqual(rotateEventsFileIfNeeded({ eventsPath, config: config() }), { rotated: false });
    assert.equal(fs.readFileSync(eventsPath, 'utf8'), 'short\n');
});

test('rotate is a no-op when disabled in config', t => {
    const eventsPath = tempLedger(t);
    fs.writeFileSync(eventsPath, 'x'.repeat(100));
    assert.deepEqual(
        rotateEventsFileIfNeeded({ eventsPath, config: { enabled: false, maxBytes: 10, keepFiles: 2 } }),
        { rotated: false },
    );
    assert.equal(fs.existsSync(eventsPath), true);
    assert.equal(fs.existsSync(`${eventsPath}.1`), false);
});

test('rotate at threshold shifts the chain and removes the active file', t => {
    const eventsPath = tempLedger(t);
    fs.writeFileSync(eventsPath, 'x'.repeat(10)); /* size == maxBytes -> rotate */
    const result = rotateEventsFileIfNeeded({ eventsPath, config: config() });
    assert.deepEqual(result, { rotated: true, bytes: 10 });
    assert.equal(fs.existsSync(eventsPath), false, 'active file renamed; append path recreates it');
    assert.equal(fs.readFileSync(`${eventsPath}.1`, 'utf8'), 'x'.repeat(10));
});

test('rotate shifts an existing chain and honors the keep cap', t => {
    const eventsPath = tempLedger(t);
    fs.writeFileSync(`${eventsPath}.1`, 'old-1-content\n');
    fs.writeFileSync(`${eventsPath}.2`, 'old-2-content\n');
    fs.writeFileSync(eventsPath, 'active-content\n');
    const result = rotateEventsFileIfNeeded({ eventsPath, config: config({ keepFiles: 3 }) });
    assert.deepEqual(result, { rotated: true, bytes: 15 });
    assert.equal(fs.readFileSync(`${eventsPath}.1`, 'utf8'), 'active-content\n');
    assert.equal(fs.readFileSync(`${eventsPath}.2`, 'utf8'), 'old-1-content\n');
    assert.equal(fs.readFileSync(`${eventsPath}.3`, 'utf8'), 'old-2-content\n');

    /* keepFiles=2 with a full chain: the managed oldest (.2) is deleted,
     * .1 -> .2, active -> .1. A stale file beyond the window (.3) is not
     * managed by the rotation and is left untouched. */
    const capped = tempLedger(t);
    fs.writeFileSync(`${capped}.1`, 'old-1-content\n');
    fs.writeFileSync(`${capped}.2`, 'old-2-dropped-content\n');
    fs.writeFileSync(`${capped}.3`, 'stale-beyond-window-content\n');
    fs.writeFileSync(capped, 'active-content\n');
    const cappedResult = rotateEventsFileIfNeeded({ eventsPath: capped, config: config({ keepFiles: 2 }) });
    assert.deepEqual(cappedResult, { rotated: true, bytes: 15 });
    assert.equal(fs.readFileSync(`${capped}.1`, 'utf8'), 'active-content\n');
    assert.equal(fs.readFileSync(`${capped}.2`, 'utf8'), 'old-1-content\n');
    assert.equal(fs.existsSync(`${capped}.3`), true, 'slots beyond keepFiles are unmanaged');
    assert.equal(fs.readFileSync(`${capped}.3`, 'utf8'), 'stale-beyond-window-content\n');
});

test('rotate tolerates ENOENT holes in the middle of the chain', t => {
    const eventsPath = tempLedger(t);
    fs.writeFileSync(`${eventsPath}.1`, 'only-one-content\n'); /* .2 and .3 missing */
    fs.writeFileSync(eventsPath, 'active-content\n');
    const result = rotateEventsFileIfNeeded({ eventsPath, config: config({ keepFiles: 3 }) });
    assert.deepEqual(result, { rotated: true, bytes: 15 });
    assert.equal(fs.readFileSync(`${eventsPath}.2`, 'utf8'), 'only-one-content\n');
    assert.equal(fs.readFileSync(`${eventsPath}.1`, 'utf8'), 'active-content\n');
    assert.equal(fs.existsSync(`${eventsPath}.3`), false);
});

test('rotate returns reason instead of throwing when the fs denies the shift', () => {
    const eventsPath = path.join('Z:', 'never-opened', 'events.jsonl');
    const active = { size: 500 };
    const denied = (() => { const error = new Error('denied'); error.code = 'EACCES'; return error; })();
    const statDenied = (() => { const error = new Error('no stat'); error.code = 'EPERM'; return error; })();

    /* stat failure (non-ENOENT) -> reason, never a throw. */
    const statStub = {
        statSync() { throw statDenied; },
        unlinkSync() { throw new Error('must not reach unlink'); },
        renameSync() { throw new Error('must not reach rename'); },
    };
    assert.deepEqual(
        rotateEventsFileIfNeeded({ eventsPath, config: config(), fsMod: statStub }),
        { rotated: false, reason: 'EPERM' },
    );

    /* unlink of the oldest slot denied -> reason, active file untouched. */
    const unlinkStub = {
        statSync: () => active,
        unlinkSync() { throw denied; },
        renameSync() { throw new Error('must not reach rename'); },
    };
    assert.deepEqual(
        rotateEventsFileIfNeeded({ eventsPath, config: config(), fsMod: unlinkStub }),
        { rotated: false, reason: 'EACCES' },
    );

    /* mid-chain rename denied -> reason; the shift stops before touching
     * the active file, so appends stay safe. */
    const shiftStub = {
        statSync: () => active,
        unlinkSync() {},
        renameSync(source) {
            if (source === `${eventsPath}.1`) throw denied;
            return undefined;
        },
    };
    assert.deepEqual(
        rotateEventsFileIfNeeded({ eventsPath, config: config({ keepFiles: 3 }), fsMod: shiftStub }),
        { rotated: false, reason: 'EACCES' },
    );

    /* final rename of the active file denied -> reason. */
    const finalStub = {
        statSync: () => active,
        unlinkSync() {},
        renameSync(source) {
            if (source === eventsPath) throw denied;
            return undefined;
        },
    };
    assert.deepEqual(
        rotateEventsFileIfNeeded({ eventsPath, config: config(), fsMod: finalStub }),
        { rotated: false, reason: 'EACCES' },
    );
});
