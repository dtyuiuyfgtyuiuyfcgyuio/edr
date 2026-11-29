'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const fsPromises = require('node:fs/promises');
const { MAX_TAIL_BYTES, readHuntHistory } = require('./retro_hunt_history');

/* Per-test scratch directory under the OS temp dir, removed on test end. */
function tempFile(t, name, content) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-retro-hunt-history-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const file = path.join(dir, name);
    if (content !== undefined) fs.writeFileSync(file, content, 'utf8');
    return { dir, file };
}

function summary(id, matchCount, extra) {
    return JSON.stringify({
        hunt_id: id,
        started_at: '2026-10-25T10:00:00.000Z',
        finished_at: '2026-10-25T10:00:01.000Z',
        events_file: 'events.jsonl',
        ioc_count: 1,
        scanned_lines: Math.max(10, matchCount),
        scanned_bytes: 640,
        malformed_lines: 0,
        matched_lines: matchCount,
        truncated: false,
        stopped_reason: null,
        match_count: matchCount,
        ...extra,
    });
}

test('partial retained-window hunt remains visible after restart', async t => {
    const { file } = tempFile(t, 'retro_hunts.jsonl', summary('hunt-gap', 0, {
        truncated: true, stopped_reason: 'missing_segment', read_bytes: 642,
        completeness: { status: 'partial', reason: 'missing_segment', range: 'configured_retained_window' },
        segments: [{ file: 'events.jsonl', bytes: 642, read_bytes: 642, scanned_bytes: 640, stopped_reason: null }],
    }) + '\n');
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.equal(hunts.length, 1);
    assert.equal(hunts[0].completeness.reason, 'missing_segment');
    assert.equal(hunts[0].read_bytes, 642);
    assert.equal(hunts[0].segments[0].file, 'events.jsonl');
});

test('readHuntHistory returns newest-first summaries from an append-order ledger', async t => {
    const { file } = tempFile(t, 'retro_hunts.jsonl',
        [summary('hunt-1', 0), summary('hunt-2', 3), summary('hunt-3', 1)].join('\n') + '\n');
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.deepEqual(hunts.map(hunt => hunt.hunt_id), ['hunt-3', 'hunt-2', 'hunt-1']);
    assert.equal(hunts[0].match_count, 1);
    assert.equal(hunts[1].match_count, 3);
    assert.equal(hunts[2].matched_lines, 0);
    assert.equal('matches' in hunts[0], false);
    assert.equal(hunts[0].events_file, 'events.jsonl');
});

test('readHuntHistory tolerates a missing and an empty ledger', async t => {
    const { dir } = tempFile(t, 'unused');
    assert.deepEqual(await readHuntHistory({ historyPath: path.join(dir, 'absent.jsonl') }), { hunts: [] });
    const { file } = tempFile(t, 'empty.jsonl', '');
    assert.deepEqual(await readHuntHistory({ historyPath: file }), { hunts: [] });
});

test('readHuntHistory skips malformed, non-object and id-less lines', async t => {
    const { file } = tempFile(t, 'retro_hunts.jsonl', [
        'not json at all',
        '{"hunt_id":"hunt-broken"',
        '[]',
        '"a string"',
        '42',
        'null',
        '{"no_hunt_id":true}',
        '{"hunt_id":""}',
        '',
        summary('hunt-ok-1', 2),
        summary('hunt-ok-2', 0),
    ].join('\n') + '\n');
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.deepEqual(hunts.map(hunt => hunt.hunt_id), ['hunt-ok-2', 'hunt-ok-1']);
});

test('readHuntHistory parses only newline-terminated lines and skips a torn final append', async t => {
    const { file } = tempFile(t, 'retro_hunts.jsonl',
        `${summary('hunt-1', 0)}\n${summary('hunt-2', 1)}\n${summary('hunt-3', 2)}`);
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.deepEqual(hunts.map(hunt => hunt.hunt_id), ['hunt-2', 'hunt-1']);
    /* A file holding nothing but an unterminated fragment yields nothing. */
    const { file: torn } = tempFile(t, 'torn.jsonl', `${summary('hunt-torn', 9)}`);
    assert.deepEqual(await readHuntHistory({ historyPath: torn }), { hunts: [] });
    /* CRLF terminators are tolerated. */
    const { file: crlf } = tempFile(t, 'crlf.jsonl',
        `${summary('hunt-crlf-1', 0)}\r\n${summary('hunt-crlf-2', 1)}\r\n`);
    const crlfHunts = await readHuntHistory({ historyPath: crlf });
    assert.deepEqual(crlfHunts.hunts.map(hunt => hunt.hunt_id), ['hunt-crlf-2', 'hunt-crlf-1']);
});

test('readHuntHistory dedupes duplicate hunt ids keeping the last occurrence', async t => {
    const { file } = tempFile(t, 'retro_hunts.jsonl', [
        summary('hunt-a', 1),
        summary('hunt-b', 2),
        summary('hunt-a', 5, { scanned_lines: 99 }),
    ].join('\n') + '\n');
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.deepEqual(hunts.map(hunt => hunt.hunt_id), ['hunt-a', 'hunt-b']);
    assert.equal(hunts[0].match_count, 5);
    assert.equal(hunts[0].scanned_lines, 99);
});

test('readHuntHistory caps the result at limit and defaults to 20', async t => {
    const ids = Array.from({ length: 30 }, (_, index) => `hunt-${String(index).padStart(2, '0')}`);
    const { file } = tempFile(t, 'retro_hunts.jsonl',
        ids.map(id => summary(id, 0)).join('\n') + '\n');
    const limited = await readHuntHistory({ historyPath: file, limit: 3 });
    assert.deepEqual(limited.hunts.map(hunt => hunt.hunt_id), ['hunt-29', 'hunt-28', 'hunt-27']);
    const defaulted = await readHuntHistory({ historyPath: file });
    assert.equal(defaulted.hunts.length, 20);
    assert.deepEqual(defaulted.hunts.map(hunt => hunt.hunt_id)[0], 'hunt-29');
    assert.deepEqual(defaulted.hunts.map(hunt => hunt.hunt_id).at(-1), 'hunt-10');
});

test('readHuntHistory reads at most the last 512 KiB and never parses a line cut by the window', async t => {
    /* A first record far larger than the window: the 512 KiB tail starts
     * inside it, so its partial head must be discarded rather than parsed. */
    const giant = JSON.stringify({
        hunt_id: 'hunt-giant', started_at: 'x', events_file: 'events.jsonl',
        pad: 'y'.repeat(MAX_TAIL_BYTES + 64 * 1024),
    });
    const trailing = Array.from({ length: 25 }, (_, index) => summary(`hunt-tail-${String(index).padStart(2, '0')}`, index));
    const { file } = tempFile(t, 'retro_hunts.jsonl',
        [giant, ...trailing].join('\n') + '\n');
    assert.ok(fs.statSync(file).size > MAX_TAIL_BYTES);
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.equal(hunts.length, 20);
    assert.deepEqual(hunts.map(hunt => hunt.hunt_id)[0], 'hunt-tail-24');
    assert.equal(JSON.stringify(hunts).includes('hunt-giant'), false);
    /* A padded old record beyond the window is invisible too. */
    const oldIds = Array.from({ length: 40 }, (_, index) => `hunt-old-${String(index).padStart(2, '0')}`);
    const wide = tempFile(t, 'wide.jsonl',
        oldIds.map(id => `${summary(id, 0)}\n${'x'.repeat(16 * 1024)}`).join('\n') + '\n' +
        trailing.map(line => line).join('\n') + '\n');
    const wideHunts = await readHuntHistory({ historyPath: wide.file, limit: 25 });
    assert.equal(JSON.stringify(wideHunts.hunts).includes('hunt-old-'), false);
});

test('readHuntHistory retains a complete first record when the tail starts at an LF boundary', async t => {
    const record = summary('hunt-boundary', 0);
    const prefix = 'x\n';
    const suffix = record + '\n' + 'x'.repeat(MAX_TAIL_BYTES - Buffer.byteLength(record + '\n'));
    const { file } = tempFile(t, 'boundary.jsonl', prefix + suffix);
    assert.equal(fs.statSync(file).size - MAX_TAIL_BYTES, Buffer.byteLength(prefix));
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.deepEqual(hunts.map(hunt => hunt.hunt_id), ['hunt-boundary']);
});

test('readHuntHistory rejects a file that changes during its bounded read', async t => {
    const { file } = tempFile(t, 'changing.jsonl', summary('hunt-before', 0) + '\n');
    const originalOpen = fsPromises.open;
    fsPromises.open = async (...args) => {
        const handle = await originalOpen(...args);
        if (args[0] !== file) return handle;
        const originalRead = handle.read.bind(handle);
        let changed = false;
        handle.read = async (...readArgs) => {
            const result = await originalRead(...readArgs);
            if (!changed && result.bytesRead > 0) {
                changed = true;
                fs.appendFileSync(file, summary('hunt-after', 0) + '\n');
            }
            return result;
        };
        return handle;
    };
    try {
        await assert.rejects(() => readHuntHistory({ historyPath: file }), error =>
            error.code === 'ERR_HUNT_HISTORY_CHANGED');
    } finally {
        fsPromises.open = originalOpen;
    }
});

test('readHuntHistory rejects a premature zero-byte read of a non-empty snapshot', async t => {
    const { file } = tempFile(t, 'short-read.jsonl', summary('hunt-short-read', 0) + '\n');
    const originalOpen = fsPromises.open;
    fsPromises.open = async (...args) => {
        const handle = await originalOpen(...args);
        if (args[0] === file) handle.read = async () => ({ bytesRead: 0, buffer: Buffer.alloc(0) });
        return handle;
    };
    try {
        await assert.rejects(() => readHuntHistory({ historyPath: file }), error =>
            error.code === 'ERR_HUNT_HISTORY_CHANGED');
    } finally {
        fsPromises.open = originalOpen;
    }
});

test('readHuntHistory rejects a same-length replacement at the named path', async t => {
    const originalText = summary('hunt-original-path', 0) + '\n';
    const replacementText = summary('hunt-replaced-path', 0) + '\n';
    assert.equal(Buffer.byteLength(originalText), Buffer.byteLength(replacementText));
    const { dir, file } = tempFile(t, 'replaced.jsonl', originalText);
    const moved = path.join(dir, 'moved-original.jsonl');
    const originalOpen = fsPromises.open;
    fsPromises.open = async (...args) => {
        const handle = await originalOpen(...args);
        if (args[0] !== file) return handle;
        const originalRead = handle.read.bind(handle);
        let replaced = false;
        handle.read = async (...readArgs) => {
            const result = await originalRead(...readArgs);
            if (!replaced && result.bytesRead > 0) {
                replaced = true;
                fs.renameSync(file, moved);
                fs.writeFileSync(file, replacementText);
            }
            return result;
        };
        return handle;
    };
    try {
        await assert.rejects(() => readHuntHistory({ historyPath: file }), error =>
            error.code === 'ERR_HUNT_HISTORY_CHANGED');
    } finally {
        fsPromises.open = originalOpen;
    }
});

test('readHuntHistory sanitizes absolute events_file values back to a basename', async t => {
    const { file } = tempFile(t, 'retro_hunts.jsonl', [
        JSON.stringify({ ...JSON.parse(summary('hunt-posix', 0)), events_file: '/var/lib/edr/events.jsonl' }),
        JSON.stringify({ ...JSON.parse(summary('hunt-win', 1)), events_file: 'C:\\edr\\data\\events.jsonl' }),
    ].join('\n') + '\n');
    const { hunts } = await readHuntHistory({ historyPath: file });
    assert.deepEqual(hunts.map(hunt => hunt.events_file), ['events.jsonl', 'events.jsonl']);
    assert.equal(JSON.stringify(hunts).includes('/var/lib/edr'), false);
    assert.equal(JSON.stringify(hunts).includes('C:\\edr'), false);
});

test('readHuntHistory validates its own arguments', async t => {
    await assert.rejects(() => readHuntHistory({}), TypeError);
    await assert.rejects(() => readHuntHistory({ historyPath: '' }), TypeError);
    await assert.rejects(() => readHuntHistory({ historyPath: 42 }), TypeError);
    await assert.rejects(() => readHuntHistory({ historyPath: 'x', limit: 0 }), RangeError);
    await assert.rejects(() => readHuntHistory({ historyPath: 'x', limit: 1.5 }), RangeError);
    await assert.rejects(() => readHuntHistory({ historyPath: 'x', limit: '20' }), RangeError);
});

test('readHuntHistory propagates unexpected fs errors and only treats missing files as empty', async t => {
    const { dir } = tempFile(t, 'a-directory');
    /* Opening a directory for reading fails on every supported platform
     * (EACCES/EISDIR depending on the OS) and must not be swallowed as an
     * empty history. */
    await assert.rejects(() => readHuntHistory({ historyPath: dir }), Error);
});
