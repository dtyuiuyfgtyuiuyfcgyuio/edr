'use strict';
const test = require('node:test'); const assert = require('node:assert/strict');
const fs = require('node:fs'); const os = require('node:os'); const path = require('node:path');
const { readEventHistory } = require('./event_history');
function fixture(t) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-event-history-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    return { file: path.join(root, 'events.jsonl'), keepFiles: 2, key: Buffer.alloc(32, 17), limit: 2 };
}
function write(file, values) { fs.writeFileSync(file, values.map(value => JSON.stringify({ value })).join('\n') + '\n'); }
test('bounded cursors page from newest append into retained history without repeats', async t => {
    const options = fixture(t); write(options.file, [4, 5, 6]); write(options.file + '.1', [1, 2, 3]);
    let cursor; const values = [];
    do { const result = await readEventHistory({ ...options, cursor });
        values.push(...result.events.map(row => row.value)); cursor = result.next_cursor || undefined;
        assert(result.read_bytes <= 16 * 1024 * 1024);
    } while (cursor);
    assert.deepEqual(values, [6, 5, 4, 3, 2, 1]);
});
test('rotation, append and restart expire cursors explicitly', async t => {
    const options = fixture(t); write(options.file, [1, 2, 3]);
    const first = await readEventHistory(options);
    await assert.rejects(readEventHistory({ ...options, cursor: first.next_cursor, key: Buffer.alloc(32, 18) }), { code: 'cursor_expired' });
    fs.appendFileSync(options.file, '{"value":4}\n');
    await assert.rejects(readEventHistory({ ...options, cursor: first.next_cursor }), { code: 'cursor_expired' });
    const next = await readEventHistory(options); fs.renameSync(options.file, options.file + '.1'); write(options.file, [5]);
    await assert.rejects(readEventHistory({ ...options, cursor: next.next_cursor }), { code: 'cursor_expired' });
});
test('malformed, incomplete and missing-segment evidence stays unavailable', async t => {
    const options = fixture(t); fs.writeFileSync(options.file, 'invalid\n');
    await assert.rejects(readEventHistory(options), { code: 'history_malformed' });
    fs.writeFileSync(options.file, '{"value":1}');
    await assert.rejects(readEventHistory(options), { code: 'history_incomplete_tail' });
    write(options.file, [3]); write(options.file + '.2', [1]);
    await assert.rejects(readEventHistory(options), { code: 'history_segment_missing' });
});
test('long UTF-8 records spanning chunks retain exact pagination boundaries', async t => {
    const options = fixture(t); const text = '数据'.repeat(40000);
    write(options.file, [text, 2, 3]);
    const first = await readEventHistory(options);
    const second = await readEventHistory({ ...options, cursor: first.next_cursor });
    assert.deepEqual(first.events.map(row => row.value), [3, 2]);
    assert.equal(second.events[0].value, text); assert.equal(second.next_cursor, null);
});
