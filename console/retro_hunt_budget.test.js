'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runRetroHunt, parseIocSet } = require('./retro_hunt');

function input(t, bytes) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-hunt-budget-'));
    t.after(() => {
        assert.equal(path.dirname(dir), path.resolve(os.tmpdir()));
        fs.rmSync(dir, { recursive: true, force: true });
    });
    const file = path.join(dir, 'events.jsonl');
    fs.writeFileSync(file, bytes);
    return file;
}
const iocs = () => parseIocSet([{ type: 'domain', value: 'review.example' }]);

test('hunt caps actual file reads for an unterminated 16 MiB record', async t => {
    const file = input(t, Buffer.alloc(16 * 1024 * 1024, 97));
    const cap = 10 * 1024 * 1024;
    const original = fs.createReadStream;
    let stream;
    fs.createReadStream = (...args) => (stream = original(...args));
    t.after(() => { fs.createReadStream = original; });
    const result = await runRetroHunt({ eventsPath: file, iocs: iocs(), maxBytes: cap });
    assert.equal(result.stopped_reason, 'byte_cap');
    assert(stream.bytesRead <= cap + 1, `OS read ${stream.bytesRead} bytes`);
    assert.equal(result.read_bytes, stream.bytesRead);
    assert(Number.isSafeInteger(result.read_bytes));
    assert(result.read_bytes <= cap + 1, `read ${result.read_bytes} bytes`);
    assert.equal(result.scanned_bytes, 0);
});

test('hunt measures CRLF and split UTF-8 bytes without reconstructing line lengths', async t => {
    const bytes = Buffer.from(JSON.stringify({ query: 'review.example', text: '中'.repeat(22000) }) + '\r\n');
    const file = input(t, bytes);
    const result = await runRetroHunt({ eventsPath: file, iocs: iocs(), maxBytes: bytes.length });
    assert.equal(result.truncated, false);
    assert.equal(result.read_bytes, bytes.length);
    assert.equal(result.scanned_bytes, bytes.length);
    assert.equal(result.matched_lines, 1);
});

test('hunt honors cancellation before starting file IO', async t => {
    const file = input(t, '{"query":"review.example"}\n');
    const controller = new AbortController();
    controller.abort();
    const result = await runRetroHunt({ eventsPath: file, iocs: iocs(), signal: controller.signal });
    assert.equal(result.stopped_reason, 'cancelled');
    assert.equal(result.read_bytes, 0);
    assert.equal(result.matches.length, 0);
});
