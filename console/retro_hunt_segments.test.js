'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runRetroHuntWindow, parseIocSet } = require('./retro_hunt');
function fixture(t) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-hunt-segments-'));
    t.after(() => { assert.equal(path.dirname(dir), path.resolve(os.tmpdir())); fs.rmSync(dir, { recursive: true, force: true }); });
    return path.join(dir, 'events.jsonl');
}
const iocs = () => parseIocSet([{ type: 'domain', value: 'retained.example' }]);
test('hunt searches retained segments and names its actual snapshot range', async t => {
    const file = fixture(t);
    fs.writeFileSync(file, '{"query":"current.example"}\n');
    fs.writeFileSync(file + '.1', '{"query":"retained.example"}\n');
    const r = await runRetroHuntWindow({ eventsPath: file, keepFiles: 2, iocs: iocs() });
    assert.equal(r.matched_lines, 1);
    assert.equal(r.matches[0].events_file, 'events.jsonl.1');
    assert.equal(r.completeness.status, 'complete');
    assert.deepEqual(r.segments.map(x => x.file), ['events.jsonl', 'events.jsonl.1']);
});
test('all retained segments share one actual IO budget', async t => {
    const file = fixture(t);
    const line = '{"query":"current.example"}\n';
    fs.writeFileSync(file, line);
    fs.writeFileSync(file + '.1', Buffer.alloc(100000, 97));
    const cap = Buffer.byteLength(line) + 42;
    const r = await runRetroHuntWindow({ eventsPath: file, keepFiles: 2, iocs: iocs(), maxBytes: cap });
    assert(r.read_bytes <= cap + 1);
    assert.equal(r.completeness.status, 'partial');
    assert.equal(r.stopped_reason, 'byte_cap');
});
test('a gap in retained segment numbering is explicitly incomplete', async t => {
    const file = fixture(t);
    fs.writeFileSync(file, '{}\n');
    fs.writeFileSync(file + '.2', '{"query":"retained.example"}\n');
    const r = await runRetroHuntWindow({ eventsPath: file, keepFiles: 2, iocs: iocs() });
    assert.equal(r.completeness.status, 'partial');
    assert.equal(r.completeness.reason, 'missing_segment');
});
