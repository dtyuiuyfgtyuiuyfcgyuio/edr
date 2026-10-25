'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { ipv6ToBytes, parseIocSet, runRetroHunt } = require('./retro_hunt');

/* Per-test scratch directory under the OS temp dir, removed on test end. */
async function tempFile(t, name, content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-retro-hunt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, name);
  if (content !== undefined) fs.writeFileSync(file, content, 'utf8');
  return file;
}

function writeLines(lines) {
  return `${lines.join('\n')}\n`;
}

function sha256Hex(seed) {
  const digits = seed.toString(16).padStart(4, '0');
  return `${digits}${'a'.repeat(60)}`;
}

test('parseIocSet accepts arrays and {iocs:[...]} wrappers, assigns 1-based ids and normalizes values', () => {
  const parsed = parseIocSet([
    { type: 'sha256', value: sha256Hex(1).toUpperCase() },
    { type: 'domain', value: 'EVIL.Example.COM' },
    { type: 'ipv4', value: '10.0.0.1' },
    { type: 'ipv6', value: '::FFFF:1.2.3.4' },
    { type: 'cidr4', value: '203.0.113.77/24' },
    { type: 'cidr6', value: '2001:DB8::5/32' },
  ]);
  assert.deepEqual(parsed.map(entry => [entry.id, entry.type, entry.value]), [
    ['ioc-1', 'sha256', sha256Hex(1)],
    ['ioc-2', 'domain', 'evil.example.com'],
    ['ioc-3', 'ipv4', '10.0.0.1'],
    ['ioc-4', 'ipv6', '::ffff:102:304'],
    ['ioc-5', 'cidr4', '203.0.113.0/24'],
    ['ioc-6', 'cidr6', '2001:db8::/32'],
  ]);
  const wrapped = parseIocSet({ iocs: [{ type: 'ipv4', value: '10.0.0.2' }] });
  assert.deepEqual(wrapped, [{ id: 'ioc-1', type: 'ipv4', value: '10.0.0.2' }]);
  assert.deepEqual(parseIocSet([]), []);
});

test('parseIocSet rejects malformed input with actionable errors', () => {
  const cases = [
    [null, TypeError],
    ['nope', TypeError],
    [{ iocs: 'nope' }, TypeError],
    [[null], TypeError],
    [[{ value: 'x' }], TypeError],
    [[{ type: 'sha256' }], TypeError],
    [[{ type: 'md5', value: 'aa'.repeat(16) }], TypeError],
    [[{ type: 'sha256', value: 'zz'.repeat(32) }], TypeError],
    [[{ type: 'sha256', value: `${'aa'.repeat(31)}a` }], TypeError],
    [[{ type: 'domain', value: 'two spaces.example.com' }], TypeError],
    [[{ type: 'domain', value: `${'a'.repeat(64)}.example.com` }], RangeError],
    [[{ type: 'domain', value: `${'a.'.repeat(127)}com` }], RangeError],
    [[{ type: 'domain', value: 'bad..label.example.com' }], TypeError],
    [[{ type: 'domain', value: 'bad label.example.com' }], TypeError],
    [[{ type: 'ipv4', value: '1.2.3.256' }], TypeError],
    [[{ type: 'ipv4', value: '1.2.3' }], TypeError],
    [[{ type: 'ipv4', value: '01.2.3.4' }], TypeError],
    [[{ type: 'ipv6', value: '1::2::3' }], TypeError],
    [[{ type: 'cidr4', value: '1.2.3.0/33' }], TypeError],
    [[{ type: 'cidr4', value: '1.2.3.0/024' }], TypeError],
    [[{ type: 'cidr4', value: '1.2.3.0/-1' }], TypeError],
    [[{ type: 'cidr4', value: '1.2.3.0' }], TypeError],
    [[{ type: 'cidr4', value: '1.2.3.0/' }], TypeError],
    [[{ type: 'cidr6', value: '2001:db8::/129' }], TypeError],
    [[{ type: 'cidr6', value: '2001:db8::/08' }], TypeError],
    [[{ type: 'cidr6', value: 'nope/24' }], TypeError],
  ];
  for (const [input, expected] of cases) {
    assert.throws(() => parseIocSet(input), expected, JSON.stringify(input));
  }
});

test('parseIocSet rejects more than 500 IOCs and duplicates after normalization', () => {
  assert.throws(() => parseIocSet(Array.from({ length: 501 }, (_, index) =>
    ({ type: 'sha256', value: sha256Hex(index) }))), RangeError);
  assert.equal(parseIocSet(Array.from({ length: 500 }, (_, index) =>
    ({ type: 'sha256', value: sha256Hex(index) }))).length, 500);

  assert.throws(() => parseIocSet([
    { type: 'sha256', value: sha256Hex(7).toUpperCase() },
    { type: 'sha256', value: sha256Hex(7) },
  ]), /duplicate after normalization/);
  assert.throws(() => parseIocSet([
    { type: 'ipv6', value: '::ffff:1.2.3.4' },
    { type: 'ipv6', value: '::ffff:102:304' },
  ]), /duplicate after normalization/);
  assert.throws(() => parseIocSet([
    { type: 'cidr4', value: '203.0.113.77/24' },
    { type: 'cidr4', value: '203.0.113.0/24' },
  ]), /duplicate after normalization/);
  assert.throws(() => parseIocSet([
    { type: 'domain', value: 'EVIL.example.com' },
    { type: 'domain', value: 'evil.example.com' },
  ]), /duplicate after normalization/);
});

test('ipv6ToBytes parses compression, embedded IPv4 tails and uppercase input, and rejects invalid text', () => {
  assert.deepEqual([...ipv6ToBytes('::')], new Array(16).fill(0));
  assert.deepEqual([...ipv6ToBytes('::1')], [...new Array(15).fill(0), 1]);
  assert.deepEqual([...ipv6ToBytes('2001:db8::1')],
    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual([...ipv6ToBytes('::ffff:1.2.3.4')],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4]);
  assert.deepEqual([...ipv6ToBytes('1:2:3:4:5:6:7:8')],
    [0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8]);
  assert.deepEqual(ipv6ToBytes('FE80::1'), ipv6ToBytes('fe80::1'));
  for (const invalid of [
    ':::', '1::2::3', '12345::', ':1:2', '1:2:', '1.2.3.4', 'fe80::1%eth0',
    '1:2:3:4:5:6:7:8:9', 'gg::1', '::ffff:1.2.3.4.5', '1:2:3:4:5:6:7:1.2.3.4',
    '', '::ffff:01.2.3.4', '1:2:3:4:5:6:7:8::',
  ]) {
    assert.equal(ipv6ToBytes(invalid), null, invalid);
  }
  assert.equal(ipv6ToBytes(null), null);
  assert.equal(ipv6ToBytes(42), null);
});

test('runRetroHunt matches nested dst_ip, sha256, domains and subdomains with bounded metadata', async t => {
  const hash = sha256Hex(0xabcd);
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify({
      type: 'NETWORK_CONNECT', timestamp: '2026-10-01T10:00:00.000Z', endpoint_id: 'ep-1',
      net: { dst_ip: '203.0.113.7' },
    }),
    JSON.stringify({ type: 'FILE_WRITE', hash: { sha256: hash } }),
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'evil.example.com' }),
    JSON.stringify({ type: 'DNS_LOOKUP', host: 'svc.evil.example.com' }),
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'notevil.example.com' }),
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'evilexample.com' }),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([
      { type: 'ipv4', value: '203.0.113.7' },
      { type: 'sha256', value: hash },
      { type: 'domain', value: 'evil.example.com' },
    ]),
  });
  assert.equal(result.events_file, 'events.jsonl');
  assert.equal(result.ioc_count, 3);
  assert.equal(result.scanned_lines, 6);
  assert.equal(result.malformed_lines, 0);
  assert.equal(result.matched_lines, 4);
  assert.equal(result.truncated, false);
  assert.equal(result.stopped_reason, null);
  assert.match(result.hunt_id, /^hunt-[0-9a-f-]{36}$/);
  assert.match(result.started_at, /^\d{4}-\d{2}-\d{2}T/);
  assert.match(result.finished_at, /^\d{4}-\d{2}-\d{2}T/);
  const byLine = new Map(result.matches.map(record => [record.line_number, record]));
  assert.deepEqual([...byLine.keys()].sort((a, b) => a - b), [1, 2, 3, 4]);
  assert.deepEqual(byLine.get(1), {
    ioc_id: 'ioc-1', ioc_type: 'ipv4', ioc_value: '203.0.113.7', line_number: 1,
    event_type: 'NETWORK_CONNECT', timestamp: '2026-10-01T10:00:00.000Z',
    endpoint_id: 'ep-1', sample: '203.0.113.7',
  });
  assert.equal(byLine.get(2).ioc_type, 'sha256');
  assert.equal(byLine.get(2).sample, hash);
  assert.equal(byLine.get(2).event_type, 'FILE_WRITE');
  assert.equal(byLine.get(3).ioc_id, 'ioc-3');
  assert.equal(byLine.get(3).ioc_type, 'domain');
  assert.equal(byLine.get(4).ioc_id, 'ioc-3');
  assert.equal(byLine.get(4).sample, 'svc.evil.example.com');
  /* No absolute server paths anywhere in the result. */
  assert.equal(JSON.stringify(result).includes(file), false);
  assert.equal(JSON.stringify(result).includes(os.tmpdir()), false);
});

test('runRetroHunt treats malformed JSON and oversized lines as scanned but unmatched', async t => {
  const file = await tempFile(t, 'events.jsonl', writeLines([
    '{"type":"DNS_LOOKUP","query":"evil.example.com"',
    'not json at all',
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'evil.example.com' }),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'domain', value: 'evil.example.com' }]),
  });
  assert.equal(result.scanned_lines, 3);
  assert.equal(result.malformed_lines, 2);
  assert.equal(result.matched_lines, 1);
  assert.equal(result.matches.length, 1);
  assert.equal(result.matches[0].line_number, 3);
});

test('runRetroHunt never parses a single line over the 2 MiB malformed threshold', async t => {
  const oversized = JSON.stringify({ type: 'BIG', pad: 'x'.repeat(2 * 1024 * 1024 + 64) });
  assert.ok(Buffer.byteLength(oversized, 'utf8') > 2 * 1024 * 1024);
  const file = await tempFile(t, 'events.jsonl', writeLines([
    oversized,
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'evil.example.com' }),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'domain', value: 'evil.example.com' }]),
  });
  assert.equal(result.scanned_lines, 2);
  assert.equal(result.malformed_lines, 1);
  assert.equal(result.matched_lines, 1);
  assert.ok(result.scanned_bytes >= 2 * 1024 * 1024);
});

test('runRetroHunt reports a missing or non-regular events file as stopped_reason missing_file', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-retro-hunt-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const missing = await runRetroHunt({
    eventsPath: path.join(dir, 'absent.jsonl'),
    iocs: parseIocSet([{ type: 'ipv4', value: '10.0.0.1' }]),
  });
  assert.equal(missing.stopped_reason, 'missing_file');
  assert.equal(missing.truncated, false);
  assert.equal(missing.scanned_lines, 0);
  assert.equal(missing.scanned_bytes, 0);
  assert.equal(missing.matched_lines, 0);
  assert.deepEqual(missing.matches, []);
  assert.equal(missing.ioc_count, 1);
  assert.equal(missing.events_file, 'absent.jsonl');
  const directory = await runRetroHunt({
    eventsPath: dir,
    iocs: parseIocSet([{ type: 'ipv4', value: '10.0.0.1' }]),
  });
  assert.equal(directory.stopped_reason, 'missing_file');
});

test('runRetroHunt stops at the byte cap on a line boundary and ignores the partial last line', async t => {
  const lineA = JSON.stringify({ type: 'DNS_LOOKUP', query: 'a.hunt.example.com' });
  const lineB = JSON.stringify({ type: 'DNS_LOOKUP', query: 'b.hunt.example.com' });
  const lineC = JSON.stringify({ type: 'DNS_LOOKUP', query: 'c.hunt.example.com' });
  const cap = Buffer.byteLength(lineA, 'utf8') + 1 + Buffer.byteLength(lineB, 'utf8') + 1;

  /* Complete-line semantics: a line that would cross the cap stays unscanned. */
  const bounded = await tempFile(t, 'bounded.jsonl', writeLines([lineA, lineB, lineC]));
  const capped = await runRetroHunt({
    eventsPath: bounded,
    iocs: parseIocSet([{ type: 'domain', value: 'hunt.example.com' }]),
    maxBytes: cap,
  });
  assert.equal(capped.scanned_lines, 2);
  assert.equal(capped.scanned_bytes, cap);
  assert.equal(capped.stopped_reason, 'byte_cap');
  assert.equal(capped.truncated, true);
  /* Lines 1-2 were scanned (and matched); line 3 must be absent. */
  assert.deepEqual(capped.matches.map(record => record.sample),
    ['a.hunt.example.com', 'b.hunt.example.com']);

  /* Exact fit: a file whose size equals the cap scans fully with no truncation. */
  const exact = await tempFile(t, 'exact.jsonl', writeLines([lineA, lineB]));
  const exactFit = await runRetroHunt({
    eventsPath: exact,
    iocs: parseIocSet([{ type: 'domain', value: 'hunt.example.com' }]),
    maxBytes: cap,
  });
  assert.equal(exactFit.scanned_lines, 2);
  assert.equal(exactFit.stopped_reason, null);
  assert.equal(exactFit.truncated, false);

  /* A final line without a trailing newline is ignored when the cap lands on it. */
  const partial = await tempFile(t, 'partial.jsonl', `${lineA}\n${lineB}`);
  const partialFit = await runRetroHunt({
    eventsPath: partial,
    iocs: parseIocSet([{ type: 'domain', value: 'hunt.example.com' }]),
    maxBytes: Buffer.byteLength(lineA, 'utf8') + 1 + Buffer.byteLength(lineB, 'utf8'),
  });
  assert.equal(partialFit.scanned_lines, 1);
  assert.equal(partialFit.stopped_reason, 'byte_cap');
  assert.equal(partialFit.truncated, true);
});

test('runRetroHunt stops early at the match cap and flags truncation', async t => {
  const hash = sha256Hex(0x1234);
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify({ type: 'F', sha256: hash }),
    JSON.stringify({ type: 'F', sha256: hash }),
    JSON.stringify({ type: 'F', sha256: hash }),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'sha256', value: hash }]),
    maxMatches: 2,
  });
  assert.equal(result.matches.length, 2);
  assert.equal(result.matched_lines, 2);
  assert.equal(result.scanned_lines, 2);
  assert.equal(result.truncated, true);
  assert.equal(result.stopped_reason, 'match_cap');
});

test('runRetroHunt honors a zero wall-clock deadline as a deterministic timeout', async t => {
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'evil.example.com' }),
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'evil.example.com' }),
  ]));
  const timedOut = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'domain', value: 'evil.example.com' }]),
    maxScanMs: 0,
  });
  assert.equal(timedOut.scanned_lines, 0);
  assert.equal(timedOut.matched_lines, 0);
  assert.equal(timedOut.truncated, true);
  assert.equal(timedOut.stopped_reason, 'timeout');
  const completed = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'domain', value: 'evil.example.com' }]),
    maxScanMs: 10000,
  });
  assert.equal(completed.scanned_lines, 2);
  assert.equal(completed.stopped_reason, null);
});

test('runRetroHunt applies CIDR containment boundaries for cidr4 and cidr6', async t => {
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify({ type: 'N', dst_ip: '10.1.2.3' }),
    JSON.stringify({ type: 'N', dst_ip: '10.255.255.255' }),
    JSON.stringify({ type: 'N', dst_ip: '11.0.0.1' }),
    JSON.stringify({ type: 'N', src_ip: '10.0.0.1' }),
    JSON.stringify({ type: 'N', src_ip: '2001:db8::1' }),
    JSON.stringify({ type: 'N', src_ip: '2001:0DB8:ABCD::00FF' }),
    JSON.stringify({ type: 'N', src_ip: '2001:db9::1' }),
    JSON.stringify({ type: 'N', ip: '203.0.113.7' }),
    JSON.stringify({ type: 'N', ip: '10.0.0.0' }),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([
      { type: 'cidr4', value: '10.0.0.0/8' },
      { type: 'cidr4', value: '10.0.0.0/32' },
      { type: 'cidr6', value: '2001:db8::/32' },
      { type: 'cidr4', value: '0.0.0.0/0' },
    ]),
  });
  const hits = new Map();
  for (const record of result.matches) {
    if (!hits.has(record.line_number)) hits.set(record.line_number, new Set());
    hits.get(record.line_number).add(record.ioc_id);
  }
  /* The 0.0.0.0/0 catch-all matches every valid IPv4 candidate. */
  assert.deepEqual([...hits.keys()].sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 8, 9]);
  assert.deepEqual([...hits.get(1)], ['ioc-1', 'ioc-4']);
  assert.deepEqual([...hits.get(2)], ['ioc-1', 'ioc-4']);
  assert.deepEqual([...hits.get(3)], ['ioc-4'], '11.0.0.1 must not match 10.0.0.0/8');
  assert.deepEqual([...hits.get(4)], ['ioc-1', 'ioc-4'], '10.0.0.1 is inside 10.0.0.0/8');
  assert.deepEqual([...hits.get(5)], ['ioc-3']);
  assert.deepEqual([...hits.get(6)], ['ioc-3']);
  assert.ok(!hits.has(7), '2001:db9::1 must not match 2001:db8::/32');
  assert.deepEqual([...hits.get(8)], ['ioc-4']);
  assert.deepEqual([...hits.get(9)], ['ioc-1', 'ioc-2', 'ioc-4'], '10.0.0.0/32 matches only the exact address');
  assert.equal(result.matched_lines, 8);
});

test('runRetroHunt bounds the JSON walk by depth and key budget', async t => {
  const nest = (levels, leaf) => {
    let node = leaf;
    for (let index = 0; index < levels; index += 1) node = { [`level${index}`]: node };
    return node;
  };
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify(nest(6, { dst_ip: '203.0.113.7' })),
    JSON.stringify(nest(7, { dst_ip: '203.0.113.7' })),
    JSON.stringify(Object.fromEntries([
      ...Array.from({ length: 20 }, (_, index) => [`filler${index}`, index]),
      ['dst_ip', '203.0.113.7'],
    ])),
    JSON.stringify(Object.fromEntries([
      ...Array.from({ length: 600 }, (_, index) => [`filler${index}`, index]),
      ['dst_ip', '203.0.113.7'],
    ])),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'ipv4', value: '203.0.113.7' }]),
  });
  assert.equal(result.matched_lines, 2);
  assert.deepEqual(result.matches.map(record => record.line_number), [1, 3]);
});

test('runRetroHunt truncates match samples to 128 characters', async t => {
  const longSubdomain = `${'a'.repeat(200)}.evil.example.com`;
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify({ type: 'DNS_LOOKUP', query: longSubdomain }),
  ]));
  const result = await runRetroHunt({
    eventsPath: file,
    iocs: parseIocSet([{ type: 'domain', value: 'evil.example.com' }]),
  });
  assert.equal(result.matches.length, 1);
  assert.equal(result.matches[0].sample.length, 128);
  assert.ok(longSubdomain.startsWith(result.matches[0].sample));
});

test('runRetroHunt validates its own arguments', async () => {
  await assert.rejects(() => runRetroHunt({ iocs: [] }), TypeError);
  await assert.rejects(() => runRetroHunt({ eventsPath: '', iocs: [] }), TypeError);
  await assert.rejects(() => runRetroHunt({ eventsPath: 'x', iocs: 'nope' }), TypeError);
  await assert.rejects(() => runRetroHunt({ eventsPath: 'x', iocs: [], maxBytes: 0 }), RangeError);
  await assert.rejects(() => runRetroHunt({ eventsPath: 'x', iocs: [], maxBytes: 1.5 }), RangeError);
  await assert.rejects(() => runRetroHunt({ eventsPath: 'x', iocs: [], maxScanMs: -1 }), RangeError);
  await assert.rejects(() => runRetroHunt({ eventsPath: 'x', iocs: [], maxMatches: 0 }), RangeError);
});

test('runRetroHunt completes silently against an empty IOC set', async t => {
  const file = await tempFile(t, 'events.jsonl', writeLines([
    JSON.stringify({ type: 'DNS_LOOKUP', query: 'anything.example.com' }),
  ]));
  const result = await runRetroHunt({ eventsPath: file, iocs: [] });
  assert.equal(result.ioc_count, 0);
  assert.equal(result.scanned_lines, 1);
  assert.equal(result.matched_lines, 0);
  assert.deepEqual(result.matches, []);
});
