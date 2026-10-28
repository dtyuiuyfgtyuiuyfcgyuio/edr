'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { readHuntHistory } = require('./retro_hunt_history');

function summary(extra = {}) {
    return {
        hunt_id: 'hunt-contract', started_at: '2026-10-25T10:00:00.000Z',
        finished_at: '2026-10-25T10:00:01.000Z', events_file: 'events.jsonl',
        ioc_count: 1, scanned_lines: 10, scanned_bytes: 640,
        malformed_lines: 0, matched_lines: 1, truncated: false,
        stopped_reason: null, match_count: 1, ...extra,
    };
}

async function readRecords(t, records) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-history-contract-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const historyPath = path.join(dir, 'retro_hunts.jsonl');
    fs.writeFileSync(historyPath, records.map(record => JSON.stringify(record)).join('\n') + '\n');
    return readHuntHistory({ historyPath });
}

test('history exposes only typed summary fields and removes matches and foreign data', async t => {
    const { hunts } = await readRecords(t, [summary({
        matches: [{ value: 'private evidence' }], private_path: 'C:\\private\\data',
        nested: { token: 'secret' }, source: 'memory',
    })]);
    assert.deepEqual(hunts, [summary()]);
});

test('history skips invalid summary types, bounds and inconsistent observations without coercion', async t => {
    const invalid = [
        { hunt_id: 'x'.repeat(65) }, { hunt_id: '  ' }, { hunt_id: 'bad\nidentifier' },
        { started_at: 'yesterday' }, { finished_at: null },
        { finished_at: '2026-10-25T09:00:00.000Z' },
        { events_file: {} }, { events_file: '' }, { events_file: 'x'.repeat(256) },
        { ioc_count: '1' }, { scanned_bytes: -1 }, { scanned_lines: 1.5 },
        { scanned_bytes: Number.MAX_SAFE_INTEGER + 1 }, { truncated: 'false' },
        { match_count: -1 }, { malformed_lines: 11 }, { matched_lines: 11 },
        { matched_lines: 2, match_count: 1 }, { stopped_reason: 'unknown' },
        { stopped_reason: 'timeout', truncated: false },
    ];
    const { hunts } = await readRecords(t, [summary(), ...invalid.map(extra => summary(extra)), { hunt_id: 'incomplete' }]);
    assert.deepEqual(hunts, [summary()]);
});

test('history keeps valid stopped summaries and normalizes both path separator conventions', async t => {
    const { hunts } = await readRecords(t, [
        summary({ hunt_id: 'posix', events_file: '/var/lib/edr/events.jsonl' }),
        summary({ hunt_id: 'windows', events_file: 'C:\\edr\\events.jsonl', truncated: true, stopped_reason: 'timeout' }),
        summary({ hunt_id: 'missing', ioc_count: 1, scanned_lines: 0, scanned_bytes: 0,
            matched_lines: 0, match_count: 0, stopped_reason: 'missing_file' }),
    ]);
    assert.deepEqual(hunts.map(item => [item.hunt_id, item.events_file, item.stopped_reason]),
        [['missing', 'events.jsonl', 'missing_file'], ['windows', 'events.jsonl', 'timeout'], ['posix', 'events.jsonl', null]]);
});
