'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
/* The panel script is an IIFE that wires the DOM only when a document
 * exists; under node:test only the guarded pure-helper exports load. */
const {
    parsePatternLines,
    signatureInfo,
    fileStatusMessage,
    filetime100nsToDate,
} = require('./public/triage_panel.js');

test('parsePatternLines accepts, trims, lowercases and bounds pattern input', () => {
    assert.deepEqual(parsePatternLines(''), { patterns: [], errors: [] });
    assert.deepEqual(parsePatternLines('   \r\n  \n '), { patterns: [], errors: [] });
    assert.deepEqual(parsePatternLines(' 4D4152 \n6b6b'), {
        patterns: ['4d4152', '6b6b'], errors: [],
    });
    assert.deepEqual(parsePatternLines('a'.repeat(128)), {
        patterns: ['a'.repeat(128)], errors: [],
    });
    const eight = Array.from({ length: 8 }, () => '4d').join('\n');
    assert.equal(parsePatternLines(eight).patterns.length, 8);
});

test('parsePatternLines rejects malformed or oversized pattern input', () => {
    const bad = ['414', '41g2', 'z', 'a'.repeat(130), 'a'.repeat(131)];
    for (const value of bad) {
        const { patterns, errors } = parsePatternLines(value);
        assert.equal(patterns.length, 0, value);
        assert.equal(errors.length, 1, value);
        assert.match(errors[0], /even-length hex string of 2\.\.128/);
    }
    const nine = Array.from({ length: 9 }, () => '4d').join('\n');
    const result = parsePatternLines(nine);
    assert.equal(result.patterns.length, 8);
    assert.match(result.errors[0], /at most 8 patterns/);
});

test('signatureInfo maps the native vocabulary to colors, unknown stays grey', () => {
    assert.equal(signatureInfo('trusted').color, '#3fb950');
    for (const status of ['unsigned', 'untrusted', 'revoked'])
        assert.equal(signatureInfo(status).color, '#f85149', status);
    for (const status of ['expired', 'unknown'])
        assert.equal(signatureInfo(status).color, '#d29922', status);
    assert.equal(signatureInfo('not_checked').color, '#8b949e');
    assert.equal(signatureInfo('whatever').color, '#8b949e');
    assert.equal(signatureInfo(undefined).color, '#8b949e');
});

test('fileStatusMessage explains native triage_file statuses', () => {
    assert.match(fileStatusMessage('not_found'), /not found/);
    assert.match(fileStatusMessage('file_too_large'), /64 MiB/);
    assert.match(fileStatusMessage('reparse_rejected'), /symlink/);
    assert.match(fileStatusMessage('invalid_path'), /absolute local drive/);
    assert.equal(fileStatusMessage('surprise'), 'surprise');
});

test('filetime100nsToDate converts FILETIME and rejects malformed input', () => {
    /* 2026-01-01T00:00:00Z = FILETIME 133856064000000000 (100ns units). */
    const iso = filetime100nsToDate('133856064000000000');
    assert.ok(iso.length > 0, 'valid filetime yields a date string');
    assert.equal(filetime100nsToDate(''), '');
    assert.equal(filetime100nsToDate('12abc'), '');
    assert.equal(filetime100nsToDate('12345678901234567890'), '');
    assert.equal(filetime100nsToDate(undefined), '');
});
