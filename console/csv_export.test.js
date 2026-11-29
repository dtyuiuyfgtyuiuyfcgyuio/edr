'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { csvText, stringifyCsv } = require('./csv_export');

test('stringifyCsv escapes formula-like text while preserving numeric cells', () => {
    const csv = stringifyCsv(['text', 'negativeNumber', 'unicode'], [[
        csvText('=1+1'), -12, csvText('事件🌐'),
    ]]);

    assert.equal(csv, '\uFEFF"text","negativeNumber","unicode"\n"\'=1+1","-12","事件🌐"\n');
});

test('stringifyCsv quotes delimiters, newlines, quotes, controls, and formula prefixes', () => {
    const csv = stringifyCsv(['value'], [[csvText('=SUM(1,2)')], [csvText('line 1\nline "2"')], [csvText('\t@cmd')]]);

    assert.match(csv, /"'=SUM\(1,2\)"/);
    assert.match(csv, /"line 1\nline ""2"""/);
    assert.match(csv, /"'\t@cmd"/);
});
