'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const start = html.indexOf('function exportCoverageGaps()');
const end = html.indexOf('\nasync function loadCoverage', start);
assert.ok(start >= 0 && end > start, 'coverage gap export UI function exists');
const functionSource = html.slice(start, end);

test('coverage gaps UI explicitly requests CSV and keeps a CSV filename', () => {
    const calls = [];
    const links = [];
    const context = vm.createContext({
        readKey: '',
        coverageQueryString(withFormat) {
            calls.push(withFormat);
            return withFormat ? '?tactic=Execution&format=csv' : '?tactic=Execution';
        },
        document: { createElement() {
            const link = { click() { links.push({ ...this }); } };
            return link;
        } },
    });
    vm.runInContext(`${functionSource}; globalThis.run = exportCoverageGaps;`, context);
    context.run();

    assert.deepEqual(calls, [true]);
    assert.equal(links[0].href, '/api/rules/coverage/gaps/export?tactic=Execution&format=csv');
    assert.equal(links[0].download, 'coverage_gaps.csv');
});
