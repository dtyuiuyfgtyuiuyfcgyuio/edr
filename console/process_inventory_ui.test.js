'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const start = html.indexOf('function treeHtml(');
const end = html.indexOf('\nasync function loadTimeline', start);
assert.ok(start >= 0 && end > start, 'process tree UI functions exist');
const source = html.slice(start, end);

async function loadTree(tree) {
    const elements = new Map();
    const document = {
        getElementById(id) {
            if (!elements.has(id)) elements.set(id, { textContent: '', innerHTML: '' });
            return elements.get(id);
        },
        querySelectorAll: () => [],
    };
    const context = vm.createContext({
        document,
        request: async () => ({ ok: true, json: async () => tree }),
        escapeHtml: value => String(value ?? ''),
    });
    vm.runInContext(`${source}; globalThis.run = loadProcesses;`, context);
    await context.run();
    return elements;
}

test('process inventory UI shows retained, evicted, and truncation metadata', async () => {
    const elements = await loadTree([{
        processKey: 'sensor-a:guid:root', image: 'root.exe', pid: 1, eventCount: 1,
        inventory: { retained: 20000, evicted: 80000, truncated: true }, children: [],
    }]);

    assert.match(elements.get('processCount').textContent, /20,000 retained/);
    assert.match(elements.get('processCount').textContent, /80,000 evicted/);
    assert.match(elements.get('processCount').textContent, /truncated/);
});
