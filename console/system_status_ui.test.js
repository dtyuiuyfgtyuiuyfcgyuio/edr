'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const functionStart = html.indexOf('async function loadSystemStatus()');
const functionEnd = html.indexOf('\nfunction formatUptime', functionStart);
assert.ok(functionStart >= 0 && functionEnd > functionStart, 'loadSystemStatus UI function exists');
const loadSystemStatusSource = html.slice(functionStart, functionEnd);

async function renderSystemStatus(routes) {
    const elements = new Map();
    const document = { getElementById(id) {
        if (!elements.has(id)) elements.set(id, { innerHTML: '', textContent: '' });
        return elements.get(id);
    } };
    const context = vm.createContext({
        document,
        request: async url => ({ ok: true, json: async () => routes[url] }),
        formatUptime: value => String(value),
        formatBytes: value => String(value),
        escapeHtml: value => String(value ?? ''),
        Date,
    });
    vm.runInContext(`${loadSystemStatusSource}; globalThis.run = loadSystemStatus;`, context);
    await context.run();
    return elements;
}

test('system status UI shows connection, history recovery, and each ingest ledger state', async () => {
    const elements = await renderSystemStatus({
        '/api/system/status': { uptime: 10, memory: {}, endpoints: {}, alerts: {}, events: {},
            processes: 1, topRules: [], connectedClients: 0 },
        '/api/stats': {
            recovery: { alerts: { state: 'partial' }, events: { state: 'complete' } },
            ingest_storage: {
                alerts: { state: 'ready', error_code: null },
                events: { state: 'recovery_required', error_code: 'EIO' },
            },
        },
    });
    const html = elements.get('systemDetail').innerHTML;
    assert.match(html, /Connection/);
    assert.match(html, /0 WebSocket clients/);
    assert.match(html, /History recovery/);
    assert.match(html, /alerts: partial/);
    assert.match(html, /events: complete/);
    assert.match(html, /Ingest storage/);
    assert.match(html, /alerts: ready/);
    assert.match(html, /events: recovery_required \(EIO\)/);
});

test('system status UI renders unknown when connection or ledger fields are absent', async () => {
    const elements = await renderSystemStatus({
        '/api/system/status': { uptime: 10, memory: {}, endpoints: {}, alerts: {}, events: {},
            processes: 0, topRules: [] },
        '/api/stats': {},
    });
    const html = elements.get('systemDetail').innerHTML;
    assert.match(html, /Connection[^<]*<\/label><div>unknown/);
    assert.match(html, /History recovery[^<]*<\/label><div>unknown/);
    assert.match(html, /Ingest storage[^<]*<\/label><div>unknown/);
});
