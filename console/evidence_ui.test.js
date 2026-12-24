'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const start = html.indexOf('let evidenceItems = []');
const end = html.indexOf('\nfunction renderEvidenceFiles', start);
assert.ok(start >= 0 && end > start, 'evidence list UI functions exist');
const evidenceSource = html.slice(start, end);

function makeUi(responses) {
    const elements = new Map();
    for (const id of ['evidenceRequestId', 'evidenceRule', 'evidenceSeverity', 'evidenceSince', 'evidenceUntil',
        'evidenceList', 'evidenceSummary', 'evidencePageInfo', 'evidencePrev', 'evidenceNext']) {
        elements.set(id, { value: '', innerHTML: '', textContent: '', disabled: false, querySelectorAll: () => [] });
    }
    const calls = [];
    const context = vm.createContext({
        document: { getElementById: id => elements.get(id) || null },
        URLSearchParams,
        Date,
        request: async url => {
            calls.push(url);
            const value = responses.shift();
            return typeof value === 'function' ? value(url) : value;
        },
        escapeHtml: value => String(value ?? ''),
        loadEvidence: undefined,
    });
    vm.runInContext(`${evidenceSource}; globalThis.ui = {
        loadEvidence, evidencePage, renderEvidenceList,
        getState: () => ({ evidenceItems, evidenceTotal, evidenceComplete, evidenceWindow, evidenceOffset })
    };`, context);
    return { ui: context.ui, elements, calls };
}

const response = data => ({ ok: true, status: data.complete ? 200 : 206, json: async () => data });

test('partial evidence page labels filesystem scan window and never renders a global total', async () => {
    const { ui, elements } = makeUi([response({
        evidence: [{ requestId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', rule: 'R1', severity: 'high' }],
        complete: false, total: null, offset: 0, limit: 100,
        scanned: { entries: 250000, directories: 200000, manifestBytes: 1024 },
        window: { order: 'timestamp-desc-within-filesystem-enumeration-window', reason: 'directory_budget', directoriesScanned: 200000, maxDirectories: 200000, entriesScanned: 250000, maxEntries: 250000, includesAlertCacheRows: true, offsetInWindow: true },
        offsetInWindow: true,
        manifestSummary: { states: { missing: 1, 'alert-cache-only': 2 } },
        sources: { evidence: { kind: 'filesystem' }, alerts: { kind: 'in-memory alert cache' } },
    })]);
    await ui.loadEvidence();
    assert.match(elements.get('evidenceSummary').textContent, /partial|window/i);
    assert.match(elements.get('evidenceSummary').textContent, /200000/);
    assert.match(elements.get('evidenceSummary').textContent, /missing/i);
    assert.match(elements.get('evidenceSummary').textContent, /alert.cache.only|in.memory alert cache/i);
    assert.match(elements.get('evidenceSummary').textContent, /includes alert.cache rows/i);
    assert.match(elements.get('evidencePageInfo').textContent, /window/i);
    assert.doesNotMatch(elements.get('evidencePageInfo').textContent, /Page 1 \/ 1/);
    assert.equal(ui.getState().evidenceTotal, null);
});

test('each evidence row identifies metadata source separately from manifest status', async () => {
    const { ui, elements } = makeUi([response({
        evidence: [
            { requestId: 'from-manifest', metadataSource: 'manifest', manifestStatus: 'valid' },
            { requestId: 'cache-missing', metadataSource: 'alert-cache', manifestStatus: 'missing', rule: 'cached-rule' },
            { requestId: 'filesystem-missing', metadataSource: 'none', manifestStatus: 'missing' },
        ], complete: true, total: 3, offset: 0, limit: 100,
        manifestSummary: { states: { valid: 1, missing: 2 } },
    })]);
    await ui.loadEvidence();
    const rows = elements.get('evidenceList').innerHTML;
    assert.match(rows, /manifest/);
    assert.match(rows, /valid/);
    assert.match(rows, /alert-cache/);
    assert.match(rows, /cache-missing[\s\S]*missing/);
    assert.match(rows, /none/);
    assert.match(rows, /filesystem-missing[\s\S]*missing/);
});

test('partial evidence summary names the exhausted budget and its matching scanned value', async () => {
    for (const scenario of [
        { reason: 'entry_budget', fields: { entriesScanned: 250000, maxEntries: 250000 }, display: /entry budget.*250000 of 250000 entries/i, wrong: /directories scanned/i },
        { reason: 'byte_budget', fields: { manifestBytesRead: 4096, maxBytes: 4096 }, display: /byte budget.*4096 of 4096 bytes/i, wrong: /directories scanned|entries scanned/i },
        { reason: 'directory_budget', fields: { directoriesScanned: 12, maxDirectories: 12 }, display: /directory budget.*12 of 12 directories/i, wrong: /entries scanned|bytes read/i },
    ]) {
        const { ui, elements } = makeUi([response({
            evidence: [], complete: false, total: null, offset: 0, limit: 100,
            window: { reason: scenario.reason, offsetInWindow: true, ...scenario.fields },
            manifestSummary: { states: {} }, sources: {},
        })]);
        await ui.loadEvidence();
        assert.match(elements.get('evidenceSummary').textContent, scenario.display, scenario.reason);
        assert.doesNotMatch(elements.get('evidenceSummary').textContent, scenario.wrong, scenario.reason);
    }
});

test('partial evidence pagination advances only within scanned window and reports an out-of-window offset', async () => {
    const { ui, elements, calls } = makeUi([
        response({ evidence: Array.from({ length: 100 }, (_, i) => ({ requestId: `id-${i}` })), complete: false, total: null, offset: 0, limit: 100,
            window: { directoriesScanned: 1000, maxDirectories: 1000, order: 'timestamp-desc-within-filesystem-enumeration-window', offsetInWindow: true }, offsetInWindow: true }),
        response({ evidence: [], complete: false, total: null, offset: 100, limit: 100,
            window: { directoriesScanned: 1000, maxDirectories: 1000, order: 'timestamp-desc-within-filesystem-enumeration-window', offsetInWindow: false }, offsetInWindow: false }),
    ]);
    await ui.loadEvidence();
    assert.equal(elements.get('evidenceNext').disabled, false);
    ui.evidencePage(1);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(calls.length, 2);
    assert.match(calls[1], /offset=100/);
    assert.match(elements.get('evidenceSummary').textContent, /outside|out of.*window/i);
    assert.match(elements.get('evidencePageInfo').textContent, /outside|out of.*window/i);
    assert.equal(elements.get('evidenceNext').disabled, true);
    assert.equal(elements.get('evidencePrev').disabled, false);
});

test('evidence 503 clears prior rows and prior manifest summary', async () => {
    const { ui, elements } = makeUi([
        response({ evidence: [{ requestId: 'old-row' }], complete: true, total: 1, offset: 0, limit: 100, manifestSummary: { states: { valid: 1 } } }),
        { ok: false, status: 503, json: async () => ({ error: 'evidence query unavailable' }) },
    ]);
    await ui.loadEvidence();
    assert.match(elements.get('evidenceList').innerHTML, /old-row/);
    await ui.loadEvidence();
    assert.doesNotMatch(elements.get('evidenceList').innerHTML, /old-row/);
    assert.match(elements.get('evidenceList').innerHTML, /Evidence unavailable/);
    assert.doesNotMatch(elements.get('evidenceSummary').textContent, /valid|1 evidence/);
    assert.equal(ui.getState().evidenceItems.length, 0);
});
