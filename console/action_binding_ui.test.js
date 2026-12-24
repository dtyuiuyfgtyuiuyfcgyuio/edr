'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
function block(first, next) {
    const start = html.indexOf(first);
    const end = html.indexOf(next, start);
    assert.ok(start >= 0 && end > start, first);
    return html.slice(start, end);
}
const script = [
    block('const escapeHtml =', '\n'),
    block('let evidenceItems = []', 'async function loadEvidenceManifest('),
    block('async function loadEndpoints()', 'async function showEndpoint('),
    block('function showAlert(index)', 'async function loadAlertTimeline('),
].join('\n');

function element() {
    const listeners = [];
    return {
        value: '', textContent: '', innerHTML: '', style: {}, classList: { add() {} },
        addEventListener(name, fn) { assert.equal(name, 'click'); listeners.push(fn); },
        click() {
            let stopped = false;
            for (const fn of listeners) fn({ stopPropagation() { stopped = true; } });
            return stopped;
        },
        replaceChildren(...items) { this.children = items; },
    };
}

function fixture() {
    const elements = new Map();
    function get(id) {
        if (!elements.has(id)) elements.set(id, element());
        return elements.get(id);
    }
    const calls = [];
    const context = vm.createContext({
        document: { getElementById: get, createElement: element },
        URLSearchParams, alerts: [], endpointData: [], adminApiKey: '',
        mitreBadges: () => '', loadAlertActivity() {}, loadAlertTimeline() {},
        request: async () => ({ ok: true, json: async () => ({ endpoints: context.endpoints }) }),
        showEndpoint: index => calls.push(['detail', index]),
        isolateEndpoint: id => calls.push(['isolate', id]),
        openEvidenceFromAlert: id => calls.push(['evidence', id]),
        loadEvidenceManifest: id => calls.push(['manifest', id]),
        downloadEvidenceFile: (id, name) => calls.push(['download', id, name]),
    });
    vm.runInContext(script, context);
    return { context, get, calls };
}

const value = "O'Reilly \"测\" \\files\\report & <archive> " + '界'.repeat(2048);

test('no renderer interpolates data into an executable event attribute', () => {
    assert.doesNotMatch(html, /\bon\w+\s*=\s*(?:"[^"]*\$\{|'[^']*\$\{)/i);
});

test('isolation clicks use the original row identity exactly once and do not open details', async () => {
    const { context, get, calls } = fixture();
    for (const sourceId of ['old', value]) {
        const row = element();
        const button = element();
        row.dataset = { endpointIndex: '1' };
        row.querySelector = selector => {
            assert.equal(selector, '[data-isolate]');
            return button;
        };
        get('endpoints').querySelectorAll = () => [row];
        context.endpoints = [{ sourceId: 'other' }, { sourceId }];
        await context.loadEndpoints();
        assert.match(get('endpoints').innerHTML, /data-isolate/);
        assert.equal(button.click(), true);
        row.click();
        assert.deepEqual(calls.splice(0), [['isolate', sourceId], ['detail', 1]]);
    }
});

test('evidence detail keeps the path as text and omits the action when empty', () => {
    const { context, get, calls } = fixture();
    for (const evidence_path of ['old', value, '']) {
        const button = element();
        const code = element();
        get('modalBody').querySelector = selector => ({
            '[data-open-evidence]': button, '[data-evidence-path]': code,
        })[selector];
        context.alerts = [{ event: { evidence_path } }];
        context.showAlert(0);
        assert.equal(get('modalBody').innerHTML.includes('data-open-evidence'), Boolean(evidence_path));
        assert.equal(code.textContent, evidence_path);
        button.click();
        assert.deepEqual(calls.splice(0), evidence_path ? [['evidence', evidence_path]] : []);
    }
});

test('manifest rows preserve ID or path and downloads keep the exact allowlisted filename', () => {
    const { context, get, calls } = fixture();
    const buttons = [element(), element()];
    get('evidenceList').querySelectorAll = selector => {
        assert.equal(selector, '[data-view-manifest]');
        return buttons;
    };
    context.items = [{ requestId: 'id', path: 'other' }, { path: value }];
    vm.runInContext('evidenceItems = items; renderEvidenceList()', context);
    assert.match(get('evidenceList').innerHTML, /data-view-manifest/);
    buttons.forEach(button => button.click());
    assert.deepEqual(calls.splice(0), [['manifest', 'id'], ['manifest', value]]);
    context.renderEvidenceFiles('old');
    context.renderEvidenceFiles(value);
    const names = ['snapshot.txt', 'process_tree.json', 'alert.json', 'response.json', 'manifest.json'];
    const downloads = get('evidenceFiles').children;
    assert.deepEqual(downloads.map(button => button.textContent), names);
    downloads.forEach(button => button.click());
    assert.deepEqual(calls, names.map(name => ['download', value, name]));
});
