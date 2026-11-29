'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const { createRuntime } = require('./server');
const { appendChainedRecord } = require('./audit_chain');

const quietLogger = { log() {}, warn() {}, error() {} };

function get(url, key) {
    return new Promise((resolve, reject) => {
        const request = http.get(url, { headers: { 'x-api-key': key } }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('end', () => resolve({ status: response.statusCode,
                headers: response.headers, text: Buffer.concat(chunks).toString('utf8') }));
        });
        request.on('error', reject);
    });
}

function sendJson(url, key, method, body) {
    return new Promise((resolve, reject) => {
        const request = http.request(url, { method, headers: {
            'x-api-key': key, 'content-type': 'application/json',
        } }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('end', () => resolve({ status: response.statusCode,
                text: Buffer.concat(chunks).toString('utf8') }));
        });
        request.on('error', reject);
        request.end(JSON.stringify(body));
    });
}

test('alerts export rejects a chain mutation and returns no exported row', async t => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-alert-export-trust-'));
    const file = path.join(dataDir, 'alerts.jsonl');
    appendChainedRecord(file, { id: 'export-case', sourceId: 'sensor-a', rule: 'EDR-EXPORT',
        severity: 'high', timestamp: '2026-10-01T00:00:00.000Z', event: { type: 'PROCESS_START' } });
    const runtime = createRuntime({ dataDir,
        env: { EDR_READ_API_KEY: 'reader' }, logger: quietLogger });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });

    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('EDR-EXPORT', 'EDR-TAMPERED'));
    const response = await get(`http://127.0.0.1:${runtime.server.address().port}/api/export/alerts`, 'reader');
    assert.equal(response.status, 503);
    assert.match(response.headers['content-type'], /application\/json/);
    assert.match(response.text, /broken/);
    assert.doesNotMatch(response.text, /EDR-TAMPERED|export-case/);
});

test('playbook refuses to use a legacy alert before any response client call', async t => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-playbook-legacy-trust-'));
    let responseCalls = 0;
    const responseClient = {
        readiness: async () => { responseCalls += 1; return { effective_mode: 'dry_run' }; },
        suspend: async () => { responseCalls += 1; return { ok: true, status: 'accepted' }; },
    };
    const runtime = createRuntime({ dataDir, responseClient, logger: quietLogger,
        env: { EDR_INGEST_API_KEY: 'writer', EDR_ADMIN_API_KEY: 'admin',
            EDR_RESPONSE_CHANNEL_ENABLE: 'true' } });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });
    const base = `http://127.0.0.1:${runtime.server.address().port}`;
    const ingest = await sendJson(`${base}/ingest`, 'writer', 'POST', {
        rule: 'EDR-LEGACY', severity: 'high', timestamp: '2026-10-01T00:00:00Z',
        event: { type: 'PROCESS_START', pid: 42, createTime100ns: '134000000000000000' },
    });
    assert.equal(ingest.status, 200);
    const caseId = JSON.parse(ingest.text).alert.caseId;
    const created = await sendJson(`${base}/api/playbooks`, 'admin', 'POST', {
        id: 'legacy-block', name: 'Legacy block', steps: [{ action: 'suspend' }],
    });
    assert.equal(created.status, 200);

    const run = await sendJson(`${base}/api/playbooks/legacy-block/run`, 'admin', 'POST', { caseIds: [caseId] });
    assert.equal(run.status, 503);
    const result = JSON.parse(run.text);
    assert.equal(result.code, 'untrusted_alert_evidence');
    assert.equal(result.chain_trust.status, 'legacy');
    assert.equal(responseCalls, 0);
});

const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');

function functionSource(startMarker, endMarker) {
    const start = html.indexOf(startMarker);
    const end = html.indexOf(endMarker, start);
    assert.ok(start >= 0 && end > start, `${startMarker} UI source exists`);
    return html.slice(start, end);
}

const refreshAllSource = functionSource('async function refreshAll()', '\nfunction alertQueryUrl()');
const alertTrustSource = functionSource('/* Chain trust of the verified alert snapshot', '\nfunction toggleBulkSelection(checkbox)');

function alertRefreshHarness(alertStatus, statsStatus) {
    const elements = new Map();
    const element = id => {
        if (!elements.has(id)) elements.set(id, { id, value: '', innerHTML: 'stale stats',
            textContent: '', checked: false });
        return elements.get(id);
    };
    const document = { getElementById: element };
    const context = vm.createContext({
        document,
        alerts: [{ caseId: 'stale-case', rule: 'STALE' }],
        alertsTotal: 1,
        alertsOffset: 0,
        knownRules: new Set(),
        knownTactics: new Set(),
        request: async url => ({
            status: url === '/api/alerts' ? alertStatus : statsStatus,
            ok: (url === '/api/alerts' ? alertStatus : statsStatus) < 400,
            json: async () => url === '/api/alerts'
                ? { total: 1, alerts: [{ caseId: 'new-case', rule: 'NEW' }],
                    chain_trust: { status: 'verified' }, completeness: { status: 'complete' } }
                : { total: 1, open: 0, bySeverity: {} },
        }),
        alertQueryUrl: () => '/api/alerts',
        filterAlerts() {},
        renderAlertsPageInfo() {},
        renderAlerts() {},
        updateBulkBar() {},
        updateDeleteFileFormState() {},
        updateStats(stats) { element('stats').innerHTML = `stats:${stats.total}`; },
        setStatus() {},
        refreshOverview() {},
        mitreTactics() { return []; },
        escapeHtml: String,
    });
    vm.runInContext(`let selectedAlerts = new Set();\n${alertTrustSource}\n${refreshAllSource}; globalThis.run = refreshAll;`, context);
    vm.runInContext("selectedAlerts.add('stale-case')", context);
    return { context, elements, selectedSize: () => vm.runInContext('selectedAlerts.size', context) };
}

test('alerts refresh clears stale alerts and stats on 401 and 503', async t => {
    for (const [name, alertStatus, statsStatus] of [
        ['unauthorized', 401, 401], ['ledger unavailable', 503, 200],
    ]) {
        await t.test(name, async () => {
            const harness = alertRefreshHarness(alertStatus, statsStatus);
            await harness.context.run();
            assert.equal(harness.context.alerts.length, 0);
            assert.equal(harness.context.alertsTotal, 0);
            assert.equal(harness.selectedSize(), 0);
            assert.equal(harness.elements.get('stats').innerHTML, '');
            assert.match(harness.elements.get('alertsLedgerTrust').textContent, /not verified/i);
        });
    }
});

test('legacy and mixed alerts are labelled and cannot authorize response controls', () => {
    for (const status of ['legacy', 'mixed']) {
        const harness = alertRefreshHarness(200, 200);
        vm.runInContext(`setAlertLedgerTrust({chain_trust:{status:'${status}'},completeness:{status:'complete'}})`, harness.context);
        assert.equal(vm.runInContext('canUseAlertEvidence()', harness.context), false);
        assert.match(harness.elements.get('alertsLedgerTrust').textContent, new RegExp(status, 'i'));
    }
});

test('response history labels legacy/mixed trust and replaces stale rows on 503', async () => {
    const start = html.indexOf('async function loadResponseAudit()');
    const end = html.indexOf('\n/* ---- Threat Intelligence ---- */', start);
    assert.ok(start >= 0 && end > start, 'response history loader exists');
    const source = html.slice(start, end);
    const elements = new Map();
    const element = id => {
        if (!elements.has(id)) elements.set(id, { id, value: '', innerHTML: 'stale history',
            textContent: '', disabled: false });
        return elements.get(id);
    };
    const context = vm.createContext({
        document: { getElementById: element },
        adminApiKey: 'admin-key', responseAuditOffset: 0, responseAuditHasMore: true,
        RESPONSE_AUDIT_PAGE_SIZE: 100,
        URLSearchParams,
        ledgerTrustText(trust, completeness) {
            const status = trust?.status || 'unknown';
            let label = status === 'verified' ? 'Chain verified' :
                status === 'legacy' ? 'Legacy history — unverified' :
                status === 'mixed' ? 'Mixed history — unverified' : 'Chain not verified';
            if (completeness?.status === 'truncated') label += '; partial history';
            return label;
        },
        updateResponseAuditStatuses() {}, escapeHtml: String,
        request: async () => ({ ok: false, status: 503,
            json: async () => ({ error: 'ledger unavailable' }) }),
    });
    vm.runInContext(`${source}; globalThis.run = loadResponseAudit;`, context);
    element('responseAuditCount').textContent = 'Chain verified';
    await context.run();
    assert.match(element('responseAuditCount').textContent, /ledger unavailable/);
    assert.doesNotMatch(element('responseAuditCount').textContent, /Chain verified/);
    assert.match(element('responseAudit').innerHTML, /Unable to load response history/);

    context.request = async () => ({ ok: true, status: 200, json: async () => ({
        records: [], total_within_scan_window: 0, has_more: false, supported_statuses: [],
        chain_trust: { status: 'legacy' }, completeness: { status: 'complete' },
    }) });
    await context.run();
    assert.match(element('responseAuditCount').textContent, /Legacy history — unverified/);
});
