const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createRuntime } = require('./server');

const quietLogger = { log() {}, warn() {}, error() {} };
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-debug-'));
/* Keys come from the environment; throwaway random keys keep local runs
 * working without shipping reusable credentials in source. */
const ingestKey = process.env.EDR_INGEST_API_KEY || crypto.randomUUID();
const readKey = process.env.EDR_READ_API_KEY || crypto.randomUUID();
const adminKey = process.env.EDR_ADMIN_API_KEY || crypto.randomUUID();
const runtime = createRuntime({ dataDir, logger: quietLogger, env: {
    EDR_INGEST_API_KEY: ingestKey,
    EDR_READ_API_KEY: readKey,
    EDR_ADMIN_API_KEY: adminKey,
} });

(async () => {
    await runtime.start(0, '127.0.0.1');
    const base = `http://127.0.0.1:${runtime.server.address().port}`;
    const send = (url, { key, body, ...options } = {}) => fetch(`${base}${url}`, {
        ...options,
        headers: {
            ...(body === undefined ? {} : { 'content-type': 'application/json' }),
            ...(key === undefined ? {} : { 'x-api-key': key }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
    });

    const ingest = await send('/ingest', { method: 'POST', key: ingestKey,
        body: { id: 'e1', rule: 'EDR-EXPORT-A', severity: 'high', timestamp: '2026-07-29T10:00:00Z',
            event: { type: 'PROCESS_START', image: 'C:\\export.exe' } } });
    console.log('ingest status', ingest.status);
    const alert = (await ingest.json()).alert;
    console.log('alert caseId', alert.caseId);

    const triage = await send(`/api/alerts/${alert.caseId}/triage`, {
        method: 'PATCH', key: adminKey,
        body: { status: 'investigating', assignee: 'carol', priority: 'high' } });
    console.log('triage status', triage.status);

    const csvRes = await send('/api/export/alerts?assignee=carol', { key: readKey });
    console.log('export status', csvRes.status);
    const csv = await csvRes.text();
    console.log('CSV first 300 chars:', JSON.stringify(csv.slice(0, 300)));

    /* Debug events pid filter. */
    const eventsRes = await send('/ingest/events', { method: 'POST', key: ingestKey, body: [
        { eventId: 'ev-p1', sourceId: 'host-a', timestamp: '2026-07-30T10:00:00Z', type: 'PROCESS_START', raw: { pid: 100, image: 'C:\\a.exe' } },
    ] });
    console.log('events ingest status', eventsRes.status, JSON.stringify(await eventsRes.json()));
    const hunt = await (await send('/api/events?pid=100', { key: readKey })).json();
    console.log('pid hunt total', hunt.total, JSON.stringify(hunt.events));

    /* Debug similar alerts. */
    const ingest2 = await send('/ingest', { method: 'POST', key: ingestKey,
        body: { id: 'sim-1', rule: 'EDR-SIM', severity: 'high', timestamp: '2026-07-30T10:00:00Z',
            event: { type: 'PROCESS_START', image: 'C:\\similar.exe' } } });
    const a1 = (await ingest2.json()).alert;
    const ingest3 = await send('/ingest', { method: 'POST', key: ingestKey,
        body: { id: 'sim-2', rule: 'EDR-SIM', severity: 'high', timestamp: '2026-07-30T10:00:00Z',
            event: { type: 'PROCESS_START', image: 'C:\\similar.exe' } } });
    const a2 = (await ingest3.json()).alert;
    console.log('a1 sourceId', a1.sourceId, 'a2 sourceId', a2.sourceId);
    const similar = await (await send(`/api/alerts/${a1.caseId}/similar`, { key: readKey })).json();
    console.log('similar total', similar.total, JSON.stringify(similar.alerts.map(a => a.id)));

    await new Promise(resolve => runtime.server.close(resolve));
    fs.rmSync(dataDir, { recursive: true, force: true });
    process.exit(0);
})().catch(err => { console.error('DEBUG FAIL:', err); process.exit(1); });
