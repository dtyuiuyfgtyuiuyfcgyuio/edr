'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

const logger = { log() {}, warn() {}, error() {} };

function request(url, key) {
    return new Promise((resolve, reject) => {
        http.get(url, { headers: { 'x-api-key': key } }, response => {
            const chunks = [];
            response.on('data', chunk => chunks.push(chunk));
            response.on('error', reject);
            response.on('end', () => resolve({
                status: response.statusCode,
                body: Buffer.concat(chunks),
                headers: response.headers,
            }));
        }).on('error', reject);
    });
}

async function runtimeFixture(t, evidenceDir) {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-evidence-route-'));
    const runtime = createRuntime({ dataDir, env: {
        EDR_READ_API_KEY: 'reader', EDR_EVIDENCE_DIR: evidenceDir,
    }, logger });
    await runtime.start(0, '127.0.0.1');
    t.after(async () => {
        await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(dataDir, { recursive: true, force: true });
    });
    const base = `http://127.0.0.1:${runtime.server.address().port}`;
    return { get: route => request(`${base}${route}`, 'reader') };
}

test('manifest and file routes reject a UUID junction that points outside the evidence root', async t => {
    const evidenceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-evidence-root-'));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-evidence-external-'));
    t.after(() => {
        fs.rmSync(evidenceDir, { recursive: true, force: true });
        fs.rmSync(outside, { recursive: true, force: true });
    });
    const requestId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    fs.writeFileSync(path.join(outside, 'manifest.json'), JSON.stringify({ schema: 'edr.snapshot.manifest.v1', external: true }));
    fs.writeFileSync(path.join(outside, 'snapshot.txt'), 'external evidence');
    try { fs.symlinkSync(outside, path.join(evidenceDir, requestId), 'junction'); }
    catch (error) { t.skip(`junction creation is unavailable: ${error.code}`); return; }
    const runtime = await runtimeFixture(t, evidenceDir);
    const manifestResponse = await runtime.get(`/api/evidence/${requestId}/manifest`);
    const fileResponse = await runtime.get(`/api/evidence/${requestId}/file?file=snapshot.txt`);
    assert.equal(manifestResponse.status, 503);
    assert.equal(fileResponse.status, 503);
});
