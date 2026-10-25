'use strict';
// Test-only TLS identity, generated fresh at runtime. Never use it in a deployment.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');
const { generateSelfSignedCert } = require('./selfsigned_cert_gen');

function request(port, apiKey, trusted, cert) {
    return new Promise((resolve, reject) => {
        const req = https.get({ hostname: '127.0.0.1', servername: 'localhost', port,
            path: '/api/alerts', ...(trusted ? { ca: cert } : {}),
            agent: false, headers: apiKey ? { 'X-API-Key': apiKey } : {},
        }, res => {
            const chunks = [];
            const authorized = res.socket.authorized;
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => resolve({ status: res.statusCode,
                authorized,
                body: Buffer.concat(chunks).toString('utf8') }));
        });
        req.setTimeout(5000, () => req.destroy(new Error('TLS request timeout')));
        req.on('error', reject);
    });
}

test('production HTTPS performs a verified TLS handshake and enforces role credentials', async t => {
    const { cert: CERT, key: KEY } = await generateSelfSignedCert();
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-live-tls-'));
    const certPath = path.join(directory, 'cert.pem');
    const keyPath = path.join(directory, 'key.pem');
    fs.writeFileSync(certPath, CERT);
    fs.writeFileSync(keyPath, KEY);
    const viewer = crypto.randomBytes(32).toString('base64url');
    const runtime = createRuntime({ dataDir: directory,
        logger: { log() {}, warn() {}, error() {} }, env: {
            EDR_CONSOLE_MODE: 'production', EDR_READ_API_KEY: viewer,
            EDR_INGEST_API_KEY: crypto.randomBytes(32).toString('base64url'),
            EDR_ADMIN_API_KEY: crypto.randomBytes(32).toString('base64url'),
            EDR_CONSOLE_TLS_CERT_FILE: certPath, EDR_CONSOLE_TLS_KEY_FILE: keyPath,
        } });
    t.after(async () => {
        if (runtime.server.listening) await new Promise(resolve => runtime.server.close(resolve));
        fs.rmSync(directory, { recursive: true, force: true });
    });
    await runtime.start(0, '127.0.0.1');
    const port = runtime.server.address().port;
    const allowed = await request(port, viewer, true, CERT);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.authorized, true);
    assert.equal((await request(port, '', true, CERT)).status, 401);
    assert.equal((await request(port, 'incorrect', true, CERT)).status, 401);
    await assert.rejects(request(port, viewer, false, CERT),
        error => /SELF_SIGNED|CERT/.test(error.code));
});
