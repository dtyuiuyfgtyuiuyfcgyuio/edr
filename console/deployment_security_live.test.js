'use strict';
// Public test-only TLS identity. Never use this fixture in a deployment.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');
const CERT = "-----BEGIN CERTIFICATE-----\nMIIDJTCCAg2gAwIBAgIUG+HZ3pCy6f/C7pZDO6IFuQ91azkwDQYJKoZIhvcNAQEL\nBQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTAwNDAxNTA0MFoXDTM2MTAw\nMTAxNTA0MFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF\nAAOCAQ8AMIIBCgKCAQEA4Sd3XRHEb7Q1yCiy3SRrW1BPrS0ek1ISt9DDrfkDqVDo\njKgDc8afCiR2M6z+UoZEg1dONY5KXnVQ+adojSP3Mw4KjZIcnl1EzqDexEIPWlf7\nsoyOMGHBbqv1JuZswG4/1tJpsudOXf/Nst3aT1e2ROueNSKqgDgymswrnlA06KcW\nJ+w87gExVbHJZCyUoqKqQPZPHfJPDwhce7KUPRrA8CPY+8EC6SCEFIhMtFh27AeE\n0AKst9BboxP+U69hMxpLat3nwR7YeCT71TAd9ykLZR3Tn4YsBBo0A1V99LS7L9Do\n54ht6d5qAj/sPAmcz3MqNGjQk+FDMSITmO6HThNy1QIDAQABo28wbTAdBgNVHQ4E\nFgQUjjDQi8SfeUK4A4vVtZuTq4/l/+MwHwYDVR0jBBgwFoAUjjDQi8SfeUK4A4vV\ntZuTq4/l/+MwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH\nBH8AAAEwDQYJKoZIhvcNAQELBQADggEBAANiO6bKq2eq7JoPIfhGYZ26NLM4PlO/\nnK5M1FGfBZ15uOyHJ1yQmlVHz4DHN1w9jXMGn72a7aOMJTBlID4Wq/F2XdR3f9RZ\nVbX8glPQvHv3UihwG+DJN4aq2fVKaPw0p0SHFSa7NEG0uCL40+Q4Wr71Zzh1X3ZO\nA0fIgO7iJUwP1ixUSMOMop/6zBaI89mi6XgoE4W8+My/5Brsq4zVM6SB6N3P0FP1\nVKfCs+JRWLFGBpMyirT3MV67Y1tqcysJgFtZRgLm+EYWUOhdEcW1/8/G6y1tnRMA\n+HbjSo2bRnc/jDLhashtwsZ/qenLmH9yONqLDSr+bcrCNqXJE1nZ75M=\n-----END CERTIFICATE-----\n";
const KEY = "-----BEGIN PRIVATE KEY-----\nMIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQDhJ3ddEcRvtDXI\nKLLdJGtbUE+tLR6TUhK30MOt+QOpUOiMqANzxp8KJHYzrP5ShkSDV041jkpedVD5\np2iNI/czDgqNkhyeXUTOoN7EQg9aV/uyjI4wYcFuq/Um5mzAbj/W0mmy505d/82y\n3dpPV7ZE6541IqqAODKazCueUDTopxYn7DzuATFVsclkLJSioqpA9k8d8k8PCFx7\nspQ9GsDwI9j7wQLpIIQUiEy0WHbsB4TQAqy30FujE/5Tr2EzGktq3efBHth4JPvV\nMB33KQtlHdOfhiwEGjQDVX30tLsv0OjniG3p3moCP+w8CZzPcyo0aNCT4UMxIhOY\n7odOE3LVAgMBAAECgf8NMULNMT1RTj3YfIn+ayPfNdV1UC96clSmcJUGnJCaWyNF\nGpMZNYocDgbfAEPmkfdxuqvad3vkDPuxpR17J6BUXX5AzU7f+JcPhF2JIlXD9WPK\nEnJCY3fyBCFZJic5HzyeWbXXxbXRzCtBT75656jGYQfkFSPoX2KXr17e59QxzXxT\nX3uiUoeEGkfw2sdVf2h/sXOo3BXkmOA1gVRyH0dzgSwEjNMcmSFOkVDzrNKyD4M0\nmd194OC1YszmaptIhQ3x5pKJr8sWOxhmPpjSQjR9PpYKMS7bu8adJ5fsn+A2eAsw\nHFhJvJOZpbzWkP4O1Fax+wE3y0mZ2twQpA+Hi4ECgYEA/GXo1tAFEztAqCKdSEo9\n//V9j36EBUHce2taPNF2UnwXJpMF5/fLiV6yOgZRtBtDtcn8UCxp6W01KCVVYd4h\nOXAZmEQkC5dtLL+27SePHVnHuwXS7Lq9vhyFB/uuYHS+T32l5jHMyJoVghGRXgUJ\nrk86GwjuY1mNG043TLyfL6ECgYEA5F4GqkNwy4cfQqWlJv5X/7AkQiKl1o5R9XA+\nE/2G/kSKmG15hx1Q2jJ2GuFf77CeH9DjBaDXm2SR4l3Z4lLRLC67ezRKe2jW1WUB\nyUmIadB28Z18PmzrPMXd/SiBO1/bBauEGoN6V2RX2Vh7IxG4DIpnB31QpeY3xnVf\nwDHJBrUCgYBJxDci4TU6g6zH9yXkxN4N+t+xmpZXOwKHh76d29IrFV1mxr2JKGDy\nSxzn3ITwkK9faCM4A2MI+AP7Mb4clmE7eknguLmYMa+UzotWEKPBPkYjoPYefg2K\njKdMyAAU7MnaTay49IEXeAElPKExy2Mi8MDYuemCW9/jxR5gbRhRQQKBgClubaMi\nTSp/v0omJ0plxq1a1ZkyFAhTFceDr5+M1Zr38HUrF2tOBEcx9H93+CHSVz3KdgWl\nYriMjHMXN9p5z/1GFTmLCSBOqvtYMfTE5HzeF1ZKjin9NMh31YiCer+86k2jCnqM\n8/s69z01clGwe0W7LmoLcEBI/kGBNff2kFQpAoGBALvrcWnVGriIsx38xv8bKHF2\nX6aUVrrHPw026SJsbehFDL2GF24dcT1x2J0EFxvttCh63lTF00qiwxbok6Gr34jc\nESig8p8Qv6XgXZ6Uyx7ljH7tMkjVxG0crjLaP9RtS6FwOzY7svjtE0CbsLrK8lVp\nO90ivdw1TB0EIYXEOJPe\n-----END PRIVATE KEY-----\n";

function request(port, apiKey, trusted) {
    return new Promise((resolve, reject) => {
        const req = https.get({ hostname: '127.0.0.1', servername: 'localhost', port,
            path: '/api/alerts', ...(trusted ? { ca: CERT } : {}),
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
    const allowed = await request(port, viewer, true);
    assert.equal(allowed.status, 200);
    assert.equal(allowed.authorized, true);
    assert.equal((await request(port, '', true)).status, 401);
    assert.equal((await request(port, 'incorrect', true)).status, 401);
    await assert.rejects(request(port, viewer, false),
        error => /SELF_SIGNED|CERT/.test(error.code));
});
