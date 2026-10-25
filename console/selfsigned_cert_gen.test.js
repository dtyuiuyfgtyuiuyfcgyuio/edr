'use strict';
const assert = require('node:assert/strict');
const { X509Certificate, createPrivateKey, createPublicKey } = require('node:crypto');
const test = require('node:test');
const { generateSelfSignedCert } = require('./selfsigned_cert_gen');

test('temporary TLS certificate parses and verifies its own signature', async () => {
    const { cert } = await generateSelfSignedCert();
    const certificate = new X509Certificate(cert);
    assert.equal(certificate.verify(certificate.publicKey), true);
    assert.ok(Date.parse(certificate.validFrom) <= Date.now());
    assert.ok(Date.parse(certificate.validTo) > Date.now());
});

test('temporary TLS certificate covers localhost and IPv4 loopback only', async () => {
    const { cert } = await generateSelfSignedCert();
    const certificate = new X509Certificate(cert);
    assert.equal(certificate.checkHost('localhost', { subject: 'never' }), 'localhost');
    assert.equal(certificate.checkIP('127.0.0.1'), '127.0.0.1');
    assert.equal(certificate.checkHost('example.invalid', { subject: 'never' }), undefined);
    assert.equal(certificate.checkIP('192.0.2.1'), undefined);
});

test('temporary TLS private key matches the certificate public key', async () => {
    const { cert, key } = await generateSelfSignedCert();
    const certificate = new X509Certificate(cert);
    const privateKey = createPrivateKey(key);
    assert.equal(certificate.checkPrivateKey(privateKey), true);
    assert.deepEqual(certificate.publicKey.export({ type: 'spki', format: 'der' }),
        createPublicKey(privateKey).export({ type: 'spki', format: 'der' }));
});

test('each temporary TLS identity has a new certificate and key pair', async () => {
    const first = await generateSelfSignedCert();
    const second = await generateSelfSignedCert();
    const firstCertificate = new X509Certificate(first.cert);
    const secondCertificate = new X509Certificate(second.cert);
    assert.notEqual(firstCertificate.fingerprint256, secondCertificate.fingerprint256);
    assert.notDeepEqual(firstCertificate.publicKey.export({ type: 'spki', format: 'der' }),
        secondCertificate.publicKey.export({ type: 'spki', format: 'der' }));
    assert.equal(firstCertificate.checkPrivateKey(createPrivateKey(second.key)), false);
});
