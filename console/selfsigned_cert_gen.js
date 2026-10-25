'use strict';
// Test-only, fresh identities. Never use these keys or certificates in deployments.
const { webcrypto } = require('node:crypto');
const {
    BasicConstraintsExtension,
    cryptoProvider,
    DNS,
    ExtendedKeyUsage,
    ExtendedKeyUsageExtension,
    IP,
    KeyUsageFlags,
    KeyUsagesExtension,
    SubjectAlternativeNameExtension,
    X509CertificateGenerator,
} = require('@peculiar/x509');

cryptoProvider.set(webcrypto);

function toPem(label, data) {
    const base64 = Buffer.from(data).toString('base64');
    const lines = base64.match(/.{1,64}/g).join('\n');
    return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

async function generateSelfSignedCert({ commonName = 'localhost' } = {}) {
    const algorithm = {
        name: 'RSASSA-PKCS1-v1_5',
        hash: 'SHA-256',
        publicExponent: new Uint8Array([1, 0, 1]),
        modulusLength: 2048,
    };
    const keys = await webcrypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
    const notBefore = new Date(Date.now() - 60 * 1000);
    const notAfter = new Date(Date.now() + 24 * 60 * 60 * 1000);
    const certificate = await X509CertificateGenerator.createSelfSigned({
        serialNumber: webcrypto.getRandomValues(new Uint8Array(16)).reduce(
            (hex, byte) => hex + byte.toString(16).padStart(2, '0'), ''),
        name: `CN=${commonName}`,
        notBefore,
        notAfter,
        signingAlgorithm: algorithm,
        keys,
        extensions: [
            new BasicConstraintsExtension(true, undefined, true),
            new KeyUsagesExtension(
                KeyUsageFlags.digitalSignature | KeyUsageFlags.keyEncipherment |
                    KeyUsageFlags.keyCertSign,
                true,
            ),
            new ExtendedKeyUsageExtension([ExtendedKeyUsage.serverAuth]),
            new SubjectAlternativeNameExtension([
                { type: DNS, value: commonName },
                { type: IP, value: '127.0.0.1' },
            ]),
        ],
    });
    const privateKey = await webcrypto.subtle.exportKey('pkcs8', keys.privateKey);
    return {
        cert: certificate.toString('pem'),
        key: toPem('PRIVATE KEY', privateKey),
    };
}

module.exports = { generateSelfSignedCert };
