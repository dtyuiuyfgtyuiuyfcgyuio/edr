'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime } = require('./server');

test('evidence junction is reported as unavailable, not an internal error', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-evidence-route-'));
    const evidence = path.join(root, 'evidence');
    const target = path.join(root, 'other');
    fs.mkdirSync(evidence); fs.mkdirSync(target);
    fs.symlinkSync(target, path.join(evidence, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), 'junction');
    const runtime = createRuntime({dataDir:path.join(root, 'data'),
        env:{EDR_READ_API_KEY:'read', EDR_EVIDENCE_DIR:evidence},
        logger:{log(){},warn(){},error(){}}});
    await runtime.start(0, '127.0.0.1');
    t.after(async () => { await new Promise(resolve => runtime.server.close(resolve)); fs.rmSync(root,{recursive:true,force:true}); });
    const response = await new Promise((resolve,reject) => {
        http.get({host:'127.0.0.1',port:runtime.server.address().port,path:'/api/evidence',headers:{'x-api-key':'read'}}, res => {
            let body=''; res.on('data', chunk => body += chunk); res.on('end', () => resolve({status:res.statusCode,body:JSON.parse(body)}));
        }).on('error',reject);
    });
    assert.equal(response.status, 503);
    assert.equal(response.body.code, 'evidence_query_reparse_point');
    assert.equal(response.body.evidence, undefined);
});
