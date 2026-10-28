'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createRuntime, readJsonLinesTail } = require('./server');
const { parseIocSet, runRetroHunt } = require('./retro_hunt');

const budget = 16 * 1024 * 1024;
const quiet = { log() {}, warn() {}, error() {} };
function event(id) {
    return { sourceId: 'recovery-source', eventId: id, process_guid: `guid-${id}`,
        type: 'PROCESS_START', timestamp: '2026-10-28T06:00:00Z', pid: 1234 };
}
function scratch(t) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edr-recovery-'));
    t.after(() => {
        assert.equal(path.dirname(path.resolve(dir)), path.resolve(os.tmpdir()));
        assert(path.basename(dir).startsWith('edr-recovery-'));
        fs.rmSync(dir, { recursive: true, force: true });
    });
    return dir;
}
async function stats(t, runtime) {
    await runtime.start(0, '127.0.0.1');
    t.after(() => new Promise(resolve => runtime.server.close(resolve)));
    return new Promise((resolve, reject) => {
        http.get({ host: '127.0.0.1', port: runtime.server.address().port, path: '/api/stats' }, res => {
            let text = '';res.setEncoding('utf8');res.on('data', x => { text += x; });
            res.on('end', () => { try { resolve(JSON.parse(text)); } catch (e) { reject(e); } });
        }).on('error', reject);
    });
}

test('startup tail recovery bounds actual reads before parsing the historical file', async t => {
    const dataDir = scratch(t), file = path.join(dataDir, 'events.jsonl');
    fs.writeFileSync(file, 'x'.repeat(budget + 1024) + '\n' + JSON.stringify(event('latest')) + '\n');
    const originalRead = fs.readSync, originalWhole = fs.readFileSync, originalOpen = fs.openSync;
    let descriptor, readBytes = 0, wholeReads = 0;
    fs.openSync = function(target, ...rest) {
        const fd = originalOpen.call(this, target, ...rest);
        if (target === file) descriptor = fd;
        return fd;
    };
    fs.readSync = function(fd, ...rest) {
        const count = originalRead.call(this, fd, ...rest);
        if (fd === descriptor) readBytes += count;
        return count;
    };
    fs.readFileSync = function(target, ...rest) {
        if (target === file) wholeReads += 1;
        return originalWhole.call(this, target, ...rest);
    };
    let runtime;
    try { runtime = createRuntime({ dataDir, env: {}, logger: quiet }); }
    finally { fs.readSync = originalRead; fs.readFileSync = originalWhole; fs.openSync = originalOpen; }
    assert.equal(wholeReads, 0, 'record limits must not be applied after a whole-file read');
    assert(readBytes <= budget + 1 && readBytes > 0);
    assert.equal(runtime.state.events.length, 1);
    const state = (await stats(t, runtime)).recovery.events;
    assert.equal(state.state, 'partial');
    assert.equal(state.truncated, true);
    assert.equal(state.max_bytes, budget);
});

test('recovery retains a record exactly at the bounded window start', async t => {
    const dataDir = scratch(t), file = path.join(dataDir, 'events.jsonl');
    const record = JSON.stringify(event('boundary')) + '\n';
    const tail = record + ' '.repeat(budget - Buffer.byteLength(record) - 1) + '\n';
    fs.writeFileSync(file, 'old-prefix\n' + tail);
    const runtime = createRuntime({ dataDir, env: {}, logger: quiet });
    assert.deepEqual(runtime.state.events.map(x => x.eventId), ['boundary']);
    assert.equal((await stats(t, runtime)).recovery.events.oversized, 1);
});

test('recovery excludes parseable unfinished records and preserves chronological state', async t => {
    const dataDir = scratch(t), file = path.join(dataDir, 'events.jsonl');
    fs.writeFileSync(file, JSON.stringify(event('first')) + '\n' + JSON.stringify(event('second')) + '\n' + JSON.stringify(event('uncommitted')));
    const runtime = createRuntime({ dataDir, env: {}, logger: quiet });
    assert.deepEqual(runtime.state.events.map(x => x.eventId), ['first', 'second']);
    const state = (await stats(t, runtime)).recovery.events;
    assert.equal(state.state, 'partial');assert.equal(state.truncated_tail, true);
});

test('missing ledgers remain distinguishable from a successfully recovered empty file', async t => {
    const dataDir = scratch(t);
    fs.writeFileSync(path.join(dataDir, 'events.jsonl'), '');
    const state = (await stats(t, createRuntime({ dataDir, env: {}, logger: quiet }))).recovery;
    assert.equal(state.events.state, 'complete');
    assert.equal(state.alerts.state, 'missing');
    assert.equal(state.triage.state, 'missing');
});

test('permission failures abort startup instead of replacing existing events with empty history', t => {
    const dataDir = scratch(t), file = path.join(dataDir, 'events.jsonl');
    fs.writeFileSync(file, JSON.stringify(event('preserved')) + '\n');
    const originalOpen = fs.openSync, originalWhole = fs.readFileSync;
    const fail = () => { const e = new Error('injected read permission error');e.code = 'EACCES';throw e; };
    fs.openSync = function(target, ...args) { if (target === file) fail();return originalOpen.call(this, target, ...args); };
    fs.readFileSync = function(target, ...args) { if (target === file) fail();return originalWhole.call(this, target, ...args); };
    try { assert.throws(() => createRuntime({ dataDir, env: {}, logger: quiet }), e => e.code === 'EACCES'); }
    finally { fs.openSync = originalOpen;fs.readFileSync = originalWhole; }
});

test('a short captured range aborts recovery rather than publishing mixed partial state', t => {
    const dataDir = scratch(t), file = path.join(dataDir, 'events.jsonl');
    fs.writeFileSync(file, JSON.stringify(event('short')) + '\n');
    const originalOpen = fs.openSync, originalRead = fs.readSync;
    let descriptor;
    fs.openSync = function(target, ...args) { const fd = originalOpen.call(this,target,...args);if(target===file)descriptor=fd;return fd; };
    fs.readSync = function(fd,...args) { return fd === descriptor ? 0 : originalRead.call(this,fd,...args); };
    try { assert.throws(() => createRuntime({ dataDir, env: {}, logger: quiet }), e => e.code === 'EDR_AUDIT_SHORT_READ'); }
    finally { fs.openSync=originalOpen;fs.readSync=originalRead; }
});

test('a changed recovery snapshot is rejected even if its initial bytes are valid JSON', t => {
    const dataDir = scratch(t), file = path.join(dataDir, 'events.jsonl');
    fs.writeFileSync(file, JSON.stringify(event('before')) + '\n');
    const originalOpen=fs.openSync,originalRead=fs.readSync;
    let descriptor, changed=false;
    fs.openSync=function(target,...args){const fd=originalOpen.call(this,target,...args);if(target===file&&args[0]==='r')descriptor=fd;return fd;};
    fs.readSync=function(fd,...args){const n=originalRead.call(this,fd,...args);if(fd===descriptor&&!changed){changed=true;fs.appendFileSync(file,JSON.stringify(event('concurrent'))+'\n');}return n;};
    try { assert.throws(() => createRuntime({ dataDir, env: {}, logger: quiet }), e => e.code === 'EDR_AUDIT_SNAPSHOT_CHANGED'); }
    finally { fs.openSync=originalOpen;fs.readSync=originalRead; }
});

test('recovery reports malformed UTF-8 and accepts an existing large valid record', async t => {
    const dataDir=scratch(t),file=path.join(dataDir,'events.jsonl');
    const large={...event('large'),fields:Object.fromEntries(Array.from({length:16},(_,i)=>['body'+i,'a'.repeat(7000)]))};
    fs.writeFileSync(file,Buffer.concat([Buffer.from(JSON.stringify(large)+'\n'),Buffer.from([0xff,0x0a]),Buffer.from('broken-json\n')]));
    const runtime=createRuntime({dataDir,env:{},logger:quiet});
    assert.equal(runtime.state.events.length,1);
    const state=(await stats(t,runtime)).recovery.events;
    assert.equal(state.invalid_utf8,1);assert.equal(state.malformed,1);assert.equal(state.state,'partial');
});

test('retro hunt preserves a stat access error instead of reporting missing_file', async t => {
    const dataDir=scratch(t),file=path.join(dataDir,'events.jsonl');fs.writeFileSync(file,'');
    const fsp=require('node:fs/promises'),original=fsp.stat;
    fsp.stat=async function(target,...args){if(target===file){const e=new Error('denied');e.code='EACCES';throw e;}return original.call(this,target,...args);};
    try { await assert.rejects(runRetroHunt({eventsPath:file,iocs:parseIocSet([])}),e=>e.code==='EACCES'); }
    finally { fsp.stat=original; }
});

test('valid JSON with invalid ledger fields marks recovery incomplete instead of complete', async t => {
    const dataDir=scratch(t);
    for(const name of ['alerts','events','triage'])fs.writeFileSync(path.join(dataDir,name+'.jsonl'),'{"unexpected":true}\n');
    const recovered=(await stats(t,createRuntime({dataDir,env:{},logger:quiet}))).recovery;
    for(const name of ['alerts','events','triage']){
        assert.equal(recovered[name].state,'partial');
        assert.equal(recovered[name].invalid_records,1);
    }
});

test('recovery rejects a named path resolving to a different file identity', t => {
    const dataDir=scratch(t),file=path.join(dataDir,'events.jsonl'),other=path.join(dataDir,'other.jsonl');
    fs.writeFileSync(file,JSON.stringify(event('original'))+'\n');
    fs.writeFileSync(other,JSON.stringify(event('replacement'))+'\n');
    const original=fs.statSync;
    fs.statSync=function(target,...args){return original.call(this,target===file?other:target,...args);};
    try { assert.throws(()=>createRuntime({dataDir,env:{},logger:quiet}),e=>e.code==='EDR_AUDIT_SNAPSHOT_CHANGED'); }
    finally { fs.statSync=original; }
});

test('bounded complete-line recovery discards a UTF-8 prefix without damaging the next record', t => {
    const dataDir=scratch(t),file=path.join(dataDir,'events.jsonl');
    const first=JSON.stringify({text:'你'.repeat(20)})+'\n',last=JSON.stringify({text:'保留'})+'\n';
    fs.writeFileSync(file,first+last);
    const maxBytes=Buffer.byteLength(last)+5;
    const result=readJsonLinesTail(file,{maxBytes,maxLineBytes:512,maxRecords:10,completeLinesOnly:true});
    assert.deepEqual(result.records,[{text:'保留'}]);
    assert.equal(result.invalid_utf8_count,0);
    assert(result.scanned_bytes<=maxBytes);
});
