'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const http=require('node:http');
const os=require('node:os');
const path=require('node:path');
const test=require('node:test');
const {createRuntime}=require('./server');
const {appendChainedRecord,verifyFileStream}=require('./audit_chain');
const quiet={log(){},warn(){},error(){}};
const alert={id:'a1',sourceId:'fixture',timestamp:'2026-10-30T00:00:00Z',rule:'EDR-001',severity:'high',event:{type:'PROCESS_START',image:'app.exe'}};
const audit={action:'terminate',status:'not_found',timestamp:'2026-10-30T00:00:00Z',reason:'fixture'};
test('response audit preserves pending console execution records and reports semantic incompleteness',async t=>{
    const f=await fixture(t);
    appendChainedRecord(path.join(f.dir,'audit.jsonl'),{
        runId:'12345678-1234-1234-1234-123456789abc',caseId:'case-a',step:1,
        action:'terminate',phase:'attempt',status:'planned',timestamp:alert.timestamp,
    });
    const result=await f.get('/api/response/audit','admin');
    assert.equal(result.status,200);
    assert.equal(result.body.records.length,1);
    assert.equal(result.body.chain_trust.status,'verified');
    assert.equal(result.body.semantic_trust.status,'incomplete');
    const verified=await f.get('/api/audit/chain/verify?file=response');
    assert.equal(verified.body.valid,true);
    assert.equal(verified.body.semantic_trust.status,'incomplete');
});
async function fixture(t,options={}){
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'edr-readback-'));
    const runtime=createRuntime({dataDir:dir,env:{EDR_READ_API_KEY:'read',EDR_ADMIN_API_KEY:'admin'},logger:quiet,...options});
    await runtime.start(0,'127.0.0.1');
    t.after(async()=>{await new Promise(r=>runtime.server.close(r));fs.rmSync(dir,{recursive:true,force:true});});
    const get=(route,key='read',options={})=>new Promise((resolve,reject)=>{
        const req=http.request({host:'127.0.0.1',port:runtime.server.address().port,path:route,
            method:options.body?'POST':'GET',headers:{'x-api-key':key,'content-type':'application/json'}},res=>{
            const chunks=[];res.on('data',c=>chunks.push(c));res.on('error',reject);
            res.on('end',()=>{const text=Buffer.concat(chunks).toString();let body;try{body=JSON.parse(text);}catch{}resolve({status:res.statusCode,body,text,headers:res.headers});});
        });req.on('error',reject);req.end(options.body?JSON.stringify(options.body):undefined);
    });
    return {dir,get,runtime};
}
test('alert lists and CSV use the current verified descriptor rather than startup memory',async t=>{
    const f=await fixture(t);appendChainedRecord(path.join(f.dir,'alerts.jsonl'),alert);
    const list=await f.get('/api/alerts');
    assert.equal(list.status,200);assert.equal(list.body.chain_trust.status,'verified');
    assert.equal(list.body.alerts[0].rule,'EDR-001');assert.equal(list.body.completeness.status,'complete');
    assert(list.body.snapshot.id);
    const csv=await f.get('/api/export/alerts');
    assert.equal(csv.status,200);assert.match(csv.text,/EDR-001/);
    assert.equal(csv.headers['x-edr-chain-trust'],'verified');
    assert.equal(csv.headers['x-edr-snapshot-id'],list.body.snapshot.id);
});
test('real playbook execution rejects legacy alert evidence before contacting the native channel',async t=>{
    let calls=0;
    const f=await fixture(t,{env:{EDR_READ_API_KEY:'read',EDR_ADMIN_API_KEY:'admin',
        EDR_RESPONSE_CHANNEL_ENABLE:'true',EDR_ENABLE_PROCESS_SUSPEND:'true'},
        responseClient:{async status(){calls++;return {};},async suspend(){calls++;return {};}}});
    assert.equal((await f.get('/ingest','',{body:alert})).status,200);
    const list=await f.get('/api/alerts');
    const result=await f.get('/api/playbooks/suspend-investigate/run','admin',{
        body:{caseIds:[list.body.alerts[0].caseId]},
    });
    assert.equal(result.status,503);assert.equal(result.body.code,'untrusted_alert_evidence');
    assert.equal(calls,0,'unverified evidence must not reach readiness or response hooks');
});
test('untrusted playbook evidence records a correlated refusal and stops the run',async t=>{
    for(const expectedTrust of ['legacy','mixed']){
        const calls=[];
        const f=await fixture(t,{env:{EDR_READ_API_KEY:'read',EDR_ADMIN_API_KEY:'admin',
            EDR_RESPONSE_CHANNEL_ENABLE:'true',EDR_ENABLE_PROCESS_TERMINATION:'true',
            EDR_ENABLE_QUARANTINE:'true',EDR_ENABLE_HOST_ISOLATION:'true',
            EDR_HOST_ISOLATION_MANAGEMENT_IP:'127.0.0.1'},responseClient:{
                async readiness(){calls.push('readiness');return {effective_mode:'real',
                    capabilities:{terminate:'real',quarantine:'real',host_isolation:'real'},
                    audit:{available:true,pending:false,writable:true}};},
                async terminate(){calls.push('terminate');return {ok:true,status:'terminated',effective_mode:'real'};},
                async quarantine(){calls.push('quarantine');return {ok:true,status:'quarantined',effective_mode:'real'};},
                async isolate(){calls.push('isolate');return {ok:true,status:'isolated',effective_mode:'real'};},
            }});
        const firstEvent={type:'PROCESS_START',pid:1234,createTime100ns:'134000000000000000',
            image:'C:\\Temp\\sample.exe',sha256:'a'.repeat(64)};
        const firstIngest=await f.get('/ingest','',{body:{...alert,id:`${expectedTrust}-first`,event:firstEvent}});
        assert.equal(firstIngest.status,200);
        const firstCase=firstIngest.body.alert.caseId;
        const secondIngest=await f.get('/ingest','',{body:{...alert,id:`${expectedTrust}-second`,event:{...firstEvent,pid:1235}}});
        assert.equal(secondIngest.status,200);
        const secondCase=secondIngest.body.alert.caseId;
        if(expectedTrust==='mixed'){
            appendChainedRecord(path.join(f.dir,'alerts.jsonl'),{...alert,id:'verified-tail',
                event:{type:'PROCESS_START',pid:1236,createTime100ns:'134000000000000000'}});
        }
        const evidence=await f.get('/api/alerts');
        assert.equal(evidence.body.chain_trust.status,expectedTrust);

        const result=await f.get('/api/playbooks/ransomware-contain/run','admin',{
            body:{caseIds:[firstCase,secondCase]},
        });
        assert.equal(result.status,503);
        assert.equal(result.body.code,'untrusted_alert_evidence');
        assert.match(result.body.runId,/^[0-9a-f-]{36}$/);
        assert.equal(result.body.chain_trust.status,expectedTrust);
        assert.equal(result.body.steps.length,1,'the refusal stops the next step and case');
        assert.deepEqual({runId:result.body.steps[0].runId,caseId:result.body.steps[0].caseId,
            step:result.body.steps[0].step,action:result.body.steps[0].action},
            {runId:result.body.runId,caseId:firstCase,step:1,action:'terminate'});
        assert.equal(result.body.steps[0].status,'not_ready');
        assert.deepEqual(calls,[],'untrusted evidence must not reach readiness or action hooks');

        const readback=await f.get(`/api/response/audit?runId=${result.body.runId}`,'admin');
        assert.equal(readback.status,200);
        assert.equal(readback.body.records.length,2);
        const attempt=readback.body.records.find(record=>record.phase==='attempt');
        const outcome=readback.body.records.find(record=>record.phase==='outcome');
        assert(attempt);assert(outcome);
        for(const key of ['runId','caseId','step','action']) assert.equal(outcome[key],attempt[key]);
        assert.equal(outcome.runId,result.body.runId);
        assert.equal(outcome.caseId,firstCase);
        assert.equal(outcome.step,1);
        assert.equal(outcome.action,'terminate');
        assert.equal(outcome.status,'not_ready');
        assert.equal(outcome.error,'real playbook execution requires verified alert evidence');
    }
});
test('playbook evidence read failure returns a run ID without writing a fake action attempt',async t=>{
    const f=await fixture(t,{ledgerReaders:{verifyFileStream:async(file,options)=>file.endsWith('alerts.jsonl')
        ? ({valid:false,status:'unreadable',reason:'permission_denied',brokenAt:null,total:0,
            legacyPrefix:0,issues:[],issueCount:0,issuesTruncated:false,scannedBytes:0,fileBytes:0})
        : verifyFileStream(file,options)}});
    const result=await f.get('/api/playbooks/suspend-investigate/run','admin',{body:{caseIds:['case-a']}});
    assert.equal(result.status,503);
    assert.equal(result.body.code,'ledger_unavailable');
    assert.match(result.body.runId,/^[0-9a-f-]{36}$/);
    assert.equal(result.body.playbookId,'suspend-investigate');
    const readback=await f.get(`/api/response/audit?runId=${result.body.runId}`,'admin');
    assert.equal(readback.status,200);
    assert.equal(readback.body.records.length,0,'a pre-attempt refusal must not create an action record');
});
test('broken response or alert history blocks list and export without returning forged values',async t=>{
    const f=await fixture(t);
    const cases=[
        {name:'audit.jsonl',record:audit,from:'not_found',to:'terminated',routes:[['/api/response/audit','admin']]},
        {name:'alerts.jsonl',record:alert,from:'EDR-001',to:'EDR-FORGED',routes:[['/api/alerts','read'],['/api/export/alerts','read']]},
    ];
    for(const testCase of cases){
        const target=`${f.dir}${path.sep}${testCase.name}`;
        appendChainedRecord(target,testCase.record);
        fs.writeFileSync(target,fs.readFileSync(target,'utf8').replace(testCase.from,testCase.to));
        for(const [route,key] of testCase.routes){const r=await f.get(route,key);assert.equal(r.status,503);assert.equal(r.body.chain_trust.status,'broken');assert.equal(r.body.records,undefined);assert.equal(r.body.alerts,undefined);}
    }
});
test('legacy and mixed records stay explicitly unverified and missing history is not verified',async t=>{
    const f=await fixture(t),file=path.join(f.dir,'alerts.jsonl');
    const missing=await f.get('/api/alerts');assert.equal(missing.body.chain_trust.status,'missing');
    fs.writeFileSync(file,JSON.stringify(alert)+'\n');
    let r=await f.get('/api/alerts');assert.equal(r.status,200);assert.equal(r.body.chain_trust.status,'legacy');
    appendChainedRecord(file,{...alert,id:'a2'});
    r=await f.get('/api/alerts');assert.equal(r.body.chain_trust.status,'mixed');assert.equal(r.body.chain_trust.legacyPrefix,1);
    const csv=await f.get('/api/export/alerts');assert.equal(csv.headers['x-edr-chain-trust'],'mixed');
});
test('record/window truncation is separate from full-chain trust and damage before the retained window blocks reads',async t=>{
    const f=await fixture(t),file=path.join(f.dir,'audit.jsonl');
    const rows=[];
    for(let i=0;i<20001;i++)rows.push(JSON.stringify({...audit,reason:String(i)}));
    fs.writeFileSync(file,rows.join('\n')+'\n');
    let r=await f.get('/api/response/audit','admin');
    assert.equal(r.status,200);assert.equal(r.body.chain_trust.status,'legacy');
    assert.equal(r.body.completeness.status,'truncated');assert.equal(r.body.total,20000);
    fs.writeFileSync(file,'{bad\n'+rows.join('\n')+'\n');
    r=await f.get('/api/response/audit','admin');assert.equal(r.status,503);assert.equal(r.body.chain_trust.brokenAt,1);
});
test('descriptor replacement and verification budget exhaustion fail closed',async t=>{
    let mode='replace';
    const f=await fixture(t,{ledgerReaders:{verifyFileStream:async(file,options)=>{
        if(mode==='replace'){
            options.onRecord?.({id:'mid-scan-record'},1,{start:0,fileBytes:32});
            return {valid:false,status:'unreadable',reason:'snapshot_changed',brokenAt:null,
                total:1,legacyPrefix:0,issues:[],issueCount:0,issuesTruncated:false,
                scannedBytes:32,fileBytes:32};
        }
        return {valid:false,status:'limit_exceeded',limit:'record_count',brokenAt:null,
            total:2,legacyPrefix:0,issues:[],issueCount:0,issuesTruncated:false,
            scannedBytes:64,fileBytes:64};
    }}});
    const file=path.join(f.dir,'alerts.jsonl');appendChainedRecord(file,alert);
    let r=await f.get('/api/alerts');assert.equal(r.status,503);assert.equal(r.body.chain_trust.status,'unreadable');
    mode='limit';
    r=await f.get('/api/alerts');assert.equal(r.status,503);assert.equal(r.body.chain_trust.status,'limit_exceeded');
});
test('new history routes share admission slots and reject unauthorized work before scanning',async t=>{
    let count=0,entered;
    const twoEntered=new Promise(resolve=>entered=resolve);
    let release;
    const held=new Promise(resolve=>release=resolve);
    t.after(()=>release());
    const f=await fixture(t,{ledgerReaders:{verifyFileStream:async(...args)=>{
        count++;if(count===2)entered();await held;return verifyFileStream(...args);
    }}});
    const first=f.get('/api/alerts'),second=f.get('/api/response/audit','admin');
    await twoEntered;
    const busy=await f.get('/api/export/alerts');
    assert.equal(busy.status,503);assert.equal(busy.body.code,'ledger_query_busy');
    assert.equal((await f.get('/api/alerts','wrong')).status,401);
    assert.equal(count,2);release();
    assert.equal((await first).status,200);assert.equal((await second).status,200);
});
test('alert timeline anchors require the same verified alert snapshot',async t=>{
    const f=await fixture(t),file=path.join(f.dir,'alerts.jsonl');
    appendChainedRecord(file,alert);
    const list=await f.get('/api/alerts'),caseId=list.body.alerts[0].caseId;
    let r=await f.get(`/api/alerts/${caseId}/timeline`);
    assert.equal(r.status,200);assert.equal(r.body.chain_trust.status,'verified');
    fs.writeFileSync(file,fs.readFileSync(file,'utf8').replace('EDR-001','EDR-FORGED'));
    r=await f.get(`/api/alerts/${caseId}/timeline`);
    assert.equal(r.status,503);assert.equal(r.body.chain_trust.status,'broken');
});
test('timeline distinguishes a truncated search window from a complete not-found result',async t=>{
    const f=await fixture(t);
    const created=await f.get('/ingest','',{body:alert});
    const caseId=created.body.alert.caseId,file=path.join(f.dir,'alerts.jsonl');
    const first=fs.readFileSync(file,'utf8');
    const rows=Array.from({length:10000},(_,i)=>JSON.stringify({...alert,id:'window-'+i}));
    fs.appendFileSync(file,rows.join('\n')+'\n');
    let result=await f.get(`/api/alerts/${caseId}/timeline`);
    assert.equal(result.status,503);
    assert.equal(result.body.code,'ledger_window_incomplete');
    assert.equal(result.body.completeness.status,'truncated');
    assert.equal(result.body.chain_trust.status,'legacy');assert(result.body.snapshot.id);
    const recent=(await f.get('/api/alerts?limit=1')).body.alerts[0].caseId;
    assert.equal((await f.get(`/api/alerts/${recent}/timeline`)).status,200);
    fs.writeFileSync(file,first);
    result=await f.get('/api/alerts/unknown-case/timeline');
    assert.equal(result.status,404);assert.equal(result.body.completeness.status,'complete');
    assert.equal(result.body.chain_trust.status,'legacy');assert(result.body.snapshot.id);
});
/* TEST_BLOCKS_BELOW */
