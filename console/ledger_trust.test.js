'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const test=require('node:test');
const LedgerTrust=require('./public/ledger_trust.js');
const html=fs.readFileSync(path.join(__dirname,'public','index.html'),'utf8');

test('real UI module labels unknown/legacy/mixed independently of chain verification and history windows',()=>{
    for(const status of ['unknown','legacy','mixed','missing'])
        assert.match(LedgerTrust.ledgerTrustText({status},{status:'complete'}),/unverified|not verified/i,status);
    assert.match(LedgerTrust.ledgerTrustText({status:'verified'},{status:'truncated'}),/verified.*partial/i);
    assert.match(LedgerTrust.ledgerTrustText({status:'verified'},{status:'complete'}),/verified/i);
    assert.match(LedgerTrust.ledgerTrustText(null,null),/not verified/i);
});

test('module clears actionable selections when source trust becomes legacy or live/unknown',()=>{
    const label={textContent:''},selectAll={disabled:false,checked:true};
    const deps={getElementById:id=>id==='alertsLedgerTrust'?label:id==='selectAll'?selectAll:null,
        selectedAlerts:new Set(['old']),updateBulkBar(){},updateDeleteFileFormState(){}};
    LedgerTrust.setAlertLedgerTrust({chain_trust:{status:'legacy'},completeness:{status:'complete'}},deps);
    assert.equal(deps.selectedAlerts.size,0);
    assert.match(label.textContent,/unverified/i);
    assert.equal(LedgerTrust.canUseAlertEvidence(),false);
    LedgerTrust.setAlertLedgerTrust({chain_trust:{status:'verified'},completeness:{status:'complete'}},deps);
    assert.equal(LedgerTrust.canUseAlertEvidence(),true);
    deps.selectedAlerts.add('new');
    LedgerTrust.setAlertLedgerTrust(null,deps);
    assert.equal(deps.selectedAlerts.size,0);assert.equal(LedgerTrust.canUseAlertEvidence(),false);
});

test('live records mark snapshot trust unknown until the next verified refresh',()=>{
    LedgerTrust.setAlertLedgerTrust({chain_trust:{status:'verified'}},{getElementById:()=>null});
    assert.equal(LedgerTrust.canUseAlertEvidence(),true);
    assert.match(LedgerTrust.markTrustUnknown(),/not verified/i);
    assert.equal(LedgerTrust.canUseAlertEvidence(),false);
});

test('shipped UI wires the evidence gate into real submission and refresh paths',()=>{
    /* The trust helpers ship inline in index.html (vm-extractable, no module
     * dependency at page runtime); assert the real gate and clearing paths. */
    assert.match(html,/let alertChainTrust = \{status:'unknown'\};/);
    assert.match(html,/function setAlertLedgerTrust\(payload\) \{\s*\n\s*alertChainTrust = payload\?\.chain_trust \|\| \{status:'unknown'\};/);
    assert.match(html,/if\(!canUseAlertEvidence\(\)\)\{ resultEl\.textContent='Alert evidence is unverified; refresh verified history before submitting';/);
    assert.match(html,/if \(alertResponse\.status === 401 \|\| statsResponse\.status === 401\) \{\s*\n\s*alerts=\[\];alertsTotal=0;\s*\n\s*setAlertLedgerTrust\(null\);filterAlerts\(\);renderAlertsPageInfo\(\);/);
    assert.match(html,/alertChainTrust = \{status:'unknown'\};\s*\n\s*const trustLabel=document\.getElementById\('alertsLedgerTrust'\);/);
    assert.match(html,/canEnable=hasValidSha && hasReason && hasConfirm && !locked && !deleteFileInFlight && canUseAlertEvidence\(\);/);
    assert.match(html,/<span id="alertsLedgerTrust"/);
});
