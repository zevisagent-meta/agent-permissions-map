import test from 'node:test';
import assert from 'node:assert/strict';
import {validateSnapshot,reconcile,assess,detectCombinations} from './core.mjs';
const t1='2026-01-01T12:00:00Z', t2='2026-01-02T12:00:00Z', t3='2026-01-04T12:00:00Z';
const obs=(overrides={})=>({agentId:'demo-agent',provider:'demo-drive',resourceType:'document',resourceId:'alias-01',capability:'read',scope:'selected',sensitivity:'sensitive',destination:'unknown',evidenceKind:'provider',observedAt:t1,expiresAt:null,status:'granted',sourceId:'demo-source',...overrides});
const snap=(observations=[],overrides={})=>({schemaVersion:1,sourceId:'demo-source',evidenceKind:'provider',coverageId:'scope-v1',collectedAt:t1,state:'complete',observations,...overrides});
const baseline=snap([obs()]);
test('strict metadata-only schema rejects extra field without leaking its value',()=>{
 assert.throws(()=>validateSnapshot(snap([obs({secret:'fixture-secret'})])),e=>!e.message.includes('fixture-secret'));
});
test('reject real email as resource ID',()=>assert.throws(()=>validateSnapshot(snap([obs({resourceId:'person@example.invalid'})]))));
test('strict timestamp rejects invalid dates',()=>assert.throws(()=>validateSnapshot(snap([],{collectedAt:'2026-02-30T12:00:00Z'}))));
test('duplicate observation and inconsistent source rejected',()=>{
 assert.throws(()=>validateSnapshot(snap([obs(),obs()])));
 assert.throws(()=>validateSnapshot(snap([obs({sourceId:'other'})])));
});
test('first import records evidence, never proves global absence',()=>{
 const r=reconcile(null,baseline);
 assert.equal(r.changes[0].type,'new_evidence');assert.equal(r.lastSuccessfulAt,t1);
});
test('failed refresh retains baseline and timestamp',()=>{
 const r=reconcile(baseline,snap([],{state:'error',collectedAt:t2}));
 assert.deepEqual(r.baseline,baseline);assert.deepEqual(r.changes,[]);assert.equal(r.lastSuccessfulAt,t1);assert.equal(r.coverage,'error');
});
test('partial scan does not replace or revoke old evidence',()=>{
 const r=reconcile(baseline,snap([obs({resourceId:'alias-02'})],{state:'partial',collectedAt:t2}));
 assert.deepEqual(r.baseline,baseline);assert.equal(r.uncommittedObservations.length,1);assert.deepEqual(r.changes,[]);
});
test('complete blank differs from failure but not-observed is not revoked',()=>{
 const r=reconcile(baseline,snap([],{collectedAt:t2}));
 assert.equal(r.changes[0].type,'not_observed');assert.equal(r.lastSuccessfulAt,t2);assert.equal(r.baseline.observations.length,0);
});
test('scope expansion is explicit',()=>assert.equal(reconcile(baseline,snap([obs({scope:'all'})],{collectedAt:t2})).changes[0].type,'scope_widened'));
test('authoritative revocation is distinguished',()=>assert.equal(reconcile(baseline,snap([obs({status:'revoked'})],{collectedAt:t2})).changes[0].type,'provider_reported_revoked'));
test('no false changes because last-observed timestamp advanced',()=>assert.deepEqual(reconcile(baseline,snap([obs({observedAt:t2})],{collectedAt:t2})).changes,[]));
test('scope or source change forces separate baseline',()=>{
 assert.throws(()=>reconcile(baseline,snap([],{coverageId:'new-scope',collectedAt:t2})));
 assert.throws(()=>reconcile(baseline,snap([],{sourceId:'other',collectedAt:t2})));
 assert.throws(()=>reconcile(baseline,baseline));
});
test('unknown does not equal low risk, confidence and freshness are separate',()=>{
 const x=assess(obs({status:'unknown'}),t3);assert.equal(x.severity,'unknown');assert.equal(x.freshness,'stale');
 const y=assess(obs({capability:'delete',scope:'all'}),t1);assert.equal(y.severity,'critical');assert.equal(y.confidence,'provider');
});
test('sensitive read + external send is a potential critical combination',()=>{
 const send=obs({provider:'demo-mail',resourceId:'alias-mail',capability:'send',destination:'external'});
 assert.equal(detectCombinations([obs(),send],t1)[0].severity,'critical');
 assert.deepEqual(detectCombinations([obs(),{...send,status:'revoked'}],t1),[]);
});
