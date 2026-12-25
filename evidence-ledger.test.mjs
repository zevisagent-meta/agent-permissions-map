import test from 'node:test';
import assert from 'node:assert/strict';
import {newLedger,ingestSnapshot,projectLedger} from './evidence-ledger.mjs';
const t0='2026-01-01T00:00:00Z',t1='2026-01-02T00:00:00Z',t2='2026-01-03T00:00:00Z',t3='2026-01-04T00:00:00Z';
const row=(x={})=>({agentId:'demo-agent',provider:'demo-service',resourceType:'repo',resourceId:'alias-01',capability:'read',scope:'selected',sensitivity:'sensitive',destination:'internal',evidenceKind:'provider',observedAt:t0,expiresAt:null,status:'granted',sourceId:'demo-source',...x});
const snap=(observations=[row()],x={})=>({schemaVersion:1,sourceId:'demo-source',evidenceKind:'provider',coverageId:'coverage-a',collectedAt:t0,state:'complete',observations,...x});
const trusted={ingestion:'trusted_provider'};
test('unverified pasted claim with identical IDs cannot overwrite trusted provider grant',()=>{
 const l0=ingestSnapshot(newLedger(),snap(),trusted);
 const l=ingestSnapshot(l0,snap([row({status:'revoked',observedAt:t1})],{collectedAt:t1}));
 const p=projectLedger(l,t1).partitions;
 assert.equal(p.length,2);assert.equal(p.find(x=>x.verified).observations[0].effectiveStatus,'granted');
 assert.equal(p.find(x=>!x.verified).observations[0].effectiveStatus,'unknown');
 assert.equal(p.find(x=>!x.verified).observations[0].status,'revoked');
 assert.equal(l0.partitions.length,1);
});
test('unverified import is default and cannot label itself provider-verified',()=>{
 const p=projectLedger(ingestSnapshot(newLedger(),snap()),t0).partitions[0];
 assert.equal(p.verified,false);assert.equal(p.observations[0].effectiveRisk,'unknown');assert.equal(p.observations[0].claimedRisk,'medium');
});
test('trusted provenance is application controlled and only for provider evidence',()=>{
 assert.throws(()=>ingestSnapshot(newLedger(),{...snap(),ingestion:'trusted_provider'}));
 assert.throws(()=>ingestSnapshot(newLedger(),snap([row({evidenceKind:'self_report'})],{evidenceKind:'self_report'}),trusted));
});
test('multiple sources and coverage partitions survive unrelated imports and failed attempts',()=>{
 let l=ingestSnapshot(newLedger(),snap(),trusted);
 l=ingestSnapshot(l,snap([row({sourceId:'demo-source-b'})],{sourceId:'demo-source-b'}),trusted);
 l=ingestSnapshot(l,snap([],{coverageId:'coverage-b',state:'error',collectedAt:t1}),trusted);
 assert.equal(l.partitions.length,3);
 const p=l.partitions.find(x=>x.coverageId==='coverage-b');
 assert.equal(p.baseline,null);assert.equal(p.lastSuccessfulAt,null);assert.equal(p.coverage,'error');
 assert.equal(l.partitions.filter(x=>x.baseline!==null).length,2);
});
test('history survives more than one complete scan and is removed only on re-observation',()=>{
 let l=ingestSnapshot(newLedger(),snap(),trusted);
 l=ingestSnapshot(l,snap([],{collectedAt:t1}),trusted);
 assert.equal(l.partitions[0].history[0].firstNotObservedAt,t1);
 l=ingestSnapshot(l,snap([],{collectedAt:t2}),trusted);
 assert.equal(l.partitions[0].history.length,1);
 l=ingestSnapshot(l,snap([row({observedAt:t3})],{collectedAt:t3}),trusted);
 assert.equal(l.partitions[0].history.length,0);
});
test('failed/partial attempts retain baseline, history and last successful timestamp',()=>{
 let l=ingestSnapshot(newLedger(),snap(),trusted);
 l=ingestSnapshot(l,snap([],{collectedAt:t1}),trusted);
 l=ingestSnapshot(l,snap([],{state:'error',collectedAt:t2}),trusted);
 l=ingestSnapshot(l,snap([row({resourceId:'alias-partial',observedAt:t3})],{state:'partial',collectedAt:t3}),trusted);
 const p=l.partitions[0];assert.equal(p.lastSuccessfulAt,t1);assert.equal(p.latestAttemptAt,t3);assert.equal(p.history.length,1);assert.equal(p.uncommittedObservations.length,1);assert.deepEqual(p.baseline.observations,[]);
});
test('reject a late older complete response after newer failed attempt',()=>{
 let l=ingestSnapshot(newLedger(),snap(),trusted);
 l=ingestSnapshot(l,snap([],{collectedAt:t2,state:'error'}),trusted);
 assert.throws(()=>ingestSnapshot(l,snap([],{collectedAt:t1}),trusted),/Non-monotonic attempt/);
});
test('manual claimed revocation has separate label; only trusted provider may report verified revocation',()=>{
 const a=ingestSnapshot(newLedger(),snap());
 const b=ingestSnapshot(a,snap([row({status:'revoked',observedAt:t1})],{collectedAt:t1}));
 assert.equal(b.partitions[0].changes[0].type,'claimed_revocation');
 const c=ingestSnapshot(newLedger(),snap(),trusted);
 assert.equal(ingestSnapshot(c,snap([row({status:'revoked',observedAt:t1})],{collectedAt:t1}),trusted).partitions[0].changes[0].type,'provider_reported_revoked');
});
test('only verified claims contribute to verified potential combinations',()=>{
 const send=row({capability:'send',destination:'external',resourceId:'alias-send'});
 const a=ingestSnapshot(newLedger(),snap([row(),send]));
 assert.deepEqual(projectLedger(a,t0).verifiedPotentialCombinations,[]);
 const b=ingestSnapshot(a,snap([row(),send]),trusted);
 assert.equal(projectLedger(b,t0).verifiedPotentialCombinations.length,1);
});

const hour0='2026-01-01T00:00:00Z',hour2='2026-01-01T02:00:00Z',hour3='2026-01-01T03:00:00Z',hour4='2026-01-01T04:00:00Z';
function pair({expiresAt=null,readIngestion=trusted,readAt=hour0,sendAt=hour3}={}){
 let l=ingestSnapshot(newLedger(),snap([row({observedAt:readAt,expiresAt})],{collectedAt:readAt}),readIngestion);
 return ingestSnapshot(l,snap([row({capability:'send',destination:'external',resourceId:'alias-send',sourceId:'source-send',observedAt:sendAt})],
   {sourceId:'source-send',coverageId:'send-coverage',collectedAt:sendAt}),trusted);
}
test('S: read expired before send; no current combination, retain historical grant',()=>{
 const l=pair({expiresAt:hour2});
 const projected=projectLedger(l,hour4);
 assert.deepEqual(projected.verifiedPotentialCombinations,[]);
 const p=projected.partitions.find(p=>p.sourceId==='demo-source'),o=p.observations[0];
 assert.equal(o.status,'granted');assert.equal(o.effectiveStatus,'unknown');assert.equal(o.effectiveRisk,'unknown');assert.equal(o.temporalState,'expired');
 assert.match(o.reasons.join(' '),/not proof of revocation/);assert.equal(p.lastSuccessfulAt,hour0);
 assert.equal(p.baseline.observations[0].status,'granted');assert.ok(!p.changes.some(c=>c.type==='provider_reported_revoked'));
});
test('T: unexpired overlapping observations across sources still produce critical alert with evidence',()=>{
 const l=pair(),a=projectLedger(l,hour4).verifiedPotentialCombinations[0];
 assert.equal(a.severity,'critical');assert.equal(a.needsRecheck,false);
 assert.deepEqual(a.contributors.map(c=>[c.sourceId,c.coverageId,c.ageMs,c.freshness]),[
 ['demo-source','coverage-a',4*3600000,'fresh'],['source-send','send-coverage',3600000,'fresh']]);
 assert.deepEqual(projectLedger(pair({readIngestion:{ingestion:'manual_import'}}),hour4).verifiedPotentialCombinations,[]);
});
test('U: unexpired stale evidence qualifies combination as needing recheck, not revoked',()=>{
 const late='2026-01-02T03:00:00Z',now='2026-01-02T04:00:00Z';
 const l=pair({sendAt:late}),p=projectLedger(l,now),a=p.verifiedPotentialCombinations[0];
 assert.equal(a.needsRecheck,true);assert.match(a.evidence,/current overlap not established/);
 assert.equal(a.contributors[0].freshness,'stale');
 assert.equal(p.partitions[0].observations[0].effectiveStatus,'unknown');
 assert.equal(p.partitions[0].observations[0].status,'granted');
 assert.equal(p.partitions[0].lastSuccessfulAt,hour0);
});
test('V: exact expiry boundary and future observation do not support current combination',()=>{
 const l=pair({expiresAt:hour4});
 assert.equal(projectLedger(l,hour3).verifiedPotentialCombinations.length,1);
 assert.deepEqual(projectLedger(l,hour4).verifiedPotentialCombinations,[]);
 assert.deepEqual(projectLedger(pair(),hour2).verifiedPotentialCombinations,[]);
});
