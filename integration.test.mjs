import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {parseInstallationFixture} from './synthetic-installation-fixture.mjs';
import {validateSnapshot} from './core.mjs';
import {newLedger,ingestSnapshot,projectLedger} from './evidence-ledger.mjs';
const input=JSON.parse(readFileSync(new URL('./synthetic-installation-fixture.json',import.meta.url),'utf8'));
const t1='2026-12-24T00:00:00.000Z', t2='2026-12-25T12:00:00.000Z';
const parse=patch=>validateSnapshot(parseInstallationFixture(JSON.stringify({...input,...patch})));
test('Instinct fixture is visible as pending unknown, not a complete baseline',()=>{
 const snap=parse({});const l=ingestSnapshot(newLedger(),snap);
 const p=projectLedger(l,t1).partitions[0];
 assert.equal(p.baseline,null);assert.equal(p.lastSuccessfulAt,null);
 assert.equal(p.observations.length,0);assert.equal(p.pendingObservations.length,3);
 assert.ok(p.pendingObservations.every(o=>o.effectiveStatus==='unknown'&&o.effectiveRisk==='unknown'));
 assert.equal(p.pendingReport.observedAt,snap.collectedAt);assert.equal(p.verified,false);
 assert.deepEqual(projectLedger(l,t1).verifiedPotentialCombinations,[]);
});
test('failed refresh preserves previously reported pending observations without promoting them',()=>{
 let l=ingestSnapshot(newLedger(),parse({}));
 l=ingestSnapshot(l,parse({result:'failed',declarations:{},collectedAt:t2}));
 const p=projectLedger(l,t2).partitions[0];
 assert.equal(p.coverage,'error');assert.equal(p.lastSuccessfulAt,null);assert.equal(p.latestAttemptAt,t2);
 assert.equal(p.uncommittedObservations.length,0);assert.equal(p.pendingObservations.length,3);
 assert.equal(p.pendingReport.observedAt,parse({}).collectedAt);
 assert.ok(p.pendingObservations.every(o=>o.freshness==='stale'&&o.effectiveRisk==='unknown'));
});
test('later complete snapshot clears its pending report; unrelated coverage cannot clear it',()=>{
 let l=ingestSnapshot(newLedger(),parse({}));
 const complete={...parse({}),state:'complete',collectedAt:t1,observations:[]};
 l=ingestSnapshot(l,{...complete,coverageId:'demo-different-coverage'});
 assert.equal(projectLedger(l,t1).partitions.find(p=>p.coverageId===input.coverageAlias).pendingObservations.length,3);
 l=ingestSnapshot(l,complete);
 const p=projectLedger(l,t1).partitions.find(p=>p.coverageId===input.coverageAlias);
 assert.equal(p.pendingReport,null);assert.deepEqual(p.pendingObservations,[]);assert.equal(p.lastSuccessfulAt,t1);
});
