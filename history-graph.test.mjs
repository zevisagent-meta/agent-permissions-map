import test from 'node:test';import assert from 'node:assert/strict';
import {sealHistory,openHistory,assertMetadataOnly} from './history-vault.mjs';
import {buildGraph} from './graph.mjs';
import {newLedger,ingestSnapshot,projectLedger} from './evidence-ledger.mjs';
const hist={entries:[{at:'2026-01-01T00:00:00Z',agentId:'agent-a',capability:'read',scope:'selected'}]};
test('vault roundtrip, wrong passphrase and tamper fail',async()=>{
  const env=await sealHistory('correct horse',hist,{iterations:1000});
  assert.equal(env.iterations,1000);assert.ok(!JSON.stringify(env).includes('agent-a'));
  assert.deepEqual(await openHistory('correct horse',env),hist);
  await assert.rejects(openHistory('wrong horse!',env));
  await assert.rejects(openHistory('correct horse',{...env,iterations:1001}));
  const env2=await sealHistory('correct horse',hist,{iterations:1000});
  assert.notEqual(env.iv,env2.iv);assert.notEqual(env.salt,env2.salt);
});
test('vault rejects secret values/keys, short passphrase',async()=>{
  assert.throws(()=>assertMetadataOnly({token:'x'}),/Secret-like key/);
  assert.throws(()=>assertMetadataOnly({note:'ghp_'+'a'.repeat(30)}),/Secret-like value/);
  await assert.rejects(sealHistory('short',hist,{iterations:1000}),/too short/);
});
test('graph: verified fresh edge current, manual/pending never',()=>{
  const t='2026-01-01T00:00:00Z';
  const row={agentId:'agent-a',provider:'gmail',resourceType:'mailbox',resourceId:'main',capability:'read',scope:'selected',sensitivity:'sensitive',destination:'internal',evidenceKind:'provider',observedAt:t,expiresAt:null,status:'granted',sourceId:'s1'};
  const snap={schemaVersion:1,sourceId:'s1',evidenceKind:'provider',coverageId:'c1',collectedAt:t,state:'complete',observations:[row]};
  let l=ingestSnapshot(newLedger(),snap,{ingestion:'trusted_provider'});
  l=ingestSnapshot(l,{...snap,sourceId:'s2',coverageId:'c2',collectedAt:'2026-01-01T01:00:00Z',observations:[{...row,sourceId:'s2',resourceId:'other'}]});
  const g=buildGraph(projectLedger(l,'2026-01-01T02:00:00Z'));
  assert.equal(g.edges.length,2);
  assert.equal(g.edges.filter(e=>e.currentVerified).length,1);
  assert.ok(g.nodes.some(n=>n.kind==='agent'));
});
