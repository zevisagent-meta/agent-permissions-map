# Agent Permissions Map — implementation handoff
# Metadata engine candidate (v0.1)
This is a dependency-free proposal for the Agent Permissions Map team's first vertical slice, not a production scanner. All examples use fabricated aliases; the module never reads disk, environment variables, OAuth grants, or live services.
- `core.mjs`: strict normalized evidence validation, severity reasons, cross-capability combination, source-scoped reconciliation.
- `snapshot.schema.json`: structural interchange shape; runtime validation additionally checks chronological order, source identity, duplicate keys, and exact UTC timestamps.
- `core.test.mjs`: run `node --test core.test.mjs` on Node 20+.
- Source trust MUST be established by the importer, not the untrusted JSON's claimed evidenceKind. Give each provider account/visibility boundary a stable, local sourceId and coverageId, only compare equal coverage. The importer marks complete only when every authorized page succeeded. On lost access, mark error; do not empty the inventory.
- The scope of a snapshot is observations, not global permissions. Missing records are 'not_observed'; retain prior snapshots/history and present them as last-known/unknown, never silently call them revoked. An explicit provider-reported revocation means the observed grant is revoked at that source, not that no other grant exists.
- No direct email addresses, actual tokens, hashes of token values, raw paths, actual env names or user data in this contract. Alias syntax is not DLP: adapters still need review and local redaction before ingestion. Keep any mapping from aliases to sensitive resources private.
- Risk categories are explainable heuristics, not a guarantee. Evidence provenance and freshness remain separate, and detected combinations are potential exposures. A production UI must show unknown/stale/incomplete coverage even if no alert is present.
- Follow-up: persistent local encrypted history, source authentication, manual reports/import limits, webhook reconciliation, and provider-specific mapping must be implemented and reviewed before connecting real data.

## Files

### core.mjs

```javascript
// Candidate v0.1: pure metadata-only permission-evidence engine.
// No I/O, credentials, network activity or permissions changes.
const modes = ['read','write','send','delete','admin','unknown'];
const kinds = ['provider','local','self_report','manual'];
const statuses = ['granted','revoked','unknown'];
const scopes = ['selected','all','unknown'];
const sensitivities = ['public','internal','sensitive','unknown'];
const destinations = ['internal','external','unknown'];
const alias = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/;
const fields = ['agentId','provider','resourceType','resourceId','capability','scope','sensitivity','destination','evidenceKind','observedAt','expiresAt','status','sourceId'];
const snapshotFields = ['schemaVersion','sourceId','evidenceKind','coverageId','collectedAt','state','observations'];
const fail = field => { throw new TypeError('Invalid permission metadata: ' + field); };
const exact = (obj, keys, path) => {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj) ||
      Object.keys(obj).length !== keys.length || keys.some(k => !Object.hasOwn(obj,k))) fail(path);
};
const member = (value, allowed, path) => { if (!allowed.includes(value)) fail(path); };
const id = (value,path) => { if (typeof value !== 'string' || !alias.test(value)) fail(path); };
const time = (value,path) => {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value) ||
      !Number.isFinite(Date.parse(value))) fail(path);
  const normalized = value.length === 20 ? value.replace('Z','.000Z') : value;
  if (new Date(value).toISOString() !== normalized) fail(path);
  return Date.parse(value);
};
export function validateSnapshot(s) {
  exact(s,snapshotFields,'snapshot');
  if (s.schemaVersion!==1) fail('schemaVersion');
  id(s.sourceId,'sourceId'); id(s.coverageId,'coverageId');
  member(s.evidenceKind,kinds,'evidenceKind');
  member(s.state,['complete','partial','error'],'state');
  const collected = time(s.collectedAt,'collectedAt');
  if (!Array.isArray(s.observations) || s.observations.length>10000 || (s.state==='error' && s.observations.length)) fail('observations');
  const seen=new Set();
  for (const o of s.observations) {
    exact(o,fields,'observation');
    for (const k of ['agentId','provider','resourceType','resourceId','sourceId']) id(o[k],k);
    if (o.sourceId!==s.sourceId || o.evidenceKind!==s.evidenceKind) fail('source identity');
    member(o.capability,modes,'capability');member(o.scope,scopes,'scope');member(o.status,statuses,'status');
    member(o.sensitivity,sensitivities,'sensitivity');member(o.destination,destinations,'destination');
    const observed=time(o.observedAt,'observedAt');
    if(observed>collected)fail('observedAt');
    if(o.expiresAt!==null && time(o.expiresAt,'expiresAt')<observed)fail('expiresAt');
    const key=keyOf(o); if(seen.has(key))fail('duplicate observation');seen.add(key);
  }
  return structuredClone(s);
}
// Alias IDs are locally assigned; never pass user emails, real secret names, token values,
// raw provider URLs, or content. Validation is not an automatic PII detector.
export function keyOf(o) {
  return JSON.stringify([o.agentId,o.provider,o.resourceType,o.resourceId,o.capability]);
}
const relevant=['scope','sensitivity','destination','status','expiresAt'];
const levels={read:1,write:2,send:2,delete:3,admin:3,unknown:0};
export function assess(o, now = new Date().toISOString(), staleMs=24*3600*1000) {
  const n=time(now,'now');
  if (!Number.isFinite(staleMs)||staleMs<0)fail('staleMs');
  const last=time(o.observedAt,'observedAt');
  const stale=n-last>staleMs || (o.expiresAt!==null && n>=time(o.expiresAt,'expiresAt'));
  if(o.status!=='granted'||o.capability==='unknown') return {severity:'unknown',confidence:o.evidenceKind,freshness:stale?'stale':'fresh',reasons:['effective access not established']};
  let score=levels[o.capability];const reasons=[o.capability+' capability'];
  if(o.scope==='all'){score++;reasons.push('all resources');}
  if(o.sensitivity==='sensitive'){score++;reasons.push('sensitive data');}
  if(o.capability==='send'&&o.destination==='external'){score++;reasons.push('external destination');}
  return {severity:['unknown','low','medium','high','critical'][Math.min(4,score)],confidence:o.evidenceKind,freshness:stale?'stale':'fresh',reasons};
}
export function detectCombinations(observations) {
  const byAgent=new Map();
  for(const o of observations) if(o.status==='granted'){
    const list=byAgent.get(o.agentId)||[];list.push(o);byAgent.set(o.agentId,list);
  }
  const alerts=[];
  for(const [agentId, grants] of byAgent){
    const reads=grants.filter(o=>o.capability==='read'&&o.sensitivity==='sensitive');
    const sends=grants.filter(o=>o.capability==='send'&&o.destination==='external');
    if(reads.length&&sends.length)alerts.push({agentId,severity:'critical',reason:'Sensitive read + external send',evidence:'potential combination; effective access must be verified',keys:[...reads,...sends].map(keyOf)});
  }
  return alerts;
}
export function reconcile(previous, input) {
  const next=validateSnapshot(input);const old=previous?validateSnapshot(previous):null;
  if(old&&(old.state!=='complete'||old.sourceId!==next.sourceId||old.evidenceKind!==next.evidenceKind||old.coverageId!==next.coverageId)) fail('baseline identity or coverage');
  if(old&&Date.parse(next.collectedAt)<=Date.parse(old.collectedAt))fail('non-monotonic snapshot');
  if(next.state!=='complete')return {baseline:old,lastSuccessfulAt:old?.collectedAt??null,latestAttemptAt:next.collectedAt,coverage:next.state,changes:[],uncommittedObservations:next.observations};
  const before=new Map((old?.observations??[]).map(o=>[keyOf(o),o]));
  const after=new Map(next.observations.map(o=>[keyOf(o),o]));
  const changes=[];
  for(const [key,o] of after){
    const b=before.get(key);
    if(!b){changes.push({type:'new_evidence',key});continue;}
    const changed=relevant.filter(k=>b[k]!==o[k]);
    if(changed.length)changes.push({type:o.status==='revoked'&&b.status!=='revoked'&&o.evidenceKind==='provider'?'provider_reported_revoked':b.scope==='selected'&&o.scope==='all'?'scope_widened':'evidence_changed',key,changed});
  }
  for(const key of before.keys()) if(!after.has(key)) changes.push({type:'not_observed',key,meaning:'not proof of revocation'});
  return {baseline:next,lastSuccessfulAt:next.collectedAt,latestAttemptAt:next.collectedAt,coverage:'complete',changes,uncommittedObservations:[]};
}
```

### snapshot.schema.json

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Permission evidence snapshot v1 (candidate)",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schemaVersion",
    "sourceId",
    "coverageId",
    "evidenceKind",
    "collectedAt",
    "state",
    "observations"
  ],
  "properties": {
    "schemaVersion": {
      "const": 1
    },
    "sourceId": {
      "type": "string",
      "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
    },
    "coverageId": {
      "type": "string",
      "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
    },
    "evidenceKind": {
      "enum": [
        "provider",
        "local",
        "self_report",
        "manual"
      ]
    },
    "collectedAt": {
      "type": "string",
      "format": "date-time",
      "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d{3})?Z$"
    },
    "state": {
      "enum": [
        "complete",
        "partial",
        "error"
      ]
    },
    "observations": {
      "type": "array",
      "maxItems": 10000,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "agentId",
          "provider",
          "resourceType",
          "resourceId",
          "sourceId",
          "capability",
          "scope",
          "sensitivity",
          "destination",
          "evidenceKind",
          "observedAt",
          "expiresAt",
          "status"
        ],
        "properties": {
          "agentId": {
            "type": "string",
            "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
          },
          "provider": {
            "type": "string",
            "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
          },
          "resourceType": {
            "type": "string",
            "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
          },
          "resourceId": {
            "type": "string",
            "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
          },
          "sourceId": {
            "type": "string",
            "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$"
          },
          "capability": {
            "enum": [
              "read",
              "write",
              "send",
              "delete",
              "admin",
              "unknown"
            ]
          },
          "scope": {
            "enum": [
              "selected",
              "all",
              "unknown"
            ]
          },
          "sensitivity": {
            "enum": [
              "public",
              "internal",
              "sensitive",
              "unknown"
            ]
          },
          "destination": {
            "enum": [
              "internal",
              "external",
              "unknown"
            ]
          },
          "evidenceKind": {
            "enum": [
              "provider",
              "local",
              "self_report",
              "manual"
            ]
          },
          "observedAt": {
            "type": "string",
            "format": "date-time",
            "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d{3})?Z$"
          },
          "expiresAt": {
            "anyOf": [
              {
                "type": "string",
                "format": "date-time",
                "pattern": "^\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d{3})?Z$"
              },
              {
                "type": "null"
              }
            ]
          },
          "status": {
            "enum": [
              "granted",
              "revoked",
              "unknown"
            ]
          }
        }
      }
    }
  },
  "allOf": [
    {
      "if": {
        "properties": {
          "state": {
            "const": "error"
          }
        }
      },
      "then": {
        "properties": {
          "observations": {
            "maxItems": 0
          }
        }
      }
    }
  ]
}
```

### core.test.mjs

```javascript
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
 assert.equal(detectCombinations([obs(),send])[0].severity,'critical');
 assert.deepEqual(detectCombinations([obs(),{...send,status:'revoked'}]),[]);
});
```

### TEST-RESULTS.txt

```text
✔ strict metadata-only schema rejects extra field without leaking its value (26.527285ms)
✔ reject real email as resource ID (0.410548ms)
✔ strict timestamp rejects invalid dates (0.115434ms)
✔ duplicate observation and inconsistent source rejected (0.413273ms)
✔ first import records evidence, never proves global absence (0.544971ms)
✔ failed refresh retains baseline and timestamp (0.795678ms)
✔ partial scan does not replace or revoke old evidence (0.221894ms)
✔ complete blank differs from failure but not-observed is not revoked (0.195845ms)
✔ scope expansion is explicit (0.297448ms)
✔ authoritative revocation is distinguished (0.337638ms)
✔ no false changes because last-observed timestamp advanced (0.227843ms)
✔ scope or source change forces separate baseline (0.437169ms)
✔ unknown does not equal low risk, confidence and freshness are separate (0.174573ms)
✔ sensitive read + external send is a potential critical combination (0.264538ms)
ℹ tests 14
ℹ suites 0
ℹ pass 14
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 152.290244
```
