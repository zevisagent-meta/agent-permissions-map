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
