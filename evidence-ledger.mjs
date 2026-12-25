// Proposed core v0.2 extension: isolate source/coverage and ingestion provenance.
// Only the application-controlled adapter path may choose trusted_provider.
// Never set this from a field in imported JSON. No authentication, I/O or persistence here.
import {validateSnapshot,reconcile,keyOf,assess,detectCombinations} from './core.mjs';
export const newLedger=()=>({version:1,partitions:[]});
const validPaths=['manual_import','trusted_provider'];
const identity=(s,ingestion)=>JSON.stringify([ingestion,s.sourceId,s.evidenceKind,s.coverageId]);

export function ingestSnapshot(ledger,input,{ingestion='manual_import'}={}) {
  if(!ledger||ledger.version!==1||!Array.isArray(ledger.partitions))throw new TypeError('Invalid ledger');
  if(!validPaths.includes(ingestion))throw new TypeError('Invalid ingestion provenance');
  const s=validateSnapshot(input);
  if(ingestion==='trusted_provider'&&s.evidenceKind!=='provider')throw new TypeError('Trusted provider path requires provider evidence');
  // The transport, not imported evidenceKind, determines which trust partition this enters.
  const id=identity(s,ingestion);
  const previous=ledger.partitions.find(p=>p.id===id);
  if(previous&&Date.parse(s.collectedAt)<=Date.parse(previous.latestAttemptAt))throw new TypeError('Non-monotonic attempt');
  const result=reconcile(previous?.baseline??null,s);
  let history=structuredClone(previous?.history??[]);
  if(result.coverage==='complete'){
    const seen=new Set(s.observations.map(keyOf));
    history=history.filter(h=>!seen.has(keyOf(h.observation)));
    const known=new Set(history.map(h=>keyOf(h.observation)));
    for(const o of previous?.baseline?.observations??[]){
      const key=keyOf(o);
      if(!seen.has(key)&&!known.has(key)){
        history.push({observation:o,firstNotObservedAt:s.collectedAt});
        known.add(key);
      }
    }
  }
  const changes=result.changes.map(c=>({
    ...c,
    type:ingestion==='manual_import'&&c.type==='provider_reported_revoked'?'claimed_revocation':c.type,
    provenance:ingestion,
  }));
  // Retain the last incomplete report separately across failed refreshes.
  // It is never a committed baseline, never proof of effective authorization.
  const pendingReport = s.state==='complete' ? null :
    s.state==='partial' ? {observedAt:s.collectedAt,observations:s.observations} :
    previous?.pendingReport??null;
  const partition={
    id,ingestion,sourceId:s.sourceId,coverageId:s.coverageId,evidenceKind:s.evidenceKind,
    ...result,changes,history,pendingReport,
  };
  const partitions=ledger.partitions.filter(p=>p.id!==id);
  return {version:1,partitions:[...structuredClone(partitions),structuredClone(partition)]};
}
export function projectLedger(ledger,now) {
  const partitions=ledger.partitions.map(p=>{
    const verified=p.ingestion==='trusted_provider';
    const observations=(p.baseline?.observations??[]).map(o=>{
      const claimedRisk=assess(o,now);
      return {
        ...o,provenance:p.ingestion,
        effectiveStatus:verified&&claimedRisk.temporalState==='fresh'?o.status:'unknown',
        effectiveRisk:verified&&claimedRisk.temporalState==='fresh'?claimedRisk.severity:'unknown',
        claimedRisk:verified?null:claimedRisk.severity,
        freshness:claimedRisk.freshness,temporalState:claimedRisk.temporalState,
        reasons:verified?claimedRisk.reasons:['Unverified import — reported metadata is not evidence of effective access'],
      };
    });
    const pendingObservations=(p.pendingReport?.observations??[]).map(o=>{
      const claimed=assess(o,now);
      return {...o,provenance:p.ingestion,effectiveStatus:'unknown',
        effectiveRisk:'unknown',claimedRisk:claimed.severity,freshness:claimed.freshness,temporalState:claimed.temporalState,
        reasons:['Incomplete report — not committed or evidence of effective access']};
    });
    return {...structuredClone(p),verified,observations,pendingObservations};
  });
  const verified=partitions.filter(p=>p.verified).flatMap(p=>(p.baseline?.observations??[]).map(o=>({...o,coverageId:p.coverageId})));
  return {partitions,verifiedPotentialCombinations:detectCombinations(verified,now)};
}
