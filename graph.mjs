// Graph view data: agents -> resources, edges carry evidence state.
// Expired/future/manual edges are present but never "current verified".
export function buildGraph(projection){
  const nodes=new Map(),edges=[];
  const node=(id,kind,label)=>{if(!nodes.has(id))nodes.set(id,{id,kind,label});};
  for(const p of projection.partitions){
    for(const o of p.observations){
      node('agent:'+o.agentId,'agent',o.agentId);
      const rid=`resource:${o.provider}/${o.resourceId}`;
      node(rid,'resource',`${o.provider} ${o.resourceId}`);
      edges.push({from:'agent:'+o.agentId,to:rid,capability:o.capability,scope:o.scope,
        sourceId:p.sourceId,coverageId:p.coverageId,provenance:p.ingestion,
        temporalState:o.temporalState??'fresh',effectiveStatus:o.effectiveStatus,
        currentVerified:!!p.verified&&o.effectiveStatus==='granted'&&(o.temporalState??'fresh')==='fresh'});
    }
    for(const o of p.pendingObservations??[]){
      node('agent:'+o.agentId,'agent',o.agentId);
      const rid=`resource:${o.provider}/${o.resourceId}`;node(rid,'resource',`${o.provider} ${o.resourceId}`);
      edges.push({from:'agent:'+o.agentId,to:rid,capability:o.capability,scope:o.scope,
        sourceId:p.sourceId,coverageId:p.coverageId,provenance:p.ingestion,
        temporalState:o.temporalState??'fresh',effectiveStatus:'unknown',pending:true,currentVerified:false});
    }
  }
  return {nodes:[...nodes.values()],edges};
}
