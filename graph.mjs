// Graph view data: agents -> resources, edges carry evidence state.
// Resource identity is (provider, resourceType, resourceId): an org and a
// repo that share a provider and id are different resources, never one node.
// Edges keep their partition's sourceId/coverageId so evidence from
// different sources/coverages stays distinguishable even for one resource.
// Expired/future/manual edges are present but never "current verified".
const esc = v => encodeURIComponent(String(v));
export const resourceNodeId = o =>
  `resource:${esc(o.provider)}/${esc(o.resourceType)}/${esc(o.resourceId)}`;

export function buildGraph(projection) {
  const nodes = new Map(), edges = [];
  const node = (id, kind, label, extra = {}) => {
    if (!nodes.has(id)) nodes.set(id, { id, kind, label, ...extra });
  };
  const addEdge = (p, o, pending) => {
    node('agent:' + o.agentId, 'agent', o.agentId);
    const rid = resourceNodeId(o);
    node(rid, 'resource', `${o.provider} ${o.resourceType} ${o.resourceId}`,
      { provider: o.provider, resourceType: o.resourceType, resourceId: o.resourceId });
    edges.push({
      from: 'agent:' + o.agentId, to: rid,
      provider: o.provider, resourceType: o.resourceType, resourceId: o.resourceId,
      capability: o.capability, scope: o.scope,
      sourceId: p.sourceId, coverageId: p.coverageId, provenance: p.ingestion,
      temporalState: o.temporalState ?? 'fresh',
      effectiveStatus: pending ? 'unknown' : o.effectiveStatus,
      ...(pending ? { pending: true } : {}),
      currentVerified: !pending && !!p.verified && o.effectiveStatus === 'granted' &&
        (o.temporalState ?? 'fresh') === 'fresh',
    });
  };
  for (const p of projection.partitions) {
    for (const o of p.observations) addEdge(p, o, false);
    for (const o of p.pendingObservations ?? []) addEdge(p, o, true);
  }
  return { nodes: [...nodes.values()], edges };
}
