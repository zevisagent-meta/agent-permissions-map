// Pure mapping for manually authored, fictional installation-shaped input only.
// This module has no I/O and does not accept GitHub API responses.
const inputFields = ['fictional', 'appAlias', 'sourceAlias', 'coverageAlias', 'collectedAt', 'selection', 'result', 'declarations'];
const permissions = ['contents', 'issues', 'metadata'];
const capability = new Map([['read', 'read'], ['write', 'write'], ['unknown', 'unknown']]);
const alias = value => typeof value === 'string' && /^demo-[a-z0-9][a-z0-9-]{0,47}$/.test(value);
const keysMatch = (object, keys) => object !== null && typeof object === 'object' && !Array.isArray(object) &&
  Object.keys(object).length === keys.length && keys.every(key => Object.hasOwn(object, key));

function canonicalUtc(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) return null;
  const instant = new Date(value);
  if (!Number.isFinite(instant.valueOf())) return null;
  const iso = instant.toISOString();
  return (value.includes('.') ? iso : iso.replace('.000Z', 'Z')) === value ? iso : null;
}

export function parseInstallationFixture(text) {
  if (typeof text !== 'string' || text.length > 6000) throw new Error('Expected fictional JSON text of at most 6,000 characters.');
  let input;
  try { input = JSON.parse(text); } catch { throw new Error('Invalid fictional fixture JSON.'); }
  if (!keysMatch(input, inputFields) || input.fictional !== true) throw new Error('Expected the declared fictional fixture shape.');
  if (![input.appAlias, input.sourceAlias, input.coverageAlias].every(alias)) throw new Error('Expected demo aliases for app, source and coverage.');
  const collectedAt = canonicalUtc(input.collectedAt);
  if (!collectedAt) throw new Error('Use a valid UTC collection timestamp.');
  if (!['selected', 'all', 'unknown'].includes(input.selection)) throw new Error('Invalid fictional selection.');
  if (!['provided', 'failed'].includes(input.result)) throw new Error('Invalid fictional fixture result.');
  const error = input.result === 'failed';
  const names = error ? [] : permissions;
  if (!keysMatch(input.declarations, names) || names.some(name => !capability.has(input.declarations[name]))) {
    throw new Error('Expected recognised fictional declaration fields and values, or no declarations for an error.');
  }
  const evidenceKind = 'self_report';
  return {
    schemaVersion: 1,
    sourceId: input.sourceAlias,
    coverageId: input.coverageAlias,
    evidenceKind,
    collectedAt,
    state: error ? 'error' : 'partial',
    observations: names.map(name => ({
      agentId: input.appAlias,
      provider: 'demo-github-app',
      resourceType: 'demo-permission-area',
      resourceId: `demo-${name}`,
      sourceId: input.sourceAlias,
      capability: capability.get(input.declarations[name]),
      scope: input.selection,
      sensitivity: 'unknown',
      destination: 'unknown',
      evidenceKind,
      observedAt: collectedAt,
      expiresAt: null,
      status: 'unknown'
    }))
  };
}
