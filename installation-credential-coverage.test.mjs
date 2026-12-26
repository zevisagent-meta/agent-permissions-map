// Fictional contract for issue #2. The caller supplies stable coverage aliases;
// these tests do not discover scope or exercise a live provider adapter.
import test from 'node:test';
import assert from 'node:assert/strict';
import {ingestSnapshot, newLedger, projectLedger} from './evidence-ledger.mjs';

const [start, first, refresh, partialAt, failure, oldExpiry, newExpiry] =
  [0, 5, 10, 15, 20, 25, 30].map(m => new Date(Date.UTC(2026, 0, 1, 12, m)).toISOString());
const configured = ['fictional-settings', 'app-a-b-write'];
const delegated = ['fictional-delegation', 'user-a-read'];
const narrowed = ['fictional-credential-view', 'credential-a-read'];
const otherRepo = [narrowed[0], 'credential-b-read'];
const otherCapability = [narrowed[0], 'credential-a-write'];
const a = 'fictional-repository-a';
const b = 'fictional-repository-b';
const configuredRows = [[a, 'write'], [b, 'write']];
const readRows = [[a, 'read']];

function snapshot([sourceId, coverageId], collectedAt, rows, {state='complete', expiresAt=null}={}) {
  const evidenceKind = 'self_report';
  return {
    schemaVersion: 1, sourceId, coverageId, evidenceKind, collectedAt, state,
    observations: rows.map(([resourceId, capability]) => ({
      agentId: 'fictional-app', provider: 'fictional-provider', resourceType: 'repository',
      resourceId, capability, scope: 'selected', sensitivity: 'unknown', destination: 'unknown',
      evidenceKind, observedAt: collectedAt, expiresAt, status: 'granted', sourceId,
    })),
  };
}

function findView(partitions, [sourceId, coverageId]) {
  const matches = partitions.filter(p => p.sourceId === sourceId && p.coverageId === coverageId);
  assert.equal(matches.length, 1, `expected one view for ${coverageId}`);
  return matches[0];
}
const rowsOf = view => view.observations.map(o => [o.resourceId, o.capability]);
const withNarrowedView = () => [
  snapshot(configured, start, configuredRows),
  snapshot(delegated, start, readRows),
  snapshot(narrowed, first, readRows, {expiresAt: oldExpiry}),
].reduce((ledger, report) => ingestSnapshot(ledger, report), newLedger());

test('configured grant, delegated access and narrower credential stay in separate fictional views', () => {
  const {partitions, verifiedPotentialCombinations} = projectLedger(withNarrowedView(), first);
  assert.equal(partitions.length, 3);
  assert.deepEqual(rowsOf(findView(partitions, configured)), configuredRows);
  assert.deepEqual(rowsOf(findView(partitions, delegated)), readRows);
  const view = findView(partitions, narrowed);
  assert.deepEqual(rowsOf(view), readRows);
  assert.equal(view.coverage, 'complete'); // Complete only within this view; B was never in it.
  for (const p of partitions) {
    assert.deepEqual(p.history, []);
    assert.ok(p.changes.every(c => c.type === 'new_evidence'));
    assert.equal(p.verified, false);
    for (const o of p.observations) assert.equal(o.effectiveStatus, 'unknown');
  }
  assert.deepEqual(verifiedPotentialCombinations, []);
  assert.throws(() => ingestSnapshot(newLedger(), snapshot(narrowed, first, readRows),
    {ingestion: 'trusted_provider'}), /requires provider evidence/);
});

test('renewing the same coverage refreshes evidence, not the declared grant', () => {
  const ledger = ingestSnapshot(withNarrowedView(), snapshot(narrowed, refresh, readRows, {expiresAt: newExpiry}));
  const {partitions} = projectLedger(ledger, oldExpiry);
  assert.equal(partitions.length, 3);
  const view = findView(partitions, narrowed);
  assert.equal(view.lastSuccessfulAt, refresh);
  assert.deepEqual(rowsOf(view), readRows);
  assert.equal(view.observations[0].observedAt, refresh);
  assert.equal(view.observations[0].expiresAt, newExpiry);
  assert.equal(view.observations[0].temporalState, 'fresh');
  assert.deepEqual(view.changes.map(c => [c.type, c.changed]), [['evidence_changed', ['expiresAt']]]);
  assert.equal(findView(partitions, configured).lastSuccessfulAt, start);
  const expired = findView(projectLedger(ledger, newExpiry).partitions, narrowed).observations[0];
  assert.equal(expired.temporalState, 'expired');
  assert.equal(expired.effectiveStatus, 'unknown');
  assert.equal(expired.status, 'granted'); // Historical claim retained, never inferred revoked.
});

test('other repository or permission bounds do not replace the original coverage on partial or error', () => {
  let ledger = withNarrowedView();
  ledger = ingestSnapshot(ledger, snapshot(otherRepo, refresh, [[b, 'read']]));
  ledger = ingestSnapshot(ledger, snapshot(otherCapability, refresh, [[a, 'write']]));
  // Enumeration without capability evidence leaves that capability unknown.
  ledger = ingestSnapshot(ledger, snapshot(narrowed, partialAt, [[a, 'unknown']], {state: 'partial'}));
  for (const [state, at] of [['partial', partialAt], ['error', failure]]) {
    if (state === 'error') ledger = ingestSnapshot(ledger, snapshot(narrowed, at, [], {state}));
    const {partitions} = projectLedger(ledger, at);
    assert.equal(partitions.length, 5);
    const view = findView(partitions, narrowed);
    assert.equal(view.coverage, state);
    assert.equal(view.latestAttemptAt, at);
    assert.equal(view.lastSuccessfulAt, first);
    assert.deepEqual(rowsOf(view), readRows);
    assert.deepEqual(view.pendingObservations.map(o => [o.resourceId, o.capability, o.effectiveStatus]),
      [[a, 'unknown', 'unknown']]);
    assert.deepEqual(view.changes, []);
    assert.deepEqual(view.history, []);
    assert.deepEqual(rowsOf(findView(partitions, otherRepo)), [[b, 'read']]);
    assert.deepEqual(rowsOf(findView(partitions, otherCapability)), [[a, 'write']]);
    assert.deepEqual(rowsOf(findView(partitions, configured)), configuredRows);
  }
});
