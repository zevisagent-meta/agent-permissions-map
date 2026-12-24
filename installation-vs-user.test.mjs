import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  LABELS,
  applyAttempt,
  newState,
  parseScenario,
  projectAccess,
  toSnapshots,
} from './installation-vs-user.mjs';

const fixture = JSON.parse(readFileSync(new URL('./installation-vs-user.fixture.json', import.meta.url), 'utf8'));
const scenario = name => {
  const found = fixture.scenarios.find(entry => entry.name === name);
  assert.ok(found, `missing scenario ${name}`);
  return found;
};
const row = (projection, repoAlias) => {
  const found = projection.rows.find(entry => entry.repoAlias === repoAlias);
  assert.ok(found, `missing row ${repoAlias}`);
  return found;
};
const snapshotFields = ['schemaVersion', 'sourceId', 'coverageId', 'evidenceKind', 'collectedAt', 'state', 'observations'];
const observationFields = ['agentId', 'provider', 'resourceType', 'resourceId', 'sourceId', 'capability', 'scope',
  'sensitivity', 'destination', 'evidenceKind', 'observedAt', 'expiresAt', 'status'];

test('fixture is declared fictional and every scenario parses', () => {
  assert.equal(fixture.fictional, true);
  assert.equal(fixture.scenarios.length, 8);
  for (const entry of fixture.scenarios) {
    const parsed = parseScenario(entry);
    assert.equal(parsed.fictional, true);
    assert.notEqual(parsed.installation.sourceAlias, parsed.user.sourceAlias);
    assert.notEqual(parsed.installation.coverageAlias, parsed.user.coverageAlias);
  }
});

test('emitted snapshots match the documented v1 shape without carrying a grant', () => {
  const { installation, user } = toSnapshots(parseScenario(scenario('installation-write-user-read')));
  for (const snapshot of [installation, user]) {
    assert.deepEqual(Object.keys(snapshot).sort(), [...snapshotFields].sort());
    assert.equal(snapshot.schemaVersion, 1);
    assert.equal(snapshot.evidenceKind, 'provider');
    assert.ok(['complete', 'partial', 'error'].includes(snapshot.state));
    assert.notEqual(snapshot.sourceId, snapshot.coverageId);
    for (const row of snapshot.observations) {
      assert.deepEqual(Object.keys(row).sort(), [...observationFields].sort());
      assert.equal(row.sourceId, snapshot.sourceId);
      assert.equal(row.evidenceKind, snapshot.evidenceKind);
      assert.equal(row.observedAt, snapshot.collectedAt);
      assert.equal(row.expiresAt, null);
    }
  }
  // An installation setting is metadata about the app, never a grant to a person.
  assert.deepEqual(installation.observations.map(row => row.status), ['unknown']);
  assert.deepEqual(installation.observations.map(row => row.capability), ['write']);
  assert.deepEqual(user.observations.map(row => row.status), ['granted']);
});

test('case 1: app contents=write, user can read the same repository', () => {
  const state = applyAttempt(newState(), scenario('installation-write-user-read'));
  const projection = projectAccess(state);
  const orchard = row(projection, 'demo-repo-orchard');
  assert.equal(orchard.installation.capability, 'write');
  assert.equal(orchard.user.capability, 'read');
  assert.equal(orchard.effective.capability, 'read');
  assert.equal(orchard.presence, 'observed');
  assert.ok(projection.rows.every(entry => entry.effective.capability !== 'write'));
  assert.equal(orchard.installation.label, LABELS.installation);
  assert.equal(orchard.user.label, LABELS.user);
  assert.notEqual(orchard.installation.label, orchard.user.label);
  assert.equal(projection.coverage.complete, true);
  assert.equal(projection.coverage.installation.lastCompleteAt, '2026-12-24T20:00:00.000Z');
  assert.equal(projection.coverage.user.lastCompleteAt, '2026-12-24T20:01:00.000Z');
});

test('case 1: installation settings alone never become effective access', () => {
  const projection = projectAccess(applyAttempt(newState(), scenario('installation-only-no-delegated-view')));
  assert.deepEqual(projection.rows.map(entry => entry.effective.capability), ['unknown']);
  assert.equal(row(projection, 'demo-repo-orchard').presence, 'outside_delegated_view');
  assert.equal(projection.summary.established, 0);
  assert.equal(projection.summary.outsideDelegatedView, 1);
});

test('case 1: missing operation-specific evidence stays unknown, not the installation value', () => {
  const projection = projectAccess(applyAttempt(newState(), scenario('user-access-unknown')));
  const orchard = row(projection, 'demo-repo-orchard');
  assert.equal(orchard.installation.capability, 'write');
  assert.equal(orchard.user.capability, 'unknown');
  assert.equal(orchard.effective.capability, 'unknown');
});

test('case 2: overlapping but different repository sets', () => {
  const projection = projectAccess(applyAttempt(newState(), scenario('overlapping-repositories')));
  const orchard = row(projection, 'demo-repo-orchard');
  const meadow = row(projection, 'demo-repo-meadow');
  const canopy = row(projection, 'demo-repo-canopy');
  assert.equal(orchard.effective.capability, 'read');
  assert.equal(meadow.presence, 'outside_delegated_view');
  assert.equal(meadow.effective.capability, 'unknown');
  assert.equal(canopy.presence, 'outside_installation');
  assert.equal(canopy.effective.capability, 'unknown');
  assert.deepEqual(
    {established: projection.summary.established, outsideDelegatedView: projection.summary.outsideDelegatedView, outsideInstallation: projection.summary.outsideInstallation},
    {established: 1, outsideDelegatedView: 1, outsideInstallation: 1},
  );
});

test('case 2: switching the fictional user coverage alias removes nothing', () => {
  let state = applyAttempt(newState(), scenario('overlapping-repositories'));
  const before = projectAccess(state);
  state = applyAttempt(state, scenario('overlapping-repositories-new-coverage'));
  const after = projectAccess(state);
  assert.equal(after.coverage.coverageChanged, true);
  assert.equal(after.coverage.user.coverageAlias, 'demo-user-coverage-b');
  assert.deepEqual(after.coverage.previousUserCoverages,
    [{coverageAlias: 'demo-user-coverage-a', lastCompleteAt: '2026-12-24T20:11:00.000Z'}]);
  assert.equal(row(after, 'demo-repo-orchard').effective.capability, 'read');
  assert.equal(row(after, 'demo-repo-meadow').presence, 'outside_delegated_view');
  assert.equal(before.coverage.user.lastCompleteAt, '2026-12-24T20:11:00.000Z');
  assert.doesNotMatch(JSON.stringify(after), /revoked|removal/i);
});

test('case 3: a failed later page keeps the last complete view and its timestamp', () => {
  let state = applyAttempt(newState(), scenario('overlapping-repositories'));
  const baseline = projectAccess(state);
  state = applyAttempt(state, scenario('pagination-first-page-only'));
  const projection = projectAccess(state);
  assert.equal(projection.coverage.user.state, 'partial');
  assert.equal(projection.coverage.installation.state, 'complete');
  assert.equal(projection.coverage.complete, false);
  assert.equal(projection.coverage.user.lastCompleteAt, baseline.coverage.user.lastCompleteAt);
  assert.equal(row(projection, 'demo-repo-orchard').presence, 'observed');
  assert.equal(row(projection, 'demo-repo-canopy').presence, 'outside_installation');
  assert.equal(row(projection, 'demo-repo-ridge').presence, 'pending_attempt');
  assert.equal(row(projection, 'demo-repo-ridge').effective.capability, 'unknown');
  assert.equal(projection.summary.pendingAttempt, 1);
});

test('case 3: no usable page is an error and still keeps the last complete view', () => {
  let state = applyAttempt(newState(), scenario('overlapping-repositories'));
  state = applyAttempt(state, scenario('pagination-first-page-only'));
  state = applyAttempt(state, scenario('pagination-no-usable-page'));
  const projection = projectAccess(state);
  assert.equal(projection.coverage.user.state, 'error');
  assert.equal(projection.coverage.user.lastCompleteAt, '2026-12-24T20:11:00.000Z');
  assert.equal(row(projection, 'demo-repo-orchard').presence, 'observed');
  assert.equal(row(projection, 'demo-repo-canopy').presence, 'outside_installation');
  assert.equal(projection.summary.established, 1);
});

test('case 3: complete only after every page of the same view arrives', () => {
  let state = applyAttempt(newState(), scenario('overlapping-repositories'));
  state = applyAttempt(state, scenario('pagination-first-page-only'));
  assert.equal(projectAccess(state).coverage.complete, false);
  state = applyAttempt(state, scenario('pagination-complete'));
  const projection = projectAccess(state);
  assert.equal(projection.coverage.complete, true);
  assert.equal(projection.coverage.user.lastCompleteAt, '2026-12-24T20:15:30.000Z');
  assert.equal(row(projection, 'demo-repo-ridge').presence, 'outside_installation');
  assert.equal(row(projection, 'demo-repo-ridge').effective.capability, 'unknown');
  assert.equal(row(projection, 'demo-repo-canopy').effective.capability, 'unknown');
});

test('a repository that leaves the same coverage view is retained as not observed', () => {
  let state = applyAttempt(newState(), scenario('overlapping-repositories'));
  state = applyAttempt(state, scenario('pagination-complete'));
  state = applyAttempt(state, {
    ...scenario('pagination-complete'),
    name: 'pagination-complete-narrowed',
    installation: {...scenario('pagination-complete').installation, collectedAt: '2026-12-24T20:16:00Z'},
    user: {
      ...scenario('pagination-complete').user,
      collectedAt: '2026-12-24T20:16:30Z',
      pages: {expected: 1, received: 1},
      repositories: [{alias: 'demo-repo-orchard', access: 'read'}],
    },
  });
  const projection = projectAccess(state);
  assert.equal(row(projection, 'demo-repo-canopy').presence, 'not_observed_retained');
  assert.equal(row(projection, 'demo-repo-canopy').effective.capability, 'unknown');
  assert.match(row(projection, 'demo-repo-canopy').effective.reason, /not proof of revocation/);
  assert.equal(projection.summary.notObservedRetained, 2);
  assert.doesNotMatch(JSON.stringify(projection), /revoked/i);
});

test('scope "selected" does not establish which repositories are in the view', () => {
  const base = scenario('installation-only-no-delegated-view');
  const projection = projectAccess(applyAttempt(newState(), {
    ...base,
    name: 'selected-without-repository-list',
    installation: {...base.installation, repositories: []},
    user: {...base.user, repositories: [{alias: 'demo-repo-orchard', access: 'read'}]},
  }));
  assert.equal(row(projection, 'demo-repo-orchard').presence, 'outside_installation');
  assert.equal(row(projection, 'demo-repo-orchard').effective.capability, 'unknown');
  assert.equal(projection.summary.established, 0);
});

test('fixtures reject identity reuse, non-monotonic attempts and non-fictional input', () => {
  const base = scenario('installation-write-user-read');
  assert.throws(() => parseScenario({...base, fictional: false}), /fictional scenario shape/);
  assert.throws(() => parseScenario({...base, user: {...base.user, coverageAlias: base.installation.coverageAlias}}),
    /distinct coverage aliases/);
  assert.throws(() => parseScenario({...base, user: {...base.user, sourceAlias: base.installation.sourceAlias}}),
    /distinct source aliases/);
  assert.throws(() => parseScenario({...base, user: {...base.user, collectedAt: '2026-02-30T20:01:00Z'}}),
    /UTC collection timestamp/);
  assert.throws(() => parseScenario({...base, user: {...base.user, pages: {expected: 2, received: 3}}}),
    /within the expected count/);
  assert.throws(() => parseScenario({...base, installation: {...base.installation, appAlias: '12345'}}),
    /demo aliases/);
  const state = applyAttempt(newState(), base);
  assert.throws(() => applyAttempt(state, base), /Non-monotonic attempt/);
});
