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

test('every emitted snapshot satisfies the documented v1 contract by value, not only by key', () => {
  const alias = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/;
  const instant = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/;
  const enums = {
    evidenceKind: ['provider', 'local', 'self_report', 'manual'],
    state: ['complete', 'partial', 'error'],
    capability: ['read', 'write', 'send', 'delete', 'admin', 'unknown'],
    scope: ['selected', 'all', 'unknown'],
    sensitivity: ['public', 'internal', 'sensitive', 'unknown'],
    destination: ['internal', 'external', 'unknown'],
    status: ['granted', 'revoked', 'unknown'],
  };
  let checked = 0;
  for (const entry of fixture.scenarios) {
    const parsed = parseScenario(entry);
    const {installation, user} = toSnapshots(parsed);
    for (const snapshot of [installation, user]) {
      assert.deepEqual(Object.keys(snapshot).sort(), [...snapshotFields].sort());
      assert.equal(snapshot.schemaVersion, 1);
      assert.match(snapshot.sourceId, alias);
      assert.match(snapshot.coverageId, alias);
      assert.notEqual(snapshot.sourceId, snapshot.coverageId);
      assert.ok(enums.evidenceKind.includes(snapshot.evidenceKind));
      assert.match(snapshot.collectedAt, instant);
      assert.ok(enums.state.includes(snapshot.state));
      if (snapshot.state === 'error') assert.equal(snapshot.observations.length, 0);
      for (const row of snapshot.observations) {
        checked += 1;
        assert.deepEqual(Object.keys(row).sort(), [...observationFields].sort());
        for (const field of ['agentId', 'provider', 'resourceType', 'resourceId', 'sourceId']) {
          assert.equal(typeof row[field], 'string', field + ' must be a string');
          assert.match(row[field], alias);
        }
        // The acting agent is the app on both sides; a person is never emitted as an agent.
        assert.equal(row.agentId, parsed.installation.subjectAlias);
        assert.equal(row.sourceId, snapshot.sourceId);
        assert.equal(row.evidenceKind, snapshot.evidenceKind);
        assert.equal(snapshot.evidenceKind, 'self_report');
        assert.equal(row.status, 'unknown');
        for (const field of ['capability', 'scope', 'sensitivity', 'destination', 'status']) {
          assert.ok(enums[field].includes(row[field]), field + ' value ' + row[field]);
        }
        assert.match(row.observedAt, instant);
        assert.ok(Date.parse(row.observedAt) <= Date.parse(snapshot.collectedAt));
        assert.equal(row.expiresAt, null);
      }
    }
  }
  assert.ok(checked > 20, 'expected to inspect the emitted observations, got ' + checked);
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

test('a different subject cannot reuse an existing coverage identity', () => {
  const base = scenario('installation-write-user-read');
  const state = applyAttempt(newState(), base);
  const moved = {
    ...base,
    name: 'subject-changed',
    installation: {...base.installation, collectedAt: '2026-12-24T20:01:30Z'},
    user: {...base.user, userAlias: 'demo-user-cedar', collectedAt: '2026-12-24T20:02:00Z'},
  };
  assert.throws(() => applyAttempt(state, moved), /Subject change requires a new coverage identity/);
  const withNewCoverage = {...moved, user: {...moved.user, coverageAlias: 'demo-user-coverage-c'}};
  const projection = projectAccess(applyAttempt(state, withNewCoverage));
  assert.deepEqual(projection.subjects, {installation: 'demo-paper-orchard', user: 'demo-user-cedar'});
  assert.equal(projection.verified, false);
  assert.equal(projection.evidence, 'self_report');
});

test('an incomplete first delegated view never reads as outside', () => {
  const base = scenario('installation-write-user-read');
  const projection = projectAccess(applyAttempt(newState(), {
    ...base,
    name: 'first-delegated-view-partial',
    user: {...base.user, collectedAt: '2026-12-24T20:05:00Z', pages: {expected: 2, received: 1}, repositories: []},
  }));
  const orchard = row(projection, 'demo-repo-orchard');
  assert.equal(orchard.presence, 'pending_attempt');
  assert.equal(orchard.effective.capability, 'unknown');
  assert.match(orchard.effective.reason, /no complete attempt yet/);
  assert.equal(projection.summary.outsideDelegatedView, 0);
  assert.equal(projection.coverage.user.lastCompleteAt, null);
});
