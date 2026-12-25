// Offline acceptance model for one narrow question:
// does an app installation setting, or a delegated user view, establish what the user can do?
// Fictional aliases only. No I/O, no network, no credentials, no project imports.
// It emits snapshot-v1-shaped objects so a future adapter can hand them to the evidence ledger,
// but this module is a fixture model, not a provider adapter and not a scanner.

const ALIAS = /^demo-[a-z0-9][a-z0-9-]{0,47}$/;
const CAPABILITIES = ['read', 'write', 'admin', 'unknown'];
const LEVEL = {read: 1, write: 2, admin: 3};
const STATES = ['complete', 'partial', 'error'];
const SIDES = ['installation', 'user'];

export const LABELS = {
  installation: 'App installation settings',
  user: 'Access through this user account',
};

const fields = (object, keys) => object !== null && typeof object === 'object' && !Array.isArray(object) &&
  Object.keys(object).length === keys.length && keys.every(key => Object.hasOwn(object, key));

const alias = value => typeof value === 'string' && ALIAS.test(value);

function canonicalUtc(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) return null;
  const instant = new Date(value);
  if (!Number.isFinite(instant.valueOf())) return null;
  const iso = instant.toISOString();
  return (value.includes('.') ? iso : iso.replace('.000Z', 'Z')) === value ? iso : null;
}

const pages = value => {
  if (!fields(value, ['expected', 'received'])) throw new Error('Expected page counts for each side.');
  const {expected, received} = value;
  if (!Number.isInteger(expected) || expected < 1 || expected > 50) throw new Error('Expected 1-50 pages.');
  if (!Number.isInteger(received) || received < 0 || received > expected) throw new Error('Received pages must be within the expected count.');
  return {expected, received};
};

const stateOf = p => p.received === 0 ? 'error' : p.received < p.expected ? 'partial' : 'complete';

function parseSide(side, name) {
  if (name === 'installation') {
    if (!fields(side, ['appAlias', 'sourceAlias', 'coverageAlias', 'collectedAt', 'pages', 'permissions', 'repositories'])) {
      throw new Error('Expected the declared installation fixture shape.');
    }
    if (!alias(side.appAlias)) throw new Error('Expected demo aliases for the installation side.');
    if (!fields(side.permissions, ['contents']) || !CAPABILITIES.includes(side.permissions.contents)) {
      throw new Error('Expected a recognised fictional contents permission.');
    }
  } else {
    if (!fields(side, ['userAlias', 'sourceAlias', 'coverageAlias', 'collectedAt', 'pages', 'repositories'])) {
      throw new Error('Expected the declared user fixture shape.');
    }
    if (!alias(side.userAlias)) throw new Error('Expected demo aliases for the user side.');
  }
  if (!alias(side.sourceAlias) || !alias(side.coverageAlias)) throw new Error('Expected demo aliases for source and coverage.');
  const collectedAt = canonicalUtc(side.collectedAt);
  if (!collectedAt) throw new Error('Use a valid UTC collection timestamp.');
  if (!Array.isArray(side.repositories)) throw new Error('Expected a repository list.');
  const repositories = side.repositories.map(entry => {
    if (name === 'installation') {
      if (!alias(entry)) throw new Error('Expected demo repository aliases.');
      return {alias: entry, access: side.permissions.contents};
    }
    if (!fields(entry, ['alias', 'access']) || !alias(entry.alias)) throw new Error('Expected demo repository aliases with an access value.');
    if (!CAPABILITIES.includes(entry.access)) throw new Error('Expected a recognised fictional access value.');
    return {alias: entry.alias, access: entry.access};
  });
  const unique = new Set(repositories.map(entry => entry.alias));
  if (unique.size !== repositories.length) throw new Error('Duplicate repository alias.');
  const subjectAlias = name === 'installation' ? side.appAlias : side.userAlias;
  return {name, subjectAlias, sourceAlias: side.sourceAlias, coverageAlias: side.coverageAlias, collectedAt, pages: pages(side.pages), repositories};
}

export function parseScenario(input) {
  if (!fields(input, ['fictional', 'name', 'installation', 'user']) || input.fictional !== true) {
    throw new Error('Expected the declared fictional scenario shape.');
  }
  if (typeof input.name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,47}$/.test(input.name)) throw new Error('Expected a scenario name.');
  const installation = parseSide(input.installation, 'installation');
  const user = parseSide(input.user, 'user');
  if (installation.sourceAlias === user.sourceAlias) throw new Error('Installation settings and the delegated view need distinct source aliases.');
  if (installation.coverageAlias === user.coverageAlias) throw new Error('Installation settings and the delegated view need distinct coverage aliases.');
  if (installation.repositories.some(repo => repo.alias === undefined)) throw new Error('Expected demo repository aliases.');
  return {fictional: true, name: input.name, installation, user};
}

const observation = (side, repo) => {
  const installation = side.name === 'installation';
  return {
    provider: 'demo-github-app',
    resourceType: installation ? 'demo-installation-repository' : 'demo-user-repository-access',
    resourceId: repo.alias,
    sourceId: side.sourceAlias,
    capability: repo.access,
    scope: 'selected',
    sensitivity: 'unknown',
    destination: 'unknown',
    // Both sides are hand-authored claims, so neither is verified access and neither carries 'granted'.
    evidenceKind: 'self_report',
    observedAt: side.collectedAt,
    expiresAt: null,
    status: 'unknown',
  };
};

// Snapshot v1 shape per snapshot.schema.json. The installation snapshot keeps status 'unknown'
// on every row: a repository permission setting is not evidence of a person's access.
export function toSnapshots(scenario) {
  const build = side => {
    const state = stateOf(side.pages);
    // The acting agent is the app on both sides; the person is the subject, and the subject
    // identity is bound to the coverage alias because snapshot v1 has no subject field.
    const agentId = scenario.installation.subjectAlias;
    const observations = state === 'error' ? [] : side.repositories.map(repo => ({agentId, ...observation(side, repo)}));
    return {
      schemaVersion: 1,
      sourceId: side.sourceAlias,
      coverageId: side.coverageAlias,
      evidenceKind: 'self_report',
      collectedAt: side.collectedAt,
      state,
      observations,
    };
  };
  return {installation: build(scenario.installation), user: build(scenario.user)};
}

export const newState = () => ({version: 1, sides: {installation: [], user: []}, latest: {installation: null, user: null}});

const findRecord = (state, name, coverageAlias) => state.sides[name].find(record => record.coverageAlias === coverageAlias) ?? null;

// Records one attempt. A complete attempt replaces the baseline for its own coverage identity;
// a partial or failed attempt never does, and never removes evidence.
export function applyAttempt(state, scenarioInput) {
  const scenario = parseScenario(scenarioInput);
  const snapshots = toSnapshots(scenario);
  const next = structuredClone(state);
  for (const name of SIDES) {
    const snapshot = snapshots[name];
    const side = scenario[name];
    let record = findRecord(next, name, side.coverageAlias);
    if (record && record.sourceAlias !== side.sourceAlias) throw new Error('Coverage alias reused with a different source alias.');
    if (record && record.subjectAlias !== side.subjectAlias) throw new Error('Subject change requires a new coverage identity.');
    if (record && Date.parse(side.collectedAt) <= Date.parse(record.lastAttemptAt)) throw new Error('Non-monotonic attempt.');
    if (!record) {
      record = {coverageAlias: side.coverageAlias, sourceAlias: side.sourceAlias, subjectAlias: side.subjectAlias, state: null, lastAttemptAt: null, lastCompleteAt: null, baseline: [], pending: [], retained: []};
      next.sides[name].push(record);
    }
    record.lastAttemptAt = side.collectedAt;
    if (snapshot.state === 'complete') {
      const observed = new Set(snapshot.observations.map(row => row.resourceId));
      const previously = new Set(record.baseline.map(row => row.resourceId));
      for (const id of previously) if (!observed.has(id)) record.retained.push(id);
      record.baseline = snapshot.observations;
      record.pending = [];
      record.lastCompleteAt = side.collectedAt;
    } else {
      if (snapshot.state === 'partial') record.pending = snapshot.observations;
    }
    record.state = snapshot.state;
    next.latest[name] = side.coverageAlias;
  }
  return next;
}

const weaker = (left, right) => {
  if (left === 'unknown' || right === 'unknown') return 'unknown';
  return LEVEL[left] <= LEVEL[right] ? left : right;
};

// Projects the latest attempt of each side into rows a UI can label separately.
// No row ever carries a revocation: absence is 'not observed', never 'revoked'.
export function projectAccess(state) {
  const installationRecord = findRecord(state, 'installation', state.latest.installation);
  const userRecord = findRecord(state, 'user', state.latest.user);
  if (!installationRecord || !userRecord) throw new Error('Both sides need at least one attempt.');
  const byRepo = record => new Map((record.baseline ?? []).map(row => [row.resourceId, row]));
  const pendingByRepo = record => new Map((record.pending ?? []).map(row => [row.resourceId, row]));
  const installation = byRepo(installationRecord);
  const user = byRepo(userRecord);
  const installationPending = pendingByRepo(installationRecord);
  const userPending = pendingByRepo(userRecord);
  const retained = new Set([...installationRecord.retained, ...userRecord.retained]);
  const repos = [...new Set([
    ...installation.keys(), ...user.keys(), ...installationPending.keys(), ...userPending.keys(), ...retained,
  ])].sort();

  // A side with no complete view yet cannot establish that anything is absent from it.
  const installationSettled = installationRecord.lastCompleteAt !== null;
  const userSettled = userRecord.lastCompleteAt !== null;

  const rows = repos.map(repoAlias => {
    const installed = installation.get(repoAlias) ?? null;
    const delegated = user.get(repoAlias) ?? null;
    const pendingOnly = !installed && !delegated && (installationPending.has(repoAlias) || userPending.has(repoAlias));
    const notObserved = retained.has(repoAlias) && !installed && !delegated;
    const unSettledSide = installed && !delegated && !userSettled ? 'user' : delegated && !installed && !installationSettled ? 'installation' : null;
    let effective;
    let presence;
    if (pendingOnly) {
      presence = 'pending_attempt';
      effective = {capability: 'unknown', reason: 'incomplete attempt — not committed, not evidence of access'};
    } else if (unSettledSide) {
      presence = 'pending_attempt';
      effective = {
        capability: 'unknown',
        reason: unSettledSide === 'user'
          ? 'the delegated view has no complete attempt yet — its absence here is not evidence the user lacks access'
          : 'the installation view has no complete attempt yet — its absence here is not evidence the app is missing',
      };
    } else if (notObserved) {
      presence = 'not_observed_retained';
      effective = {capability: 'unknown', reason: 'not observed in the latest complete view — last-known value retained, not proof of revocation'};
    } else if (installed && delegated) {
      presence = 'observed';
      effective = {
        capability: weaker(installed.capability, delegated.capability),
        reason: installed.capability === delegated.capability
          ? 'bounded by both the installation setting and this user\'s access'
          : 'bounded by the weaker of the installation setting and this user\'s access',
      };
    } else if (installed) {
      presence = 'outside_delegated_view';
      effective = {capability: 'unknown', reason: 'outside this user\'s delegated view — an installation setting does not establish their access'};
    } else {
      presence = 'outside_installation';
      effective = {capability: 'unknown', reason: 'outside the installation — this user\'s access does not establish app access'};
    }
    return {
      repoAlias,
      installation: {label: LABELS.installation, capability: installed?.capability ?? 'unknown', evidence: installed ? 'last_complete' : 'none'},
      user: {label: LABELS.user, capability: delegated?.capability ?? 'unknown', evidence: delegated ? 'last_complete' : 'none'},
      effective,
      presence,
      verified: false,
    };
  });

  const userRecords = state.sides.user;
  const coverageChanged = userRecords.length > 1;
  return {
    labels: {...LABELS},
    verified: false,
    evidence: 'self_report',
    subjects: {installation: installationRecord.subjectAlias, user: userRecord.subjectAlias},
    coverage: {
      installation: {coverageAlias: installationRecord.coverageAlias, state: installationRecord.state, lastCompleteAt: installationRecord.lastCompleteAt},
      user: {coverageAlias: userRecord.coverageAlias, state: userRecord.state, lastCompleteAt: userRecord.lastCompleteAt},
      previousUserCoverages: userRecords.filter(record => record.coverageAlias !== userRecord.coverageAlias)
        .map(record => ({coverageAlias: record.coverageAlias, lastCompleteAt: record.lastCompleteAt})),
      coverageChanged,
      complete: installationRecord.state === 'complete' && userRecord.state === 'complete',
    },
    rows,
    summary: {
      established: rows.filter(row => row.presence === 'observed').length,
      outsideDelegatedView: rows.filter(row => row.presence === 'outside_delegated_view').length,
      outsideInstallation: rows.filter(row => row.presence === 'outside_installation').length,
      notObservedRetained: rows.filter(row => row.presence === 'not_observed_retained').length,
      pendingAttempt: rows.filter(row => row.presence === 'pending_attempt').length,
    },
  };
}
