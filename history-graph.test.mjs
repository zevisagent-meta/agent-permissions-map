import test from 'node:test'; import assert from 'node:assert/strict';
import { sealHistory, openHistory, assertMetadataOnly, HISTORY_SCHEMA_VERSION,
  MIN_ITERATIONS, MAX_ITERATIONS, MAX_CIPHERTEXT_B64_LENGTH } from './history-vault.mjs';
import { buildGraph } from './graph.mjs';
import { newLedger, ingestSnapshot, projectLedger } from './evidence-ledger.mjs';

const entry = (x = {}) => ({ at: '2026-01-01T00:00:00Z', agentId: 'agent-a', provider: 'github',
  resourceType: 'repo', resourceId: 'alias-01', capability: 'read', scope: 'selected',
  sourceId: 's1', coverageId: 'c1', ...x });
const hist = { schemaVersion: HISTORY_SCHEMA_VERSION, entries: [entry()] };
const opened = h => ({ schemaVersion: HISTORY_SCHEMA_VERSION,
  entries: h.entries.map(e => ({ ...e, provenance: 'manual_import' })) });

test('vault roundtrip, wrong passphrase and tamper fail', async () => {
  const env = await sealHistory('correct horse', hist);
  assert.equal(env.iterations, MIN_ITERATIONS);
  assert.ok(!JSON.stringify(env).includes('agent-a'));
  assert.deepEqual(await openHistory('correct horse', env), opened(hist));
  await assert.rejects(openHistory('wrong horse!', env));
  await assert.rejects(openHistory('correct horse', { ...env, iterations: MIN_ITERATIONS + 1 }));
  const env2 = await sealHistory('correct horse', hist);
  assert.notEqual(env.iv, env2.iv); assert.notEqual(env.salt, env2.salt);
});

test('vault history is a versioned allowlist; trusted provenance is impossible', async () => {
  assert.deepEqual(assertMetadataOnly(hist), hist);
  // Unknown fields anywhere are rejected, so secrets cannot ride along.
  for (const bad of [
    { entries: [entry()] },                                            // unversioned
    { schemaVersion: 2, entries: [entry()] },                          // wrong version
    { schemaVersion: 1, entries: [entry()], note: 'ghp_' + 'a'.repeat(30) },
    { schemaVersion: 1, entries: [entry({ token: 'x' })] },
    { schemaVersion: 1, entries: [entry({ note: 'hello' })] },
    { schemaVersion: 1, entries: [entry({ verified: true })] },
    { schemaVersion: 1, entries: [entry({ ingestion: 'trusted_provider' })] },
    { schemaVersion: 1, entries: [entry({ provenance: 'trusted_provider' })] },
    { schemaVersion: 1, entries: [entry({ provenance: 'provider' })] },
    { schemaVersion: 1, entries: [entry({ capability: 'everything' })] },
    { schemaVersion: 1, entries: [entry({ agentId: 'a@b.example' })] },
    { schemaVersion: 1, entries: [entry({ at: 'yesterday' })] },
    { schemaVersion: 1, entries: 'nope' },
    { schemaVersion: 1, entries: [{ at: '2026-01-01T00:00:00Z' }] },  // missing required
  ]) assert.throws(() => assertMetadataOnly(bad), /Invalid history/);
  await assert.rejects(sealHistory('correct horse',
    { schemaVersion: 1, entries: [entry({ provenance: 'trusted_provider' })] }), /provenance/);
  await assert.rejects(sealHistory('short', hist), /too short/);
});

// Craft a syntactically valid envelope around arbitrary plaintext, bypassing
// sealHistory, to prove openHistory re-validates what it decrypts.
async function craftEnvelope(plaintextObject, passphrase = 'correct horse') {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const header = { format: 'scopemosaic-history', version: 1, kdf: 'PBKDF2-HMAC-SHA256',
    iterations: MIN_ITERATIONS, cipher: 'AES-256-GCM' };
  const km = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: MIN_ITERATIONS, hash: 'SHA-256' }, km,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(JSON.stringify(header)) },
    key, enc.encode(JSON.stringify(plaintextObject)));
  const b64 = b => btoa(String.fromCharCode(...b));
  return { ...header, salt: b64(salt), iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) };
}

test('imported vault is re-validated after open and never gains trusted provenance', async () => {
  for (const bad of [
    { schemaVersion: 1, entries: [entry({ provenance: 'trusted_provider' })] },
    { schemaVersion: 1, entries: [entry({ verified: true })] },
    { schemaVersion: 1, entries: [entry({ secret: 'x' })] },
    { entries: [entry()] },
  ]) await assert.rejects(openHistory('correct horse', await craftEnvelope(bad)), /Invalid history/);
  // Even a provider-evidence claim opens as manual_import provenance only.
  const env = await craftEnvelope({ schemaVersion: 1,
    entries: [entry({ evidenceKind: 'provider', status: 'granted' })] });
  const out = await openHistory('correct horse', env);
  assert.equal(out.entries[0].provenance, 'manual_import');
  assert.ok(!('verified' in out.entries[0]) && !('ingestion' in out.entries[0]));
});

test('vault rejects bad envelope headers before KDF/decrypt', async () => {
  const env = await sealHistory('correct horse', hist);
  const b64len = n => btoa(String.fromCharCode(...new Uint8Array(n)));
  const badEnvelopes = [
    null, [], 'envelope',
    { ...env, format: 'other' }, { ...env, version: 2 },
    { ...env, kdf: 'PBKDF2-HMAC-SHA1' }, { ...env, cipher: 'AES-128-GCM' },
    { ...env, iterations: 1 }, { ...env, iterations: MIN_ITERATIONS - 1 },
    { ...env, iterations: MAX_ITERATIONS + 1 }, { ...env, iterations: 600_000.5 },
    { ...env, iterations: '600000' }, { ...env, iterations: Number.MAX_SAFE_INTEGER },
    { ...env, salt: b64len(15) }, { ...env, salt: b64len(17) }, { ...env, salt: 'not b64!' },
    { ...env, iv: b64len(11) }, { ...env, iv: b64len(16) }, { ...env, iv: env.iv.slice(0, -1) },
    { ...env, ciphertext: '' }, { ...env, ciphertext: b64len(16) },
    { ...env, ciphertext: 'A'.repeat(MAX_CIPHERTEXT_B64_LENGTH + 4) },
    { ...env, ciphertext: env.ciphertext.replace(/.$/, '!') },
    { ...env, provenance: 'trusted_provider' },           // extra field
    Object.fromEntries(Object.entries(env).filter(([k]) => k !== 'salt')), // missing field
  ];
  for (const bad of badEnvelopes)
    await assert.rejects(openHistory('correct horse', bad), /Invalid envelope/);
  await assert.rejects(sealHistory('correct horse', hist, { iterations: 1000 }), /iterations/);
});

test('vault roundtrips a large history (6000 rows, chunked base64)', async () => {
  const big = { schemaVersion: HISTORY_SCHEMA_VERSION,
    entries: Array.from({ length: 6000 }, (_, i) => entry({ resourceId: 'alias-' + i })) };
  const env = await sealHistory('correct horse', big);
  assert.ok(env.ciphertext.length > 500_000);
  assert.deepEqual(await openHistory('correct horse', env), opened(big));
});

test('graph: verified fresh edge current, manual/pending never', () => {
  const t = '2026-01-01T00:00:00Z';
  const row = { agentId: 'agent-a', provider: 'gmail', resourceType: 'mailbox', resourceId: 'main', capability: 'read', scope: 'selected', sensitivity: 'sensitive', destination: 'internal', evidenceKind: 'provider', observedAt: t, expiresAt: null, status: 'granted', sourceId: 's1' };
  const snap = { schemaVersion: 1, sourceId: 's1', evidenceKind: 'provider', coverageId: 'c1', collectedAt: t, state: 'complete', observations: [row] };
  let l = ingestSnapshot(newLedger(), snap, { ingestion: 'trusted_provider' });
  l = ingestSnapshot(l, { ...snap, sourceId: 's2', coverageId: 'c2', collectedAt: '2026-01-01T01:00:00Z', observations: [{ ...row, sourceId: 's2', resourceId: 'other' }] });
  const g = buildGraph(projectLedger(l, '2026-01-01T02:00:00Z'));
  assert.equal(g.edges.length, 2);
  assert.equal(g.edges.filter(e => e.currentVerified).length, 1);
  assert.ok(g.nodes.some(n => n.kind === 'agent'));
});

test('graph: org vs repo with same provider/id are separate resources; edges keep source/coverage', () => {
  const t = '2026-01-01T00:00:00Z';
  const row = (x = {}) => ({ agentId: 'agent-a', provider: 'github', resourceType: 'repo',
    resourceId: 'alias-01', capability: 'read', scope: 'selected', sensitivity: 'internal',
    destination: 'internal', evidenceKind: 'provider', observedAt: t, expiresAt: null,
    status: 'granted', sourceId: 's1', ...x });
  const snap = (x = {}) => ({ schemaVersion: 1, sourceId: 's1', evidenceKind: 'provider',
    coverageId: 'c1', collectedAt: t, state: 'complete',
    observations: [row(), row({ resourceType: 'org' })], ...x });
  let l = ingestSnapshot(newLedger(), snap(), { ingestion: 'trusted_provider' });
  // Same repo resource reported again from another source/coverage (manual).
  l = ingestSnapshot(l, snap({ sourceId: 's2', coverageId: 'c2', collectedAt: '2026-01-01T01:00:00Z',
    observations: [row({ sourceId: 's2', observedAt: '2026-01-01T01:00:00Z' })] }));
  const g = buildGraph(projectLedger(l, '2026-01-01T02:00:00Z'));
  const resources = g.nodes.filter(n => n.kind === 'resource');
  assert.equal(resources.length, 2);
  assert.deepEqual(resources.map(n => n.resourceType).sort(), ['org', 'repo']);
  assert.ok(resources.every(n => n.provider === 'github' && n.resourceId === 'alias-01'));
  assert.notEqual(resources[0].id, resources[1].id);
  assert.equal(g.edges.length, 3);
  const repoEdges = g.edges.filter(e => e.resourceType === 'repo');
  assert.equal(new Set(repoEdges.map(e => e.to)).size, 1); // one repo node
  assert.deepEqual(repoEdges.map(e => [e.sourceId, e.coverageId]).sort(),
    [['s1', 'c1'], ['s2', 'c2']]);                          // evidence kept apart
  assert.equal(g.edges.filter(e => e.currentVerified).length, 2); // trusted org+repo only
});
