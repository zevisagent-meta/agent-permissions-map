import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {validateSnapshot, reconcile, detectCombinations} from './core.mjs';

const html = readFileSync(new URL('./index.html', import.meta.url), 'utf8');
const v1 = JSON.parse(readFileSync(new URL('./examples/demo-snapshot.json', import.meta.url), 'utf8'));
const v2 = JSON.parse(readFileSync(new URL('./examples/demo-snapshot-v2.json', import.meta.url), 'utf8'));

test('UI renders imported data as text only (acceptance G)', () => {
  assert.ok(!html.includes('innerHTML'), 'index.html must not use innerHTML');
  assert.ok(html.includes('textContent'));
});

test('UI fits a 360px phone without horizontal overflow (acceptance H)', () => {
  assert.ok(html.includes('minmax(min(260px,100%),1fr)'));
  assert.ok(html.includes('box-sizing:border-box'));
});

test('demo fixtures validate and show the critical combination (acceptance A+B)', () => {
  validateSnapshot(v1); validateSnapshot(v2);
  const alerts = detectCombinations(v1.observations,v1.collectedAt);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].severity, 'critical');
});

test('v2 import shows scope widened and not-observed, never revoked (acceptance D+F)', () => {
  const r = reconcile(v1, v2);
  const types = r.changes.map(c => c.type).sort();
  assert.deepEqual(types, ['not_observed', 'scope_widened']);
});

test('failed scan after v1 retains baseline and last success (acceptance D+E)', () => {
  const r = reconcile(v1, {...v1, state: 'error', collectedAt: '2026-12-24T00:00:00.000Z', observations: []});
  assert.deepEqual(r.baseline, v1);
  assert.equal(r.lastSuccessfulAt, v1.collectedAt);
  assert.deepEqual(r.changes, []);
});
