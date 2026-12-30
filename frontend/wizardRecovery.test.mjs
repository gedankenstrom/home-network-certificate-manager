import test from 'node:test';
import assert from 'node:assert/strict';
import { wizardRecovery } from './src/caWizardProgress.ts';

const hash = 'a'.repeat(64);
const other = 'b'.repeat(64);
const saved = { mode: 'full', step: 5, planHash: hash };

test('browser history does not prove a start', () => {
  assert.equal(wizardRecovery(saved, { phase: 'idle' }), 'unconfirmed');
  assert.equal(wizardRecovery(saved, { phase: 'renewing', plan_sha256: other }), 'unconfirmed');
  assert.equal(wizardRecovery({ ...saved, planHash: undefined }, { phase: 'renewing', plan_sha256: hash }), 'unconfirmed');
});
test('only the matching host plan can be resumed or displayed as finished', () => {
  for (const phase of ['preparing', 'ready', 'switching', 'renewing', 'verifying', 'recovering'])
    assert.equal(wizardRecovery(saved, { phase, plan_sha256: hash }), 'running');
  for (const phase of ['completed', 'recovered', 'failed'])
    assert.equal(wizardRecovery(saved, { phase, plan_sha256: hash }), 'finished');
});
test('outages preserve uncertainty and drafts remain drafts', () => {
  assert.equal(wizardRecovery(saved, null), 'unknown');
  assert.equal(wizardRecovery(saved, { phase: 'unavailable' }), 'unknown');
  assert.equal(wizardRecovery({ ...saved, step: 2 }, null), 'draft');
  assert.equal(wizardRecovery(null, { phase: 'idle' }), 'none');
});
