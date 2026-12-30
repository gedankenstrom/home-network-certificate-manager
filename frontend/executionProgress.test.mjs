import test from 'node:test';
import assert from 'node:assert/strict';
import { renewalTimeline } from './src/executionProgress.ts';

const states = (phase, disconnected) => renewalTimeline(phase, disconnected).map(step => step.state);
test('host phases mark only completed steps', () => {
  assert.deepEqual(states('renewing'), ['done', 'done', 'current', 'pending']);
  assert.deepEqual(states('completed'), ['done', 'done', 'done', 'done']);
  assert.deepEqual(states('preparing'), ['current', 'pending', 'pending', 'pending']);
});
test('disconnection and recovery do not imply success', () => {
  assert.deepEqual(states('renewing', true), ['done', 'done', 'unknown', 'pending']);
  assert.deepEqual(states('recovered'), Array(4).fill('unknown'));
  assert.deepEqual(states(undefined), Array(4).fill('pending'));
});

test('start and independent dashboard checks do not claim early success', () => {
  for (const phase of ['approving', 'starting']) assert.deepEqual(states(phase), Array(4).fill('pending'));
  const check = (unconfirmed) => renewalTimeline('completed', false, true, unconfirmed).map(step => step.state);
  assert.deepEqual(check(false), ['done', 'done', 'done', 'current']);
  assert.deepEqual(check(true), ['done', 'done', 'done', 'unknown']);
});
