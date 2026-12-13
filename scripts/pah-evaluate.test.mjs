import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluatePahRuns } from './pah-evaluate.mjs';
const run = {
  status: 'completed',
  confirmedLabels: ['expected'],
  modelSettings: { model: 'fixture' },
  costUsd: 1,
  elapsedSeconds: 1,
};
function fixture() {
  return {
    cases: [
      {
        id: 'fixture',
        labels: ['expected'],
        budget: { maxCostUsd: 2, maxElapsedSeconds: 2 },
        baseline: [run, run, run],
        candidate: [run, run, run],
      },
    ],
  };
}
test('equal measured outcomes pass the comparison', () => assert.equal(evaluatePahRuns(fixture()).accepted, true));
test('missing runs cannot pass acceptance', () => {
  const input = fixture();
  input.cases[0].candidate = [run];
  assert.throws(() => evaluatePahRuns(input), /three/);
});
test('precision regression fails acceptance', () => {
  const input = fixture();
  input.cases[0].candidate = Array(3).fill({ ...run, confirmedLabels: ['expected', 'false-positive'] });
  assert.equal(evaluatePahRuns(input).accepted, false);
});
