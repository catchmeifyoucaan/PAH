import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assessmentView, snapshotAssessmentResources } from '../src/lib/pahAssessment.js';

test('legacy false flags remain unknown without gate evidence', () => {
  const view = assessmentView({ reportable: false });
  assert.equal(view.gates.reportability.status, 'unknown');
  assert.equal(view.verificationOutcome, 'unknown');
});

test('snapshot survives serialization and isolates later resource edits', () => {
  const workflow = { id: 1n, name: 'evaluation' };
  const snapshot = snapshotAssessmentResources({
    workflow,
    steps: [],
    skills: [],
    postScripts: [],
    rankers: [],
    settings: {},
  });
  workflow.name = 'changed';
  assert.equal(snapshot.workflow.name, 'evaluation');
  assert.equal(snapshot.workflow.id, '1');
  assert.match(snapshot.sha256, /^[a-f0-9]{64}$/);
  assert.doesNotThrow(() => JSON.stringify(snapshot));
});

test('out-of-order gates are rejected before scan creation', async () => {
  const { validateEvaluationGateOrder } = await import('../src/lib/pahAssessment.js');
  assert.throws(
    () =>
      validateEvaluationGateOrder([
        { name: 'PAH Judge v2 evaluation' },
        { name: 'pah-gate25-production-exploitability v2 evaluation' },
      ]),
    /order/
  );
});
