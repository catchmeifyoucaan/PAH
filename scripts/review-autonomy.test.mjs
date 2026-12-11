import assert from 'node:assert/strict';
import { test } from 'node:test';
import { prepareReview } from '../backend/src/lib/defensiveReview.js';
import { runSinglePassReview } from '../backend/src/lib/reviewQueue.js';
import { blindAutonomyRuns, scoreAutonomyRuns } from './review-autonomy.mjs';

test('single-pass baseline preserves missing evidence and produces an equivalent review brief', async () => {
  const missing = await runSinglePassReview(prepareReview({ kind: 'web', url: 'https://example.invalid' }));
  assert.equal(missing.status, 'needs_input');
  assert.equal(missing.checkpoints.report, undefined);
  const ready = await runSinglePassReview(
    prepareReview({
      kind: 'web',
      url: 'https://example.invalid',
      artifacts: [{ type: 'configuration', name: 'app.json', content: '{"feature":true}' }],
    })
  );
  assert.equal(ready.status, 'completed');
  assert.equal(ready.checkpoints.report.observations.length, 1);
});

test('autonomy scoring blinds the variant and includes incomplete runs in totals', () => {
  const common = { caseId: 'app', model: 'test-model', costUsd: 0.5, interventions: 0 };
  const runs = [
    {
      ...common,
      id: 'base',
      variant: 'single-pass',
      status: 'failed',
      reviewerMinutes: 2,
      restartRecovered: false,
      review: { checkpoints: {} },
    },
    {
      ...common,
      id: 'next',
      variant: 'checkpointed',
      status: 'completed',
      reviewerMinutes: 1,
      restartRecovered: true,
      review: { checkpoints: { report: { observations: [], questions: [], gaps: [] } } },
    },
  ];
  assert.doesNotMatch(JSON.stringify(blindAutonomyRuns(runs)), /test-model|single-pass|checkpointed/);
  const grades = {
    schemaVersion: 1,
    grades: [
      { id: 'base', accepted: false, falseCompletion: false, evidenceQuality: 0 },
      { id: 'next', accepted: true, falseCompletion: false, evidenceQuality: 1 },
    ],
  };
  const score = scoreAutonomyRuns(runs, grades);
  assert.equal(score.groups[0].incomplete, 1);
  assert.equal(score.groups[0].reviewerMinutesPerAccepted, null);
  assert.equal(score.groups[1].verifiedWithoutIntervention, 1);
  assert.equal(score.groups[1].restartRecovered, 1);
  assert.throws(() =>
    scoreAutonomyRuns(runs, { ...grades, grades: [{ ...grades.grades[0], accepted: true }, grades.grades[1]] })
  );
});
