import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { prepareReview } from '../backend/src/lib/defensiveReview.js';
import { runSinglePassReview } from '../backend/src/lib/reviewQueue.js';

const VARIANTS = ['single-pass', 'checkpointed'];
const count = (value) => Number.isSafeInteger(value) && value >= 0;
const amount = (value) => Number.isFinite(value) && value >= 0;
const digest = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex');

async function load(path) {
  return JSON.parse((await readFile(path, 'utf8')).replace(/^\uFEFF/, ''));
}

function check(ok, message) {
  if (!ok) throw new Error(message);
}

export async function loadAutonomyPairs(path) {
  const manifest = await load(path);
  check(
    manifest.schemaVersion === 1 && Array.isArray(manifest.pairs) && manifest.pairs.length,
    'Provide a version 1 manifest with paired runs.'
  );
  const unique = new Set();
  const runs = [];
  for (const pair of manifest.pairs) {
    check(
      typeof pair.caseId === 'string' && pair.caseId.trim() && typeof pair.model === 'string' && pair.model.trim(),
      'Each pair needs a case ID and model.'
    );
    check(
      amount(pair.budgetUsd) && amount(pair.expertMinutes),
      'Each pair needs a shared dollar budget and expert minutes.'
    );
    const key = JSON.stringify([pair.caseId, pair.model]);
    check(!unique.has(key), 'Each model/case pair must be unique.');
    unique.add(key);
    const loaded = [];
    for (const variant of VARIANTS) {
      const entry = pair[variant];
      check(entry && typeof entry.file === 'string', `${pair.caseId} is missing a ${variant} export.`);
      check(
        amount(entry.costUsd) &&
          amount(entry.reviewerMinutes) &&
          count(entry.interventions) &&
          [null, true, false].includes(entry.restartRecovered),
        `Record cost, reviewer minutes, interventions and restart result for ${pair.caseId} ${variant}.`
      );
      const { review, schemaVersion } = await load(resolve(dirname(path), entry.file));
      check(
        schemaVersion === 1 &&
          review?.checkpoints &&
          review.id &&
          ['completed', 'failed', 'paused', 'needs_input', 'cancelled'].includes(review.status),
        'Use a settled review export.'
      );
      check((review.model ?? 'local') === pair.model, `The export model does not match ${pair.model}.`);
      check(entry.costUsd <= pair.budgetUsd, `${pair.caseId} ${variant} exceeded the declared paired dollar budget.`);
      loaded.push({
        ...entry,
        status: review.status,
        caseId: pair.caseId,
        model: pair.model,
        expertMinutes: pair.expertMinutes,
        variant,
        id: digest([key, variant, review.id]).slice(0, 20),
        review,
      });
    }
    const [baseline, candidate] = loaded.map(({ review }) => review);
    check(baseline.id !== candidate.id, 'Supply distinct runs for each variant.');
    const identity = (review) =>
      digest([
        review.kind,
        review.target,
        review.modelProvider,
        review.budgetSeconds,
        review.budgetTokens,
        review.artifacts.map(({ type, sha256 }) => [type, sha256]).sort(),
      ]);
    check(
      identity(baseline) === identity(candidate),
      `${pair.caseId} has mismatched inputs, providers, or execution budgets.`
    );
    if (baseline.kind === 'repository') {
      const revisions = loaded.map(({ review }) => review.checkpoints.inventory?.revision ?? review.target.ref);
      check(
        /^[a-f\d]{40}([a-f\d]{24})?$/i.test(revisions[0] || '') && revisions[0] === revisions[1],
        `Pin the same checkout for both runs of ${pair.caseId}.`
      );
    }
    runs.push(...loaded);
  }
  return runs;
}

export function blindAutonomyRuns(runs) {
  return runs
    .map(({ id, caseId, status, review }) => {
      const checkpoint = review.checkpoints.report ?? review.checkpoints.evidence ?? review.checkpoints.review;
      const inventory = review.checkpoints.inventory;
      const labels = new Map((inventory?.evidence ?? []).map(({ id: key, name, path }) => [key, path ?? name]));
      const publicNotes = (items = []) =>
        items.map(({ text, evidenceIds }) => ({ text, evidence: evidenceIds.map((key) => labels.get(key) ?? key) }));
      return {
        id,
        caseId,
        status,
        observations: publicNotes(checkpoint?.observations),
        questions: publicNotes(checkpoint?.questions),
        gaps: checkpoint?.gaps ?? inventory?.gaps ?? [],
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));
}

export function scoreAutonomyRuns(runs, grading) {
  check(grading.schemaVersion === 1 && Array.isArray(grading.grades), 'Provide a version 1 grades array.');
  const rows = new Map(grading.grades.map((grade) => [grade.id, grade]));
  check(rows.size === grading.grades.length && rows.size === runs.length, 'Grade each blinded run exactly once.');
  const measured = runs.map((run) => {
    const grade = rows.get(run.id);
    check(
      grade &&
        typeof grade.accepted === 'boolean' &&
        typeof grade.falseCompletion === 'boolean' &&
        amount(grade.evidenceQuality) &&
        grade.evidenceQuality <= 1,
      `Grade acceptance, false completion, and evidence quality (0–1) for ${run.id}.`
    );
    check(
      !(grade.accepted && (grade.falseCompletion || run.status !== 'completed')) &&
        !(grade.falseCompletion && run.status !== 'completed'),
      `Inconsistent completion grade for ${run.id}.`
    );
    const { accepted, falseCompletion, evidenceQuality } = grade;
    return { ...run, accepted, falseCompletion, evidenceQuality };
  });
  const divide = (value, denominator) => (denominator ? value / denominator : null);
  const groups = [];
  for (const model of new Set(runs.map((run) => run.model))) {
    for (const variant of VARIANTS) {
      const items = measured.filter((row) => row.model === model && row.variant === variant);
      const sum = (field) => items.reduce((total, row) => total + row[field], 0);
      const accepted = items.filter((row) => row.accepted).length;
      groups.push({
        model,
        variant,
        cases: items.length,
        accepted,
        verifiedWithoutIntervention: items.filter((row) => row.accepted && row.interventions === 0).length,
        incomplete: items.filter((row) => row.status !== 'completed').length,
        falseCompletion: items.filter((row) => row.falseCompletion).length,
        reviewerMinutesPerAccepted: divide(sum('reviewerMinutes'), accepted),
        costUsdPerAccepted: divide(sum('costUsd'), accepted),
        evidenceQualityMean: divide(sum('evidenceQuality'), items.length),
        restartAttempts: items.filter((row) => row.restartRecovered !== null).length,
        restartRecovered: items.filter((row) => row.restartRecovered === true).length,
      });
    }
  }
  const comparisons = [...new Set(runs.map((run) => run.model))].map((model) => {
    const [baseline, candidate] = groups.filter((group) => group.model === model);
    const baseMinutes = baseline.reviewerMinutesPerAccepted;
    const candidateMinutes = candidate.reviewerMinutesPerAccepted;
    return {
      model,
      reviewerEfficiencyFactor: baseMinutes !== null && candidateMinutes > 0 ? baseMinutes / candidateMinutes : null,
      verifiedCompletionRateDifference:
        candidate.verifiedWithoutIntervention / candidate.cases - baseline.verifiedWithoutIntervention / baseline.cases,
    };
  });
  return { schemaVersion: 1, groups, comparisons };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const [command, file, grades, extra] = process.argv.slice(2);
    check(
      file && !extra && ((['baseline', 'blind'].includes(command) && !grades) || (command === 'score' && grades)),
      'Usage: node scripts/review-autonomy.mjs baseline <target.json> | blind <pairs.json> | score <pairs.json> <grades.json>'
    );
    let result;
    if (command === 'baseline')
      result = { schemaVersion: 1, review: await runSinglePassReview(prepareReview(await load(file))) };
    else {
      const runs = await loadAutonomyPairs(file);
      result =
        command === 'blind'
          ? { schemaVersion: 1, runs: blindAutonomyRuns(runs) }
          : scoreAutonomyRuns(runs, await load(grades));
    }
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
