import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const VARIANTS = ['baseline', 'candidate'];
const RUN_STATUSES = ['completed', 'partial', 'failed'];
const VERDICTS = ['accepted', 'rejected', 'unresolved', 'unreviewed'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational', 'unknown'];
const PINNED_REVISION = /^(?:[a-f\d]{40}|[a-f\d]{64})$/i;

function requireValue(condition, field, message) {
  if (!condition) throw new Error(`${field} ${message}`);
}

function requireObject(value, field) {
  requireValue(value && typeof value === 'object' && !Array.isArray(value), field, 'must be an object.');
}

function requireText(value, field) {
  requireValue(
    typeof value === 'string' && value.trim() && value === value.trim(),
    field,
    'must be nonempty text without surrounding whitespace.'
  );
}

function requireNumber(value, field) {
  requireValue(Number.isFinite(value) && value >= 0, field, 'must be a finite, nonnegative number.');
}

function requireChoice(value, choices, field) {
  requireValue(choices.includes(value), field, `must be one of ${choices.join(', ')}.`);
}

function remember(set, id, field) {
  requireText(id, field);
  requireValue(!set.has(id), field, 'must be unique within its scope.');
  set.add(id);
}

function validateRun(run, field, labelIds) {
  requireObject(run, field);
  requireText(run.id, `${field}.id`);
  if (run.reviewExport !== undefined) requireText(run.reviewExport, `${field}.reviewExport`);
  requireChoice(run.status, RUN_STATUSES, `${field}.status`);
  for (const key of ['reviewerMinutes', 'setupMinutes', 'elapsedSeconds', 'runnerMinutes', 'costUsd']) {
    requireNumber(run[key], `${field}.${key}`);
  }
  if (run.firstActionableSeconds !== null) requireNumber(run.firstActionableSeconds, `${field}.firstActionableSeconds`);
  requireValue(Array.isArray(run.findings), `${field}.findings`, 'must be an array.');

  const rootIds = new Set();
  const rowIds = new Set();
  const detectedLabels = new Set();
  for (const [index, finding] of run.findings.entries()) {
    const entry = `${field}.findings[${index}]`;
    requireObject(finding, entry);
    remember(rootIds, finding.id, `${entry}.id`);
    requireChoice(finding.verdict, VERDICTS, `${entry}.verdict`);
    requireValue(
      Array.isArray(finding.rowIds) && finding.rowIds.length > 0,
      `${entry}.rowIds`,
      'must contain at least one presented row ID.'
    );
    for (const rowId of finding.rowIds) remember(rowIds, rowId, `${entry}.rowIds`);
    if (finding.labelId !== undefined) {
      requireValue(
        finding.verdict === 'accepted' && labelIds.has(finding.labelId),
        `${entry}.labelId`,
        'must reference a case label on an accepted finding.'
      );
      remember(detectedLabels, finding.labelId, `${entry}.labelId`);
    }
  }

  const hasAccepted = run.findings.some(({ verdict }) => verdict === 'accepted');
  requireValue(
    !hasAccepted || run.reviewerMinutes > 0,
    `${field}.reviewerMinutes`,
    'must be positive when a finding was accepted.'
  );
  requireValue(
    hasAccepted || run.firstActionableSeconds === null,
    `${field}.firstActionableSeconds`,
    'must be null when no findings were accepted.'
  );
  return detectedLabels;
}

function validateBenchmark(input) {
  requireObject(input, 'Input');
  requireValue(input.schemaVersion === 1, 'schemaVersion', 'must be 1.');
  const { cohort, variants, cases } = input;
  requireObject(cohort, 'cohort');
  requireText(cohort.id, 'cohort.id');
  requireChoice(cohort.split, ['calibration', 'holdout'], 'cohort.split');
  requireChoice(cohort.dataset, ['synthetic', 'maintained'], 'cohort.dataset');
  requireChoice(cohort.scanMode, ['full', 'diff'], 'cohort.scanMode');
  requireObject(variants, 'variants');
  for (const variant of VARIANTS) requireText(variants[variant], `variants.${variant}`);
  requireValue(variants.baseline !== variants.candidate, 'variants', 'must identify two distinct configurations.');
  requireValue(Array.isArray(cases) && cases.length > 0, 'cases', 'must be a nonempty array.');

  const caseIds = new Set();
  return cases.map((entry, index) => {
    const field = `cases[${index}]`;
    requireObject(entry, field);
    remember(caseIds, entry.id, `${field}.id`);
    requireText(entry.repository, `${field}.repository`);
    requireText(entry.revision, `${field}.revision`);
    requireValue(PINNED_REVISION.test(entry.revision), `${field}.revision`, 'must be a full Git revision.');
    if (cohort.scanMode === 'diff') {
      requireText(entry.baseRevision, `${field}.baseRevision`);
      requireValue(PINNED_REVISION.test(entry.baseRevision), `${field}.baseRevision`, 'must be a full Git revision.');
      requireValue(
        entry.baseRevision.toLowerCase() !== entry.revision.toLowerCase(),
        `${field}.baseRevision`,
        'must differ from revision.'
      );
    }
    requireObject(entry.budget, `${field}.budget`);
    requireNumber(entry.budget.maxCostUsd, `${field}.budget.maxCostUsd`);
    requireNumber(entry.budget.maxElapsedSeconds, `${field}.budget.maxElapsedSeconds`);
    requireValue(Array.isArray(entry.labels), `${field}.labels`, 'must be an array.');
    const labelIds = new Set();
    for (const label of entry.labels) {
      requireObject(label, `${field}.labels`);
      remember(labelIds, label.id, `${field}.labels.id`);
      requireChoice(label.severity, SEVERITIES, `${field}.labels.severity`);
    }
    const detected = Object.fromEntries(
      VARIANTS.map((variant) => [variant, validateRun(entry[variant], `${field}.${variant}`, labelIds)])
    );
    return { entry, detected };
  });
}

function divide(total, denominator) {
  return denominator > 0 ? total / denominator : null;
}

function latency(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  if (!sorted.length) return { samples: 0, median: null, p90: null };
  return {
    samples: sorted.length,
    median: sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2,
    p90: sorted[Math.ceil(sorted.length * 0.9) - 1],
  };
}

function summarize(cases) {
  const totals = {
    runs: cases.length,
    ...Object.fromEntries(RUN_STATUSES.map((status) => [status, 0])),
    ...Object.fromEntries(VERDICTS.map((verdict) => [verdict, 0])),
    presentedRows: 0,
    duplicateRows: 0,
    labeledRoots: 0,
    detectedRoots: 0,
    budgetExceeded: 0,
    reviewerMinutes: 0,
    setupMinutes: 0,
    runnerMinutes: 0,
    costUsd: 0,
  };
  const highSeverityMisses = [];
  for (const item of cases) {
    const { caseId, run, labels, detected, budget } = item;
    totals[run.status] += 1;
    totals.reviewerMinutes += run.reviewerMinutes;
    totals.setupMinutes += run.setupMinutes;
    totals.runnerMinutes += run.runnerMinutes;
    totals.costUsd += run.costUsd;
    totals.labeledRoots += labels.length;
    totals.detectedRoots += detected.size;
    if (run.costUsd > budget.maxCostUsd || run.elapsedSeconds > budget.maxElapsedSeconds) totals.budgetExceeded += 1;
    for (const finding of run.findings) {
      totals[finding.verdict] += 1;
      totals.presentedRows += finding.rowIds.length;
      totals.duplicateRows += finding.rowIds.length - 1;
    }
    for (const { id, severity } of labels) {
      if (['critical', 'high'].includes(severity) && !detected.has(id))
        highSeverityMisses.push({ caseId, labelId: id, severity });
    }
  }

  const adjudicated = totals.accepted + totals.rejected;
  const distinct = adjudicated + totals.unresolved + totals.unreviewed;
  return {
    ...totals,
    reviewerMinutesPerAccepted: divide(totals.reviewerMinutes, totals.accepted),
    actionablePrecision: divide(totals.accepted, adjudicated),
    conservativePrecision: divide(totals.accepted, distinct),
    unresolvedFraction: divide(totals.unresolved, distinct),
    unreviewedFraction: divide(totals.unreviewed, distinct),
    labeledRecall: divide(totals.detectedRoots, totals.labeledRoots),
    duplicateWorkload: divide(totals.duplicateRows, totals.presentedRows),
    costUsdPerAccepted: divide(totals.costUsd, totals.accepted),
    elapsedSeconds: latency(cases.map(({ run }) => run.elapsedSeconds)),
    firstActionableSeconds: latency(
      cases.flatMap(({ run }) => (run.firstActionableSeconds === null ? [] : [run.firstActionableSeconds]))
    ),
    highSeverityMisses,
  };
}

export function scoreReviewBenchmark(input) {
  const cases = validateBenchmark(input);
  const results = Object.fromEntries(
    VARIANTS.map((variant) => [
      variant,
      summarize(
        cases.map(({ entry, detected }) => ({
          caseId: entry.id,
          run: entry[variant],
          labels: entry.labels,
          detected: detected[variant],
          budget: entry.budget,
        }))
      ),
    ])
  );
  const { baseline, candidate } = results;
  const efficiencyFactor =
    baseline.reviewerMinutesPerAccepted === null
      ? null
      : divide(baseline.reviewerMinutesPerAccepted, candidate.reviewerMinutesPerAccepted);
  const recallDifference =
    baseline.labeledRecall === null || candidate.labeledRecall === null
      ? null
      : candidate.labeledRecall - baseline.labeledRecall;

  return {
    schemaVersion: 1,
    cohort: input.cohort,
    variants: input.variants,
    ...results,
    comparison: {
      efficiencyFactor,
      recallDifference,
      proposedGates: {
        reviewerEfficiency: efficiencyFactor === null ? null : efficiencyFactor >= 10,
        actionablePrecision:
          baseline.actionablePrecision === null || candidate.actionablePrecision === null
            ? null
            : candidate.actionablePrecision >= Math.max(baseline.actionablePrecision, 0.85),
        labeledRecall: recallDifference === null ? null : recallDifference >= -0.05 - Number.EPSILON,
        costPerAccepted:
          baseline.costUsdPerAccepted === null || candidate.costUsdPerAccepted === null
            ? null
            : candidate.costUsdPerAccepted <= baseline.costUsdPerAccepted,
        elapsedP90: candidate.elapsedSeconds.p90 <= baseline.elapsedSeconds.p90,
        matchedBudget: baseline.budgetExceeded === 0 && candidate.budgetExceeded === 0,
      },
    },
    cases: cases.map(({ entry, detected }) => ({
      id: entry.id,
      repository: entry.repository,
      revision: entry.revision,
      ...(entry.baseRevision && { baseRevision: entry.baseRevision }),
      ...Object.fromEntries(
        VARIANTS.map((variant) => {
          const run = entry[variant];
          return [
            variant,
            {
              id: run.id,
              status: run.status,
              reviewerMinutes: run.reviewerMinutes,
              accepted: run.findings.filter(({ verdict }) => verdict === 'accepted').length,
              detectedLabels: detected[variant].size,
              costUsd: run.costUsd,
            },
          ];
        })
      ),
    })),
  };
}

export function verifyReviewExport(entry, variant, artifact) {
  const run = entry[variant];
  const field = `${entry.id}.${variant}.reviewExport`;
  requireObject(artifact, field);
  requireValue(artifact.schemaVersion === 1, field, 'must use review export schema 1.');
  requireObject(artifact.scan, `${field}.scan`);
  requireValue(artifact.scan.id === run.id, `${field}.scan.id`, 'must match the benchmark run ID.');
  requireValue(
    artifact.scan.repoFull === entry.repository,
    `${field}.scan.repoFull`,
    'must match the case repository.'
  );
  requireValue(
    run.status !== 'completed' || artifact.scan.status === 'completed',
    `${field}.scan.status`,
    'must report completion for a completed benchmark run.'
  );
  requireValue(Array.isArray(artifact.findings), `${field}.findings`, 'must be an array.');

  const benchmarkRows = new Set(run.findings.flatMap(({ rowIds }) => rowIds));
  const exportedRows = new Set();
  for (const finding of artifact.findings) {
    requireObject(finding, `${field}.findings`);
    remember(exportedRows, finding.id, `${field}.findings.id`);
    requireValue(benchmarkRows.has(finding.id), `${field}.findings.id`, 'contains a row omitted by the benchmark.');
    requireValue(
      typeof finding.checkoutRevision === 'string' &&
        finding.checkoutRevision.toLowerCase() === entry.revision.toLowerCase(),
      `${field}.findings.checkoutRevision`,
      'must match the pinned case revision.'
    );
  }
  requireValue(exportedRows.size === benchmarkRows.size, `${field}.findings`, 'is missing one or more benchmark rows.');
  if (!exportedRows.size) {
    requireValue(
      typeof artifact.scan.commitSha === 'string' &&
        artifact.scan.commitSha.toLowerCase() === entry.revision.toLowerCase(),
      `${field}.scan.commitSha`,
      'must be pinned when the export has no findings with checkout metadata.'
    );
  }
  return { rows: exportedRows.size, revisionBasis: exportedRows.size ? 'recorded_checkout' : 'requested_revision' };
}

function parseJson(input) {
  return JSON.parse(input.toString('utf8').replace(/^\uFEFF/, ''));
}

function sha256(input) {
  return createHash('sha256').update(input).digest('hex');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    requireValue(process.argv.length === 3, 'Usage:', 'node scripts/review-benchmark.mjs <paired-review.json>');
    const path = resolve(process.argv[2]);
    const inputBytes = await readFile(path);
    const input = parseJson(inputBytes);
    const result = scoreReviewBenchmark(input);
    const evidence = [];
    for (const entry of input.cases) {
      for (const variant of VARIANTS) {
        const reference = entry[variant].reviewExport;
        if (!reference) continue;
        const bytes = await readFile(resolve(dirname(path), reference));
        evidence.push({
          caseId: entry.id,
          variant,
          sha256: sha256(bytes),
          ...verifyReviewExport(entry, variant, parseJson(bytes)),
        });
      }
    }
    console.log(JSON.stringify({ inputSha256: sha256(inputBytes), ...result, evidence }, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
