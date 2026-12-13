import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export function evaluatePahRuns(input) {
  const requiredVariants = ['baseline', 'candidate'];
  if (!Array.isArray(input.cases) || !input.cases.length) throw new Error('Evaluation cases are required.');
  const totals = Object.fromEntries(
    requiredVariants.map((v) => [
      v,
      {
        tp: 0,
        fp: 0,
        fn: 0,
        costUsd: 0,
        elapsedSeconds: 0,
        severityMatches: 0,
        severityCompared: 0,
        reproducibility: [],
      },
    ])
  );
  const failures = [];
  for (const fixture of input.cases) {
    const labels = new Set(fixture.labels);
    for (const variant of requiredVariants) {
      const runs = fixture[variant];
      const labelSeverity = new Map((fixture.severityLabels || []).map(({ id, severity }) => [id, severity]));
      if (!Array.isArray(runs) || runs.length !== 3)
        throw new Error(`${fixture.id} requires exactly three ${variant} runs.`);
      const runSignatures = [];
      for (let i = 0; i < 3; i++) {
        const run = runs[i];
        if (run.status !== 'completed') failures.push(`${fixture.id}/${variant}/${i} incomplete`);
        if (
          !Number.isFinite(run.costUsd) ||
          run.costUsd < 0 ||
          !Number.isFinite(run.elapsedSeconds) ||
          run.elapsedSeconds < 0
        ) {
          throw new Error('Cost and elapsed time must be nonnegative numbers.');
        }
        if (run.costUsd > fixture.budget.maxCostUsd || run.elapsedSeconds > fixture.budget.maxElapsedSeconds) {
          failures.push(`${fixture.id}/${variant}/${i} exceeded budget`);
        }
        if (!Array.isArray(run.confirmedLabels) || run.confirmedLabels.some((id) => typeof id !== 'string')) {
          throw new Error('confirmedLabels must be an array of label IDs.');
        }
        const findings = new Set(run.confirmedLabels);
        const total = totals[variant];
        total.tp += [...findings].filter((id) => labels.has(id)).length;
        total.fp += [...findings].filter((id) => !labels.has(id)).length;
        total.fn += [...labels].filter((id) => !findings.has(id)).length;
        total.costUsd += run.costUsd;
        total.elapsedSeconds += run.elapsedSeconds;
        for (const item of run.severityDecisions || []) {
          if (!labelSeverity.has(item.id)) continue;
          total.severityCompared++;
          if (labelSeverity.get(item.id) === item.severity) total.severityMatches++;
        }
        runSignatures.push([...findings].sort().join('\0'));
      }
      totals[variant].reproducibility.push(new Set(runSignatures).size === 1 ? 1 : 0);
    }
    for (let i = 0; i < 3; i++) {
      if (JSON.stringify(fixture.baseline[i].modelSettings) !== JSON.stringify(fixture.candidate[i].modelSettings)) {
        failures.push(`${fixture.id}/${i} model settings differ`);
      }
    }
  }
  for (const metrics of Object.values(totals)) {
    metrics.precision = metrics.tp + metrics.fp ? metrics.tp / (metrics.tp + metrics.fp) : null;
    metrics.recall = metrics.tp + metrics.fn ? metrics.tp / (metrics.tp + metrics.fn) : null;
    metrics.falsePositiveRate = metrics.tp + metrics.fp ? metrics.fp / (metrics.tp + metrics.fp) : null;
    metrics.severityAgreement = metrics.severityCompared ? metrics.severityMatches / metrics.severityCompared : null;
    metrics.repeatability = metrics.reproducibility.length
      ? new Set(metrics.reproducibility).size === 1
        ? 1
        : 0
      : null;
    delete metrics.reproducibility;
  }
  for (const metric of ['precision', 'recall']) {
    if (totals.baseline[metric] === null || totals.candidate[metric] === null)
      failures.push(`${metric} is not measurable`);
    else if (totals.candidate[metric] < totals.baseline[metric]) failures.push(`${metric} regressed`);
  }
  return { totals, failures, accepted: failures.length === 0 };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = evaluatePahRuns(JSON.parse(readFileSync(process.argv[2], 'utf8')));
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.accepted ? 0 : 1;
}
