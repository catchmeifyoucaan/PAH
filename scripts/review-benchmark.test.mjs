import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scoreReviewBenchmark, verifyReviewExport } from './review-benchmark.mjs';

const examplePath = fileURLToPath(new URL('./fixtures/review-benchmark.example.json', import.meta.url));
const example = JSON.parse(readFileSync(examplePath, 'utf8'));
const script = fileURLToPath(new URL('./review-benchmark.mjs', import.meta.url));

function exportBaseline(entry) {
  return {
    schemaVersion: 1,
    scan: { id: entry.baseline.id, repoFull: entry.repository, status: 'completed', commitSha: 'HEAD' },
    findings: entry.baseline.findings.flatMap(({ rowIds }) =>
      rowIds.map((id) => ({ id, checkoutRevision: entry.revision }))
    ),
  };
}

test('scorecard distinguishes root causes, presented rows, and unresolved findings', () => {
  const { baseline, candidate, comparison } = scoreReviewBenchmark(example);
  assert.equal(baseline.presentedRows, 4);
  assert.equal(baseline.duplicateWorkload, 0.25);
  assert.equal(baseline.actionablePrecision, 0.5);
  assert.equal(baseline.conservativePrecision, 1 / 3);
  assert.equal(candidate.actionablePrecision, 1);
  assert.equal(candidate.conservativePrecision, 0.5);
  assert.equal(candidate.unreviewedFraction, 0.5);
  assert.equal(candidate.labeledRecall, 0.5);
  assert.equal(candidate.partial, 1);
  assert.equal(comparison.efficiencyFactor, 4);
  assert.equal(comparison.proposedGates.reviewerEfficiency, false);
  assert.equal(comparison.proposedGates.elapsedP90, false);
  assert.equal(comparison.proposedGates.matchedBudget, true);
});

test('failed runs stay in the labeled denominator and cannot claim review efficiency', () => {
  const input = structuredClone(example);
  const failed = input.cases[0].candidate;
  Object.assign(failed, { status: 'failed', elapsedSeconds: 300, findings: [], firstActionableSeconds: null });
  const { candidate, comparison } = scoreReviewBenchmark(input);
  assert.equal(candidate.failed, 1);
  assert.equal(candidate.labeledRecall, 0);
  assert.equal(candidate.actionablePrecision, null);
  assert.equal(candidate.firstActionableSeconds.samples, 0);
  assert.equal(comparison.efficiencyFactor, null);
  assert.equal(comparison.proposedGates.matchedBudget, false);
  assert.deepEqual(candidate.highSeverityMisses, [
    { caseId: 'review-example', labelId: 'expected-1', severity: 'high' },
  ]);
});

test('scorecard rejects cohorts that can double-count labels or omit revision provenance', () => {
  const input = structuredClone(example);
  input.cases[0].baseline.findings[1].rowIds = ['row-1'];
  assert.throws(() => scoreReviewBenchmark(input), /rowIds must be unique/);

  const duplicateLabel = structuredClone(example);
  Object.assign(duplicateLabel.cases[0].baseline.findings[1], { verdict: 'accepted', labelId: 'expected-1' });
  assert.throws(() => scoreReviewBenchmark(duplicateLabel), /labelId must be unique/);

  const diff = structuredClone(example);
  diff.cohort.scanMode = 'diff';
  assert.throws(() => scoreReviewBenchmark(diff), /baseRevision must be nonempty/);
});

test('CLI scorecard is reproducible and identifies the input bytes', () => {
  const run = () => execFileSync(process.execPath, [script, examplePath], { encoding: 'utf8' });
  const text = run();
  assert.equal(text, run());
  const { inputSha256, evidence, ...scorecard } = JSON.parse(text);
  assert.match(inputSha256, /^[a-f\d]{64}$/);
  assert.deepEqual(evidence, []);
  assert.deepEqual(scorecard, scoreReviewBenchmark(example));
});

test('the CLI verifies referenced export rows and records the evidence hash', (t) => {
  const input = structuredClone(example);
  const entry = input.cases[0];
  entry.baseline.reviewExport = 'export.json';
  const folder = mkdtempSync(join(tmpdir(), 'kritt-review-benchmark-'));
  const inputPath = join(folder, 'paired.json');
  const exportPath = join(folder, 'export.json');
  t.after(() => {
    unlinkSync(inputPath);
    unlinkSync(exportPath);
    rmdirSync(folder);
  });
  writeFileSync(inputPath, JSON.stringify(input));
  writeFileSync(exportPath, JSON.stringify(exportBaseline(entry)));
  const { evidence } = JSON.parse(execFileSync(process.execPath, [script, inputPath], { encoding: 'utf8' }));
  assert.equal(evidence.length, 1);
  const { sha256, ...details } = evidence[0];
  assert.match(sha256, /^[a-f\d]{64}$/);
  assert.deepEqual(details, { caseId: entry.id, variant: 'baseline', rows: 4, revisionBasis: 'recorded_checkout' });
});

test('export evidence rejects incomplete row lists, mismatched checkouts, and unpinned empty runs', () => {
  const entry = structuredClone(example.cases[0]);
  const artifact = exportBaseline(entry);
  artifact.findings[0].checkoutRevision = 'a'.repeat(40);
  assert.throws(() => verifyReviewExport(entry, 'baseline', artifact), /pinned case revision/);

  artifact.findings = exportBaseline(entry).findings.slice(1);
  assert.throws(() => verifyReviewExport(entry, 'baseline', artifact), /missing one or more benchmark rows/);
  entry.baseline.findings = [];
  artifact.findings = [];
  assert.throws(() => verifyReviewExport(entry, 'baseline', artifact), /must be pinned/);
  artifact.scan.commitSha = entry.revision;
  assert.deepEqual(verifyReviewExport(entry, 'baseline', artifact), { rows: 0, revisionBasis: 'requested_revision' });
});
