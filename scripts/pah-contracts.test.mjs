import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const pah = JSON.parse(readFileSync(new URL('../backend/src/lib/pahEvaluationWorkflow.json', import.meta.url), 'utf8'));

test('PAH stage templates can resolve fields produced by earlier stages', () => {
  const available = new Set(['repo_full', 'commit_sha', 'repo_scope', 'dependencies', 'configuration']);
  for (const level of pah.levels) {
    for (const step of level.steps) {
      for (const [, variable] of step.content.matchAll(/\{\{([\w.]+)\}\}/g)) {
        assert.ok(available.has(variable), `Depth ${level.depth} references missing ${variable}`);
      }
    }
    for (const field of Object.keys(level.outputFormat)) available.add(field);
  }
});

test('terminal finding preserves the runtime replay input contract', () => {
  const verification = pah.levels.at(-2).outputFormat;
  const terminal = pah.levels.at(-1).outputFormat;
  for (const field of [
    'poc_command',
    'poc_preconditions',
    'runtime_artifact',
    'hypothesis_id',
    'surface_id',
    'verification_outcome',
  ]) {
    assert.equal(terminal[field], verification[field], field);
    assert.ok(terminal[field], field);
  }
  assert.equal(terminal.gate_evaluations, 'object');
});

test('all PAH stages expose the assessment version', () => {
  for (const level of pah.levels) assert.equal(level.outputFormat.assessment_version, 'number');
});
