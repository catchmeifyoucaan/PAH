import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  validatePahArtifact,
  validatePahTransition,
  validateProductionArtifact,
  validateRuntimeArtifact,
} from '../src/lib/pahStateMachine.js';

function runtimeArtifact(overrides = {}) {
  return {
    artifactVersion: 1,
    kind: 'runtime_execution',
    status: 'verified',
    scanId: '7',
    vulnerabilityId: '11',
    metadataId: '13',
    repoCommit: 'abc123',
    command: ['forge', 'test', '--match-test', 'testExploit'],
    exitCode: 0,
    stdoutSha256: 'a'.repeat(64),
    stderrSha256: 'b'.repeat(64),
    manifestSha256: 'c'.repeat(64),
    replayCommand: 'forge test --match-test testExploit',
    assertion: { decisive: true, description: 'Attacker balance increases.' },
    ...overrides,
  };
}

test('PAH transitions cannot skip states or leave terminal states', () => {
  assert.equal(validatePahTransition('candidate', 'static_signal').valid, true);
  assert.equal(validatePahTransition('candidate', 'runtime_confirmed').valid, false);
  assert.equal(validatePahTransition('runtime_confirmed', 'production_exploitable').valid, true);
  assert.equal(validatePahTransition('rejected', 'candidate').valid, false);
});

test('runtime promotion requires independently verified replayable execution', () => {
  assert.equal(validateRuntimeArtifact(runtimeArtifact()).valid, true);
  assert.match(validateRuntimeArtifact(runtimeArtifact({ status: 'claimed' })).error, /verified status/);
  assert.match(validateRuntimeArtifact(runtimeArtifact({ exitCode: 1 })).error, /exitCode 0/);
  assert.match(
    validateRuntimeArtifact(runtimeArtifact({ assertion: { decisive: false } })).error,
    /decisive assertion/
  );
  assert.equal(validatePahArtifact('runtime_confirmed', { command: 'forge test' }).valid, false);
});

test('production promotion requires reachable preconditions and rejects state-forcing evidence', () => {
  const artifact = {
    artifactVersion: 1,
    kind: 'production_path',
    status: 'verified',
    runtimeArtifactId: '19',
    verdict: 'PRODUCTION_EXPLOITABLE',
    preconditions: [{ class: 'REAL_CALL', description: 'Public deposit', isReachable: true }],
    productionChain: 'Attacker deposits and withdraws through public functions.',
    forkContext: { chainId: 1, blockNumber: 20_000_000 },
  };
  assert.equal(validateProductionArtifact(artifact).valid, true);
  assert.equal(
    validateProductionArtifact({
      ...artifact,
      preconditions: [{ class: 'STORAGE_FORCED', description: 'Force storage', isReachable: false }],
    }).valid,
    false
  );
  assert.equal(
    validateProductionArtifact({ ...artifact, productionChain: 'Use vm.store before attack.' }).valid,
    false
  );
});

test('terminal demotions require concrete counter-proof reasoning', () => {
  assert.equal(validatePahArtifact('rejected', {}).valid, false);
  assert.equal(
    validatePahArtifact('rejected', { reason: 'The authorization guard dominates every sink.' }).valid,
    true
  );
});

test('reportability and payability require immutable program-backed gate evidence', () => {
  const checklist = Object.fromEntries(
    Array.from({ length: 9 }, (_, index) => [
      `R-${String(index + 1).padStart(3, '0')}`,
      { status: true, reasoning: 'Satisfied by the captured rule.', citation: 'snapshot://rules' },
    ])
  );
  const adversarialReview = Object.fromEntries(
    ['exploitability', 'scope', 'impact', 'design', 'duplication'].map((name) => [
      name,
      { survived: true, attack: 'Challenge', rebuttal: 'Evidence' },
    ])
  );
  assert.equal(
    validatePahArtifact('reportable', {
      kind: 'reportability',
      status: 'verified',
      programSnapshotId: '3',
      reportabilityVerdict: 'REPORTABLE',
      checklist,
      adversarialReview,
    }).valid,
    true
  );
  assert.equal(
    validatePahArtifact('payable', {
      kind: 'payability',
      status: 'verified',
      programSnapshotId: '3',
      payoutVerdict: 'HIGH',
      severityGridUsed: { high: '$10k' },
      meetsMinPayout: true,
      meetsPocRequirement: true,
    }).valid,
    true
  );
});
