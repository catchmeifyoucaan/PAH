import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildSteps, serializeEscalationCase } from '../src/lib/pahEscalation.js';

const controlledObject = {
  ownerLabel: 'owner-test',
  attackerLabel: 'attacker-test',
  responseMarker: 'pah-canary-8f32a1',
  provenance: 'operator_supplied_test_canary',
};

test('controlled IDOR case starts a deterministic read-only role comparison', () => {
  const plan = buildSteps(
    { vuln_class: 'idor', method: 'GET', url: 'https://app.example.test/api/items/fixture-1' },
    ['owner-test', 'attacker-test'],
    controlledObject
  );
  assert.equal(plan.steps[0].status, 'planned');
  assert.equal(plan.steps[0].safeOperation.type, 'deterministic_web_replay');
  assert.equal(plan.steps[0].safeOperation.controlledObject.responseMarker, controlledObject.responseMarker);
  assert.match(plan.steps[0].requiredIdentity, /owner-test → attacker-test/);
});

test('BOPLA replay requires an explicit property path and pins the canary comparison', () => {
  const finding = {
    vuln_class: 'broken_object_property_authorization',
    method: 'GET',
    url: 'https://app.example.test/api/items/fixture-1',
  };
  const missingProperty = buildSteps(finding, ['owner-test', 'attacker-test'], controlledObject);
  assert.equal(missingProperty.steps[0].status, 'not_tested');
  assert.match(missingProperty.steps[0].reason, /property path/);

  const configured = buildSteps(finding, ['owner-test', 'attacker-test'], {
    ...controlledObject,
    propertyName: 'profile.displayName',
  });
  assert.equal(configured.steps[0].status, 'planned');
  assert.equal(configured.steps[0].safeOperation.controlledObject.propertyName, 'profile.displayName');
});

test('serialized escalation never returns the synthetic marker value', () => {
  const serialized = serializeEscalationCase({
    id: 1n,
    scanId: 2n,
    vulnerabilityId: 3n,
    steps: [
      {
        id: 4n,
        safeOperation: { type: 'deterministic_web_replay', controlledObject },
      },
    ],
  });
  assert.equal(serialized.steps[0].safeOperation.controlledObject.markerConfigured, true);
  assert.equal('responseMarker' in serialized.steps[0].safeOperation.controlledObject, false);
});
