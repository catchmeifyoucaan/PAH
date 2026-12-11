import assert from 'node:assert/strict';
import { test } from 'node:test';

import { resourceSupportsScanSelection, resourceSupportsTarget } from '../src/lib/targetProfiles.js';

test('General source scans may explicitly select Web3 resources without changing hunt profile', () => {
  const web3Resource = { targetProfile: 'web3', stale: false };
  assert.equal(resourceSupportsTarget(web3Resource, 'repository', 'repository'), false);
  assert.equal(resourceSupportsScanSelection(web3Resource, 'repository', 'repository'), true);
});

test('Web3 resources can be explicitly selected for Web2 and stale resources remain unavailable', () => {
  assert.equal(resourceSupportsScanSelection({ targetProfile: 'web3' }, 'web_app', 'web2'), true);
  assert.equal(
    resourceSupportsScanSelection({ targetProfile: 'web3', stale: true }, 'repository', 'repository'),
    false
  );
});
