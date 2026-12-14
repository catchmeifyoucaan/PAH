import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  DEFAULT_SCOPE_POLICY,
  isProtectedUrl,
  normalizeScopePolicy,
  scopeHostState,
  scopeSummary,
} from '../src/lib/webScope.js';

test('scope defaults to the operator entries marked attackable and denies everything else', () => {
  const { policy, errors } = normalizeScopePolicy(undefined, {
    entries: ['App.Example.com', 'api.example.com'],
    startUrls: ['https://www.example.com/login'],
  });
  assert.deepEqual(errors, []);
  assert.equal(policy.default_state, 'blocked');
  assert.equal(policy.max_recon_pages, 250);
  assert.deepEqual(
    policy.hosts.map((host) => [host.value, host.state, host.source]),
    [
      ['app.example.com', 'attackable', 'uploaded'],
      ['api.example.com', 'attackable', 'uploaded'],
      ['www.example.com', 'attackable', 'uploaded'],
    ]
  );
  assert.equal(scopeHostState(policy, 'app.example.com'), 'attackable');
  assert.equal(scopeHostState(policy, 'unlisted.example.net'), 'blocked');
});

test('scope honors explicit triage, wildcards and protected URLs', () => {
  const { policy, errors } = normalizeScopePolicy(
    {
      mode: 'standard',
      hosts: [
        { value: '*.example.com', state: 'visit_only' },
        { value: 'admin.example.com', state: 'blocked' },
        { value: 'app.example.com', state: 'attackable', source: 'manual' },
      ],
      protected_urls: ['https://app.example.com/account'],
      rate_limit_rps: 2,
      max_requests: 100,
      allow_private: false,
    },
    { entries: ['ignored.example.com'] }
  );
  assert.deepEqual(errors, []);
  assert.equal(policy.hosts.length, 3);
  assert.equal(scopeHostState(policy, 'www.example.com'), 'visit_only');
  assert.equal(scopeHostState(policy, 'admin.example.com'), 'blocked');
  assert.equal(
    scopeHostState(
      {
        hosts: [
          { value: '*.example.com', state: 'attackable' },
          { value: '*.dev.example.com', state: 'blocked' },
        ],
      },
      'staging.dev.example.com'
    ),
    'blocked'
  );
  assert.equal(scopeHostState(policy, 'evil.test'), 'blocked');
  assert.equal(isProtectedUrl(policy, 'https://app.example.com/account'), true);
  assert.equal(isProtectedUrl(policy, 'https://app.example.com/account/settings'), true);
  assert.equal(isProtectedUrl(policy, 'https://app.example.com/accounts'), false);
  assert.equal(policy.rate_limit_rps, 2);
  assert.equal(policy.max_recon_pages, 250);
  assert.equal(policy.allow_destructive, false);
});

test('scope rejects malformed values and permissive mode enables destructive methods', () => {
  const bad = normalizeScopePolicy({
    mode: 'yolo',
    hosts: [{ value: 'not a host', state: 'attackable' }],
    protected_urls: ['javascript:alert(1)'],
    rate_limit_rps: 500,
    max_recon_pages: 5.5,
    allow_private: 'yes',
  });
  assert.ok(bad.errors.some((error) => error.field === 'mode'));
  assert.ok(bad.errors.some((error) => error.field === 'hosts'));
  assert.ok(bad.errors.some((error) => error.field === 'protected_urls'));
  assert.ok(bad.errors.some((error) => error.field === 'rate_limit_rps'));
  assert.ok(bad.errors.some((error) => error.field === 'max_recon_pages'));
  assert.ok(bad.errors.some((error) => error.field === 'allow_private'));

  const permissive = normalizeScopePolicy({ mode: 'permissive' });
  assert.equal(permissive.policy.mode, 'permissive');
  assert.equal(permissive.policy.allow_destructive, true);
  assert.equal(permissive.policy.rate_limit_rps, DEFAULT_SCOPE_POLICY.rate_limit_rps);

  const summary = scopeSummary(normalizeScopePolicy({}, { entries: ['a.example.com'] }).policy);
  assert.equal(summary.attackable, 1);
  assert.equal(summary.default_state, 'blocked');
  assert.equal(summary.hosts, 1);
});
