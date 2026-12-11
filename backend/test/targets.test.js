import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

import { createApp } from '../src/app.js';
import { isPrivateAddress, preflightWebTarget } from '../src/lib/preflight.js';
import { validateScan } from '../src/lib/validation.js';

async function postJson(path, body) {
  const server = createApp({ env: {} }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

test('private and reserved addresses are never treated as public targets', () => {
  for (const address of [
    '127.0.0.1',
    '10.1.2.3',
    '172.16.0.5',
    '192.168.1.1',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    'fc00::1',
    'fe80::1',
    '::ffff:127.0.0.1',
  ]) {
    assert.equal(isPrivateAddress(address), true, address);
  }
  for (const address of ['93.184.216.34', '8.8.8.8', '2606:4700:4700::1111']) {
    assert.equal(isPrivateAddress(address), false, address);
  }
});

test('preflight blocks hosts that resolve to private infrastructure and suggests default-deny scope', async () => {
  const resolveHost = async (host) => (host === 'internal.example.com' ? ['10.0.0.5'] : ['93.184.216.34']);
  const result = await preflightWebTarget(
    { kind: 'domain_list', entries: ['internal.example.com', 'public.example.com'] },
    { resolveHost }
  );
  assert.equal(result.reachable, true);
  const internal = result.targets.find((target) => target.host === 'internal.example.com');
  const publicTarget = result.targets.find((target) => target.host === 'public.example.com');
  assert.equal(internal.blocked, true);
  assert.equal(internal.state, 'blocked');
  assert.match(internal.reason, /private or reserved/);
  assert.equal(publicTarget.state, 'attackable');
  assert.deepEqual(
    result.suggestedScope.hosts.map((host) => [host.value, host.state]),
    [
      ['internal.example.com', 'blocked'],
      ['public.example.com', 'attackable'],
    ]
  );
  assert.equal(result.suggestedScope.default_state, 'blocked');
});

test('preflight reports unresolvable hosts without marking them attackable', async () => {
  const resolveHost = async () => {
    const error = new Error('getaddrinfo ENOTFOUND missing.example');
    error.code = 'ENOTFOUND';
    throw error;
  };
  const result = await preflightWebTarget({ kind: 'domain', entries: ['missing.example'] }, { resolveHost });
  assert.equal(result.reachable, false);
  assert.equal(result.targets[0].state, 'attackable');
  assert.equal(result.targets[0].reachable, false);
  assert.match(result.warnings.join(' '), /did not resolve/);
});

test('scan validation applies scope defaults and rejects scope on repository targets', () => {
  const web = validateScan({
    workflow_id: '1',
    post_script_id: '1',
    severity_ranker: 'rank',
    model: 'gpt-5.6',
    model_provider: 'codex',
    harness: 'codex',
    target_kind: 'web_app',
    target_url: 'https://app.example.com',
    scope_policy: { mode: 'standard', hosts: [{ value: 'app.example.com', state: 'attackable' }] },
  });
  assert.equal(web.targetKind, 'web_app');
  assert.equal(web.scopePolicy.hosts[0].value, 'app.example.com');
  assert.equal(web.scopePolicy.rate_limit_rps, 5);

  assert.throws(
    () =>
      validateScan({
        workflow_id: '1',
        post_script_id: '1',
        severity_ranker: 'rank',
        model: 'test-model',
        model_provider: 'openrouter',
        harness: 'codex',
        repo_kind: 'remote',
        repo_full: 'https://github.com/example/repo',
        scope_policy: { mode: 'standard' },
      }),
    (error) =>
      Array.isArray(error.errors) &&
      error.errors.some(
        (item) => item.field === 'scope_policy' && item.message.includes('only supported for live web targets')
      )
  );
});

test('POST /api/targets/preflight blocks loopback and accepts explicit private testing', async () => {
  const blocked = await postJson('/api/targets/preflight', {
    target_kind: 'web_app',
    target_url: 'http://127.0.0.1:8080',
  });
  assert.equal(blocked.status, 200);
  assert.equal(blocked.body.targets[0].host, '127.0.0.1');
  assert.equal(blocked.body.targets[0].blocked, true);
  assert.equal(blocked.body.suggestedScope.hosts[0].state, 'blocked');

  const allowed = await postJson('/api/targets/preflight', {
    target_kind: 'web_app',
    target_url: 'http://127.0.0.1:8080',
    allow_private: true,
  });
  assert.equal(allowed.status, 200);
  assert.equal(allowed.body.targets[0].blocked, false);
  assert.equal(allowed.body.suggestedScope.hosts[0].state, 'attackable');

  const invalid = await postJson('/api/targets/preflight', {
    target_kind: 'repository',
    target_url: 'https://app.example.com',
  });
  assert.equal(invalid.status, 422);
  assert.equal(invalid.body.errors[0].field, 'target_kind');
});
