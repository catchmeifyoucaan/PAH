import test from 'node:test';
import assert from 'node:assert/strict';

import { normalizeAuthProfiles } from '../src/lib/validation.js';
import {
  ensureWebWorkflow,
  isWebWorkflowName,
  webWorkflowDraft,
  webWorkflowName,
} from '../src/lib/webWorkflows.js';
import { serializeEvidenceArtifact } from '../src/lib/webEvidence.js';

function collect(input) {
  const errors = [];
  const profiles = normalizeAuthProfiles(input, (field, message) => errors.push({ field, message }));
  return { profiles, errors };
}

test('auth profiles accept metadata and default the secret filename', () => {
  const { profiles, errors } = collect([
    { label: 'admin', kind: 'cookie', role: 'admin' },
    { label: 'member', kind: 'bearer', secret_ref: 'member-token.json' },
  ]);
  assert.deepEqual(errors, []);
  assert.equal(profiles[0].secretRef, 'admin.json');
  assert.equal(profiles[0].status, 'missing');
  assert.equal(profiles[1].secretRef, 'member-token.json');
});

test('auth profiles reject inline secrets and unsafe filenames', () => {
  const { profiles, errors } = collect([
    { label: 'admin', cookie: 'session=abc' },
    { label: 'other', secret_ref: '../escape.json' },
    { label: 'bad kind', kind: 'cookie' },
    { label: 'dup', kind: 'cookie' },
    { label: 'dup', kind: 'cookie' },
  ]);
  assert.equal(profiles.length, 1);
  assert.equal(profiles[0].label, 'dup');
  assert.ok(errors.some((item) => item.field === 'auth_profiles[0].secret'));
  assert.ok(errors.some((item) => item.field === 'auth_profiles[1].secret_ref'));
  assert.ok(errors.some((item) => item.field === 'auth_profiles[2].label'));
  assert.ok(errors.some((item) => item.field === 'auth_profiles[4].label'));
});

test('the auto workflow is written per target and points at workspace files', () => {
  const draft = webWorkflowDraft({ kind: 'domain_list', entries: ['a.test', 'b.test'] });
  assert.equal(draft.name, 'Web target — a.test +1 — autonomous');
  assert.equal(isWebWorkflowName(draft.name), true);
  assert.match(draft.description, /domain list/);
  assert.match(draft.levels[0].steps[0].content, /a\.test, b\.test/);
  assert.match(draft.levels[0].steps[0].content, /TARGET\.json/);
  assert.match(draft.levels[0].steps[0].content, /SCOPE\.json/);
  assert.equal(draft.levels.at(-1).outputFormat.title, 'string');
});

test('each target host gets its own workflow name', () => {
  const app = webWorkflowName({ kind: 'web_app', startUrls: ['https://App.Example.com/login'] });
  const other = webWorkflowName({ kind: 'web_app', startUrls: ['https://other.example.com'] });
  const domain = webWorkflowName({ kind: 'domain', entries: ['App.Example.com'] });
  assert.equal(app, 'Web target — app.example.com — autonomous');
  assert.notEqual(app, other);
  assert.equal(domain, app, 'the same host reuses its workflow regardless of target kind');
  assert.equal(webWorkflowName({ kind: 'domain', entries: [] }), 'Web target — autonomous');
});

test('ensureWebWorkflow reuses the workflow for the same target only', async () => {
  const existing = { id: 5n, name: 'Web target — a.test — autonomous' };
  let queriedName;
  const prisma = {
    workflow: {
      findFirst: async ({ where }) => {
        queriedName = where.name;
        return existing;
      },
    },
    $transaction: async () => {
      throw new Error('must not create a second workflow for the same target');
    },
  };
  const target = { kind: 'domain', entries: ['a.test'] };
  assert.equal(await ensureWebWorkflow(prisma, target), existing);
  assert.equal(queriedName, 'Web target — a.test — autonomous');
});

test('ensureWebWorkflow writes a new workflow for a new target', async () => {
  let createdName;
  const prisma = {
    workflow: { findFirst: async () => null },
    $transaction: async (fn) =>
      fn({
        step: { create: async () => ({ id: 1n }) },
        workflow: {
          create: async ({ data }) => {
            createdName = data.name;
            return { id: 9n, ...data };
          },
        },
      }),
  };
  const created = await ensureWebWorkflow(prisma, { kind: 'web_app', startUrls: ['https://new.example.com'] });
  assert.equal(created.id, 9n);
  assert.equal(createdName, 'Web target — new.example.com — autonomous');
});

test('evidence serialization keeps the decisive assertion and replay command', () => {
  const artifact = {
    id: 7n,
    scanId: 3n,
    vulnerabilityId: 11n,
    kind: 'web_validation',
    status: 'captured',
    producer: 'web_validator',
    command: null,
    exitCode: null,
    stdoutSha256: null,
    payload: {
      kind: 'web_validation',
      vuln_class: 'xss',
      title: 'Reflected XSS in q',
      url: 'https://app.example.com/x?q=1',
      status: 'confirmed',
      confidence: 'high',
      detail: 'payload executed in a real browser',
      assertion: { decisive: true, reason: 'payload executed in a real browser' },
      verificationMethod: 'deterministic_web_validator',
      validatorStatus: 'confirmed',
      suggestedReplayCommand: 'curl -sS -D - https://app.example.com/x?q=1',
      requests: [
        { url: 'https://app.example.com/x?q=1', status: 200, length: 42, body_preview: '<html>proof</html>' },
      ],
    },
    insertedAt: '2026-01-01T00:00:00.000Z',
  };
  const evidence = serializeEvidenceArtifact(artifact, {
    id: 11n,
    jsonAnswer: { summary: 'Reflected XSS' },
    postScriptAnswer: { severity: 'high' },
    pahState: 'runtime_confirmed',
  });
  assert.equal(evidence.id, '7');
  assert.equal(evidence.decisive, true);
  assert.equal(evidence.replayCommand, 'curl -sS -D - https://app.example.com/x?q=1');
  assert.equal(evidence.replayCommandKind, 'suggested');
  assert.equal(evidence.status, 'captured');
  assert.equal(evidence.requests[0].status, 200);
  assert.equal(evidence.requests[0].bodyPreview, '<html>proof</html>');
  assert.equal(evidence.vulnerability.severity, 'high');
  assert.equal(evidence.vulnerability.pahState, 'runtime_confirmed');
});
