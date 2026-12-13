import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  validateSeverityRanker,
  validateScan,
  validateWorkflow,
  validatePostScript,
  validateGeneration,
  validateModelSelection,
  ValidationError,
} from '../src/lib/validation.js';

const terminalOutput = {
  explanation: 'string',
  file_path: 'string',
  line: 'number',
  malicious_input_example: 'string',
  summary: 'string',
  trigger_flow: 'array',
  vulnerability_type: 'string',
  malicious_actor: 'string',
};

function workflowWithTerminal(outputFormat) {
  return {
    name: 'generated-workflow',
    levels: [
      {
        depth: 0,
        multiOutput: true,
        outputFormat,
        steps: [{ name: 'Investigate', content: 'Analyze {{repo_full}}.' }],
      },
    ],
  };
}

test('validateSeverityRanker requires name and content', () => {
  assert.throws(() => validateSeverityRanker({ name: '', content: '' }), ValidationError);
  const ok = validateSeverityRanker({ name: 'baseline', content: '1. rule', description: '  trim me  ' });
  assert.equal(ok.name, 'baseline');
  assert.equal(ok.description, 'trim me');
  assert.equal(ok.content, '1. rule');
});

test('generation and scan model selections share normalization rules', () => {
  const selection = validateModelSelection({
    model: ' gpt-5.6 ',
    model_provider: 'CODEX',
    harness: 'codex-cli',
    thinking_effort: 'high',
  });
  assert.deepEqual(selection, {
    model: 'gpt-5.6',
    modelProvider: 'codex',
    harness: 'codex',
    thinkingEffort: 'high',
  });
  assert.deepEqual(
    validateGeneration({
      kind: 'post_script',
      request: '  Generate a triage summary. ',
      model: 'gpt-5.6',
      model_provider: 'codex',
      harness: 'codex',
      thinking_effort: 'high',
    }),
    {
      kind: 'post_script',
      request: 'Generate a triage summary.',
      ...selection,
    }
  );

  assert.throws(
    () => validateGeneration({ kind: 'unknown', request: '', model: '', harness: '' }),
    (error) =>
      error instanceof ValidationError &&
      ['kind', 'request', 'model', 'harness'].every((field) => error.errors.some((item) => item.field === field))
  );

  assert.throws(
    () =>
      validateGeneration({
        kind: 'workflow',
        request: 'x'.repeat(20_001),
        model: 'gpt-5.6',
        model_provider: 'codex',
        harness: 'codex',
      }),
    (error) =>
      error instanceof ValidationError &&
      error.errors.some((item) => item.field === 'request' && item.message.includes('20,000'))
  );
});

test('model selection accepts the provider effort union', () => {
  for (const thinkingEffort of ['default', 'low', 'medium', 'high', 'xhigh', 'max', 'ultra']) {
    assert.equal(
      validateModelSelection({
        model: 'custom-model',
        model_provider: 'codex',
        harness: 'codex',
        thinking_effort: thinkingEffort,
      }).thinkingEffort,
      thinkingEffort
    );
  }
  assert.throws(
    () =>
      validateModelSelection({
        model: 'claude-fable-5',
        model_provider: 'claude',
        harness: 'claude-code',
        thinking_effort: 'ultra',
      }),
    (error) =>
      error instanceof ValidationError &&
      error.errors.some(
        (item) => item.field === 'thinking_effort' && item.message.includes('not supported by harness "claude-code"')
      )
  );
});

test('model selection rejects non-string CLI arguments instead of coercing them', () => {
  const base = {
    model: 'gpt-5.6',
    model_provider: 'codex',
    harness: 'codex',
    thinking_effort: 'medium',
  };
  for (const [field, value, errorField] of [
    ['model', ['gpt-5.6'], 'model'],
    ['model_provider', { provider: 'codex' }, 'model_provider'],
    ['harness', 1, 'harness'],
    ['thinking_effort', ['high'], 'thinking_effort'],
  ]) {
    assert.throws(
      () => validateModelSelection({ ...base, [field]: value }),
      (error) =>
        error instanceof ValidationError &&
        error.errors.some((item) => item.field === errorField && item.message.includes('must be a string'))
    );
  }

  assert.deepEqual(validateModelSelection({ model: 'vendor/model', harness: 'claude-code' }), {
    model: 'vendor/model',
    modelProvider: 'openrouter',
    harness: 'claude-code',
    thinkingEffort: 'medium',
  });

  assert.throws(
    () => validateModelSelection({ ...base, model: 'x'.repeat(201) }),
    (error) =>
      error instanceof ValidationError &&
      error.errors.some((item) => item.field === 'model' && item.message.includes('200 characters or fewer'))
  );

  for (const [field, value, message] of [
    ['model', '   ', 'A model is required.'],
    ['harness', '\t', 'A harness is required.'],
  ]) {
    assert.throws(
      () => validateModelSelection({ ...base, [field]: value }),
      (error) =>
        error instanceof ValidationError &&
        error.errors.some((item) => item.field === field && item.message === message)
    );
  }
});

test('validateWorkflow enforces canonical terminal vulnerability field types', () => {
  const valid = validateWorkflow(workflowWithTerminal({ ...terminalOutput, exploitable: 'boolean' }));
  assert.deepEqual(valid.levels[0].outputFormat, { ...terminalOutput, exploitable: 'boolean' });

  for (const [key, type] of [
    ['line', 'string'],
    ['trigger_flow', 'object'],
    ['exploitable', 'string'],
  ]) {
    assert.throws(
      () => validateWorkflow(workflowWithTerminal({ ...terminalOutput, [key]: type })),
      (error) =>
        error instanceof ValidationError &&
        error.errors.some(
          (item) => item.field === 'terminal.outputFormat' && item.message.includes(`"${key}" must use type`)
        )
    );
  }
});

test('validateWorkflow clears individual ancestor keys at a consumesAll boundary', () => {
  const workflow = {
    name: 'batched-workflow',
    levels: [
      {
        depth: 0,
        multiOutput: true,
        outputFormat: { entrypoint: 'string' },
        steps: [{ name: 'Discover', content: 'Discover entrypoints in {{repo_full}}.' }],
      },
      {
        depth: 1,
        multiOutput: true,
        outputFormat: { flow: 'string' },
        steps: [{ name: 'Trace', content: 'Trace {{entrypoint}}.' }],
      },
      {
        depth: 2,
        multiOutput: true,
        consumesAll: true,
        outputFormat: terminalOutput,
        steps: [
          {
            name: 'Investigate batch',
            content: 'Investigate {{multi_output_depth_1}} without reusing ambiguous {{entrypoint}}.',
          },
        ],
      },
    ],
  };

  assert.throws(
    () => validateWorkflow(workflow),
    (error) =>
      error instanceof ValidationError &&
      error.errors.some((item) => item.field.includes('steps[0].content') && item.message.includes('entrypoint'))
  );

  workflow.levels[2].steps[0].content = 'Investigate {{multi_output_depth_1}}.';
  assert.doesNotThrow(() => validateWorkflow(workflow));
});

test('validatePostScript accepts scan, finding, and dynamic extra values', () => {
  const content = '{{repo_full}} {{summary}} {{explanation}} {{extra}} {{extra.impact}}';
  const valid = validatePostScript({
    name: 'context-aware',
    content,
    outputFormat: { _chip_risk: 'string' },
  });

  assert.equal(valid.content, content);
  assert.deepEqual(valid.outputFormat, { _chip_risk: 'string' });
});

test('validatePostScript accepts automatic post-processing evidence', () => {
  const content = '{{program_policy}} {{campaign_context}} {{scan_findings}} {{coverage_backlog}}';
  assert.equal(validatePostScript({ name: 'runtime-context', content, outputFormat: { verdict: 'string' } }).content, content);
});

test('validatePostScript rejects keys outside the supported scan and finding context', () => {
  assert.throws(
    () =>
      validatePostScript({
        name: 'unsupported-context',
        content: 'Analyze {{workflow_step_output}}.',
        outputFormat: { _chip_risk: 'string' },
      }),
    (error) =>
      error instanceof ValidationError &&
      error.errors.some((item) => item.field === 'content' && item.message.includes('non-reserved'))
  );
});

test('validatePostScript enforces reserved output conventions', () => {
  for (const outputFormat of [{ _reserved_report: 'object' }, { _reserved_poc: 'array' }, { _chip_: 'string' }]) {
    assert.throws(
      () => validatePostScript({ name: 'invalid-output', content: 'Analyze {{summary}}.', outputFormat }),
      ValidationError
    );
  }

  assert.deepEqual(
    validatePostScript({
      name: 'renderable-output',
      content: 'Analyze {{summary}}.',
      outputFormat: { _reserved_report: 'string', _reserved_poc: 'string', _chip_severity: 'string' },
    }).outputFormat,
    { _reserved_report: 'string', _reserved_poc: 'string', _chip_severity: 'string' }
  );
});

test('workflow and post-script validators reject malformed template references', () => {
  for (const content of [
    'Analyze {{entry-point}}.',
    'Analyze {{extra[impact]}}.',
    'Analyze {{}}.',
    'Analyze {{   }}.',
    'Analyze {{repo_full.',
    'Analyze repo_full}}.',
  ]) {
    const workflow = workflowWithTerminal({ ...terminalOutput });
    workflow.levels[0].steps[0].content = content;
    assert.throws(
      () => validateWorkflow(workflow),
      (error) =>
        error instanceof ValidationError &&
        error.errors.some((item) => item.field.includes('content') && item.message.includes('malformed template'))
    );

    assert.throws(
      () =>
        validatePostScript({
          name: 'malformed-template',
          content,
          outputFormat: { _chip_risk: 'string' },
        }),
      (error) =>
        error instanceof ValidationError &&
        error.errors.some((item) => item.field === 'content' && item.message.includes('malformed template'))
    );
  }
});

test('workflow and post-script validators accept spaced and dynamic template references', () => {
  const workflow = workflowWithTerminal({ ...terminalOutput });
  workflow.levels[0].steps[0].content = 'Analyze {{ repo_full }} for {{ extra.impact_1 }}.';
  assert.doesNotThrow(() => validateWorkflow(workflow));
  assert.doesNotThrow(() =>
    validatePostScript({
      name: 'valid-template',
      content: 'Summarize {{ summary }} for {{ extra.impact_1 }}.',
      outputFormat: { _chip_risk: 'string' },
    })
  );
});

test('workflow and post-script validators reject unsafe JavaScript object keys', () => {
  for (const key of ['__proto__', 'constructor', 'prototype']) {
    const workflowOutput = { ...terminalOutput };
    Object.defineProperty(workflowOutput, key, { value: 'string', enumerable: true });
    assert.throws(
      () => validateWorkflow(workflowWithTerminal(workflowOutput)),
      (error) =>
        error instanceof ValidationError &&
        error.errors.some((item) => item.field.includes('outputFormat') && item.message.includes(`"${key}"`))
    );

    const postScriptOutput = Object.fromEntries([[key, 'string']]);
    assert.throws(
      () =>
        validatePostScript({
          name: 'unsafe-output-key',
          content: 'Analyze {{summary}}.',
          outputFormat: postScriptOutput,
        }),
      ValidationError
    );

    const unsafeExtraWorkflow = workflowWithTerminal({ ...terminalOutput });
    unsafeExtraWorkflow.levels[0].steps[0].content = `Analyze {{extra.${key}}}.`;
    assert.throws(
      () => validateWorkflow(unsafeExtraWorkflow),
      (error) => error instanceof ValidationError && error.errors.some((item) => item.message.includes(`extra.${key}`))
    );
  }
});

test('validateScan requires a non-empty severity ranker', () => {
  const base = {
    workflowId: '1',
    postScriptId: '1',
    repo_kind: 'remote',
    repo_full: 'https://github.com/org/repo',
    commit_sha: 'HEAD',
    model: 'gpt-5.5',
    harness: 'codex',
  };
  assert.throws(
    () => validateScan({ ...base }),
    (e) => e instanceof ValidationError && e.errors.some((x) => x.field === 'severity_ranker')
  );
  const v = validateScan({ ...base, severity_ranker: 'A\n\nB' });
  assert.equal(v.severityRanker, 'A\n\nB');
});

test('validateScan labels local repository contents as a snapshot, not a Git revision', () => {
  const valid = validateScan(
    {
      workflowId: '1',
      postScriptId: '1',
      repo_kind: 'local',
      repo_full: 'working-tree',
      model: 'gpt-5.5',
      harness: 'codex',
      severity_ranker: 'Rank by impact.',
      dependencies: [{ kind: 'local', repo_full: 'shared-library' }],
    },
    { localNames: new Set(['working-tree', 'shared-library']) }
  );

  assert.equal(valid.commitSha, 'LOCAL_SNAPSHOT');
  assert.equal(valid.dependencies[0].commitSha, 'LOCAL_SNAPSHOT');
});

test('validateScan accepts live web targets and keeps repository as the default', () => {
  const base = {
    workflowId: '1',
    postScriptId: '1',
    model: 'test-model',
    harness: 'codex',
    severity_ranker: 'Rank by impact.',
  };

  const repo = validateScan({
    ...base,
    repo_kind: 'remote',
    repo_full: 'https://github.com/org/repo',
    commit_sha: 'HEAD',
  });
  assert.equal(repo.targetKind, 'repository');
  assert.equal(repo.targetSpec, null);

  const web = validateScan({ ...base, target_kind: 'web_app', target_url: 'app.example.com/login#frag' });
  assert.equal(web.repoKind, 'web');
  assert.equal(web.commitSha, 'LIVE_TARGET');
  assert.equal(web.repoFull, 'https://app.example.com/login');
  assert.deepEqual(web.targetSpec, {
    kind: 'web_app',
    start_urls: ['https://app.example.com/login'],
    entries: ['app.example.com'],
  });

  const domain = validateScan({ ...base, target_kind: 'domain', target_domain: 'https://Example.com/path' });
  assert.equal(domain.repoFull, 'example.com');
  assert.deepEqual(domain.targetSpec.entries, ['example.com']);
  assert.deepEqual(domain.scopePolicy.hosts.map((host) => host.value), ['example.com', '*.example.com']);
  const wildcard = validateScan({ ...base, target_kind: 'domain', target_domain: '*.example.com' });
  assert.deepEqual(wildcard.targetSpec.entries, ['*.example.com']);
  assert.deepEqual(wildcard.scopePolicy.hosts.map((host) => host.value), ['*.example.com']);
  const excluded = validateScan({
    ...base,
    target_kind: 'domain',
    target_domain: 'example.com',
    scope_policy: { hosts: [{ value: 'private.example.com', state: 'blocked' }] },
  });
  assert.deepEqual(excluded.scopePolicy.hosts.map((host) => [host.value, host.state]), [
    ['private.example.com', 'blocked'],
  ]);

  const list = validateScan({
    ...base,
    target_kind: 'domain_list',
    target_domains: ['A.example.com', 'b.example.com', 'a.example.com'],
  });
  assert.deepEqual(list.targetSpec.entries, ['a.example.com', 'b.example.com']);
  assert.equal(list.repoScope, 'web target');

  for (const bad of [
    { target_kind: 'web_app', target_url: 'javascript:alert(1)' },
    { target_kind: 'domain', target_domain: 'not a domain' },
    { target_kind: 'domain_list', target_domains: ['not a domain'] },
    { target_kind: 'unknown', target_url: 'https://example.com' },
  ]) {
    assert.throws(() => validateScan({ ...base, ...bad }), ValidationError);
  }

  assert.throws(
    () =>
      validateScan({
        ...base,
        target_kind: 'web_app',
        target_url: 'https://app.example.com',
        dependencies: [{ kind: 'remote', repo_full: 'org/repo' }],
      }),
    (error) => error instanceof ValidationError && error.errors.some((item) => item.field === 'dependencies')
  );
});

test('validateScan imports only scoped web context metadata and rejects invalid context files', () => {
  const base = {
    workflowId: '1',
    postScriptId: '1',
    model: 'test-model',
    harness: 'codex',
    severity_ranker: 'Rank by impact.',
    target_kind: 'web_app',
    target_url: 'https://app.example.com',
  };
  const valid = validateScan({
    ...base,
    web_context_files: [
      {
        filename: 'api.json',
        content: JSON.stringify({
          openapi: '3.0.0',
          servers: [{ url: 'https://app.example.com' }],
          paths: { '/api/profile': { get: { parameters: [{ name: 'expand', in: 'query' }] } } },
        }),
      },
    ],
  });
  assert.equal(valid.targetSpec.context_endpoints.length, 1);
  assert.equal(valid.targetSpec.context_endpoints[0].url, 'https://app.example.com/api/profile');
  assert.equal(valid.targetSpec.context_inventory.imported_endpoints, 1);
  assert.equal(JSON.stringify(valid.targetSpec).includes('"paths"'), false);

  assert.throws(
    () => validateScan({ ...base, web_context_files: [{ filename: 'notes.txt', content: 'private notes' }] }),
    (error) => error instanceof ValidationError && error.errors.some((item) => item.field === 'web_context_files')
  );
});

test('validateScan binds controlled markers to exact scoped routes and configured identities', () => {
  const valid = validateScan({
    workflowId: '1',
    postScriptId: '1',
    model: 'test-model',
    harness: 'codex',
    severity_ranker: 'Rank by impact.',
    target_kind: 'web_app',
    target_url: 'https://app.example.com',
    auth_profiles: [
      { label: 'owner', kind: 'bearer', secret_ref: 'owner.json', role: 'owner' },
      { label: 'member', kind: 'bearer', secret_ref: 'member.json', role: 'member' },
    ],
    controlled_test_objects: [
      {
        url: 'https://app.example.com/api/records/fixture-1?view=private',
        owner_label: 'owner',
        attacker_label: 'member',
        response_marker: 'PAH-CANARY-42',
        property_name: 'record.privateNote',
      },
    ],
  });
  assert.equal(valid.targetSpec.controlled_test_objects[0].url, 'https://app.example.com/api/records/fixture-1?view=');
  const endpoint = valid.targetSpec.context_endpoints[0];
  assert.equal(endpoint.url, 'https://app.example.com/api/records/fixture-1?view=');
  assert.deepEqual(endpoint.workflow_hints, ['controlled_test_object']);
  assert.equal(endpoint.params[0], 'view');

  assert.throws(
    () =>
      validateScan({
        workflowId: '1',
        postScriptId: '1',
        model: 'test-model',
        harness: 'codex',
        severity_ranker: 'Rank by impact.',
        target_kind: 'web_app',
        target_url: 'https://app.example.com',
        auth_profiles: [
          { label: 'owner', kind: 'bearer' },
          { label: 'member', kind: 'bearer' },
        ],
        controlled_test_objects: [
          {
            url: 'https://outside.example.invalid/api/records/fixture-1',
            owner_label: 'owner',
            attacker_label: 'member',
            response_marker: 'PAH-CANARY-42',
          },
        ],
      }),
    (error) => error instanceof ValidationError && error.errors.some((item) => item.field.endsWith('.url'))
  );
});

test('validateScan enforces model provider and harness compatibility after normalization', () => {
  const base = {
    workflowId: '1',
    postScriptId: '1',
    repo_kind: 'remote',
    repo_full: 'https://github.com/org/repo',
    commit_sha: 'HEAD',
    model: 'test-model',
    severity_ranker: 'Rank by impact.',
  };

  assert.equal(validateScan({ ...base, model_provider: 'codex', harness: 'codex-cli' }).harness, 'codex');
  assert.equal(validateScan({ ...base, model_provider: 'claude', harness: 'claude-code' }).modelProvider, 'claude');
  assert.equal(validateScan({ ...base, model_provider: 'openrouter', harness: 'codex' }).harness, 'codex');
  assert.equal(validateScan({ ...base, model_provider: 'openrouter', harness: 'claude-code' }).harness, 'claude-code');

  for (const [model_provider, harness] of [
    ['codex', 'claude-code'],
    ['claude', 'codex'],
    ['openrouter', 'cursor'],
  ]) {
    assert.throws(
      () => validateScan({ ...base, model_provider, harness }),
      (e) =>
        e instanceof ValidationError &&
        e.errors.some(
          (error) =>
            error.field === 'harness' &&
            error.message.includes(`model provider "${model_provider}"`) &&
            error.message.includes(`Harness "${harness}"`)
        )
    );
  }
});
