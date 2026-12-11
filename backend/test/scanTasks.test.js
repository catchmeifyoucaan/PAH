import test from 'node:test';
import assert from 'node:assert/strict';

import { loadScanTasksResponse } from '../src/routes/scans.js';

function fakeClient({ scan, campaign = null, tasks = [], grouped = [] }) {
  const calls = { groupBy: [] };
  return {
    calls,
    scan: { findUnique: async () => scan },
    webCampaign: { findUnique: async () => campaign },
    scanAuthProfile: { findMany: async () => [] },
    webTask: {
      findMany: async () => tasks,
      groupBy: async (args) => {
        calls.groupBy.push(args);
        return grouped;
      },
    },
  };
}

test('scan tasks are rejected for repository scans', async () => {
  const result = await loadScanTasksResponse('7', fakeClient({ scan: { id: 7n, targetKind: 'repository' } }));
  assert.equal(result.status, 409);
});

test('scan tasks return 404 for a missing scan', async () => {
  const result = await loadScanTasksResponse('7', fakeClient({ scan: null }));
  assert.equal(result.status, 404);
});

test('scan tasks serialize campaign, counts and task rows', async () => {
  const client = fakeClient({
    scan: { id: 7n, targetKind: 'web_app' },
    campaign: {
      id: 3n,
      phase: 'attack',
      state: 'running',
      stopReason: null,
      budget: { wall_seconds: 60 },
      counters: { solvers: 2, findings: 1 },
      startedAt: null,
      finishedAt: null,
      updatedAt: new Date('2026-01-01T00:00:00Z'),
    },
    tasks: [
      {
        id: 11n,
        targetId: 4n,
        endpointId: 9n,
        vulnClass: 'sqli',
        authProfile: 'none',
        priority: 90,
        state: 'done',
        attempts: 1,
        vulnerabilityId: 21n,
        summary: 'boolean differential confirmed',
        input: { url: 'https://app.test/search', params: ['q'] },
        result: {
          rejected_finding_candidates: 2,
          candidate_diagnostics: [
            {
              candidate_index: 3,
              stage: 'validator',
              reason: 'replay did not confirm the claim',
              evidence_id: '44',
              candidate: {
                title: 'Potential issue',
                url: 'https://user:password@app.test/search?token=private&q=secret',
                evidence: 'redacted diagnostic',
              },
            },
          ],
          candidate_artifact: {
            id: '45',
            relative_path: 'evidence/candidates/task-11.json',
            sha256: 'a'.repeat(64),
            candidate_count: 1,
          },
        },
        createdAt: new Date('2026-01-01T00:00:00Z'),
        updatedAt: new Date('2026-01-01T00:00:00Z'),
      },
    ],
    grouped: [
      { state: 'done', _count: { _all: 1 } },
      { state: 'pending', _count: { _all: 2 } },
    ],
  });
  const result = await loadScanTasksResponse(7n, client);
  assert.equal(result.status, 200);
  assert.deepEqual(result.body.counts, { done: 1, pending: 2 });
  assert.equal(result.body.taskCount, 3);
  assert.equal(result.body.campaign.phase, 'attack');
  assert.equal(result.body.campaign.id, '3');
  assert.equal(result.body.browser.provider, 'playwright');
  assert.equal(result.body.browser.boxEnabled, false);
  assert.equal(result.body.browser.scopeGate.state, 'blocked');
  assert.equal(result.body.browser.pauseReason, null);
  assert.equal(result.body.tasks[0].id, '11');
  assert.equal(result.body.tasks[0].vulnerabilityId, '21');
  assert.equal(result.body.tasks[0].vulnClass, 'sqli');
  assert.equal(result.body.tasks[0].rejectedFindingCandidates, 2);
  assert.equal(result.body.tasks[0].candidateDiagnostics[0].candidate.url, 'https://app.test/search?token=&q=');
  assert.equal(result.body.tasks[0].candidateDiagnostics[0].evidenceId, '44');
  assert.equal(result.body.tasks[0].candidateArtifact.id, '45');
  assert.equal(client.calls.groupBy[0].where.scanId, 7n);
});

test('grouped routes stay not tested when their representative failed', async () => {
  const representative = {
    id: 9n,
    targetId: 4n,
    endpointId: 2n,
    vulnClass: 'idor',
    authProfile: 'none',
    priority: 90,
    state: 'failed',
    attempts: 2,
    vulnerabilityId: null,
    summary: 'harness failed',
    input: { url: 'https://app.test/api/users/1', candidate_routes: [{ url: 'https://app.test/api/users/1' }] },
    result: { diagnostic: { code: 'start_failed', retryable: true } },
    createdAt: new Date('2026-01-01T00:00:00Z'),
    updatedAt: new Date('2026-01-01T00:00:00Z'),
  };
  const alias = {
    ...representative,
    id: 10n,
    endpointId: 3n,
    state: 'grouped',
    summary: 'legacy representative coverage label',
    input: { url: 'https://app.test/api/users/2' },
    result: { grouped_into: 9, route_count: 2 },
  };
  const client = {
    scan: { findUnique: async () => ({ id: 7n, targetKind: 'domain' }) },
    webCampaign: { findUnique: async () => null },
    scanAuthProfile: { findMany: async () => [] },
    webTask: {
      findMany: async (args) => {
        if (args.where?.state === 'grouped') return [{ result: alias.result }];
        if (args.where?.id?.in) return [{ id: 9n, state: 'failed' }];
        return [representative, alias];
      },
      groupBy: async (args) =>
        args.by.includes('vulnClass')
          ? [
              { vulnClass: 'idor', state: 'failed', _count: { _all: 1 } },
              { vulnClass: 'idor', state: 'grouped', _count: { _all: 1 } },
            ]
          : [
              { state: 'failed', _count: { _all: 1 } },
              { state: 'grouped', _count: { _all: 1 } },
            ],
    },
  };

  const response = await loadScanTasksResponse(7n, client);

  assert.equal(response.status, 200);
  assert.equal(response.body.uncoveredGroupedCount, 1);
  assert.equal(response.body.tasks[1].representativeState, 'failed');
  assert.match(response.body.tasks[1].summary, /not tested/);
  assert.equal(response.body.tasks[1].routeCount, 1);
});

test('agent-led scan progress includes a sanitized checkpoint and recent audit events', async () => {
  const client = fakeClient({
    scan: { id: 8n, targetKind: 'domain' },
    campaign: {
      id: 4n,
      phase: 'attack',
      state: 'running',
      stopReason: null,
      counters: { requests: 6, findings: 1 },
      agentState: {
        mode: 'lead_agent',
        status: 'ready',
        turn: 2,
        codex_session_id: 'private-session-reference',
        last_focus: 'Compare supplied roles against the controlled object.',
        active_seconds: 55,
        checkpoint: { summary: 'Mapped API access.', next_focus: 'Compare roles.' },
        route_dispositions: {
          'GET https://app.test/profile': { status: 'tested', summary: 'Allowed request recorded.', turn: 2 },
        },
      },
    },
  });
  client.webAgentEvent = {
    findMany: async () => [
      {
        id: 17n,
        branchId: 'lead',
        eventType: 'request',
        state: 'allowed',
        summary: 'GET https://app.test/profile · 200',
        payload: { method: 'GET', target: 'https://app.test/profile' },
        insertedAt: new Date('2026-01-01T00:00:00Z'),
      },
    ],
  };

  const response = await loadScanTasksResponse(8n, client);

  assert.equal(response.body.campaign.agentState.status, 'ready');
  assert.equal(response.body.campaign.agentState.routeDispositions[0].status, 'tested');
  assert.equal(response.body.campaign.agentState.codex_session_id, undefined);
  assert.equal(response.body.agentEvents[0].id, '17');
  assert.equal(response.body.agentEvents[0].type, 'request');
});
