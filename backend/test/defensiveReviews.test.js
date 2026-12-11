import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { prepareArtifact, prepareReview } from '../src/lib/defensiveReview.js';
import { availableReviewProviders, modelInput, requestReviewQuestions } from '../src/lib/reviewModel.js';

test('review intake rejects ambiguous targets and retains only evidence metadata', () => {
  assert.throws(() => prepareReview({ kind: 'web', url: 'https://operator:secret@example.com/' }), /Validation failed/);
  assert.throws(
    () => prepareReview({ kind: 'repository', source: 'github', repository: 'https://example.com/org/repo' }),
    /Validation failed/
  );
  assert.throws(() => prepareReview({ kind: 'repository', repository: 'project', ref: '--bad' }), /Validation failed/);
  assert.throws(() => prepareReview({ kind: 'repository', repository: '../outside' }), /Validation failed/);
  const artifact = prepareArtifact({
    type: 'configuration',
    name: 'example.json',
    content: '{"secret":"fixture value"}',
  });
  assert.deepEqual(artifact.details, { topLevelFields: 1 });
  assert.doesNotMatch(JSON.stringify(artifact), /fixture value/);
});

const databaseUrl = process.env.OPEN_KRITT_TEST_DATABASE_URL;
test('ChatGPT Reviews is opt-in and pins GPT-6 Luna', () => {
  assert.deepEqual(availableReviewProviders({}), ['local']);
  assert.deepEqual(availableReviewProviders({ OPEN_KRITT_REVIEW_CODEX_LOGIN: '1' }), ['local', 'codex']);
  const review = prepareReview({
    kind: 'web',
    url: 'https://example.invalid',
    modelProvider: 'codex',
    model: 'ignored',
  });
  assert.equal(review.model, 'gpt-6-luna');
});

test('provider requests use only evidence metadata and reject unknown references', async () => {
  const job = {
    kind: 'fix',
    model: 'fixture',
    modelProvider: 'openai',
    checkpoints: {
      inventory: {
        counts: { ci: 1 },
        evidence: [{ id: 'ci-1', category: 'ci', details: { checks: [{ name: 'private label', status: 'passed' }] } }],
      },
    },
  };
  const env = { OPEN_KRITT_REVIEW_OPENAI_API_KEY: 'fixture' };
  const input = modelInput(job);
  assert.doesNotMatch(input, /private label/);
  const send = (reference) =>
    requestReviewQuestions(job, input, undefined, {
      env,
      fetchImpl: async (url, options) => {
        assert.equal(url, 'https://api.openai.com/v1/responses');
        assert.deepEqual(JSON.parse(options.body).tools, []);
        const output = JSON.stringify({
          questions: [{ text: 'Do these checks cover the documented behavior?', evidenceIds: [reference] }],
        });
        return Response.json({
          output: [{ content: [{ type: 'output_text', text: '```json\n' + output + '\n```' }] }],
          usage: { total_tokens: 17 },
        });
      },
    });
  await assert.rejects(send('other'), /valid evidence references/);
  assert.equal((await send('ci-1')).tokens, 17);
});

test(
  'target-first reviews persist stages, accept evidence, retry once, and export decisions',
  { skip: !databaseUrl },
  async (t) => {
    process.env.DATABASE_URL = databaseUrl;
    process.env.OPEN_KRITT_REVIEW_OPENAI_API_KEY = 'fixture-key';
    const temp = realpathSync(tmpdir());
    const root = mkdtempSync(join(temp, 'open-kritt-test-reviews-'));
    t.after(() => {
      assert.equal(dirname(realpathSync(root)), temp);
      rmSync(root, { recursive: true });
    });
    process.env.LOCAL_REPOS_PATH = root;
    const repo = join(root, 'example');
    mkdirSync(repo);
    const git = (...args) => execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim();
    git('init', '-q');
    git('config', 'user.email', 'qa@example.invalid');
    git('config', 'user.name', 'Reviews QA');
    git('config', 'core.autocrlf', 'false');
    writeFileSync(join(repo, 'app.js'), 'export const fixture = 1;\n');
    writeFileSync(join(repo, 'app.test.js'), 'export const testFixture = 1;\n');
    git('add', '.');
    git('commit', '-qm', 'fixture');
    const commit = git('rev-parse', 'HEAD');
    writeFileSync(join(repo, 'untracked.js'), 'untracked-file');

    const { createApp } = await import('../src/app.js');
    const { prisma } = await import('../src/db.js');
    const { processReviewStage } = await import('../src/lib/reviewQueue.js');
    const server = createApp({ enableEvidenceReviews: true }).listen(0, '127.0.0.1');
    await once(server, 'listening');
    const queue = prisma.defensiveReview;
    const created = [];
    let scan;
    t.after(async () => {
      try {
        await queue.deleteMany({ where: { id: { in: created } } });
        if (scan) {
          await prisma.vulnerability.deleteMany({ where: { scanId: scan.id } });
          await prisma.scan.deleteMany({ where: { id: scan.id } });
        }
      } finally {
        await new Promise((resolve) => server.close(resolve));
        await prisma.$disconnect();
      }
    });
    const base = `http://127.0.0.1:${server.address().port}/api/reviews`;
    async function request(path = '', body, expected = 200) {
      const response = await fetch(
        `${base}${path}`,
        body === undefined
          ? {}
          : {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body),
            }
      );
      const json = await response.json();
      assert.equal(response.status, expected, JSON.stringify(json));
      return json;
    }
    async function create(body) {
      const row = await request('', body, 202);
      created.push(row.id);
      return row.id;
    }
    async function drain(services) {
      for (let step = 0; step < 16; step += 1) if (!(await processReviewStage(queue, services))) return;
      assert.fail('The review queue did not settle.');
    }
    const action = (id, action, extra) => request(`/${id}/actions`, { action, ...extra });
    assert.deepEqual((await request('/options')).localRepositories, ['example']);

    const repository = await create({ kind: 'repository', repository: 'example' });
    await processReviewStage(queue);
    const firstStage = await request(`/${repository}`);
    assert.equal(firstStage.currentStage, 'inventory');
    await action(repository, 'pause');
    assert.equal(await processReviewStage(queue), false);
    await action(repository, 'resume');
    await queue.update({
      where: { id: repository },
      data: {
        status: 'running',
        leaseToken: '00000000-0000-4000-8000-000000000001',
        leaseStartedAt: new Date(Date.now() - 92000),
        leaseUntil: new Date(Date.now() - 2000),
      },
    });
    await drain();
    const repoResult = await request(`/${repository}`);
    assert.equal(repoResult.status, 'completed');
    assert.equal(repoResult.checkpoints.report.revision, commit);
    assert.deepEqual(
      repoResult.checkpoints.inventory.evidence.map(({ path }) => path),
      ['app.js', 'app.test.js']
    );
    assert.equal(repoResult.acceptance, null);
    assert.equal((await action(repository, 'accept')).acceptance.decision, 'accept');

    const web = await create({ kind: 'web', url: 'https://example.invalid/api' });
    await drain();
    assert.equal((await request(`/${web}`)).status, 'needs_input');
    await request(`/${web}/actions`, { action: 'resume' }, 422);
    const specification = {
      type: 'api_spec',
      name: 'api.json',
      content: '{"openapi":"3.1.0","paths":{"/status":{"get":{}}}}',
    };
    await request(`/${web}/artifacts`, specification);
    await action(web, 'resume');
    await drain();
    const exported = await request(`/${web}/export`);
    assert.equal(exported.review.status, 'completed');
    assert.match(exported.review.checkpoints.report.observations[0].text, /1 operations across 1 paths/);
    assert.doesNotMatch(JSON.stringify(exported), /"content"|leaseToken/);

    scan = await prisma.scan.create({
      data: {
        workflowId: 0n,
        postScriptId: 0n,
        repoFull: 'example/fixture',
        commitSha: commit,
        repoScope: 'fixture',
        dependencies: [],
        configuration: {},
        model: 'fixture',
        harness: 'codex',
        config: {},
        scopes: {},
        status: 'completed',
      },
    });
    const finding = await prisma.vulnerability.create({
      data: {
        scanId: scan.id,
        workflowId: 0n,
        scanMetadataId: 0n,
        prevId: 0n,
        jsonAnswer: { summary: 'Fixture finding' },
      },
    });
    const fix = await create({ kind: 'fix', findingId: String(finding.id), revision: commit });
    await drain();
    assert.equal((await request(`/${fix}`)).status, 'needs_input');
    await request(`/${fix}/artifacts`, {
      type: 'patch',
      name: 'fix.diff',
      content: '+++ b/app.js\n@@ -1 +1 @@\n-before\n+after',
    });
    await request(`/${fix}/artifacts`, {
      type: 'ci',
      name: 'ci.json',
      content: JSON.stringify({ revision: commit, checks: [{ name: 'Unit tests', status: 'passed' }] }),
    });
    await action(fix, 'resume');
    await drain();
    const fixResult = await request(`/${fix}`);
    assert.equal(fixResult.target.title, 'Fixture finding');
    assert.equal(fixResult.status, 'completed');
    assert.match(fixResult.checkpoints.report.observations.at(-1).text, /1 of 1 supplied checks/);

    const withModel = await create({
      kind: 'web',
      url: 'https://example.invalid',
      modelProvider: 'openai',
      model: 'fixture',
      budgetTokens: 0,
      artifacts: [specification],
    });
    let calls = 0;
    const model = async (_job, input) => {
      calls += 1;
      assert.doesNotMatch(input, /\/status|example\.invalid|fixture-key/);
      if (calls === 1) throw Object.assign(new Error('Temporary provider failure.'), { transient: true });
      return { questions: [], tokens: 10 };
    };
    await drain({ model });
    assert.equal((await request(`/${withModel}`)).status, 'paused');
    assert.equal(calls, 0);
    await action(withModel, 'resume', { budgetTokens: 16000 });
    await drain({ model });
    assert.equal((await request(`/${withModel}`)).status, 'completed');
    assert.equal(calls, 2);
  }
);
