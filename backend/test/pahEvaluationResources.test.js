import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evaluationContent, ensurePahEvaluationResources } from '../src/lib/pahEvaluationResources.js';

test('evaluation instructions resolve placeholders and conflicting output rules', () => {
  const content = evaluationContent(
    'set current_state to candidate\n' +
      '**When a trigger fires, emit the corresponding marker BEFORE continuing.**\n' +
      '**Rules:** Triggers are mandatory. Use markers.\n' +
      '`agents/context-engine/shared-protocol.md`\n' +
      'confidence: number from 1-10 (10 = highly confident)'
  );
  assert.match(content, /set pah_current_state/);
  assert.doesNotMatch(content, /BEFORE continuing|Triggers are mandatory|agents\/context-engine|1-10/);
});

test('evaluation installation is opt-in and idempotent', async () => {
  let transactions = 0;
  const skills = [{ slug: 'pah-context-engine', name: 'Context', content: 'context' }];
  const scripts = [{ name: 'PAH Judge', content: 'set current_state to candidate', outputFormat: '{}' }];
  const createdSkills = new Map();
  const createdScripts = new Map();
  const tx = {
    $executeRaw: async () => {},
    agentSkill: {
      findMany: async () => skills,
      findUnique: async ({ where }) => createdSkills.get(where.slug),
      create: async ({ data }) => createdSkills.set(data.slug, data),
    },
    postScript: {
      findMany: async () => scripts,
      findFirst: async ({ where }) => createdScripts.get(where.name),
      create: async ({ data }) => createdScripts.set(data.name, data),
    },
  };
  const db = {
    $transaction: async (fn) => {
      transactions++;
      return fn(tx);
    },
  };
  await ensurePahEvaluationResources(db, false);
  assert.equal(transactions, 0);
  await ensurePahEvaluationResources(db, true);
  await ensurePahEvaluationResources(db, true);
  assert.equal(createdSkills.size, 1);
  assert.equal(createdScripts.size, 1);
  assert.equal(scripts[0].content, 'set current_state to candidate');
  assert.equal(JSON.parse(createdScripts.get('PAH Judge v2 evaluation').outputFormat).evaluation_status, 'string');
});
