import { Router } from 'express';
import { prisma } from '../db.js';
import {
  prepareArtifact,
  prepareBudget,
  prepareReview,
  recommendation,
  serializeReview,
  TERMINAL,
} from '../lib/defensiveReview.js';
import { listLocalRepos } from '../lib/localRepos.js';
import { availableReviewProviders } from '../lib/reviewModel.js';

const UUID = /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i;

export function createReviewsRouter({ db = prisma, env = process.env } = {}) {
  const router = Router();
  const queue = db.defensiveReview;

  async function find(req, res) {
    const row = UUID.test(req.params.id) && (await queue.findUnique({ where: { id: req.params.id } }));
    if (!row) res.status(404).json({ error: 'Review not found.' });
    return row;
  }

  async function commit(row, data, res) {
    const updated = await queue.updateMany({
      where: { id: row.id, revision: row.revision },
      data: {
        ...data,
        revision: { increment: 1 },
      },
    });
    if (!updated.count) return res.status(409).json({ error: 'The review changed. Refresh and try again.' });
    return res.json(serializeReview(await queue.findUnique({ where: { id: row.id } })));
  }

  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  router.get('/options', (req, res) =>
    res.json({
      providers: availableReviewProviders(env),
      localRepositories: listLocalRepos()
        .filter(({ isGit }) => isGit)
        .map(({ name }) => name),
    })
  );

  router.get('/', async (req, res) => {
    const rows = await queue.findMany({
      orderBy: [{ insertedAt: 'desc' }, { id: 'desc' }],
      take: 100,
      select: {
        id: true,
        kind: true,
        target: true,
        status: true,
        stage: true,
        reason: true,
        acceptance: true,
        insertedAt: true,
      },
    });
    res.json(rows.map(serializeReview));
  });

  router.post('/', async (req, res) => {
    let finding;
    if (req.body?.kind === 'fix' && req.body.findingId) {
      const id = String(req.body.findingId);
      if (!/^[1-9]\d{0,18}$/.test(id) || BigInt(id) > 9_223_372_036_854_775_807n) {
        return res.status(422).json({ error: 'Invalid finding ID.' });
      }
      const source = await db.vulnerability.findUnique({ where: { id: BigInt(id) }, select: { jsonAnswer: true } });
      if (!source) return res.status(404).json({ error: 'Finding not found.' });
      const summary = source.jsonAnswer?.summary;
      finding = {
        id,
        title: typeof summary === 'string' && summary.trim() ? summary.trim().slice(0, 300) : `Finding ${id}`,
      };
    }
    const data = prepareReview(req.body, { finding });
    if (!availableReviewProviders(env).includes(data.modelProvider)) {
      return res.status(422).json({ error: 'The selected Reviews provider credential is unavailable.' });
    }
    res.status(202).json(serializeReview(await queue.create({ data })));
  });

  router.get('/:id', async (req, res) => {
    const row = await find(req, res);
    if (row) res.json(serializeReview(row));
  });

  router.get('/:id/export', async (req, res) => {
    const row = await find(req, res);
    if (row)
      res.attachment(`open-kritt-review-${row.id}.json`).json({ schemaVersion: 1, review: serializeReview(row) });
  });

  router.post('/:id/artifacts', async (req, res) => {
    const row = await find(req, res);
    if (!row) return;
    if (!['paused', 'needs_input'].includes(row.status) || (row.leaseToken && row.leaseUntil > new Date())) {
      return res
        .status(409)
        .json({ error: 'Pause the review and wait for the active stage to settle before adding evidence.' });
    }
    if (row.artifacts.length >= 10) return res.status(422).json({ error: 'This review already has 10 artifacts.' });
    const artifact = prepareArtifact(req.body);
    if (row.artifacts.some((existing) => existing.type === artifact.type && existing.sha256 === artifact.sha256)) {
      return res.status(409).json({ error: 'This evidence is already attached.' });
    }
    const checkpoints = row.checkpoints.intake ? { intake: row.checkpoints.intake } : {};
    if (row.kind === 'repository' && row.checkpoints.inventory) {
      const inventory = row.checkpoints.inventory;
      const { type, ...item } = artifact;
      checkpoints.inventory = { ...inventory, evidence: [{ ...item, category: type }, ...inventory.evidence] };
    }
    return commit(
      row,
      {
        artifacts: [...row.artifacts, artifact],
        checkpoints,
        stage: checkpoints.inventory ? 2 : checkpoints.intake ? 1 : 0,
        stageAttempts: 0,
        reason: 'Evidence added. Resume to review it.',
        leaseToken: null,
        leaseStartedAt: null,
        leaseUntil: null,
      },
      res
    );
  });

  router.post('/:id/actions', async (req, res) => {
    const row = await find(req, res);
    if (!row) return;
    const action = req.body?.action;
    let data;
    if (action === 'pause' && ['queued', 'running'].includes(row.status))
      data = { status: 'paused', reason: 'Paused by operator.' };
    else if (action === 'resume' && ['paused', 'needs_input'].includes(row.status)) {
      const budget = prepareBudget(req.body, row);
      if (budget.budgetSeconds * 1000 <= row.spentMs || budget.budgetTokens < row.spentTokens) {
        return res.status(422).json({ error: 'Raise the review budget above current usage to resume.' });
      }
      if (
        row.status === 'needs_input' &&
        row.kind === 'web' &&
        !row.artifacts.some(({ type }) => ['api_spec', 'configuration', 'report'].includes(type))
      ) {
        return res.status(422).json({ error: recommendation('web') });
      }
      if (row.status === 'needs_input' && row.kind === 'fix' && !row.artifacts.some(({ type }) => type === 'patch')) {
        return res.status(422).json({ error: recommendation('fix') });
      }
      data = { ...budget, status: row.leaseUntil > new Date() ? 'running' : 'queued', reason: null };
    } else if (action === 'cancel' && !TERMINAL.has(row.status))
      data = { status: 'cancelled', reason: 'Cancelled by operator.' };
    else if (['accept', 'request_changes'].includes(action) && row.status === 'completed') {
      data = { acceptance: { decision: action, recordedAt: new Date().toISOString() } };
    } else return res.status(409).json({ error: 'This action is unavailable for the current review state.' });
    return commit(row, data, res);
  });

  return router;
}

export default createReviewsRouter();
