import { randomUUID } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import { STAGES, recommendation } from './defensiveReview.js';
import { modelInput, modelReservation, requestReviewQuestions } from './reviewModel.js';

const LEASE_MS = 90000;
const STAGE_MS = 60000;

function inspectRepository(target, timeout) {
  const worker = new Worker(new URL('./reviewRepository.js', import.meta.url), {
    workerData: { target, deadline: Date.now() + timeout },
    execArgv: [],
  });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      void worker.terminate();
      reject(new Error('Inventory timed out. Resume with more time or narrower repository paths.'));
    }, timeout + 2000);
    worker.once('message', ({ inventory, error }) => {
      clearTimeout(timer);
      if (error) reject(new Error(error));
      else resolve(inventory);
    });
    worker.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    worker.once('exit', (code) => {
      clearTimeout(timer);
      if (code !== 0) reject(new Error('Repository inventory worker exited early.'));
    });
  });
}

function artifactObservation(artifact) {
  const d = artifact.details;
  const description = {
    api_spec: () =>
      `The supplied API specification declares ${d.documentedOperations} operations across ${d.paths} paths.`,
    configuration: () => `The supplied configuration has ${d.topLevelFields} top-level fields.`,
    report: () => `A prior report was supplied (${d.lines} lines). Its conclusions require maintainer review.`,
    patch: () => `The supplied diff contains ${d.hunks} hunks across ${d.fileHeaders} file headers.`,
    ci: () => `The supplied CI record lists ${d.checks.length} checks for ${d.revision}.`,
  }[artifact.type]();
  return { text: description, evidenceIds: [artifact.id] };
}

function inventoryWithArtifacts(job, repository) {
  const { files = [], ...scope } = repository ?? {};
  const artifacts = job.artifacts.map(({ id, type, name, sha256, details }) => ({
    id,
    category: type,
    name,
    sha256,
    details,
  }));
  const evidence = [...artifacts, ...files];
  const gaps = [...(scope.gaps ?? [])];
  if (job.kind === 'web')
    gaps.push('This assessment uses supplied artifacts. Live behavior has no coverage in this report.');
  if (job.kind === 'fix' && !job.artifacts.some(({ type }) => type === 'ci'))
    gaps.push('No CI record was supplied for the proposed fix.');
  return {
    ...scope,
    evidence,
    gaps,
    counts:
      scope.counts ??
      Object.fromEntries(
        artifacts.map(({ category }) => [category, artifacts.filter((item) => item.category === category).length])
      ),
  };
}

function reviewInventory(job) {
  const inventory = job.checkpoints.inventory;
  const observations = job.artifacts.map(artifactObservation);
  const questions = [];
  if (job.kind === 'repository') {
    for (const [category, count] of Object.entries(inventory.counts)) {
      if (category === 'other' || !count) continue;
      observations.push({
        text: `The selected inventory contains ${count} ${category} files.`,
        evidenceIds: inventory.evidence
          .filter((item) => item.category === category)
          .slice(0, 4)
          .map(({ id }) => id),
      });
    }
    questions.push({ text: 'Which tests demonstrate the relevant behavior in this revision?', evidenceIds: [] });
    if (!inventory.counts.test)
      questions.push({
        text: 'Can the maintainer point to test coverage outside the delivered inventory?',
        evidenceIds: [],
      });
  }
  if (job.kind === 'web')
    questions.push({ text: 'Which supplied artifacts describe the currently deployed version?', evidenceIds: [] });
  if (job.kind === 'fix')
    questions.push({
      text: 'Does the proposed change address the reported behavior? The maintainer should review the patch and verify the relevant checks.',
      evidenceIds: [],
    });
  return { observations, questions };
}

function reconcileEvidence(job) {
  const ids = new Set(job.checkpoints.inventory.evidence.map(({ id }) => id));
  const review = job.checkpoints.review;
  const grounded = ({ evidenceIds }) => evidenceIds.length > 0 && evidenceIds.every((id) => ids.has(id));
  const observations = review.observations.filter(grounded);
  const questions = review.questions.filter((item) => !item.evidenceIds.length || grounded(item));
  if (job.kind === 'fix') {
    for (const item of job.artifacts.filter(({ type }) => type === 'ci')) {
      const matches = job.target.revision && item.details.revision === job.target.revision;
      if (!matches)
        questions.push({
          text: 'The supplied CI record does not establish checks for the proposed-fix commit. Supply a matching revision and checks.',
          evidenceIds: [item.id],
        });
      else {
        const passed = item.details.checks.filter(({ status }) => status === 'passed').length;
        observations.push({
          text: `${passed} of ${item.details.checks.length} supplied checks are marked passed for the proposed-fix commit.`,
          evidenceIds: [item.id],
        });
      }
    }
  }
  return { observations, questions, gaps: job.checkpoints.inventory.gaps };
}

function elapsed(job, now) {
  return job.leaseStartedAt ? Math.max(0, Math.min(now - job.leaseStartedAt.getTime(), LEASE_MS)) : 0;
}

async function claim(queue) {
  const now = new Date();
  const ready = { OR: [{ status: 'queued' }, { status: 'running', leaseUntil: { lte: now } }] };
  const row = await queue.findFirst({ where: ready, orderBy: [{ updatedAt: 'asc' }, { id: 'asc' }] });
  if (!row) return null;
  const data = {
    status: 'running',
    reason: null,
    leaseToken: randomUUID(),
    leaseStartedAt: now,
    leaseUntil: new Date(now.getTime() + LEASE_MS),
    spentMs: row.spentMs + elapsed(row, now.getTime()),
  };
  const changed = await queue.updateMany({
    where: { id: row.id, revision: row.revision, ...ready },
    data: { ...data, revision: { increment: 1 } },
  });
  return changed.count ? { ...row, ...data, revision: row.revision + 1 } : null;
}

async function finish(queue, job, result) {
  for (;;) {
    const current = await queue.findUnique({ where: { id: job.id } });
    if (!current || current.leaseToken !== job.leaseToken) return;
    const charge = elapsed(current, Date.now());
    const spentMs = current.spentMs + charge;
    const data = { leaseToken: null, leaseStartedAt: null, leaseUntil: null, spentMs, revision: { increment: 1 } };
    if (result.usedTokens !== undefined)
      data.spentTokens = current.spentTokens - result.reservedTokens + result.usedTokens;
    if (current.status !== 'cancelled') {
      if (result.checkpoint) {
        data.checkpoints = { ...current.checkpoints, [STAGES[current.stage]]: result.checkpoint };
        data.stage = current.stage + 1;
        data.stageAttempts = 0;
      }
      if (current.status !== 'paused') {
        const finished = data.stage === STAGES.length;
        const budgetReached =
          spentMs >= current.budgetSeconds * 1000 ||
          (data.spentTokens !== undefined && data.spentTokens > current.budgetTokens);
        data.status = budgetReached ? 'paused' : finished ? 'completed' : (result.status ?? 'queued');
        data.reason = budgetReached
          ? 'Review budget exhausted. Increase the limit to resume.'
          : (result.reason ?? null);
        // Keep the reporting stage available if it finished after the budget was exceeded.
        if (finished && budgetReached) data.stage = current.stage;
      }
    }
    const changed = await queue.updateMany({
      where: { id: current.id, revision: current.revision, leaseToken: job.leaseToken },
      data,
    });
    if (changed.count) return;
  }
}

async function stageResult(job, { inspect = inspectRepository, model = requestReviewQuestions, reserve }) {
  const remaining = job.budgetSeconds * 1000 - job.spentMs - elapsed(job, Date.now());
  if (remaining < 1) return { status: 'paused', reason: 'Review budget exhausted. Increase the limit to resume.' };
  const timeout = Math.min(STAGE_MS, remaining);
  switch (STAGES[job.stage]) {
    case 'intake':
      return { checkpoint: { profile: job.kind, recommendation: recommendation(job.kind) } };
    case 'inventory': {
      if (
        job.kind === 'web' &&
        !job.artifacts.some(({ type }) => ['api_spec', 'configuration', 'report'].includes(type))
      ) {
        return { status: 'needs_input', reason: recommendation('web') };
      }
      if (job.kind === 'fix' && !job.artifacts.some(({ type }) => type === 'patch')) {
        return { status: 'needs_input', reason: recommendation('fix') };
      }
      let repository;
      if (job.kind === 'repository') {
        try {
          repository = await inspect(job.target, timeout);
        } catch (error) {
          return { status: 'needs_input', reason: error.message };
        }
        if (!repository.files.length)
          return {
            status: 'needs_input',
            reason: 'No supported source, configuration, documentation, or tests were found in the selected scope.',
          };
      }
      return { checkpoint: inventoryWithArtifacts(job, repository) };
    }
    case 'review': {
      const checkpoint = reviewInventory(job);
      if (job.modelProvider === 'local') return { checkpoint };
      if (job.stageAttempts >= 2) return { status: 'failed', reason: 'The model step reached its retry limit.' };
      const input = modelInput(job);
      const reservedTokens = modelReservation(input);
      if (job.spentTokens + reservedTokens > job.budgetTokens)
        return { status: 'paused', reason: 'The next model request exceeds the remaining token budget.' };
      if (!(await reserve(reservedTokens))) return {};
      try {
        const { questions, tokens } = await model(job, input, AbortSignal.timeout(timeout));
        return {
          checkpoint: { ...checkpoint, questions: [...checkpoint.questions, ...questions] },
          reservedTokens,
          usedTokens: Number.isSafeInteger(tokens) && tokens >= 0 && tokens <= 1000000 ? tokens : reservedTokens,
        };
      } catch (error) {
        return { status: error.transient && job.stageAttempts === 0 ? 'queued' : 'failed', reason: error.message };
      }
    }
    case 'evidence':
      return { checkpoint: reconcileEvidence(job) };
    case 'report':
      return {
        checkpoint: {
          ...job.checkpoints.evidence,
          revision: job.checkpoints.inventory.revision ?? job.target.revision ?? null,
        },
      };
    default:
      return { status: 'completed' };
  }
}

export async function processReviewStage(queue, services) {
  const job = await claim(queue);
  if (!job) return false;
  let result;
  try {
    result = await stageResult(job, {
      ...services,
      reserve: async (tokens) =>
        (
          await queue.updateMany({
            where: { id: job.id, leaseToken: job.leaseToken, status: 'running', revision: job.revision },
            data: { spentTokens: { increment: tokens }, stageAttempts: { increment: 1 }, revision: { increment: 1 } },
          })
        ).count > 0,
    });
  } catch {
    result = { status: 'failed', reason: 'The review could not finish this stage.' };
  }
  await finish(queue, job, result);
  return true;
}

// Benchmark control using the same evidence checks with one model attempt and no persisted stages.
export async function runSinglePassReview(data, services) {
  const started = new Date();
  const job = { ...data, stage: 0, checkpoints: {}, spentTokens: 0, spentMs: 0, stageAttempts: 0 };
  let reason;
  let status = 'completed';
  for (const stage of STAGES) {
    const result = await stageResult(
      { ...job, leaseStartedAt: new Date() },
      {
        ...services,
        reserve: (tokens) => {
          job.spentTokens += tokens;
          return true;
        },
      }
    );
    job.spentMs = Date.now() - started.getTime();
    if (result.usedTokens !== undefined) job.spentTokens += result.usedTokens - result.reservedTokens;
    if (result.checkpoint) job.checkpoints[stage] = result.checkpoint;
    if (job.spentMs >= job.budgetSeconds * 1000 || job.spentTokens > job.budgetTokens) {
      status = 'paused';
      reason = 'Review budget exhausted.';
      break;
    }
    if (!result.checkpoint) {
      status = result.status === 'queued' ? 'failed' : result.status || 'failed';
      reason = result.reason;
      break;
    }
    job.stage += 1;
  }
  const { stageAttempts: _attempts, ...result } = job;
  return { ...result, status, reason: reason ?? null, acceptance: null, insertedAt: started, updatedAt: new Date() };
}

export function startReviewQueue(queue, logger) {
  let current;
  const timer = setInterval(() => {
    if (current) return;
    current = processReviewStage(queue)
      .catch((error) => logger.error({ code: error.code }, 'review queue error'))
      .finally(() => {
        current = null;
      });
  }, 750);
  timer.unref();
  return async () => {
    clearInterval(timer);
    await current;
  };
}
