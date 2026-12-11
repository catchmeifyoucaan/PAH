import { createHash, randomUUID } from 'node:crypto';
import { isScopePath } from './scopedGit.js';
import { ValidationError } from './validation.js';
import { CODEX_REVIEW_EFFORT, CODEX_REVIEW_MODEL } from './reviewCodex.js';

export const STAGES = ['intake', 'inventory', 'review', 'evidence', 'report'];
export const PROFILES = { repository: 'Repository Review', web: 'Application Evidence Review', fix: 'Review a Fix' };
export const TERMINAL = new Set(['completed', 'cancelled', 'failed']);
const ARTIFACT_TYPES = ['api_spec', 'configuration', 'report', 'patch', 'ci'];
const GIT_COMMIT = /^(?:[a-f\d]{40}|[a-f\d]{64})$/i;

function invalid(field, message) {
  throw new ValidationError([{ field, message }]);
}

function text(value, field, limit) {
  if (typeof value !== 'string' || !value.trim() || value.length > limit || value.includes('\0')) {
    invalid(field, `Enter text up to ${limit} characters.`);
  }
  return value.trim();
}

function paths(value, field) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 100 || !value.every(isScopePath)) {
    invalid(field, 'Use up to 100 literal repository-relative paths.');
  }
  if (Buffer.byteLength(value.join('\n')) > 12000) invalid(field, 'Path list exceeds 12,000 bytes.');
  return [...new Set(value)];
}

function repoTarget(body) {
  const source = body.source || 'local';
  let repository = text(body.repository, 'repository', 250);
  if (source === 'local') {
    if (!isScopePath(repository) || repository.includes('/') || repository.startsWith('.')) {
      invalid('repository', 'Select an immediate local repository folder.');
    }
  } else if (source === 'github') {
    repository = repository
      .replace(/^https:\/\/github\.com\//i, '')
      .replace(/\.git$/, '')
      .replace(/\/$/, '');
    if (!/^[a-z\d_.-]+\/[a-z\d_.-]+$/i.test(repository) || repository.split('/').some((p) => ['.', '..'].includes(p))) {
      invalid('repository', 'Enter a GitHub owner/repository or repository URL.');
    }
  } else invalid('source', 'Select Local or GitHub.');

  const ref = body.ref ? text(body.ref, 'ref', 150) : 'HEAD';
  if (!/^[a-z\d_][a-z\d._/-]*$/i.test(ref) || ref.includes('..') || ref.endsWith('/')) {
    invalid('ref', 'Enter a branch, tag, or commit ID.');
  }
  return { source, repository, ref, include: paths(body.include, 'include'), exclude: paths(body.exclude, 'exclude') };
}

function urlTarget(value) {
  const input = text(value, 'url', 1000);
  let url;
  try {
    url = new URL(input);
  } catch {
    invalid('url', 'Enter an absolute HTTP or HTTPS URL.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
    invalid('url', 'Use an HTTP or HTTPS URL without credentials, queries, or fragments.');
  }
  return { url: url.href };
}

function objectJson(value, field) {
  try {
    const parsed = JSON.parse(value);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
  } catch {
    /* issue a field-level validation message below */
  }
  invalid(field, 'Supply a valid JSON object.');
}

const isObject = (value) => value && typeof value === 'object' && !Array.isArray(value);

function summarizeArtifact(type, content) {
  if (type === 'api_spec') {
    const spec = objectJson(content, 'artifact.content');
    if (typeof (spec.openapi ?? spec.swagger) !== 'string' || !isObject(spec.paths)) {
      invalid('artifact.content', 'Supply an OpenAPI or Swagger JSON document with a paths object.');
    }
    return {
      paths: Object.keys(spec.paths).length,
      documentedOperations: Object.values(spec.paths)
        .filter(isObject)
        .reduce(
          (total, entry) =>
            total +
            Object.keys(entry).filter((method) => /^(get|put|post|delete|patch|head|options|trace)$/.test(method))
              .length,
          0
        ),
      hasSecurityDeclaration: Object.hasOwn(spec, 'security'),
    };
  }
  if (type === 'ci') {
    const ci = objectJson(content, 'artifact.content');
    if (
      typeof ci.revision !== 'string' ||
      !GIT_COMMIT.test(ci.revision) ||
      !Array.isArray(ci.checks) ||
      !ci.checks.length ||
      ci.checks.length > 100
    ) {
      invalid('artifact.content', 'Supply a commit ID and between 1 and 100 CI checks.');
    }
    const checks = ci.checks.map((check) => {
      const name = text(check?.name, 'artifact.checks.name', 100);
      const status = check?.status;
      if (!['passed', 'failed', 'pending', 'skipped'].includes(status))
        invalid('artifact.checks.status', 'Use passed, failed, pending, or skipped.');
      return { name, status };
    });
    return { revision: ci.revision.toLowerCase(), checks };
  }
  if (type === 'patch') {
    const lines = content.split(/\r?\n/);
    const hunks = lines.filter((line) => /^@@ -\d/.test(line)).length;
    if (!hunks) invalid('artifact.content', 'Supply a unified diff with at least one hunk.');
    return { hunks, fileHeaders: lines.filter((line) => line.startsWith('+++ ')).length };
  }
  if (type === 'configuration') return { topLevelFields: Object.keys(objectJson(content, 'artifact.content')).length };
  return { lines: content.split(/\r?\n/).length };
}

export function prepareArtifact(body) {
  if (!ARTIFACT_TYPES.includes(body?.type)) invalid('artifact.type', 'Choose an evidence type.');
  const content = text(body.content, 'artifact.content', 256 * 1024);
  return {
    id: randomUUID(),
    type: body.type,
    name: text(body.name, 'artifact.name', 200),
    sha256: createHash('sha256').update(body.content).digest('hex'),
    details: summarizeArtifact(body.type, content),
  };
}

export function prepareBudget(body = {}, defaults = { budgetSeconds: 300, budgetTokens: 16000 }) {
  const budgetSeconds = body.budgetSeconds ?? defaults.budgetSeconds;
  const budgetTokens = body.budgetTokens ?? defaults.budgetTokens;
  if (!Number.isInteger(budgetSeconds) || budgetSeconds < 1 || budgetSeconds > 3600)
    invalid('budgetSeconds', 'Use 1 to 3,600 active seconds.');
  if (!Number.isInteger(budgetTokens) || budgetTokens < 0 || budgetTokens > 200000)
    invalid('budgetTokens', 'Use 0 to 200,000 tokens.');
  return { budgetSeconds, budgetTokens };
}

export function prepareReview(body, options = {}) {
  const kind = body?.kind;
  if (!Object.hasOwn(PROFILES, kind)) invalid('kind', 'Choose a repository, web asset, or fix review.');
  let target;
  if (kind === 'repository') target = repoTarget(body);
  else if (kind === 'web') target = urlTarget(body.url);
  else {
    target = { title: text(options.finding?.title ?? body.title, 'title', 300) };
    if (options.finding?.id) target.findingId = options.finding.id;
    if (body.revision !== undefined && body.revision !== '') {
      const revision = text(body.revision, 'revision', 64);
      if (!GIT_COMMIT.test(revision)) invalid('revision', 'Provide the full proposed-fix commit ID.');
      target.revision = revision.toLowerCase();
    }
  }

  const modelProvider = body.modelProvider ?? 'local';
  if (!['local', 'codex', 'openai', 'anthropic'].includes(modelProvider))
    invalid('modelProvider', 'Choose Local, ChatGPT (Codex), OpenAI, or Anthropic.');
  const model =
    modelProvider === 'local' ? null : modelProvider === 'codex' ? CODEX_REVIEW_MODEL : text(body.model, 'model', 100);
  if (model && !/^[a-z\d][a-z\d._-]*$/i.test(model)) invalid('model', 'Enter a provider model ID.');
  const rawArtifacts = body.artifacts ?? [];
  if (!Array.isArray(rawArtifacts) || rawArtifacts.length > 10) invalid('artifacts', 'Supply up to 10 artifacts.');
  return {
    id: randomUUID(),
    kind,
    target,
    modelProvider,
    model,
    artifacts: rawArtifacts.map(prepareArtifact),
    ...prepareBudget(body),
  };
}

export function serializeReview(job) {
  const {
    leaseToken: _token,
    leaseStartedAt: _startedAt,
    leaseUntil: _until,
    stageAttempts: _attempts,
    ...result
  } = job;
  return {
    ...result,
    profile: PROFILES[job.kind],
    currentStage: STAGES[job.stage] ?? null,
    ...(job.modelProvider === 'codex' && { reasoningEffort: CODEX_REVIEW_EFFORT }),
  };
}

export function recommendation(kind) {
  return {
    repository: 'Use a committed Git snapshot to inventory source, configuration, documentation, and tests.',
    web: 'Supply an API specification, configuration, or existing report for this asset.',
    fix: 'Supply the proposed patch. CI records for the proposed revision can provide additional evidence.',
  }[kind];
}
