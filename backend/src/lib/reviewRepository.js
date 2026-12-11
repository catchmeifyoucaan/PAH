import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { parentPort, workerData } from 'node:worker_threads';
import { localReposRoot } from './localRepos.js';
import { gitReader, inspectReviewScope, isScopePath } from './scopedGit.js';

const CONFIG =
  /(?:^|\/)(?:Dockerfile[^/]*|compose[^/]*\.ya?ml|package\.json|pyproject\.toml|Cargo\.toml|go\.mod|[^/]+\.(?:conf|toml|ya?ml))$/i;
const TEST = /(?:^|\/)(?:tests?|__tests__|spec)(?:\/|$)|\.(?:test|spec)\.|(?:^|\/)test_[^/]+/i;
const DOC = /\.(?:md|mdx|rst)$|(?:^|\/)README$/i;
const SOURCE = /\.(?:js|jsx|ts|tsx|py|rb|rs|go|java|kt|c|cpp|cs|php|swift|sh|svelte|vue)$/i;

function classify(path) {
  if (TEST.test(path)) return 'test';
  if (CONFIG.test(path)) return 'configuration';
  if (DOC.test(path)) return 'documentation';
  if (SOURCE.test(path)) return 'source';
  return 'other';
}

function inventory(repository, revision, target, deadline) {
  const git = gitReader(repository, { deadline });
  const root = git(['rev-parse', '--show-toplevel']).toString('utf8').trimEnd();
  if (realpathSync(root) !== repository) throw new Error('Choose the root of a local Git checkout.');
  const top = new TextDecoder('utf8', { fatal: true }).decode(git(['ls-tree', '-z', '--name-only', revision]));
  const entries = top.split('\0').filter(Boolean);
  const include = target.include?.length ? target.include : entries.filter(isScopePath);
  if (!include.length) return { revision, files: [], gaps: ['The commit has no supported files to inventory.'] };
  const scope = inspectReviewScope(
    {
      schemaVersion: 1,
      repository,
      revision,
      include,
      exclude: target.exclude ?? [],
      limits: { files: 500, fileBytes: 1024 * 1024, totalBytes: 8 * 1024 * 1024 },
    },
    { deadline }
  );
  const counts = { source: 0, configuration: 0, test: 0, documentation: 0, other: 0 };
  const files = [];
  for (const file of scope.files) {
    const category = classify(file.path);
    counts[category] += 1;
    if (category !== 'other') files.push({ id: `file-${files.length + 1}`, ...file, category });
  }
  const gaps = [];
  if (scope.coverage.excludedFiles)
    gaps.push(`${scope.coverage.excludedFiles} committed entries were excluded by the selected paths.`);
  if (scope.coverage.otherBatchFiles)
    gaps.push(`${scope.coverage.otherBatchFiles} files fall in later scope batches. This review inventoried batch 1.`);
  if (entries.some((entry) => !isScopePath(entry)))
    gaps.push('Nonportable top-level paths are excluded from automatic selection.');
  if (counts.other)
    gaps.push(`${counts.other} files are outside the source, test, documentation, and configuration categories.`);
  for (const [reason, count] of Object.entries(scope.coverage.omissionsByReason))
    gaps.push(`${count} files omitted (${reason}).`);
  for (const selector of scope.coverage.unmatchedIncludes) gaps.push(`No committed files match ${selector}.`);
  return {
    revision,
    counts,
    files,
    gaps,
    scopeSha256: scope.scopeSha256,
    planSha256: scope.planSha256,
    coverage: scope.coverage,
  };
}

export function collectRepository(target, deadline = Infinity) {
  if (target.source === 'local') {
    const root = realpathSync(localReposRoot());
    const repository = realpathSync(join(root, target.repository));
    if (dirname(repository) !== root || repository !== join(root, target.repository)) {
      throw new Error('Select a direct local Git checkout.');
    }
    const revision = gitReader(repository, { deadline })([
      'rev-parse',
      '--verify',
      '--end-of-options',
      `${target.ref}^{commit}`,
    ])
      .toString('ascii')
      .trim();
    return inventory(repository, revision, target, deadline);
  }

  const parent = realpathSync(tmpdir());
  const checkout = mkdtempSync(join(parent, 'open-kritt-source-review-'));
  try {
    gitReader(checkout, { deadline })(['init', '--quiet']);
    gitReader(checkout, { github: true, token: process.env.OPEN_KRITT_REVIEW_GITHUB_TOKEN, deadline })([
      'fetch',
      '--quiet',
      '--depth=1',
      '--no-tags',
      '--no-recurse-submodules',
      '--',
      `https://github.com/${target.repository}.git`,
      target.ref,
    ]);
    const revision = gitReader(checkout, { deadline })(['rev-parse', '--verify', 'FETCH_HEAD^{commit}'])
      .toString('ascii')
      .trim();
    return inventory(checkout, revision, target, deadline);
  } finally {
    if (dirname(realpathSync(checkout)) === parent) rmSync(checkout, { recursive: true, force: true });
  }
}

if (parentPort && workerData?.target) {
  try {
    parentPort.postMessage({ inventory: collectRepository(workerData.target, workerData.deadline) });
  } catch (error) {
    parentPort.postMessage({ error: error.message });
  }
}
