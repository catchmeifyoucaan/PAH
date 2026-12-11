import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { inspectReviewScope } from './review-scope.mjs';

function fixture(t) {
  const parent = realpathSync(tmpdir());
  const root = mkdtempSync(join(parent, 'kritt-review-scope-'));
  t.after(() => {
    assert.equal(dirname(realpathSync(root)), parent);
    rmSync(root, { recursive: true });
  });
  const repo = join(root, 'repo');
  mkdirSync(repo);
  const git = (args, input) => execFileSync('git', args, { cwd: repo, encoding: 'utf8', input }).trim();
  const write = (path, contents) => {
    const file = join(repo, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, contents);
  };
  git(['init', '-q']);
  git(['config', 'user.email', 'test@example.invalid']);
  git(['config', 'user.name', 'Scope Test']);
  git(['config', 'core.autocrlf', 'false']);
  write('src/app.js', 'export const value = 1;\n');
  write('src/private/internal.js', 'excluded-content\n');
  write('src/private-ish/notes.js', 'included-content\n');
  write('src/media.bin', Buffer.from([1, 0, 2, 255]));
  write('outside.txt', 'out-of-scope-content\n');
  git(['add', '.']);
  const link = git(['hash-object', '-w', '--stdin'], '../outside.txt');
  git(['update-index', '--add', '--cacheinfo', `120000,${link},src/link`]);
  git(['commit', '-qm', 'fixture']);
  const linkedCommit = git(['rev-parse', 'HEAD']);
  git(['update-index', '--add', '--cacheinfo', `160000,${linkedCommit},src/vendor`]);
  git(['commit', '-qm', 'submodule fixture']);
  const revision = git(['rev-parse', 'HEAD']);
  write('src/app.js', 'dirty working tree\n');
  return {
    root,
    manifest: {
      schemaVersion: 1,
      repository: 'repo',
      revision,
      include: ['src', 'src/app.js'],
      exclude: ['src/private'],
    },
  };
}

test('bundle reads the pinned tree and honors deny precedence, overlapping paths, and blob type', (t) => {
  const { root, manifest } = fixture(t);
  const result = inspectReviewScope(manifest, { baseDirectory: root, bundle: true });
  assert.equal(result.status, 'partial');
  assert.deepEqual(
    result.files.map(({ path }) => path),
    ['src/app.js', 'src/private-ish/notes.js']
  );
  assert.equal(result.files[0].text, 'export const value = 1;\n');
  assert.match(result.files[0].sha256, /^[a-f\d]{64}$/);
  assert.equal(result.coverage.excludedFiles, 1);
  assert.equal(result.coverage.inScopeFiles, 5);
  assert.equal(result.coverage.deliveredFiles, 2);
  assert.deepEqual({ ...result.coverage.omissionsByReason }, { nonregular_entry: 2, non_utf8_text: 1 });
  assert.doesNotMatch(JSON.stringify(result), /out-of-scope-content|excluded-content|dirty working tree/);
});

test('inventory applies file and total budgets, reports unmatched selectors, and does not return blob contents', (t) => {
  const { root, manifest } = fixture(t);
  manifest.include.push('missing');
  manifest.limits = { files: 5, fileBytes: 20, totalBytes: 8 };
  const result = inspectReviewScope(manifest, { baseDirectory: root });
  assert.deepEqual(
    result.files.map(({ path }) => path),
    ['src/media.bin']
  );
  assert.equal(result.files[0].text, undefined);
  assert.deepEqual(result.coverage.unmatchedIncludes, ['missing']);
  assert.equal(result.coverage.omissionsByReason.file_size_limit, 1);
  assert.equal(result.coverage.omissionsByReason.total_size_limit, 1);
  assert.equal(result.coverage.deliveredBytes, 4);
});

test('rejects mutable revisions, nonliteral selectors, and accidental selection from a parent repository', (t) => {
  const { root, manifest } = fixture(t);
  const inspect = (change) => inspectReviewScope({ ...manifest, ...change }, { baseDirectory: root });
  assert.throws(() => inspect({ revision: 'HEAD' }), /full Git commit ID/);
  assert.throws(() => inspect({ include: ['../src'] }), /literal repository-relative/);
  assert.throws(() => inspect({ include: ['src/*'] }), /literal repository-relative/);
  assert.throws(() => inspect({ include: [] }), /at least one explicit/);
  assert.throws(() => inspect({ repository: 'repo/src' }), /checkout root/);
  assert.throws(() => inspect({ repository: 'https://example.invalid/repo' }), /local Git checkout/);
});

test('batches preserve the same scope and exhaust the eligible inventory without overlap', (t) => {
  const { root, manifest } = fixture(t);
  manifest.exclude.push('src/link', 'src/media.bin', 'src/vendor');
  manifest.limits = { files: 1 };
  const options = { baseDirectory: root, bundle: true };
  const first = inspectReviewScope(manifest, options);
  const second = inspectReviewScope(manifest, { ...options, batch: 2 });
  assert.equal(first.scopeSha256, second.scopeSha256);
  assert.equal(first.planSha256, second.planSha256);
  assert.equal(first.batches.length, 2);
  assert.deepEqual(first.batches, second.batches);
  assert.equal(first.coverage.inScopeFiles, 2);
  assert.equal(first.coverage.otherBatchFiles, 1);
  assert.equal(first.files[0].path, 'src/app.js');
  assert.equal(second.files[0].path, 'src/private-ish/notes.js');
  assert.throws(() => inspectReviewScope(manifest, { ...options, batch: 3 }), /outside the available batch range/);
});

test('CLI resolves paths from the manifest and returns a deterministic receipt', (t) => {
  const { root, manifest } = fixture(t);
  const script = fileURLToPath(new URL('./review-scope.mjs', import.meta.url));
  const manifestPath = join(root, 'review.json');
  writeFileSync(manifestPath, JSON.stringify({ ...manifest, include: ['src/app.js'] }));
  const run = () => execFileSync(process.execPath, [script, manifestPath, '--bundle'], { encoding: 'utf8' });
  const report = run();
  assert.equal(report, run());
  const result = JSON.parse(report);
  const main = fileURLToPath(new URL('./kritt.mjs', import.meta.url));
  assert.deepEqual(
    JSON.parse(execFileSync(process.execPath, [main, 'review-scope', manifestPath, '--bundle'], { encoding: 'utf8' })),
    result
  );
  assert.equal(result.status, 'complete');
  assert.equal(result.files[0].path, 'src/app.js');
  assert.equal(result.revision, manifest.revision);
  assert.match(result.scopeSha256, /^[a-f\d]{64}$/);
});
