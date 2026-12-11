import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const FULL_OBJECT_ID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const TREE_LIMIT = 32 * 1024 * 1024;
const DEFAULT_LIMITS = { files: 500, fileBytes: 128 * 1024, totalBytes: 4 * 1024 * 1024 };
const MAX_LIMITS = { files: 5000, fileBytes: 1024 * 1024, totalBytes: 8 * 1024 * 1024 };

function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

function check(condition, message) {
  if (!condition) throw new Error(message);
}

function checkFields(value, fields, name) {
  check(value && typeof value === 'object' && !Array.isArray(value), `${name} must be an object.`);
  for (const key of Object.keys(value))
    check(fields.includes(key), `Unrecognized ${name} field ${JSON.stringify(key)}.`);
}

export function isScopePath(value) {
  return (
    typeof value === 'string' &&
    !/[\\:*?"<>|[\]\p{Cc}\p{Cf}\p{Cs}]/u.test(value) &&
    value.split('/').every((part) => part && part === part.trim() && !['.', '..', '.git'].includes(part.toLowerCase()))
  );
}

function scopePaths(value, name) {
  check(Array.isArray(value), `${name} must be an array of repository-relative paths.`);
  check(
    value.every(isScopePath),
    `${name} must use literal repository-relative files or directories with forward slashes.`
  );
  const paths = [...new Set(value)].sort();
  check(Buffer.byteLength(paths.join('\n')) <= 12_000, `${name} exceeds the total path length limit.`);
  return paths;
}

function scopePolicy(manifest) {
  checkFields(manifest, ['schemaVersion', 'repository', 'revision', 'include', 'exclude', 'limits'], 'manifest');
  check(manifest.schemaVersion === 1, 'Use scope manifest schemaVersion 1.');
  check(
    typeof manifest.repository === 'string' &&
      manifest.repository.trim() &&
      !/^(?:[a-z][a-z\d+.-]*:\/\/|[\\/]{2})/i.test(manifest.repository),
    'repository must be a local Git checkout directory.'
  );
  check(
    typeof manifest.revision === 'string' && FULL_OBJECT_ID.test(manifest.revision),
    'revision must be a full Git commit ID.'
  );
  const include = scopePaths(manifest.include, 'include');
  check(include.length > 0, 'Include at least one explicit file or directory.');
  const exclude = scopePaths(manifest.exclude ?? [], 'exclude');
  const overrides = manifest.limits ?? {};
  checkFields(overrides, Object.keys(DEFAULT_LIMITS), 'limits');
  const limits = { ...DEFAULT_LIMITS, ...overrides };
  for (const [key, value] of Object.entries(limits)) {
    check(
      Number.isSafeInteger(value) && value >= 1 && value <= MAX_LIMITS[key],
      `limits.${key} must be an integer from 1 to ${MAX_LIMITS[key]}.`
    );
  }
  return { schemaVersion: 1, revision: manifest.revision.toLowerCase(), include, exclude, limits };
}

export function gitReader(directory, { github = false, token, timeout = 30_000, deadline = Infinity } = {}) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^(?:GIT_|OPEN_KRITT_REVIEW_)/i.test(key))
  );
  Object.assign(env, {
    GIT_ALLOW_PROTOCOL: github ? 'https' : '',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
    GIT_TERMINAL_PROMPT: '0',
    GIT_NO_LAZY_FETCH: '1',
    GIT_OPTIONAL_LOCKS: '0',
  });
  if (github) {
    env.GIT_CONFIG_COUNT = token ? '2' : '1';
    env.GIT_CONFIG_KEY_0 = 'http.followRedirects';
    env.GIT_CONFIG_VALUE_0 = 'false';
    if (token) {
      env.GIT_CONFIG_KEY_1 = 'http.https://github.com/.extraHeader';
      env.GIT_CONFIG_VALUE_1 = `Authorization: Bearer ${token}`;
    }
  }
  return (args, { input, maxBuffer = TREE_LIMIT } = {}) => {
    const remaining = Math.min(timeout, deadline - Date.now());
    check(remaining > 0, 'Repository inventory reached its time limit.');
    const result = spawnSync('git', ['--no-replace-objects', '--literal-pathspecs', ...args], {
      cwd: directory,
      env,
      input,
      maxBuffer,
      timeout: remaining,
      windowsHide: true,
    });
    if (result.error) throw new Error(`Git ${args[0]} failed. ${result.error.message}`);
    check(
      result.status === 0,
      `Git ${args[0]} failed. Verify that the pinned commit and objects exist in the local checkout.`
    );
    return result.stdout;
  };
}

function matchPath(path, selector) {
  return path === selector || path.startsWith(`${selector}/`);
}

function listFiles(git, policy) {
  const files = [];
  const omitted = [];
  const matched = new Set();
  let excluded = 0;
  const tree = UTF8.decode(git(['ls-tree', '--full-tree', '-r', '-z', policy.revision, '--', ...policy.include]));
  for (const entry of tree.split('\0')) {
    if (!entry) continue;
    const tab = entry.indexOf('\t');
    const [mode, type, objectId] = entry.slice(0, tab).split(' ');
    const path = entry.slice(tab + 1);
    check(tab > 0 && FULL_OBJECT_ID.test(objectId), 'Git returned an invalid tree entry.');
    const selectors = policy.include.filter((selector) => matchPath(path, selector));
    check(selectors.length, 'Git returned a path outside the include list.');
    for (const selector of selectors) matched.add(selector);
    if (policy.exclude.some((selector) => matchPath(path, selector))) {
      excluded += 1;
      continue;
    }
    if (!isScopePath(path)) {
      omitted.push({ path, reason: 'nonportable_path' });
      continue;
    }
    if (type !== 'blob' || !['100644', '100755'].includes(mode)) {
      omitted.push({ path, reason: 'nonregular_entry' });
      continue;
    }
    files.push({ path, objectId });
  }
  return { files, omitted, excluded, unmatchedIncludes: policy.include.filter((path) => !matched.has(path)) };
}

function objectSizes(git, files) {
  if (!files.length) return new Map();
  const ids = [...new Set(files.map(({ objectId }) => objectId))];
  const output = UTF8.decode(
    git(['cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)'], { input: `${ids.join('\n')}\n` })
  );
  const lines = output.trimEnd().split('\n');
  check(lines.length === ids.length, 'Git returned incomplete object metadata.');
  return new Map(
    lines.map((line, index) => {
      const [id, type, size] = line.split(' ');
      const sizeBytes = Number(size);
      check(id === ids[index], 'Git returned unexpected object metadata.');
      if (type === 'missing') return [id, null];
      check(type === 'blob' && Number.isSafeInteger(sizeBytes) && sizeBytes >= 0, 'Git returned an invalid blob size.');
      return [id, sizeBytes];
    })
  );
}

function selectFiles(git, inventory, limits, requestedBatch) {
  const sizes = objectSizes(git, inventory.files);
  const selected = [];
  const batches = [];
  const planHash = createHash('sha256').update(JSON.stringify(inventory.omitted));
  let count = 0;
  let bytes = 0;
  for (const file of inventory.files) {
    const sizeBytes = sizes.get(file.objectId);
    let reason;
    if (sizeBytes === null) reason = 'missing_object';
    else if (sizeBytes > limits.fileBytes) reason = 'file_size_limit';
    else if (sizeBytes > limits.totalBytes) reason = 'total_size_limit';
    if (reason) {
      inventory.omitted.push({ path: file.path, reason });
      planHash.update(JSON.stringify([file.path, file.objectId, reason]));
      continue;
    }
    if (count >= limits.files || bytes + sizeBytes > limits.totalBytes) {
      batches.push({ batch: batches.length + 1, files: count, bytes });
      count = 0;
      bytes = 0;
    }
    const batch = batches.length + 1;
    planHash.update(JSON.stringify([file.path, file.objectId, sizeBytes, batch]));
    if (batch === requestedBatch) selected.push({ ...file, sizeBytes });
    count += 1;
    bytes += sizeBytes;
  }
  if (count) batches.push({ batch: batches.length + 1, files: count, bytes });
  check(
    requestedBatch <= Math.max(batches.length, 1),
    `Review batch ${requestedBatch} is outside the available batch range.`
  );
  return { selected, batches, planSha256: planHash.digest('hex') };
}

function bundleFiles(git, selected, omitted) {
  if (!selected.length) return [];
  const expected = new Map(selected.map(({ objectId, sizeBytes }) => [objectId, sizeBytes]));
  const input = `${[...expected.keys()].join('\n')}\n`;
  const output = git(['cat-file', '--batch'], { input });
  const blobs = new Map();
  let offset = 0;
  for (const [id, sizeBytes] of expected) {
    const newline = output.indexOf(10, offset);
    check(
      newline >= offset && output.toString('ascii', offset, newline) === `${id} blob ${sizeBytes}`,
      'Git returned an unexpected bundle object.'
    );
    const end = newline + 1 + sizeBytes;
    check(output[end] === 10, 'Git returned an incomplete bundle object.');
    const contents = output.subarray(newline + 1, end);
    offset = end + 1;
    const algorithm = id.length === 64 ? 'sha256' : 'sha1';
    const blobId = createHash(algorithm).update(`blob ${sizeBytes}\0`).update(contents).digest('hex');
    check(blobId === id, 'A bundle object did not match its committed Git object ID.');
    try {
      if (!contents.includes(0)) blobs.set(id, { sha256: sha256(contents), text: UTF8.decode(contents) });
    } catch (error) {
      if (!(error instanceof TypeError)) throw error;
    }
  }
  check(offset === output.length, 'Git returned unexpected data past the bundle objects.');

  return selected.flatMap((file) => {
    const blob = blobs.get(file.objectId);
    if (blob) return [{ ...file, ...blob }];
    omitted.push({ path: file.path, reason: 'non_utf8_text' });
    return [];
  });
}

export function inspectReviewScope(
  manifest,
  { baseDirectory = process.cwd(), bundle = false, batch = 1, deadline } = {}
) {
  check(Number.isSafeInteger(batch) && batch >= 1, 'batch must be a positive integer.');
  const policy = scopePolicy(manifest);
  const directory = realpathSync(resolve(baseDirectory, manifest.repository));
  check(!/^[\\/]{2}/.test(directory), 'Use a local checkout path.');
  const git = gitReader(directory, { deadline });
  const root = UTF8.decode(git(['rev-parse', '--show-toplevel'])).replace(/\r?\n$/, '');
  check(realpathSync(root) === directory, 'repository must point to the checkout root.');
  const commit = UTF8.decode(git(['rev-parse', '--verify', `${policy.revision}^{commit}`])).trim();
  check(commit === policy.revision, 'revision must identify a commit directly.');

  const inventory = listFiles(git, policy);
  const { selected, batches, planSha256 } = selectFiles(git, inventory, policy.limits, batch);
  const files = bundle ? bundleFiles(git, selected, inventory.omitted) : selected;
  const { excluded, omitted, unmatchedIncludes } = inventory;
  const reasons = Object.create(null);
  for (const item of omitted) reasons[item.reason] = (reasons[item.reason] ?? 0) + 1;
  const otherBatchFiles = batches.reduce((sum, item) => sum + (item.batch === batch ? 0 : item.files), 0);
  return {
    ...policy,
    mode: bundle ? 'bundle' : 'inventory',
    scopeSha256: sha256(JSON.stringify(policy)),
    planSha256,
    status:
      omitted.length || unmatchedIncludes.length || otherBatchFiles ? 'partial' : files.length ? 'complete' : 'empty',
    batch,
    batches,
    coverage: {
      inScopeFiles: files.length + omitted.length + otherBatchFiles,
      otherBatchFiles,
      budgetedFiles: selected.length,
      budgetedBytes: selected.reduce((sum, file) => sum + file.sizeBytes, 0),
      deliveredFiles: files.length,
      deliveredBytes: files.reduce((sum, file) => sum + file.sizeBytes, 0),
      excludedFiles: excluded,
      omissionsByReason: reasons,
      unmatchedIncludes,
    },
    files,
    omitted,
  };
}
