import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inspectReviewScope } from '../backend/src/lib/scopedGit.js';

export { inspectReviewScope };

function check(condition, message) {
  if (!condition) throw new Error(message);
}

export function reviewScopeReport(args) {
  const [manifestPath, ...options] = args;
  const usage = 'Usage: ./kritt review-scope <manifest.json> [--bundle] [--batch N]';
  check(manifestPath, usage);
  let bundle = false;
  let batch;
  for (let index = 0; index < options.length; index += 1) {
    const option = options[index];
    if (option === '--bundle' && !bundle) bundle = true;
    else if (option === '--batch' && batch === undefined && /^[1-9]\d*$/.test(options[index + 1] ?? '')) {
      batch = Number(options[index + 1]);
      index += 1;
    } else throw new Error(usage);
  }
  const path = resolve(manifestPath);
  const manifest = JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
  return inspectReviewScope(manifest, { baseDirectory: dirname(path), bundle, batch });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const report = reviewScopeReport(process.argv.slice(2));
    console.log(JSON.stringify(report, null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
