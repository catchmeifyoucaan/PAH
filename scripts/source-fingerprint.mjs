#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], {
  cwd: root,
  encoding: 'utf8',
})
  .split('\0')
  .filter(Boolean)
  .sort();
const hash = createHash('sha256');
const excludedDirectories = new Set(['.git', '.data', 'node_modules', 'dist', 'build', 'coverage']);
const secretExtensions = new Set(['.pem', '.key', '.p12', '.pfx', '.jks']);
for (const relative of files) {
  const segments = relative.split(/[\\/]/);
  const basename = segments.at(-1) || '';
  if (segments.some((segment) => excludedDirectories.has(segment))) continue;
  if (basename === '.env' || basename.startsWith('.env.') && basename !== '.env.example') continue;
  if (secretExtensions.has(path.extname(basename).toLowerCase())) continue;
  const absolute = path.resolve(root, relative);
  if (!absolute.startsWith(`${root}${path.sep}`) || !existsSync(absolute)) continue;
  try {
    const real = realpathSync(absolute);
    if (!real.startsWith(`${realpathSync(root)}${path.sep}`) || !lstatSync(absolute).isFile()) continue;
    hash.update(relative.replaceAll('\\', '/'));
    hash.update('\0');
    hash.update(readFileSync(real));
    hash.update('\0');
  } catch {
    // Unreadable or external symlink targets are not part of the build identity.
  }
}
process.stdout.write(hash.digest('hex').slice(0, 20));
