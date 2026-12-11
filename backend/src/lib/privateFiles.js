import { execFile as execFileCallback } from 'node:child_process';
import { chmod, mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { promisify } from 'node:util';
import { join } from 'node:path';

const execFile = promisify(execFileCallback);

async function restrictPermissions(path, { directory = false } = {}) {
  if (process.platform !== 'win32') {
    await chmod(path, directory ? 0o700 : 0o600);
    return;
  }

  const username = process.env.USERNAME;
  const authority = process.env.USERDOMAIN || process.env.COMPUTERNAME;
  if (!username) throw new Error('Current Windows account could not be determined for the private secret store.');
  const account = authority ? `${authority}\\${username}` : username;
  const inherited = directory ? '(OI)(CI)' : '';
  const grants = [`${account}:${inherited}(F)`, `*S-1-5-18:${inherited}(F)`];
  try {
    await execFile('icacls.exe', [path, '/inheritance:r', '/grant:r', ...grants], {
      windowsHide: true,
      timeout: 5_000,
    });
  } catch {
    throw new Error('Could not restrict permissions for the private secret store.');
  }
}

export async function ensurePrivateDirectory(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  await restrictPermissions(path, { directory: true });
}

export async function writePrivateJson(directory, filename, payload) {
  await ensurePrivateDirectory(directory);
  const destination = join(directory, filename);
  const temporary = join(directory, `.${filename}.${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, JSON.stringify(payload), { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    await restrictPermissions(temporary);
    await rename(temporary, destination);
    await restrictPermissions(destination);
    return destination;
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}
