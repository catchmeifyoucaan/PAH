import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { randomUUID } from 'node:crypto';

const AAD = Buffer.from('open-kritt-box-oauth-v1', 'utf8');

export function boxVaultKey(raw = process.env.OPEN_KRITT_BOX_VAULT_KEY) {
  if (typeof raw !== 'string' || !/^[a-f0-9]{64}$/i.test(raw)) {
    const error = new Error('Box OAuth storage is not configured. Set a 64-character hex vault key on the server.');
    error.statusCode = 409;
    throw error;
  }
  return Buffer.from(raw, 'hex');
}

export function encryptBoxVault(payload, keyBytes) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', keyBytes, iv);
  cipher.setAAD(AAD);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  return {
    version: 1,
    iv: iv.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'),
    ciphertext: ciphertext.toString('base64url'),
  };
}

export function decryptBoxVault(envelope, keyBytes) {
  if (
    !envelope ||
    envelope.version !== 1 ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.tag !== 'string' ||
    typeof envelope.ciphertext !== 'string'
  ) {
    throw new Error('Box OAuth storage is invalid. Disconnect and reconnect Box.');
  }
  try {
    const decipher = createDecipheriv('aes-256-gcm', keyBytes, Buffer.from(envelope.iv, 'base64url'));
    decipher.setAAD(AAD);
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64url'));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64url')),
      decipher.final(),
    ]).toString('utf8');
    const payload = JSON.parse(plaintext);
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('invalid payload');
    return payload;
  } catch {
    throw new Error('Box OAuth storage could not be decrypted. Check the vault key or disconnect and reconnect Box.');
  }
}

export async function readBoxVault(path, keyBytes = boxVaultKey()) {
  try {
    const envelope = JSON.parse(await readFile(path, 'utf8'));
    return decryptBoxVault(envelope, keyBytes);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

export async function writeBoxVault(path, payload, keyBytes = boxVaultKey()) {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') await chmod(directory, 0o700);
  const temporary = join(directory, `.box-oauth-${randomUUID()}.tmp`);
  try {
    await writeFile(temporary, JSON.stringify(encryptBoxVault(payload, keyBytes)), {
      encoding: 'utf8',
      mode: 0o600,
      flag: 'wx',
    });
    if (process.platform !== 'win32') await chmod(temporary, 0o600);
    await rename(temporary, path);
    if (process.platform !== 'win32') await chmod(path, 0o600);
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

export async function deleteBoxVault(path) {
  await rm(path, { force: true });
}
