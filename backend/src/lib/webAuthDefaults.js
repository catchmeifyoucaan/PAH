import { readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';

import { writePrivateJson } from './privateFiles.js';

const DATA_DIR = process.env.OPEN_KRITT_ENGINE_DATA_DIR || '/engine-data';
const DEFAULTS_FILE = 'web-auth-default.json';
const UUID_RE = /^[a-f0-9-]{36}$/i;

function defaultsPath(dataDir) {
  return join(dataDir, DEFAULTS_FILE);
}

async function readDefaults(dataDir) {
  try {
    const value = JSON.parse(await readFile(defaultsPath(dataDir), 'utf8'));
    if (!UUID_RE.test(String(value.identityId || ''))) {
      return {
        error: 'The saved default web identity configuration is invalid. Re-select the default identity in Settings.',
      };
    }
    if (value.mailboxConnectionId && !/^\d+$/.test(String(value.mailboxConnectionId))) {
      return { error: 'The saved default mailbox reference is invalid. Re-select the mailbox in Settings.' };
    }
    return {
      identityId: String(value.identityId),
      mailboxConnectionId: /^\d+$/.test(String(value.mailboxConnectionId || ''))
        ? String(value.mailboxConnectionId)
        : null,
    };
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    return {
      error: 'The saved default web identity configuration is invalid. Re-select the default identity in Settings.',
    };
  }
}

function plainSecretRef(value) {
  const secretRef = String(value || '');
  return secretRef && !secretRef.includes('/') && !secretRef.includes('\\') && !secretRef.startsWith('.')
    ? secretRef
    : null;
}

async function mailboxSecretError(dataDir, mailbox) {
  const secretRef = plainSecretRef(mailbox.secretRef);
  if (!secretRef) return 'The default mailbox credential reference is invalid.';
  try {
    const secret = JSON.parse(await readFile(join(dataDir, 'web-mailboxes', secretRef), 'utf8'));
    if (!secret || typeof secret !== 'object' || Array.isArray(secret)) throw new Error('invalid');
    if (mailbox.provider === 'imap') {
      if (!secret.host || !secret.username || !secret.password) throw new Error('invalid');
    } else if (['gmail', 'microsoft_graph'].includes(mailbox.provider)) {
      if (!secret.client_id || !secret.client_secret || !secret.refresh_token) throw new Error('invalid');
    } else {
      throw new Error('invalid');
    }
    return null;
  } catch {
    return 'The default mailbox credential file is missing or incomplete. Reconnect and check the mailbox in Settings.';
  }
}

export async function getDefaultWebAuthProfile({ client, dataDir = DATA_DIR } = {}) {
  const defaults = await readDefaults(dataDir);
  if (!defaults) return null;
  if (defaults.error) return defaults;

  let identity;
  try {
    identity = JSON.parse(await readFile(join(dataDir, 'web-identities', `${defaults.identityId}.json`), 'utf8'));
  } catch {
    return { error: 'The saved default web identity file is missing. Recreate the identity in Settings.' };
  }
  if (!identity || typeof identity !== 'object' || Array.isArray(identity) || (!identity.email && !identity.username)) {
    return { error: 'The saved default web identity is incomplete. Recreate it in Settings.' };
  }

  let mailboxConnectionId = defaults.mailboxConnectionId;
  if (mailboxConnectionId && client) {
    const mailbox = await client.webMailboxConnection.findUnique({
      where: { id: BigInt(mailboxConnectionId) },
      select: { id: true, provider: true, secretRef: true, status: true },
    });
    if (!mailbox) return { error: 'The default mailbox no longer exists. Select a valid mailbox in Settings.' };
    if (mailbox.status !== 'ready') {
      return { error: 'The default mailbox is not ready. Run its health check in Settings before starting a scan.' };
    }
    const secretError = await mailboxSecretError(dataDir, mailbox);
    if (secretError) return { error: secretError };
  }
  if (!String(identity.password || '') && !identity.passwordless_login) {
    return {
      error:
        'The default identity has no target-account password. A mailbox receives verification messages; it is not a login password.',
    };
  }
  if (identity.passwordless_login && !mailboxConnectionId) {
    return { error: 'Passwordless sign-in is enabled, but no verification inbox is attached to the default identity.' };
  }
  if (identity.allow_signup && !mailboxConnectionId) {
    return { error: 'Account setup is enabled, but no verification inbox is attached to the default identity.' };
  }

  return {
    identityId: defaults.identityId,
    identityLabel: String(identity.label || 'default'),
    email: String(identity.email || ''),
    mailboxConnectionId,
    profile: {
      label: 'pah-hunts',
      kind: 'form',
      role: null,
      secret_ref: `${defaults.identityId}.json`,
      ...(mailboxConnectionId ? { mailbox_connection_id: mailboxConnectionId } : {}),
    },
  };
}

export async function saveDefaultWebAuth({ identityId, mailboxConnectionId = null }, { dataDir = DATA_DIR } = {}) {
  if (!UUID_RE.test(String(identityId || ''))) throw new Error('Choose a saved browser identity.');
  if (mailboxConnectionId !== null && !/^\d+$/.test(String(mailboxConnectionId))) {
    throw new Error('Choose a valid mailbox connection.');
  }
  const identityPath = join(dataDir, 'web-identities', `${identityId}.json`);
  const identity = JSON.parse(await readFile(identityPath, 'utf8'));
  if (!identity || typeof identity !== 'object' || (!identity.email && !identity.username)) {
    throw new Error('The saved browser identity has no email or username.');
  }
  await writePrivateJson(dataDir, DEFAULTS_FILE, {
    identityId: String(identityId),
    mailboxConnectionId: mailboxConnectionId === null ? null : String(mailboxConnectionId),
  });
}

export async function clearDefaultWebAuth({ dataDir = DATA_DIR } = {}) {
  await rm(defaultsPath(dataDir), { force: true });
}

export async function defaultWebAuthUsesIdentity(identityId, { dataDir = DATA_DIR } = {}) {
  const defaults = await readDefaults(dataDir);
  return defaults?.identityId === String(identityId);
}

export async function defaultWebAuthUsesMailbox(mailboxConnectionId, { dataDir = DATA_DIR } = {}) {
  const defaults = await readDefaults(dataDir);
  return defaults?.mailboxConnectionId === String(mailboxConnectionId);
}
