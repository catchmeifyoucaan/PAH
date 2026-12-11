import { randomBytes, randomUUID } from 'node:crypto';
import { readFile, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { Router } from 'express';
import { prisma } from '../db.js';
import { writePrivateJson } from '../lib/privateFiles.js';
import {
  clearDefaultWebAuth,
  defaultWebAuthUsesIdentity,
  getDefaultWebAuthProfile,
  saveDefaultWebAuth,
} from '../lib/webAuthDefaults.js';

const DATA_DIR = process.env.OPEN_KRITT_ENGINE_DATA_DIR || '/engine-data';
const LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/i;

function fail(message, statusCode = 422) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function identityId(value) {
  const id = String(value || '');
  return /^[a-f0-9-]{36}$/i.test(id) ? id : null;
}

async function writeIdentity(identityDir, id, payload) {
  await writePrivateJson(identityDir, `${id}.json`, payload);
}

async function listIdentities(identityDir) {
  const files = await readdir(identityDir).catch(() => []);
  const identities = [];
  for (const filename of files) {
    if (!/^[a-f0-9-]{36}\.json$/i.test(filename)) continue;
    try {
      const item = JSON.parse(await readFile(join(identityDir, filename), 'utf8'));
      identities.push({
        id: filename.slice(0, -5),
        label: item.label,
        kind: item.kind,
        username: item.username || '',
        email: item.email || '',
        loginUrl: item.login_url || '',
        signupUrl: item.signup_url || '',
        passwordlessLogin: item.passwordless_login === true,
        signupEnabled: item.allow_signup === true,
        passwordGenerated: item.password_generated === true,
      });
    } catch {
      // Ignore malformed local entries; the scan loader will report missing credentials.
    }
  }
  return identities.sort((a, b) => String(a.label).localeCompare(String(b.label)));
}

export function createAuthIdentitiesRouter({ client = prisma, dataDir = DATA_DIR } = {}) {
  const router = Router();
  const identityDir = join(dataDir, 'web-identities');

  router.get('/', async (_req, res, next) => {
    try {
      const [identities, defaultWebAuth] = await Promise.all([
        listIdentities(identityDir),
        getDefaultWebAuthProfile({ client, dataDir }),
      ]);
      res.json({
        identities,
        defaultWebAuth: defaultWebAuth?.identityId
          ? {
              identityId: defaultWebAuth.identityId,
              identityLabel: defaultWebAuth.identityLabel,
              email: defaultWebAuth.email,
              mailboxConnectionId: defaultWebAuth.mailboxConnectionId,
            }
          : null,
        defaultWebAuthError: defaultWebAuth?.error || null,
      });
    } catch (error) {
      next(error);
    }
  });

  router.put('/default', async (req, res, next) => {
    try {
      const id = identityId(req.body?.identityId);
      if (!id) throw fail('Choose a saved browser identity.');
      const identities = await listIdentities(identityDir);
      if (!identities.some((item) => item.id === id))
        throw fail('The selected browser identity no longer exists.', 404);

      const mailboxRaw = req.body?.mailboxConnectionId;
      const mailboxConnectionId =
        mailboxRaw === undefined || mailboxRaw === null || mailboxRaw === '' ? null : String(mailboxRaw).trim();
      if (mailboxConnectionId !== null) {
        if (!/^\d+$/.test(mailboxConnectionId) || BigInt(mailboxConnectionId) <= 0n) {
          throw fail('Choose a valid mailbox connection.');
        }
        const mailbox = await client.webMailboxConnection.findUnique({
          where: { id: BigInt(mailboxConnectionId) },
          select: { status: true },
        });
        if (!mailbox) throw fail('The selected mailbox connection no longer exists.', 404);
        if (mailbox.status !== 'ready') throw fail('Check the mailbox connection before making it the default.');
      }

      await saveDefaultWebAuth({ identityId: id, mailboxConnectionId }, { dataDir });
      const defaultWebAuth = await getDefaultWebAuthProfile({ client, dataDir });
      return res.json({
        defaultWebAuth: defaultWebAuth?.identityId
          ? {
              identityId: defaultWebAuth.identityId,
              identityLabel: defaultWebAuth.identityLabel,
              email: defaultWebAuth.email,
              mailboxConnectionId: defaultWebAuth.mailboxConnectionId,
            }
          : null,
      });
    } catch (error) {
      next(error);
    }
  });

  router.delete('/default', async (_req, res, next) => {
    try {
      await clearDefaultWebAuth({ dataDir });
      res.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  router.post('/', async (req, res, next) => {
    try {
      const label = typeof req.body?.label === 'string' ? req.body.label.trim().slice(0, 48) : '';
      const username = typeof req.body?.username === 'string' ? req.body.username.trim().slice(0, 320) : '';
      const email = typeof req.body?.email === 'string' ? req.body.email.trim().slice(0, 320) : '';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const passwordlessLogin = req.body?.passwordlessLogin === true;
      const allowSignup = req.body?.allowSignup === true;
      const totpSecret =
        typeof req.body?.totpSecret === 'string' ? req.body.totpSecret.replace(/\s+/g, '').slice(0, 128) : '';
      const loginUrl = typeof req.body?.loginUrl === 'string' ? req.body.loginUrl.trim().slice(0, 2_000) : '';
      const signupUrl = typeof req.body?.signupUrl === 'string' ? req.body.signupUrl.trim().slice(0, 2_000) : '';
      if (!LABEL_RE.test(label)) throw fail('Identity label must use letters, numbers, _ or - (48 max).');
      if (!username && !email) throw fail('Enter the test account username or email.');
      if (allowSignup && passwordlessLogin) {
        throw fail('Account signup needs a target-account password; passwordless login applies after signup only.');
      }
      if (!password && !passwordlessLogin && !allowSignup) {
        throw fail('Enter the target account password. A connected mailbox is only for verification messages.');
      }
      if (allowSignup && !email) {
        throw fail('To allow account setup, provide the dedicated test email address.');
      }
      const passwordGenerated = allowSignup && !password;
      const targetPassword = passwordGenerated ? `Kr!7${randomBytes(14).toString('hex')}` : password;
      for (const [value, label] of [
        [loginUrl, 'Login'],
        [signupUrl, 'Signup'],
      ]) {
        if (!value) continue;
        let parsed;
        try {
          parsed = new URL(value);
        } catch {
          throw fail(`${label} URL must be a valid HTTP or HTTPS URL.`);
        }
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
          throw fail(`${label} URL must be HTTP or HTTPS and cannot contain embedded credentials.`);
        }
      }
      const id = randomUUID();
      await writeIdentity(identityDir, id, {
        label,
        kind: 'form',
        username,
        email,
        password: targetPassword,
        password_generated: passwordGenerated,
        signup_completed: false,
        totp_secret: totpSecret,
        login_url: loginUrl,
        passwordless_login: passwordlessLogin,
        allow_signup: allowSignup,
        signup_url: signupUrl,
      });
      return res
        .status(201)
        .json({
          identity: { id, label, kind: 'form', passwordlessLogin, signupEnabled: allowSignup, passwordGenerated },
        });
    } catch (error) {
      next(error);
    }
  });

  router.put('/:id', async (req, res, next) => {
    try {
      const id = identityId(req.params.id);
      if (!id) throw fail('Identity not found.', 404);
      let existing;
      try {
        existing = JSON.parse(await readFile(join(identityDir, `${id}.json`), 'utf8'));
      } catch {
        throw fail('The saved identity file is missing or invalid.', 404);
      }
      const label = typeof req.body?.label === 'string' ? req.body.label.trim().slice(0, 48) : existing.label;
      const username =
        typeof req.body?.username === 'string' ? req.body.username.trim().slice(0, 320) : existing.username || '';
      const email = typeof req.body?.email === 'string' ? req.body.email.trim().slice(0, 320) : existing.email || '';
      const passwordInput = typeof req.body?.password === 'string' ? req.body.password : '';
      const regeneratePassword = req.body?.regenerateTargetPassword === true;
      const passwordlessLogin = req.body?.passwordlessLogin === true;
      const allowSignup = req.body?.allowSignup === true;
      const totpSecret =
        typeof req.body?.totpSecret === 'string' && req.body.totpSecret
          ? req.body.totpSecret.replace(/\s+/g, '').slice(0, 128)
          : existing.totp_secret || '';
      const loginUrl = typeof req.body?.loginUrl === 'string' ? req.body.loginUrl.trim().slice(0, 2_000) : '';
      const signupUrl = typeof req.body?.signupUrl === 'string' ? req.body.signupUrl.trim().slice(0, 2_000) : '';
      if (!LABEL_RE.test(label)) throw fail('Identity label must use letters, numbers, _ or - (48 max).');
      if (!username && !email) throw fail('Enter the test account username or email.');
      if (allowSignup && passwordlessLogin) {
        throw fail('Account signup needs a target-account password; passwordless login applies after signup only.');
      }
      if (allowSignup && !email) throw fail('To allow account setup, provide the dedicated test email address.');
      let password = passwordInput || (regeneratePassword ? '' : String(existing.password || ''));
      let passwordGenerated = passwordInput ? false : !regeneratePassword && existing.password_generated === true;
      let signupCompleted = existing.signup_completed === true;
      if (!password && allowSignup) {
        password = `Kr!7${randomBytes(14).toString('hex')}`;
        passwordGenerated = true;
        signupCompleted = false;
      }
      if (!password && !passwordlessLogin) {
        throw fail('Enter a target-account password, or enable signup to generate one securely.');
      }
      for (const [value, urlLabel] of [
        [loginUrl, 'Login'],
        [signupUrl, 'Signup'],
      ]) {
        if (!value) continue;
        let parsed;
        try {
          parsed = new URL(value);
        } catch {
          throw fail(`${urlLabel} URL must be a valid HTTP or HTTPS URL.`);
        }
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) {
          throw fail(`${urlLabel} URL must be HTTP or HTTPS and cannot contain embedded credentials.`);
        }
      }
      await writeIdentity(identityDir, id, {
        ...existing,
        label,
        kind: 'form',
        username,
        email,
        password,
        password_generated: passwordGenerated,
        signup_completed: signupCompleted,
        totp_secret: totpSecret,
        login_url: loginUrl,
        passwordless_login: passwordlessLogin,
        allow_signup: allowSignup,
        signup_url: signupUrl,
      });
      return res.json({
        identity: { id, label, kind: 'form', passwordlessLogin, signupEnabled: allowSignup, passwordGenerated },
      });
    } catch (error) {
      next(error);
    }
  });

  router.delete('/:id', async (req, res, next) => {
    try {
      const id = identityId(req.params.id);
      if (!id) return res.status(400).json({ error: 'Identity not found.' });
      if (await defaultWebAuthUsesIdentity(id, { dataDir })) {
        return res
          .status(409)
          .json({ error: 'This identity is the default for new web scans. Clear the default first.' });
      }
      const secretRef = `${id}.json`;
      const count = await client.scanAuthProfile.count({ where: { secretRef } });
      if (count)
        return res
          .status(409)
          .json({ error: 'This identity is used by a scan auth profile. Remove those references first.' });
      await rm(join(identityDir, secretRef), { force: true });
      res.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  return router;
}

export default createAuthIdentitiesRouter();
