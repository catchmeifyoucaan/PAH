import { createHash, randomBytes } from 'node:crypto';
import { readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { ImapFlow } from 'imapflow';
import { Router } from 'express';

import { prisma } from '../db.js';
import { writePrivateJson } from '../lib/privateFiles.js';
import { defaultWebAuthUsesMailbox } from '../lib/webAuthDefaults.js';

const DATA_DIR = process.env.OPEN_KRITT_ENGINE_DATA_DIR || '/engine-data';
const MAILBOX_DIR = join(DATA_DIR, 'web-mailboxes');
const OAUTH_TIMEOUT_MS = 10 * 60 * 1000;
const oauthStates = new Map();

function fail(message, statusCode = 422) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function text(value, max = 160) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

function oauthConfig(provider) {
  if (provider === 'gmail') {
    return {
      clientId: process.env.OPEN_KRITT_GMAIL_OAUTH_CLIENT_ID || '',
      clientSecret: process.env.OPEN_KRITT_GMAIL_OAUTH_CLIENT_SECRET || '',
      authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenUrl: 'https://oauth2.googleapis.com/token',
      scopes: ['openid', 'email', 'https://www.googleapis.com/auth/gmail.readonly'],
    };
  }
  if (provider === 'microsoft_graph') {
    const tenant = process.env.OPEN_KRITT_MICROSOFT_TENANT || 'common';
    return {
      clientId: process.env.OPEN_KRITT_MICROSOFT_OAUTH_CLIENT_ID || '',
      clientSecret: process.env.OPEN_KRITT_MICROSOFT_OAUTH_CLIENT_SECRET || '',
      authorizeUrl: `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/authorize`,
      tokenUrl: `https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`,
      scopes: ['openid', 'email', 'offline_access', 'User.Read', 'Mail.Read'],
      tenant,
    };
  }
  throw fail('Mailbox OAuth provider must be gmail or microsoft_graph.');
}

function redirectUri(req) {
  const configured = process.env.OPEN_KRITT_MAILBOX_REDIRECT_URI;
  if (configured) return configured;
  const base = process.env.OPEN_KRITT_PUBLIC_URL || `${req.protocol}://${req.get('host')}`;
  return new URL('/api/mailboxes/oauth/callback', base).toString();
}

async function storeSecret(secretRef, payload) {
  await writePrivateJson(MAILBOX_DIR, secretRef, payload);
}

async function readSecret(secretRef) {
  if (!/^\d+\.json$/.test(String(secretRef || ''))) throw new Error('mailbox secret reference is invalid');
  return JSON.parse(await readFile(join(MAILBOX_DIR, secretRef), 'utf8'));
}

async function exchangeCode({ provider, code, redirect, verifier }) {
  const config = oauthConfig(provider);
  const body = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirect,
    code_verifier: verifier,
  });
  const response = await fetch(config.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) throw fail(`Mailbox OAuth exchange failed (HTTP ${response.status}).`, 502);
  const token = await response.json();
  if (!token.refresh_token || !token.access_token)
    throw fail('Mailbox provider did not return refreshable access.', 502);
  return { config, token };
}

async function oauthAddress(provider, accessToken) {
  const url =
    provider === 'gmail'
      ? 'https://gmail.googleapis.com/gmail/v1/users/me/profile'
      : 'https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName';
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) throw fail(`Mailbox profile check failed (HTTP ${response.status}).`, 502);
  const profile = await response.json();
  return text(
    provider === 'gmail' ? profile.emailAddress : profile.mail || profile.userPrincipalName,
    320
  ).toLowerCase();
}

async function refreshOAuth(secret) {
  const provider = secret.provider;
  const config = oauthConfig(provider);
  const body = new URLSearchParams({
    client_id: config.clientId || secret.client_id,
    client_secret: config.clientSecret || secret.client_secret,
    grant_type: 'refresh_token',
    refresh_token: secret.refresh_token,
  });
  const response = await fetch(config.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
    signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) throw fail(`Mailbox token refresh failed (HTTP ${response.status}).`, 502);
  const token = await response.json();
  secret.access_token = token.access_token;
  secret.expires_at = Date.now() + Number(token.expires_in || 3600) * 1000;
  if (token.refresh_token) secret.refresh_token = token.refresh_token;
  return secret;
}

async function checkConnection(connection) {
  const secret = await readSecret(connection.secretRef);
  if (connection.provider === 'imap') {
    const client = new ImapFlow({
      host: secret.host,
      port: Number(secret.port || 993),
      secure: secret.secure !== false,
      auth: { user: secret.username, pass: secret.password },
      logger: false,
      connectionTimeout: 15_000,
      greetingTimeout: 15_000,
      socketTimeout: 15_000,
    });
    try {
      await client.connect();
      await client.mailboxOpen('INBOX', { readOnly: true });
      return { secret, address: connection.address };
    } finally {
      await client.logout().catch(() => {});
    }
  }
  if (Date.now() + 60_000 >= Number(secret.expires_at || 0)) await refreshOAuth(secret);
  const address = await oauthAddress(connection.provider, secret.access_token);
  if (!address) throw fail('Mailbox provider returned no account address.', 502);
  return { secret, address };
}

function safeError(error) {
  if (error?.statusCode && error.statusCode < 500) return error.message;
  return `Mailbox check failed (${error?.name || 'provider error'}).`;
}

function serialize(connection) {
  return {
    id: connection.id.toString(),
    label: connection.label,
    provider: connection.provider,
    address: connection.address,
    status: connection.status,
    lastError: connection.lastError,
    updatedAt: connection.updatedAt,
  };
}

export function createMailboxesRouter({ client = prisma } = {}) {
  const router = Router();

  router.get('/', async (_req, res, next) => {
    try {
      const rows = await client.webMailboxConnection.findMany({ orderBy: { label: 'asc' } });
      res.json({ mailboxes: rows.map(serialize) });
    } catch (error) {
      next(error);
    }
  });

  router.post('/imap', async (req, res, next) => {
    try {
      const label = text(req.body?.label, 48);
      const address = text(req.body?.address, 320).toLowerCase();
      const host = text(req.body?.host, 255);
      const username = text(req.body?.username, 320);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const port = Number(req.body?.port || 993);
      const secure = req.body?.secure !== false;
      if (!/^[a-z0-9][a-z0-9_-]{0,47}$/i.test(label))
        throw fail('Mailbox label must use letters, numbers, _ or - (48 max).');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) throw fail('Enter the dedicated test mailbox address.');
      if (!host || !username || !password || !Number.isInteger(port) || port < 1 || port > 65535)
        throw fail('IMAP host, port, username, and password are required.');
      const row = await client.webMailboxConnection.create({
        data: { label, provider: 'imap', address, secretRef: 'pending.json', status: 'pending' },
      });
      const secretRef = `${row.id}.json`;
      try {
        await storeSecret(secretRef, { provider: 'imap', host, port, secure, username, password });
        const saved = await client.webMailboxConnection.update({ where: { id: row.id }, data: { secretRef } });
        const checked = await checkConnection(saved);
        await storeSecret(secretRef, checked.secret);
        const ready = await client.webMailboxConnection.update({
          where: { id: row.id },
          data: { status: 'ready', lastError: null },
        });
        return res.status(201).json({ mailbox: serialize(ready) });
      } catch (error) {
        await client.webMailboxConnection.delete({ where: { id: row.id } }).catch(() => {});
        await rm(join(MAILBOX_DIR, secretRef), { force: true }).catch(() => {});
        throw error;
      }
    } catch (error) {
      next(error);
    }
  });

  router.post('/oauth/:provider/start', async (req, res, next) => {
    try {
      const provider = req.params.provider;
      const config = oauthConfig(provider);
      if (!config.clientId || !config.clientSecret)
        throw fail(`Configure the ${provider} OAuth client in the server environment first.`, 409);
      const label = text(req.body?.label, 48) || provider;
      if (!/^[a-z0-9][a-z0-9_-]{0,47}$/i.test(label))
        throw fail('Mailbox label must use letters, numbers, _ or - (48 max).');
      const state = randomBytes(24).toString('base64url');
      const verifier = randomBytes(48).toString('base64url');
      const challenge = createHash('sha256').update(verifier).digest('base64url');
      const redirect = redirectUri(req);
      for (const [oldState, pending] of oauthStates) {
        if (Date.now() - pending.createdAt > OAUTH_TIMEOUT_MS) oauthStates.delete(oldState);
      }
      oauthStates.set(state, { provider, label, verifier, redirect, createdAt: Date.now() });
      const authorize = new URL(config.authorizeUrl);
      authorize.searchParams.set('client_id', config.clientId);
      authorize.searchParams.set('redirect_uri', redirect);
      authorize.searchParams.set('response_type', 'code');
      authorize.searchParams.set('scope', config.scopes.join(' '));
      authorize.searchParams.set('state', state);
      authorize.searchParams.set('code_challenge', challenge);
      authorize.searchParams.set('code_challenge_method', 'S256');
      if (provider === 'gmail') authorize.searchParams.set('access_type', 'offline');
      authorize.searchParams.set('prompt', 'consent');
      res.json({ authorizationUrl: authorize.toString() });
    } catch (error) {
      next(error);
    }
  });

  router.get('/oauth/callback', async (req, res) => {
    const popup = (message) => {
      const escaped = String(message).replace(
        /[&<>"']/g,
        (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]
      );
      return res
        .type('html')
        .send(
          `<!doctype html><meta charset="utf-8"><title>Mailbox connection</title><main style="font:16px system-ui;margin:3rem"><h1>${escaped}</h1><p>You can close this window and return to Open·kritt.</p><script>window.opener?.postMessage({type:'open-kritt-mailbox-connected'}, window.location.origin);setTimeout(()=>window.close(),1200)</script></main>`
        );
    };
    let createdRow = null;
    let createdSecretRef = null;
    try {
      const oauthQuery = { ...req.query };
      // pino-http serializes the request when it finishes. Remove one-time OAuth
      // codes and CSRF state from the URL before that log event is emitted.
      req.url = req.path;
      const state = String(oauthQuery.state || '');
      const pending = oauthStates.get(state);
      oauthStates.delete(state);
      if (!pending || Date.now() - pending.createdAt > OAUTH_TIMEOUT_MS)
        throw fail('Mailbox authorization expired; start the connection again.', 400);
      if (oauthQuery.error) throw fail('Mailbox authorization was not completed.', 400);
      const { config, token } = await exchangeCode({
        provider: pending.provider,
        code: String(oauthQuery.code || ''),
        redirect: pending.redirect,
        verifier: pending.verifier,
      });
      const address = await oauthAddress(pending.provider, token.access_token);
      const secretRef = 'pending.json';
      const row = await client.webMailboxConnection.create({
        data: { label: pending.label, provider: pending.provider, address, secretRef, status: 'pending' },
      });
      createdRow = row;
      const finalSecretRef = `${row.id}.json`;
      createdSecretRef = finalSecretRef;
      await storeSecret(finalSecretRef, {
        provider: pending.provider,
        tenant: config.tenant,
        client_id: config.clientId,
        client_secret: config.clientSecret,
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        expires_at: Date.now() + Number(token.expires_in || 3600) * 1000,
        address,
      });
      const updated = await client.webMailboxConnection.update({
        where: { id: row.id },
        data: { secretRef: finalSecretRef, status: 'ready', lastError: null },
      });
      return popup(`Connected ${updated.address}`);
    } catch (error) {
      if (createdRow) await client.webMailboxConnection.delete({ where: { id: createdRow.id } }).catch(() => {});
      if (createdSecretRef) await rm(join(MAILBOX_DIR, createdSecretRef), { force: true }).catch(() => {});
      return popup(safeError(error));
    }
  });

  router.post('/:id/check', async (req, res, next) => {
    try {
      const id = BigInt(req.params.id);
      const connection = await client.webMailboxConnection.findUnique({ where: { id } });
      if (!connection) return res.status(404).json({ error: 'Mailbox connection not found.' });
      try {
        const checked = await checkConnection(connection);
        if (connection.provider !== 'imap') await storeSecret(connection.secretRef, checked.secret);
        const ready = await client.webMailboxConnection.update({
          where: { id },
          data: { status: 'ready', lastError: null },
        });
        return res.json({ mailbox: serialize(ready), ok: true });
      } catch (error) {
        const failed = await client.webMailboxConnection.update({
          where: { id },
          data: { status: 'invalid', lastError: safeError(error) },
        });
        return res.status(422).json({ mailbox: serialize(failed), error: failed.lastError });
      }
    } catch (error) {
      next(error);
    }
  });

  router.delete('/:id', async (req, res, next) => {
    try {
      const id = BigInt(req.params.id);
      const connection = await client.webMailboxConnection.findUnique({ where: { id } });
      if (!connection) return res.status(404).json({ error: 'Mailbox connection not found.' });
      if (await defaultWebAuthUsesMailbox(id)) {
        return res
          .status(409)
          .json({ error: 'This mailbox is the default for new web scans. Change the default first.' });
      }
      const profiles = await client.scanAuthProfile.count({ where: { mailboxConnectionId: id } });
      if (profiles)
        return res.status(409).json({ error: 'Remove this mailbox from scan auth profiles before disconnecting it.' });
      await client.webMailboxConnection.delete({ where: { id } });
      await rm(join(MAILBOX_DIR, connection.secretRef), { force: true }).catch(() => {});
      res.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  return router;
}

export default createMailboxesRouter();
