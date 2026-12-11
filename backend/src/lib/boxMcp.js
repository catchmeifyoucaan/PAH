import { randomBytes, timingSafeEqual } from 'node:crypto';
import { Client, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';
import { Router } from 'express';

import { boxVaultKey, deleteBoxVault, readBoxVault, writeBoxVault } from './boxMcpVault.js';

export const BOX_MCP_ENDPOINT = 'https://mcp.box.simular.ai/mcp';
export const BOX_SCOPE_GATE = Object.freeze({
  state: 'blocked',
  reason:
    'Box runs outside the per-scan scope proxy. Its browser traffic cannot be proven in scope yet, so live scans stay on Playwright.',
});

const OAUTH_TIMEOUT_MS = 10 * 60 * 1000;
const pendingAuthorizations = new Map();
const BROWSER_TOOL_SUFFIXES = new Set([
  'browser_navigate',
  'browser_snapshot',
  'browser_click',
  'browser_fill',
  'browser_read',
  'browser_wait',
  'browser_tabs',
]);
const DEFAULT_VAULT_PATH = process.env.OPEN_KRITT_BOX_OAUTH_STORE_PATH || '/credentials/box-mcp-oauth.enc';

function fail(message, statusCode = 422) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function safeRedirectUrl(raw = process.env.OPEN_KRITT_BOX_REDIRECT_URI) {
  const publicUrl = (process.env.OPEN_KRITT_PUBLIC_URL || 'http://127.0.0.1:3002').replace(/\/+$/, '');
  const fallback = `${publicUrl}/api/box/oauth/callback`;
  let parsed;
  try {
    parsed = new URL(raw || fallback);
  } catch {
    throw fail('Set a valid Box OAuth callback URL on the server.', 409);
  }
  const isLoopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw fail('The Box OAuth callback must use HTTPS (HTTP is allowed only on loopback).', 409);
  }
  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    parsed.pathname !== '/api/box/oauth/callback'
  ) {
    throw fail('The Box OAuth callback URL must end at /api/box/oauth/callback.', 409);
  }
  return parsed.toString();
}

function simularAuthorizationUrl(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  return (
    parsed.protocol === 'https:' &&
    (parsed.hostname === 'simular.ai' ||
      parsed.hostname.endsWith('.simular.ai') ||
      parsed.hostname === 'simular.cloud' ||
      parsed.hostname.endsWith('.simular.cloud'))
  );
}

export function boxBrowserToolNames(tools) {
  return (Array.isArray(tools) ? tools : [])
    .map((tool) => (typeof tool?.name === 'string' ? tool.name : ''))
    .filter(Boolean)
    .filter((name) => Boolean(browserToolName(name)));
}

function browserToolName(name) {
  const match = name.match(/(?:^|[_.:/])(browser_(?:navigate|snapshot|click|fill|read|wait|tabs))$/);
  return match && BROWSER_TOOL_SUFFIXES.has(match[1]) ? match[1] : null;
}

export function assertBoxBrowserToolAllowed(name) {
  if (typeof name !== 'string' || !browserToolName(name)) {
    throw new Error('Box tool is not available to the browser adapter.');
  }
  return name;
}

function validState(state, expected) {
  if (typeof state !== 'string' || typeof expected !== 'string') return false;
  const actualBytes = Buffer.from(state);
  const expectedBytes = Buffer.from(expected);
  return actualBytes.length === expectedBytes.length && timingSafeEqual(actualBytes, expectedBytes);
}

function clientFactory() {
  return new Client({ name: 'open-kritt', version: '1.1.0' });
}

export class BoxOAuthProvider {
  constructor({ redirectUrl, data = null, onChange = async () => {} }) {
    this._redirectUrl = redirectUrl;
    this.data = data || {};
    this.onChange = onChange;
    this.lastState = null;
    this.authorizationUrl = null;
  }

  get redirectUrl() {
    return this._redirectUrl;
  }

  get clientMetadata() {
    return {
      client_name: 'Open·kritt',
      application_type: 'web',
      redirect_uris: [this._redirectUrl],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    };
  }

  state() {
    this.lastState = randomBytes(32).toString('base64url');
    return this.lastState;
  }

  async clientInformation(context) {
    if (context?.issuer && this.data.issuer && context.issuer !== this.data.issuer) return undefined;
    return this.data.clientInformation;
  }

  async saveClientInformation(clientInformation, context) {
    this.data.clientInformation = clientInformation;
    if (context?.issuer) this.data.issuer = context.issuer;
    await this.onChange(this.data);
  }

  async tokens(context) {
    if (context?.issuer && this.data.issuer && context.issuer !== this.data.issuer) return undefined;
    return this.data.tokens;
  }

  async saveTokens(tokens, context) {
    this.data.tokens = tokens;
    if (context?.issuer) this.data.issuer = context.issuer;
    await this.onChange(this.data);
  }

  async saveCodeVerifier(codeVerifier) {
    this.data.codeVerifier = codeVerifier;
    await this.onChange(this.data);
  }

  async codeVerifier() {
    if (!this.data.codeVerifier) throw new Error('Box OAuth verifier is missing. Restart the connection.');
    return this.data.codeVerifier;
  }

  async saveDiscoveryState(state) {
    this.data.discoveryState = state;
    await this.onChange(this.data);
  }

  async discoveryState() {
    return this.data.discoveryState;
  }

  async redirectToAuthorization(authorizationUrl) {
    const value = authorizationUrl.toString();
    if (!simularAuthorizationUrl(value)) throw new Error('Box returned an authorization URL outside Simular.');
    this.authorizationUrl = value;
  }

  async invalidateCredentials(scope) {
    if (scope === 'all' || scope === 'tokens') delete this.data.tokens;
    if (scope === 'all' || scope === 'client') delete this.data.clientInformation;
    if (scope === 'all' || scope === 'verifier') delete this.data.codeVerifier;
    if (scope === 'all' || scope === 'discovery') delete this.data.discoveryState;
    if (scope === 'all') delete this.data.issuer;
    await this.onChange(this.data);
  }

  async clearAuthorizationRoundTrip() {
    delete this.data.codeVerifier;
    this.lastState = null;
    await this.onChange(this.data);
  }
}

async function openAuthenticatedClient({ provider, client = clientFactory() }) {
  const transport = new StreamableHTTPClientTransport(new URL(BOX_MCP_ENDPOINT), {
    authProvider: provider,
    redirectPolicy: 'same-origin',
  });
  await client.connect(transport);
  return { client, transport };
}

async function withConnectedBox({ vaultPath, vaultKey, callback }) {
  const data = await readBoxVault(vaultPath, vaultKey);
  if (!data?.tokens?.access_token) throw fail('Box is not connected. Connect it with OAuth first.', 409);
  const provider = new BoxOAuthProvider({
    redirectUrl: safeRedirectUrl(),
    data,
    onChange: (next) => writeBoxVault(vaultPath, next, vaultKey),
  });
  const client = clientFactory();
  try {
    await openAuthenticatedClient({ provider, client });
    return await callback({ client, provider });
  } finally {
    await client.close().catch(() => {});
  }
}

export async function getBoxConnectionStatus({
  vaultPath = DEFAULT_VAULT_PATH,
  key = process.env.OPEN_KRITT_BOX_VAULT_KEY,
} = {}) {
  let connected = false;
  let storageConfigured = false;
  try {
    const vaultKey = boxVaultKey(key);
    storageConfigured = true;
    const data = await readBoxVault(vaultPath, vaultKey);
    connected = Boolean(data?.tokens?.access_token);
  } catch (error) {
    if (error.statusCode !== 409) {
      return {
        endpoint: BOX_MCP_ENDPOINT,
        connected: false,
        storageConfigured: Boolean(key),
        storageError: 'Stored Box credentials could not be read.',
        browserProvider: 'playwright',
        boxBrowserEnabled: false,
        scopeGate: BOX_SCOPE_GATE,
      };
    }
  }
  return {
    endpoint: BOX_MCP_ENDPOINT,
    connected,
    storageConfigured,
    browserProvider: 'playwright',
    boxBrowserEnabled: false,
    scopeGate: BOX_SCOPE_GATE,
  };
}

export function createBoxRouter({
  vaultPath = DEFAULT_VAULT_PATH,
  key = process.env.OPEN_KRITT_BOX_VAULT_KEY,
  redirectUrl = process.env.OPEN_KRITT_BOX_REDIRECT_URI,
} = {}) {
  // Resolve once from trusted deployment configuration. The callback route never
  // accepts a redirect URL or origin supplied by the browser.
  const callbackUrl = safeRedirectUrl(redirectUrl);
  const router = Router();
  let lastHealth = { state: 'not_checked', checkedAt: null, browserToolsAvailable: 0 };

  router.get('/', async (_req, res, next) => {
    try {
      res.json({ ...(await getBoxConnectionStatus({ vaultPath, key })), lastHealth });
    } catch (error) {
      next(error);
    }
  });

  router.post('/oauth/start', async (_req, res, next) => {
    let client;
    try {
      const vaultKey = boxVaultKey(key);
      const existing = await readBoxVault(vaultPath, vaultKey);
      if (existing?.tokens?.access_token)
        throw fail('Box is already connected. Run a health check or disconnect it first.', 409);
      for (const [state, pending] of pendingAuthorizations) {
        if (Date.now() - pending.createdAt > OAUTH_TIMEOUT_MS) {
          pendingAuthorizations.delete(state);
          await pending.client.close().catch(() => {});
        }
      }
      if (pendingAuthorizations.size >= 3)
        throw fail('A Box authorization is already waiting. Complete it or wait ten minutes.', 409);

      const provider = new BoxOAuthProvider({
        redirectUrl: callbackUrl,
        data: existing || {},
        onChange: (next) => writeBoxVault(vaultPath, next, vaultKey),
      });
      client = clientFactory();
      const transport = new StreamableHTTPClientTransport(new URL(BOX_MCP_ENDPOINT), {
        authProvider: provider,
        redirectPolicy: 'same-origin',
      });
      try {
        await client.connect(transport);
      } catch (error) {
        if (!UnauthorizedError.isInstance(error) || !provider.authorizationUrl || !provider.lastState) throw error;
        pendingAuthorizations.set(provider.lastState, {
          provider,
          client,
          transport,
          createdAt: Date.now(),
        });
        return res.json({ authorizationUrl: provider.authorizationUrl });
      }

      await client.close().catch(() => {});
      return res.json({ authorizationUrl: null, connected: true });
    } catch (error) {
      await client?.close().catch(() => {});
      next(error);
    }
  });

  router.get('/oauth/callback', async (req, res) => {
    const query = new URL(req.originalUrl, 'http://127.0.0.1').searchParams;
    // Remove one-time authorization codes and state before request logging runs.
    req.url = req.path;
    try {
      const stateValues = query.getAll('state');
      const codeValues = query.getAll('code');
      const state = stateValues.length === 1 ? stateValues[0] : '';
      const pending = pendingAuthorizations.get(state);
      if (
        !pending ||
        !validState(state, pending.provider.lastState) ||
        Date.now() - pending.createdAt > OAUTH_TIMEOUT_MS
      ) {
        throw fail('Box authorization expired or could not be validated. Start the connection again.', 400);
      }
      pendingAuthorizations.delete(state);
      if (query.has('error') || codeValues.length !== 1 || !codeValues[0]) {
        await pending.client.close().catch(() => {});
        throw fail('Box authorization was not completed. Start the connection again.', 400);
      }
      const params = new URLSearchParams();
      for (const [name, value] of query.entries()) params.append(name, value);
      await pending.transport.finishAuth(params);
      await pending.provider.clearAuthorizationRoundTrip();
      await pending.client.close().catch(() => {});

      // Prove the new OAuth grant can enumerate capabilities, but retain only a
      // count of browser-safe actions. Other Box tools never enter an agent model.
      let browserToolsAvailable = 0;
      try {
        browserToolsAvailable = await withConnectedBox({
          vaultPath,
          vaultKey: boxVaultKey(key),
          callback: async ({ client }) => boxBrowserToolNames((await client.listTools()).tools).length,
        });
        lastHealth = { state: 'healthy', checkedAt: new Date().toISOString(), browserToolsAvailable };
      } catch {
        lastHealth = { state: 'connected_unchecked', checkedAt: new Date().toISOString(), browserToolsAvailable: 0 };
      }
      return res.redirect(303, '/settings?box=connected');
    } catch (error) {
      const statusCode = Number(error?.statusCode) || 400;
      return res
        .status(statusCode)
        .type('text/plain')
        .send('Box authorization failed. Return to Settings and restart the connection.');
    }
  });

  router.post('/health', async (_req, res, next) => {
    try {
      const browserToolsAvailable = await withConnectedBox({
        vaultPath,
        vaultKey: boxVaultKey(key),
        callback: async ({ client }) => boxBrowserToolNames((await client.listTools()).tools).length,
      });
      lastHealth = { state: 'healthy', checkedAt: new Date().toISOString(), browserToolsAvailable };
      res.json({
        ok: true,
        ...lastHealth,
        browserProvider: 'playwright',
        boxBrowserEnabled: false,
        scopeGate: BOX_SCOPE_GATE,
      });
    } catch (error) {
      lastHealth = { state: 'unhealthy', checkedAt: new Date().toISOString(), browserToolsAvailable: 0 };
      next(error.statusCode ? error : fail('Box health check failed. Reconnect Box and try again.', 502));
    }
  });

  router.delete('/', async (_req, res, next) => {
    try {
      for (const [state, pending] of pendingAuthorizations) {
        pendingAuthorizations.delete(state);
        await pending.client.close().catch(() => {});
      }
      await deleteBoxVault(vaultPath);
      lastHealth = { state: 'not_checked', checkedAt: null, browserToolsAvailable: 0 };
      res.status(204).end();
    } catch (error) {
      next(error);
    }
  });

  return router;
}
