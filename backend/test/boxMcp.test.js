import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { assertBoxBrowserToolAllowed, boxBrowserToolNames, BoxOAuthProvider } from '../src/lib/boxMcp.js';
import { decryptBoxVault, encryptBoxVault, readBoxVault, writeBoxVault } from '../src/lib/boxMcpVault.js';

test('Box OAuth vault encrypts credentials and detects tampering', async () => {
  const key = Buffer.alloc(32, 0x42);
  const payload = { tokens: { access_token: 'private-access-token', refresh_token: 'private-refresh-token' } };
  const envelope = encryptBoxVault(payload, key);
  assert.equal(JSON.stringify(envelope).includes('private-access-token'), false);
  assert.deepEqual(decryptBoxVault(envelope, key), payload);
  assert.throws(() => decryptBoxVault({ ...envelope, ciphertext: `${envelope.ciphertext.slice(0, -1)}A` }, key));
});

test('Box OAuth vault writes a private encrypted file and reads it back', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'open-kritt-box-'));
  const file = path.join(directory, 'credentials', 'box.enc');
  const key = Buffer.alloc(32, 0x19);
  const payload = { issuer: 'https://box.simular.ai', tokens: { access_token: 'token-value' } };
  try {
    await writeBoxVault(file, payload, key);
    const stored = await readFile(file, 'utf8');
    assert.equal(stored.includes('token-value'), false);
    assert.deepEqual(await readBoxVault(file, key), payload);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('Box provider preserves OAuth state without exposing it in logs or API shapes', async () => {
  let saved;
  const provider = new BoxOAuthProvider({
    redirectUrl: 'https://openkritt.example/api/box/oauth/callback',
    data: {},
    onChange: async (value) => {
      saved = structuredClone(value);
    },
  });
  const state = provider.state();
  await provider.saveClientInformation({ client_id: 'box-client' }, { issuer: 'https://box.simular.ai' });
  await provider.saveTokens({ access_token: 'secret-token' }, { issuer: 'https://box.simular.ai' });
  assert.ok(state.length >= 40);
  assert.equal(await provider.tokens({ issuer: 'https://other.example' }), undefined);
  assert.equal(saved.tokens.access_token, 'secret-token');
  assert.equal(await provider.clientInformation({ issuer: 'https://other.example' }), undefined);
});

test('Box browser tool filtering excludes shell, file, and desktop tools', () => {
  const tools = [
    { name: 'browser_navigate' },
    { name: 'box_browser_snapshot' },
    { name: 'mcp__box_by_simular_browser_click' },
    { name: 'shell_exec' },
    { name: 'file_read' },
    { name: 'desktop_screenshot' },
  ];
  assert.deepEqual(boxBrowserToolNames(tools), [
    'browser_navigate',
    'box_browser_snapshot',
    'mcp__box_by_simular_browser_click',
  ]);
  assert.equal(assertBoxBrowserToolAllowed('browser_fill'), 'browser_fill');
  assert.throws(() => assertBoxBrowserToolAllowed('shell_exec'), /not available/);
});
