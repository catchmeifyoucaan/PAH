import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import express from 'express';

import { createAuthIdentitiesRouter } from '../src/routes/authIdentities.js';

test('browser identities stay in restricted local files and support mailbox-backed passwordless accounts', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'open-kritt-identities-'));
  let references = 1;
  const app = express();
  app.use(express.json());
  app.use(
    '/api/auth-identities',
    createAuthIdentitiesRouter({
      dataDir,
      client: { scanAuthProfile: { count: async () => references } },
    })
  );
  app.use((error, _req, res, _next) => res.status(error.statusCode || 500).json({ error: error.message }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  t.after(async () => {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    await rm(dataDir, { recursive: true, force: true });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}/api/auth-identities`;
  const rejected = await fetch(baseUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ label: 'missing-password', username: 'tester', password: '' }),
  });
  assert.equal(rejected.status, 422);

  const createdResponse = await fetch(baseUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      label: 'mail-user',
      username: 'tester@example.test',
      email: 'tester@example.test',
      password: '',
    }),
  });
  assert.equal(createdResponse.status, 201);
  const { identity } = await createdResponse.json();
  assert.equal(identity.kind, 'form');
  assert.equal(JSON.stringify(identity).includes('tester@example.test'), false);

  const secretPath = join(dataDir, 'web-identities', `${identity.id}.json`);
  const secret = JSON.parse(await readFile(secretPath, 'utf8'));
  assert.equal(secret.email, 'tester@example.test');
  assert.equal(secret.password, '');
  if (process.platform === 'win32') {
    const acl = execFileSync('icacls.exe', [secretPath], { encoding: 'utf8' });
    assert.ok(acl.toLowerCase().includes(process.env.USERNAME.toLowerCase()));
  } else {
    assert.equal((await stat(secretPath)).mode & 0o077, 0);
  }

  const listResponse = await fetch(baseUrl);
  const listed = await listResponse.json();
  assert.deepEqual(listed.identities, [{ id: identity.id, label: 'mail-user', kind: 'form' }]);

  const protectedDelete = await fetch(`${baseUrl}/${identity.id}`, { method: 'DELETE' });
  assert.equal(protectedDelete.status, 409);
  references = 0;
  const deleted = await fetch(`${baseUrl}/${identity.id}`, { method: 'DELETE' });
  assert.equal(deleted.status, 204);
  await assert.rejects(readFile(secretPath));
});
