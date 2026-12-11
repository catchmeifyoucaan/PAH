import assert from 'node:assert/strict';
import test from 'node:test';

import { requestLogSerializer } from '../src/app.js';

test('redacts one-time Box OAuth callback values from request logs', () => {
  const serialized = requestLogSerializer({
    id: 'request-1',
    method: 'GET',
    originalUrl: '/api/box/oauth/callback?code=one-time-code&state=one-time-state',
    path: '/api/box/oauth/callback',
    query: { code: 'one-time-code', state: 'one-time-state' },
    headers: {},
    socket: { remoteAddress: '127.0.0.1', remotePort: 12345 },
  });

  assert.equal(serialized.url, '/api/box/oauth/callback');
  assert.deepEqual(serialized.query, {});
  assert.equal(JSON.stringify(serialized).includes('one-time-code'), false);
  assert.equal(JSON.stringify(serialized).includes('one-time-state'), false);
});
