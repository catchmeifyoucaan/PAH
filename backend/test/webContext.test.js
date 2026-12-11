import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseWebContextFiles } from '../src/lib/webContext.js';

const scope = {
  hosts: [
    { value: 'app.example.test', state: 'attackable' },
    { value: '*.example.test', state: 'attackable' },
  ],
};

test('OpenAPI import keeps in-scope methods and parameter names, not values', () => {
  const file = {
    filename: 'api.json',
    content: JSON.stringify({
      openapi: '3.0.0',
      servers: [{ url: 'https://api.example.test/v1' }],
      paths: {
        '/accounts/{accountId}': {
          get: {
            parameters: [
              { name: 'accountId', in: 'path' },
              { name: 'expand', in: 'query' },
            ],
          },
          post: {
            requestBody: {
              content: { 'application/json': { schema: { properties: { displayName: { type: 'string' } } } } },
            },
          },
        },
      },
    }),
  };
  const parsed = parseWebContextFiles([file], scope);
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.endpoints.length, 2);
  assert.deepEqual(parsed.endpoints[0].params, ['accountId', 'expand']);
  assert.equal(parsed.endpoints[0].url, 'https://api.example.test/v1/accounts/%7BaccountId%7D');
  assert.deepEqual(parsed.endpoints[1].params, ['displayName']);
  assert.equal(parsed.files[0].filename, 'api.json');
});

test('HAR import drops credential and parameter values and rejects out-of-scope origins', () => {
  const file = {
    filename: 'capture.har',
    content: JSON.stringify({
      log: {
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://app.example.test/api/profile?token=private-value',
              headers: [{ name: 'Authorization', value: 'Bearer secret' }],
              postData: { text: JSON.stringify({ email: 'private@example.test', displayName: 'private' }) },
            },
          },
          { request: { method: 'GET', url: 'https://outside.example.invalid/private' } },
        ],
      },
    }),
  };
  const parsed = parseWebContextFiles([file], scope);
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.endpoints.length, 1);
  assert.equal(parsed.endpoints[0].url, 'https://app.example.test/api/profile');
  assert.deepEqual(parsed.endpoints[0].params, ['token', 'email', 'displayName']);
  assert.equal(parsed.excluded, 1);
  assert.equal(JSON.stringify(parsed).includes('private-value'), false);
  assert.equal(JSON.stringify(parsed).includes('Bearer secret'), false);
  assert.equal(JSON.stringify(parsed).includes('private@example.test'), false);
});

test('Postman GraphQL request imports operation and variable names only', () => {
  const file = {
    filename: 'collection.json',
    content: JSON.stringify({
      item: [
        {
          name: 'lookup account',
          request: {
            method: 'POST',
            url: { raw: 'https://app.example.test/graphql' },
            body: {
              mode: 'raw',
              raw: JSON.stringify({
                operationName: 'Account',
                query: 'query Account($accountId: ID!) { account(id: $accountId) { id } }',
                variables: { accountId: 'not-retained' },
              }),
            },
          },
        },
      ],
    }),
  };
  const parsed = parseWebContextFiles([file], scope);
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.endpoints[0].url, 'https://app.example.test/graphql');
  assert.deepEqual(parsed.endpoints[0].params, ['accountId', 'operationName']);
  assert.equal(JSON.stringify(parsed).includes('not-retained'), false);
});

test('GraphQL SDL import creates a scoped operation inventory from an exact web target', () => {
  const parsed = parseWebContextFiles(
    [
      {
        filename: 'schema.graphql',
        content:
          'type Query { account(id: ID!): Account } type Mutation { updateName(id: ID!, name: String!): Account }',
      },
    ],
    { hosts: [{ value: 'app.example.test', state: 'attackable' }] }
  );
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.endpoints[0].url, 'https://app.example.test/graphql');
  assert.deepEqual(parsed.endpoints[0].params, ['account', 'id', 'updateName', 'name']);
});

test('GraphQL SDL on a wildcard scope requires an observed endpoint instead of guessing the host', () => {
  const parsed = parseWebContextFiles(
    [{ filename: 'schema.graphql', content: 'type Query { account(id: ID!): Account }' }],
    { hosts: [{ value: '*.example.test', state: 'attackable' }] }
  );
  assert.equal(parsed.endpoints.length, 0);
  assert.match(parsed.errors[0], /GraphQL schema has no endpoint URL/);
});

test('context import rejects unsupported files and enforces file-count and byte limits', () => {
  assert.match(parseWebContextFiles([{ filename: 'notes.txt', content: 'hello' }], scope).errors[0], /unsupported/);
  assert.match(
    parseWebContextFiles(
      Array.from({ length: 6 }, () => ({ content: '{}' })),
      scope
    ).errors[0],
    /at most five/
  );
  assert.match(
    parseWebContextFiles([{ filename: 'large.json', content: 'x'.repeat(513 * 1024) }], scope).errors[0],
    /size limit/
  );
});
