import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findingSource } from '../src/lib/findingSource.js';

const revision = 'a'.repeat(40);
const scan = { repoFull: 'example/project', repoKind: 'remote', commitSha: 'HEAD' };
const metadata = { checkedOutCommit: revision, stepId: 12n, model: 'example-model', harness: 'codex' };

test('uses the recorded checkout and safely encodes the reported file and line', () => {
  const evidence = findingSource(scan, metadata, { file_path: '/workspace/src/test #1.js', line: '7' });
  assert.equal(evidence.revision, revision);
  assert.equal(evidence.stepId, '12');
  assert.equal(evidence.model, 'example-model');
  assert.equal(evidence.revisionUrl, `https://github.com/example/project/commit/${revision}`);
  assert.equal(evidence.locationUrl, `https://github.com/example/project/blob/${revision}/src/test%20%231.js#L7`);
});

test('omits the file link for dependency workspaces and unsafe or ambiguous locations', () => {
  for (const file_path of [
    '../other.js',
    'src/../other.js',
    '/etc/example',
    'C:\\source.js',
    '//example.com/file',
    '\uD800',
  ]) {
    const evidence = findingSource(scan, metadata, { file_path, line: 1 });
    assert.equal(evidence.locationUrl, null, file_path);
    assert.ok(evidence.revisionUrl);
  }
  const answer = { file_path: 'dependency/src/file.js', line: 1 };
  assert.equal(findingSource({ ...scan, dependencies: ['example/dependency'] }, metadata, answer).locationUrl, null);
  assert.equal(
    findingSource({ ...scan, repoFull: 'https://example.net/other/project' }, metadata, answer).revisionUrl,
    null
  );
});

test('reports a local snapshot and keeps missing legacy checkout evidence explicit', () => {
  const local = findingSource({ repoFull: 'local-project', repoKind: 'local' }, { checkedOutCommit: 'LOCAL_SNAPSHOT' });
  assert.equal(local.localSnapshot, true);
  assert.equal(local.revision, null);
  assert.equal(local.revisionUrl, null);
  const legacy = findingSource({ ...scan, commitSha: revision }, null, { file_path: 'src/test.js', line: 1 });
  assert.equal(legacy.revision, null);
  assert.equal(legacy.revisionUrl, null);
  assert.equal(legacy.locationUrl, null);
});

test('reports web campaign task provenance without exposing query values', () => {
  const source = findingSource(
    { targetKind: 'domain' },
    { model: 'gpt-6-luna', modelProvider: 'codex', harness: 'codex' },
    {
      source: 'web_campaign',
      web_finding_schema_version: 1,
      url: 'https://app.example.test/api/account?token=private&field=role',
      vuln_class: 'broken_object_property_authorization',
      validation: 'unverified',
      auth_profile: 'account-a',
      source_task: {
        id: '42',
        vulnerability_class: 'broken_object_property_authorization',
        auth_profile: 'account-a',
        route_count: 3,
      },
      evidence_artifact: { availability: 'indexed', sha256: 'b'.repeat(64), relative_path: 'private/path' },
    }
  );
  assert.equal(source.kind, 'web_campaign');
  assert.equal(source.schemaVersion, 1);
  assert.equal(source.targetKind, 'domain');
  assert.equal(source.targetUrl, 'https://app.example.test/api/account?token=&field=');
  assert.equal(source.taskId, '42');
  assert.equal(source.routeCount, 3);
  assert.equal(source.authProfile, 'account-a');
  assert.deepEqual(source.evidenceArtifact, { availability: 'indexed', sha256: 'b'.repeat(64) });
});
