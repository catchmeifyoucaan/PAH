import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

const databaseUrl = process.env.OPEN_KRITT_TEST_DATABASE_URL;

test('finding decisions are versioned, exposed to the scan, and deleted with it', { skip: !databaseUrl }, async (t) => {
  process.env.DATABASE_URL = databaseUrl;
  const { createApp } = await import('../src/app.js');
  const { prisma } = await import('../src/db.js');
  let scan;
  t.after(async () => {
    try {
      if (scan) {
        await prisma.vulnerability.deleteMany({ where: { scanId: scan.id } });
        await prisma.stepMetadata.deleteMany({ where: { scanId: scan.id } });
        await prisma.scan.deleteMany({ where: { id: scan.id } });
      }
    } finally {
      await prisma.$disconnect();
    }
  });

  scan = await prisma.scan.create({
    data: {
      workflowId: 0n,
      postScriptId: 0n,
      repoFull: 'example/finding-review-test',
      commitSha: '0'.repeat(40),
      repoScope: 'Test fixture',
      dependencies: [],
      configuration: {},
      model: 'fixture',
      harness: 'codex',
      config: {},
      scopes: {},
      status: 'completed',
    },
  });
  const checkedOutCommit = 'a'.repeat(40);
  const metadata = await prisma.stepMetadata.create({ data: { scanId: scan.id, stepId: 7n, checkedOutCommit } });
  const finding = await prisma.vulnerability.create({
    data: {
      scanId: scan.id,
      workflowId: 0n,
      scanMetadataId: metadata.id,
      prevId: 0n,
      interesting: 1n,
      comments: 'Existing note',
      jsonAnswer: { file_path: 'src/review.js', line: 12 },
    },
  });
  const server = createApp().listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve()))));
  const base = `http://127.0.0.1:${server.address().port}/api`;
  const findingPath = `/vulnerabilities/${finding.id}`;
  const request = (path, options) => fetch(`${base}${path}`, options);
  const decide = (status, rationale, expectedRevision) =>
    request(`${findingPath}/reviews`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status, rationale, expectedRevision }),
    });

  const initial = await (await request(findingPath)).json();
  assert.deepEqual(initial.review, { revision: 0, status: 'unreviewed', history: [] });
  assert.equal(initial.source.revision, checkedOutCommit);
  assert.equal(initial.source.stepId, '7');
  assert.equal(
    initial.source.locationUrl,
    `https://github.com/example/finding-review-test/blob/${checkedOutCommit}/src/review.js#L12`
  );
  assert.equal((await decide('confirmed', '   ', 0)).status, 422);
  assert.equal((await decide('invalid', 'Evidence link', 0)).status, 422);
  assert.equal((await decide('confirmed', 'Evidence link', -1)).status, 422);

  const competing = await Promise.all([
    decide('confirmed', '  Source review supports the report.  ', 0),
    decide('needs_evidence', '  Source revision is missing.  ', 0),
  ]);
  assert.deepEqual(competing.map(({ status }) => status).sort(), [201, 409]);
  const first = await competing.find(({ status }) => status === 201).json();
  assert.equal(first.revision, 1);
  assert.equal(first.history.length, 1);
  assert.equal(first.history[0].rationale, first.history[0].rationale.trim());

  const listed = await (await request(`/scans/${scan.id}/vulnerabilities`)).json();
  assert.equal(listed[0].reviewStatus, first.status);
  assert.equal(listed[0].review, undefined);

  assert.equal((await decide('unreviewed', 'Reopen after choosing a different source revision.', 1)).status, 201);
  const reread = await (await request(findingPath)).json();
  assert.equal(reread.reviewStatus, 'unreviewed');
  assert.deepEqual(
    reread.review.history.map(({ status }) => status),
    ['unreviewed', first.status]
  );
  assert.equal(reread.interesting, 1);
  assert.equal(reread.comments, 'Existing note');

  const duplicate = await prisma.vulnerability.create({
    data: {
      scanId: scan.id,
      workflowId: 0n,
      scanMetadataId: metadata.id,
      prevId: 0n,
      dedupeCanonicalId: finding.id,
      dedupeIsCanonical: false,
      jsonAnswer: { summary: 'Duplicate fixture', explanation: 'Internal fixture detail' },
    },
  });
  const download = await request(`/scans/${scan.id}/review-export`);
  assert.equal(download.status, 200);
  assert.match(download.headers.get('content-disposition'), /attachment; filename="open-kritt-scan-\d+-review\.json"/);
  assert.equal(download.headers.get('cache-control'), 'no-store');
  const exported = await download.json();
  assert.equal(exported.schemaVersion, 1);
  assert.equal(exported.scan.id, scan.id.toString());
  assert.deepEqual(
    exported.findings.map(({ id }) => id),
    [finding.id.toString(), duplicate.id.toString()]
  );
  assert.equal(exported.findings[0].reviewRevision, 2);
  assert.equal(exported.findings[0].checkoutRevision, checkedOutCommit);
  assert.equal(exported.findings[1].canonicalId, finding.id.toString());
  assert.doesNotMatch(JSON.stringify(exported), /Internal fixture detail|Existing note/);

  assert.equal((await request(`/scans/${scan.id}`, { method: 'DELETE' })).status, 204);
  assert.equal(await prisma.findingReview.count({ where: { vulnerabilityId: finding.id } }), 0);
  assert.equal((await decide('fixed', 'Reviewed a later revision.', 2)).status, 404);
});
