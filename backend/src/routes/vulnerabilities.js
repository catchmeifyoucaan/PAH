import { Router } from 'express';
import { prisma } from '../db.js';
import { findingSource } from '../lib/findingSource.js';
import { serializeVulnerability } from '../lib/serialize.js';
import { ValidationError } from '../lib/validation.js';

const router = Router();
const REVIEW_STATUSES = new Set([
  'unreviewed',
  'needs_evidence',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'fixed',
]);
const REVIEW_HISTORY_LIMIT = 20;
const MAX_REVISION = 2_147_483_647;

function loadReviewHistory(db, vulnerabilityId, revision) {
  if (revision === 0) return [];
  return db.findingReview.findMany({
    where: { vulnerabilityId, revision: { lte: revision } },
    orderBy: { revision: 'desc' },
    take: REVIEW_HISTORY_LIMIT,
    select: { revision: true, status: true, rationale: true, recordedAt: true },
  });
}

// GET /api/vulnerabilities/:id — a single finding with its post-script output.
router.get('/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const v = await prisma.vulnerability.findUnique({ where: { id } });
    if (!v) return res.status(404).json({ error: 'Vulnerability not found.' });
    const [enrichments, duplicates, history, scan, metadata] = await Promise.all([
      prisma.vulnerabilityEnrichment.findMany({ where: { vulnerabilityId: id }, orderBy: [{ id: 'asc' }] }),
      prisma.vulnerability.findMany({
        where: { scanId: v.scanId, dedupeCanonicalId: id, dedupeIsCanonical: false },
        select: { id: true },
        orderBy: [{ id: 'asc' }],
      }),
      loadReviewHistory(prisma, id, v.reviewRevision),
      prisma.scan.findUnique({
        where: { id: v.scanId },
        select: {
          repoFull: true,
          repoKind: true,
          targetKind: true,
          dependencies: true,
          dependenciesDetail: true,
        },
      }),
      prisma.stepMetadata.findUnique({
        where: { id: v.scanMetadataId, scanId: v.scanId, kind: 'step' },
        select: { checkedOutCommit: true, stepId: true, model: true, modelProvider: true, harness: true },
      }),
    ]);
    res.json({
      ...serializeVulnerability(v, {
        enrichments,
        duplicateIds: duplicates.map((d) => d.id),
      }),
      review: { revision: v.reviewRevision, status: v.reviewStatus, history },
      source: findingSource(scan, metadata, v.jsonAnswer),
    });
  } catch (e) {
    next(e);
  }
});

// POST /api/vulnerabilities/:id/reviews — record a human review decision.
router.post('/:id/reviews', async (req, res, next) => {
  try {
    if (!/^[1-9]\d{0,18}$/.test(req.params.id) || BigInt(req.params.id) > 9_223_372_036_854_775_807n) {
      return res.status(404).json({ error: 'Vulnerability not found.' });
    }
    const id = BigInt(req.params.id);
    const { status, rationale: rawRationale, expectedRevision } = req.body || {};
    const rationale = typeof rawRationale === 'string' ? rawRationale.trim() : '';
    const errors = [];
    if (!REVIEW_STATUSES.has(status)) errors.push({ field: 'status', message: 'Choose a review status.' });
    if (!rationale || rationale.length > 2000 || rationale.includes('\0')) {
      errors.push({ field: 'rationale', message: 'Enter a rationale between 1 and 2,000 characters.' });
    }
    if (!Number.isInteger(expectedRevision) || expectedRevision < 0 || expectedRevision >= MAX_REVISION) {
      errors.push({ field: 'expectedRevision', message: 'Provide a valid review revision.' });
    }
    if (errors.length) throw new ValidationError(errors);

    const revision = expectedRevision + 1;
    const review = await prisma.$transaction(async (tx) => {
      const changed = await tx.vulnerability.updateMany({
        where: { id, reviewRevision: expectedRevision },
        data: { reviewStatus: status, reviewRevision: revision },
      });
      if (!changed.count) return null;

      await tx.findingReview.create({ data: { vulnerabilityId: id, revision, status, rationale } });
      const history = await loadReviewHistory(tx, id, revision);
      return { revision, status, history };
    });
    if (review) return res.status(201).json(review);

    const exists = await prisma.vulnerability.findUnique({ where: { id }, select: { id: true } });
    if (!exists) return res.status(404).json({ error: 'Vulnerability not found.' });
    return res
      .status(409)
      .json({ error: 'This finding was reviewed elsewhere. Check the latest decision and try again.' });
  } catch (e) {
    next(e);
  }
});

// PATCH /api/vulnerabilities/:id — user review: interesting flag and/or comments.
// interesting: 1 (interesting), 0 (not interesting), or null (unmarked).
router.patch('/:id', async (req, res, next) => {
  try {
    const id = BigInt(req.params.id);
    const existing = await prisma.vulnerability.findUnique({ where: { id }, select: { id: true } });
    if (!existing) return res.status(404).json({ error: 'Vulnerability not found.' });

    const body = req.body || {};
    const data = {};
    if ('interesting' in body) {
      const val = body.interesting;
      if (val === null) data.interesting = null;
      else if (val === 0 || val === 1 || val === '0' || val === '1') data.interesting = BigInt(Number(val));
      else
        return res
          .status(422)
          .json({ errors: [{ field: 'interesting', message: 'interesting must be 0, 1, or null.' }] });
    }
    if ('comments' in body) {
      data.comments = body.comments === null || body.comments === '' ? null : String(body.comments);
    }
    if (Object.keys(data).length === 0) {
      return res.status(422).json({ errors: [{ field: 'body', message: 'Provide interesting and/or comments.' }] });
    }

    const updated = await prisma.vulnerability.update({
      where: { id },
      data,
      select: { id: true, interesting: true, comments: true },
    });
    res.json({
      id: updated.id.toString(),
      interesting:
        updated.interesting === null || updated.interesting === undefined ? null : Number(updated.interesting),
      comments: updated.comments ?? null,
    });
  } catch (e) {
    next(e);
  }
});

export default router;
