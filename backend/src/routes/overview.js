import { Router } from 'express';
import { statfsSync } from 'node:fs';
import { prisma } from '../db.js';
import { assembleScans } from '../lib/repo.js';

const router = Router();

export function summarizeCanonicalFindings(vulnerabilities) {
  let findingsCount = 0;
  for (const vulnerability of vulnerabilities) {
    if (vulnerability.dedupeIsCanonical === false) continue;
    findingsCount += 1;
  }
  return { findingsCount };
}

export function engineStorageSnapshot(dataDir = process.env.OPEN_KRITT_ENGINE_DATA_DIR || '/engine-data') {
  try {
    const { bsize, blocks, bavail } = statfsSync(dataDir);
    const totalBytes = Number(bsize) * Number(blocks);
    const freeBytes = Number(bsize) * Number(bavail);
    return { available: true, totalBytes, freeBytes, usedBytes: Math.max(0, totalBytes - freeBytes) };
  } catch {
    return { available: false };
  }
}

// GET /api/overview — KPIs + recent scans for the dashboard.
router.get('/', async (req, res, next) => {
  try {
    const [workflowCount, scanCount, runningCount, recentRaw, allVulns] = await Promise.all([
      prisma.workflow.count(),
      prisma.scan.count(),
      prisma.scan.count({ where: { status: { in: ['prewarming_cache', 'running', 'post_processing'] } } }),
      prisma.scan.findMany({ orderBy: { insertedAt: 'desc' }, take: 5 }),
      prisma.vulnerability.findMany({ select: { jsonAnswer: true, dedupeIsCanonical: true } }),
    ]);
    const { findingsCount } = summarizeCanonicalFindings(allVulns);

    res.json({
      workflowCount,
      scanCount,
      runningCount,
      findingsCount,
      engineStorage: engineStorageSnapshot(),
      recentScans: await assembleScans(recentRaw),
    });
  } catch (e) {
    next(e);
  }
});

export default router;
