import { assessmentView } from './pahAssessment.js';
import { findingExecution } from './findingSource.js';

export async function loadReviewExport(db, scanId) {
  return db.$transaction(
    async (tx) => {
      const scan = await tx.scan.findUnique({
        where: { id: scanId },
        select: {
          id: true,
          status: true,
          repoFull: true,
          repoKind: true,
          repoScope: true,
          commitSha: true,
          workflowId: true,
          model: true,
          modelProvider: true,
          harness: true,
          thinkingEffort: true,
          insertedAt: true,
          updatedAt: true,
        },
      });
      if (!scan) return null;

      const findings = await tx.vulnerability.findMany({
        where: { scanId },
        orderBy: [{ rank: 'asc' }, { id: 'asc' }],
        select: {
          id: true,
          rank: true,
          scanMetadataId: true,
          jsonAnswer: true,
          postScriptAnswer: true,
          bountyRankImpactLevel: true,
          dedupeIsCanonical: true,
          dedupeCanonicalId: true,
          reviewStatus: true,
          reviewRevision: true,
        },
      });
      const metadataIds = [...new Set(findings.map(({ scanMetadataId }) => scanMetadataId))];
      const steps = metadataIds.length
        ? await tx.stepMetadata.findMany({
            where: { scanId, kind: 'step', id: { in: metadataIds } },
            select: { id: true, stepId: true, checkedOutCommit: true, model: true, modelProvider: true, harness: true },
          })
        : [];
      const stepsById = new Map(steps.map((step) => [step.id, step]));

      return {
        schemaVersion: 1,
        scan: { ...scan, id: scan.id.toString(), workflowId: scan.workflowId.toString() },
        findings: findings.map((row) => {
          const metadata = stepsById.get(row.scanMetadataId);
          // Keep this download limited to finding and execution metadata used in adjudication.
          const { revision: checkoutRevision, ...execution } = findingExecution(scan, metadata);
          return {
            id: row.id.toString(),
            rank: row.rank,
            summary: typeof row.jsonAnswer?.summary === 'string' ? row.jsonAnswer.summary : null,
            filePath: typeof row.jsonAnswer?.file_path === 'string' ? row.jsonAnswer.file_path : null,
            line: Number.isSafeInteger(row.jsonAnswer?.line) ? row.jsonAnswer.line : null,
            reportedSeverity: typeof row.postScriptAnswer?.severity === 'string' ? row.postScriptAnswer.severity : null,
            rankedSeverity: row.bountyRankImpactLevel,
            isCanonical: row.dedupeIsCanonical,
            canonicalId: row.dedupeCanonicalId?.toString() ?? null,
            assessment: assessmentView(row.jsonAnswer),
            reviewStatus: row.reviewStatus,
            reviewRevision: row.reviewRevision,
            checkoutRevision,
            ...execution,
          };
        }),
      };
    },
    { isolationLevel: 'RepeatableRead' }
  );
}
